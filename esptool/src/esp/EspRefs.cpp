#include "esp/EspSession.h"

#include <Windows.h>
#include <winternl.h>
#include <in6addr.h>
#include <inaddr.h>
#include <ip2string.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdio>
#include <cstring>
#include <format>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspFilterAbi.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspMemoryView.h"
#include "esp/EspNotifyDecode.h"
#include "esp/EspNotifyFormat.h"
#include "esp/EspNtPath.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspStatus.h"
#include "util/Log.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

[[nodiscard]] EspCollectionDescriptorRaw MakeCollectionDescriptor(
    std::uint32_t type,
    std::uint32_t lifetime = kCollectionLifetimeClientSession,
    std::uint32_t string_flags = kCollectionStringFlagSupportPatternMatch) {
  EspCollectionDescriptorRaw desc{};
  desc.collection_type = type;
  desc.lifetime = lifetime;
  desc.string_flags =
      type == kCollectionTypeString ? string_flags : kCollectionStringFlagsNone;
  return desc;
}

[[nodiscard]] bool LooksLikePhysicalDrivePath(std::wstring_view path) noexcept {
  const std::string lower = text::ToLowerAscii(text::ToUtf8(path));
  return lower.find("physicaldrive") != std::string::npos ||
         (lower.find("\\device\\harddisk") != std::string::npos &&
          lower.find("\\dr") != std::string::npos);
}

[[nodiscard]] std::string_view QueryKindDisplayFamily(
    std::string_view kind) noexcept {
  kind = CanonicalQueryKind(kind);
  if (kind == "client") return "Client";
  if (kind == "desktop") return "Desktop";
  if (kind == "disk") return "Disk";
  if (kind == "event") return "Event";
  if (kind == "fileobject") return "FileObject";
  if (kind == "file") return "File";
  if (kind == "filestream") return "FileStream";
  if (kind == "ktm") return "KtmTransaction";
  if (kind == "mailslot") return "Mailslot";
  if (kind == "pipe") return "Pipe";
  if (kind == "process") return "Process";
  if (kind == "registry-key-object") return "RegistryKeyObject";
  if (kind == "registry") return "RegistryKey";
  if (kind == "thread") return "Thread";
  if (kind == "token") return "Token";
  if (kind == "volume") return "Volume";
  return kind;
}

[[nodiscard]] std::vector<unsigned> DefaultPropertiesForObjectType(
    EspEventObjectType type) {
  switch (type) {
    case EspEventObjectType::Thread:
      return {1, 2, 3, 4};
    case EspEventObjectType::Process:
      return {1, 2, 6, 20};
    case EspEventObjectType::File:
      return {1, 2, 10};
    case EspEventObjectType::FileObject:
      return {1, 2, 28};
    case EspEventObjectType::FileStream:
      return {1, 2, 4};
    case EspEventObjectType::Volume:
      return {1, 2, 6, 16};
    case EspEventObjectType::Disk:
      return {1, 2, 7};
    case EspEventObjectType::RegistryKey:
      return {1, 2, 3};
    case EspEventObjectType::RegistryKeyObject:
      return {1, 2};
    case EspEventObjectType::Desktop:
      return {1};
    case EspEventObjectType::KtmTransaction:
      return {1, 2, 3};
    case EspEventObjectType::Pipe:
      return {1, 2};
    case EspEventObjectType::Mailslot:
      return {1, 2};
    case EspEventObjectType::Token:
      return {2, 8, 9, 10};
    default:
      return {1};
  }
}

[[nodiscard]] bool ParseSignedInt64(std::string_view raw,
                                    std::int64_t& out) noexcept {
  std::string_view s = text::Trim(raw);
  if (s.empty()) {
    return false;
  }
  if (s.front() == '-') {
    s.remove_prefix(1);
    std::uint64_t mag = 0;
    if (!text::ParseUnsigned(s, mag)) {
      return false;
    }
    constexpr std::uint64_t kAbsMin = 0x8000000000000000ULL;
    if (mag > kAbsMin) {
      return false;
    }
    if (mag == kAbsMin) {
      out = std::numeric_limits<std::int64_t>::min();
    } else {
      out = -static_cast<std::int64_t>(mag);
    }
    return true;
  }
  if (s.front() == '+') {
    s.remove_prefix(1);
  }
  std::uint64_t parsed = 0;
  if (!text::ParseUnsigned(s, parsed)) {
    return false;
  }
  out = static_cast<std::int64_t>(parsed);
  return true;
}

[[nodiscard]] bool ParseBinaryCollectionEntry(
    std::string_view raw, std::vector<std::uint8_t>& out) {
  if (ParseBinaryFilterBytes(raw, /*allow_ascii_raw=*/false, out) &&
      !out.empty()) {
    return true;
  }
  const std::wstring wide = text::ToUtf16(text::Trim(raw));
  if (wide.empty()) {
    return false;
  }
  IN_ADDR v4{};
  USHORT port = 0;
  if (RtlIpv4StringToAddressExW(wide.c_str(), TRUE, &v4, &port) == 0 &&
      port == 0) {
    out.resize(sizeof(IN_ADDR));
    std::memcpy(out.data(), &v4, sizeof(IN_ADDR));
    return true;
  }
  IN6_ADDR v6{};
  ULONG scope = 0;
  port = 0;
  if (RtlIpv6StringToAddressExW(wide.c_str(), &v6, &scope, &port) == 0 &&
      scope == 0 && port == 0) {
    out.resize(sizeof(IN6_ADDR));
    std::memcpy(out.data(), &v6, sizeof(IN6_ADDR));
    return true;
  }
  return false;
}

void DecodeObjectContextKeyArray(const void* raw_keys, int count,
                                 std::vector<DecodedContextKey>* out_keys) {
  if (out_keys == nullptr) {
    return;
  }
  out_keys->clear();
  if (raw_keys == nullptr || count <= 0) {
    return;
  }
  const auto bounded = static_cast<std::size_t>(std::min(count, 4096));
  const auto* base = static_cast<const std::byte*>(raw_keys);
  if (!IsCommittedReadable(base, bounded * sizeof(EspContextKeyInfoRaw))) {
    return;
  }
  out_keys->reserve(bounded);
  for (std::size_t index = 0; index < bounded; ++index) {
    EspContextKeyInfoRaw info{};
    std::memcpy(&info, base + index * sizeof(EspContextKeyInfoRaw),
                sizeof(info));
    const DecodedContextKeyEntry decoded_entry =
        DecodeContextKeyInfo(info, IsCommittedReadable);
    DecodedContextKey decoded{};
    decoded.key_id = decoded_entry.key_id;
    decoded.lifetime = decoded_entry.lifetime;
    decoded.value_type = decoded_entry.value_type;
    decoded.u64_val = decoded_entry.u64_value;
    if (!decoded_entry.string_value.empty()) {
      decoded.str_val = text::ToUtf16(decoded_entry.string_value);
    }
    decoded.bin_val = decoded_entry.binary_value;
    out_keys->push_back(std::move(decoded));
  }
}

}  // namespace

void EspSession::FreeEspBuffer(void* buffer) {
  if (buffer == nullptr) {
    return;
  }
  if (const auto fn = RequireTyped<FreeMemoryFn>("EspFreeMemory")) {
    fn(buffer);
  }
}

void EspSession::CloseReference(ObjectReference& ref) {
  const void* raw = ref.get();
  CloseOne(ref, "EspCloseEventObjectReference");
  if (raw != nullptr) {
    std::erase_if(object_refs_, [raw](const ObjectReference& stored) {
      return !stored || stored.get() == raw;
    });
  }
}

bool EspSession::CreatePidReference(std::string_view export_name, int pid,
                                    ObjectReference& out) {
  const auto fn = RequireTyped<CreatePidReferenceFn>(export_name);
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  if (!Adopt(export_name, out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), pid, slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreatePathReference(std::string_view export_name,
                                     std::wstring_view path,
                                     ObjectReference& out) {
  const auto fn = RequireTyped<CreatePathDescriptorReferenceFn>(export_name);
  if (fn == nullptr || !client_handle_ || path.empty()) {
    return false;
  }
  std::wstring resolved_path(path);
  const std::string utf8_path = text::ToUtf8(path);
  if (LooksLikeNtPathPrefix(utf8_path) || LooksLikeRegPathPrefix(utf8_path)) {
    const bool is_reg = (export_name == "EspCreateRegistryKeyReference");
    resolved_path = ExpandFilterValue(utf8_path, is_reg);
  }
  path_storage_.emplace_back(std::move(resolved_path));
  const PathDescriptorRaw descriptor = MakePathDescriptor(path_storage_.back());
  if (descriptor.kind == 0) {
    Record(std::string(export_name), kInvalidArg);
    out.reset();
    return false;
  }
  if (!Adopt(export_name, out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &descriptor, slot);
      })) {
    if (export_name == "EspCreateDiskReference" &&
        LooksLikePhysicalDrivePath(path)) {
      const std::string hint =
          "EspCreateDiskReference hint (wesp.sys ID=2118): build 29712 routes "
          "DiskPath through EspFltGetVolumeFromName + FltGetDiskDeviceObject; "
          "pass a mounted volume path (e.g. C: or \\Device\\HarddiskVolume4) "
          "instead of PhysicalDrive / Harddisk*\\DR*";
      Warn(hint);
      std::fprintf(stderr, "%s\n", hint.c_str());
    }
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateDesktopReference(std::wstring_view name,
                                        ObjectReference& out) {
  const auto fn =
      RequireTyped<CreateDesktopReferenceFn>("EspCreateDesktopReference");
  if (fn == nullptr || !client_handle_ || name.empty()) {
    return false;
  }
  path_storage_.emplace_back(name);
  if (!Adopt("EspCreateDesktopReference", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_),
                  path_storage_.back().c_str(), slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateVolumeReference(const Guid& volume,
                                       ObjectReference& out) {
  const auto fn =
      RequireTyped<CreateVolumeReferenceFn>("EspCreateVolumeReference");
  if (fn == nullptr || !client_handle_ || IsNull(volume)) {
    return false;
  }
  Guid copy = volume;
  if (!Adopt("EspCreateVolumeReference", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &copy, slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateFileIdReference(const Guid& volume,
                                       const FileIdDescriptorRaw& file_id,
                                       ObjectReference& out) {
  if (file_id.dw_size != sizeof(FileIdDescriptorRaw) ||
      file_id.kind != kFileIdDescriptorKind) {
    Record("EspCreateFileReferenceById", kInvalidArg);
    out.reset();
    return false;
  }
  const auto fn =
      RequireTyped<CreateFileIdReferenceFn>("EspCreateFileReferenceById");
  if (fn == nullptr || !client_handle_ || IsNull(volume)) {
    return false;
  }
  file_id_storage_.push_back(file_id);
  Guid volume_copy = volume;
  if (!Adopt("EspCreateFileReferenceById", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &volume_copy,
                  &file_id_storage_.back(), slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateStreamByIdReference(
    const Guid& volume, const FileIdDescriptorRaw& file_id,
    const wchar_t* stream_name, ObjectReference& out) {
  // Enforce ExtendedFileIdType (kind == 2, dw_size == 24) locally:
  // espclient.dll EspCreateFileStreamReferenceById omits returning E_INVALIDARG
  // and silently substitutes 16 zero bytes when FileId->Type != 2.
  if (file_id.dw_size != sizeof(FileIdDescriptorRaw) ||
      file_id.kind != kFileIdDescriptorKind) {
    Record("EspCreateFileStreamReferenceById", kInvalidArg);
    out.reset();
    return false;
  }
  const auto fn =
      RequireTyped<CreateStreamByIdFn>("EspCreateFileStreamReferenceById");
  if (fn == nullptr || !client_handle_ || IsNull(volume)) {
    return false;
  }
  file_id_storage_.push_back(file_id);
  Guid volume_copy = volume;
  if (!Adopt("EspCreateFileStreamReferenceById", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &volume_copy,
                  &file_id_storage_.back(), stream_name, slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateEventObjectReference(const EventObject& view,
                                            ObjectReference& out) {
  const auto fn = RequireTyped<CreateEventObjectReferenceFn>(
      "EspCreateEventObjectReference");
  if (fn == nullptr || !view) {
    return false;
  }
  if (!Adopt("EspCreateEventObjectReference", out,
             [&](void** slot) { return fn(view.get(), slot); })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::CreateEventObjectById(std::uint64_t event_object_id,
                                       ObjectReference& out) {
  const auto fn =
      RequireTyped<CreateEventByIdFn>("EspCreateEventObjectReferenceById");
  if (fn == nullptr || !client_handle_ || event_object_id == 0) {
    return false;
  }
  if (!Adopt("EspCreateEventObjectReferenceById", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), event_object_id, slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::UnwrapReference(const ObjectReference& ref,
                                 EventObject& view) {
  const auto fn =
      RequireTyped<GetEventObjectFn>("EspGetEventObjectFromReference");
  if (fn == nullptr || !ref) {
    return false;
  }
  return Adopt("EspGetEventObjectFromReference", view,
               [&](void** slot) { return fn(AsSharedWrapper(ref), slot); });
}

bool EspSession::DuplicateReference(const ObjectReference& ref,
                                    ObjectReference& out) {
  const auto fn =
      RequireTyped<DuplicateReferenceFn>("EspDuplicateEventObjectReference");
  if (fn == nullptr || !ref) {
    return false;
  }
  if (!Adopt("EspDuplicateEventObjectReference", out, [&](void** slot) {
        return fn(AsSharedWrapper(ref), slot);
      })) {
    return false;
  }
  object_refs_.push_back(out);
  return true;
}

bool EspSession::GetEventObjectId(const EventObject& view, std::uint64_t& id) {
  const auto fn = RequireTyped<GetEventObjectIdFn>("EspGetEventObjectId");
  if (fn == nullptr || !view) {
    return false;
  }
  id = 0;
  const EspResult result = fn(view.get(), &id);
  Record("EspGetEventObjectId", result);
  if (Succeeded(result) && !quiet_output_) {
    std::printf("event-object-id %llu\n",
                static_cast<unsigned long long>(id));
  }
  return Succeeded(result);
}

bool EspSession::GetEventObjectType(const EventObject& view, int& type) {
  const auto fn = RequireTyped<GetEventObjectTypeFn>("EspGetEventObjectType");
  if (fn == nullptr || !view) {
    return false;
  }
  type = 0;
  const EspResult result = fn(view.get(), &type);
  Record("EspGetEventObjectType", result);
  if (Succeeded(result) && !quiet_output_) {
    std::printf("event-object-type %d\n", type);
  }
  return Succeeded(result);
}

bool EspSession::SetEventObjectContextKey(
    const EventObject& view, const EspContextKeyUpdateRaw& update) {
  if (!ValidateContextKeyUpdate(update, false)) {
    Record("EspSetEventObjectContextKey", kInvalidArg);
    return false;
  }
  const auto fn =
      RequireTyped<SetEventObjectContextKeyFn>("EspSetEventObjectContextKey");
  if (fn == nullptr || !view) {
    return false;
  }
  const EspResult result = fn(view.get(), &update);
  Record("EspSetEventObjectContextKey", result);
  return Succeeded(result);
}

bool EspSession::SetEventObjectContextKey(const EventObject& view) {
  alignas(8) const EspContextKeyUpdateRaw update =
      EspContextKeyUpdateRaw::MakeUint64(
          kContextKeyId, kDefaultContextKeyValue,
          kContextKeyLifetimeClientSession, kContextKeyOpCreateOrReplace);
  return SetEventObjectContextKey(view, update);
}

bool EspSession::SetEventObjectContextKey(const ObjectReference& ref) {
  EventObject view;
  if (!UnwrapReference(ref, view)) {
    return false;
  }
  return SetEventObjectContextKey(view);
}

bool EspSession::EnumerateEventObjectContextKeys(
    const EventObject& view, int* out_count,
    std::vector<DecodedContextKey>* out_keys) {
  const auto fn = RequireTyped<EnumerateEventObjectContextKeysFn>(
      "EspEnumerateAllEventObjectContextKeys");
  if (fn == nullptr || !view) {
    return false;
  }
  int count = 0;
  void* raw_keys = nullptr;
  const EspResult result = fn(view.get(), &count, &raw_keys);
  UniqueEspBuffer keys = AdoptEspBuffer(raw_keys);
  Record("EspEnumerateAllEventObjectContextKeys", result);
  if (out_count != nullptr) {
    *out_count = count;
  }
  if (Succeeded(result)) {
    DecodeObjectContextKeyArray(keys.get(), count, out_keys);
  }
  if (!quiet_output_) {
    std::printf("event-object-context-keys %d\n", count);
  }
  if (Succeeded(result) && keys != nullptr && count > 0) {
    const auto bounded = static_cast<std::size_t>(std::min(count, 4096));
    const auto* base = static_cast<const std::byte*>(keys.get());
    if (IsCommittedReadable(base, bounded * sizeof(EspContextKeyInfoRaw))) {
      for (std::size_t idx = 0; idx < bounded; ++idx) {
        EspContextKeyInfoRaw info{};
        std::memcpy(&info, base + idx * sizeof(EspContextKeyInfoRaw),
                    sizeof(info));
        DecodedContextKeyEntry entry =
            DecodeContextKeyInfo(info, IsCommittedReadable);
        if (!quiet_output_) {
          std::printf("event-object-context-key[%zu] %s\n", idx,
                      entry.formatted_value.c_str());
        }
        decoded_context_keys_.push_back(std::move(entry));
      }
    }
  }
  return Succeeded(result);
}

bool EspSession::EnumerateEventObjectContextKeys(const ObjectReference& ref) {
  EventObject view;
  if (!UnwrapReference(ref, view)) {
    return false;
  }
  return EnumerateEventObjectContextKeys(view);
}

bool EspSession::IsPropertySupported(std::string_view kind,
                                     unsigned property_id,
                                     std::uint32_t& supported) {
  const char* export_name = SupportExportForKind(kind);
  if (export_name == nullptr || !client_handle_) {
    return false;
  }
  const auto fn = RequireTyped<IsPropertySupportedFn>(export_name);
  if (fn == nullptr) {
    return false;
  }
  supported = 0;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), property_id, &supported);
  Record(export_name, result);
  supported_probes_.push_back(SupportedProbeResult{
      std::string(kind), property_id, supported, Succeeded(result)});
  if (!quiet_output_) {
    std::printf("property-supported %s %u %u\n", std::string(kind).c_str(),
                property_id, supported);
  }
  return Succeeded(result);
}

bool EspSession::QueryKind(std::string_view kind, EventObject view,
                           const unsigned* ids, unsigned count) {
  if (kind == "event") {
    Warn("EspQueryEventProperties is not exported");
    return false;
  }
  const char* export_name = QueryExportForKind(kind);
  if (export_name == nullptr) {
    Warn(std::format("unknown query kind: {}", kind));
    return false;
  }
  const auto fn = RequireTyped<QueryPropertiesFn>(export_name);
  if (fn == nullptr) {
    return false;
  }
  const void* object =
      kind == "client" ? static_cast<const void*>(AsSharedWrapper(client_handle_))
                       : view.get();
  if (object == nullptr || (kind != "client" && !view)) {
    return false;
  }
  if (count == 0 || ids == nullptr) {
    Warn("QueryKind requires count >= 1");
    return false;
  }
  void* raw_buffer = nullptr;
  const EspResult result = fn(object, count, ids, &raw_buffer);
  UniqueEspBuffer buffer = AdoptEspBuffer(raw_buffer);
  Record(export_name, result);
  if (!quiet_output_) {
    std::printf("query %s 0x%08x buffer=%p\n", export_name,
                static_cast<unsigned>(result), buffer.get());
  }
  if (Succeeded(result) && buffer != nullptr) {
    const std::string_view family = QueryKindDisplayFamily(kind);
    std::vector<DecodedEspProperty> decoded = DecodeEspPropertyArray(
        static_cast<const EspPropertyRaw*>(buffer.get()), count, family);
    for (DecodedEspProperty& prop : decoded) {
      if (!quiet_output_) {
        std::printf("  prop[%s:%u] (%s, type=%s): %s\n", prop.family.c_str(),
                    prop.property_id, prop.property_name.c_str(),
                    prop.type_name.c_str(), prop.formatted_value.c_str());
      }
      queried_properties_.push_back(std::move(prop));
    }
  }
  return Succeeded(result);
}

bool EspSession::CreateCollectionRaw(const EspCollectionDescriptorRaw& desc,
                                     Collection& out) {
  const auto create_fn =
      RequireTyped<CreateCollectionFn>("EspCreateCollection");
  if (create_fn == nullptr || !client_handle_) {
    return false;
  }
  EspCollectionDescriptorRaw copy = desc;
  if (!Adopt("EspCreateCollection", out, [&](void** slot) {
        return create_fn(AsSharedWrapper(client_handle_), &copy, slot);
      })) {
    return false;
  }
  collections_.push_back(out);
  return true;
}

bool EspSession::GetCollectionId(Collection collection, Guid& out_id) {
  out_id = Guid{};
  const auto fn = RequireTyped<GetCollectionIdFn>("EspGetCollectionId");
  if (fn == nullptr || !collection) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(collection), &out_id);
  Record("EspGetCollectionId", result);
  if (Succeeded(result) && !quiet_output_) {
    const auto bytes = std::bit_cast<std::array<std::uint8_t, 16>>(out_id);
    std::printf("collection-id %s\n", text::FormatGuid(bytes).c_str());
  }
  return Succeeded(result);
}

bool EspSession::EnumerateCollectionEntries(
    Collection collection, std::uint32_t collection_type_hint) {
  decoded_collection_entries_.clear();
  const auto fn = RequireTyped<EnumerateCollectionEntriesFn>(
      "EspEnumerateCollectionEntries");
  if (fn == nullptr || !collection) {
    return false;
  }
  std::uint32_t eff_type = collection_type_hint;
  if (eff_type < kCollectionTypeInteger || eff_type > kCollectionTypeBinary) {
    if (const auto type_fn =
            RequireTyped<GetCollectionTypeFn>("EspGetCollectionType")) {
      int queried_type = 0;
      const EspResult type_res =
          type_fn(AsSharedWrapper(collection), &queried_type);
      Record("EspGetCollectionType", type_res);
      if (Succeeded(type_res) &&
          queried_type >= static_cast<int>(kCollectionTypeInteger) &&
          queried_type <= static_cast<int>(kCollectionTypeBinary)) {
        eff_type = static_cast<std::uint32_t>(queried_type);
      }
    }
  }
  if (eff_type < kCollectionTypeInteger || eff_type > kCollectionTypeBinary) {
    eff_type = kCollectionTypeString;
  }
  int count = 0;
  void* raw_entries = nullptr;
  const EspResult enum_res =
      fn(AsSharedWrapper(collection), &count, &raw_entries);
  UniqueEspBuffer entries = AdoptEspBuffer(raw_entries);
  Record("EspEnumerateCollectionEntries", enum_res);
  if (!quiet_output_) {
    std::printf("collection-entries %d\n", count);
  }
  if (Succeeded(enum_res) && entries != nullptr && count > 0) {
    decoded_collection_entries_ = DecodeCollectionEntries(
        entries.get(), static_cast<std::uint32_t>(count), eff_type,
        IsCommittedReadable);
    if (!quiet_output_) {
      for (std::size_t idx = 0; idx < decoded_collection_entries_.size();
           ++idx) {
        std::printf("collection-entry[%zu] %s\n", idx,
                    decoded_collection_entries_[idx].formatted_value.c_str());
      }
    }
  }
  return Succeeded(enum_res);
}

bool EspSession::OpenNamedCollection(const Guid& id, Collection& out) {
  const auto fn = RequireTyped<OpenCollectionFn>("EspOpenCollection");
  if (fn == nullptr || !client_handle_ || IsNull(id)) {
    return false;
  }
  Guid copy = id;
  if (!Adopt("EspOpenCollection", out, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &copy, slot);
      })) {
    return false;
  }
  collections_.push_back(out);
  return true;
}

bool EspSession::UpdateCollection(Collection collection, std::uint32_t flags,
                                  std::uint32_t entry_count,
                                  const void* entries) {
  const auto fn = RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
  if (fn == nullptr || !collection) {
    return false;
  }
  if (flags > kCollectionUpdateFlagRemoveAllExisting || entry_count == 0 ||
      entries == nullptr ||
      (reinterpret_cast<std::uintptr_t>(entries) & 7u) != 0) {
    Record("EspUpdateCollection", kInvalidArg);
    return false;
  }
  const EspResult result =
      fn(AsSharedWrapper(collection), flags, entry_count, entries);
  Record("EspUpdateCollection", result);
  return Succeeded(result);
}

bool EspSession::ClearCollectionEntries(Collection collection) {
  if (!collection) {
    return false;
  }
  const auto type_fn =
      RequireTyped<GetCollectionTypeFn>("EspGetCollectionType");
  if (type_fn == nullptr) {
    return false;
  }
  int type = 0;
  const EspResult type_res = type_fn(AsSharedWrapper(collection), &type);
  Record("EspGetCollectionType", type_res);
  if (Failed(type_res)) {
    return false;
  }
  // espclient.dll id=1077 & id=235 require EntriesCount >= 1 and 8-byte aligned
  // Entries even when Flags == 0x1 (REMOVE_ALL_EXISTING). Submit a single 24B
  // ESP_COLLECTION_UPDATE_TYPE_REMOVE (operation = 2, no-op if absent) entry
  // matching the collection's element type.
  switch (static_cast<std::uint32_t>(type)) {
    case kCollectionTypeInteger: {
      alignas(8) CollectionIntegerUpdateEntry entry{};
      entry.operation = kCollectionUpdateRemove;
      entry.value = 0;
      return UpdateCollection(collection,
                              kCollectionUpdateFlagRemoveAllExisting, 1,
                              &entry);
    }
    case kCollectionTypeString: {
      alignas(8) CollectionUpdateEntry entry{};
      entry.operation = kCollectionUpdateRemove;
      entry.utf16_bytes = static_cast<std::uint16_t>(sizeof(wchar_t));
      entry.text = L"_";
      return UpdateCollection(collection,
                              kCollectionUpdateFlagRemoveAllExisting, 1,
                              &entry);
    }
    case kCollectionTypeBinary: {
      const std::uint8_t dummy_byte = 0;
      alignas(8) CollectionBinaryUpdateEntry entry{};
      entry.operation = kCollectionUpdateRemove;
      entry.byte_count = 1;
      entry.data = &dummy_byte;
      return UpdateCollection(collection,
                              kCollectionUpdateFlagRemoveAllExisting, 1,
                              &entry);
    }
    default:
      Record("EspUpdateCollection", kInvalidArg);
      return false;
  }
}

bool EspSession::EnumerateCollectionIds(int lifetime, int& count,
                                        std::vector<Guid>* ids) {
  const auto fn =
      RequireTyped<EnumerateCollectionIdsFn>("EspEnumerateCollectionIds");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  if (lifetime < static_cast<int>(kCollectionLifetimeMin) ||
      lifetime > static_cast<int>(kCollectionLifetimeMax)) {
    Warn("EspEnumerateCollectionIds lifetime must be 1, 2, or 3");
    return false;
  }
  count = 0;
  void* raw_buffer = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), lifetime, &count, &raw_buffer);
  UniqueEspBuffer buffer = AdoptEspBuffer(raw_buffer);
  Record("EspEnumerateCollectionIds", result);
  if (!quiet_output_) {
    std::printf("collection-ids lifetime=%d count=%d\n", lifetime, count);
  }
  if (Succeeded(result) && buffer != nullptr && count > 0) {
    const auto* guid_ptr = static_cast<const Guid*>(buffer.get());
    enumerated_collection_ids_.insert(enumerated_collection_ids_.end(),
                                      guid_ptr, guid_ptr + count);
  }
  if (ids != nullptr) {
    ids->clear();
    if (Succeeded(result) && buffer != nullptr && count > 0) {
      const auto* guid_ptr = static_cast<const Guid*>(buffer.get());
      ids->assign(guid_ptr, guid_ptr + count);
      if (!quiet_output_) {
        for (const Guid& id : *ids) {
          const auto bytes = std::bit_cast<std::array<std::uint8_t, 16>>(id);
          std::printf("collection-id %s\n", text::FormatGuid(bytes).c_str());
        }
      }
    }
  }
  return Succeeded(result);
}

bool EspSession::EnumerateAllCollectionsForClient(int& total_count,
                                                  std::vector<Guid>* ids) {
  total_count = 0;
  if (ids != nullptr) {
    ids->clear();
  }
  if (!client_handle_) {
    return false;
  }
  bool all_ok = true;
  for (int lifetime = static_cast<int>(kCollectionLifetimeMin);
       lifetime <= static_cast<int>(kCollectionLifetimeMax); ++lifetime) {
    int count = 0;
    std::vector<Guid> batch;
    if (!EnumerateCollectionIds(lifetime, count, &batch)) {
      all_ok = false;
      continue;
    }
    total_count += count;
    if (ids != nullptr) {
      ids->insert(ids->end(), batch.begin(), batch.end());
    }
  }
  return all_ok;
}

bool EspSession::DeletePersistedCollection(const Guid& collection_id) {
  if (!client_handle_ || IsNull(collection_id)) {
    return false;
  }
  // Persisted collections are Weak<Collection> entries automatically deleted
  // when no rules reference them; clearing entries with flag 0x1 and closing
  // releases any local/session state cleanly.
  const auto open_fn = RequireTyped<OpenCollectionFn>("EspOpenCollection");
  const auto close_fn = RequireTyped<CloseCollectionFn>("EspCloseCollection");
  if (open_fn == nullptr || close_fn == nullptr) {
    return false;
  }
  Collection opened;
  Guid copy = collection_id;
  if (!Adopt("EspOpenCollection", opened, [&](void** slot) {
        return open_fn(AsSharedWrapper(client_handle_), &copy, slot);
      })) {
    return false;
  }
  const bool cleared = ClearCollectionEntries(opened);
  const EspResult close_res = close_fn(AsSharedWrapper(opened));
  opened.reset();
  Record("EspCloseCollection", close_res);
  return cleared && Succeeded(close_res);
}

Collection EspSession::FindNamedCollection(std::string_view name) const {
  for (const auto& entry : named_collections_) {
    if (entry.first == name) {
      return entry.second;
    }
  }
  return {};
}

bool EspSession::InstallDocumentCollections(
    const model::RuleDocument& document) {
  const auto create_fn =
      RequireTyped<CreateCollectionFn>("EspCreateCollection");
  const auto update_fn =
      RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
  if (create_fn == nullptr || update_fn == nullptr || !client_handle_) {
    return document.collections.empty();
  }
  bool all_ok = true;
  for (const model::CollectionSpec& spec : document.collections) {
    Collection collection;
    std::uint32_t effective_type = spec.type;
    if (spec.open) {
      if (!spec.hasGuid || IsNull(spec.guid)) {
        Warn("open collection requires a guid");
        all_ok = false;
        continue;
      }
      if (!OpenNamedCollection(spec.guid, collection)) {
        all_ok = false;
        continue;
      }
      if (const auto type_fn =
              RequireTyped<GetCollectionTypeFn>("EspGetCollectionType")) {
        int queried_type = 0;
        const EspResult type_res =
            type_fn(AsSharedWrapper(collection), &queried_type);
        if (Succeeded(type_res) &&
            queried_type >= static_cast<int>(kCollectionTypeInteger) &&
            queried_type <= static_cast<int>(kCollectionTypeBinary)) {
          effective_type = static_cast<std::uint32_t>(queried_type);
        }
      }
    } else {
      std::uint32_t eff_string_flags = spec.stringFlags;
      if (!spec.hasStringFlags) {
        eff_string_flags =
            (spec.stringFlags & kCollectionStringFlagCaseSensitive) |
            (spec.supportPatternMatch ? kCollectionStringFlagSupportPatternMatch
                                      : kCollectionStringFlagsNone);
      }
      EspCollectionDescriptorRaw desc = MakeCollectionDescriptor(
          spec.type, spec.lifetime, eff_string_flags);
      if (spec.hasGuid) {
        desc.id = spec.guid;
      }
      if (!Adopt("EspCreateCollection", collection, [&](void** slot) {
            return create_fn(AsSharedWrapper(client_handle_), &desc, slot);
          })) {
        all_ok = false;
        continue;
      }
      collections_.push_back(collection);
    }

    // Build unified entry updates from entryUpdates (G-11) or legacy entries[].
    std::vector<model::CollectionEntrySpec> updates;
    if (!spec.entryUpdates.empty()) {
      updates = spec.entryUpdates;
    } else if (!spec.entries.empty()) {
      updates.reserve(spec.entries.size());
      for (const std::string& e : spec.entries) {
        updates.push_back(model::CollectionEntrySpec{e, kCollectionUpdateAdd});
      }
    }

    bool spec_ok = true;
    if (updates.empty()) {
      if (spec.removeAllExisting && !ClearCollectionEntries(collection)) {
        spec_ok = false;
        all_ok = false;
      }
    } else {
      const std::uint32_t update_flags =
          spec.removeAllExisting ? kCollectionUpdateFlagRemoveAllExisting
                                 : kCollectionUpdateFlagNone;
      if (effective_type == kCollectionTypeInteger) {
        std::vector<CollectionIntegerUpdateEntry> batch;
        batch.reserve(updates.size());
        for (const model::CollectionEntrySpec& item : updates) {
          std::int64_t parsed = 0;
          if (!ParseSignedInt64(item.value, parsed)) {
            Warn("integer collection entry is not a valid 64-bit integer");
            spec_ok = false;
            all_ok = false;
            break;
          }
          const std::uint32_t op =
              (item.op == kCollectionUpdateRemove) ? kCollectionUpdateRemove
                                                   : kCollectionUpdateAdd;
          CollectionIntegerUpdateEntry entry{};
          entry.operation = op;
          entry.value = parsed;
          batch.push_back(entry);
        }
        if (spec_ok && !batch.empty()) {
          const EspResult update_result = update_fn(
              AsSharedWrapper(collection), update_flags,
              static_cast<std::uint32_t>(batch.size()), batch.data());
          Record("EspUpdateCollection", update_result);
          if (Failed(update_result)) {
            spec_ok = false;
            all_ok = false;
          }
        }
      } else if (effective_type == kCollectionTypeBinary) {
        std::vector<std::vector<std::uint8_t>> parsed_blobs;
        std::vector<std::uint32_t> parsed_ops;
        parsed_blobs.reserve(updates.size());
        parsed_ops.reserve(updates.size());
        for (const model::CollectionEntrySpec& item : updates) {
          std::vector<std::uint8_t> bytes;
          if (!ParseBinaryCollectionEntry(item.value, bytes) || bytes.empty()) {
            Warn("binary collection entry is not hex, GUID, ascii, or IP");
            spec_ok = false;
            all_ok = false;
            break;
          }
          const std::uint32_t op =
              (item.op == kCollectionUpdateRemove) ? kCollectionUpdateRemove
                                                   : kCollectionUpdateAdd;
          parsed_blobs.push_back(std::move(bytes));
          parsed_ops.push_back(op);
        }
        if (spec_ok && !parsed_blobs.empty()) {
          std::vector<CollectionBinaryUpdateEntry> batch;
          batch.reserve(parsed_blobs.size());
          for (std::size_t idx = 0; idx < parsed_blobs.size(); ++idx) {
            binary_storage_.push_back(std::move(parsed_blobs[idx]));
            CollectionBinaryUpdateEntry entry{};
            entry.operation = parsed_ops[idx];
            entry.byte_count =
                static_cast<std::uint32_t>(binary_storage_.back().size());
            entry.data = binary_storage_.back().data();
            batch.push_back(entry);
          }
          const EspResult update_result = update_fn(
              AsSharedWrapper(collection), update_flags,
              static_cast<std::uint32_t>(batch.size()), batch.data());
          Record("EspUpdateCollection", update_result);
          if (Failed(update_result)) {
            spec_ok = false;
            all_ok = false;
          }
        }
      } else {
        std::vector<std::wstring> parsed_strings;
        std::vector<std::uint32_t> parsed_ops;
        parsed_strings.reserve(updates.size());
        parsed_ops.reserve(updates.size());
        for (const model::CollectionEntrySpec& item : updates) {
          std::wstring expanded = ExpandFilterValue(item.value);
          if (expanded.empty()) {
            Warn("string collection entry is empty");
            spec_ok = false;
            all_ok = false;
            break;
          }
          const std::uint64_t bytes = expanded.size() * sizeof(wchar_t);
          if (bytes == 0 || bytes > kMaxUtf16Bytes) {
            Warn("string collection entry exceeds UTF-16 byte limit");
            spec_ok = false;
            all_ok = false;
            break;
          }
          const std::uint32_t op =
              (item.op == kCollectionUpdateRemove) ? kCollectionUpdateRemove
                                                   : kCollectionUpdateAdd;
          parsed_strings.push_back(std::move(expanded));
          parsed_ops.push_back(op);
        }
        if (spec_ok && !parsed_strings.empty()) {
          std::vector<CollectionUpdateEntry> batch;
          batch.reserve(parsed_strings.size());
          for (std::size_t idx = 0; idx < parsed_strings.size(); ++idx) {
            const std::uint64_t bytes =
                parsed_strings[idx].size() * sizeof(wchar_t);
            filter_strings_.push_back(std::move(parsed_strings[idx]));
            CollectionUpdateEntry entry{};
            entry.operation = parsed_ops[idx];
            entry.utf16_bytes = static_cast<std::uint16_t>(bytes);
            entry.text = filter_strings_.back().c_str();
            batch.push_back(entry);
          }
          const EspResult update_result = update_fn(
              AsSharedWrapper(collection), update_flags,
              static_cast<std::uint32_t>(batch.size()), batch.data());
          Record("EspUpdateCollection", update_result);
          if (Failed(update_result)) {
            spec_ok = false;
            all_ok = false;
          }
        }
      }
    }

    if (spec_ok && collection && !spec.name.empty()) {
      named_collections_.emplace_back(spec.name, collection);
      named_collection_types_.emplace_back(spec.name, effective_type);
    }
  }
  return all_ok;
}

bool EspSession::ExerciseCollectionsExtended(int lifetime, bool enum_ids,
                                             bool do_open, const Guid* open_id,
                                             std::uint32_t create_type) {
  decoded_collection_entries_.clear();
  enumerated_collection_ids_.clear();
  const std::uint32_t eff_lifetime =
      (lifetime >= static_cast<int>(kCollectionLifetimeMin) &&
       lifetime <= static_cast<int>(kCollectionLifetimeMax))
          ? static_cast<std::uint32_t>(lifetime)
          : kCollectionLifetimeClientSession;
  Collection created{};
  if (create_type == kCollectionTypeInteger) {
    const EspCollectionDescriptorRaw desc =
        MakeCollectionDescriptor(kCollectionTypeInteger, eff_lifetime);
    const auto update_fn =
        RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
    if (update_fn == nullptr || !CreateCollectionRaw(desc, created)) {
      return false;
    }
    CollectionIntegerUpdateEntry entry{};
    entry.value = 42;
    integer_entries_.push_back(entry);
    const EspResult update_result = update_fn(
        AsSharedWrapper(created), kCollectionUpdateFlagNone, 1,
        &integer_entries_.back());
    Record("EspUpdateCollection", update_result);
    if (Failed(update_result)) {
      return false;
    }
  } else if (create_type == kCollectionTypeBinary) {
    const EspCollectionDescriptorRaw desc =
        MakeCollectionDescriptor(kCollectionTypeBinary, eff_lifetime);
    const auto update_fn =
        RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
    if (update_fn == nullptr || !CreateCollectionRaw(desc, created)) {
      return false;
    }
    binary_storage_.push_back({0x65, 0x73, 0x70});
    CollectionBinaryUpdateEntry entry{};
    entry.byte_count =
        static_cast<std::uint32_t>(binary_storage_.back().size());
    entry.data = binary_storage_.back().data();
    binary_entries_.push_back(entry);
    const EspResult update_result = update_fn(
        AsSharedWrapper(created), kCollectionUpdateFlagNone, 1,
        &binary_entries_.back());
    Record("EspUpdateCollection", update_result);
    if (Failed(update_result)) {
      return false;
    }
  } else {
    const EspCollectionDescriptorRaw desc = MakeCollectionDescriptor(
        kCollectionTypeString, eff_lifetime,
        kCollectionStringFlagSupportPatternMatch);
    const auto update_fn =
        RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
    if (update_fn == nullptr || !CreateCollectionRaw(desc, created)) {
      return false;
    }
    filter_strings_.emplace_back(L"esptool-collection-entry");
    CollectionUpdateEntry entry{};
    entry.operation = kCollectionUpdateAdd;
    entry.utf16_bytes = static_cast<std::uint16_t>(
        filter_strings_.back().size() * sizeof(wchar_t));
    entry.text = filter_strings_.back().c_str();
    collection_entries_.push_back(entry);
    const EspResult update_result = update_fn(
        AsSharedWrapper(created), kCollectionUpdateFlagNone, 1,
        &collection_entries_.back());
    Record("EspUpdateCollection", update_result);
    if (Failed(update_result)) {
      return false;
    }
  }
  Guid created_id{};
  if (const auto fn = RequireTyped<GetCollectionIdFn>("EspGetCollectionId")) {
    const EspResult result = fn(AsSharedWrapper(created), &created_id);
    Record("EspGetCollectionId", result);
    if (Succeeded(result) && !quiet_output_) {
      const auto bytes = std::bit_cast<std::array<std::uint8_t, 16>>(created_id);
      std::printf("collection-id %s\n", text::FormatGuid(bytes).c_str());
    }
  }
  if (const auto fn =
          RequireTyped<GetCollectionTypeFn>("EspGetCollectionType")) {
    int type = 0;
    Record("EspGetCollectionType", fn(AsSharedWrapper(created), &type));
    if (!quiet_output_) {
      std::printf("collection-type %d\n", type);
    }
  }
  if (const auto fn = RequireTyped<EnumerateCollectionEntriesFn>(
          "EspEnumerateCollectionEntries")) {
    int count = 0;
    void* raw_entries = nullptr;
    const EspResult enum_res =
        fn(AsSharedWrapper(created), &count, &raw_entries);
    UniqueEspBuffer entries = AdoptEspBuffer(raw_entries);
    Record("EspEnumerateCollectionEntries", enum_res);
    if (!quiet_output_) {
      std::printf("collection-entries %d\n", count);
    }
    if (Succeeded(enum_res) && entries != nullptr && count > 0) {
      const std::uint32_t eff_type =
          (create_type == kCollectionTypeInteger ||
           create_type == kCollectionTypeBinary)
              ? create_type
              : kCollectionTypeString;
      decoded_collection_entries_ = DecodeCollectionEntries(
          entries.get(), static_cast<std::uint32_t>(count), eff_type,
          IsCommittedReadable);
      if (!quiet_output_) {
        for (std::size_t idx = 0; idx < decoded_collection_entries_.size();
             ++idx) {
          std::printf("collection-entry[%zu] %s\n", idx,
                      decoded_collection_entries_[idx].formatted_value.c_str());
        }
      }
    }
  }
  bool ok = true;
  if (enum_ids) {
    int count = 0;
    std::vector<Guid> ids;
    if (!EnumerateCollectionIds(static_cast<int>(eff_lifetime), count, &ids)) {
      ok = false;
    }
  }
  if (do_open) {
    const Guid target = open_id != nullptr ? *open_id : created_id;
    Collection opened{};
    if (!OpenNamedCollection(target, opened)) {
      ok = false;
    }
  }
  if (!ClearCollectionEntries(created)) {
    ok = false;
  }
  if (const auto fn = RequireTyped<EnumerateCollectionEntriesFn>(
          "EspEnumerateCollectionEntries")) {
    int count_after = 0;
    void* raw_entries = nullptr;
    const EspResult enum_res =
        fn(AsSharedWrapper(created), &count_after, &raw_entries);
    UniqueEspBuffer entries = AdoptEspBuffer(raw_entries);
    Record("EspEnumerateCollectionEntries", enum_res);
    if (!quiet_output_) {
      std::printf("collection-entries-after-clear %d\n", count_after);
    }
    if (Failed(enum_res) || count_after != 0) {
      ok = false;
    }
  }
  return ok;
}

bool EspSession::QueryFromNotification() {
  return QueryFromNotification(notification_);
}

bool EspSession::QueryFromNotification(Notification target) {
  if (!target || !client_handle_) {
    return false;
  }
  const auto* bytes = static_cast<const std::byte*>(target.get());
  NotificationKeys keys;
  if (!DecodeNotificationKeys(bytes, keys)) {
    Warn("QueryFromNotification could not decode notification");
    return false;
  }

  bool executed_any_recipe = false;
  bool all_ok = true;
  bool needs_object_view = notify_queries_.empty();

  // Dispatch notification-level recipes ("client" and "event") once up front,
  // since neither corresponds to a per-slot ESP_EVENT_OBJECT view (1..14).
  for (const auto& [event_type, recipe] : notify_queries_) {
    if (event_type != 0 && keys.event_type != 0 &&
        event_type != keys.event_type) {
      continue;
    }
    const std::string_view canon_recipe_kind = CanonicalQueryKind(recipe.kind);
    if (canon_recipe_kind == "client") {
      executed_any_recipe = true;
      const std::vector<unsigned> cprops =
          recipe.properties.empty() ? std::vector<unsigned>{1}
                                    : recipe.properties;
      if (!QueryKind("client", EventObject{}, cprops.data(),
                     static_cast<unsigned>(cprops.size()))) {
        all_ok = false;
      }
      for (unsigned prop : recipe.properties) {
        if (prop == 0) {
          continue;
        }
        std::uint32_t supported = 0;
        if (!IsPropertySupported("client", prop, supported)) {
          all_ok = false;
        }
      }
    } else if (recipe.kind == "event" || canon_recipe_kind == "event") {
      executed_any_recipe = true;
      const std::vector<unsigned> ev_props =
          recipe.properties.empty() ? std::vector<unsigned>{1}
                                    : recipe.properties;
      for (unsigned prop : ev_props) {
        if (prop == 0) {
          continue;
        }
        std::uint32_t supported = 0;
        if (!IsPropertySupported("event", prop, supported)) {
          all_ok = false;
        }
      }
    } else {
      needs_object_view = true;
    }
  }

  auto dispatch_view_recipes = [&](EventObject query_view,
                                   EspEventObjectType obj_type) -> bool {
    const std::string_view view_kind = ObjectTypeCliKind(obj_type);
    if (view_kind.empty()) {
      return false;
    }
    bool view_ok = true;
    bool matched_any_recipe = false;
    for (const auto& [event_type, recipe] : notify_queries_) {
      if (event_type != 0 && keys.event_type != 0 &&
          event_type != keys.event_type) {
        continue;
      }
      const std::string_view canon_recipe_kind =
          CanonicalQueryKind(recipe.kind);
      if (canon_recipe_kind == "client" || canon_recipe_kind == "event" ||
          recipe.kind == "event") {
        continue;
      }
      if (!recipe.kind.empty() && canon_recipe_kind != view_kind) {
        continue;
      }
      matched_any_recipe = true;

      const std::vector<unsigned> props =
          recipe.properties.empty()
              ? DefaultPropertiesForObjectType(obj_type)
              : recipe.properties;
      if (!props.empty()) {
        if (!QueryKind(view_kind, query_view, props.data(),
                       static_cast<unsigned>(props.size()))) {
          view_ok = false;
        }
      }
      for (unsigned property : recipe.properties) {
        if (property == 0) {
          continue;
        }
        std::uint32_t supported = 0;
        if (!IsPropertySupported(view_kind, property, supported)) {
          view_ok = false;
        }
      }
      if (recipe.context_set && !SetEventObjectContextKey(query_view)) {
        view_ok = false;
      }
      if (recipe.context_enum && !EnumerateEventObjectContextKeys(query_view)) {
        view_ok = false;
      }
    }

    // If no explicit <query> recipe existed in the rule document (e.g. refs
    // --from-notify), query the default properties for this promoted object!
    if (!matched_any_recipe && notify_queries_.empty()) {
      const std::vector<unsigned> defaults =
          DefaultPropertiesForObjectType(obj_type);
      if (!defaults.empty() &&
          !QueryKind(view_kind, query_view, defaults.data(),
                     static_cast<unsigned>(defaults.size()))) {
        view_ok = false;
      }
    }
    return view_ok;
  };

  // Promote every distinct non-null ESP_EVENT_OBJECT view delivered in the
  // notification via EspCreateEventObjectReference ->
  // EspGetEventObjectFromReference -> EspGetEventObjectType (1..14).
  std::vector<const void*> seen_views;
  bool promoted_any = false;

  auto dispatch_and_track = [&](EventObject qv, EspEventObjectType ot) -> bool {
    const std::string_view vk = ObjectTypeCliKind(ot);
    for (const auto& [et, rec] : notify_queries_) {
      if (et != 0 && keys.event_type != 0 && et != keys.event_type) {
        continue;
      }
      const std::string_view crk = CanonicalQueryKind(rec.kind);
      if (crk == "client" || crk == "event" || rec.kind == "event") {
        continue;
      }
      if (rec.kind.empty() || crk == vk) {
        executed_any_recipe = true;
      }
    }
    if (notify_queries_.empty()) {
      executed_any_recipe = true;
    }
    return dispatch_view_recipes(qv, ot);
  };

  for (const NotificationObjectSlot& slot : keys.object_slots) {
    if (slot.object_view == nullptr) {
      continue;
    }
    if (std::ranges::find(seen_views, slot.object_view) != seen_views.end()) {
      continue;
    }
    seen_views.push_back(slot.object_view);

    ObjectReference promoted_ref;
    if (!CreateEventObjectReference(EventObject{slot.object_view},
                                    promoted_ref)) {
      all_ok = false;
      continue;
    }
    promoted_any = true;

    EventObject unwrapped_view;
    if (!UnwrapReference(promoted_ref, unwrapped_view) || !unwrapped_view) {
      CloseReference(promoted_ref);
      all_ok = false;
      continue;
    }

    int type_code = 0;
    if (!GetEventObjectType(unwrapped_view, type_code) || type_code < 1 ||
        type_code > 14) {
      CloseReference(promoted_ref);
      all_ok = false;
      continue;
    }
    const auto resolved_type = static_cast<EspEventObjectType>(type_code);

    std::uint64_t event_object_id = 0;
    (void)GetEventObjectId(unwrapped_view, event_object_id);

    ObjectReference by_id_ref;
    EventObject by_id_view;
    EventObject active_view = unwrapped_view;
    if (event_object_id != 0 &&
        CreateEventObjectById(event_object_id, by_id_ref) &&
        UnwrapReference(by_id_ref, by_id_view) && by_id_view) {
      active_view = by_id_view;
    }

    if (!dispatch_and_track(active_view, resolved_type)) {
      all_ok = false;
    }

    CloseReference(by_id_ref);
    CloseReference(promoted_ref);
  }

  if (promoted_any || !needs_object_view) {
    return all_ok && executed_any_recipe;
  }

  // Fallback only when the notification contained zero included object views.
  ObjectReference natural;
  bool created = false;
  if (IsFoIoEvent(keys.event_type) &&
      (!keys.name.empty() || !notify_fallback_path_.empty())) {
    const std::wstring path =
        !keys.name.empty() ? text::ToUtf16(keys.name) : notify_fallback_path_;
    const char* ref_export = "EspCreateFileReferenceByPath";
    if (StartsWithWideAsciiIgnoreCase(path, L"\\Device\\NamedPipe\\") ||
        StartsWithWideAsciiIgnoreCase(path, L"\\\\.\\pipe\\")) {
      ref_export = "EspCreatePipeReference";
    } else if (StartsWithWideAsciiIgnoreCase(path, L"\\Device\\Mailslot\\") ||
               StartsWithWideAsciiIgnoreCase(path, L"\\\\.\\mailslot\\")) {
      ref_export = "EspCreateMailslotReference";
    }
    created = CreatePathReference(ref_export, path, natural);
  } else {
    const int pid = keys.pid != 0 ? static_cast<int>(keys.pid)
                                  : notify_fallback_pid_;
    if (pid > 0) {
      created = CreatePidReference("EspCreateProcessReference", pid, natural);
    }
  }
  if (!created) {
    Warn("QueryFromNotification found no included object views in notification");
    return false;
  }

  EventObject view;
  if (!UnwrapReference(natural, view) || !view) {
    CloseReference(natural);
    return false;
  }
  int type_code = 0;
  if (!GetEventObjectType(view, type_code) || type_code < 1 || type_code > 14) {
    CloseReference(natural);
    return false;
  }
  std::uint64_t event_object_id = 0;
  (void)GetEventObjectId(view, event_object_id);
  ObjectReference by_id_ref;
  EventObject by_id_view;
  EventObject active_view = view;
  if (event_object_id != 0 &&
      CreateEventObjectById(event_object_id, by_id_ref) &&
      UnwrapReference(by_id_ref, by_id_view) && by_id_view) {
    active_view = by_id_view;
  }
  const bool ok =
      dispatch_view_recipes(active_view, static_cast<EspEventObjectType>(type_code));
  CloseReference(by_id_ref);
  CloseReference(natural);
  return ok;
}

}  // namespace esptool::esp
