#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspEventIds.h"
#include "esp/EspMemoryView.h"
#include "esp/EspNotifyAbi.h"
#include "esp/EspPropertyDecode.h"
#include "util/StrHelpers.h"

namespace esptool::esp {

constexpr std::size_t kMaxParentProcessChainDepth = 64;

struct NotificationObjectSlot {
  EspEventObjectType object_type = EspEventObjectType::None;
  std::string_view family;
  std::string role;
  void* object_view = nullptr;  // ESP_EVENT_OBJECT (non-null when included)
  EspPropertyQueryRaw property_query{};
};

struct NotificationParamField {
  std::string name;
  std::string value;
  bool is_string = false;
};

struct DecodedNotificationRaw {
  Guid event_queue_id{};
  std::uint32_t version = 0;
  std::uint64_t event_id = 0;
  Guid rule_id{};
  std::uint32_t rule_action = 0;
  std::uint32_t notification_flags = 0;
  std::uint32_t event_type = 0;
  EspPropertyQueryRaw client_query{};
  EspPropertyQueryRaw event_query{};
  const void* event_parameters = nullptr;
  bool parameters_decoded = false;
  std::vector<NotificationObjectSlot> object_slots;
  std::vector<NotificationParamField> param_fields;
};

[[nodiscard]] constexpr std::string_view ObjectTypeFamilyName(
    EspEventObjectType type) noexcept {
  switch (type) {
    case EspEventObjectType::Thread:
      return "Thread";
    case EspEventObjectType::Process:
      return "Process";
    case EspEventObjectType::File:
      return "File";
    case EspEventObjectType::FileObject:
      return "FileObject";
    case EspEventObjectType::FileStream:
      return "FileStream";
    case EspEventObjectType::Volume:
      return "Volume";
    case EspEventObjectType::Disk:
      return "Disk";
    case EspEventObjectType::RegistryKey:
      return "RegistryKey";
    case EspEventObjectType::RegistryKeyObject:
      return "RegistryKeyObject";
    case EspEventObjectType::Desktop:
      return "Desktop";
    case EspEventObjectType::KtmTransaction:
      return "KtmTransaction";
    case EspEventObjectType::Pipe:
      return "Pipe";
    case EspEventObjectType::Mailslot:
      return "Mailslot";
    case EspEventObjectType::Token:
      return "Token";
    default:
      return "Unknown";
  }
}

[[nodiscard]] constexpr std::string_view ObjectTypeCliKind(
    EspEventObjectType type) noexcept {
  switch (type) {
    case EspEventObjectType::Thread:
      return "thread";
    case EspEventObjectType::Process:
      return "process";
    case EspEventObjectType::File:
      return "file";
    case EspEventObjectType::FileObject:
      return "fileobject";
    case EspEventObjectType::FileStream:
      return "filestream";
    case EspEventObjectType::Volume:
      return "volume";
    case EspEventObjectType::Disk:
      return "disk";
    case EspEventObjectType::RegistryKey:
      return "registry";
    case EspEventObjectType::RegistryKeyObject:
      return "registry-key-object";
    case EspEventObjectType::Desktop:
      return "desktop";
    case EspEventObjectType::KtmTransaction:
      return "ktm";
    case EspEventObjectType::Pipe:
      return "pipe";
    case EspEventObjectType::Mailslot:
      return "mailslot";
    case EspEventObjectType::Token:
      return "token";
    default:
      return "";
  }
}

namespace detail {

inline void AppendObjectInfo(std::vector<NotificationObjectSlot>& out,
                             EspEventObjectType type, std::string role,
                             const EspEventObjectInfoRaw& info) {
  if (info.object == nullptr &&
      (info.property_query.properties_count == 0 ||
       info.property_query.properties == nullptr)) {
    return;
  }
  NotificationObjectSlot slot{};
  slot.object_type = type;
  slot.family = ObjectTypeFamilyName(type);
  slot.role = std::move(role);
  slot.object_view = info.object;
  slot.property_query = info.property_query;
  out.push_back(std::move(slot));
}

inline void WalkDiskInfoPtr(std::vector<NotificationObjectSlot>& out,
                            const EspDiskInfoRaw* ptr, std::string_view prefix,
                            NotifyReadableFn readable) {
  EspDiskInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    AppendObjectInfo(out, EspEventObjectType::Disk,
                     std::format("{}.disk", prefix), info.object_info);
  }
}

inline void WalkVolumeInfo(std::vector<NotificationObjectSlot>& out,
                           const EspVolumeInfoRaw& vol, std::string prefix,
                           NotifyReadableFn readable) {
  AppendObjectInfo(out, EspEventObjectType::Volume, prefix, vol.object_info);
  WalkDiskInfoPtr(out, vol.disk_info, prefix, readable);
}

inline void WalkVolumeInfoPtr(std::vector<NotificationObjectSlot>& out,
                              const EspVolumeInfoRaw* ptr,
                              std::string_view prefix,
                              NotifyReadableFn readable) {
  EspVolumeInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    WalkVolumeInfo(out, info, std::format("{}.volume", prefix), readable);
  }
}

inline void WalkFileInfoPtr(std::vector<NotificationObjectSlot>& out,
                            const EspFileInfoRaw* ptr, std::string_view prefix,
                            NotifyReadableFn readable) {
  EspFileInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    const std::string role = std::format("{}.file", prefix);
    AppendObjectInfo(out, EspEventObjectType::File, role, info.object_info);
    WalkVolumeInfoPtr(out, info.volume_info, role, readable);
  }
}

inline void WalkFileStreamInfo(std::vector<NotificationObjectSlot>& out,
                               const EspFileStreamInfoRaw& stream,
                               std::string prefix, NotifyReadableFn readable) {
  AppendObjectInfo(out, EspEventObjectType::FileStream, prefix,
                   stream.object_info);
  WalkFileInfoPtr(out, stream.file_info, prefix, readable);
}

inline void WalkFileStreamInfoPtr(std::vector<NotificationObjectSlot>& out,
                                  const EspFileStreamInfoRaw* ptr,
                                  std::string_view prefix,
                                  NotifyReadableFn readable) {
  EspFileStreamInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    WalkFileStreamInfo(out, info, std::format("{}.image_file", prefix),
                       readable);
  }
}

inline void WalkTokenInfoPtr(std::vector<NotificationObjectSlot>& out,
                             const EspTokenInfoRaw* ptr,
                             std::string_view prefix,
                             NotifyReadableFn readable) {
  EspTokenInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    AppendObjectInfo(out, EspEventObjectType::Token,
                     std::format("{}.token", prefix), info.object_info);
  }
}

inline void WalkKtmInfoPtr(std::vector<NotificationObjectSlot>& out,
                           const EspKtmTransactionInfoRaw* ptr,
                           std::string_view prefix, NotifyReadableFn readable) {
  EspKtmTransactionInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    AppendObjectInfo(out, EspEventObjectType::KtmTransaction,
                     std::format("{}.transaction", prefix), info.object_info);
  }
}

inline void WalkProcessInfo(std::vector<NotificationObjectSlot>& out,
                            const EspProcessInfoRaw& proc, std::string prefix,
                            NotifyReadableFn readable,
                            const EspProcessInfoRaw* root_ptr = nullptr) {
  AppendObjectInfo(out, EspEventObjectType::Process, prefix, proc.object_info);
  WalkTokenInfoPtr(out, proc.token_info, prefix, readable);
  WalkFileStreamInfoPtr(out, proc.image_file_info, prefix, readable);

  std::array<const EspProcessInfoRaw*, kMaxParentProcessChainDepth + 1>
      visited{};
  std::size_t visited_count = 0;
  if (root_ptr != nullptr) {
    visited[visited_count++] = root_ptr;
  }
  std::size_t depth = 0;
  const EspProcessInfoRaw* cursor = proc.parent_process_info;
  while (cursor != nullptr && depth < kMaxParentProcessChainDepth) {
    bool cycle = false;
    for (std::size_t i = 0; i < visited_count; ++i) {
      if (visited[i] == cursor) {
        cycle = true;
        break;
      }
    }
    if (cycle) {
      break;
    }
    EspProcessInfoRaw parent{};
    if (!ReadPod(reinterpret_cast<const std::byte*>(cursor), 0, &parent,
                 readable)) {
      break;
    }
    visited[visited_count++] = cursor;
    ++depth;
    const std::string parent_role = std::format("{}.parent[{}]", prefix, depth);
    AppendObjectInfo(out, EspEventObjectType::Process, parent_role,
                     parent.object_info);
    WalkTokenInfoPtr(out, parent.token_info, parent_role, readable);
    WalkFileStreamInfoPtr(out, parent.image_file_info, parent_role, readable);
    cursor = parent.parent_process_info;
  }
}

inline void WalkProcessInfoPtr(std::vector<NotificationObjectSlot>& out,
                               const EspProcessInfoRaw* ptr, std::string prefix,
                               NotifyReadableFn readable) {
  EspProcessInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    WalkProcessInfo(out, info, std::move(prefix), readable, ptr);
  }
}

inline void WalkThreadInfo(std::vector<NotificationObjectSlot>& out,
                           const EspThreadInfoRaw& thr, std::string prefix,
                           NotifyReadableFn readable) {
  AppendObjectInfo(out, EspEventObjectType::Thread, prefix, thr.object_info);
  WalkTokenInfoPtr(out, thr.token_info, prefix, readable);
  WalkProcessInfoPtr(out, thr.owning_process_info,
                     std::format("{}.owning_process", prefix), readable);
}

inline void WalkThreadInfoPtr(std::vector<NotificationObjectSlot>& out,
                              const EspThreadInfoRaw* ptr, std::string prefix,
                              NotifyReadableFn readable) {
  EspThreadInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    WalkThreadInfo(out, info, std::move(prefix), readable);
  }
}

inline void WalkFileObjectInfo(std::vector<NotificationObjectSlot>& out,
                               const EspFileObjectInfoRaw& fo,
                               std::string prefix, NotifyReadableFn readable) {
  AppendObjectInfo(out, EspEventObjectType::FileObject, prefix, fo.object_info);
  WalkKtmInfoPtr(out, fo.transaction_info, prefix, readable);
  if (fo.target_object_info == nullptr) {
    return;
  }
  const auto* target_bytes =
      static_cast<const std::byte*>(fo.target_object_info);
  switch (fo.target_object_type) {
    case 1: {  // ESP_FO_TARGET_OBJECT_TYPE_FILE_STREAM
      EspFileStreamInfoRaw stream{};
      if (ReadPod(target_bytes, 0, &stream, readable)) {
        WalkFileStreamInfo(out, stream, std::format("{}.file_stream", prefix),
                           readable);
      }
      break;
    }
    case 2: {  // ESP_FO_TARGET_OBJECT_TYPE_VOLUME
      EspVolumeInfoRaw vol{};
      if (ReadPod(target_bytes, 0, &vol, readable)) {
        WalkVolumeInfo(out, vol, std::format("{}.volume", prefix), readable);
      }
      break;
    }
    case 3: {  // ESP_FO_TARGET_OBJECT_TYPE_PIPE
      EspPipeInfoRaw pipe{};
      if (ReadPod(target_bytes, 0, &pipe, readable)) {
        AppendObjectInfo(out, EspEventObjectType::Pipe,
                         std::format("{}.pipe", prefix), pipe.object_info);
      }
      break;
    }
    case 4: {  // ESP_FO_TARGET_OBJECT_TYPE_MAILSLOT
      EspMailslotInfoRaw ms{};
      if (ReadPod(target_bytes, 0, &ms, readable)) {
        AppendObjectInfo(out, EspEventObjectType::Mailslot,
                         std::format("{}.mailslot", prefix), ms.object_info);
      }
      break;
    }
    default:
      break;
  }
}

inline void WalkFileObjectInfoPtr(std::vector<NotificationObjectSlot>& out,
                                  const EspFileObjectInfoRaw* ptr,
                                  std::string prefix,
                                  NotifyReadableFn readable) {
  EspFileObjectInfoRaw info{};
  if (ptr != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(ptr), 0, &info, readable)) {
    WalkFileObjectInfo(out, info, std::move(prefix), readable);
  }
}

inline void WalkRegistryKeyObjectInfo(std::vector<NotificationObjectSlot>& out,
                                      const EspRegistryKeyObjectInfoRaw& rko,
                                      std::string prefix,
                                      NotifyReadableFn readable) {
  AppendObjectInfo(out, EspEventObjectType::RegistryKeyObject, prefix,
                   rko.object_info);
  EspRegistryKeyInfoRaw rk{};
  if (rko.registry_key_info != nullptr &&
      ReadPod(reinterpret_cast<const std::byte*>(rko.registry_key_info), 0, &rk,
              readable)) {
    AppendObjectInfo(out, EspEventObjectType::RegistryKey,
                     std::format("{}.registry_key", prefix), rk.object_info);
  }
  WalkKtmInfoPtr(out, rko.transaction_info, prefix, readable);
}

inline void WalkIoOperation(DecodedNotificationRaw& out,
                            const EspIoOperationRaw& io,
                            NotifyReadableFn readable) {
  WalkThreadInfoPtr(out.object_slots, io.requestor_thread, "requestor_thread",
                    readable);
  WalkProcessInfoPtr(out.object_slots, io.requestor_process,
                     "requestor_process", readable);
  WalkFileObjectInfoPtr(out.object_slots, io.target_file_object,
                        "target_file_object", readable);
  out.param_fields.push_back(
      {"IoFlags", std::format("0x{:X}", io.io_flags), false});
  out.param_fields.push_back(
      {"IrpFlags", std::format("0x{:X}", io.irp_flags), false});
  out.param_fields.push_back(
      {"OperationFlags", std::format("0x{:02X}", io.operation_flags), false});
  out.param_fields.push_back(
      {"RequestorModeIsKernelMode",
       io.requestor_mode_is_kernel_mode != 0 ? "true" : "false", false});
  out.param_fields.push_back(
      {"IoPriorityHint", std::format("{}", io.io_priority_hint), false});
}

inline void WalkAccessState(DecodedNotificationRaw& out,
                            const EspAccessStateRaw& access,
                            std::string_view prefix,
                            NotifyReadableFn readable) {
  WalkTokenInfoPtr(out.object_slots, access.subject_token_info, prefix,
                   readable);
  out.param_fields.push_back(
      {"AccessState.Flags", std::format("0x{:X}", access.flags), false});
  out.param_fields.push_back(
      {"AccessState.RemainingDesiredAccess",
       std::format("0x{:X}", access.remaining_desired_access), false});
  out.param_fields.push_back(
      {"AccessState.PreviouslyGrantedAccess",
       std::format("0x{:X}", access.previously_granted_access), false});
  out.param_fields.push_back(
      {"AccessState.OriginalGrantedAccess",
       std::format("0x{:X}", access.original_granted_access), false});
  if (access.security_descriptor != nullptr) {
    out.param_fields.push_back(
        {"AccessState.SecurityDescriptor",
         FormatSecurityDescriptorParam(access.security_descriptor, readable),
         false});
  }
}

inline void AppendUnicodeParam(DecodedNotificationRaw& out, std::string name,
                               const EspUnicodeStringRaw& us,
                               NotifyReadableFn readable) {
  std::string utf8;
  if (DecodeCountedUnicodeString(us, utf8, readable) && !utf8.empty()) {
    out.param_fields.push_back({std::move(name), std::move(utf8), true});
  }
}

inline void WalkRemoteClient(DecodedNotificationRaw& out,
                             const EspRemoteClientRaw& rc,
                             NotifyReadableFn readable) {
  if (rc.is_present == 0) {
    return;
  }
  AppendUnicodeParam(out, "RemoteClient.ShareName", rc.share_name, readable);
  if (rc.user_sid != nullptr) {
    out.param_fields.push_back(
        {"RemoteClient.UserSid", FormatSidParam(rc.user_sid, readable), false});
  }
  if (rc.ip_address.address_family != 0) {
    out.param_fields.push_back(
        {"RemoteClient.IpAddress", FormatRemoteIpAddressParam(rc.ip_address),
         false});
  }
  out.param_fields.push_back(
      {"RemoteClient.Port", std::format("{}", rc.port), false});
}

inline void WalkEcpList(DecodedNotificationRaw& out,
                        const EspEcpListRaw& ecp_list,
                        NotifyReadableFn readable) {
  constexpr std::size_t kMaxEcpDecodeEntries = 256;
  if (ecp_list.descriptors_count == 0) {
    return;
  }
  out.param_fields.push_back(
      {"EcpList.Count", std::format("{}", ecp_list.descriptors_count), false});
  if (ecp_list.descriptors == nullptr) {
    return;
  }
  const std::size_t show =
      std::min<std::size_t>(ecp_list.descriptors_count, kMaxEcpDecodeEntries);
  const auto* base = reinterpret_cast<const std::byte*>(ecp_list.descriptors);
  for (std::size_t i = 0; i < show; ++i) {
    EspEcpDescriptorRaw desc{};
    if (!ReadPod(base, i * sizeof(EspEcpDescriptorRaw), &desc, readable)) {
      break;
    }
    out.param_fields.push_back(
        {std::format("EcpList[{}]", i),
         FormatEcpDescriptorParam(desc, readable), false});
  }
  if (ecp_list.descriptors_count > show) {
    out.param_fields.push_back(
        {"EcpList.Truncated",
         std::format("true (shown={} total={})", show,
                     ecp_list.descriptors_count),
         false});
  }
}

inline void WalkEaList(DecodedNotificationRaw& out,
                       const EspEaListRaw& ea_list,
                       NotifyReadableFn readable) {
  constexpr std::size_t kMaxEaDecodeEntries = 256;
  if (ea_list.descriptors_count == 0 || ea_list.descriptors == nullptr) {
    return;
  }
  const std::size_t show =
      std::min<std::size_t>(ea_list.descriptors_count, kMaxEaDecodeEntries);
  const auto* base = reinterpret_cast<const std::byte*>(ea_list.descriptors);
  for (std::size_t i = 0; i < show; ++i) {
    EspEaDescriptorRaw desc{};
    if (!ReadPod(base, i * sizeof(EspEaDescriptorRaw), &desc, readable)) {
      break;
    }
    out.param_fields.push_back(
        {std::format("ExtendedAttributes[{}]", i),
         FormatEaDescriptorParam(desc, readable), false});
  }
  if (ea_list.descriptors_count > show) {
    out.param_fields.push_back(
        {"ExtendedAttributes.Truncated",
         std::format("true (shown={} total={})", show,
                     ea_list.descriptors_count),
         false});
  }
}

inline void AppendRegValueQuery(DecodedNotificationRaw& out,
                                std::string_view prefix,
                                const EspRegValueQueryRaw& query,
                                NotifyReadableFn readable) {
  out.param_fields.push_back(
      {std::format("{}.DataType", prefix),
       std::format("{}", query.data_type), false});
  out.param_fields.push_back(
      {std::format("{}.DataSize", prefix),
       std::format("{}", query.data_size), false});
  if (query.data_size > 0 && query.data != nullptr) {
    out.param_fields.push_back(
        {std::format("{}.Data", prefix),
         FormatBoundedBufferParam(query.data, query.data_size, readable),
         false});
  }
}

inline void AppendPathParam(DecodedNotificationRaw& out, std::string name,
                            const EspPathValueRaw& p,
                            NotifyReadableFn readable) {
  std::string utf8;
  if (p.format != 0 && DecodeCountedUnicodeString(p.path, utf8, readable) &&
      !utf8.empty()) {
    out.param_fields.push_back({std::move(name), std::move(utf8), true});
  }
}

inline void AppendByteRangeParam(DecodedNotificationRaw& out, std::string name,
                                 const EspByteRangeRaw& r) {
  out.param_fields.push_back(
      {std::move(name),
       std::format("offset={} length={}", r.offset, r.length), false});
}

inline void WalkObTargetObject(std::vector<NotificationObjectSlot>& out,
                               std::uint32_t target_type,
                               const EspObTargetObjectUnionRaw& target,
                               NotifyReadableFn readable,
                               const std::byte* target_addr = nullptr) {
  if (target_type == 1) {
    WalkThreadInfo(out, target.thread, "target_thread", readable);
  } else if (target_type == 2) {
    WalkProcessInfo(out, target.process, "target_process", readable,
                    reinterpret_cast<const EspProcessInfoRaw*>(target_addr));
  } else if (target_type == 10) {
    AppendObjectInfo(out, EspEventObjectType::Desktop, "target_desktop",
                     target.desktop.object_info);
  }
}

}  // namespace detail

// Deterministically decodes all 46 official ESP_<EVENT>_PARAMETERS layouts.
[[nodiscard]] inline bool DecodeEventParameters(
    std::uint32_t event_type, const std::byte* params,
    DecodedNotificationRaw& out,
    NotifyReadableFn readable = NotifyAlwaysReadable) {
  if (params == nullptr || readable == nullptr) {
    return false;
  }
  switch (event_type) {
    case kEventThreadCreate: {
      EspThreadCreateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkThreadInfo(out.object_slots, p.thread, "target_thread",
                             readable);
      out.param_fields.push_back(
          {"Flags", std::format("0x{:X}", p.flags), false});
      return true;
    }
    case kEventThreadStart: {
      EspThreadStartParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkThreadInfo(out.object_slots, p.thread, "target_thread",
                             readable);
      return true;
    }
    case kEventThreadTerminate: {
      EspThreadTerminateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkThreadInfo(out.object_slots, p.thread, "target_thread",
                             readable);
      return true;
    }
    case kEventProcessCreate: {
      EspProcessCreateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkProcessInfo(
          out.object_slots, p.process, "target_process", readable,
          reinterpret_cast<const EspProcessInfoRaw*>(
              params + offsetof(EspProcessCreateParametersRaw, process)));
      detail::WalkFileObjectInfo(out.object_slots, p.file_object,
                                 "image_file_object", readable);
      detail::AppendUnicodeParam(out, "OriginalCommandLine",
                                 p.original_command_line, readable);
      detail::WalkThreadInfo(out.object_slots, p.creating_thread,
                             "creating_thread", readable);
      return true;
    }
    case kEventProcessTerminate: {
      EspProcessTerminateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkProcessInfo(
          out.object_slots, p.process, "target_process", readable,
          reinterpret_cast<const EspProcessInfoRaw*>(
              params + offsetof(EspProcessTerminateParametersRaw, process)));
      return true;
    }
    case kEventProcessLoadImage: {
      EspProcessLoadImageParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkProcessInfo(
          out.object_slots, p.process, "target_process", readable,
          reinterpret_cast<const EspProcessInfoRaw*>(
              params + offsetof(EspProcessLoadImageParametersRaw, process)));
      detail::WalkFileObjectInfo(out.object_slots, p.image_file, "image_file",
                                 readable);
      detail::AppendPathParam(out, "ImageBaseMappedFilePath",
                              p.image_base_mapped_file_path, readable);
      out.param_fields.push_back(
          {"ImageBase", std::format("0x{:X}", p.image_base), false});
      if (p.image_base_basic != nullptr) {
        EspMemoryAddressBasicRaw mbi{};
        if (ReadPod(reinterpret_cast<const std::byte*>(p.image_base_basic), 0,
                    &mbi, readable)) {
          out.param_fields.push_back(
              {"ImageBaseBasic", FormatMemoryAddressBasicText(mbi), false});
        }
      }
      out.param_fields.push_back(
          {"ImageSize", std::format("0x{:X}", p.image_size), false});
      out.param_fields.push_back(
          {"Properties", std::format("0x{:X}", p.properties), false});
      return true;
    }
    case kEventFoCreate: {
      EspFoCreateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"CreateOptions", std::format("0x{:X}", p.create_options), false});
      out.param_fields.push_back(
          {"CreateDisposition", std::format("{}", p.create_disposition), false});
      out.param_fields.push_back(
          {"FileAttributes", std::format("0x{:X}", p.file_attributes), false});
      out.param_fields.push_back(
          {"ShareAccess", std::format("0x{:X}", p.share_access), false});
      out.param_fields.push_back(
          {"AllocationSize", std::format("{}", p.allocation_size), false});
      detail::WalkEcpList(out, p.ecp_list, readable);
      detail::WalkRemoteClient(out, p.remote_client, readable);
      detail::WalkAccessState(out, p.access_state, "access_state", readable);
      if (p.create_outcome_is_present != 0) {
        out.param_fields.push_back(
            {"CreateOutcome", std::format("{}", p.create_outcome), false});
      }
      return true;
    }
    case kEventFoOpen: {
      EspFoOpenParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"CreateOptions", std::format("0x{:X}", p.create_options), false});
      out.param_fields.push_back(
          {"CreateDisposition", std::format("{}", p.create_disposition), false});
      out.param_fields.push_back(
          {"FileAttributes", std::format("0x{:X}", p.file_attributes), false});
      out.param_fields.push_back(
          {"ShareAccess", std::format("0x{:X}", p.share_access), false});
      detail::WalkEcpList(out, p.ecp_list, readable);
      detail::WalkRemoteClient(out, p.remote_client, readable);
      detail::WalkAccessState(out, p.access_state, "access_state", readable);
      return true;
    }
    case kEventFoRead: {
      EspFoReadParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendByteRangeParam(out, "ReadRange", p.read_range);
      return true;
    }
    case kEventFoWrite: {
      EspFoWriteParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendByteRangeParam(out, "WriteRange", p.write_range);
      out.param_fields.push_back(
          {"WriteBufferSize", std::format("{}", p.write_buffer_size), false});
      if (p.write_buffer_size > 0 && p.write_buffer != nullptr) {
        out.param_fields.push_back(
            {"WriteBuffer",
             FormatBoundedBufferParam(p.write_buffer, p.write_buffer_size,
                                      readable),
             false});
      }
      return true;
    }
    case kEventFoCleanup: {
      EspFoCleanupParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      return true;
    }
    case kEventFsCreateFileSection: {
      EspFsCreateFileSectionParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"PageProtection", std::format("0x{:X}", p.page_protection), false});
      out.param_fields.push_back(
          {"Flags", std::format("0x{:X}", p.flags), false});
      out.param_fields.push_back(
          {"DesiredReadAlignment", std::format("{}", p.desired_read_alignment),
           false});
      return true;
    }
    case kEventFsQueryFileInformation: {
      EspFsQueryFileInformationParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventFsSetFileInformation: {
      EspFsSetFileInformationParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::WalkFileObjectInfo(out.object_slots, p.parent_of_target,
                                 "parent_of_target", readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      out.param_fields.push_back(
          {"ReplaceIfExists", p.replace_if_exists != 0 ? "true" : "false",
           false});
      out.param_fields.push_back(
          {"AdvanceOnly", p.advance_only != 0 ? "true" : "false", false});
      out.param_fields.push_back(
          {"InformationBufferSize",
           std::format("{}", p.information_buffer_size), false});
      if (p.information_buffer_size > 0 && p.information_buffer != nullptr) {
        out.param_fields.push_back(
            {"InformationBuffer",
             FormatBoundedBufferParam(p.information_buffer,
                                      p.information_buffer_size, readable),
             false});
      }
      return true;
    }
    case kEventFsSetFileSecurity: {
      EspFsSetFileSecurityParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"SecurityInformation", std::format("0x{:X}", p.security_information),
           false});
      if (p.security_descriptor != nullptr) {
        out.param_fields.push_back(
            {"SecurityDescriptor",
             FormatSecurityDescriptorParam(p.security_descriptor, readable),
             false});
      }
      return true;
    }
    case kEventFsQueryDirectoryInformation: {
      EspFsQueryDirectoryInformationParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendUnicodeParam(out, "FileNameMatch", p.file_name_match,
                                 readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventFsFsctlFile: {
      EspFsFsctlFileParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"ControlCode", std::format("0x{:X}", p.control_code), false});
      out.param_fields.push_back(
          {"InputBufferSize", std::format("{}", p.input_buffer_size), false});
      if (p.input_buffer_size > 0 && p.input_buffer != nullptr) {
        out.param_fields.push_back(
            {"InputBuffer",
             FormatBoundedBufferParam(p.input_buffer, p.input_buffer_size,
                                      readable),
             false});
      }
      return true;
    }
    case kEventFsSetEa: {
      EspFsSetEaParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"ExtendedAttributesCount",
           std::format("{}", p.extended_attributes.descriptors_count), false});
      detail::WalkEaList(out, p.extended_attributes, readable);
      return true;
    }
    case kEventFsQueryOpenFile: {
      EspFsQueryOpenFileParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      out.param_fields.push_back(
          {"IsBindLink", p.is_bind_link != 0 ? "true" : "false", false});
      return true;
    }
    case kEventFsLockFile: {
      EspFsLockFileParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendByteRangeParam(out, "LockRange", p.lock_range);
      detail::WalkProcessInfo(out.object_slots, p.process, "lock_owner_process",
                              readable);
      out.param_fields.push_back({"Key", std::format("0x{:X}", p.key), false});
      out.param_fields.push_back(
          {"FailImmediately", p.fail_immediately != 0 ? "true" : "false",
           false});
      out.param_fields.push_back(
          {"ExclusiveLock", p.exclusive_lock != 0 ? "true" : "false", false});
      return true;
    }
    case kEventFsUnlockFile: {
      EspFsUnlockFileParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendByteRangeParam(out, "LockRange", p.lock_range);
      detail::WalkProcessInfo(out.object_slots, p.process, "lock_owner_process",
                              readable);
      out.param_fields.push_back(
          {"UnlockType", std::format("{}", p.unlock_type), false});
      out.param_fields.push_back({"Key", std::format("0x{:X}", p.key), false});
      return true;
    }
    case kEventKtmTransactionCommit: {
      EspKtmTransactionCommitParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::AppendObjectInfo(out.object_slots,
                               EspEventObjectType::KtmTransaction,
                               "target_transaction", p.transaction.object_info);
      return true;
    }
    case kEventKtmTransactionRollback: {
      EspKtmTransactionRollbackParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::AppendObjectInfo(out.object_slots,
                               EspEventObjectType::KtmTransaction,
                               "target_transaction", p.transaction.object_info);
      return true;
    }
    case kEventVolumeMount: {
      EspVolumeMountParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::WalkVolumeInfo(out.object_slots, p.volume, "target_volume",
                             readable);
      out.param_fields.push_back(
          {"DeviceType",
           std::format("0x{:X} ({})", p.device_type,
                       DeviceTypeName(p.device_type)),
           false});
      return true;
    }
    case kEventVolumeDismount: {
      EspVolumeDismountParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkVolumeInfo(out.object_slots, p.volume, "target_volume",
                             readable);
      return true;
    }
    case kEventVolumeFsctl: {
      EspVolumeFsctlParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::WalkVolumeInfo(out.object_slots, p.volume, "target_volume",
                             readable);
      out.param_fields.push_back(
          {"ControlCode", std::format("0x{:X}", p.control_code), false});
      out.param_fields.push_back(
          {"InputBufferSize", std::format("{}", p.input_buffer_size), false});
      if (p.input_buffer_size > 0 && p.input_buffer != nullptr) {
        out.param_fields.push_back(
            {"InputBuffer",
             FormatBoundedBufferParam(p.input_buffer, p.input_buffer_size,
                                      readable),
             false});
      }
      return true;
    }
    case kEventPipeCreate: {
      EspPipeCreateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendObjectInfo(out.object_slots, EspEventObjectType::Pipe,
                               "target_pipe", p.pipe.object_info);
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"CreateOptions", std::format("0x{:X}", p.create_options), false});
      out.param_fields.push_back(
          {"ShareAccess", std::format("0x{:X}", p.share_access), false});
      out.param_fields.push_back(
          {"NamedPipeType", std::format("{}", p.named_pipe_type), false});
      out.param_fields.push_back(
          {"ReadMode", std::format("{}", p.read_mode), false});
      detail::WalkAccessState(out, p.access_state, "access_state", readable);
      return true;
    }
    case kEventMailslotCreate: {
      EspMailslotCreateParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkIoOperation(out, p.operation, readable);
      detail::AppendObjectInfo(out.object_slots, EspEventObjectType::Mailslot,
                               "target_mailslot", p.mailslot.object_info);
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"CreateOptions", std::format("0x{:X}", p.create_options), false});
      out.param_fields.push_back(
          {"ShareAccess", std::format("0x{:X}", p.share_access), false});
      detail::WalkAccessState(out, p.access_state, "access_state", readable);
      return true;
    }
    case kEventRegCreateKey: {
      EspRegCreateKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::AppendObjectInfo(out.object_slots,
                               EspEventObjectType::RegistryKey,
                               "target_registry_key", p.registry_key.object_info);
      detail::AppendUnicodeParam(out, "Class", p.key_class, readable);
      out.param_fields.push_back(
          {"CreateOptions", std::format("0x{:X}", p.create_options), false});
      if (p.security_descriptor != nullptr) {
        out.param_fields.push_back(
            {"SecurityDescriptor",
             FormatSecurityDescriptorParam(p.security_descriptor, readable),
             false});
      }
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"GrantedAccess", std::format("0x{:X}", p.granted_access), false});
      out.param_fields.push_back(
          {"Wow64Flags", std::format("0x{:X}", p.wow64_flags), false});
      out.param_fields.push_back(
          {"Attributes", std::format("0x{:X}", p.attributes), false});
      detail::WalkRegistryKeyObjectInfo(out.object_slots, p.result_object,
                                        "result_registry_key_object", readable);
      return true;
    }
    case kEventRegOpenKey: {
      EspRegOpenKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::AppendObjectInfo(out.object_slots,
                               EspEventObjectType::RegistryKey,
                               "target_registry_key", p.registry_key.object_info);
      out.param_fields.push_back(
          {"Options", std::format("0x{:X}", p.options), false});
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"GrantedAccess", std::format("0x{:X}", p.granted_access), false});
      out.param_fields.push_back(
          {"Wow64Flags", std::format("0x{:X}", p.wow64_flags), false});
      out.param_fields.push_back(
          {"Attributes", std::format("0x{:X}", p.attributes), false});
      detail::WalkRegistryKeyObjectInfo(out.object_slots, p.result_object,
                                        "result_registry_key_object", readable);
      return true;
    }
    case kEventRegDeleteKey: {
      EspRegDeleteKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      return true;
    }
    case kEventRegSetValueKey: {
      EspRegSetValueKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendUnicodeParam(out, "ValueName", p.value_name, readable);
      detail::AppendRegValueQuery(out, "OldData", p.old_data, readable);
      detail::AppendRegValueQuery(out, "NewData", p.new_data, readable);
      return true;
    }
    case kEventRegDeleteValueKey: {
      EspRegDeleteValueKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendUnicodeParam(out, "ValueName", p.value_name, readable);
      detail::AppendRegValueQuery(out, "Data", p.data, readable);
      return true;
    }
    case kEventRegRenameKey: {
      EspRegRenameKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendUnicodeParam(out, "NewName", p.new_name, readable);
      return true;
    }
    case kEventRegReplaceKey: {
      EspRegReplaceKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendPathParam(out, "OldFilePath", p.old_file_path, readable);
      detail::AppendPathParam(out, "NewFilePath", p.new_file_path, readable);
      return true;
    }
    case kEventRegRestoreKey: {
      EspRegRestoreKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::WalkFileObjectInfo(out.object_slots, p.file, "hive_file",
                                 readable);
      out.param_fields.push_back(
          {"Flags", std::format("0x{:X}", p.flags), false});
      return true;
    }
    case kEventRegSetKeySecurity: {
      EspRegSetKeySecurityParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      out.param_fields.push_back(
          {"SecurityInformation", std::format("0x{:X}", p.security_information),
           false});
      if (p.security_descriptor != nullptr) {
        out.param_fields.push_back(
            {"SecurityDescriptor",
             FormatSecurityDescriptorParam(p.security_descriptor, readable),
             false});
      }
      return true;
    }
    case kEventRegQueryKey: {
      EspRegQueryKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventRegQueryValueKey: {
      EspRegQueryValueKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendUnicodeParam(out, "ValueName", p.value_name, readable);
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventRegSaveKey: {
      EspRegSaveKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::WalkFileObjectInfo(out.object_slots, p.file, "hive_file",
                                 readable);
      out.param_fields.push_back(
          {"Format", std::format("0x{:X}", p.format), false});
      return true;
    }
    case kEventRegLoadKey: {
      EspRegLoadKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      detail::AppendUnicodeParam(out, "RootKeyName", p.root_key_name, readable);
      detail::AppendPathParam(out, "SourceFilePath", p.source_file_path,
                              readable);
      detail::AppendObjectInfo(out.object_slots, EspEventObjectType::Token,
                               "file_access_token",
                               p.file_access_token.object_info);
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      return true;
    }
    case kEventRegEnumKey: {
      EspRegEnumKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      out.param_fields.push_back({"Index", std::format("{}", p.index), false});
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventRegEnumValueKey: {
      EspRegEnumValueKeyParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkRegistryKeyObjectInfo(
          out.object_slots, p.registry_key_object,
          "target_registry_key_object", readable);
      out.param_fields.push_back({"Index", std::format("{}", p.index), false});
      out.param_fields.push_back(
          {"InformationClass", std::format("{}", p.information_class), false});
      return true;
    }
    case kEventObCreateHandle: {
      EspObCreateHandleParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkObTargetObject(
          out.object_slots, p.target_object_type, p.target_object, readable,
          params + offsetof(EspObCreateHandleParametersRaw, target_object));
      out.param_fields.push_back(
          {"TargetObjectType", std::format("{}", p.target_object_type), false});
      out.param_fields.push_back(
          {"KernelHandle", p.kernel_handle != 0 ? "true" : "false", false});
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"OriginalDesiredAccess",
           std::format("0x{:X}", p.original_desired_access), false});
      return true;
    }
    case kEventObDuplicateHandle: {
      EspObDuplicateHandleParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::WalkObTargetObject(
          out.object_slots, p.target_object_type, p.target_object, readable,
          params + offsetof(EspObDuplicateHandleParametersRaw, target_object));
      detail::WalkProcessInfo(
          out.object_slots, p.source_process, "source_process", readable,
          reinterpret_cast<const EspProcessInfoRaw*>(
              params + offsetof(EspObDuplicateHandleParametersRaw,
                                source_process)));
      detail::WalkProcessInfo(
          out.object_slots, p.target_process, "target_process_dest", readable,
          reinterpret_cast<const EspProcessInfoRaw*>(
              params + offsetof(EspObDuplicateHandleParametersRaw,
                                target_process)));
      out.param_fields.push_back(
          {"TargetObjectType", std::format("{}", p.target_object_type), false});
      out.param_fields.push_back(
          {"KernelHandle", p.kernel_handle != 0 ? "true" : "false", false});
      out.param_fields.push_back(
          {"DesiredAccess", std::format("0x{:X}", p.desired_access), false});
      out.param_fields.push_back(
          {"OriginalDesiredAccess",
           std::format("0x{:X}", p.original_desired_access), false});
      return true;
    }
    case kEventBootLoadDriver: {
      EspBootLoadDriverParametersRaw p{};
      if (!ReadPod(params, 0, &p, readable)) return false;
      detail::AppendPathParam(out, "ImagePath", p.image_path, readable);
      detail::AppendPathParam(out, "RegistryPath", p.registry_path, readable);
      detail::AppendUnicodeParam(out, "CertificatePublisher",
                                 p.certificate_publisher, readable);
      detail::AppendUnicodeParam(out, "CertificateIssuer", p.certificate_issuer,
                                 readable);
      out.param_fields.push_back(
          {"ImageFlags", std::format("0x{:X}", p.image_flags), false});
      out.param_fields.push_back(
          {"ImageHashAlgorithm", std::format("{}", p.image_hash_algorithm),
           false});
      out.param_fields.push_back(
          {"ImageHashSize", std::format("{}", p.image_hash_size), false});
      if (p.image_hash_size > 0 && p.image_hash != nullptr) {
        out.param_fields.push_back(
            {"ImageHash",
             FormatBoundedBufferParam(p.image_hash, p.image_hash_size,
                                      readable),
             false});
      }
      out.param_fields.push_back(
          {"ThumbprintHashAlgorithm",
           std::format("{}", p.thumbprint_hash_algorithm), false});
      out.param_fields.push_back(
          {"CertificateThumbprintSize",
           std::format("{}", p.certificate_thumbprint_size), false});
      if (p.certificate_thumbprint_size > 0 &&
          p.certificate_thumbprint != nullptr) {
        out.param_fields.push_back(
            {"CertificateThumbprint",
             FormatBoundedBufferParam(p.certificate_thumbprint,
                                      p.certificate_thumbprint_size, readable),
             false});
      }
      return true;
    }
    default:
      return false;
  }
}

// Deterministically decodes ESP_EVENT_NOTIFICATION (32B) ->
// ESP_EVENT_NOTIFICATION_DATA_V1 (168B) -> ESP_<EVENT>_PARAMETERS.
[[nodiscard]] inline bool DecodeEventNotification(
    const std::byte* bytes, DecodedNotificationRaw& out,
    NotifyReadableFn readable = NotifyAlwaysReadable) {
  out = DecodedNotificationRaw{};
  if (bytes == nullptr || readable == nullptr) {
    return false;
  }
  EspEventNotificationRaw header{};
  if (!ReadPod(bytes, 0, &header, readable)) {
    return false;
  }
  if (header.version != kEventNotificationVersion1 ||
      header.notification_data == nullptr) {
    return false;
  }
  const auto* data_bytes =
      reinterpret_cast<const std::byte*>(header.notification_data);
  EspNotificationDataV1Raw data{};
  if (!ReadPod(data_bytes, 0, &data, readable)) {
    return false;
  }
  if (!IsSparseEventType(data.event_type)) {
    return false;
  }

  out.event_queue_id = header.event_queue_id;
  out.version = header.version;
  out.event_id = data.event_id;
  out.rule_id = data.rule_id;
  out.rule_action = data.rule_action;
  out.notification_flags = data.notification_flags;
  out.event_type = data.event_type;
  out.client_query = data.client_query;
  out.event_query = data.event_query;
  out.event_parameters = data.event_parameters;

  detail::WalkThreadInfo(out.object_slots, data.current_thread,
                         "current_thread", readable);
  detail::WalkProcessInfo(
      out.object_slots, data.current_process, "current_process", readable,
      reinterpret_cast<const EspProcessInfoRaw*>(
          data_bytes + offsetof(EspNotificationDataV1Raw, current_process)));

  if (data.event_parameters != nullptr) {
    const auto* param_bytes =
         static_cast<const std::byte*>(data.event_parameters);
    out.parameters_decoded =
        DecodeEventParameters(data.event_type, param_bytes, out, readable);
  }
  return true;
}

}  // namespace esptool::esp
