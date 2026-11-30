#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "esp/EspCore.h"

namespace esptool::esp {

constexpr std::uint32_t kCollectionTypeNone = 0;
constexpr std::uint32_t kCollectionTypeInteger = 1;
constexpr std::uint32_t kCollectionTypeBinary = 3;

constexpr std::uint32_t kCollectionLifetimeClientSession = 1;
constexpr std::uint32_t kCollectionLifetimeBootSession = 2;
constexpr std::uint32_t kCollectionLifetimePersisted = 3;
constexpr std::uint32_t kCollectionLifetimeMin = kCollectionLifetimeClientSession;
constexpr std::uint32_t kCollectionLifetimeMax = kCollectionLifetimePersisted;

constexpr std::uint32_t kCollectionStringFlagsNone = 0x0u;
constexpr std::uint32_t kCollectionStringFlagCaseSensitive = 0x1u;
constexpr std::uint32_t kCollectionStringFlagSupportPatternMatch = 0x2u;

constexpr std::uint32_t kCollectionUpdateFlagNone = 0x0u;
constexpr std::uint32_t kCollectionUpdateFlagRemoveAllExisting = 0x1u;

constexpr std::uint32_t kPathDescriptorKindDos = 1;
constexpr std::uint32_t kPathDescriptorKindNt = 2;

constexpr std::uint32_t kFileIdDescriptorSize = 24;
constexpr std::uint32_t kFileIdDescriptorKind = 2;  // ExtendedFileIdType

constexpr std::int32_t kContextKeyId = 1;
constexpr std::uint64_t kDefaultContextKeyValue = 0x57455350ULL;  // "WESP"

constexpr std::uint32_t kContextKeyLifetimeClientSession = 1;
constexpr std::uint32_t kContextKeyLifetimeBootSession = 2;

constexpr std::uint32_t kContextKeyOpCreate = 1;
constexpr std::uint32_t kContextKeyOpCreateOrReplace = 2;
constexpr std::uint32_t kContextKeyOpCreateIfNotFound = 3;
constexpr std::uint32_t kContextKeyOpDelete = 4;
constexpr std::uint32_t kContextKeyOpModify = 5;

constexpr std::uint32_t kContextKeyModifyNone = 0;
constexpr std::uint32_t kContextKeyModifyAdd = 1;
constexpr std::uint32_t kContextKeyModifySub = 2;
constexpr std::uint32_t kContextKeyModifyMul = 3;
constexpr std::uint32_t kContextKeyModifyDiv = 4;
constexpr std::uint32_t kContextKeyModifyMod = 5;
constexpr std::uint32_t kContextKeyModifyBitAnd = 6;
constexpr std::uint32_t kContextKeyModifyBitOr = 7;
constexpr std::uint32_t kContextKeyModifyBitXor = 8;
constexpr std::uint32_t kContextKeyModifyBitNot = 9;

constexpr std::uint32_t kContextKeyValueNone = 0;
constexpr std::uint32_t kContextKeyValueUint64 = 1;
constexpr std::uint32_t kContextKeyValueUnicodeString = 2;
constexpr std::uint32_t kContextKeyValueBinary = 3;
constexpr std::uint32_t kContextKeyValueBindingKey = 4;

struct alignas(8) PathDescriptorRaw {
  std::uint32_t kind = kPathDescriptorKindDos;
  std::uint32_t reserved = 0;
  std::uint64_t byte_length = 0;
  const wchar_t* buffer = nullptr;
};
static_assert(sizeof(PathDescriptorRaw) == 24, "path descriptor 24");
static_assert(offsetof(PathDescriptorRaw, kind) == 0, "kind at +0");
static_assert(offsetof(PathDescriptorRaw, byte_length) == 8, "length at +8");
static_assert(offsetof(PathDescriptorRaw, buffer) == 16, "buffer at +16");

// Matches Win32 FILE_ID_DESCRIPTOR for ExtendedFileIdType (kind == 2).
struct alignas(8) FileIdDescriptorRaw {
  std::uint32_t dw_size = kFileIdDescriptorSize;
  std::uint32_t kind = kFileIdDescriptorKind;
  std::uint8_t file_id[16] = {};
};
static_assert(sizeof(FileIdDescriptorRaw) == 24, "file-id descriptor 24");
static_assert(offsetof(FileIdDescriptorRaw, dw_size) == 0, "dw_size at +0");
static_assert(offsetof(FileIdDescriptorRaw, kind) == 4, "kind at +4");
static_assert(offsetof(FileIdDescriptorRaw, file_id) == 8, "FILE_ID_128 at +8");

// ESP_COLLECTION_DESCRIPTOR (28 bytes, 4-byte aligned).
struct EspCollectionDescriptorRaw {
  Guid id{};
  std::uint32_t collection_type = 2;  // ESP_COLLECTION_TYPE_STRING
  std::uint32_t lifetime = kCollectionLifetimeClientSession;
  std::uint32_t string_flags = kCollectionStringFlagsNone;
};
static_assert(sizeof(EspCollectionDescriptorRaw) == 28,
              "ESP_COLLECTION_DESCRIPTOR must be 28 bytes");
static_assert(alignof(EspCollectionDescriptorRaw) == 4,
              "ESP_COLLECTION_DESCRIPTOR must be 4-byte aligned");
static_assert(offsetof(EspCollectionDescriptorRaw, id) == 0, "id at +0");
static_assert(offsetof(EspCollectionDescriptorRaw, collection_type) == 16,
              "collection_type at +16");
static_assert(offsetof(EspCollectionDescriptorRaw, lifetime) == 20,
              "lifetime at +20");
static_assert(offsetof(EspCollectionDescriptorRaw, string_flags) == 24,
              "string_flags at +24");

// ESP_UNICODE_STRING (16 bytes, zero-padded at +2..+7; Length == 0 requires
// Buffer == nullptr).
struct alignas(8) EspUnicodeStringRaw {
  std::uint16_t byte_length = 0;
  std::uint16_t pad0 = 0;
  std::uint32_t pad1 = 0;
  const wchar_t* buffer = nullptr;
};
static_assert(sizeof(EspUnicodeStringRaw) == 16, "ESP_UNICODE_STRING 16");
static_assert(offsetof(EspUnicodeStringRaw, byte_length) == 0, "Length at +0");
static_assert(offsetof(EspUnicodeStringRaw, buffer) == 8, "Buffer at +8");

// ESP_BUFFER (16 bytes, zero-padded at +4..+7; DataSize == 0 requires
// Data == nullptr).
struct alignas(8) EspBufferRaw {
  std::uint32_t byte_length = 0;
  std::uint32_t pad0 = 0;
  const void* buffer = nullptr;
};
static_assert(sizeof(EspBufferRaw) == 16, "ESP_BUFFER 16");
static_assert(offsetof(EspBufferRaw, byte_length) == 0, "DataSize at +0");
static_assert(offsetof(EspBufferRaw, buffer) == 8, "Data at +8");

struct alignas(8) EspContextKeySliceRaw {
  std::uint64_t byte_length = 0;
  const void* buffer = nullptr;
};
static_assert(sizeof(EspContextKeySliceRaw) == 16, "context slice 16");
static_assert(offsetof(EspContextKeySliceRaw, byte_length) == 0, "len at +0");
static_assert(offsetof(EspContextKeySliceRaw, buffer) == 8, "buf at +8");

// 16-byte value union shared by ESP_CONTEXT_KEY_UPDATE (+24) and
// ESP_CONTEXT_KEY_INFO (+16).
union alignas(8) EspContextKeyValueRaw {
  std::uint64_t u64_val = 0;
  std::uint64_t binding_key;
  EspUnicodeStringRaw unicode_string;
  EspBufferRaw binary;
  EspContextKeySliceRaw slice;
};
static_assert(sizeof(EspContextKeyValueRaw) == 16, "context value union 16");
static_assert(alignof(EspContextKeyValueRaw) == 8, "context value align 8");

// ESP_CONTEXT_KEY_UPDATE (40 bytes, 8-byte aligned, verified against
// espclient.dll id=392, 393, 233, 234).
struct alignas(8) EspContextKeyUpdateRaw {
  std::int32_t key_id = kContextKeyId;
  std::uint32_t lifetime = kContextKeyLifetimeClientSession;
  std::uint32_t operation = kContextKeyOpCreateOrReplace;
  std::uint32_t flags = 0;
  std::uint32_t numeric_modify_op = kContextKeyModifyNone;
  std::uint32_t value_kind = kContextKeyValueUint64;
  EspContextKeyValueRaw value{};

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeUint64(
      std::int32_t id, std::uint64_t val,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession,
      std::uint32_t op = kContextKeyOpCreateOrReplace) noexcept {
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = op;
    out.flags = 0;
    out.numeric_modify_op = kContextKeyModifyNone;
    out.value_kind = kContextKeyValueUint64;
    out.value.u64_val = val;
    return out;
  }

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeString(
      std::int32_t id, std::wstring_view str,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession,
      std::uint32_t op = kContextKeyOpCreateOrReplace) noexcept {
    constexpr std::size_t kMaxContextKeyStringBytes = 0xFFFEu;
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = op;
    out.flags = 0;
    out.numeric_modify_op = kContextKeyModifyNone;
    out.value_kind = kContextKeyValueUnicodeString;
    if (str.size() > (kMaxContextKeyStringBytes / sizeof(wchar_t))) {
      // Fail closed against uint16_t modulo-65536 truncation: mark flags
      // invalid so ValidateContextKeyUpdate deterministically rejects it.
      out.flags = 0xFFFFFFFFu;
      out.value.unicode_string = EspUnicodeStringRaw{0, 0, 0, str.data()};
      return out;
    }
    const std::size_t bytes = str.size() * sizeof(wchar_t);
    if (bytes == 0) {
      out.value.unicode_string = EspUnicodeStringRaw{0, 0, 0, nullptr};
    } else {
      out.value.unicode_string = EspUnicodeStringRaw{
          static_cast<std::uint16_t>(bytes), 0, 0, str.data()};
    }
    return out;
  }

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeBinary(
      std::int32_t id, const void* data, std::uint32_t byte_len,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession,
      std::uint32_t op = kContextKeyOpCreateOrReplace) noexcept {
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = op;
    out.flags = 0;
    out.numeric_modify_op = kContextKeyModifyNone;
    out.value_kind = kContextKeyValueBinary;
    out.value.binary =
        EspBufferRaw{byte_len, 0, byte_len == 0 ? nullptr : data};
    return out;
  }

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeDelete(
      std::int32_t id,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession) noexcept {
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = kContextKeyOpDelete;
    out.flags = 0;
    out.numeric_modify_op = kContextKeyModifyNone;
    out.value_kind = kContextKeyValueNone;
    out.value.u64_val = 0;
    return out;
  }

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeModify(
      std::int32_t id, std::uint32_t modify_op, std::uint64_t rhs,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession) noexcept {
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = kContextKeyOpModify;
    out.flags = 0;
    out.numeric_modify_op = modify_op;
    out.value_kind = kContextKeyValueUint64;
    out.value.u64_val = rhs;
    return out;
  }

  [[nodiscard]] static constexpr EspContextKeyUpdateRaw MakeBindingKey(
      std::int32_t id, std::uint64_t key,
      std::uint32_t key_lifetime = kContextKeyLifetimeClientSession,
      std::uint32_t op = kContextKeyOpCreateOrReplace) noexcept {
    EspContextKeyUpdateRaw out{};
    out.key_id = id;
    out.lifetime = key_lifetime;
    out.operation = op;
    out.flags = 0;
    out.numeric_modify_op = kContextKeyModifyNone;
    out.value_kind = kContextKeyValueBindingKey;
    out.value.binding_key = key;
    return out;
  }
};
static_assert(sizeof(EspContextKeyUpdateRaw) == 40,
              "ESP_CONTEXT_KEY_UPDATE must be 40 bytes");
static_assert(alignof(EspContextKeyUpdateRaw) == 8,
              "ESP_CONTEXT_KEY_UPDATE must be 8-byte aligned");
static_assert(offsetof(EspContextKeyUpdateRaw, key_id) == 0, "key_id at +0");
static_assert(offsetof(EspContextKeyUpdateRaw, lifetime) == 4,
              "lifetime at +4");
static_assert(offsetof(EspContextKeyUpdateRaw, operation) == 8,
              "operation at +8");
static_assert(offsetof(EspContextKeyUpdateRaw, flags) == 12, "flags at +12");
static_assert(offsetof(EspContextKeyUpdateRaw, numeric_modify_op) == 16,
              "numeric_modify_op at +16");
static_assert(offsetof(EspContextKeyUpdateRaw, value_kind) == 20,
              "value_kind at +20");
static_assert(offsetof(EspContextKeyUpdateRaw, value) == 24, "value at +24");

// Validates an ESP_CONTEXT_KEY_UPDATE structure prior to FFI submission.
// allow_binding_key is false for direct EspSet*ContextKey exports (id=233, 234)
// and true when embedded inside a rule's ESP_CONTEXT_KEY_CONFIG.
[[nodiscard]] inline bool ValidateContextKeyUpdate(
    const EspContextKeyUpdateRaw& update, bool allow_binding_key) noexcept {
  if (update.key_id < 0 || update.flags != 0) {
    return false;
  }
  if (update.operation == kContextKeyOpDelete) {
    return update.lifetime <= kContextKeyLifetimeBootSession &&
           update.numeric_modify_op == kContextKeyModifyNone &&
           update.value_kind == kContextKeyValueNone;
  }
  if (update.operation == kContextKeyOpModify) {
    if (update.lifetime > kContextKeyLifetimeBootSession ||
        update.numeric_modify_op < kContextKeyModifyAdd ||
        update.numeric_modify_op > kContextKeyModifyBitNot) {
      return false;
    }
    if (update.value_kind == kContextKeyValueBindingKey) {
      return allow_binding_key;
    }
    if (update.value_kind != kContextKeyValueUint64) {
      return false;
    }
    if ((update.numeric_modify_op == kContextKeyModifyDiv ||
         update.numeric_modify_op == kContextKeyModifyMod) &&
        update.value.u64_val == 0) {
      return false;
    }
    return true;
  }
  if (update.operation < kContextKeyOpCreate ||
      update.operation > kContextKeyOpCreateIfNotFound) {
    return false;
  }
  if (update.lifetime != kContextKeyLifetimeClientSession &&
      update.lifetime != kContextKeyLifetimeBootSession) {
    return false;
  }
  if (update.numeric_modify_op != kContextKeyModifyNone) {
    return false;
  }
  switch (update.value_kind) {
    case kContextKeyValueUint64:
      return true;
    case kContextKeyValueUnicodeString:
      if (update.value.unicode_string.byte_length == 0) {
        return update.value.unicode_string.buffer == nullptr;
      }
      return (update.value.unicode_string.byte_length & 1u) == 0 &&
             update.value.unicode_string.buffer != nullptr;
    case kContextKeyValueBinary:
      if (update.value.binary.byte_length == 0) {
        return update.value.binary.buffer == nullptr;
      }
      return update.value.binary.buffer != nullptr;
    case kContextKeyValueBindingKey:
      return allow_binding_key;
    default:
      return false;
  }
}

// ESP_CONTEXT_KEY_INFO (32 bytes, 8-byte aligned).
struct alignas(8) EspContextKeyInfoRaw {
  std::int32_t key_id = 0;
  std::uint32_t lifetime = 0;
  std::uint32_t value_type = 0;
  std::uint32_t reserved = 0;
  EspContextKeyValueRaw value{};
};
static_assert(sizeof(EspContextKeyInfoRaw) == 32,
              "ESP_CONTEXT_KEY_INFO must be 32 bytes");
static_assert(alignof(EspContextKeyInfoRaw) == 8,
              "ESP_CONTEXT_KEY_INFO must be 8-byte aligned");
static_assert(offsetof(EspContextKeyInfoRaw, key_id) == 0, "key_id at +0");
static_assert(offsetof(EspContextKeyInfoRaw, lifetime) == 4, "lifetime at +4");
static_assert(offsetof(EspContextKeyInfoRaw, value_type) == 8,
              "value_type at +8");
static_assert(offsetof(EspContextKeyInfoRaw, reserved) == 12,
              "reserved at +12");
static_assert(offsetof(EspContextKeyInfoRaw, value) == 16, "value at +16");

[[nodiscard]] constexpr wchar_t ToLowerAsciiWide(wchar_t ch) noexcept {
  return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a')
                                     : ch;
}

[[nodiscard]] constexpr bool StartsWithWideAsciiIgnoreCase(
    std::wstring_view text, std::wstring_view prefix) noexcept {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (ToLowerAsciiWide(text[i]) != ToLowerAsciiWide(prefix[i])) {
      return false;
    }
  }
  return true;
}

// Auto-detects ESP_PATH_FORMAT_NT (2) vs ESP_PATH_FORMAT_DOS (1) from path
// prefixes (\Device\, \REGISTRY\, \SystemRoot\, \??\, \DosDevices\, \GLOBAL??\,
// \Sessions\, \BaseNamedObjects\).
[[nodiscard]] constexpr std::uint32_t DetectEspPathFormat(
    std::wstring_view path) noexcept {
  if (StartsWithWideAsciiIgnoreCase(path, L"\\Device\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\REGISTRY\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\SystemRoot\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\??\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\DosDevices\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\GLOBAL??\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\BaseNamedObjects\\") ||
      StartsWithWideAsciiIgnoreCase(path, L"\\Sessions\\")) {
    return kPathDescriptorKindNt;
  }
  return kPathDescriptorKindDos;
}

[[nodiscard]] constexpr PathDescriptorRaw MakePathDescriptor(
    std::wstring_view path) noexcept {
  PathDescriptorRaw descriptor{};
  descriptor.kind = DetectEspPathFormat(path);
  const std::size_t bytes = path.size() * sizeof(wchar_t);
  if (bytes > 0xFFFEu) {
    descriptor.kind = 0;  // ESP_PATH_FORMAT_NONE -> fail closed
    descriptor.byte_length = 0;
    descriptor.buffer = nullptr;
    return descriptor;
  }
  descriptor.byte_length = bytes;
  descriptor.buffer = bytes == 0 ? nullptr : path.data();
  return descriptor;
}

[[nodiscard]] constexpr std::string_view CanonicalQueryKind(
    std::string_view kind) noexcept {
  if (kind == "process-token" || kind == "thread-token") {
    return "token";
  }
  if (kind == "stream") {
    return "filestream";
  }
  if (kind == "registry-key") {
    return "registry";
  }
  if (kind == "regkeyobject") {
    return "registry-key-object";
  }
  if (kind == "ktmtransaction" || kind == "transaction") {
    return "ktm";
  }
  return kind;
}

[[nodiscard]] constexpr bool KindHasReferenceCreate(
    std::string_view kind) noexcept {
  return kind == "process" || kind == "thread" || kind == "process-token" ||
         kind == "thread-token" || kind == "token" || kind == "file" ||
         kind == "stream" || kind == "filestream" || kind == "registry" ||
         kind == "registry-key" || kind == "volume" || kind == "disk" ||
         kind == "desktop" || kind == "pipe" || kind == "mailslot";
}

[[nodiscard]] constexpr const char* QueryExportForKind(
    std::string_view kind) noexcept {
  kind = CanonicalQueryKind(kind);
  if (kind == "client") {
    return "EspQueryClientProperties";
  }
  if (kind == "desktop") {
    return "EspQueryDesktopProperties";
  }
  if (kind == "disk") {
    return "EspQueryDiskProperties";
  }
  if (kind == "fileobject") {
    return "EspQueryFileObjectProperties";
  }
  if (kind == "file") {
    return "EspQueryFileProperties";
  }
  if (kind == "filestream") {
    return "EspQueryFileStreamProperties";
  }
  if (kind == "ktm") {
    return "EspQueryKtmTransactionProperties";
  }
  if (kind == "mailslot") {
    return "EspQueryMailslotProperties";
  }
  if (kind == "pipe") {
    return "EspQueryPipeProperties";
  }
  if (kind == "process") {
    return "EspQueryProcessProperties";
  }
  if (kind == "registry-key-object") {
    return "EspQueryRegistryKeyObjectProperties";
  }
  if (kind == "registry") {
    return "EspQueryRegistryKeyProperties";
  }
  if (kind == "thread") {
    return "EspQueryThreadProperties";
  }
  if (kind == "token") {
    return "EspQueryTokenProperties";
  }
  if (kind == "volume") {
    return "EspQueryVolumeProperties";
  }
  return nullptr;
}

[[nodiscard]] constexpr const char* SupportExportForKind(
    std::string_view kind) noexcept {
  kind = CanonicalQueryKind(kind);
  if (kind == "client") {
    return "EspIsClientPropertySupported";
  }
  if (kind == "desktop") {
    return "EspIsDesktopPropertySupported";
  }
  if (kind == "disk") {
    return "EspIsDiskPropertySupported";
  }
  if (kind == "event") {
    return "EspIsEventPropertySupported";
  }
  if (kind == "fileobject") {
    return "EspIsFileObjectPropertySupported";
  }
  if (kind == "file") {
    return "EspIsFilePropertySupported";
  }
  if (kind == "filestream") {
    return "EspIsFileStreamPropertySupported";
  }
  if (kind == "ktm") {
    return "EspIsKtmTransactionPropertySupported";
  }
  if (kind == "mailslot") {
    return "EspIsMailslotPropertySupported";
  }
  if (kind == "pipe") {
    return "EspIsPipePropertySupported";
  }
  if (kind == "process") {
    return "EspIsProcessPropertySupported";
  }
  if (kind == "registry-key-object") {
    return "EspIsRegistryKeyObjectPropertySupported";
  }
  if (kind == "registry") {
    return "EspIsRegistryKeyPropertySupported";
  }
  if (kind == "thread") {
    return "EspIsThreadPropertySupported";
  }
  if (kind == "token") {
    return "EspIsTokenPropertySupported";
  }
  if (kind == "volume") {
    return "EspIsVolumePropertySupported";
  }
  return nullptr;
}

}  // namespace esptool::esp
