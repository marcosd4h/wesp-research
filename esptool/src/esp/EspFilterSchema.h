#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace esptool::esp {

// esptool typed filter constructor indices (matching EspCatalog.h
// kTypedFilterExports[1..16]; 0 selects untyped EspCreateFilter / FFI 3).
constexpr std::int32_t kFilterCtorUntyped = 0;
constexpr std::int32_t kFilterCtorClient = 1;
constexpr std::int32_t kFilterCtorDesktop = 2;
constexpr std::int32_t kFilterCtorDisk = 3;
constexpr std::int32_t kFilterCtorEvent = 4;
constexpr std::int32_t kFilterCtorFile = 5;
constexpr std::int32_t kFilterCtorFileObject = 6;
constexpr std::int32_t kFilterCtorFileStream = 7;
constexpr std::int32_t kFilterCtorRegistryKey = 8;
constexpr std::int32_t kFilterCtorRegistryKeyObject = 9;
constexpr std::int32_t kFilterCtorProcess = 10;
constexpr std::int32_t kFilterCtorThread = 11;
constexpr std::int32_t kFilterCtorToken = 12;
constexpr std::int32_t kFilterCtorVolume = 13;
constexpr std::int32_t kFilterCtorPipe = 14;
constexpr std::int32_t kFilterCtorMailslot = 15;
constexpr std::int32_t kFilterCtorKtm = 16;
constexpr std::int32_t kFilterCtorMax = 16;

// Public espclient.dll Esp::FilterType enum passed by EspCreate*Filter into
// Esp::Details::CreateFilterInternal (note: 13 is an unexported gap for
// NetworkConnection between RegistryKeyObject=12 and Desktop=14).
constexpr std::uint32_t kEspFilterTypeUntyped = 1;
constexpr std::uint32_t kEspFilterTypeClient = 2;
constexpr std::uint32_t kEspFilterTypeEvent = 3;
constexpr std::uint32_t kEspFilterTypeThread = 4;
constexpr std::uint32_t kEspFilterTypeProcess = 5;
constexpr std::uint32_t kEspFilterTypeFile = 6;
constexpr std::uint32_t kEspFilterTypeFileObject = 7;
constexpr std::uint32_t kEspFilterTypeFileStream = 8;
constexpr std::uint32_t kEspFilterTypeVolume = 9;
constexpr std::uint32_t kEspFilterTypeDisk = 10;
constexpr std::uint32_t kEspFilterTypeRegistryKey = 11;
constexpr std::uint32_t kEspFilterTypeRegistryKeyObject = 12;
constexpr std::uint32_t kEspFilterTypeDesktop = 14;
constexpr std::uint32_t kEspFilterTypeKtmTransaction = 15;
constexpr std::uint32_t kEspFilterTypePipe = 16;
constexpr std::uint32_t kEspFilterTypeMailslot = 17;
constexpr std::uint32_t kEspFilterTypeToken = 18;

// Internal espclient.dll Rust FFI filter kinds passed to EspRsCreateFilter
// after Esp::Details::CreateFilterInternal applies the permutation
// {1->3, 3->1, 6->7, 7->8, 8->6} (all other IDs map identically).
constexpr std::uint32_t kFfiFilterEvent = 1;
constexpr std::uint32_t kFfiFilterClient = 2;
constexpr std::uint32_t kFfiFilterUntyped = 3;
constexpr std::uint32_t kFfiFilterThread = 4;
constexpr std::uint32_t kFfiFilterProcess = 5;
constexpr std::uint32_t kFfiFilterFileStream = 6;
constexpr std::uint32_t kFfiFilterFile = 7;
constexpr std::uint32_t kFfiFilterFileObject = 8;
constexpr std::uint32_t kFfiFilterVolume = 9;
constexpr std::uint32_t kFfiFilterDisk = 10;
constexpr std::uint32_t kFfiFilterRegistryKey = 11;
constexpr std::uint32_t kFfiFilterRegistryKeyObject = 12;
constexpr std::uint32_t kFfiFilterDesktop = 14;
constexpr std::uint32_t kFfiFilterKtmTransaction = 15;
constexpr std::uint32_t kFfiFilterPipe = 16;
constexpr std::uint32_t kFfiFilterMailslot = 17;
constexpr std::uint32_t kFfiFilterToken = 18;

[[nodiscard]] constexpr std::uint32_t EspFilterTypeToFfiCode(
    std::uint32_t filter_type) noexcept {
  switch (filter_type) {
    case kEspFilterTypeUntyped:
      return kFfiFilterUntyped;
    case kEspFilterTypeEvent:
      return kFfiFilterEvent;
    case kEspFilterTypeFile:
      return kFfiFilterFile;
    case kEspFilterTypeFileObject:
      return kFfiFilterFileObject;
    case kEspFilterTypeFileStream:
      return kFfiFilterFileStream;
    default:
      return filter_type;
  }
}

static_assert(EspFilterTypeToFfiCode(kEspFilterTypeUntyped) == 3u,
              "EspCreateFilter (FilterType 1) maps to Rust FFI 3");
static_assert(EspFilterTypeToFfiCode(kEspFilterTypeEvent) == 1u,
              "EspCreateEventFilter (FilterType 3) maps to Rust FFI 1");
static_assert(EspFilterTypeToFfiCode(kEspFilterTypeFile) == 7u,
              "EspCreateFileFilter (FilterType 6) maps to Rust FFI 7");
static_assert(EspFilterTypeToFfiCode(kEspFilterTypeFileObject) == 8u,
              "EspCreateFileObjectFilter (FilterType 7) maps to Rust FFI 8");
static_assert(EspFilterTypeToFfiCode(kEspFilterTypeFileStream) == 6u,
              "EspCreateFileStreamFilter (FilterType 8) maps to Rust FFI 6");

// Official ESP_COMPARISON_TYPE discriminants (1..18; 0 = NONE is invalid).
enum class EspComparisonType : std::uint32_t {
  None = 0,
  ContextKey = 1,
  Bool = 2,
  Integer = 3,
  String = 4,
  StringList = 5,
  Binary = 6,
  EaList = 7,
  EcpList = 8,
  ByteRange = 9,
  RegData = 10,
  Sid = 11,
  TokenGroups = 12,
  TokenPrivileges = 13,
  Path = 14,
  NetworkIpAddress = 15,
  NetworkPort = 16,
  MemoryAddressBasic = 17,
  SecurityDescriptor = 18,
};

// Official ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key) bitmask (esptypes.h).
constexpr std::uint32_t kContextKeyPropertyBit = 0x80000000u;
constexpr std::uint32_t kContextKeyMaxId = 0x7FFFFFFFu;
constexpr std::uint32_t kContextKeyMaxUserId = kContextKeyMaxId;

[[nodiscard]] constexpr std::uint32_t MakeContextKeyPropertyId(
    std::uint32_t key) noexcept {
  return (key & kContextKeyMaxId) | kContextKeyPropertyBit;
}

[[nodiscard]] constexpr bool IsContextKeyPropertyId(
    std::uint32_t property_id) noexcept {
  return (property_id & kContextKeyPropertyBit) != 0u;
}

[[nodiscard]] constexpr std::uint32_t ExtractContextKeyId(
    std::uint32_t property_id) noexcept {
  return property_id & kContextKeyMaxId;
}

// All 16 official ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key) helpers.
[[nodiscard]] constexpr std::uint32_t EspEventPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspClientPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspThreadPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspProcessPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspFilePropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspFileObjectPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspFileStreamPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspVolumePropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspDiskPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspRegistryKeyPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspRegistryKeyObjectPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspDesktopPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspKtmTransactionPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspPipePropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspMailslotPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}
[[nodiscard]] constexpr std::uint32_t EspTokenPropertyIdContextKey(
    std::uint32_t key) noexcept {
  return MakeContextKeyPropertyId(key);
}

#define ESP_EVENT_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspEventPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_CLIENT_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspClientPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_THREAD_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspThreadPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_PROCESS_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspProcessPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_FILE_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspFilePropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_FILE_OBJECT_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspFileObjectPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_FILE_STREAM_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspFileStreamPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_VOLUME_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspVolumePropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_DISK_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspDiskPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_REGISTRY_KEY_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspRegistryKeyPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspRegistryKeyObjectPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_DESKTOP_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspDesktopPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_KTM_TRANSACTION_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspKtmTransactionPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_PIPE_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspPipePropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_MAILSLOT_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspMailslotPropertyIdContextKey(static_cast<std::uint32_t>(key)))
#define ESP_TOKEN_PROPERTY_ID_CONTEXT_KEY(key) \
  (::esptool::esp::EspTokenPropertyIdContextKey(static_cast<std::uint32_t>(key)))

struct PropertySchemaEntry {
  std::int32_t ctor;
  std::uint32_t ffi_filter_code;
  std::uint32_t property_id;
  std::string_view official_name;
  std::string_view suffix;
  std::string_view alias;
  std::uint32_t variant_type;
  EspComparisonType comparand;
  bool filter_supported;
  bool query_supported;
  bool tier0_only;
  bool completion_only_filter;
};

using PropertySchema = PropertySchemaEntry;

// Complete 143-property official MSDN & build-29712 verified catalog:
// Client(1) + Desktop(1) + Disk(13) + Event(3) + File(18) + FileObject(28) +
// FileStream(4) + RegistryKey(4) + RegistryKeyObject(2) + Process(23) +
// Thread(11) + Token(12) + Volume(16) + Pipe(2) + Mailslot(2) + Ktm(3) = 143.
inline constexpr std::array<PropertySchemaEntry, 143> kPropertySchemas{{
    // Client (ctor 1, FFI 2): 1 property
    {kFilterCtorClient, kFfiFilterClient, 1,
     "ESP_CLIENT_PROPERTY_ID_IS_CONNECTED", "IS_CONNECTED", "isConnected", 2,
     EspComparisonType::Bool, true, true, false, false},

    // Desktop (ctor 2, FFI 14): 1 property
    {kFilterCtorDesktop, kFfiFilterDesktop, 1, "ESP_DESKTOP_PROPERTY_ID_NAME",
     "NAME", "name", 8, EspComparisonType::String, true, true, false, false},

    // Disk (ctor 3, FFI 10): 13 properties
    {kFilterCtorDisk, kFfiFilterDisk, 1, "ESP_DISK_PROPERTY_ID_NT_PATH",
     "NT_PATH", "ntPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 2, "ESP_DISK_PROPERTY_ID_DOS_PATH",
     "DOS_PATH", "dosPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 3, "ESP_DISK_PROPERTY_ID_SERIAL_NUMBER",
     "SERIAL_NUMBER", "serialNumber", 8, EspComparisonType::String, true, true,
     false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 4, "ESP_DISK_PROPERTY_ID_BUS_TYPE",
     "BUS_TYPE", "busType", 29, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 5, "ESP_DISK_PROPERTY_ID_VENDOR_ID",
     "VENDOR_ID", "vendorId", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 6, "ESP_DISK_PROPERTY_ID_PRODUCT_ID",
     "PRODUCT_ID", "productId", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 7, "ESP_DISK_PROPERTY_ID_DISK_NUMBER",
     "DISK_NUMBER", "diskNumber", 5, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 8, "ESP_DISK_PROPERTY_ID_INSTANCE_ID",
     "INSTANCE_ID", "instanceId", 8, EspComparisonType::String, true, true,
     false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 9,
     "ESP_DISK_PROPERTY_ID_IS_DEVICE_HOTPLUG", "IS_DEVICE_HOTPLUG",
     "isDeviceHotplug", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 10,
     "ESP_DISK_PROPERTY_ID_IS_MEDIA_HOTPLUG", "IS_MEDIA_HOTPLUG",
     "isMediaHotplug", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 11,
     "ESP_DISK_PROPERTY_ID_IS_MEDIA_REMOVABLE", "IS_MEDIA_REMOVABLE",
     "isMediaRemovable", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorDisk, kFfiFilterDisk, 12,
     "ESP_DISK_PROPERTY_ID_DEVICE_CHARACTERISTICS", "DEVICE_CHARACTERISTICS",
     "deviceCharacteristics", 5, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorDisk, kFfiFilterDisk, 13, "ESP_DISK_PROPERTY_ID_DEVICE_FLAGS",
     "DEVICE_FLAGS", "deviceFlags", 5, EspComparisonType::Integer, true, true,
     false, false},

    // Event (ctor 4, FilterType 3 -> Rust FFI 1): 3 properties
    {kFilterCtorEvent, kFfiFilterEvent, 1,
     "ESP_EVENT_PROPERTY_ID_PREVIOUS_MODE_IS_KERNEL_MODE",
     "PREVIOUS_MODE_IS_KERNEL_MODE", "previousModeIsKernelMode", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorEvent, kFfiFilterEvent, 2, "ESP_EVENT_PROPERTY_ID_NTSTATUS",
     "NTSTATUS", "ntstatus", 9, EspComparisonType::Integer, true, true, false,
     true},
    {kFilterCtorEvent, kFfiFilterEvent, 3, "ESP_EVENT_PROPERTY_ID_EVENT_TIME",
     "EVENT_TIME", "eventTime", 10, EspComparisonType::Integer, true, true,
     false, false},

    // File (ctor 5, FilterType 6 -> Rust FFI 7): 18 properties
    {kFilterCtorFile, kFfiFilterFile, 1, "ESP_FILE_PROPERTY_ID_FILE_ID_128",
     "FILE_ID_128", "fileId128", 12, EspComparisonType::Binary, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 2, "ESP_FILE_PROPERTY_ID_ATTRIBUTES",
     "ATTRIBUTES", "attributes", 5, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 3, "ESP_FILE_PROPERTY_ID_CREATION_TIME",
     "CREATION_TIME", "creationTime", 10, EspComparisonType::Integer, true,
     true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 4,
     "ESP_FILE_PROPERTY_ID_LAST_ACCESS_TIME", "LAST_ACCESS_TIME",
     "lastAccessTime", 10, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorFile, kFfiFilterFile, 5,
     "ESP_FILE_PROPERTY_ID_LAST_WRITE_TIME", "LAST_WRITE_TIME",
     "lastWriteTime", 10, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 6, "ESP_FILE_PROPERTY_ID_CHANGE_TIME",
     "CHANGE_TIME", "changeTime", 10, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 7, "ESP_FILE_PROPERTY_ID_EA_LIST",
     "EA_LIST", "eaList", 15, EspComparisonType::EaList, true, true, false,
     false},
    {kFilterCtorFile, kFfiFilterFile, 8,
     "ESP_FILE_PROPERTY_ID_IS_REPARSE_POINT", "IS_REPARSE_POINT",
     "isReparsePoint", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 9, "ESP_FILE_PROPERTY_ID_IS_SYMLINK",
     "IS_SYMLINK", "isSymlink", 2, EspComparisonType::Bool, true, true, false,
     false},
    {kFilterCtorFile, kFfiFilterFile, 10, "ESP_FILE_PROPERTY_ID_IS_DIRECTORY",
     "IS_DIRECTORY", "isDirectory", 2, EspComparisonType::Bool, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 11,
     "ESP_FILE_PROPERTY_ID_IS_DIRECTORY_CASE_SENSITIVE",
     "IS_DIRECTORY_CASE_SENSITIVE", "isDirectoryCaseSensitive", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 12,
     "ESP_FILE_PROPERTY_ID_SECURITY_DESCRIPTOR", "SECURITY_DESCRIPTOR",
     "securityDescriptor", 16, EspComparisonType::SecurityDescriptor, true,
     true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 13,
     "ESP_FILE_PROPERTY_ID_NUMBER_OF_LINKS", "NUMBER_OF_LINKS", "numberOfLinks",
     5, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 14, "ESP_FILE_PROPERTY_ID_REPARSE_TAG",
     "REPARSE_TAG", "reparseTag", 5, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 15,
     "ESP_FILE_PROPERTY_ID_REPARSE_BUFFER", "REPARSE_BUFFER", "reparseBuffer",
     17, EspComparisonType::Binary, true, true, false, false},
    {kFilterCtorFile, kFfiFilterFile, 16,
     "ESP_FILE_PROPERTY_ID_CACHED_SIGNING_LEVEL", "CACHED_SIGNING_LEVEL",
     "cachedSigningLevel", 14, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorFile, kFfiFilterFile, 17, "ESP_FILE_PROPERTY_ID_ADS_NAMES",
     "ADS_NAMES", "adsNames", 18, EspComparisonType::StringList, true, true,
     false, false},
    {kFilterCtorFile, kFfiFilterFile, 18, "ESP_FILE_PROPERTY_ID_USN", "USN",
     "usn", 13, EspComparisonType::Integer, true, true, false, false},

    // FileObject (ctor 6, FilterType 7 -> Rust FFI 8): 28 properties
    {kFilterCtorFileObject, kFfiFilterFileObject, 1,
     "ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH", "NORMALIZED_NT_PATH",
     "normalizedNtPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 2,
     "ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_DOS_PATH", "NORMALIZED_DOS_PATH",
     "normalizedDosPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 3,
     "ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_NT_PATH",
     "LOCAL_LOOPBACK_NT_PATH", "localLoopbackNtPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 4,
     "ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_DOS_PATH",
     "LOCAL_LOOPBACK_DOS_PATH", "localLoopbackDosPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 5,
     "ESP_FILE_OBJECT_PROPERTY_ID_EXTENSION", "EXTENSION", "extension", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 6,
     "ESP_FILE_OBJECT_PROPERTY_ID_FINAL_COMPONENT", "FINAL_COMPONENT",
     "finalComponent", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 7,
     "ESP_FILE_OBJECT_PROPERTY_ID_RELATIVE_PATH", "RELATIVE_PATH",
     "relativePath", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 8,
     "ESP_FILE_OBJECT_PROPERTY_ID_FILE_NAME", "FILE_NAME", "fileName", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 9,
     "ESP_FILE_OBJECT_PROPERTY_ID_OPENED_NT_NAME", "OPENED_NT_NAME",
     "openedNtName", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 10,
     "ESP_FILE_OBJECT_PROPERTY_ID_OPENED_DOS_NAME", "OPENED_DOS_NAME",
     "openedDosName", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 11,
     "ESP_FILE_OBJECT_PROPERTY_ID_IS_TRANSACTED", "IS_TRANSACTED",
     "isTransacted", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 12,
     "ESP_FILE_OBJECT_PROPERTY_ID_READ_ACCESS", "READ_ACCESS", "readAccess", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 13,
     "ESP_FILE_OBJECT_PROPERTY_ID_WRITE_ACCESS", "WRITE_ACCESS", "writeAccess",
     2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 14,
     "ESP_FILE_OBJECT_PROPERTY_ID_DELETE_ACCESS", "DELETE_ACCESS",
     "deleteAccess", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 15,
     "ESP_FILE_OBJECT_PROPERTY_ID_SHARED_READ_ACCESS", "SHARED_READ_ACCESS",
     "sharedReadAccess", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 16,
     "ESP_FILE_OBJECT_PROPERTY_ID_SHARED_WRITE_ACCESS", "SHARED_WRITE_ACCESS",
     "sharedWriteAccess", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 17,
     "ESP_FILE_OBJECT_PROPERTY_ID_SHARED_DELETE_ACCESS", "SHARED_DELETE_ACCESS",
     "sharedDeleteAccess", 2, EspComparisonType::Bool, true, true, false,
     false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 18,
     "ESP_FILE_OBJECT_PROPERTY_ID_FLAGS", "FLAGS", "flags", 5,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 19,
     "ESP_FILE_OBJECT_PROPERTY_ID_LOCK_OPERATION", "LOCK_OPERATION",
     "lockOperation", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 20,
     "ESP_FILE_OBJECT_PROPERTY_ID_DELETE_PENDING", "DELETE_PENDING",
     "deletePending", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 21,
     "ESP_FILE_OBJECT_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO",
     "IS_ATTACHED_TO_HOST_SILO", "isAttachedToHostSilo", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 22,
     "ESP_FILE_OBJECT_PROPERTY_ID_IS_PAGING_FILE", "IS_PAGING_FILE",
     "isPagingFile", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 23,
     "ESP_FILE_OBJECT_PROPERTY_ID_IS_SYSTEM_PAGING_FILE",
     "IS_SYSTEM_PAGING_FILE", "isSystemPagingFile", 2, EspComparisonType::Bool,
     true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 24,
     "ESP_FILE_OBJECT_PROPERTY_ID_IS_IGNORING_SHARING", "IS_IGNORING_SHARING",
     "isIgnoringSharing", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 25,
     "ESP_FILE_OBJECT_PROPERTY_ID_HAS_USER_WRITABLE_REFERENCES",
     "HAS_USER_WRITABLE_REFERENCES", "hasUserWritableReferences", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 26,
     "ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_SOURCE",
     "WAS_OPENED_AS_COPY_SOURCE", "wasOpenedAsCopySource", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 27,
     "ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_DESTINATION",
     "WAS_OPENED_AS_COPY_DESTINATION", "wasOpenedAsCopyDestination", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorFileObject, kFfiFilterFileObject, 28,
     "ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE", "TARGET_OBJECT_TYPE",
     "targetObjectType", 32, EspComparisonType::Integer, true, true, false,
     false},

    // FileStream (ctor 7, FilterType 8 -> Rust FFI 6): 4 properties
    {kFilterCtorFileStream, kFfiFilterFileStream, 1,
     "ESP_FILE_STREAM_PROPERTY_ID_NAME", "NAME", "name", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorFileStream, kFfiFilterFileStream, 2,
     "ESP_FILE_STREAM_PROPERTY_ID_SIZE", "SIZE", "size", 6,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorFileStream, kFfiFilterFileStream, 3,
     "ESP_FILE_STREAM_PROPERTY_ID_ALLOCATION_SIZE", "ALLOCATION_SIZE",
     "allocationSize", 6, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorFileStream, kFfiFilterFileStream, 4,
     "ESP_FILE_STREAM_PROPERTY_ID_IS_ADS", "IS_ADS", "isAds", 2,
     EspComparisonType::Bool, true, true, false, false},

    // RegistryKey (ctor 8, FFI 11): 4 properties
    {kFilterCtorRegistryKey, kFfiFilterRegistryKey, 1,
     "ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH", "NT_PATH", "ntPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorRegistryKey, kFfiFilterRegistryKey, 2,
     "ESP_REGISTRY_KEY_PROPERTY_ID_DOS_PATH", "DOS_PATH", "dosPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorRegistryKey, kFfiFilterRegistryKey, 3,
     "ESP_REGISTRY_KEY_PROPERTY_ID_IS_SYMLINK", "IS_SYMLINK", "isSymlink", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorRegistryKey, kFfiFilterRegistryKey, 4,
     "ESP_REGISTRY_KEY_PROPERTY_ID_SECURITY_DESCRIPTOR", "SECURITY_DESCRIPTOR",
     "securityDescriptor", 16, EspComparisonType::SecurityDescriptor, true,
     true, false, false},

    // RegistryKeyObject (ctor 9, FFI 12): 2 properties
    {kFilterCtorRegistryKeyObject, kFfiFilterRegistryKeyObject, 1,
     "ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_IS_TRANSACTED", "IS_TRANSACTED",
     "isTransacted", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorRegistryKeyObject, kFfiFilterRegistryKeyObject, 2,
     "ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_OBJECT_ID", "OBJECT_ID", "objectId",
     6, EspComparisonType::Integer, true, true, false, false},

    // Process (ctor 10, FFI 5): 23 properties (1..21 Tier 1-allowed; 22..23 Tier 0-only)
    {kFilterCtorProcess, kFfiFilterProcess, 1,
     "ESP_PROCESS_PROPERTY_ID_COMMAND_LINE", "COMMAND_LINE", "commandLine", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 2,
     "ESP_PROCESS_PROPERTY_ID_CREATE_TIME", "CREATE_TIME", "createTime", 10,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 3,
     "ESP_PROCESS_PROPERTY_ID_IS_SYSTEM_PROCESS", "IS_SYSTEM_PROCESS",
     "isSystemProcess", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 4,
     "ESP_PROCESS_PROPERTY_ID_IS_CRITICAL", "IS_CRITICAL", "isCritical", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 5,
     "ESP_PROCESS_PROPERTY_ID_IS_DEBUGGED", "IS_DEBUGGED", "isDebugged", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 6, "ESP_PROCESS_PROPERTY_ID_PID",
     "PID", "pid", 5, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 7,
     "ESP_PROCESS_PROPERTY_ID_PROTECTION_LEVEL", "PROTECTION_LEVEL",
     "protectionLevel", 3, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 8,
     "ESP_PROCESS_PROPERTY_ID_PROTECTION_TYPE", "PROTECTION_TYPE",
     "protectionType", 3, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 9,
     "ESP_PROCESS_PROPERTY_ID_PROTECTION_SIGNER", "PROTECTION_SIGNER",
     "protectionSigner", 3, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 10,
     "ESP_PROCESS_PROPERTY_ID_ARCHITECTURE", "ARCHITECTURE", "architecture", 4,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 11,
     "ESP_PROCESS_PROPERTY_ID_IS_WOW64", "IS_WOW64", "isWow64", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 12,
     "ESP_PROCESS_PROPERTY_ID_SUBSYSTEM_TYPE", "SUBSYSTEM_TYPE",
     "subsystemType", 31, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 13,
     "ESP_PROCESS_PROPERTY_ID_SESSION_ID", "SESSION_ID", "sessionId", 5,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 14,
     "ESP_PROCESS_PROPERTY_ID_SIGNATURE_LEVEL", "SIGNATURE_LEVEL",
     "signatureLevel", 14, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 15,
     "ESP_PROCESS_PROPERTY_ID_SECTION_SIGNATURE_LEVEL",
     "SECTION_SIGNATURE_LEVEL", "sectionSignatureLevel", 14,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 16,
     "ESP_PROCESS_PROPERTY_ID_EXTENDED_INFO_FLAGS", "EXTENDED_INFO_FLAGS",
     "extendedInfoFlags", 5, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 17,
     "ESP_PROCESS_PROPERTY_ID_START_KEY", "START_KEY", "startKey", 6,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 18,
     "ESP_PROCESS_PROPERTY_ID_PACKAGE_FAMILY_NAME", "PACKAGE_FAMILY_NAME",
     "packageFamilyName", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 19,
     "ESP_PROCESS_PROPERTY_ID_EXIT_STATUS", "EXIT_STATUS", "exitStatus", 9,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 20,
     "ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH", "IMAGE_FILE_NT_PATH",
     "imageFileNtPath", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorProcess, kFfiFilterProcess, 21,
     "ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH", "IMAGE_FILE_DOS_PATH",
     "imageFileDosPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorProcess, kFfiFilterProcess, 22,
     "ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT", "IS_WESP_CLIENT", "isWespClient",
     2, EspComparisonType::Bool, true, true, true, false},
    {kFilterCtorProcess, kFfiFilterProcess, 23,
     "ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT_SELF", "IS_WESP_CLIENT_SELF",
     "isWespClientSelf", 2, EspComparisonType::Bool, true, true, true, false},

    // Thread (ctor 11, FFI 4): 11 properties (3=IS_SYSTEM_THREAD, 4=IS_ATTACHED_TO_HOST_SILO symmetric)
    {kFilterCtorThread, kFfiFilterThread, 1, "ESP_THREAD_PROPERTY_ID_TID",
     "TID", "tid", 5, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 2,
     "ESP_THREAD_PROPERTY_ID_CREATE_TIME", "CREATE_TIME", "createTime", 10,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 3,
     "ESP_THREAD_PROPERTY_ID_IS_SYSTEM_THREAD", "IS_SYSTEM_THREAD",
     "isSystemThread", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 4,
     "ESP_THREAD_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO",
     "IS_ATTACHED_TO_HOST_SILO", "isAttachedToHostSilo", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 5,
     "ESP_THREAD_PROPERTY_ID_BASE_PRIORITY", "BASE_PRIORITY", "basePriority", 7,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 6,
     "ESP_THREAD_PROPERTY_ID_START_ADDRESS_BASIC", "START_ADDRESS_BASIC",
     "startAddressBasic", 11, EspComparisonType::MemoryAddressBasic, true, true,
     false, false},
    {kFilterCtorThread, kFfiFilterThread, 7,
     "ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_NT_PATH",
     "START_ADDRESS_MAPPED_FILE_NT_PATH", "startAddressMappedFileNtPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 8,
     "ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_DOS_PATH",
     "START_ADDRESS_MAPPED_FILE_DOS_PATH", "startAddressMappedFileDosPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 9,
     "ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_BASIC",
     "WIN32_START_ADDRESS_BASIC", "win32StartAddressBasic", 11,
     EspComparisonType::MemoryAddressBasic, true, true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 10,
     "ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH",
     "WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH",
     "win32StartAddressMappedFileNtPath", 8, EspComparisonType::String, true,
     true, false, false},
    {kFilterCtorThread, kFfiFilterThread, 11,
     "ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH",
     "WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH",
     "win32StartAddressMappedFileDosPath", 8, EspComparisonType::String, true,
     true, false, false},

    // Token (ctor 12, FFI 18): 12 properties (Token:1 DEFAULT_DACL is query-only, E_NOTIMPL in filter)
    {kFilterCtorToken, kFfiFilterToken, 1,
     "ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL", "DEFAULT_DACL", "defaultDacl", 20,
     EspComparisonType::None, false, true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 2,
     "ESP_TOKEN_PROPERTY_ID_IS_IMPERSONATING", "IS_IMPERSONATING",
     "isImpersonating", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 3,
     "ESP_TOKEN_PROPERTY_ID_IMPERSONATION_LEVEL", "IMPERSONATION_LEVEL",
     "impersonationLevel", 22, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorToken, kFfiFilterToken, 4, "ESP_TOKEN_PROPERTY_ID_GROUPS",
     "GROUPS", "groups", 24, EspComparisonType::TokenGroups, true, true, false,
     false},
    {kFilterCtorToken, kFfiFilterToken, 5, "ESP_TOKEN_PROPERTY_ID_OWNER",
     "OWNER", "owner", 21, EspComparisonType::Sid, true, true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 6,
     "ESP_TOKEN_PROPERTY_ID_PRIMARY_GROUP", "PRIMARY_GROUP", "primaryGroup", 21,
     EspComparisonType::Sid, true, true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 7, "ESP_TOKEN_PROPERTY_ID_PRIVILEGES",
     "PRIVILEGES", "privileges", 23, EspComparisonType::TokenPrivileges, true,
     true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 8, "ESP_TOKEN_PROPERTY_ID_SESSION_ID",
     "SESSION_ID", "sessionId", 5, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorToken, kFfiFilterToken, 9, "ESP_TOKEN_PROPERTY_ID_TOKEN_TYPE",
     "TOKEN_TYPE", "tokenType", 25, EspComparisonType::Integer, true, true,
     false, false},
    {kFilterCtorToken, kFfiFilterToken, 10, "ESP_TOKEN_PROPERTY_ID_USER_SID",
     "USER_SID", "userSid", 21, EspComparisonType::Sid, true, true, false,
     false},
    {kFilterCtorToken, kFfiFilterToken, 11,
     "ESP_TOKEN_PROPERTY_ID_INTEGRITY_LEVEL", "INTEGRITY_LEVEL",
     "integrityLevel", 5, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorToken, kFfiFilterToken, 12,
     "ESP_TOKEN_PROPERTY_ID_ELEVATION_TYPE", "ELEVATION_TYPE", "elevationType",
     26, EspComparisonType::Integer, true, true, false, false},

    // Volume (ctor 13, FFI 9): 16 properties
    {kFilterCtorVolume, kFfiFilterVolume, 1, "ESP_VOLUME_PROPERTY_ID_NT_PATH",
     "NT_PATH", "ntPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorVolume, kFfiFilterVolume, 2, "ESP_VOLUME_PROPERTY_ID_DOS_PATH",
     "DOS_PATH", "dosPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorVolume, kFfiFilterVolume, 3,
     "ESP_VOLUME_PROPERTY_ID_FILESYSTEM_TYPE", "FILESYSTEM_TYPE",
     "filesystemType", 5, EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 4,
     "ESP_VOLUME_PROPERTY_ID_DEVICE_TYPE", "DEVICE_TYPE", "deviceType", 30,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 5,
     "ESP_VOLUME_PROPERTY_ID_SERIAL_NUMBER", "SERIAL_NUMBER", "serialNumber", 5,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 6, "ESP_VOLUME_PROPERTY_ID_GUID",
     "GUID", "guid", 19, EspComparisonType::Binary, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 7, "ESP_VOLUME_PROPERTY_ID_LABEL",
     "LABEL", "label", 8, EspComparisonType::String, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 8,
     "ESP_VOLUME_PROPERTY_ID_IS_SNAPSHOT_VOLUME", "IS_SNAPSHOT_VOLUME",
     "isSnapshotVolume", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 9,
     "ESP_VOLUME_PROPERTY_ID_IS_READ_ONLY_VOLUME", "IS_READ_ONLY_VOLUME",
     "isReadOnlyVolume", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 10,
     "ESP_VOLUME_PROPERTY_ID_IS_SYSTEM_VOLUME", "IS_SYSTEM_VOLUME",
     "isSystemVolume", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 11,
     "ESP_VOLUME_PROPERTY_ID_IS_DEV_VOLUME", "IS_DEV_VOLUME", "isDevVolume", 2,
     EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 12,
     "ESP_VOLUME_PROPERTY_ID_IS_TRUSTED_VOLUME", "IS_TRUSTED_VOLUME",
     "isTrustedVolume", 2, EspComparisonType::Bool, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 13,
     "ESP_VOLUME_PROPERTY_ID_DEVICE_CHARACTERISTICS", "DEVICE_CHARACTERISTICS",
     "deviceCharacteristics", 5, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorVolume, kFfiFilterVolume, 14,
     "ESP_VOLUME_PROPERTY_ID_DEVICE_FLAGS", "DEVICE_FLAGS", "deviceFlags", 5,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorVolume, kFfiFilterVolume, 15,
     "ESP_VOLUME_PROPERTY_ID_FILESYSTEM_ATTRIBUTES", "FILESYSTEM_ATTRIBUTES",
     "filesystemAttributes", 5, EspComparisonType::Integer, true, true, false,
     false},
    {kFilterCtorVolume, kFfiFilterVolume, 16,
     "ESP_VOLUME_PROPERTY_ID_FILESYSTEM_NAME", "FILESYSTEM_NAME",
     "filesystemName", 8, EspComparisonType::String, true, true, false, false},

    // Pipe (ctor 14, FFI 16): 2 properties
    {kFilterCtorPipe, kFfiFilterPipe, 1, "ESP_PIPE_PROPERTY_ID_NT_PATH",
     "NT_PATH", "ntPath", 8, EspComparisonType::String, true, true, false,
     false},
    {kFilterCtorPipe, kFfiFilterPipe, 2, "ESP_PIPE_PROPERTY_ID_DOS_PATH",
     "DOS_PATH", "dosPath", 8, EspComparisonType::String, true, true, false,
     false},

    // Mailslot (ctor 15, FFI 17): 2 properties
    {kFilterCtorMailslot, kFfiFilterMailslot, 1,
     "ESP_MAILSLOT_PROPERTY_ID_NT_PATH", "NT_PATH", "ntPath", 8,
     EspComparisonType::String, true, true, false, false},
    {kFilterCtorMailslot, kFfiFilterMailslot, 2,
     "ESP_MAILSLOT_PROPERTY_ID_DOS_PATH", "DOS_PATH", "dosPath", 8,
     EspComparisonType::String, true, true, false, false},

    // KtmTransaction (ctor 16, FFI 15): 3 properties
    {kFilterCtorKtm, kFfiFilterKtmTransaction, 1,
     "ESP_KTM_TRANSACTION_PROPERTY_ID_TRANSACTION_ID", "TRANSACTION_ID",
     "transactionId", 19, EspComparisonType::Binary, true, true, false, false},
    {kFilterCtorKtm, kFfiFilterKtmTransaction, 2,
     "ESP_KTM_TRANSACTION_PROPERTY_ID_STATE", "STATE", "state", 28,
     EspComparisonType::Integer, true, true, false, false},
    {kFilterCtorKtm, kFfiFilterKtmTransaction, 3,
     "ESP_KTM_TRANSACTION_PROPERTY_ID_OUTCOME", "OUTCOME", "outcome", 27,
     EspComparisonType::Integer, true, true, false, false},
}};

[[nodiscard]] constexpr const PropertySchemaEntry* FindPropertySchema(
    std::int32_t ctor, std::uint32_t property_id) noexcept {
  for (const PropertySchemaEntry& entry : kPropertySchemas) {
    if (entry.ctor == ctor && entry.property_id == property_id) {
      return &entry;
    }
  }
  return nullptr;
}

[[nodiscard]] constexpr std::size_t CountFilterableProperties() noexcept {
  std::size_t count = 0;
  for (const PropertySchemaEntry& entry : kPropertySchemas) {
    if (entry.filter_supported) {
      ++count;
    }
  }
  return count;
}

[[nodiscard]] constexpr std::size_t CountTier0OnlyProperties() noexcept {
  std::size_t count = 0;
  for (const PropertySchemaEntry& entry : kPropertySchemas) {
    if (entry.tier0_only) {
      ++count;
    }
  }
  return count;
}

[[nodiscard]] constexpr std::size_t CountTypedPathComparands() noexcept {
  std::size_t count = 0;
  for (const PropertySchemaEntry& entry : kPropertySchemas) {
    if (entry.comparand == EspComparisonType::Path) {
      ++count;
    }
  }
  return count;
}

static_assert(kPropertySchemas.size() == 143,
              "WESP defines exactly 143 standard properties across 16 families");
static_assert(CountFilterableProperties() == 142,
              "142 properties support filtering; only Token:1 returns E_NOTIMPL");
static_assert(CountTier0OnlyProperties() == 2,
              "Only Process:22 and Process:23 are Tier 0-only standard properties");
static_assert(CountTypedPathComparands() == 0,
              "Comparand 14 (PATH) is restricted strictly to FFI 3 EspCreateFilter");
static_assert(FindPropertySchema(kFilterCtorToken, 1) != nullptr &&
                  !FindPropertySchema(kFilterCtorToken, 1)->filter_supported &&
                  FindPropertySchema(kFilterCtorToken, 1)->query_supported,
              "Token:1 DEFAULT_DACL must be query-only");
static_assert(FindPropertySchema(kFilterCtorProcess, 2)->suffix == "CREATE_TIME",
              "Process:2 is CREATE_TIME, never SessionId");
static_assert(FindPropertySchema(kFilterCtorProcess, 13)->suffix == "SESSION_ID",
              "Process:13 is SESSION_ID");
static_assert(FindPropertySchema(kFilterCtorProcess, 20)->suffix ==
                      "IMAGE_FILE_NT_PATH" &&
                  !FindPropertySchema(kFilterCtorProcess, 20)->tier0_only,
              "Process:20 IMAGE_FILE_NT_PATH is Tier 1-allowed");
static_assert(FindPropertySchema(kFilterCtorThread, 3)->suffix ==
                  "IS_SYSTEM_THREAD",
              "Thread:3 is IS_SYSTEM_THREAD");
static_assert(FindPropertySchema(kFilterCtorThread, 4)->suffix ==
                  "IS_ATTACHED_TO_HOST_SILO",
              "Thread:4 is IS_ATTACHED_TO_HOST_SILO");

[[nodiscard]] constexpr char ToLowerAsciiChar(char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
}

[[nodiscard]] constexpr bool EqualsAsciiCaseInsensitive(
    std::string_view lhs, std::string_view rhs) noexcept {
  if (lhs.size() != rhs.size()) {
    return false;
  }
  for (std::size_t i = 0; i < lhs.size(); ++i) {
    if (ToLowerAsciiChar(lhs[i]) != ToLowerAsciiChar(rhs[i])) {
      return false;
    }
  }
  return true;
}

// Normalizes snake_case, kebab-case, and camelCase identifiers for symbolic
// lookup (comparing alphanumeric characters case-insensitively).
[[nodiscard]] constexpr bool EqualsIdentifierNormalized(
    std::string_view lhs, std::string_view rhs) noexcept {
  std::size_t i = 0;
  std::size_t j = 0;
  while (true) {
    while (i < lhs.size() && (lhs[i] == '_' || lhs[i] == '-')) {
      ++i;
    }
    while (j < rhs.size() && (rhs[j] == '_' || rhs[j] == '-')) {
      ++j;
    }
    if (i == lhs.size() || j == rhs.size()) {
      return i == lhs.size() && j == rhs.size();
    }
    if (ToLowerAsciiChar(lhs[i]) != ToLowerAsciiChar(rhs[j])) {
      return false;
    }
    ++i;
    ++j;
  }
}

[[nodiscard]] constexpr std::optional<std::uint32_t> ResolvePropertyByName(
    std::int32_t ctor, std::string_view name) noexcept {
  if (name.empty()) {
    return std::nullopt;
  }
  for (const PropertySchemaEntry& entry : kPropertySchemas) {
    if (entry.ctor != ctor) {
      continue;
    }
    if (EqualsAsciiCaseInsensitive(name, entry.official_name) ||
        EqualsIdentifierNormalized(name, entry.suffix) ||
        EqualsIdentifierNormalized(name, entry.alias)) {
      return entry.property_id;
    }
  }
  if (ctor == kFilterCtorProcess &&
      (EqualsIdentifierNormalized(name, "id") ||
       EqualsIdentifierNormalized(name, "processid"))) {
    return 6u;
  }
  if (ctor == kFilterCtorThread &&
      (EqualsIdentifierNormalized(name, "id") ||
       EqualsIdentifierNormalized(name, "threadid"))) {
    return 1u;
  }
  return std::nullopt;
}

[[nodiscard]] constexpr std::optional<std::int32_t>
ResolveFilterConstructorByName(std::string_view name) noexcept {
  if (EqualsIdentifierNormalized(name, "untyped") ||
      EqualsIdentifierNormalized(name, "value") ||
      EqualsIdentifierNormalized(name, "ffi3")) {
    return kFilterCtorUntyped;
  }
  if (EqualsIdentifierNormalized(name, "client")) {
    return kFilterCtorClient;
  }
  if (EqualsIdentifierNormalized(name, "desktop")) {
    return kFilterCtorDesktop;
  }
  if (EqualsIdentifierNormalized(name, "disk")) {
    return kFilterCtorDisk;
  }
  if (EqualsIdentifierNormalized(name, "event")) {
    return kFilterCtorEvent;
  }
  if (EqualsIdentifierNormalized(name, "file")) {
    return kFilterCtorFile;
  }
  if (EqualsIdentifierNormalized(name, "fileobject") ||
      EqualsIdentifierNormalized(name, "fo")) {
    return kFilterCtorFileObject;
  }
  if (EqualsIdentifierNormalized(name, "filestream") ||
      EqualsIdentifierNormalized(name, "stream")) {
    return kFilterCtorFileStream;
  }
  if (EqualsIdentifierNormalized(name, "registrykey") ||
      EqualsIdentifierNormalized(name, "registry")) {
    return kFilterCtorRegistryKey;
  }
  if (EqualsIdentifierNormalized(name, "registrykeyobject") ||
      EqualsIdentifierNormalized(name, "regkeyobject")) {
    return kFilterCtorRegistryKeyObject;
  }
  if (EqualsIdentifierNormalized(name, "process")) {
    return kFilterCtorProcess;
  }
  if (EqualsIdentifierNormalized(name, "thread")) {
    return kFilterCtorThread;
  }
  if (EqualsIdentifierNormalized(name, "token") ||
      EqualsIdentifierNormalized(name, "processtoken") ||
      EqualsIdentifierNormalized(name, "threadtoken")) {
    return kFilterCtorToken;
  }
  if (EqualsIdentifierNormalized(name, "volume")) {
    return kFilterCtorVolume;
  }
  if (EqualsIdentifierNormalized(name, "pipe")) {
    return kFilterCtorPipe;
  }
  if (EqualsIdentifierNormalized(name, "mailslot")) {
    return kFilterCtorMailslot;
  }
  if (EqualsIdentifierNormalized(name, "ktm") ||
      EqualsIdentifierNormalized(name, "ktmtransaction") ||
      EqualsIdentifierNormalized(name, "transaction")) {
    return kFilterCtorKtm;
  }
  return std::nullopt;
}

[[nodiscard]] constexpr std::optional<EspComparisonType>
ResolveComparisonTypeByName(std::string_view name) noexcept {
  if (EqualsIdentifierNormalized(name, "contextkey") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_CONTEXT_KEY")) {
    return EspComparisonType::ContextKey;
  }
  if (EqualsIdentifierNormalized(name, "bool") ||
      EqualsIdentifierNormalized(name, "boolean") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_BOOL")) {
    return EspComparisonType::Bool;
  }
  if (EqualsIdentifierNormalized(name, "integer") ||
      EqualsIdentifierNormalized(name, "numeric") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_INTEGER")) {
    return EspComparisonType::Integer;
  }
  if (EqualsIdentifierNormalized(name, "string") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_STRING")) {
    return EspComparisonType::String;
  }
  if (EqualsIdentifierNormalized(name, "stringlist") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_STRING_LIST")) {
    return EspComparisonType::StringList;
  }
  if (EqualsIdentifierNormalized(name, "binary") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_BINARY")) {
    return EspComparisonType::Binary;
  }
  if (EqualsIdentifierNormalized(name, "ealist") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_EA_LIST")) {
    return EspComparisonType::EaList;
  }
  if (EqualsIdentifierNormalized(name, "ecplist") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_ECP_LIST")) {
    return EspComparisonType::EcpList;
  }
  if (EqualsIdentifierNormalized(name, "byterange") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_BYTE_RANGE")) {
    return EspComparisonType::ByteRange;
  }
  if (EqualsIdentifierNormalized(name, "regdata") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_REG_DATA")) {
    return EspComparisonType::RegData;
  }
  if (EqualsIdentifierNormalized(name, "sid") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_SID")) {
    return EspComparisonType::Sid;
  }
  if (EqualsIdentifierNormalized(name, "tokengroups") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_TOKEN_GROUPS")) {
    return EspComparisonType::TokenGroups;
  }
  if (EqualsIdentifierNormalized(name, "tokenprivileges") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_TOKEN_PRIVILEGES")) {
    return EspComparisonType::TokenPrivileges;
  }
  if (EqualsIdentifierNormalized(name, "path") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_PATH")) {
    return EspComparisonType::Path;
  }
  if (EqualsIdentifierNormalized(name, "networkipaddress") ||
      EqualsIdentifierNormalized(name, "ipaddress") ||
      EqualsIdentifierNormalized(name, "ip") ||
      EqualsAsciiCaseInsensitive(name,
                                 "ESP_COMPARISON_TYPE_NETWORK_IP_ADDRESS")) {
    return EspComparisonType::NetworkIpAddress;
  }
  if (EqualsIdentifierNormalized(name, "networkport") ||
      EqualsIdentifierNormalized(name, "port") ||
      EqualsAsciiCaseInsensitive(name, "ESP_COMPARISON_TYPE_NETWORK_PORT")) {
    return EspComparisonType::NetworkPort;
  }
  if (EqualsIdentifierNormalized(name, "memoryaddressbasic") ||
      EqualsIdentifierNormalized(name, "mbi") ||
      EqualsAsciiCaseInsensitive(name,
                                 "ESP_COMPARISON_TYPE_MEMORY_ADDRESS_BASIC")) {
    return EspComparisonType::MemoryAddressBasic;
  }
  if (EqualsIdentifierNormalized(name, "securitydescriptor") ||
      EqualsIdentifierNormalized(name, "sd") ||
      EqualsAsciiCaseInsensitive(name,
                                 "ESP_COMPARISON_TYPE_SECURITY_DESCRIPTOR")) {
    return EspComparisonType::SecurityDescriptor;
  }
  return std::nullopt;
}

}  // namespace esptool::esp
