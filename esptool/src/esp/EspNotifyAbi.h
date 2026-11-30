#pragma once

#include <cstddef>
#include <cstdint>

#include "esp/EspCore.h"
#include "esp/EspRefAbi.h"

namespace esptool::esp {

// Retained for PropertyQueryStore default process query count check.
constexpr std::uint32_t kProcessQueryCountRequired = 3;

// Official ESP_EVENT_NOTIFICATION_FLAGS (wesp-event-notifications.md).
constexpr std::uint32_t kNotificationFlagsNone = 0x00000000u;
constexpr std::uint32_t kNotificationFlagDisconnected = 0x00000001u;

// Official ESP_EVENT_OBJECT_TYPE (1..14; wesp-event-object-references.md).
enum class EspEventObjectType : std::uint32_t {
  None = 0,
  Thread = 1,
  Process = 2,
  File = 3,
  FileObject = 4,
  FileStream = 5,
  Volume = 6,
  Disk = 7,
  RegistryKey = 8,
  RegistryKeyObject = 9,
  Desktop = 10,
  KtmTransaction = 11,
  Pipe = 12,
  Mailslot = 13,
  Token = 14,
};

// Official ESP_VARIANT_TYPE (0..32; wesp-property-queries.md).
enum class EspVariantType : std::uint32_t {
  Error = 0,
  ContextKeyInfo = 1,
  Bool = 2,  // 4-byte BOOL at +8..+11 (NOT 1-byte!)
  Uint8 = 3,
  Uint16 = 4,
  Uint32 = 5,
  Uint64 = 6,
  Int32 = 7,
  UnicodeString = 8,
  NtStatus = 9,
  FileTime = 10,
  MemoryAddressBasic = 11,
  FileId128 = 12,
  Usn = 13,
  SigningLevel = 14,  // 1-byte SE_SIGNING_LEVEL at +8
  EaList = 15,
  SecurityDescriptor = 16,
  Buffer = 17,
  StringList = 18,
  Guid = 19,
  Acl = 20,
  Sid = 21,
  ImpersonationLevel = 22,
  TokenPrivileges = 23,
  TokenGroups = 24,
  TokenType = 25,
  TokenElevationType = 26,
  TransactionOutcome = 27,
  TransactionState = 28,
  StorageBusType = 29,
  DeviceType = 30,
  SubsystemInformationType = 31,
  FoTargetObjectType = 32,
};

// Official ESP_PROPERTY (16 bytes, 8-byte aligned).
struct alignas(8) EspPropertyRaw {
  std::uint32_t property_id = 0;
  std::uint32_t type = 0;  // EspVariantType (0..32)
  std::uint64_t raw_value = 0;
};
static_assert(sizeof(EspPropertyRaw) == 16, "ESP_PROPERTY must be 16 bytes");
static_assert(alignof(EspPropertyRaw) == 8, "ESP_PROPERTY align 8");
static_assert(offsetof(EspPropertyRaw, property_id) == 0);
static_assert(offsetof(EspPropertyRaw, type) == 4);
static_assert(offsetof(EspPropertyRaw, raw_value) == 8);

// Official ESP_PROPERTY_QUERY (16 bytes, 8-byte aligned).
struct alignas(8) EspPropertyQueryRaw {
  std::uint32_t properties_count = 0;
  std::uint32_t reserved = 0;
  const EspPropertyRaw* properties = nullptr;
};
static_assert(sizeof(EspPropertyQueryRaw) == 16,
              "ESP_PROPERTY_QUERY must be 16 bytes");
static_assert(offsetof(EspPropertyQueryRaw, properties_count) == 0);
static_assert(offsetof(EspPropertyQueryRaw, properties) == 8);

// Official ESP_EVENT_OBJECT_INFO (24 bytes, 8-byte aligned).
struct alignas(8) EspEventObjectInfoRaw {
  void* object = nullptr;  // ESP_EVENT_OBJECT view
  EspPropertyQueryRaw property_query{};
};
static_assert(sizeof(EspEventObjectInfoRaw) == 24,
              "ESP_EVENT_OBJECT_INFO must be 24 bytes");
static_assert(offsetof(EspEventObjectInfoRaw, object) == 0);
static_assert(offsetof(EspEventObjectInfoRaw, property_query) == 8);

// 14 Official ESP_<OBJECT>_INFO structs.
struct alignas(8) EspTokenInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspTokenInfoRaw) == 24);

struct alignas(8) EspDiskInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspDiskInfoRaw) == 24);

struct alignas(8) EspRegistryKeyInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspRegistryKeyInfoRaw) == 24);

struct alignas(8) EspDesktopInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspDesktopInfoRaw) == 24);

struct alignas(8) EspKtmTransactionInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspKtmTransactionInfoRaw) == 24);

struct alignas(8) EspPipeInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspPipeInfoRaw) == 24);

struct alignas(8) EspMailslotInfoRaw {
  EspEventObjectInfoRaw object_info{};
};
static_assert(sizeof(EspMailslotInfoRaw) == 24);

struct alignas(8) EspVolumeInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspDiskInfoRaw* disk_info = nullptr;
};
static_assert(sizeof(EspVolumeInfoRaw) == 32);
static_assert(offsetof(EspVolumeInfoRaw, disk_info) == 24);

struct alignas(8) EspFileInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspVolumeInfoRaw* volume_info = nullptr;
};
static_assert(sizeof(EspFileInfoRaw) == 32);
static_assert(offsetof(EspFileInfoRaw, volume_info) == 24);

struct alignas(8) EspFileStreamInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspFileInfoRaw* file_info = nullptr;
};
static_assert(sizeof(EspFileStreamInfoRaw) == 32);
static_assert(offsetof(EspFileStreamInfoRaw, file_info) == 24);

struct EspProcessInfoRaw;

struct alignas(8) EspThreadInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspTokenInfoRaw* token_info = nullptr;
  const EspProcessInfoRaw* owning_process_info = nullptr;
};
static_assert(sizeof(EspThreadInfoRaw) == 40);
static_assert(offsetof(EspThreadInfoRaw, token_info) == 24);
static_assert(offsetof(EspThreadInfoRaw, owning_process_info) == 32);

struct alignas(8) EspProcessInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspTokenInfoRaw* token_info = nullptr;
  const EspFileStreamInfoRaw* image_file_info = nullptr;
  const EspProcessInfoRaw* parent_process_info = nullptr;
};
static_assert(sizeof(EspProcessInfoRaw) == 48);
static_assert(offsetof(EspProcessInfoRaw, token_info) == 24);
static_assert(offsetof(EspProcessInfoRaw, image_file_info) == 32);
static_assert(offsetof(EspProcessInfoRaw, parent_process_info) == 40);

struct alignas(8) EspRegistryKeyObjectInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspRegistryKeyInfoRaw* registry_key_info = nullptr;
  const EspKtmTransactionInfoRaw* transaction_info = nullptr;
};
static_assert(sizeof(EspRegistryKeyObjectInfoRaw) == 40);
static_assert(offsetof(EspRegistryKeyObjectInfoRaw, registry_key_info) == 24);
static_assert(offsetof(EspRegistryKeyObjectInfoRaw, transaction_info) == 32);

// ESP_FO_TARGET_OBJECT_TYPE: 0=NONE, 1=FILE_STREAM, 2=VOLUME, 3=PIPE, 4=MAILSLOT.
struct alignas(8) EspFileObjectInfoRaw {
  EspEventObjectInfoRaw object_info{};
  const EspKtmTransactionInfoRaw* transaction_info = nullptr;
  std::uint32_t target_object_type = 0;
  std::uint32_t reserved = 0;
  const void* target_object_info = nullptr;
};
static_assert(sizeof(EspFileObjectInfoRaw) == 48);
static_assert(offsetof(EspFileObjectInfoRaw, transaction_info) == 24);
static_assert(offsetof(EspFileObjectInfoRaw, target_object_type) == 32);
static_assert(offsetof(EspFileObjectInfoRaw, target_object_info) == 40);

// Official ESP_EVENT_NOTIFICATION_DATA_V1 (168 bytes, 8-byte aligned).
struct alignas(8) EspNotificationDataV1Raw {
  std::uint64_t event_id = 0;
  Guid rule_id{};
  std::uint32_t rule_action = 0;
  std::uint32_t notification_flags = 0;
  EspThreadInfoRaw current_thread{};
  EspProcessInfoRaw current_process{};
  std::uint32_t event_type = 0;
  std::uint32_t reserved = 0;
  EspPropertyQueryRaw client_query{};
  EspPropertyQueryRaw event_query{};
  const void* event_parameters = nullptr;
};
static_assert(sizeof(EspNotificationDataV1Raw) == 168,
              "ESP_EVENT_NOTIFICATION_DATA_V1 must be 168 bytes");
static_assert(offsetof(EspNotificationDataV1Raw, event_id) == 0);
static_assert(offsetof(EspNotificationDataV1Raw, rule_id) == 8);
static_assert(offsetof(EspNotificationDataV1Raw, rule_action) == 24);
static_assert(offsetof(EspNotificationDataV1Raw, notification_flags) == 28);
static_assert(offsetof(EspNotificationDataV1Raw, current_thread) == 32);
static_assert(offsetof(EspNotificationDataV1Raw, current_process) == 72);
static_assert(offsetof(EspNotificationDataV1Raw, event_type) == 120);
static_assert(offsetof(EspNotificationDataV1Raw, client_query) == 128);
static_assert(offsetof(EspNotificationDataV1Raw, event_query) == 144);
static_assert(offsetof(EspNotificationDataV1Raw, event_parameters) == 160);

// Official ESP_EVENT_NOTIFICATION (32 bytes, 8-byte aligned).
struct alignas(8) EspEventNotificationRaw {
  Guid event_queue_id{};
  std::uint32_t version = 0;
  std::uint32_t reserved = 0;
  const EspNotificationDataV1Raw* notification_data = nullptr;
};
static_assert(sizeof(EspEventNotificationRaw) == 32,
              "ESP_EVENT_NOTIFICATION must be 32 bytes");
static_assert(offsetof(EspEventNotificationRaw, event_queue_id) == 0);
static_assert(offsetof(EspEventNotificationRaw, version) == 16);
static_assert(offsetof(EspEventNotificationRaw, notification_data) == 24);

// Shared parameter value structures.

// ESP_PATH (24 bytes: +0 Format [0=NONE, 1=DOS, 2=NT], +8 ESP_UNICODE_STRING).
struct alignas(8) EspPathValueRaw {
  std::uint32_t format = 0;
  std::uint32_t reserved = 0;
  EspUnicodeStringRaw path{};
};
static_assert(sizeof(EspPathValueRaw) == 24, "ESP_PATH must be 24 bytes");
static_assert(offsetof(EspPathValueRaw, format) == 0);
static_assert(offsetof(EspPathValueRaw, path) == 8);

// ESP_BYTE_RANGE (16 bytes).
struct alignas(8) EspByteRangeRaw {
  std::uint64_t offset = 0;
  std::uint64_t length = 0;
};
static_assert(sizeof(EspByteRangeRaw) == 16, "ESP_BYTE_RANGE must be 16 bytes");

// ESP_EA_DESCRIPTOR (32 bytes).
struct alignas(8) EspEaDescriptorRaw {
  std::uint8_t flags = 0;
  std::uint8_t reserved0[7] = {};
  const char* ea_name = nullptr;
  std::uint32_t ea_value_size = 0;
  std::uint32_t reserved1 = 0;
  const void* ea_value = nullptr;
};
static_assert(sizeof(EspEaDescriptorRaw) == 32,
              "ESP_EA_DESCRIPTOR must be 32 bytes");
static_assert(offsetof(EspEaDescriptorRaw, flags) == 0);
static_assert(offsetof(EspEaDescriptorRaw, ea_name) == 8);
static_assert(offsetof(EspEaDescriptorRaw, ea_value_size) == 16);
static_assert(offsetof(EspEaDescriptorRaw, ea_value) == 24);

// ESP_EA_LIST (16 bytes).
struct alignas(8) EspEaListRaw {
  std::uint32_t descriptors_count = 0;
  std::uint32_t reserved = 0;
  const EspEaDescriptorRaw* descriptors = nullptr;
};
static_assert(sizeof(EspEaListRaw) == 16, "ESP_EA_LIST must be 16 bytes");
static_assert(offsetof(EspEaListRaw, descriptors_count) == 0);
static_assert(offsetof(EspEaListRaw, descriptors) == 8);

// ESP_ECP_DESCRIPTOR (32 bytes).
struct alignas(8) EspEcpDescriptorRaw {
  Guid ecp{};
  std::uint32_t is_from_user_mode = 0;
  std::uint32_t ecp_context_size = 0;
  const void* ecp_context = nullptr;
};
static_assert(sizeof(EspEcpDescriptorRaw) == 32,
              "ESP_ECP_DESCRIPTOR must be 32 bytes");
static_assert(offsetof(EspEcpDescriptorRaw, ecp) == 0);
static_assert(offsetof(EspEcpDescriptorRaw, is_from_user_mode) == 16);
static_assert(offsetof(EspEcpDescriptorRaw, ecp_context_size) == 20);
static_assert(offsetof(EspEcpDescriptorRaw, ecp_context) == 24);

// ESP_ECP_LIST (16 bytes).
struct alignas(8) EspEcpListRaw {
  std::uint32_t descriptors_count = 0;
  std::uint32_t reserved = 0;
  const EspEcpDescriptorRaw* descriptors = nullptr;
};
static_assert(sizeof(EspEcpListRaw) == 16, "ESP_ECP_LIST must be 16 bytes");

// ESP_IP_ADDRESS inside ESP_REMOTE_CLIENT (20 bytes, 4-byte aligned).
struct alignas(4) EspRemoteIpAddressRaw {
  std::uint32_t address_family = 0;
  std::uint8_t address[16] = {};
};
static_assert(sizeof(EspRemoteIpAddressRaw) == 20,
              "ESP_IP_ADDRESS must be 20 bytes");

// ESP_REMOTE_CLIENT (56 bytes).
struct alignas(8) EspRemoteClientRaw {
  std::uint32_t is_present = 0;
  std::uint32_t reserved0 = 0;
  EspUnicodeStringRaw share_name{};
  const void* user_sid = nullptr;
  EspRemoteIpAddressRaw ip_address{};
  std::uint16_t port = 0;
  std::uint16_t reserved1 = 0;
};
static_assert(sizeof(EspRemoteClientRaw) == 56,
              "ESP_REMOTE_CLIENT must be 56 bytes");
static_assert(offsetof(EspRemoteClientRaw, is_present) == 0);
static_assert(offsetof(EspRemoteClientRaw, share_name) == 8);
static_assert(offsetof(EspRemoteClientRaw, user_sid) == 24);
static_assert(offsetof(EspRemoteClientRaw, ip_address) == 32);
static_assert(offsetof(EspRemoteClientRaw, port) == 52);

// ESP_ACCESS_STATE (32 bytes).
struct alignas(8) EspAccessStateRaw {
  std::uint32_t flags = 0;
  std::uint32_t remaining_desired_access = 0;
  std::uint32_t previously_granted_access = 0;
  std::uint32_t original_granted_access = 0;
  const void* security_descriptor = nullptr;
  const EspTokenInfoRaw* subject_token_info = nullptr;
};
static_assert(sizeof(EspAccessStateRaw) == 32,
              "ESP_ACCESS_STATE must be 32 bytes");
static_assert(offsetof(EspAccessStateRaw, security_descriptor) == 16);
static_assert(offsetof(EspAccessStateRaw, subject_token_info) == 24);

// ESP_REG_VALUE_QUERY (16 bytes).
struct alignas(8) EspRegValueQueryRaw {
  std::uint32_t data_type = 0;
  std::uint32_t data_size = 0;
  const void* data = nullptr;
};
static_assert(sizeof(EspRegValueQueryRaw) == 16,
              "ESP_REG_VALUE_QUERY must be 16 bytes");

// ESP_MEMORY_ADDRESS_BASIC (48 bytes).
struct alignas(8) EspMemoryAddressBasicRaw {
  std::uint64_t base_address = 0;
  std::uint64_t allocation_base = 0;
  std::uint32_t allocation_protect = 0;
  std::uint16_t partition_id = 0;
  std::uint16_t reserved0 = 0;
  std::uint64_t region_size = 0;
  std::uint32_t state = 0;
  std::uint32_t protect = 0;
  std::uint32_t type = 0;
  std::uint32_t reserved1 = 0;
};
static_assert(sizeof(EspMemoryAddressBasicRaw) == 48,
              "ESP_MEMORY_ADDRESS_BASIC must be 48 bytes");
static_assert(offsetof(EspMemoryAddressBasicRaw, region_size) == 24);
static_assert(offsetof(EspMemoryAddressBasicRaw, type) == 40);

// ESP_STRING_LIST (16 bytes).
struct alignas(8) EspStringListRaw {
  std::uint32_t strings_count = 0;
  std::uint32_t reserved = 0;
  const EspUnicodeStringRaw* strings = nullptr;
};
static_assert(sizeof(EspStringListRaw) == 16,
              "ESP_STRING_LIST must be 16 bytes");

// ESP_COLLECTION_ENTRY (16 bytes union).
union alignas(8) EspCollectionEntryRaw {
  std::uint64_t integer = 0;
  EspUnicodeStringRaw string;
  EspBufferRaw binary;
};
static_assert(sizeof(EspCollectionEntryRaw) == 16,
              "ESP_COLLECTION_ENTRY must be 16 bytes");

// ESP_IO_OPERATION (48 bytes).
struct alignas(8) EspIoOperationRaw {
  std::uint32_t io_flags = 0;
  std::uint32_t reserved0 = 0;
  const EspThreadInfoRaw* requestor_thread = nullptr;
  const EspProcessInfoRaw* requestor_process = nullptr;
  const EspFileObjectInfoRaw* target_file_object = nullptr;
  std::uint32_t irp_flags = 0;
  std::uint8_t operation_flags = 0;
  std::uint8_t reserved1[3] = {};
  std::uint32_t requestor_mode_is_kernel_mode = 0;
  std::uint32_t io_priority_hint = 0;
};
static_assert(sizeof(EspIoOperationRaw) == 48,
              "ESP_IO_OPERATION must be 48 bytes");
static_assert(offsetof(EspIoOperationRaw, requestor_thread) == 8);
static_assert(offsetof(EspIoOperationRaw, requestor_process) == 16);
static_assert(offsetof(EspIoOperationRaw, target_file_object) == 24);
static_assert(offsetof(EspIoOperationRaw, irp_flags) == 32);
static_assert(offsetof(EspIoOperationRaw, operation_flags) == 36);
static_assert(offsetof(EspIoOperationRaw, requestor_mode_is_kernel_mode) == 40);
static_assert(offsetof(EspIoOperationRaw, io_priority_hint) == 44);

// ============================================================================
// All 46 Official ESP_<EVENT>_PARAMETERS structures (24B .. 184B)
// ============================================================================

// Event 1: ESP_THREAD_CREATE_PARAMETERS (48B)
struct alignas(8) EspThreadCreateParametersRaw {
  EspThreadInfoRaw thread{};
  std::uint32_t flags = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspThreadCreateParametersRaw) == 48);

// Event 2: ESP_THREAD_START_PARAMETERS (40B)
struct alignas(8) EspThreadStartParametersRaw {
  EspThreadInfoRaw thread{};
};
static_assert(sizeof(EspThreadStartParametersRaw) == 40);

// Event 3: ESP_THREAD_TERMINATE_PARAMETERS (40B)
struct alignas(8) EspThreadTerminateParametersRaw {
  EspThreadInfoRaw thread{};
};
static_assert(sizeof(EspThreadTerminateParametersRaw) == 40);

// Event 1000: ESP_PROCESS_CREATE_PARAMETERS (152B)
struct alignas(8) EspProcessCreateParametersRaw {
  EspProcessInfoRaw process{};
  EspFileObjectInfoRaw file_object{};
  EspUnicodeStringRaw original_command_line{};
  EspThreadInfoRaw creating_thread{};
};
static_assert(sizeof(EspProcessCreateParametersRaw) == 152);
static_assert(offsetof(EspProcessCreateParametersRaw, file_object) == 48);
static_assert(offsetof(EspProcessCreateParametersRaw, original_command_line) ==
              96);
static_assert(offsetof(EspProcessCreateParametersRaw, creating_thread) == 112);

// Event 1001: ESP_PROCESS_TERMINATE_PARAMETERS (48B)
struct alignas(8) EspProcessTerminateParametersRaw {
  EspProcessInfoRaw process{};
};
static_assert(sizeof(EspProcessTerminateParametersRaw) == 48);

// Event 1002: ESP_PROCESS_LOAD_IMAGE_PARAMETERS (152B)
struct alignas(8) EspProcessLoadImageParametersRaw {
  EspProcessInfoRaw process{};
  EspFileObjectInfoRaw image_file{};
  std::uint64_t image_base = 0;
  const EspMemoryAddressBasicRaw* image_base_basic = nullptr;
  EspPathValueRaw image_base_mapped_file_path{};
  std::uint64_t image_size = 0;
  std::uint32_t properties = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspProcessLoadImageParametersRaw) == 152);
static_assert(offsetof(EspProcessLoadImageParametersRaw, image_file) == 48);
static_assert(offsetof(EspProcessLoadImageParametersRaw, image_base) == 96);
static_assert(offsetof(EspProcessLoadImageParametersRaw, image_base_basic) ==
              104);
static_assert(offsetof(EspProcessLoadImageParametersRaw,
                       image_base_mapped_file_path) == 112);
static_assert(offsetof(EspProcessLoadImageParametersRaw, image_size) == 136);
static_assert(offsetof(EspProcessLoadImageParametersRaw, properties) == 144);

// Event 2000: ESP_FO_CREATE_PARAMETERS (184B)
struct alignas(8) EspFoCreateParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t desired_access = 0;
  std::uint32_t create_options = 0;
  std::uint32_t create_disposition = 0;
  std::uint16_t file_attributes = 0;
  std::uint16_t share_access = 0;
  std::uint64_t allocation_size = 0;
  EspEcpListRaw ecp_list{};
  EspRemoteClientRaw remote_client{};
  EspAccessStateRaw access_state{};
  std::uint32_t create_outcome_is_present = 0;
  std::uint32_t create_outcome = 0;
};
static_assert(sizeof(EspFoCreateParametersRaw) == 184);
static_assert(offsetof(EspFoCreateParametersRaw, desired_access) == 48);
static_assert(offsetof(EspFoCreateParametersRaw, allocation_size) == 64);
static_assert(offsetof(EspFoCreateParametersRaw, ecp_list) == 72);
static_assert(offsetof(EspFoCreateParametersRaw, remote_client) == 88);
static_assert(offsetof(EspFoCreateParametersRaw, access_state) == 144);
static_assert(offsetof(EspFoCreateParametersRaw, create_outcome_is_present) ==
              176);

// Event 2001: ESP_FO_OPEN_PARAMETERS (168B)
struct alignas(8) EspFoOpenParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t desired_access = 0;
  std::uint32_t create_options = 0;
  std::uint32_t create_disposition = 0;
  std::uint16_t file_attributes = 0;
  std::uint16_t share_access = 0;
  EspEcpListRaw ecp_list{};
  EspRemoteClientRaw remote_client{};
  EspAccessStateRaw access_state{};
};
static_assert(sizeof(EspFoOpenParametersRaw) == 168);
static_assert(offsetof(EspFoOpenParametersRaw, ecp_list) == 64);
static_assert(offsetof(EspFoOpenParametersRaw, remote_client) == 80);
static_assert(offsetof(EspFoOpenParametersRaw, access_state) == 136);

// Event 2002: ESP_FO_READ_PARAMETERS (64B)
struct alignas(8) EspFoReadParametersRaw {
  EspIoOperationRaw operation{};
  EspByteRangeRaw read_range{};
};
static_assert(sizeof(EspFoReadParametersRaw) == 64);

// Event 2003: ESP_FO_WRITE_PARAMETERS (80B)
struct alignas(8) EspFoWriteParametersRaw {
  EspIoOperationRaw operation{};
  EspByteRangeRaw write_range{};
  std::uint32_t write_buffer_size = 0;
  std::uint32_t reserved = 0;
  const void* write_buffer = nullptr;
};
static_assert(sizeof(EspFoWriteParametersRaw) == 80);
static_assert(offsetof(EspFoWriteParametersRaw, write_buffer) == 72);

// Event 2004: ESP_FO_CLEANUP_PARAMETERS (48B)
struct alignas(8) EspFoCleanupParametersRaw {
  EspIoOperationRaw operation{};
};
static_assert(sizeof(EspFoCleanupParametersRaw) == 48);

// Event 3000: ESP_FS_CREATE_FILE_SECTION_PARAMETERS (64B)
struct alignas(8) EspFsCreateFileSectionParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t page_protection = 0;
  std::uint32_t flags = 0;
  std::uint32_t desired_read_alignment = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspFsCreateFileSectionParametersRaw) == 64);

// Event 3001: ESP_FS_QUERY_FILE_INFORMATION_PARAMETERS (56B)
struct alignas(8) EspFsQueryFileInformationParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t information_class = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspFsQueryFileInformationParametersRaw) == 56);

// Event 3002: ESP_FS_SET_FILE_INFORMATION_PARAMETERS (128B)
struct alignas(8) EspFsSetFileInformationParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t information_class = 0;
  std::uint32_t reserved0 = 0;
  EspFileObjectInfoRaw parent_of_target{};
  std::uint32_t replace_if_exists = 0;
  std::uint32_t advance_only = 0;
  std::uint32_t information_buffer_size = 0;
  std::uint32_t reserved1 = 0;
  const void* information_buffer = nullptr;
};
static_assert(sizeof(EspFsSetFileInformationParametersRaw) == 128);
static_assert(offsetof(EspFsSetFileInformationParametersRaw, parent_of_target) ==
              56);
static_assert(offsetof(EspFsSetFileInformationParametersRaw,
                       information_buffer) == 120);

// Event 3003: ESP_FS_SET_FILE_SECURITY_PARAMETERS (64B)
struct alignas(8) EspFsSetFileSecurityParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t security_information = 0;
  std::uint32_t reserved = 0;
  const void* security_descriptor = nullptr;
};
static_assert(sizeof(EspFsSetFileSecurityParametersRaw) == 64);

// Event 3004: ESP_FS_QUERY_DIRECTORY_INFORMATION_PARAMETERS (72B)
struct alignas(8) EspFsQueryDirectoryInformationParametersRaw {
  EspIoOperationRaw operation{};
  EspUnicodeStringRaw file_name_match{};
  std::uint32_t information_class = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspFsQueryDirectoryInformationParametersRaw) == 72);

// Event 3005: ESP_FS_FSCTL_FILE_PARAMETERS (64B)
struct alignas(8) EspFsFsctlFileParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t control_code = 0;
  std::uint32_t input_buffer_size = 0;
  const void* input_buffer = nullptr;
};
static_assert(sizeof(EspFsFsctlFileParametersRaw) == 64);

// Event 3006: ESP_FS_SET_EA_PARAMETERS (64B)
struct alignas(8) EspFsSetEaParametersRaw {
  EspIoOperationRaw operation{};
  EspEaListRaw extended_attributes{};
};
static_assert(sizeof(EspFsSetEaParametersRaw) == 64);

// Event 3007: ESP_FS_QUERY_OPEN_FILE_PARAMETERS (56B)
struct alignas(8) EspFsQueryOpenFileParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t information_class = 0;
  std::uint32_t is_bind_link = 0;
};
static_assert(sizeof(EspFsQueryOpenFileParametersRaw) == 56);

// Event 3008: ESP_FS_LOCK_FILE_PARAMETERS (128B)
struct alignas(8) EspFsLockFileParametersRaw {
  EspIoOperationRaw operation{};
  EspByteRangeRaw lock_range{};
  std::uint32_t key = 0;
  std::uint32_t reserved = 0;
  EspProcessInfoRaw process{};
  std::uint32_t fail_immediately = 0;
  std::uint32_t exclusive_lock = 0;
};
static_assert(sizeof(EspFsLockFileParametersRaw) == 128);
static_assert(offsetof(EspFsLockFileParametersRaw, process) == 72);

// Event 3009: ESP_FS_UNLOCK_FILE_PARAMETERS (128B)
struct alignas(8) EspFsUnlockFileParametersRaw {
  EspIoOperationRaw operation{};
  std::uint32_t unlock_type = 0;
  std::uint32_t reserved0 = 0;
  EspByteRangeRaw lock_range{};
  std::uint32_t key = 0;
  std::uint32_t reserved1 = 0;
  EspProcessInfoRaw process{};
};
static_assert(sizeof(EspFsUnlockFileParametersRaw) == 128);
static_assert(offsetof(EspFsUnlockFileParametersRaw, lock_range) == 56);
static_assert(offsetof(EspFsUnlockFileParametersRaw, process) == 80);

// Event 3010: ESP_KTM_TRANSACTION_COMMIT_PARAMETERS (24B)
struct alignas(8) EspKtmTransactionCommitParametersRaw {
  EspKtmTransactionInfoRaw transaction{};
};
static_assert(sizeof(EspKtmTransactionCommitParametersRaw) == 24);

// Event 3011: ESP_KTM_TRANSACTION_ROLLBACK_PARAMETERS (24B)
struct alignas(8) EspKtmTransactionRollbackParametersRaw {
  EspKtmTransactionInfoRaw transaction{};
};
static_assert(sizeof(EspKtmTransactionRollbackParametersRaw) == 24);

// Event 4000: ESP_VOLUME_MOUNT_PARAMETERS (88B)
struct alignas(8) EspVolumeMountParametersRaw {
  EspIoOperationRaw operation{};
  EspVolumeInfoRaw volume{};
  std::uint32_t device_type = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspVolumeMountParametersRaw) == 88);

// Event 4001: ESP_VOLUME_DISMOUNT_PARAMETERS (32B)
struct alignas(8) EspVolumeDismountParametersRaw {
  EspVolumeInfoRaw volume{};
};
static_assert(sizeof(EspVolumeDismountParametersRaw) == 32);

// Event 4002: ESP_VOLUME_FSCTL_PARAMETERS (96B)
struct alignas(8) EspVolumeFsctlParametersRaw {
  EspIoOperationRaw operation{};
  EspVolumeInfoRaw volume{};
  std::uint32_t control_code = 0;
  std::uint32_t input_buffer_size = 0;
  const void* input_buffer = nullptr;
};
static_assert(sizeof(EspVolumeFsctlParametersRaw) == 96);

// Event 5000: ESP_PIPE_CREATE_PARAMETERS (128B)
struct alignas(8) EspPipeCreateParametersRaw {
  EspIoOperationRaw operation{};
  EspPipeInfoRaw pipe{};
  std::uint32_t desired_access = 0;
  std::uint32_t create_options = 0;
  std::uint16_t share_access = 0;
  std::uint16_t reserved0 = 0;
  std::uint32_t named_pipe_type = 0;
  std::uint32_t read_mode = 0;
  std::uint32_t reserved1 = 0;
  EspAccessStateRaw access_state{};
};
static_assert(sizeof(EspPipeCreateParametersRaw) == 128);
static_assert(offsetof(EspPipeCreateParametersRaw, access_state) == 96);

// Event 6000: ESP_MAILSLOT_CREATE_PARAMETERS (120B)
struct alignas(8) EspMailslotCreateParametersRaw {
  EspIoOperationRaw operation{};
  EspMailslotInfoRaw mailslot{};
  std::uint32_t desired_access = 0;
  std::uint32_t create_options = 0;
  std::uint16_t share_access = 0;
  std::uint16_t reserved0 = 0;
  std::uint32_t reserved1 = 0;
  EspAccessStateRaw access_state{};
};
static_assert(sizeof(EspMailslotCreateParametersRaw) == 120);
static_assert(offsetof(EspMailslotCreateParametersRaw, access_state) == 88);

// Event 7000: ESP_REG_CREATE_KEY_PARAMETERS (112B)
struct alignas(8) EspRegCreateKeyParametersRaw {
  EspRegistryKeyInfoRaw registry_key{};
  std::uint32_t create_options = 0;
  std::uint32_t reserved = 0;
  EspUnicodeStringRaw key_class{};
  const void* security_descriptor = nullptr;
  std::uint32_t desired_access = 0;
  std::uint32_t granted_access = 0;
  std::uint32_t wow64_flags = 0;
  std::uint32_t attributes = 0;
  EspRegistryKeyObjectInfoRaw result_object{};
};
static_assert(sizeof(EspRegCreateKeyParametersRaw) == 112);
static_assert(offsetof(EspRegCreateKeyParametersRaw, result_object) == 72);

// Event 7001: ESP_REG_OPEN_KEY_PARAMETERS (88B)
struct alignas(8) EspRegOpenKeyParametersRaw {
  EspRegistryKeyInfoRaw registry_key{};
  std::uint32_t options = 0;
  std::uint32_t desired_access = 0;
  std::uint32_t granted_access = 0;
  std::uint32_t wow64_flags = 0;
  std::uint32_t attributes = 0;
  std::uint32_t reserved = 0;
  EspRegistryKeyObjectInfoRaw result_object{};
};
static_assert(sizeof(EspRegOpenKeyParametersRaw) == 88);
static_assert(offsetof(EspRegOpenKeyParametersRaw, result_object) == 48);

// Event 7002: ESP_REG_DELETE_KEY_PARAMETERS (40B)
struct alignas(8) EspRegDeleteKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
};
static_assert(sizeof(EspRegDeleteKeyParametersRaw) == 40);

// Event 7003: ESP_REG_SET_VALUE_KEY_PARAMETERS (88B)
struct alignas(8) EspRegSetValueKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspUnicodeStringRaw value_name{};
  EspRegValueQueryRaw old_data{};
  EspRegValueQueryRaw new_data{};
};
static_assert(sizeof(EspRegSetValueKeyParametersRaw) == 88);
static_assert(offsetof(EspRegSetValueKeyParametersRaw, old_data) == 56);
static_assert(offsetof(EspRegSetValueKeyParametersRaw, new_data) == 72);

// Event 7004: ESP_REG_DELETE_VALUE_KEY_PARAMETERS (72B)
struct alignas(8) EspRegDeleteValueKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspUnicodeStringRaw value_name{};
  EspRegValueQueryRaw data{};
};
static_assert(sizeof(EspRegDeleteValueKeyParametersRaw) == 72);

// Event 7005: ESP_REG_RENAME_KEY_PARAMETERS (56B)
struct alignas(8) EspRegRenameKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspUnicodeStringRaw new_name{};
};
static_assert(sizeof(EspRegRenameKeyParametersRaw) == 56);

// Event 7006: ESP_REG_REPLACE_KEY_PARAMETERS (88B)
struct alignas(8) EspRegReplaceKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspPathValueRaw old_file_path{};
  EspPathValueRaw new_file_path{};
};
static_assert(sizeof(EspRegReplaceKeyParametersRaw) == 88);

// Event 7007: ESP_REG_RESTORE_KEY_PARAMETERS (96B)
struct alignas(8) EspRegRestoreKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspFileObjectInfoRaw file{};
  std::uint32_t flags = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspRegRestoreKeyParametersRaw) == 96);

// Event 7008: ESP_REG_SET_KEY_SECURITY_PARAMETERS (56B)
struct alignas(8) EspRegSetKeySecurityParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  std::uint32_t security_information = 0;
  std::uint32_t reserved = 0;
  const void* security_descriptor = nullptr;
};
static_assert(sizeof(EspRegSetKeySecurityParametersRaw) == 56);

// Event 7009: ESP_REG_QUERY_KEY_PARAMETERS (48B)
struct alignas(8) EspRegQueryKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  std::uint32_t information_class = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspRegQueryKeyParametersRaw) == 48);

// Event 7010: ESP_REG_QUERY_VALUE_KEY_PARAMETERS (64B)
struct alignas(8) EspRegQueryValueKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspUnicodeStringRaw value_name{};
  std::uint32_t information_class = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspRegQueryValueKeyParametersRaw) == 64);

// Event 7011: ESP_REG_SAVE_KEY_PARAMETERS (96B)
struct alignas(8) EspRegSaveKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspFileObjectInfoRaw file{};
  std::uint32_t format = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(EspRegSaveKeyParametersRaw) == 96);

// Event 7012: ESP_REG_LOAD_KEY_PARAMETERS (112B)
struct alignas(8) EspRegLoadKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  EspUnicodeStringRaw root_key_name{};
  EspPathValueRaw source_file_path{};
  std::uint32_t desired_access = 0;
  std::uint32_t reserved = 0;
  EspTokenInfoRaw file_access_token{};
};
static_assert(sizeof(EspRegLoadKeyParametersRaw) == 112);
static_assert(offsetof(EspRegLoadKeyParametersRaw, file_access_token) == 88);

// Event 7013: ESP_REG_ENUM_KEY_PARAMETERS (48B)
struct alignas(8) EspRegEnumKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  std::uint32_t index = 0;
  std::uint32_t information_class = 0;
};
static_assert(sizeof(EspRegEnumKeyParametersRaw) == 48);

// Event 7014: ESP_REG_ENUM_VALUE_KEY_PARAMETERS (48B)
struct alignas(8) EspRegEnumValueKeyParametersRaw {
  EspRegistryKeyObjectInfoRaw registry_key_object{};
  std::uint32_t index = 0;
  std::uint32_t information_class = 0;
};
static_assert(sizeof(EspRegEnumValueKeyParametersRaw) == 48);

// Shared OB target union (48B: 1=Thread [40B], 2=Process [48B], 10=Desktop [24B]).
union alignas(8) EspObTargetObjectUnionRaw {
  EspThreadInfoRaw thread{};
  EspProcessInfoRaw process;
  EspDesktopInfoRaw desktop;
};
static_assert(sizeof(EspObTargetObjectUnionRaw) == 48);

// Event 8000: ESP_OB_CREATE_HANDLE_PARAMETERS (72B)
struct alignas(8) EspObCreateHandleParametersRaw {
  std::uint32_t target_object_type = 0;
  std::uint32_t reserved0 = 0;
  EspObTargetObjectUnionRaw target_object{};
  std::uint32_t kernel_handle = 0;
  std::uint32_t desired_access = 0;
  std::uint32_t original_desired_access = 0;
  std::uint32_t reserved1 = 0;
};
static_assert(sizeof(EspObCreateHandleParametersRaw) == 72);
static_assert(offsetof(EspObCreateHandleParametersRaw, target_object) == 8);
static_assert(offsetof(EspObCreateHandleParametersRaw, kernel_handle) == 56);

// Event 8001: ESP_OB_DUPLICATE_HANDLE_PARAMETERS (168B)
struct alignas(8) EspObDuplicateHandleParametersRaw {
  std::uint32_t target_object_type = 0;
  std::uint32_t reserved0 = 0;
  EspObTargetObjectUnionRaw target_object{};
  EspProcessInfoRaw source_process{};
  EspProcessInfoRaw target_process{};
  std::uint32_t kernel_handle = 0;
  std::uint32_t desired_access = 0;
  std::uint32_t original_desired_access = 0;
  std::uint32_t reserved1 = 0;
};
static_assert(sizeof(EspObDuplicateHandleParametersRaw) == 168);
static_assert(offsetof(EspObDuplicateHandleParametersRaw, source_process) == 56);
static_assert(offsetof(EspObDuplicateHandleParametersRaw, target_process) ==
              104);
static_assert(offsetof(EspObDuplicateHandleParametersRaw, kernel_handle) ==
              152);

// Event 9000: ESP_BOOT_LOAD_DRIVER_PARAMETERS (128B)
struct alignas(8) EspBootLoadDriverParametersRaw {
  std::uint32_t image_flags = 0;
  std::uint32_t reserved0 = 0;
  EspPathValueRaw image_path{};
  EspPathValueRaw registry_path{};
  EspUnicodeStringRaw certificate_publisher{};
  EspUnicodeStringRaw certificate_issuer{};
  std::uint32_t image_hash_size = 0;
  std::uint32_t reserved1 = 0;
  const void* image_hash = nullptr;
  std::uint32_t certificate_thumbprint_size = 0;
  std::uint32_t reserved2 = 0;
  const void* certificate_thumbprint = nullptr;
  std::uint32_t image_hash_algorithm = 0;
  std::uint32_t thumbprint_hash_algorithm = 0;
};
static_assert(sizeof(EspBootLoadDriverParametersRaw) == 128);
static_assert(offsetof(EspBootLoadDriverParametersRaw, image_path) == 8);
static_assert(offsetof(EspBootLoadDriverParametersRaw, registry_path) == 32);
static_assert(offsetof(EspBootLoadDriverParametersRaw, certificate_publisher) ==
              56);
static_assert(offsetof(EspBootLoadDriverParametersRaw, certificate_issuer) ==
              72);
static_assert(offsetof(EspBootLoadDriverParametersRaw, image_hash) == 96);
static_assert(offsetof(EspBootLoadDriverParametersRaw,
                       certificate_thumbprint) == 112);

// Returns exact sizeof(ESP_<EVENT>_PARAMETERS) for any of the 46 active events,
// or 0 for unknown/NONE event IDs.
[[nodiscard]] constexpr std::size_t EventParametersSize(
    std::uint32_t event_type) noexcept {
  switch (event_type) {
    case 1:
      return sizeof(EspThreadCreateParametersRaw);
    case 2:
      return sizeof(EspThreadStartParametersRaw);
    case 3:
      return sizeof(EspThreadTerminateParametersRaw);
    case 1000:
      return sizeof(EspProcessCreateParametersRaw);
    case 1001:
      return sizeof(EspProcessTerminateParametersRaw);
    case 1002:
      return sizeof(EspProcessLoadImageParametersRaw);
    case 2000:
      return sizeof(EspFoCreateParametersRaw);
    case 2001:
      return sizeof(EspFoOpenParametersRaw);
    case 2002:
      return sizeof(EspFoReadParametersRaw);
    case 2003:
      return sizeof(EspFoWriteParametersRaw);
    case 2004:
      return sizeof(EspFoCleanupParametersRaw);
    case 3000:
      return sizeof(EspFsCreateFileSectionParametersRaw);
    case 3001:
      return sizeof(EspFsQueryFileInformationParametersRaw);
    case 3002:
      return sizeof(EspFsSetFileInformationParametersRaw);
    case 3003:
      return sizeof(EspFsSetFileSecurityParametersRaw);
    case 3004:
      return sizeof(EspFsQueryDirectoryInformationParametersRaw);
    case 3005:
      return sizeof(EspFsFsctlFileParametersRaw);
    case 3006:
      return sizeof(EspFsSetEaParametersRaw);
    case 3007:
      return sizeof(EspFsQueryOpenFileParametersRaw);
    case 3008:
      return sizeof(EspFsLockFileParametersRaw);
    case 3009:
      return sizeof(EspFsUnlockFileParametersRaw);
    case 3010:
      return sizeof(EspKtmTransactionCommitParametersRaw);
    case 3011:
      return sizeof(EspKtmTransactionRollbackParametersRaw);
    case 4000:
      return sizeof(EspVolumeMountParametersRaw);
    case 4001:
      return sizeof(EspVolumeDismountParametersRaw);
    case 4002:
      return sizeof(EspVolumeFsctlParametersRaw);
    case 5000:
      return sizeof(EspPipeCreateParametersRaw);
    case 6000:
      return sizeof(EspMailslotCreateParametersRaw);
    case 7000:
      return sizeof(EspRegCreateKeyParametersRaw);
    case 7001:
      return sizeof(EspRegOpenKeyParametersRaw);
    case 7002:
      return sizeof(EspRegDeleteKeyParametersRaw);
    case 7003:
      return sizeof(EspRegSetValueKeyParametersRaw);
    case 7004:
      return sizeof(EspRegDeleteValueKeyParametersRaw);
    case 7005:
      return sizeof(EspRegRenameKeyParametersRaw);
    case 7006:
      return sizeof(EspRegReplaceKeyParametersRaw);
    case 7007:
      return sizeof(EspRegRestoreKeyParametersRaw);
    case 7008:
      return sizeof(EspRegSetKeySecurityParametersRaw);
    case 7009:
      return sizeof(EspRegQueryKeyParametersRaw);
    case 7010:
      return sizeof(EspRegQueryValueKeyParametersRaw);
    case 7011:
      return sizeof(EspRegSaveKeyParametersRaw);
    case 7012:
      return sizeof(EspRegLoadKeyParametersRaw);
    case 7013:
      return sizeof(EspRegEnumKeyParametersRaw);
    case 7014:
      return sizeof(EspRegEnumValueKeyParametersRaw);
    case 8000:
      return sizeof(EspObCreateHandleParametersRaw);
    case 8001:
      return sizeof(EspObDuplicateHandleParametersRaw);
    case 9000:
      return sizeof(EspBootLoadDriverParametersRaw);
    default:
      return 0;
  }
}

}  // namespace esptool::esp
