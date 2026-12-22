#pragma once

#include <cstddef>
#include <cstdint>

#include "esp/EspEventIds.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspIoConfigAbi.h"
#include "esp/EspRuleAbi.h"

namespace esptool::esp {

constexpr std::size_t kProcessConfigFilterOffset = 8;
constexpr std::size_t kProcessConfigBindingCountOffset = 36;
constexpr std::size_t kProcessConfigBindingPtrOffset = 40;
constexpr std::size_t kProcessConfigQueryCountOffset = 48;
constexpr std::size_t kProcessConfigQueryPtrOffset = 56;
constexpr std::size_t kProcessConfigNestedOffset = 384;
constexpr std::size_t kImageLoadFileObjectOffset = 392;
constexpr std::size_t kImageLoadFileObjectFilterOffset =
    kImageLoadFileObjectOffset + kProcessConfigFilterOffset;
constexpr std::size_t kRegistryConfigFilterOffset = 8;
constexpr std::size_t kRegistryConfigQueryCountOffset = 48;
constexpr std::size_t kRegistryConfigQueryPtrOffset = 56;
constexpr std::size_t kRegistryHandleKeyConfigBase = 64;
constexpr std::size_t kRegistryHandleKeyFilterOffset = 72;
constexpr std::size_t kRegistryHandleKeyQueryCountOffset = 112;
constexpr std::size_t kRegistryHandleKeyQueryPtrOffset = 120;

static_assert(kProcessConfigBindingCountOffset == 36);
static_assert(kProcessConfigBindingPtrOffset == 40);
static_assert(kProcessConfigQueryCountOffset == 48);
static_assert(kProcessConfigQueryPtrOffset == 56);
static_assert(kProcessConfigNestedOffset == 384);
static_assert(kImageLoadFileObjectOffset == 392);
static_assert(kImageLoadFileObjectFilterOffset == 400);
static_assert(kRegistryHandleKeyFilterOffset == 72);
static_assert(kRegistryHandleKeyQueryCountOffset == 112);
static_assert(kRegistryHandleKeyQueryPtrOffset == 120);

// Official ESP_PATH_FORMAT values (esptypes.h).
constexpr std::uint32_t kEspPathFormatNone = 0;
constexpr std::uint32_t kEspPathFormatDos = 1;
constexpr std::uint32_t kEspPathFormatNt = 2;

// Official ESP_BINDING_KEY_DATA_TYPE values (esptypes.h).
constexpr std::uint32_t kBindingKeyDataTypeNone = 0;
constexpr std::uint32_t kBindingKeyDataTypeInteger = 1;
constexpr std::uint32_t kBindingKeyDataTypeString = 2;
constexpr std::uint32_t kBindingKeyDataTypeBinary = 3;

// Domain-object config Flags bitmasks verified against MSDN esptypes.h, all 14
// espclient.dll eventobject::*::new constructors, and live wesp.sys 29712.1013:
// - Thread, Token, FileStream, FileObject, Disk, KtmTransaction accept 0..1.
// - Process accepts 0..0x1F with (Flags & 0x18) != 0x18:
//   * 0x08 = ESP_PROCESS_CONFIG_FLAGS_FILTER_MATCH_ANY_PARENT (matches ANY ancestor)
//   * 0x10 = ESP_PROCESS_CONFIG_FLAGS_FILTER_MATCH_ALL_PARENTS (matches ALL ancestors)
// - File, Volume, Pipe, Mailslot, Desktop, RegistryKey, RegistryKeyObject
//   require Flags == 0.
constexpr std::uint32_t kObjFlagNone = 0x00000000u;
constexpr std::uint32_t kObjFlagSkipIfObjectAbsent = 0x00000001u;
constexpr std::uint32_t kProcessFlagIncludeParentChain = 0x00000002u;
constexpr std::uint32_t kProcessFlagQueryPropertiesParentChain = 0x00000004u;
constexpr std::uint32_t kProcessFlagFilterMatchAnyParent = 0x00000008u;
constexpr std::uint32_t kProcessFlagFilterMatchAllParents = 0x00000010u;
constexpr std::uint32_t kProcessFlagsValidMask = 0x0000001Fu;
constexpr std::uint32_t kProcessFlagsMatchModeMask = 0x00000018u;

[[nodiscard]] constexpr bool IsValidDomainObjectFlags(
    std::int32_t ctor, std::uint32_t flags) noexcept {
  if (flags == kObjFlagNone) {
    return true;
  }
  if (ctor == kFilterCtorProcess) {
    return flags <= kProcessFlagsValidMask &&
           (flags & kProcessFlagsMatchModeMask) != kProcessFlagsMatchModeMask;
  }
  if (ctor == kFilterCtorThread || ctor == kFilterCtorToken ||
      ctor == kFilterCtorFileStream || ctor == kFilterCtorFileObject ||
      ctor == kFilterCtorDisk || ctor == kFilterCtorKtm) {
    return flags <= kObjFlagSkipIfObjectAbsent;
  }
  return false;
}

// Canonical 0/1 BOOL encoding (espclient.dll coerces BOOL fields via != 0;
// strict < 2 applies to Flags on the 6 single-flag SKIP_IF_OBJECT_ABSENT configs).
[[nodiscard]] constexpr bool IsValidConfigBool(std::uint32_t val) noexcept {
  return (val & 0xFFFFFFFEu) == 0u;
}

// ============================================================================
// All 19 Official MSDN ESP_*_CONFIG Rule Value and Composite Structures
// (wesp-rule-value-configuration.md, espclient.dll ID=61..71, 156, 158, 160, 168, 292)
// ============================================================================

// 1. ESP_INTEGER_CONFIG (16B)
struct alignas(8) EspIntegerConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
};
static_assert(sizeof(EspIntegerConfigRaw) == 16);
static_assert(offsetof(EspIntegerConfigRaw, filter) == 0);
static_assert(offsetof(EspIntegerConfigRaw, binding_key) == 8);

// 2. ESP_BOOL_CONFIG (16B)
struct alignas(8) EspBoolConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
};
static_assert(sizeof(EspBoolConfigRaw) == 16);
static_assert(offsetof(EspBoolConfigRaw, filter) == 0);
static_assert(offsetof(EspBoolConfigRaw, binding_key) == 8);

// 3. ESP_STRING_CONFIG (24B)
struct alignas(8) EspStringConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspStringConfigRaw) == 24);
static_assert(offsetof(EspStringConfigRaw, filter) == 0);
static_assert(offsetof(EspStringConfigRaw, binding_key) == 8);
static_assert(offsetof(EspStringConfigRaw, include_in_notification) == 16);

// 4. ESP_BINARY_CONFIG (24B)
struct alignas(8) EspBinaryConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspBinaryConfigRaw) == 24);
static_assert(offsetof(EspBinaryConfigRaw, filter) == 0);
static_assert(offsetof(EspBinaryConfigRaw, binding_key) == 8);
static_assert(offsetof(EspBinaryConfigRaw, include_in_notification) == 16);

// 5. ESP_PATH_CONFIG (24B: +20 NotificationFormat [1=DOS, 2=NT when included, 0 when excluded])
struct alignas(8) EspPathConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t notification_format = kEspPathFormatNone;
};
static_assert(sizeof(EspPathConfigRaw) == 24);
static_assert(offsetof(EspPathConfigRaw, filter) == 0);
static_assert(offsetof(EspPathConfigRaw, binding_key) == 8);
static_assert(offsetof(EspPathConfigRaw, include_in_notification) == 16);
static_assert(offsetof(EspPathConfigRaw, notification_format) == 20);

// 6. ESP_BYTE_RANGE_CONFIG (24B)
struct alignas(8) EspByteRangeConfigRaw {
  void* filter = nullptr;
  std::uint64_t offset_binding_key = 0;
  std::uint64_t length_binding_key = 0;
};
static_assert(sizeof(EspByteRangeConfigRaw) == 24);
static_assert(offsetof(EspByteRangeConfigRaw, filter) == 0);
static_assert(offsetof(EspByteRangeConfigRaw, offset_binding_key) == 8);
static_assert(offsetof(EspByteRangeConfigRaw, length_binding_key) == 16);

// 7. ESP_SID_CONFIG (24B)
struct alignas(8) EspSidConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspSidConfigRaw) == 24);
static_assert(offsetof(EspSidConfigRaw, filter) == 0);
static_assert(offsetof(EspSidConfigRaw, binding_key) == 8);
static_assert(offsetof(EspSidConfigRaw, include_in_notification) == 16);

// 8. ESP_SECURITY_DESCRIPTOR_CONFIG (24B)
struct alignas(8) EspSecurityDescriptorConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspSecurityDescriptorConfigRaw) == 24);
static_assert(offsetof(EspSecurityDescriptorConfigRaw, filter) == 0);
static_assert(offsetof(EspSecurityDescriptorConfigRaw, binding_key) == 8);
static_assert(
    offsetof(EspSecurityDescriptorConfigRaw, include_in_notification) == 16);

// 9. ESP_MEMORY_ADDRESS_BASIC_CONFIG (24B)
struct alignas(8) EspMemoryAddressBasicConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspMemoryAddressBasicConfigRaw) == 24);
static_assert(offsetof(EspMemoryAddressBasicConfigRaw, filter) == 0);
static_assert(offsetof(EspMemoryAddressBasicConfigRaw, binding_key) == 8);
static_assert(
    offsetof(EspMemoryAddressBasicConfigRaw, include_in_notification) == 16);

// 10. ESP_NETWORK_IP_ADDRESS_CONFIG (8B)
struct alignas(8) EspNetworkIpAddressConfigRaw {
  void* filter = nullptr;
};
static_assert(sizeof(EspNetworkIpAddressConfigRaw) == 8);
static_assert(offsetof(EspNetworkIpAddressConfigRaw, filter) == 0);

// 11. ESP_NETWORK_PORT_CONFIG (8B)
struct alignas(8) EspNetworkPortConfigRaw {
  void* filter = nullptr;
};
static_assert(sizeof(EspNetworkPortConfigRaw) == 8);
static_assert(offsetof(EspNetworkPortConfigRaw, filter) == 0);

// 12. ESP_EA_LIST_CONFIG (16B)
struct alignas(8) EspEaListConfigRaw {
  void* filter = nullptr;
  std::uint32_t include_in_notification = 0;
  std::uint32_t include_ea_value_buffers = 0;
};
static_assert(sizeof(EspEaListConfigRaw) == 16);
static_assert(offsetof(EspEaListConfigRaw, filter) == 0);
static_assert(offsetof(EspEaListConfigRaw, include_in_notification) == 8);
static_assert(offsetof(EspEaListConfigRaw, include_ea_value_buffers) == 12);

// 13. ESP_ECP_DESCRIPTOR_CONFIG (24B)
struct alignas(4) EspEcpDescriptorConfigRaw {
  Guid ecp{};
  std::uint32_t include_in_notification = 0;
  std::uint32_t include_ecp_context = 0;
};
static_assert(sizeof(EspEcpDescriptorConfigRaw) == 24);
static_assert(offsetof(EspEcpDescriptorConfigRaw, ecp) == 0);
static_assert(offsetof(EspEcpDescriptorConfigRaw, include_in_notification) ==
              16);
static_assert(offsetof(EspEcpDescriptorConfigRaw, include_ecp_context) == 20);

// 14. ESP_ECP_LIST_CONFIG (24B)
struct alignas(8) EspEcpListConfigRaw {
  void* filter = nullptr;
  std::uint32_t descriptors_count = 0;
  std::uint32_t pad = 0;
  const EspEcpDescriptorConfigRaw* descriptors = nullptr;
};
static_assert(sizeof(EspEcpListConfigRaw) == 24);
static_assert(offsetof(EspEcpListConfigRaw, filter) == 0);
static_assert(offsetof(EspEcpListConfigRaw, descriptors_count) == 8);
static_assert(offsetof(EspEcpListConfigRaw, descriptors) == 16);

// 15. ESP_REG_DATA_CONFIG (24B)
struct alignas(8) EspRegDataConfigRaw {
  void* filter = nullptr;
  std::uint64_t binding_key = 0;
  std::uint32_t binding_key_data_type = kBindingKeyDataTypeNone;
  std::uint32_t include_in_notification = 0;
};
static_assert(sizeof(EspRegDataConfigRaw) == 24);
static_assert(offsetof(EspRegDataConfigRaw, filter) == 0);
static_assert(offsetof(EspRegDataConfigRaw, binding_key) == 8);
static_assert(offsetof(EspRegDataConfigRaw, binding_key_data_type) == 16);
static_assert(offsetof(EspRegDataConfigRaw, include_in_notification) == 20);

// 16. ESP_REG_VALUE_QUERY_CONFIG (64B)
struct alignas(8) EspRegValueQueryConfigRaw {
  EspIntegerConfigRaw data_type_config{};
  EspIntegerConfigRaw data_size_config{};
  EspRegDataConfigRaw data_config{};
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspRegValueQueryConfigRaw) == 64);
static_assert(offsetof(EspRegValueQueryConfigRaw, data_type_config) == 0);
static_assert(offsetof(EspRegValueQueryConfigRaw, data_size_config) == 16);
static_assert(offsetof(EspRegValueQueryConfigRaw, data_config) == 32);
static_assert(offsetof(EspRegValueQueryConfigRaw, include_in_notification) ==
              56);

// 17. ESP_REMOTE_CLIENT_CONFIG (88B)
struct alignas(8) EspRemoteClientConfigRaw {
  EspBoolConfigRaw is_present_config{};
  EspStringConfigRaw share_name_config{};
  EspSidConfigRaw user_sid_config{};
  EspNetworkIpAddressConfigRaw ip_address_config{};
  EspNetworkPortConfigRaw port_config{};
  std::uint32_t include_in_notification = 0;
  std::uint32_t pad = 0;
};
static_assert(sizeof(EspRemoteClientConfigRaw) == 88);
static_assert(offsetof(EspRemoteClientConfigRaw, is_present_config) == 0);
static_assert(offsetof(EspRemoteClientConfigRaw, share_name_config) == 16);
static_assert(offsetof(EspRemoteClientConfigRaw, user_sid_config) == 40);
static_assert(offsetof(EspRemoteClientConfigRaw, ip_address_config) == 64);
static_assert(offsetof(EspRemoteClientConfigRaw, port_config) == 72);
static_assert(offsetof(EspRemoteClientConfigRaw, include_in_notification) ==
              80);

// ============================================================================
// Official Event Object Config Base & 14 Domain Object Config Structures
// ============================================================================

struct alignas(8) EspEventObjectConfigRaw {
  void* filter = nullptr;
  EspContextKeyConfigRaw context_config{};
  std::uint32_t include_in_notification = 0;
  std::uint32_t bindings_count = 0;
  const EspPropertyBindingRaw* bindings = nullptr;
};
static_assert(sizeof(EspEventObjectConfigRaw) == 40);
static_assert(offsetof(EspEventObjectConfigRaw, filter) == 0);
static_assert(offsetof(EspEventObjectConfigRaw, context_config) == 8);
static_assert(offsetof(EspEventObjectConfigRaw, include_in_notification) == 24);
static_assert(offsetof(EspEventObjectConfigRaw, bindings_count) == 28);
static_assert(offsetof(EspEventObjectConfigRaw, bindings) == 32);

struct alignas(8) EspDomainObjectConfigBaseRaw {
  std::uint32_t mode_flags = 0;
  std::uint32_t pad0 = 0;
  EspEventObjectConfigRaw object_config{};
  std::uint32_t properties_count = 0;
  std::uint32_t pad1 = 0;
  const std::int32_t* properties = nullptr;
};
static_assert(sizeof(EspDomainObjectConfigBaseRaw) == kObjCfgHeaderSize);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, mode_flags) ==
              kObjCfgModeFlagsRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, object_config) +
                  offsetof(EspEventObjectConfigRaw, filter) ==
              kObjCfgFilterRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, object_config) +
                  offsetof(EspEventObjectConfigRaw, context_config) ==
              kObjCfgContextCountRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, object_config) +
                  offsetof(EspEventObjectConfigRaw, include_in_notification) ==
              kObjCfgIncludeRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, object_config) +
                  offsetof(EspEventObjectConfigRaw, bindings_count) ==
              kObjCfgBindingsCountRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, object_config) +
                  offsetof(EspEventObjectConfigRaw, bindings) ==
              kObjCfgBindingsPtrRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, properties_count) ==
              kObjCfgQueryCountRelOffset);
static_assert(offsetof(EspDomainObjectConfigBaseRaw, properties) ==
              kObjCfgQueryPtrRelOffset);

using EspTokenConfigRaw = EspDomainObjectConfigBaseRaw;
using EspDiskConfigRaw = EspDomainObjectConfigBaseRaw;
using EspRegistryKeyConfigRaw = EspDomainObjectConfigBaseRaw;
using EspDesktopConfigRaw = EspDomainObjectConfigBaseRaw;
using EspKtmTransactionConfigRaw = EspDomainObjectConfigBaseRaw;
using EspPipeConfigRaw = EspDomainObjectConfigBaseRaw;
using EspMailslotConfigRaw = EspDomainObjectConfigBaseRaw;
static_assert(sizeof(EspTokenConfigRaw) == 64);

struct alignas(8) EspVolumeConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspDiskConfigRaw disk_config{};
};
static_assert(sizeof(EspVolumeConfigRaw) == 128);

struct alignas(8) EspFileConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspVolumeConfigRaw volume_config{};
};
static_assert(sizeof(EspFileConfigRaw) == 192);

struct alignas(8) EspRegistryKeyObjectConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspRegistryKeyConfigRaw registry_key_config{};
  EspKtmTransactionConfigRaw transaction_config{};
};
static_assert(sizeof(EspRegistryKeyObjectConfigRaw) == 192);
static_assert(offsetof(EspRegistryKeyObjectConfigRaw, registry_key_config) ==
              64);
static_assert(offsetof(EspRegistryKeyObjectConfigRaw, transaction_config) ==
              128);

struct alignas(8) EspFileStreamConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspFileConfigRaw file_config{};
};
static_assert(sizeof(EspFileStreamConfigRaw) == 256);

struct alignas(8) EspFileObjectConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspKtmTransactionConfigRaw transaction_config{};
  std::uint32_t target_object_type = kFoTargetNone;
  std::uint32_t pad_target = 0;
  union {
    EspFileStreamConfigRaw file_stream_config{};
    EspVolumeConfigRaw volume_config;
    EspPipeConfigRaw pipe_config;
    EspMailslotConfigRaw mailslot_config;
  };
};
static_assert(sizeof(EspFileObjectConfigRaw) == 392);
static_assert(offsetof(EspFileObjectConfigRaw, target_object_type) == 128);
static_assert(offsetof(EspFileObjectConfigRaw, file_stream_config) == 136);

struct alignas(8) EspProcessConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspTokenConfigRaw token_config{};
  EspFileStreamConfigRaw image_file_config{};
  const EspProcessConfigRaw* parent_process_config = nullptr;
};
static_assert(sizeof(EspProcessConfigRaw) == 392);
static_assert(offsetof(EspProcessConfigRaw, token_config) == 64);
static_assert(offsetof(EspProcessConfigRaw, image_file_config) == 128);
static_assert(offsetof(EspProcessConfigRaw, parent_process_config) == 384);
// Offset of the recursive parent_process_config pointer within every
// ESP_PROCESS_CONFIG (drives client-side ProcessConfig::try_as_ffi
// recursion and the kernel-side parent-chain walk).
constexpr std::size_t kProcessParentConfigPtrRelOffset = 384;

struct alignas(8) EspThreadConfigRaw {
  EspDomainObjectConfigBaseRaw base{};
  EspTokenConfigRaw token_config{};
  EspProcessConfigRaw owning_process_config{};
};
static_assert(sizeof(EspThreadConfigRaw) == 520);
static_assert(offsetof(EspThreadConfigRaw, token_config) == 64);
static_assert(offsetof(EspThreadConfigRaw, owning_process_config) == 128);

// 18. ESP_ACCESS_STATE_CONFIG (152B)
struct alignas(8) EspAccessStateConfigRaw {
  EspIntegerConfigRaw flags_config{};
  EspIntegerConfigRaw remaining_desired_access_config{};
  EspIntegerConfigRaw previously_granted_access_config{};
  EspIntegerConfigRaw original_granted_access_config{};
  EspSecurityDescriptorConfigRaw security_descriptor_config{};
  EspTokenConfigRaw subject_token_config{};
};
static_assert(sizeof(EspAccessStateConfigRaw) == 152);
static_assert(offsetof(EspAccessStateConfigRaw, security_descriptor_config) ==
              64);
static_assert(offsetof(EspAccessStateConfigRaw, subject_token_config) == 88);

// 19. ESP_IO_OPERATION_CONFIG (1,384B)
struct alignas(8) EspIoOperationConfigRaw {
  EspIntegerConfigRaw io_flags_config{};
  EspThreadConfigRaw requestor_thread_config{};
  EspProcessConfigRaw requestor_process_config{};
  EspFileObjectConfigRaw target_file_object_config{};
  EspIntegerConfigRaw irp_flags_config{};
  EspIntegerConfigRaw operation_flags_config{};
  EspBoolConfigRaw requestor_mode_is_kernel_mode_config{};
  EspIntegerConfigRaw io_priority_hint_config{};
};
static_assert(sizeof(EspIoOperationConfigRaw) == kIoOpConfigSize);
static_assert(offsetof(EspIoOperationConfigRaw, requestor_thread_config) ==
              kIoOpThreadConfigBase);
static_assert(offsetof(EspIoOperationConfigRaw, requestor_process_config) ==
              kIoOpProcessConfigBase);
static_assert(offsetof(EspIoOperationConfigRaw, target_file_object_config) ==
              kIoOpFileObjectConfigBase);
static_assert(offsetof(EspIoOperationConfigRaw, irp_flags_config) == 1320);
static_assert(offsetof(EspIoOperationConfigRaw, io_priority_hint_config) ==
              1368);

// Propagates child IncludeInNotification == 1 up to parent composite structures
// and ensures ESP_PATH_CONFIG.NotificationFormat is valid when included.
constexpr void PropagateParentNotificationInclusion(
    EspRegValueQueryConfigRaw& cfg) noexcept {
  if (cfg.data_config.include_in_notification == 1u) {
    cfg.include_in_notification = 1u;
  }
}

constexpr void PropagateParentNotificationInclusion(
    EspRemoteClientConfigRaw& cfg) noexcept {
  if (cfg.share_name_config.include_in_notification == 1u ||
      cfg.user_sid_config.include_in_notification == 1u) {
    cfg.include_in_notification = 1u;
  }
}

constexpr void PropagateParentNotificationInclusion(
    EspEaListConfigRaw& cfg) noexcept {
  if (cfg.include_ea_value_buffers == 1u) {
    cfg.include_in_notification = 1u;
  }
}

constexpr void PropagateParentNotificationInclusion(
    EspEcpDescriptorConfigRaw& cfg) noexcept {
  if (cfg.include_ecp_context == 1u) {
    cfg.include_in_notification = 1u;
  }
}

constexpr void NormalizePathConfigFormat(
    EspPathConfigRaw& cfg,
    std::uint32_t default_format = kEspPathFormatNt) noexcept {
  if (cfg.include_in_notification == 0u) {
    cfg.notification_format = kEspPathFormatNone;
  } else if (cfg.notification_format != kEspPathFormatDos &&
             cfg.notification_format != kEspPathFormatNt) {
    cfg.notification_format = default_format;
  }
}

[[nodiscard]] constexpr bool NeedsProcessCreateConfig(
    std::uint32_t event_type) noexcept {
  return event_type == kEventProcessCreate;
}

[[nodiscard]] constexpr bool NeedsProcessConfig(
    std::uint32_t event_type) noexcept {
  return event_type == kEventProcessTerminate;
}

[[nodiscard]] constexpr bool NeedsImageLoadConfig(
    std::uint32_t event_type) noexcept {
  return event_type == kEventProcessLoadImage;
}

[[nodiscard]] constexpr bool RestrictPipeTarget(
    std::uint32_t event_type) noexcept {
  return event_type == kEventPipeCreate;
}

[[nodiscard]] constexpr std::uint32_t EventModifyKindForEvent(
    std::uint32_t event_type) noexcept {
  if (event_type == kEventObCreateHandle) {
    return kEventModifyTypeObCreateHandle;
  }
  if (event_type == kEventObDuplicateHandle) {
    return kEventModifyTypeObDuplicateHandle;
  }
  if (event_type == kEventFoCreate) {
    return kEventModifyTypeFoCreate;
  }
  if (event_type == kEventFsQueryOpenFile) {
    return kEventModifyTypeFsQueryOpenFile;
  }
  return kEventModifyTypeNone;
}

// Static wesp.sys .rdata capability bitmask across all 46 active event types.
[[nodiscard]] constexpr std::uint32_t EventCapabilitiesMask(
    std::uint32_t event_type) noexcept {
  if (event_type == kEventProcessCreate || event_type == kEventFoOpen) {
    return 0x03u;
  }
  if (event_type == kEventFoCreate || event_type == kEventRegCreateKey ||
      event_type == kEventRegOpenKey) {
    return 0x1Bu;
  }
  if (event_type == kEventFoRead || event_type == kEventFoWrite ||
      (event_type >= kEventFsCreateFileSection &&
       event_type <= kEventFsLockFile &&
       event_type != kEventFsQueryOpenFile) ||
      event_type == kEventVolumeMount || event_type == kEventVolumeFsctl ||
      event_type == kEventPipeCreate || event_type == kEventMailslotCreate ||
      (event_type >= kEventRegDeleteKey && event_type <= kEventRegMax)) {
    return 0x0Bu;
  }
  if (event_type == kEventFoCleanup || event_type == kEventFsUnlockFile) {
    return 0x09u;
  }
  if (event_type == kEventFsQueryOpenFile ||
      event_type == kEventObCreateHandle ||
      event_type == kEventObDuplicateHandle) {
    return 0x19u;
  }
  if (event_type == kEventBootLoadDriver) {
    return 0x07u;
  }
  if (IsThreadEventType(event_type) || event_type == kEventProcessTerminate ||
      event_type == kEventProcessLoadImage || IsKtmEventType(event_type) ||
      event_type == kEventVolumeDismount) {
    return 0x01u;
  }
  return 0x00u;
}

// Unpatched espclient.dll (build 29712) natively accepts Action = 5 (BLOCK)
// with EventModify.Type == 0 across all 33 events carrying capability bit 0x02
// (32 runtime events 1000..7014 with BlockReason 1..3 + 9000 BootLoadDriver
// with BlockReason 4..5 and Lifetime == 4).
[[nodiscard]] constexpr bool SupportsEnforcePayload(
    std::uint32_t event_type) noexcept {
  return (EventCapabilitiesMask(event_type) & kEventCapBlock) != 0u;
}

[[nodiscard]] constexpr std::uint32_t EnforceModifyKindForEvent(
    std::uint32_t /*event_type*/) noexcept {
  return kEventModifyTypeNone;
}

}  // namespace esptool::esp
