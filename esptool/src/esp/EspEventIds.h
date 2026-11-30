#pragma once

#include <array>
#include <cstdint>

namespace esptool::esp {

constexpr std::uint32_t kEventNone = 0;

constexpr std::uint32_t kEventThreadCreate = 1;
constexpr std::uint32_t kEventThreadStart = 2;
constexpr std::uint32_t kEventThreadTerminate = 3;

constexpr std::uint32_t kEventProcessCreate = 1000;
constexpr std::uint32_t kEventProcessTerminate = 1001;
constexpr std::uint32_t kEventProcessLoadImage = 1002;

constexpr std::uint32_t kEventFoCreate = 2000;
constexpr std::uint32_t kEventFoOpen = 2001;
constexpr std::uint32_t kEventFoRead = 2002;
constexpr std::uint32_t kEventFoWrite = 2003;
constexpr std::uint32_t kEventFoCleanup = 2004;

constexpr std::uint32_t kEventFsMin = 3000;
constexpr std::uint32_t kEventFsCreateFileSection = 3000;
constexpr std::uint32_t kEventFsQueryFileInformation = 3001;
constexpr std::uint32_t kEventFsSetFileInformation = 3002;
constexpr std::uint32_t kEventFsSetFileSecurity = 3003;
constexpr std::uint32_t kEventFsQueryDirectoryInformation = 3004;
constexpr std::uint32_t kEventFsFsctlFile = 3005;
constexpr std::uint32_t kEventFsSetEa = 3006;
constexpr std::uint32_t kEventFsQueryOpen = 3007;
constexpr std::uint32_t kEventFsQueryOpenFile = 3007;
constexpr std::uint32_t kEventFsLockFile = 3008;
constexpr std::uint32_t kEventFsUnlockFile = 3009;
constexpr std::uint32_t kEventKtmTransactionCommit = 3010;
constexpr std::uint32_t kEventKtmTransactionRollback = 3011;
constexpr std::uint32_t kEventFsMax = 3011;

constexpr std::uint32_t kEventVolumeMin = 4000;
constexpr std::uint32_t kEventVolumeMount = 4000;
constexpr std::uint32_t kEventVolumeDismount = 4001;
constexpr std::uint32_t kEventVolumeFsctl = 4002;
constexpr std::uint32_t kEventVolumeMax = 4002;

constexpr std::uint32_t kEventPipeCreate = 5000;
constexpr std::uint32_t kEventMailslotCreate = 6000;

constexpr std::uint32_t kEventRegCreateKey = 7000;
constexpr std::uint32_t kEventRegOpenKey = 7001;
constexpr std::uint32_t kEventRegDeleteKey = 7002;
constexpr std::uint32_t kEventRegSetValueKey = 7003;
constexpr std::uint32_t kEventRegDeleteValueKey = 7004;
constexpr std::uint32_t kEventRegRenameKey = 7005;
constexpr std::uint32_t kEventRegReplaceKey = 7006;
constexpr std::uint32_t kEventRegRestoreKey = 7007;
constexpr std::uint32_t kEventRegSetKeySecurity = 7008;
constexpr std::uint32_t kEventRegQueryKey = 7009;
constexpr std::uint32_t kEventRegQueryValueKey = 7010;
constexpr std::uint32_t kEventRegSaveKey = 7011;
constexpr std::uint32_t kEventRegLoadKey = 7012;
constexpr std::uint32_t kEventRegEnumKey = 7013;
constexpr std::uint32_t kEventRegEnumValueKey = 7014;
constexpr std::uint32_t kEventRegMax = 7014;

constexpr std::uint32_t kEventObCreateHandle = 8000;
constexpr std::uint32_t kEventObDuplicateHandle = 8001;
constexpr std::uint32_t kEventBootLoadDriver = 9000;

static_assert(kEventFsLockFile == 3008, "fs lock-file boundary");
static_assert(kEventVolumeMount == 4000, "volume mount");
static_assert(kEventVolumeDismount == 4001, "volume dismount");
static_assert(kEventVolumeFsctl == 4002, "volume fsctl");

// Official ESP_EVENT_CAPABILITIES bitmask flags (esptypes.h).
constexpr std::uint32_t kEventCapNone = 0x00;
constexpr std::uint32_t kEventCapMonitor = 0x01;
constexpr std::uint32_t kEventCapBlock = 0x02;
constexpr std::uint32_t kEventCapAllow = 0x04;
constexpr std::uint32_t kEventCapNotifyOnCompletion = 0x08;
constexpr std::uint32_t kEventCapModify = 0x10;

struct EventTypeRange {
  std::uint32_t first;
  std::uint32_t last;
};

inline constexpr std::array kSparseEventRanges{
    EventTypeRange{kEventThreadCreate, kEventThreadTerminate},
    EventTypeRange{kEventProcessCreate, kEventProcessLoadImage},
    EventTypeRange{kEventFoCreate, kEventFoCleanup},
    EventTypeRange{kEventFsMin, kEventFsMax},
    EventTypeRange{kEventVolumeMin, kEventVolumeMax},
    EventTypeRange{kEventPipeCreate, kEventPipeCreate},
    EventTypeRange{kEventMailslotCreate, kEventMailslotCreate},
    EventTypeRange{kEventRegCreateKey, kEventRegMax},
    EventTypeRange{kEventObCreateHandle, kEventObDuplicateHandle},
    EventTypeRange{kEventBootLoadDriver, kEventBootLoadDriver},
};

[[nodiscard]] constexpr bool IsSparseEventType(
    std::uint32_t event_type) noexcept {
  for (const EventTypeRange& range : kSparseEventRanges) {
    if (event_type >= range.first && event_type <= range.last) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] constexpr bool IsRegistryEventType(
    std::uint32_t event_type) noexcept {
  return event_type >= kEventRegCreateKey && event_type <= kEventRegMax;
}

[[nodiscard]] constexpr bool IsRegistryHandleEventType(
    std::uint32_t event_type) noexcept {
  return event_type >= kEventRegDeleteKey && event_type <= kEventRegMax;
}

[[nodiscard]] constexpr bool IsFoIoEvent(std::uint32_t event_type) noexcept {
  return event_type >= kEventFoCreate && event_type <= kEventFoCleanup;
}

[[nodiscard]] constexpr bool IsFsIoEvent(std::uint32_t event_type) noexcept {
  return event_type >= kEventFsCreateFileSection &&
         event_type <= kEventFsUnlockFile;
}

[[nodiscard]] constexpr bool IsKtmEventType(std::uint32_t event_type) noexcept {
  return event_type == kEventKtmTransactionCommit ||
         event_type == kEventKtmTransactionRollback;
}

[[nodiscard]] constexpr bool IsMinifilterIoEvent(
    std::uint32_t event_type) noexcept {
  return IsFoIoEvent(event_type) || IsFsIoEvent(event_type) ||
         event_type == kEventVolumeMount || event_type == kEventVolumeFsctl ||
         event_type == kEventPipeCreate || event_type == kEventMailslotCreate;
}

[[nodiscard]] constexpr bool IsPipeEventType(
    std::uint32_t event_type) noexcept {
  return event_type == kEventFoOpen || event_type == kEventPipeCreate;
}

[[nodiscard]] constexpr bool NeedsTypedIoConfig(
    std::uint32_t event_type) noexcept {
  return IsMinifilterIoEvent(event_type);
}

[[nodiscard]] constexpr bool IsThreadEventType(
    std::uint32_t event_type) noexcept {
  return event_type >= kEventThreadCreate &&
         event_type <= kEventThreadTerminate;
}

[[nodiscard]] constexpr bool IsObHandleEventType(
    std::uint32_t event_type) noexcept {
  return event_type == kEventObCreateHandle ||
         event_type == kEventObDuplicateHandle;
}

}  // namespace esptool::esp
