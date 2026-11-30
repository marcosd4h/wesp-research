#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include "esp/EspCore.h"
#include "esp/EspFilterSchema.h"

namespace esptool::esp {

// Official ESP_RULE_ACTION values (1..9 in esptypes.h; 0 is rejected).
constexpr std::uint32_t kActionNotify = 1;
constexpr std::uint32_t kActionQueueBacked = kActionNotify;
constexpr std::uint32_t kActionNotifyOnCompletion = 2;
constexpr std::uint32_t kActionNoNotify = 3;
constexpr std::uint32_t kActionIgnore = 4;
constexpr std::uint32_t kActionNotifySuppress = kActionIgnore;
constexpr std::uint32_t kActionBlock = 5;
constexpr std::uint32_t kActionDeny = kActionBlock;
constexpr std::uint32_t kActionAllow = 6;
constexpr std::uint32_t kActionMatchSubrules = 7;
constexpr std::uint32_t kActionContinueMatchingNextRule = 8;
constexpr std::uint32_t kActionContinueMatchingNextSubrule = 9;
constexpr std::uint32_t kActionMax = 9;

// Official ESP_BLOCK_REASON values (1..3 runtime, 4..5 BootLoadDriver 9000).
constexpr std::uint32_t kBlockReasonVirusInfected = 1;
constexpr std::uint32_t kBlockReasonAccessDenied = 2;
constexpr std::uint32_t kBlockReasonNotFound = 3;
constexpr std::uint32_t kBlockReasonBadImage = 4;
constexpr std::uint32_t kBlockReasonBadImageBootCritical = 5;

// Official ESP_RULE_FLAGS bitmask at RuleDescriptor + 28.
constexpr std::uint32_t kRuleFlagsNone = 0x0;
constexpr std::uint32_t kRuleFlagDisabled = 0x1;
constexpr std::uint32_t kRuleFlagNotifyOnCompletion = 0x2;

// Official ESP_RULE_LIFETIME values at RuleDescriptor + 24.
constexpr std::uint32_t kRuleLifetimeClientSession = 1;
constexpr std::uint32_t kRuleLifetimeBootSession = 2;
constexpr std::uint32_t kRuleLifetimePersisted = 3;
constexpr std::uint32_t kRuleLifetimePersistedEarlyBoot = 4;
constexpr std::uint32_t kLifetimeTransientFfi = kRuleLifetimeClientSession;
constexpr std::uint32_t kLifetimePersistFfi = kRuleLifetimePersisted;

[[nodiscard]] constexpr std::optional<std::uint32_t> ParseActionName(
    std::string_view action_name) noexcept {
  if (action_name.empty()) {
    return std::nullopt;
  }
  if (EqualsIdentifierNormalized(action_name, "notify")) {
    return kActionNotify;
  }
  if (EqualsIdentifierNormalized(action_name, "notifyoncompletion")) {
    return kActionNotifyOnCompletion;
  }
  if (EqualsIdentifierNormalized(action_name, "nonotify")) {
    return kActionNoNotify;
  }
  if (EqualsIdentifierNormalized(action_name, "ignore") ||
      EqualsIdentifierNormalized(action_name, "suppress")) {
    return kActionIgnore;
  }
  if (EqualsIdentifierNormalized(action_name, "block") ||
      EqualsIdentifierNormalized(action_name, "deny")) {
    return kActionBlock;
  }
  if (EqualsIdentifierNormalized(action_name, "allow")) {
    return kActionAllow;
  }
  if (EqualsIdentifierNormalized(action_name, "matchsubrules")) {
    return kActionMatchSubrules;
  }
  if (EqualsIdentifierNormalized(action_name, "continuerule") ||
      EqualsIdentifierNormalized(action_name, "continuematchingnextrule")) {
    return kActionContinueMatchingNextRule;
  }
  if (EqualsIdentifierNormalized(action_name, "continuesubrule") ||
      EqualsIdentifierNormalized(action_name, "continuematchingnextsubrule")) {
    return kActionContinueMatchingNextSubrule;
  }
  return std::nullopt;
}

[[nodiscard]] constexpr std::uint32_t ActionSelectorForName(
    std::string_view action_name, std::uint32_t fallback) noexcept {
  if (const auto resolved = ParseActionName(action_name)) {
    return *resolved;
  }
  return fallback;
}

[[nodiscard]] constexpr bool ActionNeedsQueue(std::uint64_t action) noexcept {
  const std::uint32_t sel =
      action != 0 ? static_cast<std::uint32_t>(action) : kActionNotify;
  return sel == kActionNotify || sel == kActionNotifyOnCompletion;
}

[[nodiscard]] constexpr bool ActionNeedsQueueFor(
    std::uint64_t action, std::string_view action_name,
    bool optional_notify = false) noexcept {
  const std::uint32_t raw =
      action != 0 ? static_cast<std::uint32_t>(action) : kActionNotify;
  const std::uint32_t sel = ActionSelectorForName(action_name, raw);
  if (sel == kActionNotify || sel == kActionNotifyOnCompletion) {
    return true;
  }
  if (optional_notify && (sel == kActionBlock || sel == kActionAllow)) {
    return true;
  }
  return false;
}

[[nodiscard]] constexpr bool ResolvedActionNeedsQueue(
    std::uint64_t action, std::string_view action_name,
    std::optional<std::uint32_t> selector_override,
    bool optional_notify = false) noexcept {
  const std::uint32_t raw =
      action != 0 ? static_cast<std::uint32_t>(action) : kActionNotify;
  const std::uint32_t sel =
      selector_override.value_or(ActionSelectorForName(action_name, raw));
  if (sel == kActionNotify || sel == kActionNotifyOnCompletion) {
    return true;
  }
  if (optional_notify && (sel == kActionBlock || sel == kActionAllow)) {
    return true;
  }
  return false;
}

static_assert(kActionDeny == kActionBlock,
              "deny aliases official ESP_RULE_ACTION_BLOCK (5)");
static_assert(!ActionNeedsQueueFor(0, "deny"),
              "a named deny without notify=true must not need a queue");
static_assert(ActionNeedsQueueFor(0, "deny", true),
              "a named deny with notify=true uses optional Block.AsyncEventQueue");
static_assert(!ActionNeedsQueueFor(0, "allow"),
              "a named allow without notify=true must not need a queue");
static_assert(ActionNeedsQueueFor(0, "allow", true),
              "a named allow with notify=true uses optional Allow.AsyncEventQueue");
static_assert(ActionNeedsQueueFor(0, "notify-on-completion"),
              "Action 2 (NOTIFY_ON_COMPLETION) requires a queue");
static_assert(!ActionNeedsQueueFor(0, "continue-rule"),
              "Action 8 (CONTINUE_MATCHING_NEXT_RULE) is non-queue");
static_assert(!ActionNeedsQueueFor(0, "suppress"),
              "a named suppress must not need a queue");
static_assert(kRuleLifetimeClientSession == 1,
              "selector 1 + lifetime 0 is tag 92");

// Official ESP_EVENT_MODIFY_TYPE (0..4) at RuleDescriptor + 1088.
constexpr std::uint32_t kEventModifyTypeNone = 0;
constexpr std::uint32_t kEventModifyTypeObCreateHandle = 1;
constexpr std::uint32_t kEventModifyTypeObDuplicateHandle = 2;
constexpr std::uint32_t kEventModifyTypeFoCreate = 3;
constexpr std::uint32_t kEventModifyTypeFsQueryOpenFile = 4;
constexpr std::uint32_t kEventModifyKindFoCreate = kEventModifyTypeFoCreate;

constexpr std::uint32_t kEventModifyAccessMaskBytes = 16;
constexpr std::uint32_t kEventModifyFsQueryOpenBytes = 4;
constexpr std::uint32_t kEventModifyBlobSize = 16;

constexpr std::size_t kRuleExtensionsCountOffset = 1072;
constexpr std::size_t kRuleExtensionsPtrOffset = 1080;
constexpr std::size_t kRuleSubruleCountOffset = 1112;
constexpr std::size_t kRuleSubruleArrayOffset = 1120;
constexpr std::size_t kRuleBlockReasonOffset = 1112;
constexpr std::size_t kRuleBlockQueueOffset = 1120;
constexpr std::size_t kRuleAllowQueueOffset = 1112;

// Official ESP_RULE_UPDATE_TYPE (1..5) and ESP_RULE_UPDATE_FLAGS (0x1).
constexpr std::uint32_t kRuleUpdateTypeAdd = 1;
constexpr std::uint32_t kRuleUpdateTypeAddOrReplace = 2;
constexpr std::uint32_t kRuleUpdateTypeRemove = 3;
constexpr std::uint32_t kRuleUpdateTypeEnable = 4;
constexpr std::uint32_t kRuleUpdateTypeDisable = 5;
constexpr std::uint32_t kRuleUpdateOperationAdd = kRuleUpdateTypeAdd;

constexpr std::uint32_t kRuleUpdateFlagsNone = 0x0;
constexpr std::uint32_t kRuleUpdateFlagRemoveAllExisting = 0x1;

constexpr std::uint32_t kEventQueueTypeAsync = 1;
constexpr std::uint32_t kEventQueueLifetimeClientSession = 1;
constexpr std::uint32_t kEventQueueLifetimeBootSession = 2;
constexpr std::uint32_t kEventQueueLifetimePersisted = 3;

constexpr std::uint32_t kQueueDescriptorField16Accepted = kEventQueueTypeAsync;
constexpr std::uint32_t kQueueDescriptorField20Min =
    kEventQueueLifetimeClientSession;
constexpr std::uint32_t kQueueDescriptorField20Max =
    kEventQueueLifetimePersisted;
constexpr std::uint32_t kQueueDescriptorField28Accepted =
    kEventNotificationVersion1;

struct EventQueueDescriptor {
  Guid id{};
  std::uint32_t queue_type = kEventQueueTypeAsync;
  std::uint32_t lifetime = kEventQueueLifetimeClientSession;
  std::uint32_t max_capacity_bytes = 0;
  std::uint32_t notification_version = kEventNotificationVersion1;
};

static_assert(sizeof(EventQueueDescriptor) == 32,
              "EventQueueDescriptor must be 32 bytes");
static_assert(offsetof(EventQueueDescriptor, id) == 0,
              "queue descriptor +0 id");
static_assert(offsetof(EventQueueDescriptor, queue_type) == 16,
              "queue descriptor +16 queue_type");
static_assert(offsetof(EventQueueDescriptor, lifetime) == 20,
              "queue descriptor +20 lifetime");
static_assert(offsetof(EventQueueDescriptor, max_capacity_bytes) == 24,
              "queue descriptor +24 max_capacity_bytes");
static_assert(offsetof(EventQueueDescriptor, notification_version) == 28,
              "queue descriptor +28 notification_version");

// RuleDescriptor +36..+1087 = 4B alignment pad (+36..+39) + 1048B RuleConfig
// (+40 EventConfig [64B], +104 ClientConfig [56B], +160 CurrentThreadConfig
// [520B], +680 CurrentProcessConfig [392B], +1072 ExtensionsCount=0 /
// +1080 Extensions=nullptr).
constexpr std::size_t kRuleConfigSize = 0x41C;
constexpr std::uint64_t kRuleOrderKey = 100;

struct RuleDescriptor {
  Guid id{};
  std::uint64_t opaque16 = kRuleOrderKey;
  std::uint32_t lifetime = 0;
  std::uint32_t flags = 0;
  std::uint32_t event_type = 0;
  std::uint8_t config[kRuleConfigSize]{};
  std::uint32_t event_modify_count = 0;
  std::uint32_t event_modify_size = 0;
  const void* event_modify_ptr = nullptr;
  std::uint32_t action_selector = 0;
  std::uint32_t pad1108 = 0;
  void* event_queue = nullptr;
  std::uint8_t tail[32]{};
};

static_assert(offsetof(RuleDescriptor, id) == 0, "rule +0 RuleId");
static_assert(offsetof(RuleDescriptor, opaque16) == 16, "rule +16 OrderGroup");
static_assert(offsetof(RuleDescriptor, lifetime) == 24,
              "rule +24 lifetime FFI");
static_assert(offsetof(RuleDescriptor, flags) == 28, "rule +28 RuleFlags");
static_assert(offsetof(RuleDescriptor, event_type) == 32, "rule +32 EventType");
static_assert(offsetof(RuleDescriptor, config) == 36, "rule +36 pad+RuleConfig");
static_assert(offsetof(RuleDescriptor, event_modify_count) == 1088,
              "rule +1088 EventModify.Type");
static_assert(offsetof(RuleDescriptor, event_modify_size) == 1092,
              "rule +1092 EventModify.DataSize");
static_assert(offsetof(RuleDescriptor, event_modify_ptr) == 1096,
              "rule +1096 EventModify.Data");
static_assert(offsetof(RuleDescriptor, action_selector) == 1104,
              "rule +1104 Action");
static_assert(offsetof(RuleDescriptor, event_queue) == 1112,
              "rule +1112 action union");
static_assert(offsetof(RuleDescriptor, tail) == 1120,
              "rule +1120 Block.AsyncEventQueue / MatchSubrules.Subrules");
static_assert(sizeof(RuleDescriptor) >= 1128, "rule descriptor minimum");
static_assert(sizeof(RuleDescriptor) == 1152, "rule descriptor padded size");

// Official ESP_ACCESS_MASK_MODIFICATION (8B, esptypes.h / espclient id=273 /
// wesp.sys ID=1880): mask = (mask | access_to_set) & ~access_to_clear;
// requires (access_to_set & access_to_clear) == 0.
struct alignas(4) EspAccessMaskModificationRaw {
  std::uint32_t access_to_set = 0;
  std::uint32_t access_to_clear = 0;
};
static_assert(sizeof(EspAccessMaskModificationRaw) == 8,
              "ESP_ACCESS_MASK_MODIFICATION must be 8 bytes");
static_assert(offsetof(EspAccessMaskModificationRaw, access_to_set) == 0);
static_assert(offsetof(EspAccessMaskModificationRaw, access_to_clear) == 4);

[[nodiscard]] constexpr bool ValidateAccessMaskModification(
    const EspAccessMaskModificationRaw& mod) noexcept {
  return (mod.access_to_set & mod.access_to_clear) == 0u;
}

// Official ESP_ACCESS_MASK_MODIFICATION_LIST (16B, DataSize = 16 for types 1..3).
struct alignas(8) EspAccessMaskModificationListRaw {
  std::uint32_t count = 0;
  std::uint32_t pad = 0;
  const EspAccessMaskModificationRaw* items = nullptr;
};
static_assert(sizeof(EspAccessMaskModificationListRaw) ==
                  kEventModifyAccessMaskBytes,
              "ESP_ACCESS_MASK_MODIFICATION_LIST must be 16 bytes");
static_assert(offsetof(EspAccessMaskModificationListRaw, items) == 8);
static_assert(alignof(EspAccessMaskModificationListRaw) == 8);

// Official ESP_FS_QUERY_OPEN_FILE_MODIFY (4B, DataSize = 4 for type 4 on 3007).
struct alignas(4) EspFsQueryOpenModifyRaw {
  std::uint32_t should_veto_binding = 0;
};
static_assert(sizeof(EspFsQueryOpenModifyRaw) == kEventModifyFsQueryOpenBytes,
              "ESP_FS_QUERY_OPEN_FILE_MODIFY must be 4 bytes");

// Official ESP_RULE_UPDATE_ENTRY (24B, esptypes.h / espclient id=1146):
// UpdateType 1=ADD / 2=ADD_OR_REPLACE read ESP_RULE at +8;
// UpdateType 3=REMOVE / 4=ENABLE / 5=DISABLE read 16B GUID at +8..+23.
struct alignas(8) RuleUpdateEntry {
  std::uint32_t operation = kRuleUpdateTypeAdd;
  std::uint32_t pad = 0;
  union {
    void* rule;
    Guid rule_id;
  };

  constexpr RuleUpdateEntry() noexcept : rule_id{} {}

  [[nodiscard]] static constexpr RuleUpdateEntry MakeAdd(void* rule_handle) noexcept {
    RuleUpdateEntry entry{};
    entry.operation = kRuleUpdateTypeAdd;
    entry.rule = rule_handle;
    return entry;
  }

  [[nodiscard]] static constexpr RuleUpdateEntry MakeAddOrReplace(
      void* rule_handle) noexcept {
    RuleUpdateEntry entry{};
    entry.operation = kRuleUpdateTypeAddOrReplace;
    entry.rule = rule_handle;
    return entry;
  }

  [[nodiscard]] static constexpr RuleUpdateEntry MakeRemove(
      const Guid& id) noexcept {
    RuleUpdateEntry entry{};
    entry.operation = kRuleUpdateTypeRemove;
    entry.rule_id = id;
    return entry;
  }

  [[nodiscard]] static constexpr RuleUpdateEntry MakeEnable(
      const Guid& id) noexcept {
    RuleUpdateEntry entry{};
    entry.operation = kRuleUpdateTypeEnable;
    entry.rule_id = id;
    return entry;
  }

  [[nodiscard]] static constexpr RuleUpdateEntry MakeDisable(
      const Guid& id) noexcept {
    RuleUpdateEntry entry{};
    entry.operation = kRuleUpdateTypeDisable;
    entry.rule_id = id;
    return entry;
  }
};

static_assert(sizeof(RuleUpdateEntry) == 24,
              "ESP_RULE_UPDATE_ENTRY must be 24 bytes");
static_assert(alignof(RuleUpdateEntry) == 8,
              "ESP_RULE_UPDATE_ENTRY must be 8-byte aligned");
static_assert(offsetof(RuleUpdateEntry, rule) == 8, "ESP_RULE at +8");
static_assert(offsetof(RuleUpdateEntry, rule_id) == 8, "RuleId GUID at +8");

struct ClientRegisterDescriptor {
  Guid id{};
  const wchar_t* name = nullptr;
  const wchar_t* altitude = nullptr;
};

static_assert(offsetof(ClientRegisterDescriptor, name) == 16, "register +16");
static_assert(offsetof(ClientRegisterDescriptor, altitude) == 24,
              "register +24");
static_assert(sizeof(ClientRegisterDescriptor) == 32,
              "register descriptor size");

}  // namespace esptool::esp
