#include <doctest.h>

#include <cstring>
#include <optional>

#include "esp/EspRuleAbi.h"

TEST_CASE("ActionNeedsQueue is true for mandatory queue actions 0, 1, and 2") {
  using namespace esptool::esp;

  CHECK(ActionNeedsQueue(0));
  CHECK(ActionNeedsQueue(kActionNotify));
  CHECK(ActionNeedsQueue(kActionNotifyOnCompletion));
  CHECK(ActionNeedsQueue(0x100000001ull));
}

TEST_CASE("ActionNeedsQueue is false by default for non-queue actions 3..9 and optional on 5 and 6") {
  using namespace esptool::esp;

  CHECK_FALSE(ActionNeedsQueue(kActionNoNotify));
  CHECK_FALSE(ActionNeedsQueue(kActionIgnore));
  CHECK_FALSE(ActionNeedsQueue(kActionBlock));
  CHECK_FALSE(ActionNeedsQueue(kActionAllow));
  CHECK_FALSE(ActionNeedsQueue(kActionMatchSubrules));
  CHECK_FALSE(ActionNeedsQueue(kActionContinueMatchingNextRule));
  CHECK_FALSE(ActionNeedsQueue(kActionContinueMatchingNextSubrule));

  // Optional notify="true" allocates a queue on Action 5 (+1120) and Action 6 (+1112),
  // while keeping Action 8 non-queue.
  CHECK(ActionNeedsQueueFor(0, "block", true));
  CHECK(ActionNeedsQueueFor(0, "allow", true));
  CHECK_FALSE(ActionNeedsQueueFor(0, "continue-rule", true));
}

TEST_CASE("ParseActionName and ActionSelectorForName cover all 9 official ESP_RULE_ACTION values") {
  using namespace esptool::esp;

  CHECK(kActionDeny == kActionBlock);
  CHECK(kActionAllow == 6u);
  CHECK(ActionSelectorForName("notify", 99u) == 1u);
  CHECK(ActionSelectorForName("notify-on-completion", 99u) == 2u);
  CHECK(ActionSelectorForName("no-notify", 99u) == 3u);
  CHECK(ActionSelectorForName("ignore", 99u) == 4u);
  CHECK(ActionSelectorForName("suppress", 99u) == 4u);
  CHECK(ActionSelectorForName("block", 99u) == 5u);
  CHECK(ActionSelectorForName("deny", 99u) == 5u);
  CHECK(ActionSelectorForName("allow", 99u) == 6u);
  CHECK(ActionSelectorForName("match-subrules", 99u) == 7u);
  CHECK(ActionSelectorForName("continue-rule", 99u) == 8u);
  CHECK(ActionSelectorForName("continue-subrule", 99u) == 9u);
  CHECK(ActionSelectorForName("unknown", 9u) == 9u);

  CHECK(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{1}));
  CHECK(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{2}));
  CHECK_FALSE(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{5}));
  CHECK(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{5}, true));
  CHECK_FALSE(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{6}));
  CHECK(ResolvedActionNeedsQueue(0, "", std::optional<std::uint32_t>{6}, true));
}

TEST_CASE("RuleUpdateEntry encodes ESP_RULE at +8 for 1..2 and 16B GUID at +8..+23 for 3..5") {
  using namespace esptool::esp;

  void* fake_rule = reinterpret_cast<void*>(0x1122334455667788ull);
  const RuleUpdateEntry add = RuleUpdateEntry::MakeAdd(fake_rule);
  CHECK(add.operation == kRuleUpdateTypeAdd);
  CHECK(add.rule == fake_rule);

  const RuleUpdateEntry rep = RuleUpdateEntry::MakeAddOrReplace(fake_rule);
  CHECK(rep.operation == kRuleUpdateTypeAddOrReplace);
  CHECK(rep.rule == fake_rule);

  Guid gid{};
  gid.data1 = 0xDEADBEEFu;
  gid.data2 = 0x1234u;
  gid.data3 = 0x5678u;
  gid.data4[7] = 0x99u;

  const RuleUpdateEntry rem = RuleUpdateEntry::MakeRemove(gid);
  CHECK(rem.operation == kRuleUpdateTypeRemove);
  CHECK(std::memcmp(reinterpret_cast<const std::byte*>(&rem) + 8, &gid, 16) == 0);

  const RuleUpdateEntry ena = RuleUpdateEntry::MakeEnable(gid);
  CHECK(ena.operation == kRuleUpdateTypeEnable);
  CHECK(std::memcmp(reinterpret_cast<const std::byte*>(&ena) + 8, &gid, 16) == 0);

  const RuleUpdateEntry dis = RuleUpdateEntry::MakeDisable(gid);
  CHECK(dis.operation == kRuleUpdateTypeDisable);
  CHECK(std::memcmp(reinterpret_cast<const std::byte*>(&dis) + 8, &gid, 16) == 0);

  CHECK(ValidateAccessMaskModification({0x80u, 0x2u}));
  CHECK_FALSE(ValidateAccessMaskModification({0x82u, 0x2u}));
}
