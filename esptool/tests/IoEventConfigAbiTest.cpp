#include <doctest.h>

#include <array>
#include <cstdint>

#include "esp/EspEventConfigAbi.h"
#include "esp/EspEventIds.h"
#include "esp/EspIoConfigAbi.h"
#include "esp/EspRuleAbi.h"

TEST_CASE("CfgQuerySlot count and ptr add 16 and 24 to include") {
  using esptool::esp::CfgQuerySlot;

  CHECK(CfgQuerySlot{0}.count() == 16);
  CHECK(CfgQuerySlot{0}.ptr() == 24);

  const CfgQuerySlot slot{48};
  CHECK(slot.include == 48);
  CHECK(slot.count() == 64);
  CHECK(slot.ptr() == 72);
}

TEST_CASE("PipeCreate (5000) and MailslotCreate (6000) use include offset 1416 while FoUnionPipe stays 1096") {
  using namespace esptool::esp;

  CHECK(kCfgFoUnionPipeIncludeOffset == 1096);
  CHECK(kCfgPipeCreateConfigBase == 1384);
  CHECK(kCfgPipeCreateFilterOffset == 1392);
  CHECK(kCfgPipeCreateIncludeOffset == 1416);
  CHECK(kCfgPipeCreateQueryCountOffset == 1432);
  CHECK(kCfgPipeCreateQueryPtrOffset == 1440);

  CHECK(kCfgMailslotConfigBase == 1384);
  CHECK(kCfgMailslotFilterOffset == 1392);
  CHECK(kCfgMailslotIncludeOffset == 1416);
  CHECK(kCfgMailslotQueryCountOffset == 1432);
  CHECK(kCfgMailslotQueryPtrOffset == 1440);

  CHECK(sizeof(EspPropertyBindingRaw) == 16);
  CHECK(sizeof(EspContextKeyConfigRaw) == 16);
  CHECK(sizeof(FoIoConfigBlob) == 2048);
}

TEST_CASE("Needs* config predicates match a numeric event matrix") {
  using namespace esptool::esp;

  CHECK(NeedsProcessCreateConfig(kEventProcessCreate));
  CHECK_FALSE(NeedsProcessCreateConfig(0));
  CHECK_FALSE(NeedsProcessCreateConfig(kEventProcessTerminate));
  CHECK_FALSE(NeedsProcessCreateConfig(kEventProcessLoadImage));

  CHECK(NeedsProcessConfig(kEventProcessTerminate));
  CHECK_FALSE(NeedsProcessConfig(kEventProcessCreate));

  CHECK(NeedsImageLoadConfig(kEventProcessLoadImage));
  CHECK_FALSE(NeedsImageLoadConfig(kEventProcessCreate));

  CHECK(RestrictPipeTarget(kEventPipeCreate));
  CHECK_FALSE(RestrictPipeTarget(kEventFoCreate));
}

TEST_CASE("EventModifyKindForEvent maps OB (1,2), FO (3), FS_QUERY_OPEN (4), and 0 otherwise") {
  using namespace esptool::esp;

  CHECK(EventModifyKindForEvent(kEventObCreateHandle) == 1);
  CHECK(EventModifyKindForEvent(kEventObDuplicateHandle) == 2);
  CHECK(EventModifyKindForEvent(kEventFoCreate) == 3);
  CHECK(EventModifyKindForEvent(kEventFsQueryOpen) == 4);
  CHECK(EventModifyKindForEvent(0) == 0);
  CHECK(EventModifyKindForEvent(kEventThreadCreate) == 0);
  CHECK(EventModifyKindForEvent(kEventProcessCreate) == 0);
  CHECK(EventModifyKindForEvent(kEventPipeCreate) == 0);
  CHECK(EventModifyKindForEvent(kEventRegCreateKey) == 0);
}

TEST_CASE("SupportsEnforcePayload covers all 33 capability-0x02 BLOCK events natively and excludes the 13 non-BLOCK events") {
  using namespace esptool::esp;

  constexpr std::array<std::uint32_t, 33> kBlockEvents = {
      1000, 2000, 2001, 2002, 2003, 3000, 3001, 3002, 3003, 3004, 3005,
      3006, 3008, 4000, 4002, 5000, 6000, 7000, 7001, 7002, 7003, 7004,
      7005, 7006, 7007, 7008, 7009, 7010, 7011, 7012, 7013, 7014, 9000,
  };
  for (const std::uint32_t ev : kBlockEvents) {
    INFO(ev);
    CHECK(SupportsEnforcePayload(ev));
  }

  constexpr std::array<std::uint32_t, 14> kNonBlockEvents = {
      0, 1, 2, 3, 1001, 1002, 2004, 3007, 3009, 3010, 3011, 4001, 8000, 8001,
  };
  for (const std::uint32_t ev : kNonBlockEvents) {
    INFO(ev);
    CHECK_FALSE(SupportsEnforcePayload(ev));
  }
}
