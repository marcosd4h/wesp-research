#include <doctest.h>

#include <array>
#include <cstdint>

#include "esp/EspEventIds.h"

TEST_CASE("IsSparseEventType covers all 46 active WESP event IDs") {
  using esptool::esp::IsSparseEventType;

  constexpr std::array<std::uint32_t, 46> kActiveEvents = {
      1,    2,    3,    1000, 1001, 1002, 2000, 2001, 2002, 2003, 2004, 3000,
      3001, 3002, 3003, 3004, 3005, 3006, 3007, 3008, 3009, 3010, 3011, 4000,
      4001, 4002, 5000, 6000, 7000, 7001, 7002, 7003, 7004, 7005, 7006, 7007,
      7008, 7009, 7010, 7011, 7012, 7013, 7014, 8000, 8001, 9000,
  };
  for (const std::uint32_t ev : kActiveEvents) {
    INFO(ev);
    CHECK(IsSparseEventType(ev));
  }
}

TEST_CASE("IsSparseEventType rejects 0, gaps, and out-of-range identifiers") {
  using esptool::esp::IsSparseEventType;

  CHECK_FALSE(IsSparseEventType(0));
  CHECK_FALSE(IsSparseEventType(4));
  CHECK_FALSE(IsSparseEventType(12));
  CHECK_FALSE(IsSparseEventType(30));
  CHECK_FALSE(IsSparseEventType(999));
  CHECK_FALSE(IsSparseEventType(1003));
  CHECK_FALSE(IsSparseEventType(2005));
  CHECK_FALSE(IsSparseEventType(3012));
  CHECK_FALSE(IsSparseEventType(4003));
  CHECK_FALSE(IsSparseEventType(5001));
  CHECK_FALSE(IsSparseEventType(6001));
  CHECK_FALSE(IsSparseEventType(7015));
  CHECK_FALSE(IsSparseEventType(8002));
  CHECK_FALSE(IsSparseEventType(8999));
  CHECK_FALSE(IsSparseEventType(9001));
}

TEST_CASE("IsRegistryEventType is true only for 7000 through 7014") {
  using esptool::esp::IsRegistryEventType;

  CHECK_FALSE(IsRegistryEventType(6999));
  for (std::uint32_t ev = 7000; ev <= 7014; ++ev) {
    CHECK(IsRegistryEventType(ev));
  }
  CHECK_FALSE(IsRegistryEventType(7015));
}

TEST_CASE("IsFoIoEvent is true only for 2000 through 2004") {
  using esptool::esp::IsFoIoEvent;

  CHECK_FALSE(IsFoIoEvent(1999));
  for (std::uint32_t ev = 2000; ev <= 2004; ++ev) {
    CHECK(IsFoIoEvent(ev));
  }
  CHECK_FALSE(IsFoIoEvent(2005));
}

TEST_CASE("IsPipeEventType is true only for 2001 and 5000") {
  using esptool::esp::IsPipeEventType;

  CHECK_FALSE(IsPipeEventType(2000));
  CHECK(IsPipeEventType(2001));
  CHECK_FALSE(IsPipeEventType(2002));
  CHECK(IsPipeEventType(5000));
  CHECK_FALSE(IsPipeEventType(5001));
}

TEST_CASE("NeedsTypedIoConfig covers FO, FS, Volume I/O, PipeCreate 5000, and MailslotCreate 6000") {
  using esptool::esp::NeedsTypedIoConfig;

  for (std::uint32_t ev = 2000; ev <= 2004; ++ev) {
    CHECK(NeedsTypedIoConfig(ev));
  }
  for (std::uint32_t ev = 3000; ev <= 3009; ++ev) {
    CHECK(NeedsTypedIoConfig(ev));
  }
  CHECK(NeedsTypedIoConfig(4000));
  CHECK(NeedsTypedIoConfig(4002));
  CHECK(NeedsTypedIoConfig(5000));
  CHECK(NeedsTypedIoConfig(6000));

  // KTM (3010..3011) and VolumeDismount (4001) do NOT embed IoOperationConfig.
  CHECK_FALSE(NeedsTypedIoConfig(3010));
  CHECK_FALSE(NeedsTypedIoConfig(3011));
  CHECK_FALSE(NeedsTypedIoConfig(4001));
  CHECK_FALSE(NeedsTypedIoConfig(1000));
  CHECK_FALSE(NeedsTypedIoConfig(7000));
  CHECK_FALSE(NeedsTypedIoConfig(8000));
  CHECK_FALSE(NeedsTypedIoConfig(9000));
}
