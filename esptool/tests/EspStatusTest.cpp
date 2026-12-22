#include <doctest.h>

#include "esp/EspStatus.h"

TEST_CASE("NtStatusToResult implements HRESULT_FROM_NT") {
  using esptool::esp::EspResult;
  using esptool::esp::Failed;
  using esptool::esp::NtStatusToResult;
  using esptool::esp::Succeeded;
  using esptool::esp::kNtStatusErrorMask;
  using esptool::esp::kOk;

  CHECK(NtStatusToResult(0u) == kOk);
  CHECK(Succeeded(NtStatusToResult(0u)));
  CHECK(NtStatusToResult(0x00000103u) == static_cast<EspResult>(0x10000103u));
  CHECK(NtStatusToResult(0xC0000005u) == static_cast<EspResult>(0xD0000005u));
  CHECK(NtStatusToResult(0xC0000022u) == static_cast<EspResult>(0xD0000022u));
  CHECK(Failed(NtStatusToResult(0xC0000022u)));
  CHECK(NtStatusToResult(kNtStatusErrorMask) ==
        static_cast<EspResult>(kNtStatusErrorMask | 0x10000000u));
}

TEST_CASE("DescribeResult maps E_NOTIMPL and returns HRESULT for unknown codes") {
  using esptool::esp::DescribeResult;
  using esptool::esp::EspResult;
  using esptool::esp::kNotImplemented;

  CHECK(DescribeResult(kNotImplemented) == "E_NOTIMPL");
  CHECK(DescribeResult(static_cast<EspResult>(0x8000FFFFu)) == "HRESULT");
  CHECK(DescribeResult(1) == "HRESULT");
}

TEST_CASE("HexResult formats kInvalidArg as uppercase 8-digit hex") {
  using esptool::esp::HexResult;
  using esptool::esp::kInvalidArg;
  using esptool::esp::kOk;
  using esptool::esp::kStatusAccessViolation;

  CHECK(HexResult(kInvalidArg) == "0x80070057");
  CHECK(HexResult(kOk) == "0x00000000");
  CHECK(HexResult(kStatusAccessViolation) == "0xC0000005");
}
