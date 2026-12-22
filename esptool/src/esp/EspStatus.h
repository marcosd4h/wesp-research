#pragma once

#include <cstdint>
#include <string>

#include "esp/EspTypes.h"

namespace esptool::esp {

// HRESULT success and failure predicates.
[[nodiscard]] constexpr bool Succeeded(EspResult result) noexcept {
  return result >= 0;
}

[[nodiscard]] constexpr bool Failed(EspResult result) noexcept {
  return result < 0;
}

// Converts an NTSTATUS value to the corresponding HRESULT (HRESULT_FROM_NT).
[[nodiscard]] constexpr EspResult NtStatusToResult(
    std::uint32_t status) noexcept {
  constexpr std::uint32_t kFacilityNtBit = 0x10000000u;
  return status == 0u ? kOk
                      : static_cast<EspResult>(status | kFacilityNtBit);
}

// Human-readable name for the HRESULT values the client library returns.
[[nodiscard]] std::string DescribeResult(EspResult result);

// Compact hex form, for example "0x80070057".
[[nodiscard]] std::string HexResult(EspResult result);

}  // namespace esptool::esp
