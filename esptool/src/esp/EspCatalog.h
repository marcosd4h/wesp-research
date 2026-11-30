#pragma once

#include <array>
#include <cstddef>

namespace esptool::esp {

inline constexpr const char* kUntypedFilterExport = "EspCreateFilter";

inline constexpr auto kTypedFilterExports = std::to_array<const char*>({
    "",
    "EspCreateClientFilter",
    "EspCreateDesktopFilter",
    "EspCreateDiskFilter",
    "EspCreateEventFilter",
    "EspCreateFileFilter",
    "EspCreateFileObjectFilter",
    "EspCreateFileStreamFilter",
    "EspCreateRegistryKeyFilter",
    "EspCreateRegistryKeyObjectFilter",
    "EspCreateProcessFilter",
    "EspCreateThreadFilter",
    "EspCreateTokenFilter",
    "EspCreateVolumeFilter",
    "EspCreatePipeFilter",
    "EspCreateMailslotFilter",
    "EspCreateKtmTransactionFilter",
});

[[nodiscard]] constexpr const char* FilterCreateExportForSelector(
    std::size_t selector) noexcept {
  if (selector == 0) {
    return kUntypedFilterExport;
  }
  if (selector < kTypedFilterExports.size()) {
    return kTypedFilterExports[selector];
  }
  return nullptr;
}

inline constexpr auto kPropertyQueryExports = std::to_array<const char*>({
    "EspQueryClientProperties",
    "EspQueryDesktopProperties",
    "EspQueryDiskProperties",
    "EspQueryFileObjectProperties",
    "EspQueryFileProperties",
    "EspQueryFileStreamProperties",
    "EspQueryKtmTransactionProperties",
    "EspQueryMailslotProperties",
    "EspQueryPipeProperties",
    "EspQueryProcessProperties",
    "EspQueryRegistryKeyObjectProperties",
    "EspQueryRegistryKeyProperties",
    "EspQueryThreadProperties",
    "EspQueryTokenProperties",
    "EspQueryVolumeProperties",
});

}  // namespace esptool::esp
