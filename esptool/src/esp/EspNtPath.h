#pragma once

#include <string>
#include <string_view>

namespace esptool::esp {

inline constexpr std::string_view kNtPathPrefix = "$nt:";
inline constexpr std::string_view kRegPathPrefix = "$reg:";

[[nodiscard]] bool LooksLikeNtPathPrefix(std::string_view value) noexcept;
[[nodiscard]] bool LooksLikeRegPathPrefix(std::string_view value) noexcept;
[[nodiscard]] bool LooksLikeRegistryHivePrefix(std::string_view value) noexcept;

[[nodiscard]] inline bool LooksLikeNtDevicePath(std::string_view value) noexcept {
  auto starts_with_ci = [](std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) {
      return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
      const char a =
          (s[i] >= 'A' && s[i] <= 'Z') ? static_cast<char>(s[i] - 'A' + 'a') : s[i];
      const char b = (prefix[i] >= 'A' && prefix[i] <= 'Z')
                         ? static_cast<char>(prefix[i] - 'A' + 'a')
                         : prefix[i];
      if (a != b) {
        return false;
      }
    }
    return true;
  };
  return starts_with_ci(value, "\\Device\\") ||
         starts_with_ci(value, "\\REGISTRY\\") ||
         starts_with_ci(value, "\\SystemRoot\\") ||
         starts_with_ci(value, "\\??\\") ||
         starts_with_ci(value, "\\DosDevices\\") ||
         starts_with_ci(value, "\\GLOBAL??\\") ||
         starts_with_ci(value, "\\BaseNamedObjects\\") ||
         starts_with_ci(value, "\\Sessions\\");
}

// QueryDosDevice of the drive letter, then the remainder of the Win32 path.
// Volume N is discovered at run time.
[[nodiscard]] std::wstring ExpandWin32ToNtDevice(std::string_view win32);

[[nodiscard]] std::wstring ExpandFilterValue(std::string_view value,
                                             bool is_registry_nt_path = false);

// HKLM\Software -> \Registry\Machine\Software. Already-NT paths are unchanged.
[[nodiscard]] std::wstring ExpandRegistryPath(std::string_view value);

}  // namespace esptool::esp
