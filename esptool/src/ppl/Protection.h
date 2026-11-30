#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace esptool::ppl {

constexpr std::uint8_t kProtectionLevelAmPpl = 0x31u;
constexpr std::uint8_t kProtectionLevelAuditMask = 0xF7u;

// Matches wesp.sys ID=3012 `(PsProtection & 0xF7) == 0x31`, admitting both
// production AM-PPL (0x31) and audit-mode AM-PPL (0x39).
[[nodiscard]] constexpr bool IsAntimalwarePpl(std::uint8_t level) noexcept {
  return (level & kProtectionLevelAuditMask) == kProtectionLevelAmPpl;
}

// Decoded PS_PROTECTION value for a process.
struct ProtectionState {
  bool queried = false;
  long query_status = 0;
  std::uint8_t level = 0;
  std::uint8_t type = 0;
  std::uint8_t audit = 0;
  std::uint8_t signer = 0;

  [[nodiscard]] bool IsProtectedLight() const noexcept { return type == 1; }
  // Admits both 0x31 and audit-mode 0x39 per wesp.sys ID=3012.
  [[nodiscard]] bool IsAntimalwareLight() const noexcept {
    return ::esptool::ppl::IsAntimalwarePpl(level);
  }
  [[nodiscard]] bool IsAntimalwarePpl() const noexcept {
    return ::esptool::ppl::IsAntimalwarePpl(level);
  }
  [[nodiscard]] std::string Describe() const;
};

// Queries the protection state of the current process and of an arbitrary
// process identifier. Returns a zeroed state when the query fails.
[[nodiscard]] ProtectionState QueryCurrentProcess();
[[nodiscard]] ProtectionState QueryProcess(unsigned long process_id);

// Returns true when the process token can elevate.
[[nodiscard]] bool IsElevated();

// SystemCodeIntegrityInformation (class 0x67). Bit 0x2 is test signing;
// bit 0x400 is HvciKmciEnabled.
struct CodeIntegrityState {
  bool queried = false;
  unsigned options = 0;
  long query_status = 0;

  [[nodiscard]] bool TestSigning() const noexcept {
    return (options & 0x2u) != 0;
  }
  [[nodiscard]] bool IntegrityEnabled() const noexcept {
    return (options & 0x1u) != 0;
  }
  [[nodiscard]] bool HvciEnabled() const noexcept {
    return (options & 0x400u) != 0;
  }
  [[nodiscard]] std::string Describe() const;
};

[[nodiscard]] CodeIntegrityState QueryCodeIntegrity();

// HKLM Secure Boot state. queried is false when the firmware key is absent.
struct SecureBootState {
  bool queried = false;
  bool enabled = false;
  std::string error;
};

[[nodiscard]] SecureBootState QuerySecureBootEnabled();

// OS version + UBR state used to evaluate .9818+ IFEO WespPermissions support.
struct OsVersionState {
  bool queried = false;
  std::uint32_t major = 0;
  std::uint32_t minor = 0;
  std::uint32_t build = 0;
  std::uint32_t ubr = 0;

  // October 2026 (10D) servicing builds 26200.9818+ / 26300.9818+ implement
  // PspReadWespPermissionsFromIFEO; Canary build 29712 predates that backport.
  [[nodiscard]] constexpr bool SupportsIfeoWespPermissions() const noexcept {
    if (build == 26200u || build == 26300u) {
      return ubr >= 9818u;
    }
    if (build == 29712u) {
      return false;
    }
    return build > 29712u;
  }
};

[[nodiscard]] OsVersionState QueryOsVersion();

// IFEO WespPermissions debug process tagging snapshot
// (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions).
struct IfeoWespState {
  std::string image_name;
  bool key_present = false;
  bool value_present = false;
  bool valid_dword = false;
  std::uint32_t permissions = 0;
  OsVersionState os_version{};
  bool hvci_enabled = false;
  bool test_signing = false;
  bool secure_boot_enabled = false;
  std::string error;

  [[nodiscard]] std::string Describe() const;
  [[nodiscard]] std::string CompatibilityNote() const;
};

// Extracts the trailing executable filename (e.g. "esptool.exe") from a path.
[[nodiscard]] std::wstring ExtractImageFileName(std::wstring_view image_or_path);

// Validates that an IFEO target image name is a bare executable filename with
// no path separators, NULs, or relative traversal segments.
[[nodiscard]] bool IsValidIfeoImageName(std::wstring_view exe_name) noexcept;

// Inspects HKLM\...\Image File Execution Options\<exe_name>\WespPermissions.
// When exe_name is empty, inspects the current executable basename.
[[nodiscard]] IfeoWespState QueryIfeoWespPermissions(
    std::wstring_view exe_name = {});

enum class IfeoTagAction {
  SetRestricted = 1,
  SetFull = 2,
  Clear = 3,
};

struct ParsedIfeoTagSpec {
  std::wstring image_name;
  IfeoTagAction action = IfeoTagAction::Clear;
};

// Parses "<exe>:<1|2|restricted|monitoring|full|clear>".
[[nodiscard]] bool ParseIfeoTagSpec(std::string_view spec,
                                    ParsedIfeoTagSpec& out,
                                    std::string& error);

// Applies a parsed IFEO WespPermissions configuration (creating/updating
// WespPermissions REG_DWORD 1|2, or deleting WespPermissions and removing the
// IFEO <exe> subkey if it becomes empty).
[[nodiscard]] bool ApplyIfeoTag(const ParsedIfeoTagSpec& parsed,
                                IfeoWespState& out_state,
                                std::string& error);

}  // namespace esptool::ppl
