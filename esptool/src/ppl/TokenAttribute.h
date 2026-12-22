#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "util/UniqueHandle.h"

namespace esptool::ppl {

// Permission values decoded by wesp.sys (`ID=3012`). Strictly 1 (Restricted /
// Monitoring) or 2 (Full). Any other numeric claim in `WESP://Permission` is
// rejected fail-closed.
constexpr unsigned kWespPermissionRestricted = 1u;
constexpr unsigned kWespPermissionFull = 2u;
static_assert(kWespPermissionRestricted == 1u,
              "wesp.sys ID=3012 compares Restricted permission to 1");
static_assert(kWespPermissionFull == 2u,
              "wesp.sys ID=3012 compares Full permission to 2");

// Retail ClientId.Data1 discriminator (`'MVI\0'`). Validated on `ClientId.Data1`
// (`(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` under `!testsigning`),
// NEVER stamped into `WESP://Permission`.
constexpr std::uint32_t kMviClientGuidData1 = 0x4D564900u;
static_assert(kMviClientGuidData1 == 0x4D564900u,
              "wesp.sys ID=3012 compares ClientId.Data1 to 0x4D564900");

// Kernel claim flags on WESP://Permission:
// CLAIM_SECURITY_ATTRIBUTE_NON_INHERITABLE (0x01) | SYSTEM (0x40) = 0x41.
constexpr std::uint32_t kWespClaimFlagsDefault = 0x41u;
constexpr std::uint32_t kWespClaimsVersion1 = 1u;

// 16-byte WESP_CLAIMS_V1 payload stored in CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE.
struct WespClaimsV1 {
  std::uint32_t version = kWespClaimsVersion1;
  std::uint32_t permissions = 0;
  std::uint32_t debug_attributes = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(WespClaimsV1) == 16, "WESP_CLAIMS_V1 must be 16 bytes");
static_assert(offsetof(WespClaimsV1, version) == 0);
static_assert(offsetof(WespClaimsV1, permissions) == 4);
static_assert(offsetof(WespClaimsV1, debug_attributes) == 8);
static_assert(offsetof(WespClaimsV1, reserved) == 12);

[[nodiscard]] constexpr bool IsValidWespPermissionValue(
    unsigned permission) noexcept {
  return permission == kWespPermissionRestricted ||
         permission == kWespPermissionFull;
}

inline constexpr wchar_t kWespPermissionAttributeName[] = L"WESP://Permission";
inline constexpr char kWespPermissionClaim[] = "WESP://Permission";

// Snapshot of the WESP://Permission record (`WESP_CLAIMS_V1`) on a token.
struct TokenAttributeState {
  bool queried = false;
  bool present = false;
  unsigned permission = 0;
  std::uint32_t version = 0;
  std::uint32_t debug_attributes = 0;
  std::uint32_t reserved = 0;
  std::uint32_t flags = 0;
  long query_status = 0;

  [[nodiscard]] std::string Describe() const;
};

// Decodes one NtQueryInformationToken(TokenSecurityAttributes) buffer by
// walking TOKEN_SECURITY_ATTRIBUTES_INFORMATION and TOKEN_SECURITY_ATTRIBUTE_V1
// struct offsets with strict bounds validation inside `data`. Completely immune
// to 64-bit user-mode heap pointers (`0x00000001'xxxxxxxx`).
[[nodiscard]] bool DecodeWespPermissionBlob(std::span<const std::byte> data,
                                            TokenAttributeState& out);

struct PrivilegeState {
  bool present = false;
  bool enabled = false;
};

// Enables a privilege on the current process token. Returns false when the
// privilege is absent or AdjustTokenPrivileges fails.
[[nodiscard]] bool EnablePrivilege(std::wstring_view name, std::string& error);

// Present/enabled snapshot of a named privilege on the current primary token.
[[nodiscard]] PrivilegeState QueryPrivilege(std::wstring_view name);

// True when the current process token is NT AUTHORITY\SYSTEM.
[[nodiscard]] bool IsSystemAccount();

// Prerequisite for mutating WESP://Permission: the process must already be
// NT AUTHORITY\SYSTEM and must hold SeTcbPrivilege. Enables TCB when present.
[[nodiscard]] bool RequireSystemWithTcb(std::string& error);

// Adds or replaces WESP://Permission (`WESP_CLAIMS_V1`, strictly 1 or 2) on
// the current primary token.
[[nodiscard]] bool SetWespPermission(unsigned permission, std::string& error);

// Deletes the named WESP://Permission record from the current primary token.
// Fails with NTSTATUS STATUS_NOT_FOUND (0xC0000225) when the claim is absent.
[[nodiscard]] bool DeleteWespPermission(std::string& error);

// Reads the current primary token and reports whether WESP://Permission exists.
[[nodiscard]] bool QueryWespPermission(TokenAttributeState& out,
                                       std::string& error);

// OpenProcessToken on the current process. Empty when the open fails.
[[nodiscard]] UniqueHandle OpenCurrentToken(DWORD access);

}  // namespace esptool::ppl
