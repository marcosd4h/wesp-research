// Token privilege and WESP://Permission (`WESP_CLAIMS_V1`) stamp & struct walker.
// PhntUser.h stays in this .cpp. TokenAttribute.h has no PHNT dependency.

#include "ppl/TokenAttribute.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "esp/PhntUser.h"
#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"

namespace esptool::ppl {
namespace {

constexpr std::size_t kQueryBufferSlop = 64;
constexpr NTSTATUS kStatusNotFound = static_cast<NTSTATUS>(0xC0000225L);

static_assert(sizeof(TOKEN_SECURITY_ATTRIBUTES_INFORMATION) == 16);
static_assert(sizeof(TOKEN_SECURITY_ATTRIBUTE_V1) == 40);
static_assert(sizeof(TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE) == 16);
static_assert((TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE |
               TOKEN_SECURITY_ATTRIBUTE_SYSTEM) == kWespClaimFlagsDefault);

// Handwritten GetProcAddress aliases. Do not decltype(&NtSetInformationToken)
// (static import).
using NtSetInformationTokenFn = NTSTATUS(NTAPI*)(HANDLE,
                                                 TOKEN_INFORMATION_CLASS, PVOID,
                                                 ULONG);
using NtQueryInformationTokenFn = NTSTATUS(NTAPI*)(HANDLE,
                                                   TOKEN_INFORMATION_CLASS,
                                                   PVOID, ULONG, PULONG);

[[nodiscard]] std::string StatusHex(NTSTATUS status) {
  return std::format("0x{:08X}", static_cast<unsigned>(status));
}

using text::Win32Message;

[[nodiscard]] NtSetInformationTokenFn SetFn() {
  static const NtSetInformationTokenFn fn =
      NtdllProc<NtSetInformationTokenFn>("NtSetInformationToken");
  return fn;
}

[[nodiscard]] NtQueryInformationTokenFn QueryFn() {
  static const NtQueryInformationTokenFn fn =
      NtdllProc<NtQueryInformationTokenFn>("NtQueryInformationToken");
  return fn;
}

[[nodiscard]] bool ReadTokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS info,
                                 std::vector<std::byte>& buffer) {
  DWORD needed = 0;
  GetTokenInformation(token, info, nullptr, 0, &needed);
  if (needed == 0) {
    return false;
  }
  buffer.resize(needed);
  return GetTokenInformation(token, info, buffer.data(), needed, &needed) !=
         FALSE;
}

[[nodiscard]] UNICODE_STRING MakeName(
    std::array<wchar_t, std::size(kWespPermissionAttributeName)>& storage) {
  std::ranges::copy(kWespPermissionAttributeName, storage.begin());
  UNICODE_STRING name{};
  // 17 wchar characters, not including the NUL (0x22 bytes).
  static_assert(
      (std::size(kWespPermissionAttributeName) - 1) * sizeof(wchar_t) == 0x22);
  name.Length = static_cast<USHORT>((storage.size() - 1) * sizeof(wchar_t));
  name.MaximumLength = name.Length;
  name.Buffer = storage.data();
  return name;
}

[[nodiscard]] NTSTATUS ApplyOperation(
    HANDLE token, unsigned permission,
    TOKEN_SECURITY_ATTRIBUTE_OPERATION operation) {
  NtSetInformationTokenFn set = SetFn();
  if (set == nullptr) {
    return STATUS_ENTRYPOINT_NOT_FOUND;
  }

  WespClaimsV1 claims{};
  claims.version = kWespClaimsVersion1;
  claims.permissions = permission;
  claims.debug_attributes = 0;
  claims.reserved = 0;

  TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE value{};
  value.Value = &claims;
  value.ValueLength = static_cast<ULONG>(sizeof(claims));

  std::array<wchar_t, std::size(kWespPermissionAttributeName)> name_storage{};
  TOKEN_SECURITY_ATTRIBUTE_V1 attr{};
  attr.Name = MakeName(name_storage);
  attr.ValueType = TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING;
  attr.Flags = kWespClaimFlagsDefault;
  attr.ValueCount = 1;
  attr.Values.OctetString = &value;

  TOKEN_SECURITY_ATTRIBUTES_INFORMATION info{};
  info.Version = TOKEN_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1;
  info.AttributeCount = 1;
  info.AttributeV1 = &attr;

  TOKEN_SECURITY_ATTRIBUTE_OPERATION op = operation;
  TOKEN_SECURITY_ATTRIBUTES_AND_OPERATION_INFORMATION set_info{};
  set_info.Attributes = &info;
  set_info.Operations = &op;
  return set(token, TokenSecurityAttributes, &set_info, sizeof(set_info));
}

}  // namespace

UniqueHandle OpenCurrentToken(DWORD access) {
  HANDLE raw = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), access, &raw)) {
    return {};
  }
  return UniqueHandle(raw);
}

std::string TokenAttributeState::Describe() const {
  if (!queried) {
    return "not queried";
  }
  if (!present) {
    return std::format("absent (query {})", StatusHex(query_status));
  }
  if (permission == kWespPermissionFull) {
    return std::format("present full ({}, flags=0x{:02X}, debug={})",
                       permission, flags, debug_attributes);
  }
  if (permission == kWespPermissionRestricted) {
    return std::format("present restricted ({}, flags=0x{:02X}, debug={})",
                       permission, flags, debug_attributes);
  }
  return std::format("present value={} (flags=0x{:02X}, debug={})", permission,
                     flags, debug_attributes);
}

bool EnablePrivilege(std::wstring_view name, std::string& error) {
  error.clear();
  UniqueHandle token = OpenCurrentToken(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY);
  if (!token) {
    error = Win32Message("OpenProcessToken failed", GetLastError());
    return false;
  }
  const std::wstring owned(name);
  LUID luid{};
  if (!LookupPrivilegeValueW(nullptr, owned.c_str(), &luid)) {
    error = Win32Message("LookupPrivilegeValue failed", GetLastError());
    return false;
  }
  TOKEN_PRIVILEGES privileges{};
  privileges.PrivilegeCount = 1;
  privileges.Privileges[0].Luid = luid;
  privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  const BOOL adjusted = AdjustTokenPrivileges(
      token.get(), FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
  const DWORD failure = GetLastError();
  if (adjusted == FALSE || failure == ERROR_NOT_ALL_ASSIGNED) {
    error = Win32Message("AdjustTokenPrivileges failed", failure);
    return false;
  }
  return true;
}

PrivilegeState QueryPrivilege(std::wstring_view name) {
  PrivilegeState state;
  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY);
  if (!token) {
    return state;
  }
  const std::wstring owned(name);
  LUID luid{};
  if (!LookupPrivilegeValueW(nullptr, owned.c_str(), &luid)) {
    return state;
  }
  std::vector<std::byte> buffer;
  if (!ReadTokenInfo(token.get(), TokenPrivileges, buffer)) {
    return state;
  }

  const auto* privileges = reinterpret_cast<TOKEN_PRIVILEGES*>(buffer.data());
  for (DWORD index = 0; index < privileges->PrivilegeCount; ++index) {
    const LUID_AND_ATTRIBUTES& entry = privileges->Privileges[index];
    if (entry.Luid.LowPart == luid.LowPart &&
        entry.Luid.HighPart == luid.HighPart) {
      state.present = true;
      state.enabled = (entry.Attributes & SE_PRIVILEGE_ENABLED) != 0;
      return state;
    }
  }
  return state;
}

bool RequireSystemWithTcb(std::string& error) {
  error.clear();
  if (!IsSystemAccount()) {
    error = "this command requires a process launched as NT AUTHORITY\\SYSTEM";
    return false;
  }
  if (!QueryPrivilege(SE_TCB_NAME).present) {
    error = "this command requires SeTcbPrivilege on the process token";
    return false;
  }
  if (!EnablePrivilege(SE_TCB_NAME, error)) {
    error = std::format(
        "SeTcbPrivilege is present but could not be enabled: {}", error);
    return false;
  }
  return true;
}

bool IsSystemAccount() {
  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY);
  if (!token) {
    return false;
  }
  std::vector<std::byte> buffer;
  if (!ReadTokenInfo(token.get(), TokenUser, buffer)) {
    return false;
  }

  std::array<std::byte, SECURITY_MAX_SID_SIZE> system_sid{};
  DWORD sid_size = static_cast<DWORD>(system_sid.size());
  auto* sid = reinterpret_cast<PSID>(system_sid.data());
  if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, sid, &sid_size)) {
    return false;
  }
  const auto* user = reinterpret_cast<TOKEN_USER*>(buffer.data());
  return EqualSid(user->User.Sid, sid) != FALSE;
}

bool SetWespPermission(unsigned permission, std::string& error) {
  error.clear();
  if (!IsValidWespPermissionValue(permission)) {
    error = std::format(
        "invalid {} value {} (only 1=restricted or 2=full is valid)",
        kWespPermissionClaim, permission);
    return false;
  }
  std::string privilege_error;
  const bool have_tcb = EnablePrivilege(SE_TCB_NAME, privilege_error);

  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY | TOKEN_ADJUST_DEFAULT);
  if (!token) {
    error = Win32Message("OpenProcessToken failed", GetLastError());
    return false;
  }

  NTSTATUS status = ApplyOperation(token.get(), permission,
                                   TOKEN_SECURITY_ATTRIBUTE_OPERATION_ADD);
  if (!NT_SUCCESS(status)) {
    status = ApplyOperation(token.get(), permission,
                            TOKEN_SECURITY_ATTRIBUTE_OPERATION_REPLACE);
  }
  if (!NT_SUCCESS(status)) {
    error = std::format("NtSetInformationToken failed {}", StatusHex(status));
    if (!have_tcb && !privilege_error.empty()) {
      error += std::format(" ({})", privilege_error);
    }
    return false;
  }
  TokenAttributeState verified;
  std::string query_error;
  if (!QueryWespPermission(verified, query_error) || !verified.present ||
      verified.permission != permission) {
    error = std::format("NtSetInformationToken succeeded but {} is {}",
                        kWespPermissionClaim, verified.Describe());
    if (!query_error.empty()) {
      error += std::format(" ({})", query_error);
    }
    return false;
  }
  return true;
}

bool DeleteWespPermission(std::string& error) {
  error.clear();
  std::string privilege_error;
  const bool have_tcb = EnablePrivilege(SE_TCB_NAME, privilege_error);

  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY | TOKEN_ADJUST_DEFAULT);
  if (!token) {
    error = Win32Message("OpenProcessToken failed", GetLastError());
    return false;
  }
  const NTSTATUS status =
      ApplyOperation(token.get(), kWespPermissionFull,
                     TOKEN_SECURITY_ATTRIBUTE_OPERATION_DELETE);
  if (!NT_SUCCESS(status)) {
    error = std::format("NtSetInformationToken(DELETE) failed {}",
                        StatusHex(status));
    if (!have_tcb && !privilege_error.empty()) {
      error += std::format(" ({})", privilege_error);
    }
    return false;
  }

  TokenAttributeState verified;
  std::string query_error;
  if (!QueryWespPermission(verified, query_error)) {
    error = std::format(
        "NtSetInformationToken(DELETE) succeeded but failed to re-query {}: {}",
        kWespPermissionClaim, query_error);
    return false;
  }
  if (verified.present) {
    error = std::format(
        "NtSetInformationToken(DELETE) succeeded but {} is still present: {}",
        kWespPermissionClaim, verified.Describe());
    return false;
  }
  return true;
}

bool QueryWespPermission(TokenAttributeState& out, std::string& error) {
  error.clear();
  out = TokenAttributeState{};
  NtQueryInformationTokenFn query = QueryFn();
  if (query == nullptr) {
    error = "NtQueryInformationToken is not available";
    return false;
  }

  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY);
  if (!token) {
    error = Win32Message("OpenProcessToken failed", GetLastError());
    return false;
  }

  ULONG needed = 0;
  NTSTATUS status =
      query(token.get(), TokenSecurityAttributes, nullptr, 0, &needed);
  out.query_status = status;
  if (needed == 0) {
    out.queried = true;
    if (status == kStatusNotFound || NT_SUCCESS(status)) {
      return true;
    }
    error = std::format("NtQueryInformationToken size probe failed {}",
                        StatusHex(status));
    return false;
  }

  std::vector<std::byte> buffer(static_cast<std::size_t>(needed) +
                                kQueryBufferSlop);
  ULONG got = 0;
  status = query(token.get(), TokenSecurityAttributes, buffer.data(),
                 static_cast<ULONG>(buffer.size()), &got);
  out.query_status = status;
  out.queried = true;
  if (status == kStatusNotFound) {
    return true;
  }
  if (!NT_SUCCESS(status)) {
    error = std::format("NtQueryInformationToken failed {}", StatusHex(status));
    return false;
  }

  if (!DecodeWespPermissionBlob(
          std::as_bytes(std::span(buffer.data(), static_cast<std::size_t>(got))),
          out)) {
    error = "malformed TOKEN_SECURITY_ATTRIBUTES_INFORMATION blob";
    return false;
  }
  return true;
}

bool DecodeWespPermissionBlob(std::span<const std::byte> data,
                              TokenAttributeState& out) {
  out.present = false;
  out.permission = 0;
  out.version = 0;
  out.debug_attributes = 0;
  out.reserved = 0;
  out.flags = 0;

  if (data.empty()) {
    out.queried = true;
    return true;
  }
  if (data.size() < sizeof(TOKEN_SECURITY_ATTRIBUTES_INFORMATION)) {
    return false;
  }

  const auto base_addr = reinterpret_cast<std::uintptr_t>(data.data());
  const std::size_t total_bytes = data.size();
  const auto range_within_blob = [&](const void* ptr,
                                     std::size_t byte_len) noexcept -> bool {
    if (ptr == nullptr) {
      return byte_len == 0;
    }
    const auto addr = reinterpret_cast<std::uintptr_t>(ptr);
    if (addr < base_addr) {
      return false;
    }
    const std::size_t offset = static_cast<std::size_t>(addr - base_addr);
    return offset <= total_bytes && byte_len <= (total_bytes - offset);
  };

  TOKEN_SECURITY_ATTRIBUTES_INFORMATION header{};
  std::memcpy(&header, data.data(), sizeof(header));
  if (header.Version != TOKEN_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1) {
    return false;
  }
  out.queried = true;
  if (header.AttributeCount == 0) {
    return true;
  }
  if (header.AttributeV1 == nullptr ||
      header.AttributeCount >
          (total_bytes / sizeof(TOKEN_SECURITY_ATTRIBUTE_V1))) {
    return false;
  }
  const std::size_t attr_array_bytes =
      static_cast<std::size_t>(header.AttributeCount) *
      sizeof(TOKEN_SECURITY_ATTRIBUTE_V1);
  if (!range_within_blob(header.AttributeV1, attr_array_bytes)) {
    return false;
  }

  constexpr int kClaimNameChars =
      static_cast<int>(std::size(kWespPermissionAttributeName) - 1);
  const auto* attr_base =
      reinterpret_cast<const std::byte*>(header.AttributeV1);

  for (ULONG i = 0; i < header.AttributeCount; ++i) {
    TOKEN_SECURITY_ATTRIBUTE_V1 attr{};
    std::memcpy(&attr, attr_base + i * sizeof(TOKEN_SECURITY_ATTRIBUTE_V1),
                sizeof(attr));

    if ((attr.Name.Length % sizeof(wchar_t)) != 0) {
      return false;
    }
    if (attr.Name.Length == 0) {
      continue;
    }
    if (attr.Name.Buffer == nullptr ||
        !range_within_blob(attr.Name.Buffer, attr.Name.Length) ||
        (reinterpret_cast<std::uintptr_t>(attr.Name.Buffer) %
         alignof(wchar_t)) != 0) {
      return false;
    }

    const int name_chars =
        static_cast<int>(attr.Name.Length / sizeof(wchar_t));
    if (CompareStringOrdinal(attr.Name.Buffer, name_chars,
                             kWespPermissionAttributeName, kClaimNameChars,
                             TRUE) != CSTR_EQUAL) {
      continue;
    }

    if (attr.ValueType != TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING ||
        attr.ValueCount < 1 || attr.Values.OctetString == nullptr ||
        attr.ValueCount >
            (total_bytes / sizeof(TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE))) {
      return false;
    }
    const std::size_t octets_bytes =
        static_cast<std::size_t>(attr.ValueCount) *
        sizeof(TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE);
    if (!range_within_blob(attr.Values.OctetString, octets_bytes)) {
      return false;
    }

    TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE octet{};
    std::memcpy(&octet, attr.Values.OctetString, sizeof(octet));
    if (octet.ValueLength != sizeof(WespClaimsV1) || octet.Value == nullptr ||
        !range_within_blob(octet.Value, sizeof(WespClaimsV1))) {
      return false;
    }

    WespClaimsV1 claims{};
    std::memcpy(&claims, octet.Value, sizeof(claims));
    if (claims.version != kWespClaimsVersion1) {
      return false;
    }

    out.present = true;
    out.flags = attr.Flags;
    out.version = claims.version;
    out.permission = claims.permissions;
    out.debug_attributes = claims.debug_attributes;
    out.reserved = claims.reserved;
    return true;
  }

  return true;
}

}  // namespace esptool::ppl
