// PS_PROTECTION, Code Integrity, Secure Boot, and .9818+ IFEO WespPermissions.
// PhntUser.h stays in this .cpp, not Protection.h.

#include "ppl/Protection.h"

#include "esp/PhntUser.h"

#include <cstring>
#include <format>

#include "ppl/TokenAttribute.h"
#include "process/SameImage.h"
#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"
#include "util/UniqueWin.h"

namespace esptool::ppl {
namespace {

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS,
                                                     PVOID, ULONG, PULONG);
using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS,
                                                    PVOID, ULONG, PULONG);
using RtlGetVersionFn = NTSTATUS(NTAPI*)(PRTL_OSVERSIONINFOW);

constexpr wchar_t kIfeoBaseSubkey[] =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution "
    L"Options";
constexpr wchar_t kWespPermissionsValueName[] = L"WespPermissions";
constexpr wchar_t kCurrentVersionSubkey[] =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

// Pin header predicates (0x31, 0x39 audit AM-PPL, CI 0x1/0x2, classes 61/103)
// to PHNT definitions. Keep PHNT out of Protection.h.
static_assert(PsProtectedValue(PsProtectedSignerAntimalware, FALSE,
                               PsProtectedTypeProtectedLight) == 0x31);
static_assert(PsProtectedValue(PsProtectedSignerAntimalware, TRUE,
                               PsProtectedTypeProtectedLight) == 0x39);
static_assert(IsAntimalwarePpl(0x31));
static_assert(IsAntimalwarePpl(0x39));
static_assert(!IsAntimalwarePpl(0x00));
static_assert(!IsAntimalwarePpl(0x32));
static_assert(!IsAntimalwarePpl(0x41));
static_assert(PS_PROTECTED_SIGNER_MASK == 0x0F);
static_assert(sizeof(PS_PROTECTION) == 1);
static_assert(CODEINTEGRITY_OPTION_ENABLED == 0x01);
static_assert(CODEINTEGRITY_OPTION_TESTSIGN == 0x02);
static_assert(ProcessProtectionInformation == 61);
static_assert(SystemCodeIntegrityInformation == 103);

[[nodiscard]] bool QueryRaw(HANDLE process, std::uint8_t& out,
                            NTSTATUS& out_status) {
  out_status = 0;
  static const NtQueryInformationProcessFn query =
      NtdllProc<NtQueryInformationProcessFn>("NtQueryInformationProcess");
  if (query == nullptr) {
    out_status = static_cast<NTSTATUS>(0xC0000225L);  // STATUS_NOT_FOUND
    return false;
  }
  PS_PROTECTION protection{};
  ULONG returned = 0;
  const NTSTATUS status = query(process, ProcessProtectionInformation,
                                &protection, sizeof(protection), &returned);
  out_status = status;
  if (!NT_SUCCESS(status)) {
    return false;
  }
  out = protection.Level;
  return true;
}

[[nodiscard]] ProtectionState Decode(std::uint8_t raw, long status) {
  ProtectionState state;
  state.queried = true;
  state.query_status = status;
  state.level = raw;
  state.type = static_cast<std::uint8_t>(raw & PS_PROTECTED_TYPE_MASK);
  state.audit = static_cast<std::uint8_t>((raw & PS_PROTECTED_AUDIT_MASK) != 0);
  state.signer =
      static_cast<std::uint8_t>((raw >> 4) & PS_PROTECTED_SIGNER_MASK);
  return state;
}

using text::Win32Message;

}  // namespace

std::string ProtectionState::Describe() const {
  const char* type_name = type == 0   ? "None"
                          : type == 1 ? "ProtectedLight"
                                      : "Protected";
  const char* signer_name = "Unknown";
  switch (signer) {
    case 0:
      signer_name = "None";
      break;
    case 1:
      signer_name = "Authenticode";
      break;
    case 2:
      signer_name = "CodeGen";
      break;
    case 3:
      signer_name = "Antimalware";
      break;
    case 4:
      signer_name = "Lsa";
      break;
    case 5:
      signer_name = "Windows";
      break;
    case 6:
      signer_name = "WinTcb";
      break;
    case 7:
      signer_name = "WinSystem";
      break;
    case 8:
      signer_name = "App";
      break;
    default:
      break;
  }
  return std::format("0x{:02X} ({}, {}, audit={})", level, signer_name,
                     type_name, static_cast<unsigned>(audit));
}

ProtectionState QueryCurrentProcess() {
  std::uint8_t raw = 0;
  NTSTATUS status = 0;
  if (QueryRaw(GetCurrentProcess(), raw, status)) {
    return Decode(raw, status);
  }
  ProtectionState failed;
  failed.queried = true;
  failed.query_status = status;
  return failed;
}

ProtectionState QueryProcess(unsigned long process_id) {
  UniqueHandle process(
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id));
  if (!process) {
    ProtectionState failed;
    failed.queried = true;
    failed.query_status = static_cast<NTSTATUS>(0xC0000022L);  // ACCESS_DENIED
    return failed;
  }
  std::uint8_t raw = 0;
  NTSTATUS status = 0;
  if (QueryRaw(process.get(), raw, status)) {
    return Decode(raw, status);
  }
  ProtectionState failed;
  failed.queried = true;
  failed.query_status = status;
  return failed;
}

bool IsElevated() {
  UniqueHandle token = OpenCurrentToken(TOKEN_QUERY);
  if (!token) {
    return false;
  }
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  const BOOL ok = GetTokenInformation(token.get(), TokenElevation, &elevation,
                                      sizeof(elevation), &returned);
  return ok != FALSE && elevation.TokenIsElevated != 0;
}

std::string CodeIntegrityState::Describe() const {
  if (!queried) {
    return "not queried";
  }
  return std::format("options=0x{:08X} testsigning={} ci={} hvci={}", options,
                     TestSigning() ? "on" : "off",
                     IntegrityEnabled() ? "on" : "off",
                     HvciEnabled() ? "on" : "off");
}

CodeIntegrityState QueryCodeIntegrity() {
  static const NtQuerySystemInformationFn query =
      NtdllProc<NtQuerySystemInformationFn>("NtQuerySystemInformation");

  CodeIntegrityState state;
  if (query == nullptr) {
    return state;
  }
  SYSTEM_CODEINTEGRITY_INFORMATION info{};
  info.Length = sizeof(info);
  ULONG returned = 0;
  const NTSTATUS status =
      query(SystemCodeIntegrityInformation, &info, sizeof(info), &returned);
  state.queried = true;
  state.query_status = status;
  if (NT_SUCCESS(status)) {
    // Copy CodeIntegrityOptions. Do not read the unnamed bitfield union under
    // /permissive-.
    state.options = info.CodeIntegrityOptions;
  }
  return state;
}

SecureBootState QuerySecureBootEnabled() {
  SecureBootState state;
  HKEY raw = nullptr;
  const LSTATUS opened =
      RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                    L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", 0,
                    KEY_QUERY_VALUE, &raw);
  if (opened != ERROR_SUCCESS) {
    state.error =
        Win32Message("Secure Boot key is absent", static_cast<DWORD>(opened));
    return state;
  }
  UniqueRegKey key(raw);
  DWORD value = 0;
  DWORD size = sizeof(value);
  DWORD type = 0;
  const LSTATUS queried =
      RegQueryValueExW(key.get(), L"UEFISecureBootEnabled", nullptr, &type,
                       reinterpret_cast<LPBYTE>(&value), &size);
  if (queried != ERROR_SUCCESS) {
    state.error = Win32Message("UEFISecureBootEnabled is absent",
                               static_cast<DWORD>(queried));
    return state;
  }
  state.queried = true;
  state.enabled = value != 0;
  return state;
}

OsVersionState QueryOsVersion() {
  OsVersionState state;
  static const RtlGetVersionFn rtl_get_version =
      NtdllProc<RtlGetVersionFn>("RtlGetVersion");
  if (rtl_get_version != nullptr) {
    RTL_OSVERSIONINFOW ver{};
    ver.dwOSVersionInfoSize = sizeof(ver);
    if (NT_SUCCESS(rtl_get_version(&ver))) {
      state.queried = true;
      state.major = ver.dwMajorVersion;
      state.minor = ver.dwMinorVersion;
      state.build = ver.dwBuildNumber;
    }
  }
  HKEY raw = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kCurrentVersionSubkey, 0,
                    KEY_QUERY_VALUE, &raw) == ERROR_SUCCESS) {
    UniqueRegKey key(raw);
    DWORD ubr_val = 0;
    DWORD ubr_size = sizeof(ubr_val);
    DWORD type = 0;
    if (RegQueryValueExW(key.get(), L"UBR", nullptr, &type,
                         reinterpret_cast<LPBYTE>(&ubr_val),
                         &ubr_size) == ERROR_SUCCESS &&
        type == REG_DWORD) {
      state.ubr = ubr_val;
    }
  }
  return state;
}

std::wstring ExtractImageFileName(std::wstring_view image_or_path) {
  const std::size_t slash = image_or_path.find_last_of(L"\\/");
  if (slash == std::wstring_view::npos) {
    return std::wstring(image_or_path);
  }
  return std::wstring(image_or_path.substr(slash + 1));
}

bool IsValidIfeoImageName(std::wstring_view exe_name) noexcept {
  if (exe_name.empty() || exe_name.size() > 255 || exe_name == L"." ||
      exe_name == L"..") {
    return false;
  }
  for (const wchar_t ch : exe_name) {
    if (ch == L'\0' || ch == L'\\' || ch == L'/' || ch == L':') {
      return false;
    }
  }
  return true;
}

std::string IfeoWespState::Describe() const {
  if (!error.empty()) {
    return std::format("image={} error ({})", image_name, error);
  }
  if (!key_present || !value_present) {
    return std::format("absent (image={})", image_name);
  }
  if (!valid_dword) {
    return std::format("invalid-type (image={})", image_name);
  }
  const char* tier = permissions == kWespPermissionFull         ? "full"
                     : permissions == kWespPermissionRestricted ? "restricted"
                                                                : "invalid";
  return std::format("present {} ({}, image={})", tier, permissions,
                     image_name);
}

std::string IfeoWespState::CompatibilityNote() const {
  if (!os_version.queried) {
    return "OS build version unavailable; .9818+ IFEO WespPermissions requires "
           "Secure Boot off, testsigning on, /INTEGRITYCHECK, and HVCI off";
  }
  if (os_version.build == 29712u) {
    return std::format(
        "build 29712.{} predates .9818 IFEO WespPermissions kernel consumer "
        "(PspReadWespPermissionsFromIFEO){}; use SYSTEM + SeTcbPrivilege token "
        "stamping or --no-provision under TESTSIGNING",
        os_version.ubr, hvci_enabled ? " and HVCI (0x400) is active" : "");
  }
  if (!os_version.SupportsIfeoWespPermissions()) {
    return std::format(
        "build {}.{} predates .9818 IFEO WespPermissions support (26200.9818+ "
        "/ 26300.9818+); use SYSTEM + SeTcbPrivilege token stamping",
        os_version.build, os_version.ubr);
  }
  if (hvci_enabled || secure_boot_enabled || !test_signing) {
    return std::format(
        "build {}.{} supports .9818+ IFEO WespPermissions, but runtime gates "
        "require SecureBoot=off (now {}), testsigning=on (now {}), "
        "/INTEGRITYCHECK, and HVCI=off (now {})",
        os_version.build, os_version.ubr, secure_boot_enabled ? "on" : "off",
        test_signing ? "on" : "off", hvci_enabled ? "on" : "off");
  }
  return std::format(
      "build {}.{} supports .9818+ IFEO WespPermissions debug tagging (when "
      "/INTEGRITYCHECK is set on {})",
      os_version.build, os_version.ubr, image_name);
}

IfeoWespState QueryIfeoWespPermissions(std::wstring_view exe_name) {
  IfeoWespState state;
  std::wstring resolved_name =
      exe_name.empty() ? ExtractImageFileName(process::CurrentImagePath())
                       : std::wstring(exe_name);
  if (resolved_name.empty()) {
    resolved_name = L"esptool.exe";
  }
  state.image_name = text::ToUtf8(resolved_name);
  state.os_version = QueryOsVersion();
  const CodeIntegrityState ci = QueryCodeIntegrity();
  state.hvci_enabled = ci.HvciEnabled();
  state.test_signing = ci.TestSigning();
  const SecureBootState sb = QuerySecureBootEnabled();
  state.secure_boot_enabled = sb.queried && sb.enabled;

  if (!IsValidIfeoImageName(resolved_name)) {
    state.error = "invalid IFEO executable name";
    return state;
  }

  const std::wstring subkey =
      std::wstring(kIfeoBaseSubkey) + L"\\" + resolved_name;
  HKEY raw = nullptr;
  const LSTATUS opened =
      RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, KEY_QUERY_VALUE, &raw);
  if (opened == ERROR_FILE_NOT_FOUND || opened == ERROR_PATH_NOT_FOUND) {
    return state;
  }
  if (opened != ERROR_SUCCESS) {
    state.error =
        Win32Message("RegOpenKeyExW(IFEO) failed", static_cast<DWORD>(opened));
    return state;
  }
  state.key_present = true;
  UniqueRegKey key(raw);

  DWORD value = 0;
  DWORD size = sizeof(value);
  DWORD type = 0;
  const LSTATUS queried =
      RegQueryValueExW(key.get(), kWespPermissionsValueName, nullptr, &type,
                       reinterpret_cast<LPBYTE>(&value), &size);
  if (queried == ERROR_FILE_NOT_FOUND) {
    return state;
  }
  if (queried != ERROR_SUCCESS) {
    state.error = Win32Message("RegQueryValueExW(WespPermissions) failed",
                               static_cast<DWORD>(queried));
    return state;
  }
  state.value_present = true;
  if (type == REG_DWORD && size == sizeof(DWORD)) {
    state.valid_dword = true;
    state.permissions = value;
  }
  return state;
}

bool ParseIfeoTagSpec(std::string_view spec, ParsedIfeoTagSpec& out,
                      std::string& error) {
  error.clear();
  out = ParsedIfeoTagSpec{};
  const std::string_view trimmed = text::Trim(spec);
  const std::size_t colon = trimmed.rfind(':');
  if (colon == std::string_view::npos || colon == 0 ||
      colon + 1 >= trimmed.size()) {
    error = "--ifeo-tag requires <exe>:<1|2|clear>";
    return false;
  }
  const std::wstring exe_wide = text::ToUtf16(text::Trim(trimmed.substr(0, colon)));
  if (!IsValidIfeoImageName(exe_wide)) {
    error = "invalid executable name in --ifeo-tag (must be a bare filename)";
    return false;
  }
  const std::string_view action_str = text::Trim(trimmed.substr(colon + 1));
  if (action_str == "1" || text::EqualsIgnoreCase(action_str, "restricted") ||
      text::EqualsIgnoreCase(action_str, "monitoring")) {
    out.action = IfeoTagAction::SetRestricted;
  } else if (action_str == "2" || text::EqualsIgnoreCase(action_str, "full")) {
    out.action = IfeoTagAction::SetFull;
  } else if (text::EqualsIgnoreCase(action_str, "clear") ||
             text::EqualsIgnoreCase(action_str, "delete") ||
             text::EqualsIgnoreCase(action_str, "remove")) {
    out.action = IfeoTagAction::Clear;
  } else {
    error = std::format(
        "invalid --ifeo-tag action '{}' (expected 1, 2, or clear)", action_str);
    return false;
  }
  out.image_name = exe_wide;
  return true;
}

bool ApplyIfeoTag(const ParsedIfeoTagSpec& parsed, IfeoWespState& out_state,
                  std::string& error) {
  error.clear();
  if (!IsValidIfeoImageName(parsed.image_name)) {
    error = "invalid IFEO executable name";
    return false;
  }
  const std::wstring subkey =
      std::wstring(kIfeoBaseSubkey) + L"\\" + parsed.image_name;

  if (parsed.action == IfeoTagAction::Clear) {
    HKEY raw = nullptr;
    const LSTATUS opened = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, subkey.c_str(), 0,
        KEY_QUERY_VALUE | KEY_SET_VALUE, &raw);
    if (opened != ERROR_FILE_NOT_FOUND && opened != ERROR_PATH_NOT_FOUND) {
      if (opened != ERROR_SUCCESS) {
        error = Win32Message("RegOpenKeyExW(IFEO) failed",
                             static_cast<DWORD>(opened));
        return false;
      }
      bool delete_empty_subkey = false;
      {
        UniqueRegKey key(raw);
        const LSTATUS deleted =
            RegDeleteValueW(key.get(), kWespPermissionsValueName);
        if (deleted != ERROR_SUCCESS && deleted != ERROR_FILE_NOT_FOUND) {
          error = Win32Message("RegDeleteValueW(WespPermissions) failed",
                               static_cast<DWORD>(deleted));
          return false;
        }
        DWORD subkey_count = 0;
        DWORD value_count = 0;
        if (RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, &subkey_count,
                             nullptr, nullptr, &value_count, nullptr, nullptr,
                             nullptr, nullptr) == ERROR_SUCCESS &&
            subkey_count == 0 && value_count == 0) {
          delete_empty_subkey = true;
        }
      }
      if (delete_empty_subkey) {
        (void)RegDeleteKeyW(HKEY_LOCAL_MACHINE, subkey.c_str());
      }
    }
    out_state = QueryIfeoWespPermissions(parsed.image_name);
    return true;
  }

  HKEY raw = nullptr;
  DWORD disposition = 0;
  const LSTATUS created = RegCreateKeyExW(
      HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
      KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &raw, &disposition);
  if (created != ERROR_SUCCESS) {
    error = Win32Message("RegCreateKeyExW(IFEO) failed",
                         static_cast<DWORD>(created));
    return false;
  }
  {
    UniqueRegKey key(raw);
    const DWORD perm_value =
        parsed.action == IfeoTagAction::SetFull ? kWespPermissionFull
                                                : kWespPermissionRestricted;
    const LSTATUS written = RegSetValueExW(
        key.get(), kWespPermissionsValueName, 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&perm_value), sizeof(perm_value));
    if (written != ERROR_SUCCESS) {
      error = Win32Message("RegSetValueExW(WespPermissions) failed",
                           static_cast<DWORD>(written));
      return false;
    }
  }
  out_state = QueryIfeoWespPermissions(parsed.image_name);
  return true;
}

}  // namespace esptool::ppl
