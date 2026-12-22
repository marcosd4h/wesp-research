#include "esp/EspNtPath.h"

#include <Windows.h>
#include <sddl.h>
#include <winternl.h>

#include <cstdint>
#include <cstring>
#include <format>
#include <vector>

#include "util/Log.h"
#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"

namespace esptool::esp {
namespace {

constexpr ULONG kFileNameInformationClass = 9;
constexpr NTSTATUS kStatusBufferOverflow = static_cast<NTSTATUS>(0x80000005L);
constexpr std::size_t kMaxDynamicPathChars = 32768;

[[nodiscard]] bool StartsWithWideCi(std::wstring_view text,
                                    std::wstring_view prefix) noexcept {
  return text.size() >= prefix.size() &&
         _wcsnicmp(text.data(), prefix.data(), prefix.size()) == 0;
}

[[nodiscard]] bool ContainsWespWildcard(std::wstring_view segment) noexcept {
  return segment.find_first_of(L"*?|") != std::wstring_view::npos;
}

[[nodiscard]] std::wstring ToWin32LongPath(const std::wstring& path) {
  if (path.size() >= MAX_PATH && !path.starts_with(L"\\\\?\\") &&
      !path.starts_with(L"\\\\.\\")) {
    return L"\\\\?\\" + path;
  }
  return path;
}

[[nodiscard]] std::wstring QueryOnDiskFileName(HANDLE file) {
  using NtQueryInformationFileFn =
      NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr || file == INVALID_HANDLE_VALUE) {
    return {};
  }
  const auto query = reinterpret_cast<NtQueryInformationFileFn>(
      GetProcAddress(ntdll, "NtQueryInformationFile"));
  if (query == nullptr) {
    return {};
  }
  std::size_t buf_bytes = 2048;
  while (buf_bytes <= (sizeof(ULONG) + kMaxDynamicPathChars * sizeof(wchar_t))) {
    std::vector<std::uint8_t> buffer(buf_bytes, 0);
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = query(file, &iosb, buffer.data(),
                                  static_cast<ULONG>(buffer.size()),
                                  kFileNameInformationClass);
    if (status == kStatusBufferOverflow) {
      buf_bytes *= 2;
      continue;
    }
    if (status < 0) {
      return {};
    }
    ULONG file_name_length = 0;
    std::memcpy(&file_name_length, buffer.data(), sizeof(file_name_length));
    if (file_name_length == 0 || (file_name_length & 1u) != 0 ||
        sizeof(ULONG) + file_name_length > buffer.size()) {
      return {};
    }
    const std::size_t chars = file_name_length / sizeof(wchar_t);
    std::wstring result(chars, L'\0');
    std::memcpy(result.data(), buffer.data() + sizeof(ULONG), file_name_length);
    return result;
  }
  return {};
}

[[nodiscard]] std::wstring QueryFinalNtPath(HANDLE file) {
  if (file == INVALID_HANDLE_VALUE) {
    return {};
  }
  std::vector<wchar_t> buf(512, L'\0');
  for (;;) {
    const DWORD written = GetFinalPathNameByHandleW(
        file, buf.data(), static_cast<DWORD>(buf.size()), VOLUME_NAME_NT);
    if (written == 0) {
      return {};
    }
    if (written < buf.size()) {
      if (buf[0] != L'\\') {
        return {};
      }
      return std::wstring(buf.data(), written);
    }
    if (written >= kMaxDynamicPathChars) {
      return {};
    }
    buf.assign(static_cast<std::size_t>(written) + 1, L'\0');
  }
}

[[nodiscard]] std::wstring DevicePrefixForDrive(wchar_t drive) {
  const wchar_t letter[] = {drive, L':', L'\0'};
  std::vector<wchar_t> device(512, L'\0');
  for (;;) {
    const DWORD written = QueryDosDeviceW(
        letter, device.data(), static_cast<DWORD>(device.size()));
    if (written != 0) {
      if (device[0] == L'\0') {
        return {};
      }
      return std::wstring(device.data());
    }
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
        device.size() >= kMaxDynamicPathChars) {
      return {};
    }
    device.assign(device.size() * 2, L'\0');
  }
}

[[nodiscard]] std::wstring DevicePrefixFromFinalPath(std::wstring_view nt) {
  // \Device\HarddiskVolumeN\... -> \Device\HarddiskVolumeN
  if (nt.size() < 9 || nt[0] != L'\\') {
    return {};
  }
  const std::size_t second = nt.find(L'\\', 1);
  if (second == std::wstring_view::npos) {
    return {};
  }
  const std::size_t third = nt.find(L'\\', second + 1);
  if (third == std::wstring_view::npos) {
    return std::wstring(nt);
  }
  return std::wstring(nt.substr(0, third));
}

[[nodiscard]] std::wstring ExpandWithOnDiskCasing(std::wstring_view win32,
                                                  std::wstring device) {
  if (device.empty() || win32.size() < 3) {
    return {};
  }
  std::wstring current(1, win32[0]);
  current.append(L":\\");
  std::wstring result = std::move(device);
  std::size_t pos = 2;
  while (pos < win32.size() && win32[pos] == L'\\') {
    ++pos;
  }
  bool saw_wildcard = false;
  while (pos < win32.size()) {
    const std::size_t next = win32.find(L'\\', pos);
    const std::wstring component(win32.substr(
        pos, next == std::wstring_view::npos ? std::wstring_view::npos
                                             : next - pos));
    if (component.empty()) {
      break;
    }
    if (!saw_wildcard && ContainsWespWildcard(component)) {
      saw_wildcard = true;
    }
    result.push_back(L'\\');
    if (saw_wildcard) {
      result.append(component);
      current.append(component);
    } else {
      const std::wstring query = ToWin32LongPath(current + component);
      WIN32_FIND_DATAW found{};
      UniqueFind search(FindFirstFileW(query.c_str(), &found));
      if (search) {
        result.append(found.cFileName);
        current.append(found.cFileName);
      } else {
        result.append(component);
        current.append(component);
      }
    }
    current.push_back(L'\\');
    if (next == std::wstring_view::npos) {
      break;
    }
    pos = next + 1;
  }
  return result;
}

[[nodiscard]] bool MatchHivePrefixWide(std::wstring_view wide,
                                       std::wstring_view hive,
                                       std::wstring_view& out_tail) noexcept {
  if (wide.size() < hive.size() ||
      _wcsnicmp(wide.data(), hive.data(), hive.size()) != 0) {
    return false;
  }
  if (wide.size() > hive.size() && wide[hive.size()] != L'\\') {
    return false;
  }
  out_tail = wide.substr(hive.size());
  if (!out_tail.empty() && out_tail.front() == L'\\') {
    out_tail.remove_prefix(1);
  }
  return true;
}

[[nodiscard]] bool MatchHivePrefixAscii(std::string_view text,
                                        std::string_view hive) noexcept {
  if (text.size() < hive.size() ||
      _strnicmp(text.data(), hive.data(), hive.size()) != 0) {
    return false;
  }
  return text.size() == hive.size() || text[hive.size()] == '\\';
}

[[nodiscard]] std::wstring AppendRegistryTail(std::wstring root,
                                              std::wstring_view tail) {
  if (!tail.empty()) {
    root.push_back(L'\\');
    root.append(tail);
  }
  return root;
}

[[nodiscard]] std::wstring QueryCurrentUserSidString() {
  HANDLE raw = nullptr;
  UniqueHandle token;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
    token = UniqueHandle(raw);
  }
  std::wstring sid = L".DEFAULT";
  if (token) {
    DWORD needed = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
    if (needed > 0) {
      std::vector<std::uint8_t> buffer(needed);
      if (GetTokenInformation(token.get(), TokenUser, buffer.data(), needed,
                              &needed)) {
        const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
        LPWSTR sid_text = nullptr;
        if (user != nullptr && user->User.Sid != nullptr &&
            ConvertSidToStringSidW(user->User.Sid, &sid_text)) {
          sid = sid_text;
          LocalFree(sid_text);
        }
      }
    }
  }
  return sid;
}

}  // namespace

bool LooksLikeNtPathPrefix(std::string_view value) noexcept {
  return value.size() > kNtPathPrefix.size() &&
         _strnicmp(value.data(), kNtPathPrefix.data(), kNtPathPrefix.size()) ==
             0;
}

bool LooksLikeRegPathPrefix(std::string_view value) noexcept {
  return value.size() > kRegPathPrefix.size() &&
         _strnicmp(value.data(), kRegPathPrefix.data(),
                   kRegPathPrefix.size()) == 0;
}

bool LooksLikeRegistryHivePrefix(std::string_view value) noexcept {
  return MatchHivePrefixAscii(value, "HKLM") ||
         MatchHivePrefixAscii(value, "HKEY_LOCAL_MACHINE") ||
         MatchHivePrefixAscii(value, "HKU") ||
         MatchHivePrefixAscii(value, "HKEY_USERS") ||
         MatchHivePrefixAscii(value, "HKCU") ||
         MatchHivePrefixAscii(value, "HKEY_CURRENT_USER") ||
         MatchHivePrefixAscii(value, "HKCR") ||
         MatchHivePrefixAscii(value, "HKEY_CLASSES_ROOT") ||
         MatchHivePrefixAscii(value, "HKCC") ||
         MatchHivePrefixAscii(value, "HKEY_CURRENT_CONFIG") ||
         (value.size() >= 10 &&
          _strnicmp(value.data(), "\\Registry\\", 10) == 0);
}

std::wstring ExpandWin32ToNtDevice(std::string_view win32) {
  std::wstring wide = text::ToUtf16(win32);
  if (wide.empty()) {
    return wide;
  }

  // Handle extended-length Win32 prefixes: \\?\UNC\..., \\?\pipe\...,
  // \\?\mailslot\..., \\?\X:\...
  if (wide.starts_with(L"\\\\?\\")) {
    const std::wstring_view rest(wide.data() + 4, wide.size() - 4);
    if (StartsWithWideCi(rest, L"UNC\\")) {
      return std::wstring(L"\\Device\\Mup\\").append(rest.substr(4));
    }
    if (StartsWithWideCi(rest, L"pipe\\") ||
        (rest.size() == 4 && _wcsnicmp(rest.data(), L"pipe", 4) == 0)) {
      std::wstring out = L"\\Device\\NamedPipe";
      if (rest.size() > 4) {
        out.append(rest.substr(4));
      }
      return out;
    }
    if (StartsWithWideCi(rest, L"mailslot\\") ||
        (rest.size() == 8 && _wcsnicmp(rest.data(), L"mailslot", 8) == 0)) {
      std::wstring out = L"\\Device\\Mailslot";
      if (rest.size() > 8) {
        out.append(rest.substr(8));
      }
      return out;
    }
    if (rest.size() >= 2 && rest[1] == L':') {
      wide.assign(rest);
    } else {
      return wide;
    }
  }

  // Handle \\.\pipe\... and \\.\mailslot\...
  if (wide.starts_with(L"\\\\.\\")) {
    const std::wstring_view rest(wide.data() + 4, wide.size() - 4);
    if (StartsWithWideCi(rest, L"pipe\\") ||
        (rest.size() == 4 && _wcsnicmp(rest.data(), L"pipe", 4) == 0)) {
      std::wstring out = L"\\Device\\NamedPipe";
      if (rest.size() > 4) {
        out.append(rest.substr(4));
      }
      return out;
    }
    if (StartsWithWideCi(rest, L"mailslot\\") ||
        (rest.size() == 8 && _wcsnicmp(rest.data(), L"mailslot", 8) == 0)) {
      std::wstring out = L"\\Device\\Mailslot";
      if (rest.size() > 8) {
        out.append(rest.substr(8));
      }
      return out;
    }
    return wide;
  }

  // Handle standard UNC paths: \\server\share... -> \Device\Mup\server\share...
  if (wide.size() >= 3 && wide[0] == L'\\' && wide[1] == L'\\' &&
      wide[2] != L'.' && wide[2] != L'?' && wide[2] != L'\\') {
    return std::wstring(L"\\Device\\Mup\\").append(wide.substr(2));
  }

  if (wide.size() < 2 || wide[1] != L':') {
    return wide;
  }

  const bool has_wildcard = ContainsWespWildcard(wide);
  std::wstring on_disk;
  std::wstring final_nt;
  if (!has_wildcard) {
    const std::wstring open_path = ToWin32LongPath(wide);
    UniqueHandle file(CreateFileW(
        open_path.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file) {
      on_disk = QueryOnDiskFileName(file.get());
      final_nt = QueryFinalNtPath(file.get());
    }
  }
  std::wstring device = DevicePrefixForDrive(wide[0]);
  if (device.empty() && !final_nt.empty()) {
    device = DevicePrefixFromFinalPath(final_nt);
  }
  if (!device.empty()) {
    std::wstring walked = ExpandWithOnDiskCasing(wide, device);
    if (!walked.empty()) {
      return walked;
    }
  }
  if (!device.empty() && !on_disk.empty()) {
    if (on_disk[0] != L'\\') {
      device.push_back(L'\\');
    }
    device.append(on_disk);
    return device;
  }
  if (!final_nt.empty()) {
    return final_nt;
  }
  if (!device.empty()) {
    if (wide.size() > 2) {
      device.append(wide.substr(2));
    }
    return device;
  }
  return wide;
}

std::wstring ExpandRegistryPath(std::string_view value) {
  std::string_view body = value;
  if (LooksLikeRegPathPrefix(body)) {
    body = body.substr(kRegPathPrefix.size());
  } else if (LooksLikeNtPathPrefix(body)) {
    body = body.substr(kNtPathPrefix.size());
  }
  const std::wstring wide = text::ToUtf16(body);
  if (wide.size() >= 10 &&
      _wcsnicmp(wide.c_str(), L"\\Registry\\", 10) == 0) {
    return wide;
  }
  std::wstring_view tail;
  if (MatchHivePrefixWide(wide, L"HKLM", tail) ||
      MatchHivePrefixWide(wide, L"HKEY_LOCAL_MACHINE", tail)) {
    return AppendRegistryTail(L"\\Registry\\Machine", tail);
  }
  if (MatchHivePrefixWide(wide, L"HKU", tail) ||
      MatchHivePrefixWide(wide, L"HKEY_USERS", tail)) {
    return AppendRegistryTail(L"\\Registry\\User", tail);
  }
  if (MatchHivePrefixWide(wide, L"HKCR", tail) ||
      MatchHivePrefixWide(wide, L"HKEY_CLASSES_ROOT", tail)) {
    return AppendRegistryTail(L"\\Registry\\Machine\\Software\\Classes", tail);
  }
  if (MatchHivePrefixWide(wide, L"HKCC", tail) ||
      MatchHivePrefixWide(wide, L"HKEY_CURRENT_CONFIG", tail)) {
    return AppendRegistryTail(
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current",
        tail);
  }
  if (MatchHivePrefixWide(wide, L"HKCU", tail) ||
      MatchHivePrefixWide(wide, L"HKEY_CURRENT_USER", tail)) {
    std::wstring root = L"\\Registry\\User\\";
    root.append(QueryCurrentUserSidString());
    return AppendRegistryTail(std::move(root), tail);
  }
  return wide;
}

std::wstring ExpandFilterValue(std::string_view value,
                               bool is_registry_nt_path) {
  if (LooksLikeRegPathPrefix(value)) {
    std::wstring expanded =
        ExpandRegistryPath(value.substr(kRegPathPrefix.size()));
    Log::Info(std::format("filter-regpath {}", text::ToUtf8(expanded)));
    return expanded;
  }
  if (LooksLikeNtPathPrefix(value)) {
    const std::string_view body = value.substr(kNtPathPrefix.size());
    if (is_registry_nt_path || LooksLikeRegistryHivePrefix(body)) {
      std::wstring expanded = ExpandRegistryPath(body);
      Log::Info(std::format("filter-regpath {}", text::ToUtf8(expanded)));
      return expanded;
    }
    std::wstring expanded = ExpandWin32ToNtDevice(body);
    Log::Info(std::format("filter-ntpath {}", text::ToUtf8(expanded)));
    return expanded;
  }
  if (is_registry_nt_path) {
    std::wstring expanded = ExpandRegistryPath(value);
    if (expanded != text::ToUtf16(value)) {
      Log::Info(std::format("filter-regpath {}", text::ToUtf8(expanded)));
    }
    return expanded;
  }
  return text::ToUtf16(value);
}

}  // namespace esptool::esp
