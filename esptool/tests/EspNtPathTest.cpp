#include <Windows.h>
#include <doctest.h>

#include "esp/EspNtPath.h"

static std::wstring QueryDosDeviceCPrefix() {
  wchar_t buf[512] = {};
  const DWORD n = QueryDosDeviceW(L"C:", buf, static_cast<DWORD>(std::size(buf)));
  REQUIRE(n != 0);
  const std::wstring device(buf);
  REQUIRE_FALSE(device.empty());
  return device;
}

TEST_CASE("LooksLikeNtPathPrefix and LooksLikeRegPathPrefix require non-empty body") {
  using esptool::esp::LooksLikeNtPathPrefix;
  using esptool::esp::LooksLikeRegPathPrefix;

  CHECK_FALSE(LooksLikeNtPathPrefix(""));
  CHECK_FALSE(LooksLikeNtPathPrefix("$nt:"));
  CHECK_FALSE(LooksLikeNtPathPrefix("foo"));
  CHECK(LooksLikeNtPathPrefix("$nt:C:\\Windows"));

  CHECK_FALSE(LooksLikeRegPathPrefix(""));
  CHECK_FALSE(LooksLikeRegPathPrefix("$reg:"));
  CHECK(LooksLikeRegPathPrefix("$reg:HKLM\\Software"));
}

TEST_CASE("LooksLikeNtDevicePath accepts Device, ??, and DosDevices prefixes") {
  using esptool::esp::LooksLikeNtDevicePath;

  CHECK(LooksLikeNtDevicePath("\\Device\\"));
  CHECK(LooksLikeNtDevicePath("\\Device\\HarddiskVolume1\\Windows"));
  CHECK(LooksLikeNtDevicePath("\\??\\C:\\Windows"));
  CHECK(LooksLikeNtDevicePath("\\DosDevices\\C:"));

  CHECK_FALSE(LooksLikeNtDevicePath(""));
  CHECK_FALSE(LooksLikeNtDevicePath("foo"));
  CHECK_FALSE(LooksLikeNtDevicePath("C:\\Windows"));
  CHECK_FALSE(LooksLikeNtDevicePath("\\Device"));
  CHECK_FALSE(LooksLikeNtDevicePath("\\??"));
  CHECK_FALSE(LooksLikeNtDevicePath("\\DosDevices"));
}

TEST_CASE("ExpandRegistryPath leaves already-NT paths unchanged") {
  using esptool::esp::ExpandRegistryPath;

  const std::wstring exact =
      ExpandRegistryPath("\\Registry\\Machine\\Software");
  CHECK(exact == L"\\Registry\\Machine\\Software");

  const std::wstring mixed =
      ExpandRegistryPath("\\registry\\MACHINE\\Software");
  CHECK(mixed == L"\\registry\\MACHINE\\Software");

  const std::wstring from_nt_prefix =
      ExpandRegistryPath("$nt:\\Registry\\Machine\\Software");
  CHECK(from_nt_prefix == L"\\Registry\\Machine\\Software");

  const std::wstring from_reg_prefix =
      ExpandRegistryPath("$reg:\\Registry\\Machine\\Software");
  CHECK(from_reg_prefix == L"\\Registry\\Machine\\Software");
}

TEST_CASE("ExpandRegistryPath maps HKLM, HKU, HKCR, and HKCC hive aliases") {
  using esptool::esp::ExpandRegistryPath;

  CHECK(ExpandRegistryPath("HKLM") == L"\\Registry\\Machine");
  CHECK(ExpandRegistryPath("HKLM\\Software") ==
        L"\\Registry\\Machine\\Software");
  CHECK(ExpandRegistryPath("HKEY_LOCAL_MACHINE\\Software") ==
        L"\\Registry\\Machine\\Software");
  CHECK(ExpandRegistryPath("HKCR\\CLSID") ==
        L"\\Registry\\Machine\\Software\\Classes\\CLSID");
  CHECK(ExpandRegistryPath("HKEY_CLASSES_ROOT\\CLSID") ==
        L"\\Registry\\Machine\\Software\\Classes\\CLSID");
  CHECK(ExpandRegistryPath("HKU\\S-1-5-18") == L"\\Registry\\User\\S-1-5-18");
  CHECK(ExpandRegistryPath("HKEY_USERS\\S-1-5-18") ==
        L"\\Registry\\User\\S-1-5-18");
  CHECK(ExpandRegistryPath("HKCC\\System") ==
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\System");
  CHECK(ExpandRegistryPath("HKEY_CURRENT_CONFIG\\Software") ==
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\Software");

  // Non-hive token starting with HKLM letters must not false-match.
  CHECK(ExpandRegistryPath("HKLMExtra\\Key") == L"HKLMExtra\\Key");
}

TEST_CASE("ExpandRegistryPath maps HKCU to the current user SID") {
  using esptool::esp::ExpandRegistryPath;

  const std::wstring hkcu = ExpandRegistryPath("HKCU");
  CHECK(hkcu.find(L"\\Registry\\User\\") == 0);

  const std::wstring full = ExpandRegistryPath("HKEY_CURRENT_USER\\Software\\Test");
  CHECK(full.find(L"\\Registry\\User\\") == 0);
  CHECK(full.find(L"\\Software\\Test") != std::wstring::npos);
}

TEST_CASE("ExpandFilterValue expands $nt:, $reg:, and RegistryKey:1 hive values") {
  using esptool::esp::ExpandFilterValue;

  CHECK(ExpandFilterValue("plain-filter") == L"plain-filter");
  CHECK(ExpandFilterValue("C:\\Windows") == L"C:\\Windows");
  // Non-registry filters keep unprefixed HKLM text unchanged unless $reg: is used.
  CHECK(ExpandFilterValue("HKLM\\Software") == L"HKLM\\Software");
  CHECK(ExpandFilterValue("$reg:HKLM\\Software") ==
        L"\\Registry\\Machine\\Software");
  CHECK(ExpandFilterValue("$reg:HKCC\\Display") ==
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\Display");

  // RegistryKey:1 (is_registry_nt_path == true) resolves HKCU\Software\Test.
  const std::wstring reg_hkcu =
      ExpandFilterValue("HKCU\\Software\\Test", true);
  CHECK(reg_hkcu.find(L"\\Registry\\User\\") == 0);
  CHECK(reg_hkcu.find(L"\\Software\\Test") != std::wstring::npos);

  const std::wstring c_device = QueryDosDeviceCPrefix();
  const std::wstring from_win = ExpandFilterValue("$nt:C:\\Windows");
  CHECK(from_win.compare(0, c_device.size(), c_device) == 0);
  CHECK(from_win.find(L"Windows") != std::wstring::npos);
}

TEST_CASE("ExpandWin32ToNtDevice maps drive paths and copies short strings") {
  using esptool::esp::ExpandWin32ToNtDevice;

  const std::wstring c_device = QueryDosDeviceCPrefix();
  const std::wstring windows = ExpandWin32ToNtDevice("C:\\Windows");
  CHECK(windows.compare(0, c_device.size(), c_device) == 0);

  CHECK(ExpandWin32ToNtDevice("foo") == L"foo");
  CHECK(ExpandWin32ToNtDevice("ab") == L"ab");
  CHECK(ExpandWin32ToNtDevice("X") == L"X");
}

TEST_CASE("CA-H05/BUG-01/CA-M22: wildcard preservation, UNC/pipe/mailslot/extended paths, long paths, and case-insensitive NT detection") {
  using esptool::esp::ExpandFilterValue;
  using esptool::esp::ExpandWin32ToNtDevice;
  using esptool::esp::LooksLikeNtDevicePath;
  using esptool::esp::LooksLikeNtPathPrefix;
  using esptool::esp::LooksLikeRegPathPrefix;

  // BUG-01: Wildcard segments must NOT be replaced by FindFirstFileW matches.
  const std::wstring c_device = QueryDosDeviceCPrefix();
  const std::wstring glob_nt = ExpandFilterValue("$nt:C:\\Windows\\*.exe");
  CHECK(glob_nt.starts_with(c_device));
  CHECK(glob_nt.ends_with(L"\\*.exe"));

  const std::wstring q_nt = ExpandFilterValue("$nt:C:\\Windows\\system??\\*");
  CHECK(q_nt.ends_with(L"\\system??\\*"));

  // UNC, \\?\UNC, \\.\pipe, \\.\mailslot, and \\?\C:\...
  CHECK(ExpandWin32ToNtDevice("\\\\server\\share\\dir\\file.txt") ==
        L"\\Device\\Mup\\server\\share\\dir\\file.txt");
  CHECK(ExpandWin32ToNtDevice("\\\\?\\UNC\\server\\share\\file.txt") ==
        L"\\Device\\Mup\\server\\share\\file.txt");
  CHECK(ExpandWin32ToNtDevice("\\\\.\\pipe\\my_pipe") ==
        L"\\Device\\NamedPipe\\my_pipe");
  CHECK(ExpandWin32ToNtDevice("\\\\.\\mailslot\\my_slot") ==
        L"\\Device\\Mailslot\\my_slot");
  const std::wstring ext_win = ExpandWin32ToNtDevice("\\\\?\\C:\\Windows");
  CHECK(ext_win.starts_with(c_device));
  CHECK(ext_win.find(L"\\Windows") != std::wstring::npos);

  // > MAX_PATH (320+ chars) is not truncated.
  std::string long_path = "C:\\";
  for (int i = 0; i < 16; ++i) {
    long_path += "abcdefghijklmnop1234\\";
  }
  long_path += "leaf.txt";
  const std::wstring long_nt = ExpandWin32ToNtDevice(long_path);
  CHECK(long_nt.starts_with(c_device));
  CHECK(long_nt.ends_with(L"\\leaf.txt"));
  CHECK(long_nt.size() > 320u);

  // CA-M22(d): case-insensitive $NT:/$REG: and full NT prefix detection.
  CHECK(LooksLikeNtPathPrefix("$NT:C:\\Windows"));
  CHECK(LooksLikeRegPathPrefix("$REG:HKLM\\Software"));
  CHECK(LooksLikeNtDevicePath("\\device\\harddiskvolume1\\a"));
  CHECK(LooksLikeNtDevicePath("\\REGISTRY\\MACHINE\\Software"));
  CHECK(LooksLikeNtDevicePath("\\SystemRoot\\System32\\ntoskrnl.exe"));
  CHECK(LooksLikeNtDevicePath("\\GLOBAL??\\C:"));
  CHECK(LooksLikeNtDevicePath("\\BaseNamedObjects\\Foo"));
  CHECK(LooksLikeNtDevicePath("\\Sessions\\1\\BaseNamedObjects\\Bar"));
}
