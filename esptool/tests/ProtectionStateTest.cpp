#include <Windows.h>
#include <doctest.h>

#include <string>

#include "esp/PhntUser.h"
#include "ppl/Protection.h"

using esptool::ppl::IfeoTagAction;
using esptool::ppl::IfeoWespState;
using esptool::ppl::IsAntimalwarePpl;
using esptool::ppl::IsElevated;
using esptool::ppl::IsValidIfeoImageName;
using esptool::ppl::OsVersionState;
using esptool::ppl::ParsedIfeoTagSpec;
using esptool::ppl::ParseIfeoTagSpec;
using esptool::ppl::ProtectionState;
using esptool::ppl::QueryCurrentProcess;
using esptool::ppl::QueryProcess;
using esptool::ppl::QuerySecureBootEnabled;
using esptool::ppl::SecureBootState;

TEST_CASE("IsAntimalwarePpl and PsProtectedValue admit both 0x31 and audit-mode 0x39") {
  CHECK(PS_PROTECTED_SIGNER_MASK == 0x0Fu);
  CHECK(PsProtectedValue(PsProtectedSignerAntimalware, FALSE,
                         PsProtectedTypeProtectedLight) == 0x31);
  CHECK(PsProtectedValue(PsProtectedSignerAntimalware, TRUE,
                         PsProtectedTypeProtectedLight) == 0x39);
  CHECK(IsAntimalwarePpl(0x31));
  CHECK(IsAntimalwarePpl(0x39));
  CHECK_FALSE(IsAntimalwarePpl(0x00));
  CHECK_FALSE(IsAntimalwarePpl(0x32));  // Full Protected, not ProtectedLight
  CHECK_FALSE(IsAntimalwarePpl(0x41));  // Lsa ProtectedLight
  CHECK_FALSE(IsAntimalwarePpl(0xF1));

  ProtectionState prod{};
  prod.level = 0x31;
  prod.type = 1;
  prod.audit = 0;
  prod.signer = 3;
  CHECK(prod.IsAntimalwareLight());
  CHECK(prod.IsAntimalwarePpl());
  CHECK(prod.Describe() == "0x31 (Antimalware, ProtectedLight, audit=0)");

  ProtectionState audit{};
  audit.level = 0x39;
  audit.type = 1;
  audit.audit = 1;
  audit.signer = 3;
  CHECK(audit.IsAntimalwareLight());
  CHECK(audit.IsAntimalwarePpl());
  CHECK(audit.Describe() == "0x39 (Antimalware, ProtectedLight, audit=1)");
}

TEST_CASE("ProtectionState type 2 is Protected not ProtectedLight") {
  ProtectionState state;
  state.type = 2;
  CHECK(state.Describe() == "0x00 (None, Protected, audit=0)");
}

TEST_CASE("OsVersionState and ParseIfeoTagSpec enforce .9818+ vs 29712 compatibility and safe filenames") {
  OsVersionState v29712{true, 10, 0, 29712, 1013};
  CHECK_FALSE(v29712.SupportsIfeoWespPermissions());

  OsVersionState v26200_old{true, 10, 0, 26200, 9817};
  CHECK_FALSE(v26200_old.SupportsIfeoWespPermissions());

  OsVersionState v26200_10d{true, 10, 0, 26200, 9818};
  CHECK(v26200_10d.SupportsIfeoWespPermissions());

  OsVersionState v26300_10d{true, 10, 0, 26300, 9818};
  CHECK(v26300_10d.SupportsIfeoWespPermissions());

  IfeoWespState ifeo_29712;
  ifeo_29712.image_name = "esptool.exe";
  ifeo_29712.os_version = v29712;
  ifeo_29712.hvci_enabled = true;
  const std::string note = ifeo_29712.CompatibilityNote();
  CHECK(note.find("29712.1013") != std::string::npos);
  CHECK(note.find(".9818") != std::string::npos);
  CHECK(note.find("HVCI") != std::string::npos);

  ParsedIfeoTagSpec parsed;
  std::string err;
  REQUIRE(ParseIfeoTagSpec("esptool_test.exe:1", parsed, err));
  CHECK(parsed.image_name == L"esptool_test.exe");
  CHECK(parsed.action == IfeoTagAction::SetRestricted);

  REQUIRE(ParseIfeoTagSpec("esptool_test.exe:2", parsed, err));
  CHECK(parsed.action == IfeoTagAction::SetFull);

  REQUIRE(ParseIfeoTagSpec("esptool_test.exe:clear", parsed, err));
  CHECK(parsed.action == IfeoTagAction::Clear);

  CHECK_FALSE(IsValidIfeoImageName(L"..\\evil.exe"));
  CHECK_FALSE(IsValidIfeoImageName(L"C:\\dir\\evil.exe"));
  CHECK_FALSE(ParseIfeoTagSpec("..\\evil.exe:1", parsed, err));
  CHECK_FALSE(ParseIfeoTagSpec("esptool.exe:99", parsed, err));
}

TEST_CASE("QueryCurrentProcess matches QueryProcess of GetCurrentProcessId") {
  const ProtectionState current = QueryCurrentProcess();
  CHECK(current.queried);
  CHECK(current.query_status >= 0);
  const ProtectionState by_id = QueryProcess(GetCurrentProcessId());
  CHECK(by_id.queried);
  CHECK(by_id.query_status >= 0);
  CHECK(current.level == by_id.level);
  CHECK(current.type == by_id.type);
  CHECK(current.audit == by_id.audit);
  CHECK(current.signer == by_id.signer);
}

TEST_CASE("QueryProcess of 0xFFFFFFFE equals the default ProtectionState") {
  const ProtectionState state = QueryProcess(0xFFFFFFFEul);
  const ProtectionState expected{};
  CHECK(state.level == expected.level);
  CHECK(state.type == expected.type);
  CHECK(state.audit == expected.audit);
  CHECK(state.signer == expected.signer);
  CHECK(state.Describe() == expected.Describe());
}

TEST_CASE("IsElevated matches TokenElevation on the current token") {
  HANDLE raw = nullptr;
  REQUIRE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw));
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  const BOOL ok = GetTokenInformation(raw, TokenElevation, &elevation,
                                      sizeof(elevation), &returned);
  CloseHandle(raw);
  const bool token_elevated = (ok != FALSE) && (elevation.TokenIsElevated != 0);
  CHECK(IsElevated() == token_elevated);
}

TEST_CASE("QuerySecureBootEnabled is queried xor a nonempty error") {
  const SecureBootState state = QuerySecureBootEnabled();
  if (state.queried) {
    CHECK(state.error.empty());
  } else if (state.error.find("Secure Boot key is absent") == 0) {
    CHECK(state.error.find("Secure Boot key is absent") == 0);
  } else {
    CHECK(state.error.find("UEFISecureBootEnabled is absent") == 0);
  }
}
