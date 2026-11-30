#include <doctest.h>

#include "esp/EspApi.h"
#include "esp/EspSession.h"
#include "ipc/PipeChannel.h"
#include "ppl/ProtectedService.h"

#include <Windows.h>

#include <string>

using esptool::ppl::HandleServiceRequest;
using esptool::ppl::RunForeground;
using esptool::ppl::RunService;
using esptool::ppl::Uninstall;

TEST_CASE("RunService empty name returns ERROR_INVALID_PARAMETER") {
  const int status = RunService(L"", false);
  CHECK(status == static_cast<int>(ERROR_INVALID_PARAMETER));
}

TEST_CASE("RunForeground empty name returns ERROR_INVALID_PARAMETER") {
  const int status = RunForeground(L"", false);
  CHECK(status == static_cast<int>(ERROR_INVALID_PARAMETER));
}

TEST_CASE("HandleServiceRequest Exports reports PeExportCount (120, excluding _DllMainCRTStartup)") {
  esptool::esp::EspApi api;
  esptool::esp::EspSession session(api);

  esptool::ipc::Request req{};
  esptool::ipc::Response resp{};

  req.kind = esptool::ipc::RequestKind::Ping;
  HandleServiceRequest(api, session, false, req, resp);
  CHECK(resp.status == 0);
  CHECK(resp.payload == "pong");

  req.kind = esptool::ipc::RequestKind::Exports;
  HandleServiceRequest(api, session, false, req, resp);
  CHECK(resp.status == 0);
  CHECK(resp.payload == "resolved 0 of 120");
}

TEST_CASE("Uninstall missing service fail-closes with a nonempty error") {
  // Install is live-only (CreateService can succeed on an elevated box); host
  // tests never call it.
  std::string error;
  CHECK_FALSE(Uninstall(L"esptool-ut-no-such-service-9e2f4c18", error));
  if (error.find("OpenSCManager failed") == 0) {
    CHECK(error.find("OpenSCManager failed") == 0);
  } else {
    CHECK(error.find("OpenService failed") == 0);
  }
}
