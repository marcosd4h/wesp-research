#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspSession.h"

namespace esptool::process {
struct LaunchOutcome;
}

namespace esptool::esp {

// Outcome of exercising one export.
struct ExportOutcome {
  std::string name;
  std::uint8_t arity = 0;
  bool resolved = false;
  bool invoked = false;
  std::int64_t result = 0;
  std::string detail;
  std::string stage = "not_invoked";
};

// CLI options forwarded to child `call-one` workers in `RunIsolated`.
struct IsolatedForwardOptions {
  std::string dll_path;
  std::string altitude;
  std::string client_name;
  bool client_name_set = false;
  std::string mvi_guid;
  bool mvi_guid_requested = false;
  std::string permission;
  bool no_provision = false;
  bool no_auto_provision = false;
  bool force_provision = false;
  std::string level;
  std::string log_path;
  bool log_set = false;
  bool json = false;
};

// Exercises every export of espclient.dll.
//
// The in-process sweep prepares a live client and queue, then invokes each
// resolved PE export (all 120) with exact ABI-typed arguments. The isolated
// sweep spawns one child process per export without holding a conflicting
// parent \EspFilterPort connection.
class EspExercise {
 public:
  EspExercise(const EspApi& api, EspSession& session,
              IsolatedForwardOptions forward = {})
      : api_(api), session_(session), forward_(std::move(forward)) {}

  [[nodiscard]] std::vector<ExportOutcome> RunInProcess();
  [[nodiscard]] std::vector<ExportOutcome> RunIsolated();
  static void ClassifyIsolated(ExportOutcome& outcome,
                               const process::LaunchOutcome& worker);

  // Calls one named export with an ABI-typed argument vector. Used by the
  // `call-one` command; returns the HRESULT and optionally writes out_guid.
  static std::int64_t CallOne(const EspApi& api, EspSession& session,
                              std::string_view name, Guid* out_guid = nullptr,
                              bool* caught = nullptr);

  // The CRT entry point is not a callable API.
  [[nodiscard]] static bool IsExcluded(std::string_view name);

 private:
  // Creates the queue and connects a no-op callback. Does not Arm.
  void PrepareSession();

  const EspApi& api_;
  EspSession& session_;
  IsolatedForwardOptions forward_;
};

}  // namespace esptool::esp
