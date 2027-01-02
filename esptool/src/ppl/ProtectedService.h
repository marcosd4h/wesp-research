#pragma once

#include <Windows.h>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include "ipc/PipeChannel.h"
#include "util/UniqueHandle.h"

namespace esptool::esp {
class EspApi;
class EspSession;
}  // namespace esptool::esp

namespace esptool::ppl {

struct ServiceConfig {
  std::wstring service_name = L"esptool";
  std::wstring pipe_name = L"esptool";
  std::wstring dll_path;
  bool provision = true;
  unsigned permission = 0;  // 0 = auto (AM-PPL -> full, else restricted), 1 = restricted, 2 = full
  bool require_system_tcb = false;
  DWORD pipe_connect_timeout_ms = 60000;
  DWORD pipe_io_timeout_ms = 15000;
  // Optional bounded runtime in milliseconds (0 = run indefinitely until stop).
  DWORD duration_ms = 0;
  std::function<std::unique_ptr<esp::EspApi>(const std::wstring&)> api_factory;
  // Optional callback invoked once PipeServer::Start() and initial connect finish.
  std::function<void()> on_ready;
};

// Synchronized ProtectedService runtime owning PipeServer, stop_event_, and
// mutex-guarded EspApi / EspSession state.
class ProtectedService {
 public:
  explicit ProtectedService(ServiceConfig config);
  ~ProtectedService();

  ProtectedService(const ProtectedService&) = delete;
  ProtectedService& operator=(const ProtectedService&) = delete;
  ProtectedService(ProtectedService&&) = delete;
  ProtectedService& operator=(ProtectedService&&) = delete;

  // Starts the pipe listener and session, blocking until RequestStop() is
  // signaled or a fatal bind/provisioning error occurs. Returns ERROR_SUCCESS
  // (0) on clean run+stop, or a non-zero Win32 error code on startup failure.
  [[nodiscard]] DWORD Run();

  // Signals stop_event_ and stops PipeServer without touching session_ or api_
  // directly (safe to invoke from ServiceCtrlHandlerEx or another thread).
  void RequestStop() noexcept;

  // Blocks until PipeServer::Start() has completed (either running or failed).
  [[nodiscard]] bool WaitUntilReady(DWORD timeout_ms = 5000) const noexcept;

  [[nodiscard]] bool IsRunning() const noexcept { return server_.IsRunning(); }
  [[nodiscard]] std::wstring PipeSddl() const { return server_.Sddl(); }

  static DWORD WINAPI ServiceCtrlHandlerEx(DWORD control, DWORD event_type,
                                           LPVOID event_data,
                                           LPVOID context) noexcept;

 private:
  ServiceConfig config_;
  ipc::PipeServer server_;
  UniqueHandle stop_event_;
  UniqueHandle ready_event_;
  std::atomic<bool> stop_requested_{false};
  std::mutex session_mutex_;
  std::unique_ptr<esp::EspApi> api_;
  std::unique_ptr<esp::EspSession> session_;
};

// Builds the quoted lpBinaryPathName command line registered with CreateServiceW:
// `"<exe>" service run --service "<service>" --pipe "<pipe>" [--dll "<dll>"] --log "<log>" [--level "<lvl>"] [--permission "<p>"] [--no-provision]`
[[nodiscard]] std::wstring BuildServiceBinaryPathName(
    std::wstring_view service_name, std::wstring_view pipe_name,
    std::wstring_view dll_path, std::wstring_view binary_path,
    bool no_provision, std::wstring_view log_path = {},
    std::wstring_view level = {}, std::wstring_view permission = {});

// Dispatches a single IPC service request against the provided EspApi and
// EspSession without requiring SCM or pipe state.
void HandleServiceRequest(const esp::EspApi& api, esp::EspSession& session,
                          const ipc::Request& request,
                          ipc::Response& response,
                          HANDLE stop_event = nullptr,
                          bool service_provision = true);

// Keep callers that supplied a startup snapshot source-compatible. Readiness
// now follows the actual client handle, including connections made on retry.
inline void HandleServiceRequest(const esp::EspApi& api, esp::EspSession& session,
                                 bool, const ipc::Request& request,
                                 ipc::Response& response,
                                 HANDLE stop_event = nullptr,
                                 bool service_provision = true) {
  HandleServiceRequest(api, session, request, response, stop_event,
                       service_provision);
}

// Creates a demand-start Win32 service that runs the supplied binary with
// quoted --service, --pipe, and optional --dll/--log/--level/--permission args.
[[nodiscard]] bool Install(const std::wstring& service_name,
                           const std::wstring& pipe_name,
                           const std::wstring& dll_path,
                           const std::wstring& binary_path,
                           const std::wstring& display_name, bool no_provision,
                           std::string& error,
                           std::wstring_view log_path = {},
                           std::wstring_view level = {},
                           std::wstring_view permission = {});

// Backward-compatible overload defaulting pipe_name to service_name and empty dll_path.
[[nodiscard]] bool Install(const std::wstring& service_name,
                           const std::wstring& binary_path,
                           const std::wstring& display_name, bool no_provision,
                           std::string& error);

// Stops a service, polls QueryServiceStatusEx until SERVICE_STOPPED, and deletes it.
[[nodiscard]] bool Uninstall(const std::wstring& service_name,
                             std::string& error);

// Connects to the SCM and runs the service dispatcher.
[[nodiscard]] int RunService(const std::wstring& service_name,
                             const std::wstring& pipe_name,
                             const std::wstring& dll_path, bool provision,
                             unsigned permission = 0);
[[nodiscard]] int RunService(const std::wstring& service_name, bool provision);

// Runs the service serve loop in the current process without SCM.
// Installs a console Ctrl+C/Break/Close/Shutdown handler and optionally stops
// automatically after `duration_ms` (0 = run indefinitely until stop signal).
// Returns 0 on clean run, or Win32 error code on failure.
[[nodiscard]] int RunForeground(const std::wstring& pipe_name,
                                const std::wstring& dll_path, bool provision,
                                DWORD duration_ms = 0,
                                unsigned permission = 0);
[[nodiscard]] int RunForeground(const std::wstring& pipe_name, bool provision);

}  // namespace esptool::ppl
