// SCM install/uninstall/run/foreground and mutex-serialized ProtectedService
// IPC dispatcher.

#include "ppl/ProtectedService.h"

#include <Windows.h>
#include <winsvc.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspCore.h"
#include "esp/EspEventSchema.h"
#include "esp/EspExercise.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspNtPath.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspSession.h"
#include "esp/EspStatus.h"
#include "ipc/PipeChannel.h"
#include "model/RuleDocument.h"
#include "model/RuleParser.h"
#include "ppl/Protection.h"
#include "ppl/TokenAttribute.h"
#include "process/SameImage.h"
#include "util/JsonWriter.h"
#include "util/Log.h"
#include "util/StrHelpers.h"
#include "util/UniqueWin.h"

namespace esptool::ppl {
namespace {

constexpr DWORD kStopWaitHintMs = 5000;
constexpr DWORD kStopPollIntervalMs = 100;
constexpr DWORD kStopPollTimeoutMs = 15000;
constexpr unsigned kHoldSliceMs = 50;

using text::Win32Message;

struct ScmRuntimeState {
  std::mutex mutex;
  SERVICE_STATUS_HANDLE status_handle = nullptr;
  SERVICE_STATUS status{};
  std::unique_ptr<ProtectedService> instance;
  ServiceConfig pending_config;
};

ScmRuntimeState& GlobalScmState() {
  static ScmRuntimeState state;
  return state;
}

void ReportScmStatus(DWORD current_state, DWORD win32_exit_code,
                     DWORD wait_hint) noexcept {
  ScmRuntimeState& scm = GlobalScmState();
  std::scoped_lock lock(scm.mutex);
  scm.status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  scm.status.dwCurrentState = current_state;
  scm.status.dwWin32ExitCode = win32_exit_code;
  scm.status.dwWaitHint = wait_hint;
  scm.status.dwControlsAccepted =
      current_state == SERVICE_RUNNING
          ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
          : 0;
  if (scm.status_handle != nullptr) {
    SetServiceStatus(scm.status_handle, &scm.status);
  }
}

[[nodiscard]] model::ClientSpec UniqueIpcClientSpec(
    std::string_view prefix, const ipc::IpcRequestOptions& opt) {
  model::ClientSpec spec;
  const unsigned stamp = static_cast<unsigned>(GetTickCount64() & 0xFFFFFFFFu) ^
                         static_cast<unsigned>(GetCurrentProcessId());
  spec.name = (opt.client_name_set && !opt.client_name.empty())
                  ? opt.client_name
                  : std::format("{}-{:08x}", prefix, stamp);
  spec.altitude = !opt.altitude.empty()
                      ? opt.altitude
                      : std::to_string(450000u + (stamp % 40000u));
  const std::string& gtext = !opt.guid.empty() ? opt.guid : opt.mvi_guid;
  if (!gtext.empty()) {
    std::array<std::uint8_t, text::kGuidOctets> bytes{};
    if (text::ParseGuid(gtext, bytes)) {
      spec.guid = std::bit_cast<esp::Guid>(bytes);
      spec.hasGuid = true;
    }
  } else if (opt.mvi_guid_requested) {
    GUID raw{};
    if (SUCCEEDED(CoCreateGuid(&raw))) {
      spec.guid = std::bit_cast<esp::Guid>(raw);
      spec.guid.data1 = kMviClientGuidData1;
      spec.hasGuid = true;
    }
  }
  return spec;
}

[[nodiscard]] bool ParseGuidStr(std::string_view s, esp::Guid& out) noexcept {
  std::array<std::uint8_t, text::kGuidOctets> bytes{};
  if (!text::ParseGuid(s, bytes)) {
    return false;
  }
  out = std::bit_cast<esp::Guid>(bytes);
  return true;
}

[[nodiscard]] std::string FormatGuidVal(const esp::Guid& g) {
  const auto oct = std::bit_cast<std::array<std::uint8_t, 16>>(g);
  return text::FormatGuid(oct);
}

[[nodiscard]] esp::EspResult LastFailureOrDefault(
    const esp::EspSession& session, esp::EspResult fallback = esp::kFail) {
  for (auto it = session.Steps().rbegin(); it != session.Steps().rend(); ++it) {
    if (!it->ok && esp::Failed(it->result)) {
      return it->result;
    }
  }
  return fallback;
}

[[nodiscard]] std::string FormatCapsMask(std::uint32_t caps) {
  if (caps == 0) {
    return "NONE";
  }
  std::string out;
  auto add = [&](std::uint32_t bit, const char* label) {
    if ((caps & bit) != 0u) {
      if (!out.empty()) {
        out += "|";
      }
      out += label;
    }
  };
  add(esp::kEventCapMonitor, "MONITOR");
  add(esp::kEventCapBlock, "BLOCK");
  add(esp::kEventCapAllow, "ALLOW");
  add(esp::kEventCapNotifyOnCompletion, "NOTIFY_ON_COMPLETION");
  add(esp::kEventCapModify, "MODIFY");
  return out.empty() ? std::format("0x{:X}", caps) : out;
}

[[nodiscard]] bool ParseIpcPropertyList(std::string_view kind,
                                        std::string_view raw,
                                        std::vector<unsigned>& out) {
  out.clear();
  if (raw.empty()) {
    return true;
  }
  const auto ctor = esp::ResolveFilterConstructorByName(kind);
  for (const std::string& part : text::Split(raw, ',')) {
    const std::string_view t = text::Trim(part);
    if (t.empty()) {
      return false;
    }
    if (t.size() > 8 &&
        esp::EqualsAsciiCaseInsensitive(t.substr(0, 8), "context:")) {
      std::uint64_t key = 0;
      if (!text::ParseUnsigned(t.substr(8), key) ||
          key > esp::kContextKeyMaxId) {
        return false;
      }
      out.push_back(
          esp::MakeContextKeyPropertyId(static_cast<std::uint32_t>(key)));
      continue;
    }
    std::uint64_t num = 0;
    if (text::ParseUnsigned(t, num)) {
      if (num == 0 || num > std::numeric_limits<unsigned>::max()) {
        return false;
      }
      out.push_back(static_cast<unsigned>(num));
      continue;
    }
    if (ctor.has_value()) {
      if (const auto pid = esp::ResolvePropertyByName(*ctor, t)) {
        out.push_back(*pid);
        continue;
      }
    }
    return false;
  }
  return true;
}

[[nodiscard]] bool ParseIpcSupportedList(std::string_view kind,
                                         std::string_view raw,
                                         std::vector<unsigned>& out) {
  out.clear();
  if (raw.empty()) {
    return true;
  }
  const std::string_view all_trim = text::Trim(raw);
  if (text::EqualsIgnoreCase(all_trim, "all")) {
    if (const auto ctor = esp::ResolveFilterConstructorByName(kind)) {
      for (const esp::PropertySchemaEntry& e : esp::kPropertySchemas) {
        if (e.ctor == *ctor && e.property_id != 0) {
          out.push_back(e.property_id);
        }
      }
    }
    return !out.empty();
  }
  for (const std::string& part : text::Split(raw, ',')) {
    const std::string_view t = text::Trim(part);
    std::uint64_t num = 0;
    if (!text::ParseUnsigned(t, num) ||
        num > std::numeric_limits<unsigned>::max()) {
      return false;
    }
    if (num != 0) {
      out.push_back(static_cast<unsigned>(num));
    }
  }
  return true;
}

[[nodiscard]] bool ParseIpcFileId(std::string_view raw,
                                  esp::FileIdDescriptorRaw& out) {
  std::string hex;
  for (const char ch : raw) {
    if (ch != '-' && ch != ' ' && ch != ':') {
      hex.push_back(ch);
    }
  }
  if (hex.size() != 32) {
    return false;
  }
  out = esp::FileIdDescriptorRaw{};
  out.kind = esp::kFileIdDescriptorKind;
  for (std::size_t i = 0; i < 16; ++i) {
    std::string tok = "0x";
    tok.push_back(hex[i * 2]);
    tok.push_back(hex[i * 2 + 1]);
    std::uint64_t b = 0;
    if (!text::ParseUnsigned(tok, b) || b > 255) {
      return false;
    }
    out.file_id[i] = static_cast<std::uint8_t>(b);
  }
  return true;
}

[[nodiscard]] bool CreateIpcReference(esp::EspSession& session,
                                      const ipc::IpcRequestOptions& opt,
                                      std::string_view kind,
                                      esp::ObjectReference& ref) {
  auto resolve_id = [](std::string_view s, DWORD self_id) -> int {
    if (s.empty() || text::EqualsIgnoreCase(s, "self")) {
      return static_cast<int>(self_id);
    }
    std::uint64_t p = 0;
    if (!text::ParseUnsigned(s, p) ||
        p > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
      return -1;
    }
    return static_cast<int>(p);
  };
  if (kind == "process" || kind == "process-token") {
    const int pid = resolve_id(opt.pid, GetCurrentProcessId());
    return pid >= 0 && session.CreatePidReference(
                           kind == "process" ? "EspCreateProcessReference"
                                             : "EspCreateProcessTokenReference",
                           pid, ref);
  }
  if (kind == "thread" || kind == "thread-token") {
    const int tid = resolve_id(opt.tid, GetCurrentThreadId());
    return tid >= 0 && session.CreatePidReference(
                           kind == "thread" ? "EspCreateThreadReference"
                                            : "EspCreateThreadTokenReference",
                           tid, ref);
  }
  if (kind == "token") {
    if (!opt.tid.empty() && opt.pid.empty()) {
      const int tid = resolve_id(opt.tid, GetCurrentThreadId());
      return tid >= 0 &&
             session.CreatePidReference("EspCreateThreadTokenReference", tid,
                                        ref);
    }
    const int pid = resolve_id(opt.pid, GetCurrentProcessId());
    return pid >= 0 &&
           session.CreatePidReference("EspCreateProcessTokenReference", pid,
                                      ref);
  }
  if (kind == "desktop") {
    const std::wstring d = opt.object_name.empty()
                               ? std::wstring(L"Default")
                               : text::ToUtf16(opt.object_name);
    return session.CreateDesktopReference(d, ref);
  }
  if (kind == "volume") {
    esp::Guid vol{};
    return ParseGuidStr(opt.volume, vol) &&
           session.CreateVolumeReference(vol, ref);
  }
  if (kind == "registry" || kind == "registry-key") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreateRegistryKeyReference",
                                       text::ToUtf16(opt.path), ref);
  }
  if (kind == "disk") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreateDiskReference",
                                       text::ToUtf16(opt.path), ref);
  }
  if (kind == "pipe") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreatePipeReference",
                                       text::ToUtf16(opt.path), ref);
  }
  if (kind == "mailslot") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreateMailslotReference",
                                       text::ToUtf16(opt.path), ref);
  }
  if (kind == "file" || kind == "stream" || kind == "filestream") {
    if (!opt.file_id.empty()) {
      esp::Guid vol{};
      esp::FileIdDescriptorRaw fid{};
      if (!ParseGuidStr(opt.volume, vol) || !ParseIpcFileId(opt.file_id, fid)) {
        return false;
      }
      if (kind == "stream" || kind == "filestream") {
        const std::wstring st = text::ToUtf16(opt.stream);
        return session.CreateStreamByIdReference(
            vol, fid, st.empty() ? nullptr : st.c_str(), ref);
      }
      return session.CreateFileIdReference(vol, fid, ref);
    }
    if (opt.path.empty()) {
      return false;
    }
    return session.CreatePathReference(
        (kind == "stream" || kind == "filestream")
            ? "EspCreateFileStreamReferenceByPath"
            : "EspCreateFileReferenceByPath",
        esp::ExpandFilterValue(opt.path), ref);
  }
  if (kind == "event") {
    std::uint64_t eid = 0;
    return text::ParseUnsigned(opt.event_id, eid) && eid != 0 &&
           session.CreateEventObjectById(eid, ref);
  }
  return false;
}

void HoldOrPumpWithStop(esp::EspSession& session, bool has_queue, bool iocp,
                        unsigned duration_ms, unsigned max_events,
                        HANDLE stop_event) {
  if (duration_ms == 0) {
    return;
  }
  const ULONGLONG deadline = GetTickCount64() + duration_ms;
  while (GetTickCount64() < deadline) {
    if (stop_event != nullptr &&
        WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
      return;
    }
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) {
      break;
    }
    const unsigned slice = static_cast<unsigned>(
        std::min<ULONGLONG>(deadline - now, kHoldSliceMs));
    if (has_queue) {
      if (session.NotificationsReceived() >= max_events) {
        if (stop_event != nullptr) {
          if (WaitForSingleObject(stop_event, slice) == WAIT_OBJECT_0) {
            return;
          }
        } else {
          std::this_thread::sleep_for(std::chrono::milliseconds{slice});
        }
      } else if (iocp) {
        session.PumpNotificationsIocp(
            slice, max_events - session.NotificationsReceived());
      } else {
        session.PumpNotifications(slice,
                                  max_events - session.NotificationsReceived());
      }
    } else if (stop_event != nullptr) {
      if (WaitForSingleObject(stop_event, slice) == WAIT_OBJECT_0) {
        return;
      }
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds{slice});
    }
  }
}

void WINAPI ServiceMainEntry(DWORD, LPWSTR*) {
  ScmRuntimeState& scm = GlobalScmState();
  ServiceConfig cfg;
  {
    std::scoped_lock lock(scm.mutex);
    cfg = scm.pending_config;
    scm.instance = std::make_unique<ProtectedService>(cfg);
  }

  ProtectedService* raw_instance = nullptr;
  {
    std::scoped_lock lock(scm.mutex);
    raw_instance = scm.instance.get();
  }

  const SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(
      cfg.service_name.c_str(), &ProtectedService::ServiceCtrlHandlerEx,
      raw_instance);
  if (handle == nullptr) {
    Log::Error(std::format("RegisterServiceCtrlHandlerExW failed (error {})",
                           GetLastError()));
    std::scoped_lock lock(scm.mutex);
    scm.instance.reset();
    return;
  }

  {
    std::scoped_lock lock(scm.mutex);
    scm.status_handle = handle;
  }

  ReportScmStatus(SERVICE_RUNNING, NO_ERROR, 0);
  DWORD exit_code = NO_ERROR;
  try {
    exit_code = raw_instance->Run();
  } catch (...) {
    Log::Error("the service loop raised an unexpected exception");
    exit_code = ERROR_INTERNAL_ERROR;
  }

  {
    std::scoped_lock lock(scm.mutex);
    scm.instance.reset();
  }
  ReportScmStatus(SERVICE_STOPPED, exit_code, 0);
}

}  // namespace

ProtectedService::ProtectedService(ServiceConfig config)
    : config_(std::move(config)) {
  stop_event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  ready_event_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  server_.SetTimeouts(config_.pipe_connect_timeout_ms,
                      config_.pipe_io_timeout_ms);
}

ProtectedService::~ProtectedService() { RequestStop(); }

void ProtectedService::RequestStop() noexcept {
  stop_requested_.store(true);
  if (stop_event_) {
    SetEvent(stop_event_.get());
  }
  server_.Stop();
}

bool ProtectedService::WaitUntilReady(DWORD timeout_ms) const noexcept {
  if (!ready_event_) {
    return false;
  }
  return WaitForSingleObject(ready_event_.get(), timeout_ms) == WAIT_OBJECT_0;
}

DWORD WINAPI ProtectedService::ServiceCtrlHandlerEx(DWORD control, DWORD,
                                                    LPVOID,
                                                    LPVOID context) noexcept {
  auto* self = static_cast<ProtectedService*>(context);
  if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
    ReportScmStatus(SERVICE_STOP_PENDING, NO_ERROR, kStopWaitHintMs);
    if (self != nullptr) {
      self->RequestStop();
    }
    return NO_ERROR;
  }
  if (control == SERVICE_CONTROL_INTERROGATE) {
    return NO_ERROR;
  }
  return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD ProtectedService::Run() {
  if (config_.pipe_name.empty()) {
    if (ready_event_) {
      SetEvent(ready_event_.get());
    }
    return ERROR_INVALID_PARAMETER;
  }

  if (config_.provision || config_.require_system_tcb) {
    std::string trust_error;
    if (!RequireSystemWithTcb(trust_error)) {
      Log::Error(trust_error);
      if (ready_event_) {
        SetEvent(ready_event_.get());
      }
      return ERROR_ACCESS_DENIED;
    }
  }
  if (config_.provision) {
    const unsigned permission = QueryCurrentProcess().IsAntimalwareLight()
                                    ? kWespPermissionFull
                                    : kWespPermissionRestricted;
    std::string attribute_error;
    if (!SetWespPermission(permission, attribute_error)) {
      Log::Warn(std::format("could not set {}: {}", kWespPermissionClaim,
                            attribute_error));
    } else {
      Log::Info(std::format("{} set to {}", kWespPermissionClaim, permission));
    }
  }

  std::string start_error;
  if (!server_.Start(config_.pipe_name, start_error)) {
    const DWORD last_err = GetLastError();
    Log::Error(
        std::format("could not create the service pipe: {}", start_error));
    if (ready_event_) {
      SetEvent(ready_event_.get());
    }
    return last_err != 0 ? last_err : ERROR_PIPE_NOT_CONNECTED;
  }

  {
    std::scoped_lock lock(session_mutex_);
    if (config_.api_factory) {
      api_ = config_.api_factory(config_.dll_path);
    } else {
      api_ = std::make_unique<esp::EspApi>();
      if (!api_->Load(config_.dll_path)) {
        Log::Error(std::format("espclient.dll could not be loaded: {}",
                               api_->LastErrorMessage()));
      }
    }
    if (api_) {
      session_ = std::make_unique<esp::EspSession>(*api_);
      session_->SetQuietOutput(true);
    }
  }

  std::thread connect_thread;
  if (api_ && (api_->IsLoaded() || api_->ResolvedCount() > 0)) {
    connect_thread = std::thread([this]() {
      std::scoped_lock lock(session_mutex_);
      if (stop_requested_.load() || !session_) {
        return;
      }
      ipc::IpcRequestOptions default_opt{};
      model::ClientSpec client =
          UniqueIpcClientSpec("esptool-service", default_opt);
      session_connected_ = session_->Connect(client);
      if (session_connected_) {
        // Pre-create the service event queue during session setup so
        // notification-bearing IPC rule documents have a valid ESP_EVENT_QUEUE.
        (void)session_->CreateQueue();
      } else {
        Log::Warn("client registration failed; the service keeps serving");
      }
    });
  }

  if (ready_event_) {
    SetEvent(ready_event_.get());
  }
  Log::Info(std::format("esptool service is listening on pipe '{}'",
                        text::ToUtf8(config_.pipe_name)));

  const ipc::RequestHandler handler = [this](const ipc::Request& request,
                                             ipc::Response& response) {
    std::scoped_lock lock(session_mutex_);
    if (!api_ || !session_) {
      response.status = esp::kModNotFound;
      response.payload = "espclient.dll is not loaded";
      return;
    }
    HandleServiceRequest(*api_, *session_, session_connected_, request,
                         response, stop_event_.get());
  };

  while (!stop_requested_.load()) {
    std::string serve_error;
    if (!server_.ServeOne(handler, serve_error)) {
      if (!stop_requested_.load() && !serve_error.empty()) {
        Log::Error(std::format("pipe server stopped: {}", serve_error));
      }
      break;
    }
  }

  server_.Stop();
  if (connect_thread.joinable()) {
    connect_thread.join();
  }

  // Perform session_.Disconnect() once on the main service thread under
  // session_mutex_ after PipeServer and connect_thread have exited.
  {
    std::scoped_lock lock(session_mutex_);
    if (session_) {
      session_->Disconnect();
      session_.reset();
    }
    session_connected_ = false;
    if (api_) {
      api_->Unload();
      api_.reset();
    }
  }

  Log::Info("esptool service stopped");
  return NO_ERROR;
}

std::wstring BuildServiceBinaryPathName(std::wstring_view service_name,
                                        std::wstring_view pipe_name,
                                        std::wstring_view dll_path,
                                        std::wstring_view binary_path,
                                        bool no_provision) {
  const std::wstring eff_service =
      service_name.empty() ? std::wstring(L"esptool")
                           : std::wstring(service_name);
  const std::wstring eff_pipe =
      pipe_name.empty() ? eff_service : std::wstring(pipe_name);
  const std::wstring log_path = std::wstring(binary_path) + L".log";

  std::wstring cmd = process::QuoteCommandArgument(binary_path);
  cmd += L" service run --service ";
  cmd += process::QuoteCommandArgument(eff_service);
  cmd += L" --pipe ";
  cmd += process::QuoteCommandArgument(eff_pipe);
  if (!dll_path.empty()) {
    cmd += L" --dll ";
    cmd += process::QuoteCommandArgument(dll_path);
  }
  cmd += L" --log ";
  cmd += process::QuoteCommandArgument(log_path);
  if (no_provision) {
    cmd += L" --no-provision";
  }
  return cmd;
}

bool Install(const std::wstring& service_name, const std::wstring& pipe_name,
             const std::wstring& dll_path, const std::wstring& binary_path,
             const std::wstring& display_name, bool no_provision,
             std::string& error) {
  error.clear();
  if (service_name.empty() || binary_path.empty()) {
    error = "service name and executable path must be non-empty";
    return false;
  }
  UniqueServiceHandle manager(
      OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS));
  if (!manager) {
    error = Win32Message("OpenSCManager failed", GetLastError());
    return false;
  }

  const std::wstring command_line = BuildServiceBinaryPathName(
      service_name, pipe_name, dll_path, binary_path, no_provision);
  const std::wstring eff_display =
      display_name.empty() ? service_name : display_name;

  UniqueServiceHandle service(CreateServiceW(
      manager.get(), service_name.c_str(), eff_display.c_str(),
      SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
      SERVICE_ERROR_NORMAL, command_line.c_str(), nullptr, nullptr, nullptr,
      nullptr, nullptr));
  if (!service) {
    const DWORD failure = GetLastError();
    if (failure == ERROR_SERVICE_EXISTS) {
      error =
          std::format("service already exists: {}", text::ToUtf8(service_name));
    } else {
      error = Win32Message("CreateService failed", failure);
    }
    return false;
  }
  return true;
}

bool Install(const std::wstring& service_name, const std::wstring& binary_path,
             const std::wstring& display_name, bool no_provision,
             std::string& error) {
  return Install(service_name, service_name, L"", binary_path, display_name,
                 no_provision, error);
}

bool Uninstall(const std::wstring& service_name, std::string& error) {
  error.clear();
  ScmService scm;
  if (!OpenScmService(service_name, SC_MANAGER_CONNECT,
                      SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE, scm,
                      error)) {
    return false;
  }

  SERVICE_STATUS_PROCESS ssp{};
  DWORD bytes_needed = 0;
  if (QueryServiceStatusEx(scm.service.get(), SC_STATUS_PROCESS_INFO,
                           reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                           &bytes_needed) != FALSE &&
      ssp.dwCurrentState != SERVICE_STOPPED) {
    if (ssp.dwCurrentState != SERVICE_STOP_PENDING) {
      SERVICE_STATUS stop_status{};
      if (!ControlService(scm.service.get(), SERVICE_CONTROL_STOP,
                          &stop_status)) {
        const DWORD ctrl_err = GetLastError();
        if (ctrl_err != ERROR_SERVICE_NOT_ACTIVE &&
            ctrl_err != ERROR_SHUTDOWN_IN_PROGRESS) {
          error = Win32Message("ControlService(STOP) failed", ctrl_err);
          return false;
        }
      }
    }

    const ULONGLONG deadline = GetTickCount64() + kStopPollTimeoutMs;
    while (GetTickCount64() < deadline) {
      if (!QueryServiceStatusEx(scm.service.get(), SC_STATUS_PROCESS_INFO,
                                reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                                &bytes_needed)) {
        error = Win32Message("QueryServiceStatusEx failed", GetLastError());
        return false;
      }
      if (ssp.dwCurrentState == SERVICE_STOPPED) {
        break;
      }
      std::this_thread::sleep_for(
          std::chrono::milliseconds{kStopPollIntervalMs});
    }
    if (ssp.dwCurrentState != SERVICE_STOPPED) {
      error = std::format(
          "timed out waiting for service '{}' to reach SERVICE_STOPPED",
          text::ToUtf8(service_name));
      return false;
    }
  }

  if (!DeleteService(scm.service.get())) {
    error = Win32Message("DeleteService failed", GetLastError());
    return false;
  }
  return true;
}

void HandleServiceRequest(const esp::EspApi& api, esp::EspSession& session,
                          bool connected, const ipc::Request& request,
                          ipc::Response& response, HANDLE stop_event) {
  response.status = esp::kOk;
  response.payload.clear();
  const ipc::IpcRequestOptions& opt = request.options;
  const bool want_json = opt.json;

  switch (request.kind) {
    case ipc::RequestKind::Ping: {
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(true, "ping", esp::kOk);
        jw.Key("reply").String("pong");
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = "pong";
      }
      break;
    }

    case ipc::RequestKind::Status:
    case ipc::RequestKind::Trust: {
      TokenAttributeState attribute;
      std::string attribute_error;
      (void)QueryWespPermission(attribute, attribute_error);
      const ProtectionState prot = QueryCurrentProcess();
      const CodeIntegrityState ci = QueryCodeIntegrity();
      const IfeoWespState ifeo = QueryIfeoWespPermissions();
      const PrivilegeState tcb = QueryPrivilege(SE_TCB_NAME);
      const bool is_sys = IsSystemAccount();

      bool session_ok = connected;
      if (request.kind == ipc::RequestKind::Trust && !session_ok &&
          (api.IsLoaded() || api.ResolvedCount() > 0)) {
        esp::EspSession temp(api);
        temp.SetQuietOutput(true);
        session_ok = temp.Connect(UniqueIpcClientSpec("esptool-ipc-trust", opt));
        if (session_ok) {
          (void)temp.CreateQueue();
        }
        if (!session_ok) {
          response.status = LastFailureOrDefault(temp);
        }
        temp.Disconnect();
      }

      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(response.status == esp::kOk,
                         request.kind == ipc::RequestKind::Trust ? "trust"
                                                                 : "status",
                         response.status);
        jw.Key("account").String(is_sys ? "SYSTEM" : "not-SYSTEM");
        jw.Key("tcb").String(
            tcb.present ? (tcb.enabled ? "enabled" : "present") : "absent");
        jw.Key("protection").String(prot.Describe());
        jw.Key("attribute").String(attribute.Describe());
        jw.Key("codeintegrity").String(ci.Describe());
        jw.Key("ifeo_wesp").String(ifeo.Describe());
        jw.Key("ifeo_note").String(ifeo.CompatibilityNote());
        jw.Key("connected").Bool(session_ok);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format(
            "{}\naccount={} tcb={}\nattribute={}\nifeo-wesp={}\nifeo-note={}\n"
            "connect={}",
            prot.Describe(), is_sys ? "SYSTEM" : "not-SYSTEM",
            tcb.present ? (tcb.enabled ? "enabled" : "present") : "absent",
            attribute.Describe(), ifeo.Describe(), ifeo.CompatibilityNote(),
            session_ok ? "ok" : "pending_or_failed");
      }
      break;
    }

    case ipc::RequestKind::Exports: {
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(true, "exports", esp::kOk);
        jw.Key("resolved").Uint64(api.ResolvedCount());
        jw.Key("total").Uint64(api.PeExportCount());
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format("resolved {} of {}", api.ResolvedCount(),
                                       api.PeExportCount());
      }
      break;
    }

    case ipc::RequestKind::Connect: {
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      const bool connected_ok =
          sub.Connect(UniqueIpcClientSpec("esptool-ipc-conn", opt));
      const bool queue_ok = connected_ok && sub.CreateQueue();
      const bool armed_ok = queue_ok && sub.ConnectAndArm();
      const bool ok = connected_ok && queue_ok && armed_ok;
      if (!ok) {
        response.status = LastFailureOrDefault(sub);
      }
      const std::string cid = FormatGuidVal(sub.ClientId());
      sub.Disconnect();
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "connect", response.status);
        jw.Key("client_id").String(cid);
        jw.Key("queue_created").Bool(queue_ok);
        jw.Key("armed").Bool(armed_ok);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("connect {} client-id={}", ok ? "ok" : "fail", cid);
      }
      break;
    }

    case ipc::RequestKind::Exercise: {
      esp::EspExercise exercise(api, session);
      const std::vector<esp::ExportOutcome> outcomes =
          opt.isolated ? exercise.RunIsolated() : exercise.RunInProcess();
      std::size_t succeeded = 0;
      std::size_t faulted = 0;
      for (const esp::ExportOutcome& outcome : outcomes) {
        if (outcome.invoked &&
            esp::Succeeded(static_cast<esp::EspResult>(outcome.result))) {
          ++succeeded;
        }
        const auto raw_u32 = static_cast<std::uint32_t>(outcome.result);
        if (outcome.invoked &&
            (raw_u32 & esp::kNtStatusErrorMask) == esp::kNtStatusErrorMask) {
          ++faulted;
        }
      }
      if (faulted > 0) {
        response.status = esp::kFail;
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(faulted == 0, "exercise", response.status);
        jw.Key("total").Uint64(outcomes.size());
        jw.Key("succeeded").Uint64(succeeded);
        jw.Key("seh_fault_count").Uint64(faulted);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("exercised {}, succeeded {}, faulted {}",
                        outcomes.size(), succeeded, faulted);
      }
      break;
    }

    case ipc::RequestKind::CallOne: {
      const std::string target =
          !opt.call_one_target.empty() ? opt.call_one_target : request.payload;
      if (target.empty()) {
        response.status = esp::kInvalidArg;
        response.payload = "call-one requires <name>";
        break;
      }
      esp::Guid out_guid{};
      const std::int64_t raw =
          esp::EspExercise::CallOne(api, session, target, &out_guid);
      const auto hr = static_cast<esp::EspResult>(raw);
      response.status = esp::Succeeded(hr) ? esp::kOk : hr;
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(esp::Succeeded(hr), "call-one", hr);
        jw.Key("export").String(target);
        jw.Key("detail").String(esp::DescribeResult(hr));
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format("{} {} {}", target, esp::HexResult(hr),
                                       esp::DescribeResult(hr));
      }
      break;
    }

    case ipc::RequestKind::MatchPattern: {
      if (!opt.pattern_set || !opt.input_set) {
        response.status = esp::kInvalidArg;
        response.payload = "match-pattern requires --pattern and --input";
        break;
      }
      bool matched = false;
      esp::EspResult hr = esp::kOk;
      const bool ok = esp::MatchPatternWithApi(
          api, text::ToUtf16(opt.pattern), text::ToUtf16(opt.pattern_input),
          opt.ignore_case, matched, hr);
      if (!ok) {
        response.status = esp::Failed(hr) ? hr : esp::kFail;
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "match-pattern", response.status);
        jw.Key("matched").Bool(matched);
        jw.Key("ignore_case").Bool(opt.ignore_case);
        jw.Key("pattern").String(opt.pattern);
        jw.Key("input").String(opt.pattern_input);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("matched={}", matched ? "true" : "false");
      }
      break;
    }

    case ipc::RequestKind::Rules:
    case ipc::RequestKind::PersistRules:
    case ipc::RequestKind::Monitor: {
      const model::ParseOutcome parsed = model::ParseRuleText(request.payload);
      if (!parsed.ok) {
        response.status = esp::kInvalidArg;
        response.payload = std::format("parse error: {}", parsed.error);
        break;
      }
      model::RuleDocument doc = parsed.document;
      if (request.kind == ipc::RequestKind::PersistRules) {
        for (model::RuleSpec& s : doc.rules) {
          if (s.lifetime != model::RuleLifetime::PersistedEarlyBoot) {
            s.lifetime = model::RuleLifetime::Persisted;
          }
        }
      }

      // Use either a dedicated session (when --guid / persist-rules is used) or
      // the persistent service session.
      const bool use_sub_session =
          request.kind == ipc::RequestKind::PersistRules || !opt.guid.empty() ||
          doc.client.hasGuid;
      std::unique_ptr<esp::EspSession> sub_holder;
      esp::EspSession* target_session = &session;
      if (use_sub_session) {
        sub_holder = std::make_unique<esp::EspSession>(api);
        sub_holder->SetQuietOutput(true);
        target_session = sub_holder.get();
        model::ClientSpec cspec = UniqueIpcClientSpec("esptool-ipc-rules", opt);
        if (doc.client.hasGuid && opt.guid.empty()) {
          cspec.guid = doc.client.guid;
          cspec.hasGuid = true;
        }
        bool sub_conn = false;
        if (cspec.hasGuid &&
            (!opt.guid.empty() || opt.add_or_replace || opt.replace_all)) {
          if (target_session->ConnectExisting(cspec.guid)) {
            target_session->SetUnregisterOnDisconnect(false);
            sub_conn = true;
          }
        }
        if (!sub_conn && !target_session->Connect(cspec)) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspConnectClient failed";
          target_session->Disconnect();
          break;
        }
        if (request.kind == ipc::RequestKind::PersistRules) {
          target_session->SetUnregisterOnDisconnect(false);
        }
      } else if (!connected && !session.ClientHandle()) {
        model::ClientSpec cspec = UniqueIpcClientSpec("esptool-service", opt);
        if (session.Connect(cspec)) {
          (void)session.CreateQueue();
        }
      }

      const bool needs_queue = esp::DocumentNeedsQueue(doc);
      if (needs_queue &&
          (!target_session->QueueHandle() ||
           esp::DocumentRequiredQueueLifetime(doc) !=
               esp::kEventQueueLifetimeClientSession)) {
        if (!target_session->CreateQueue(
                esp::DocumentRequiredQueueLifetime(doc))) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspCreateEventQueue failed";
          if (sub_holder) {
            sub_holder->Disconnect();
          }
          break;
        }
      }

      if (!opt.add_or_replace && !opt.replace_all) {
        (void)target_session->RemoveAllRules();
      }
      const std::uint32_t utype = opt.add_or_replace
                                      ? esp::kRuleUpdateTypeAddOrReplace
                                      : esp::kRuleUpdateTypeAdd;
      const std::uint32_t uflags = opt.replace_all
                                       ? esp::kRuleUpdateFlagRemoveAllExisting
                                       : esp::kRuleUpdateFlagsNone;
      const esp::InstallStatus installed =
          target_session->InstallRules(doc, utype, uflags);
      if (installed != esp::InstallStatus::Complete) {
        response.status = LastFailureOrDefault(*target_session);
      } else if (request.kind == ipc::RequestKind::Monitor ||
                 (opt.duration_set && opt.duration_ms > 0)) {
        const unsigned max_ev =
            request.kind == ipc::RequestKind::Monitor
                ? opt.max_notifications
                : (opt.max_notifications_set
                       ? opt.max_notifications
                       : std::numeric_limits<unsigned>::max());
        HoldOrPumpWithStop(*target_session, needs_queue, opt.iocp,
                           opt.duration_ms, max_ev, stop_event);
        if (request.kind == ipc::RequestKind::Monitor) {
          const unsigned got = target_session->NotificationsReceived();
          if (opt.expect_zero) {
            if (got != 0u) {
              response.status = esp::kFail;
            }
          } else if (!opt.allow_zero && got == 0u) {
            response.status = esp::kTimeout;
          }
        }
      }

      const auto rule_summaries = target_session->InstalledRuleSummaries();
      std::vector<std::string> rule_ids;
      for (const esp::Rule& r : target_session->InstalledRules()) {
        esp::Guid rid{};
        if (target_session->GetRuleId(r, rid)) {
          rule_ids.push_back(FormatGuidVal(rid));
        }
      }
      const std::string cid_str = FormatGuidVal(target_session->ClientId());
      const unsigned notif_count = target_session->NotificationsReceived();

      if (sub_holder) {
        sub_holder->Disconnect();
      }

      const char* cmd_label =
          request.kind == ipc::RequestKind::PersistRules
              ? "persist-rules"
              : (request.kind == ipc::RequestKind::Monitor ? "monitor"
                                                           : "rules");
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(response.status == esp::kOk, cmd_label,
                         response.status);
        jw.Key("client_id").String(cid_str);
        jw.Key("parsed_rules").Uint64(doc.rules.size());
        jw.Key("notifications").Uint64(notif_count);
        jw.Key("rule_ids").BeginArray();
        for (const std::string& rid : rule_ids) {
          jw.String(rid);
        }
        jw.EndArray();
        jw.Key("by_rule").BeginArray();
        for (const auto& rs : rule_summaries) {
          jw.BeginObject();
          jw.Key("id").String(FormatGuidVal(rs.id));
          jw.Key("name").String(rs.name);
          jw.Key("event_type").Uint64(rs.event_type);
          jw.Key("hits").Uint64(rs.hits);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format(
            "parsed {} rules, install {}, client-id={}", doc.rules.size(),
            installed == esp::InstallStatus::Complete
                ? "succeeded"
                : (installed == esp::InstallStatus::Partial ? "partial"
                                                            : "failed"),
            cid_str);
      }
      break;
    }

    case ipc::RequestKind::EnumRules: {
      esp::EspSession* target = &session;
      std::unique_ptr<esp::EspSession> sub;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "enum-rules --guid is not a valid GUID";
          break;
        }
        sub = std::make_unique<esp::EspSession>(api);
        sub->SetQuietOutput(true);
        sub->SetUnregisterOnDisconnect(false);
        if (!sub->ConnectExisting(cid)) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        target = sub.get();
      }
      int count = 0;
      std::vector<esp::Guid> ids;
      const bool ok = opt.lifetime_set
                          ? target->EnumerateRuleIds(
                                static_cast<int>(opt.collection_lifetime),
                                count, &ids)
                          : target->EnumerateAllRules(count, &ids);
      if (!ok) {
        response.status = LastFailureOrDefault(*target);
      }
      if (sub) {
        sub->Disconnect();
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "enum-rules", response.status);
        jw.Key("count").Int64(count);
        jw.Key("rules").BeginArray();
        for (const esp::Guid& rid : ids) {
          jw.String(FormatGuidVal(rid));
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        std::string txt = std::format("rules {}", count);
        for (const esp::Guid& rid : ids) {
          txt += std::format("\nrule {}", FormatGuidVal(rid));
        }
        response.payload = std::move(txt);
      }
      break;
    }

    case ipc::RequestKind::RemoveRules:
    case ipc::RequestKind::EnableRule:
    case ipc::RequestKind::DisableRule:
    case ipc::RequestKind::DeleteRule: {
      esp::EspSession* target = &session;
      std::unique_ptr<esp::EspSession> sub;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub = std::make_unique<esp::EspSession>(api);
        sub->SetQuietOutput(true);
        sub->SetUnregisterOnDisconnect(false);
        if (!sub->ConnectExisting(cid)) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        target = sub.get();
      }

      const std::string raw_rids =
          !opt.rule_id.empty()
              ? opt.rule_id
              : (!opt.remove_rule.empty()
                     ? opt.remove_rule
                     : (!opt.enable_rule.empty() ? opt.enable_rule
                                                 : opt.disable_rule));
      const char* rule_mut_cmd =
          request.kind == ipc::RequestKind::EnableRule
              ? "enable-rule"
              : (request.kind == ipc::RequestKind::DisableRule
                     ? "disable-rule"
                     : (request.kind == ipc::RequestKind::DeleteRule
                            ? "delete-rule"
                            : "remove-rules"));
      bool ok = false;
      if (!raw_rids.empty() || request.kind != ipc::RequestKind::RemoveRules) {
        std::vector<esp::Guid> rids;
        for (const std::string& tok : text::Split(raw_rids, ',')) {
          esp::Guid g{};
          if (!ParseGuidStr(text::Trim(tok), g)) {
            response.status = esp::kInvalidArg;
            response.payload = "invalid rule GUID";
            if (sub) {
              sub->Disconnect();
            }
            return;
          }
          rids.push_back(g);
        }
        if (rids.empty()) {
          response.status = esp::kInvalidArg;
          response.payload = "at least one rule GUID is required";
          if (sub) {
            sub->Disconnect();
          }
          break;
        }
        if (request.kind == ipc::RequestKind::EnableRule) {
          ok = target->EnableRulesByIds(rids);
        } else if (request.kind == ipc::RequestKind::DisableRule) {
          ok = target->DisableRulesByIds(rids);
        } else {
          ok = target->DeleteRulesByIds(rids);
        }
      } else if (opt.lifetime_set && !opt.all_client) {
        if (opt.collection_lifetime < 1 || opt.collection_lifetime > 4) {
          response.status = esp::kInvalidArg;
          response.payload = "remove-rules --lifetime must be 1..4";
          if (sub) {
            sub->Disconnect();
          }
          break;
        }
        ok = target->RemoveRulesForLifetime(
            static_cast<int>(opt.collection_lifetime));
      } else {
        ok = target->RemoveAllRules();
      }

      if (!ok) {
        response.status = LastFailureOrDefault(*target);
      }
      if (sub) {
        sub->Disconnect();
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, rule_mut_cmd, response.status);
        jw.Key("removed").Bool(ok);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("{} {}", rule_mut_cmd, ok ? "ok" : "fail");
      }
      break;
    }

    case ipc::RequestKind::Clients: {
      std::vector<esp::Guid> ids;
      int count = 0;
      bool ok = true;
      if (!opt.guid.empty()) {
        esp::Guid g{};
        if (!ParseGuidStr(opt.guid, g)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        ids.push_back(g);
        count = 1;
      } else if (opt.connected) {
        ok = session.EnumerateConnectedClients(count, &ids);
      } else {
        ok = session.EnumerateClients(count, &ids);
      }
      std::vector<esp::ClientDescriptorInfo> descs;
      if (ok && (opt.descriptor || !opt.guid.empty())) {
        for (const esp::Guid& id : ids) {
          esp::ClientDescriptorInfo info{};
          if (session.QueryClientDescriptor(id, info)) {
            descs.push_back(std::move(info));
          } else {
            ok = false;
          }
        }
      }
      if (!ok) {
        response.status = LastFailureOrDefault(session);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "clients", response.status);
        jw.Key("connected_only").Bool(opt.connected);
        jw.Key("count").Int64(count);
        jw.Key("clients").BeginArray();
        for (std::size_t i = 0; i < ids.size(); ++i) {
          if (i < descs.size()) {
            jw.BeginObject();
            jw.Key("id").String(FormatGuidVal(ids[i]));
            jw.Key("name").String(text::ToUtf8(descs[i].name));
            jw.Key("altitude").String(text::ToUtf8(descs[i].altitude));
            jw.EndObject();
          } else {
            jw.String(FormatGuidVal(ids[i]));
          }
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format(
            "{} {}", opt.connected ? "connected-clients" : "registered-clients",
            count);
      }
      break;
    }

    case ipc::RequestKind::Queues: {
      esp::EspSession* target = &session;
      std::unique_ptr<esp::EspSession> sub;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub = std::make_unique<esp::EspSession>(api);
        sub->SetQuietOutput(true);
        sub->SetUnregisterOnDisconnect(false);
        if (!sub->ConnectExisting(cid)) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        target = sub.get();
      }
      bool ok = true;
      int total = 0;
      const int first_l =
          opt.lifetime_set ? static_cast<int>(opt.collection_lifetime) : 1;
      const int last_l =
          opt.lifetime_set ? static_cast<int>(opt.collection_lifetime) : 3;
      if (first_l < 1 || last_l > 3) {
        response.status = esp::kInvalidArg;
        response.payload = "queues --lifetime must be 1..3";
        if (sub) {
          sub->Disconnect();
        }
        break;
      }
      std::vector<std::pair<int, std::string>> queue_items;
      for (int life = first_l; life <= last_l; ++life) {
        int c = 0;
        std::vector<esp::Guid> qids;
        if (!target->EnumerateEventQueueIds(life, c, &qids)) {
          ok = false;
        }
        total += c;
        if (opt.clear_queue) {
          for (const esp::Guid& qid : qids) {
            if (target->OpenQueue(qid)) {
              (void)target->ClearQueue();
              target->CloseQueue();
            }
          }
        }
        for (const esp::Guid& qid : qids) {
          queue_items.emplace_back(life, FormatGuidVal(qid));
        }
      }
      if (!ok) {
        response.status = LastFailureOrDefault(*target);
      }
      if (sub) {
        sub->Disconnect();
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "queues", response.status);
        jw.Key("total").Int64(total);
        jw.Key("queues").BeginArray();
        for (const auto& [life, qid_str] : queue_items) {
          jw.BeginObject();
          jw.Key("lifetime").Int64(life);
          jw.Key("id").String(qid_str);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format("queues {}", total);
      }
      break;
    }

    case ipc::RequestKind::OpenQueue: {
      esp::Guid explicit_qid{};
      bool has_explicit_qid = false;
      const std::string_view raw_qid = text::Trim(request.payload);
      if (!raw_qid.empty()) {
        if (!ParseGuidStr(raw_qid, explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "open-queue <queue-guid> is not a valid GUID";
          break;
        }
        has_explicit_qid = true;
      }

      esp::EspSession owner(api);
      owner.SetQuietOutput(true);
      bool opened = false;
      esp::Guid qid = explicit_qid;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        owner.SetUnregisterOnDisconnect(false);
        if (owner.ConnectExisting(cid)) {
          if (has_explicit_qid) {
            opened = owner.OpenQueueById(qid);
            if (opened && opt.clear_queue) {
              (void)owner.ClearQueue();
            }
          } else {
            const int first_l =
                opt.lifetime_set ? static_cast<int>(opt.collection_lifetime) : 1;
            const int last_l =
                opt.lifetime_set ? static_cast<int>(opt.collection_lifetime) : 3;
            for (int life = first_l; life <= last_l && !opened; ++life) {
              int c = 0;
              std::vector<esp::Guid> qids;
              if (owner.EnumerateEventQueueIds(life, c, &qids) &&
                  !qids.empty()) {
                qid = qids.front();
                opened = owner.OpenQueueById(qid);
                if (opened && opt.clear_queue) {
                  (void)owner.ClearQueue();
                }
              }
            }
          }
        }
      } else if (has_explicit_qid) {
        if (owner.Connect(UniqueIpcClientSpec("esptool-ipc-oq", opt))) {
          opened = owner.OpenQueueById(qid);
        }
      } else if (owner.Connect(UniqueIpcClientSpec("esptool-ipc-oq", opt)) &&
                 owner.CreateQueue() && owner.GetQueueId(qid)) {
        opened = owner.OpenQueueById(qid);
      }
      if (!opened) {
        response.status = LastFailureOrDefault(owner);
      }
      owner.Disconnect();
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(opened, "open-queue", response.status);
        jw.Key("queue_id").String(FormatGuidVal(qid));
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("open-queue {}", opened ? "ok" : "fail");
      }
      break;
    }

    case ipc::RequestKind::Unregister: {
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      bool ok = false;
      int cleared = 0;
      if (opt.all) {
        int count = 0;
        std::vector<esp::Guid> ids;
        if (sub.EnumerateClients(count, &ids)) {
          for (const esp::Guid& id : ids) {
            if (sub.UnregisterClientId(id)) {
              ++cleared;
            }
          }
          ok = cleared == static_cast<int>(ids.size());
        }
      } else if (!opt.guid.empty()) {
        esp::Guid id{};
        if (!ParseGuidStr(opt.guid, id)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        ok = sub.UnregisterClientId(id);
        cleared = ok ? 1 : 0;
      } else {
        response.status = esp::kInvalidArg;
        response.payload = "unregister requires --guid or --all";
        break;
      }
      if (!ok) {
        response.status = LastFailureOrDefault(sub);
      }
      sub.Disconnect();
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "unregister", response.status);
        jw.Key("unregistered").Int64(cleared);
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format("unregistered {}", cleared);
      }
      break;
    }

    case ipc::RequestKind::Capabilities: {
      std::vector<std::uint32_t> target_events;
      if (!opt.event_filter.empty()) {
        std::uint64_t num = 0;
        if (text::ParseUnsigned(opt.event_filter, num) && num > 0 &&
            num <= std::numeric_limits<std::uint32_t>::max() &&
            esp::IsSparseEventType(static_cast<std::uint32_t>(num))) {
          target_events.push_back(static_cast<std::uint32_t>(num));
        } else if (const auto resolved =
                       esp::ResolveEventTypeByName(opt.event_filter);
                   resolved.has_value() && *resolved != 0) {
          target_events.push_back(*resolved);
        } else {
          response.status = esp::kInvalidArg;
          response.payload =
              std::format("unknown --event value: {}", opt.event_filter);
          break;
        }
      } else {
        for (const esp::EventSchemaEntry& e : esp::kEventSchemas) {
          if (e.event_type != 0) {
            target_events.push_back(e.event_type);
          }
        }
      }

      esp::EspSession* cap_session = &session;
      std::unique_ptr<esp::EspSession> sub;
      if (!session.ClientHandle()) {
        sub = std::make_unique<esp::EspSession>(api);
        sub->SetQuietOutput(true);
        if (!sub->Connect(UniqueIpcClientSpec("esptool-ipc-caps", opt))) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        cap_session = sub.get();
      }

      struct CapItem {
        std::uint32_t ev = 0;
        std::string_view name;
        std::uint32_t caps = 0;
        std::string flags;
      };
      std::vector<CapItem> cap_items;
      cap_items.reserve(target_events.size());
      bool all_ok = true;
      std::string text_lines;
      for (const std::uint32_t ev : target_events) {
        std::uint32_t caps = 0;
        if (!cap_session->GetEventCapabilities(ev, caps)) {
          all_ok = false;
        }
        const auto* schema = esp::FindEventSchema(ev);
        const std::string_view name =
            schema != nullptr ? schema->pascal_name : "Unknown";
        std::string flags = FormatCapsMask(caps);
        if (!want_json) {
          if (!text_lines.empty()) {
            text_lines.push_back('\n');
          }
          text_lines +=
              std::format("capability {} {} 0x{:02X} {}", ev, name, caps, flags);
        }
        cap_items.push_back(CapItem{ev, name, caps, std::move(flags)});
      }
      if (!all_ok) {
        response.status = LastFailureOrDefault(*cap_session);
      }
      if (sub) {
        sub->Disconnect();
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(all_ok, "capabilities", response.status);
        jw.Key("count").Uint64(cap_items.size());
        jw.Key("events").BeginArray();
        for (const CapItem& ci : cap_items) {
          jw.BeginObject();
          jw.Key("event").Uint64(ci.ev);
          jw.Key("name").String(ci.name);
          jw.Key("caps").Uint64(ci.caps);
          jw.Key("flags").String(ci.flags);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::move(text_lines);
      }
      break;
    }

    case ipc::RequestKind::Query:
    case ipc::RequestKind::Refs: {
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      if (!sub.Connect(UniqueIpcClientSpec("esptool-ipc-q", opt))) {
        response.status = LastFailureOrDefault(sub);
        response.payload = "EspConnectClient failed";
        sub.Disconnect();
        break;
      }

      bool ok = true;
      const std::string raw_kind = text::ToLowerAscii(opt.kind);
      const std::string canon_kind =
          raw_kind.empty() ? "all"
                           : std::string(esp::CanonicalQueryKind(raw_kind));

      int ipc_obj_type = 0;
      std::uint64_t ipc_obj_id = 0;
      if (request.kind == ipc::RequestKind::Query && raw_kind.empty()) {
        ok = sub.QueryAllProperties();
      } else if (canon_kind == "client") {
        std::vector<unsigned> ids;
        if (!opt.properties.empty()) {
          if (!ParseIpcPropertyList(canon_kind, opt.properties, ids) ||
              ids.empty()) {
            response.status = esp::kInvalidArg;
            response.payload = "invalid --properties";
            sub.Disconnect();
            break;
          }
          esp::EventObject null_view{};
          ok = sub.QueryKind(canon_kind, null_view, ids.data(),
                             static_cast<unsigned>(ids.size()));
        }
        if (!opt.supported.empty()) {
          std::vector<unsigned> sids;
          if (!ParseIpcSupportedList(canon_kind, opt.supported, sids)) {
            response.status = esp::kInvalidArg;
            response.payload = "invalid --supported";
            sub.Disconnect();
            break;
          }
          for (unsigned pid : sids) {
            std::uint32_t sup = 0;
            if (!sub.IsPropertySupported(canon_kind, pid, sup)) {
              ok = false;
            }
          }
        }
      } else if (request.kind == ipc::RequestKind::Query &&
                 !esp::KindHasReferenceCreate(raw_kind)) {
        if (esp::SupportExportForKind(canon_kind) == nullptr) {
          response.status = esp::kInvalidArg;
          response.payload = std::format("unknown query kind: {}", raw_kind);
          sub.Disconnect();
          break;
        }
        std::vector<unsigned> sids;
        if (!opt.supported.empty() &&
            ParseIpcSupportedList(canon_kind, opt.supported, sids)) {
          for (unsigned pid : sids) {
            std::uint32_t sup = 0;
            if (!sub.IsPropertySupported(canon_kind, pid, sup)) {
              ok = false;
            }
          }
        } else {
          ok = false;
        }
      } else {
        esp::ObjectReference ref;
        ok = CreateIpcReference(sub, opt, raw_kind, ref);
        if (ok) {
          esp::EventObject view;
          if (!sub.UnwrapReference(ref, view) || !view) {
            ok = false;
          } else {
            (void)sub.GetEventObjectType(view, ipc_obj_type);
            (void)sub.GetEventObjectId(view, ipc_obj_id);
            if (opt.duplicate) {
              esp::ObjectReference dup;
              if (sub.DuplicateReference(ref, dup)) {
                sub.CloseReference(dup);
              } else {
                ok = false;
              }
            }
            if (!opt.properties.empty()) {
              std::vector<unsigned> ids;
              if (!ParseIpcPropertyList(canon_kind, opt.properties, ids) ||
                  ids.empty()) {
                response.status = esp::kInvalidArg;
                response.payload = "invalid --properties";
                sub.CloseReference(ref);
                sub.Disconnect();
                break;
              }
              if (canon_kind != "event" &&
                  !sub.QueryKind(canon_kind, view, ids.data(),
                                 static_cast<unsigned>(ids.size()))) {
                ok = false;
              }
            } else if (request.kind == ipc::RequestKind::Query &&
                       opt.supported.empty()) {
              const unsigned def_prop = 1u;
              if (canon_kind != "event" &&
                  !sub.QueryKind(canon_kind, view, &def_prop, 1u)) {
                ok = false;
              }
            }
            if (!opt.supported.empty()) {
              std::vector<unsigned> sids;
              if (!ParseIpcSupportedList(canon_kind, opt.supported, sids)) {
                response.status = esp::kInvalidArg;
                response.payload = "invalid --supported";
                sub.CloseReference(ref);
                sub.Disconnect();
                break;
              }
              for (unsigned pid : sids) {
                std::uint32_t sup = 0;
                if (!sub.IsPropertySupported(canon_kind, pid, sup)) {
                  ok = false;
                }
              }
            }
            if (opt.context_set || opt.context_remove) {
              std::int32_t key_id = esp::kContextKeyId;
              if (!opt.context_key.empty()) {
                std::uint64_t pk = 0;
                if (text::ParseUnsigned(text::Trim(opt.context_key), pk) &&
                    pk <= 0x7FFFFFFFu) {
                  key_id = static_cast<std::int32_t>(pk);
                }
              }
              std::uint32_t life = esp::kContextKeyLifetimeClientSession;
              if (!opt.context_lifetime.empty()) {
                const std::string_view lf = text::Trim(opt.context_lifetime);
                if (lf == "2" || text::EqualsIgnoreCase(lf, "boot-session")) {
                  life = esp::kContextKeyLifetimeBootSession;
                }
              }
              std::uint64_t val = esp::kDefaultContextKeyValue;
              if (!opt.context_value.empty()) {
                (void)text::ParseUnsigned(text::Trim(opt.context_value), val);
              }
              alignas(8) const esp::EspContextKeyUpdateRaw upd =
                  opt.context_remove
                      ? esp::EspContextKeyUpdateRaw::MakeDelete(key_id, life)
                      : esp::EspContextKeyUpdateRaw::MakeUint64(
                            key_id, val, life,
                            esp::kContextKeyOpCreateOrReplace);
              if (!sub.SetEventObjectContextKey(view, upd)) {
                ok = false;
              }
            }
            if (opt.context_enum &&
                !sub.EnumerateEventObjectContextKeys(view)) {
              ok = false;
            }
          }
          sub.CloseReference(ref);
        }
      }

      if (!ok && response.status == esp::kOk) {
        response.status = LastFailureOrDefault(sub);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(
            ok, request.kind == ipc::RequestKind::Refs ? "refs" : "query",
            response.status);
        jw.Key("kind").String(canon_kind);
        if (request.kind == ipc::RequestKind::Refs) {
          jw.Key("object_type").Int64(ipc_obj_type);
          jw.Key("object_id").Uint64(ipc_obj_id);
          jw.Key("context_key_count").Uint64(sub.DecodedContextKeys().size());
          jw.Key("context_keys").BeginArray();
          for (const auto& ck : sub.DecodedContextKeys()) {
            jw.RawValue(ck.json_value);
          }
          jw.EndArray();
        }
        jw.Key("properties").BeginArray();
        for (const auto& qp : sub.QueriedProperties()) {
          jw.BeginObject();
          jw.Key("family").String(qp.family);
          jw.Key("id").Uint64(qp.property_id);
          jw.Key("name").String(qp.property_name);
          jw.Key("type").Uint64(qp.type);
          jw.Key("type_name").String(qp.type_name);
          jw.Key("ok").Bool(qp.ok);
          jw.Key("value").RawValue(qp.json_value);
          jw.EndObject();
        }
        jw.EndArray();
        jw.Key("supported").BeginArray();
        for (const auto& sp : sub.SupportedProbes()) {
          jw.BeginObject();
          jw.Key("kind").String(sp.kind);
          jw.Key("id").Uint64(sp.property_id);
          jw.Key("supported").Bool(sp.supported != 0);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format(
            "{} kind={} {} properties={}",
            request.kind == ipc::RequestKind::Refs ? "refs" : "query",
            canon_kind, ok ? "ok" : "fail", sub.QueriedProperties().size());
      }
      sub.Disconnect();
      break;
    }

    case ipc::RequestKind::Collections: {
      if (opt.collection_lifetime_set &&
          (opt.collection_lifetime < 1 || opt.collection_lifetime > 3)) {
        response.status = esp::kInvalidArg;
        response.payload = "collections --collection-lifetime must be 1..3";
        break;
      }
      if (opt.collection_type_set &&
          (opt.collection_type < 1 || opt.collection_type > 3)) {
        response.status = esp::kInvalidArg;
        response.payload = "collections --type must be 1..3";
        break;
      }
      esp::Guid explicit_col_id{};
      const esp::Guid* open_ptr = nullptr;
      if (!opt.collection_id.empty()) {
        if (!ParseGuidStr(opt.collection_id, explicit_col_id)) {
          response.status = esp::kInvalidArg;
          response.payload = "collections --collection-id is not a valid GUID";
          break;
        }
        open_ptr = &explicit_col_id;
      }

      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      bool ok = false;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub.SetUnregisterOnDisconnect(false);
        if (sub.ConnectExisting(cid)) {
          int total = 0;
          std::vector<esp::Guid> ids;
          ok = (opt.collection_lifetime_set && !opt.all_client)
                   ? sub.EnumerateCollectionIds(
                         static_cast<int>(opt.collection_lifetime), total, &ids)
                   : sub.EnumerateAllCollectionsForClient(total, &ids);
          if (ok && (opt.open_collection || open_ptr != nullptr)) {
            const esp::Guid target =
                open_ptr != nullptr ? *open_ptr
                                    : (!ids.empty() ? ids.front() : esp::Guid{});
            if (!esp::IsNull(target)) {
              esp::Collection opened_col{};
              if (!sub.OpenNamedCollection(target, opened_col)) {
                ok = false;
              }
            }
          }
        }
      } else if (sub.Connect(UniqueIpcClientSpec("esptool-ipc-col", opt))) {
        const bool ext = opt.enum_ids || opt.open_collection ||
                         opt.collection_type_set ||
                         opt.collection_lifetime_set || open_ptr != nullptr;
        ok = ext ? sub.ExerciseCollectionsExtended(
                       static_cast<int>(opt.collection_lifetime),
                       opt.enum_ids || opt.collection_lifetime_set,
                       opt.open_collection || open_ptr != nullptr, open_ptr,
                       opt.collection_type)
                 : sub.ExerciseCollections();
      }
      if (!ok) {
        response.status = LastFailureOrDefault(sub);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "collections", response.status);
        jw.Key("count").Uint64(sub.CollectionEntries().size());
        jw.Key("entries").BeginArray();
        for (const auto& ce : sub.CollectionEntries()) {
          jw.RawValue(ce.json_value);
        }
        jw.EndArray();
        jw.Key("collection_ids").BeginArray();
        for (const esp::Guid& cid : sub.EnumeratedCollectionIds()) {
          jw.String(FormatGuidVal(cid));
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload =
            std::format("collections {}", ok ? "ok" : "fail");
      }
      sub.Disconnect();
      break;
    }

    case ipc::RequestKind::Context: {
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      bool ok = false;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub.SetUnregisterOnDisconnect(false);
        if (sub.ConnectExisting(cid)) {
          int count = 0;
          ok = opt.context_enum && !opt.context_set
                   ? sub.EnumerateClientContextKeys(count)
                   : sub.ExerciseContextKeys();
        }
      } else {
        ok = sub.Connect(UniqueIpcClientSpec("esptool-ipc-ctx", opt)) &&
             sub.ExerciseContextKeys();
      }
      if (!ok) {
        response.status = LastFailureOrDefault(sub);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "context", response.status);
        jw.Key("count").Uint64(sub.DecodedContextKeys().size());
        jw.Key("keys").BeginArray();
        for (const auto& ck : sub.DecodedContextKeys()) {
          jw.RawValue(ck.json_value);
        }
        jw.EndArray();
        jw.EndEnvelope();
        response.payload = jw.Take();
      } else {
        response.payload = std::format("context {}", ok ? "ok" : "fail");
      }
      sub.Disconnect();
      break;
    }
  }
}

int RunForeground(const std::wstring& pipe_name, const std::wstring& dll_path,
                  bool provision) {
  if (pipe_name.empty()) {
    return static_cast<int>(ERROR_INVALID_PARAMETER);
  }
  ServiceConfig cfg;
  cfg.service_name = pipe_name;
  cfg.pipe_name = pipe_name;
  cfg.dll_path = dll_path;
  cfg.provision = provision;
  cfg.require_system_tcb = provision;

  Log::Info("esptool foreground service starting");
  ProtectedService svc(std::move(cfg));
  const DWORD rc = svc.Run();
  Log::Info("esptool foreground service stopped");
  return static_cast<int>(rc);
}

int RunForeground(const std::wstring& pipe_name, bool provision) {
  return RunForeground(pipe_name, L"", provision);
}

int RunService(const std::wstring& service_name, const std::wstring& pipe_name,
               const std::wstring& dll_path, bool provision) {
  if (service_name.empty()) {
    return static_cast<int>(ERROR_INVALID_PARAMETER);
  }
  std::wstring storage_name = service_name;
  {
    ScmRuntimeState& scm = GlobalScmState();
    std::scoped_lock lock(scm.mutex);
    scm.status_handle = nullptr;
    scm.status = SERVICE_STATUS{};
    scm.pending_config = ServiceConfig{};
    scm.pending_config.service_name = service_name;
    scm.pending_config.pipe_name =
        pipe_name.empty() ? service_name : pipe_name;
    scm.pending_config.dll_path = dll_path;
    scm.pending_config.provision = provision;
    scm.pending_config.require_system_tcb = true;
  }

  std::array<SERVICE_TABLE_ENTRYW, 2> table{};
  table[0].lpServiceName = storage_name.data();
  table[0].lpServiceProc = &ServiceMainEntry;
  if (!StartServiceCtrlDispatcherW(table.data())) {
    return static_cast<int>(GetLastError());
  }
  return 0;
}

int RunService(const std::wstring& service_name, bool provision) {
  return RunService(service_name, service_name, L"", provision);
}

}  // namespace esptool::ppl
