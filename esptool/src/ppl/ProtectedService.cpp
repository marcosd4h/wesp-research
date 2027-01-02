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
#include <cstring>
#include <format>
#include <limits>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "cli/Options.h"
#include "esp/EspApi.h"
#include "esp/EspCore.h"
#include "esp/EspEventSchema.h"
#include "esp/EspExercise.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspNtPath.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspRulePlan.h"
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
constexpr DWORD kIpcNotifyChildWaitMs = 2000;

using text::Win32Message;

struct ScmRuntimeState {
  std::mutex mutex;
  SERVICE_STATUS_HANDLE status_handle = nullptr;
  SERVICE_STATUS status{};
  std::shared_ptr<ProtectedService> instance;
  ServiceConfig pending_config;
};

ScmRuntimeState& GlobalScmState() {
  static ScmRuntimeState state;
  return state;
}

struct ForegroundRuntimeState {
  std::mutex mutex;
  ProtectedService* active = nullptr;
};

ForegroundRuntimeState& GlobalForegroundState() {
  static ForegroundRuntimeState state;
  return state;
}

BOOL WINAPI ForegroundCtrlHandler(DWORD ctrl_type) noexcept {
  if (ctrl_type != CTRL_C_EVENT && ctrl_type != CTRL_BREAK_EVENT &&
      ctrl_type != CTRL_CLOSE_EVENT && ctrl_type != CTRL_SHUTDOWN_EVENT) {
    return FALSE;
  }
  ForegroundRuntimeState& fg = GlobalForegroundState();
  std::scoped_lock lock(fg.mutex);
  if (fg.active != nullptr) {
    fg.active->RequestStop();
    return TRUE;
  }
  return FALSE;
}

class ScopedForegroundCtrlHandler {
 public:
  explicit ScopedForegroundCtrlHandler(ProtectedService* svc) noexcept {
    {
      ForegroundRuntimeState& fg = GlobalForegroundState();
      std::scoped_lock lock(fg.mutex);
      previous_ = fg.active;
      fg.active = svc;
    }
    installed_ = SetConsoleCtrlHandler(&ForegroundCtrlHandler, TRUE) != FALSE;
  }

  ~ScopedForegroundCtrlHandler() {
    if (installed_) {
      (void)SetConsoleCtrlHandler(&ForegroundCtrlHandler, FALSE);
    }
    ForegroundRuntimeState& fg = GlobalForegroundState();
    std::scoped_lock lock(fg.mutex);
    fg.active = previous_;
  }

  ScopedForegroundCtrlHandler(const ScopedForegroundCtrlHandler&) = delete;
  ScopedForegroundCtrlHandler& operator=(const ScopedForegroundCtrlHandler&) =
      delete;

 private:
  ProtectedService* previous_ = nullptr;
  bool installed_ = false;
};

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
  static std::atomic<unsigned> g_ipc_seq{0};
  const unsigned seq = ++g_ipc_seq;
  const unsigned base = static_cast<unsigned>(GetTickCount64() & 0xFFFFFFFFu) ^
                        static_cast<unsigned>(GetCurrentProcessId());
  const unsigned stamp = base ^ (seq * 2654435761u);
  const unsigned alt_offset = (base + seq * 137u) % 40000u;
  model::ClientSpec spec;
  spec.name = (opt.client_name_set && !opt.client_name.empty())
                  ? opt.client_name
                  : std::format("{}-{:08x}", prefix, stamp);
  spec.altitude =
      !opt.altitude.empty() ? opt.altitude : std::to_string(450000u + alt_offset);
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

[[nodiscard]] std::string ResolveLoadedDllPathUtf8(const esp::EspApi& api) {
  const std::wstring raw = api.LoadedPath();
  if (api.IsLoaded() && !raw.empty() &&
      raw.find_first_of(L"\\/") == std::wstring::npos) {
    const HMODULE mod = GetModuleHandleW(raw.c_str());
    if (mod != nullptr) {
      std::wstring buf(MAX_PATH, L'\0');
      for (;;) {
        const DWORD len =
            GetModuleFileNameW(mod, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) {
          break;
        }
        if (static_cast<std::size_t>(len) < buf.size()) {
          buf.resize(len);
          return text::ToUtf8(buf);
        }
        buf.resize(buf.size() * 2);
      }
    }
  }
  return text::ToUtf8(raw);
}

[[nodiscard]] bool GuidEquals(const esp::Guid& a, const esp::Guid& b) noexcept {
  return std::memcmp(&a, &b, sizeof(esp::Guid)) == 0;
}

[[nodiscard]] std::string_view CommandLabelForKind(
    ipc::RequestKind kind) noexcept {
  switch (kind) {
    case ipc::RequestKind::Ping: return "ping";
    case ipc::RequestKind::Status: return "status";
    case ipc::RequestKind::Exports: return "exports";
    case ipc::RequestKind::Exercise: return "exercise";
    case ipc::RequestKind::Rules: return "rules";
    case ipc::RequestKind::Connect: return "connect";
    case ipc::RequestKind::PersistRules: return "persist-rules";
    case ipc::RequestKind::EnumRules: return "enum-rules";
    case ipc::RequestKind::RemoveRules: return "remove-rules";
    case ipc::RequestKind::Monitor: return "monitor";
    case ipc::RequestKind::Clients: return "clients";
    case ipc::RequestKind::Queues: return "queues";
    case ipc::RequestKind::OpenQueue: return "open-queue";
    case ipc::RequestKind::Unregister: return "unregister";
    case ipc::RequestKind::Refs: return "refs";
    case ipc::RequestKind::Query: return "query";
    case ipc::RequestKind::Collections: return "collections";
    case ipc::RequestKind::Context: return "context";
    case ipc::RequestKind::Capabilities: return "capabilities";
    case ipc::RequestKind::Trust: return "trust";
    case ipc::RequestKind::CallOne: return "call-one";
    case ipc::RequestKind::MatchPattern: return "match-pattern";
    case ipc::RequestKind::EnableRule: return "enable-rule";
    case ipc::RequestKind::DisableRule: return "disable-rule";
    case ipc::RequestKind::DeleteRule: return "delete-rule";
  }
  return "ipc";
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
                                       esp::ExpandFilterValue(opt.path), ref);
  }
  if (kind == "disk") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreateDiskReference",
                                       esp::ExpandFilterValue(opt.path), ref);
  }
  if (kind == "pipe") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreatePipeReference",
                                       esp::ExpandFilterValue(opt.path), ref);
  }
  if (kind == "mailslot") {
    return !opt.path.empty() &&
           session.CreatePathReference("EspCreateMailslotReference",
                                       esp::ExpandFilterValue(opt.path), ref);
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

[[nodiscard]] bool ParseIpcStateCallbackSpec(
    std::string_view spec, std::uint8_t& out_mem_pct,
    std::uint8_t& out_rec_pct) noexcept {
  const std::size_t colon = spec.find(':');
  if (colon == std::string_view::npos) {
    std::uint64_t mem = 0;
    if (!text::ParseUnsigned(text::Trim(spec), mem) || mem < 2u || mem > 99u) {
      return false;
    }
    out_mem_pct = static_cast<std::uint8_t>(mem);
    out_rec_pct = static_cast<std::uint8_t>(mem / 2u);
    return true;
  }
  std::uint64_t mem = 0;
  std::uint64_t rec = 0;
  if (!text::ParseUnsigned(text::Trim(spec.substr(0, colon)), mem) ||
      !text::ParseUnsigned(text::Trim(spec.substr(colon + 1)), rec) ||
      mem < 1u || mem > 99u || rec < 1u || rec > 99u || rec >= mem) {
    return false;
  }
  out_mem_pct = static_cast<std::uint8_t>(mem);
  out_rec_pct = static_cast<std::uint8_t>(rec);
  return true;
}

[[nodiscard]] bool ValidateIpcQueueOptions(const ipc::IpcRequestOptions& opt,
                                           std::string& error) {
  if (opt.queue_buffers_set &&
      (opt.queue_buffers == 0u || opt.queue_buffers > 1024u)) {
    error = std::format("invalid --queue-buffers: {}", opt.queue_buffers);
    return false;
  }
  return true;
}

void ApplyIpcQueueOptions(esp::EspSession& session,
                          const ipc::IpcRequestOptions& opt) noexcept {
  if (opt.max_workers_set) {
    session.SetQueueMaxWorkerThreads(opt.max_workers);
  }
  if (opt.queue_buffers_set) {
    session.SetQueueArmCount(opt.queue_buffers);
  }
}

class ScopedIpcQueueOptions {
 public:
  ScopedIpcQueueOptions(esp::EspSession& session,
                        const ipc::IpcRequestOptions& opt) noexcept
      : session_(session),
        prev_workers_(session.QueueMaxWorkerThreads()),
        prev_arm_(session.QueueArmCount()) {
    ApplyIpcQueueOptions(session_, opt);
  }
  ~ScopedIpcQueueOptions() {
    session_.SetQueueMaxWorkerThreads(prev_workers_);
    session_.SetQueueArmCount(prev_arm_);
  }
  ScopedIpcQueueOptions(const ScopedIpcQueueOptions&) = delete;
  ScopedIpcQueueOptions& operator=(const ScopedIpcQueueOptions&) = delete;

 private:
  esp::EspSession& session_;
  std::uint32_t prev_workers_ = 0;
  std::uint32_t prev_arm_ = 1;
};

struct IpcContextUpdateStorage {
  std::wstring str_buf;
  std::vector<std::uint8_t> bin_buf;
  esp::EspContextKeyUpdateRaw update{};
};

[[nodiscard]] bool ParseIpcHexBytes(std::string_view raw,
                                    std::vector<std::uint8_t>& out) {
  out.clear();
  std::string hex;
  for (const char ch : raw) {
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') {
      continue;
    }
    hex.push_back(ch);
  }
  if ((hex.size() % 2u) != 0u) {
    return false;
  }
  out.reserve(hex.size() / 2u);
  for (std::size_t i = 0; i < hex.size(); i += 2u) {
    std::string tok = "0x";
    tok.push_back(hex[i]);
    tok.push_back(hex[i + 1]);
    std::uint64_t b = 0;
    if (!text::ParseUnsigned(tok, b) || b > 255u) {
      return false;
    }
    out.push_back(static_cast<std::uint8_t>(b));
  }
  return true;
}

[[nodiscard]] std::optional<std::uint32_t> ParseIpcContextOpValue(
    std::string_view raw) noexcept {
  const std::string_view s = text::Trim(raw);
  if (s == "1" || text::EqualsIgnoreCase(s, "create")) {
    return esp::kContextKeyOpCreate;
  }
  if (s == "2" || text::EqualsIgnoreCase(s, "create-or-replace")) {
    return esp::kContextKeyOpCreateOrReplace;
  }
  if (s == "3" || text::EqualsIgnoreCase(s, "create-if-not-found")) {
    return esp::kContextKeyOpCreateIfNotFound;
  }
  if (s == "4" || text::EqualsIgnoreCase(s, "remove") ||
      text::EqualsIgnoreCase(s, "delete")) {
    return esp::kContextKeyOpDelete;
  }
  if (s == "5" || text::EqualsIgnoreCase(s, "modify")) {
    return esp::kContextKeyOpModify;
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<std::uint32_t> ParseIpcContextTransformValue(
    std::string_view raw) noexcept {
  const std::string_view s = text::Trim(raw);
  if (s == "1" || text::EqualsIgnoreCase(s, "add")) {
    return esp::kContextKeyModifyAdd;
  }
  if (s == "2" || text::EqualsIgnoreCase(s, "sub") ||
      text::EqualsIgnoreCase(s, "subtract")) {
    return esp::kContextKeyModifySub;
  }
  if (s == "3" || text::EqualsIgnoreCase(s, "mul") ||
      text::EqualsIgnoreCase(s, "multiply")) {
    return esp::kContextKeyModifyMul;
  }
  if (s == "4" || text::EqualsIgnoreCase(s, "div") ||
      text::EqualsIgnoreCase(s, "divide")) {
    return esp::kContextKeyModifyDiv;
  }
  if (s == "5" || text::EqualsIgnoreCase(s, "mod") ||
      text::EqualsIgnoreCase(s, "modulo")) {
    return esp::kContextKeyModifyMod;
  }
  if (s == "6" || text::EqualsIgnoreCase(s, "bitand") ||
      text::EqualsIgnoreCase(s, "and")) {
    return esp::kContextKeyModifyBitAnd;
  }
  if (s == "7" || text::EqualsIgnoreCase(s, "bitor") ||
      text::EqualsIgnoreCase(s, "or")) {
    return esp::kContextKeyModifyBitOr;
  }
  if (s == "8" || text::EqualsIgnoreCase(s, "bitxor") ||
      text::EqualsIgnoreCase(s, "xor")) {
    return esp::kContextKeyModifyBitXor;
  }
  if (s == "9" || text::EqualsIgnoreCase(s, "bitnot") ||
      text::EqualsIgnoreCase(s, "not")) {
    return esp::kContextKeyModifyBitNot;
  }
  return std::nullopt;
}

[[nodiscard]] bool HasCustomIpcContextOptions(
    const ipc::IpcRequestOptions& opt) noexcept {
  return opt.context_set || opt.context_remove || !opt.context_key.empty() ||
         !opt.context_value.empty() || !opt.context_value_type.empty() ||
         !opt.context_op.empty() || !opt.context_transform.empty() ||
         !opt.context_lifetime.empty();
}

[[nodiscard]] bool BuildIpcContextUpdate(const ipc::IpcRequestOptions& opt,
                                         bool force_remove,
                                         IpcContextUpdateStorage& out,
                                         std::string& error) {
  out = IpcContextUpdateStorage{};
  error.clear();

  std::int32_t key_id = esp::kContextKeyId;
  if (!opt.context_key.empty()) {
    std::uint64_t parsed_key = 0;
    if (!text::ParseUnsigned(text::Trim(opt.context_key), parsed_key) ||
        parsed_key > 0x7FFFFFFFu) {
      error = std::format("invalid --context-key: {}", opt.context_key);
      return false;
    }
    key_id = static_cast<std::int32_t>(parsed_key);
  }

  std::uint32_t lifetime = esp::kContextKeyLifetimeClientSession;
  if (!opt.context_lifetime.empty()) {
    const std::string_view life = text::Trim(opt.context_lifetime);
    if (life == "2" || text::EqualsIgnoreCase(life, "boot-session")) {
      lifetime = esp::kContextKeyLifetimeBootSession;
    } else if (life != "1" && !text::EqualsIgnoreCase(life, "client-session")) {
      error = std::format("invalid --context-lifetime: {}",
                          opt.context_lifetime);
      return false;
    }
  }

  std::uint32_t op = esp::kContextKeyOpCreateOrReplace;
  if (force_remove) {
    op = esp::kContextKeyOpDelete;
  } else if (!opt.context_op.empty()) {
    const auto parsed_op = ParseIpcContextOpValue(opt.context_op);
    if (!parsed_op) {
      error = std::format("invalid --context-op: {}", opt.context_op);
      return false;
    }
    op = *parsed_op;
  } else if (!opt.context_transform.empty()) {
    op = esp::kContextKeyOpModify;
  }

  if (op == esp::kContextKeyOpDelete) {
    out.update = esp::EspContextKeyUpdateRaw::MakeDelete(key_id, lifetime);
    return esp::ValidateContextKeyUpdate(out.update, false);
  }

  if (op == esp::kContextKeyOpModify) {
    const auto tf = ParseIpcContextTransformValue(opt.context_transform);
    if (!tf) {
      error =
          "--context-op modify requires --context-transform "
          "<add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>";
      return false;
    }
    std::uint64_t rhs = (*tf == esp::kContextKeyModifyBitNot) ? 0ULL : 1ULL;
    if (!opt.context_value.empty()) {
      if (!text::ParseUnsigned(text::Trim(opt.context_value), rhs)) {
        error = std::format("invalid integer --context-value for modify: {}",
                            opt.context_value);
        return false;
      }
    }
    out.update = esp::EspContextKeyUpdateRaw::MakeModify(key_id, *tf, rhs,
                                                         lifetime);
    if (!esp::ValidateContextKeyUpdate(out.update, false)) {
      error = "invalid modify context key update (check divisor != 0)";
      return false;
    }
    return true;
  }

  const std::string_view vt = text::Trim(opt.context_value_type);
  if (vt == "2" || text::EqualsIgnoreCase(vt, "string") ||
      text::EqualsIgnoreCase(vt, "str") ||
      text::EqualsIgnoreCase(vt, "unicode")) {
    out.str_buf = text::ToUtf16(opt.context_value);
    out.update = esp::EspContextKeyUpdateRaw::MakeString(key_id, out.str_buf,
                                                         lifetime, op);
  } else if (vt == "3" || text::EqualsIgnoreCase(vt, "binary") ||
             text::EqualsIgnoreCase(vt, "bin") ||
             text::EqualsIgnoreCase(vt, "hex")) {
    if (!ParseIpcHexBytes(opt.context_value, out.bin_buf)) {
      error = std::format("invalid hex --context-value for binary type: {}",
                          opt.context_value);
      return false;
    }
    out.update = esp::EspContextKeyUpdateRaw::MakeBinary(
        key_id, out.bin_buf.data(),
        static_cast<std::uint32_t>(out.bin_buf.size()), lifetime, op);
  } else if (!vt.empty() && vt != "1" && !text::EqualsIgnoreCase(vt, "int") &&
             !text::EqualsIgnoreCase(vt, "integer") &&
             !text::EqualsIgnoreCase(vt, "uint64")) {
    error = std::format("invalid --context-value-type: {}",
                        opt.context_value_type);
    return false;
  } else {
    std::uint64_t val = esp::kDefaultContextKeyValue;
    if (!opt.context_value.empty() &&
        !text::ParseUnsigned(text::Trim(opt.context_value), val)) {
      error = std::format("invalid integer --context-value: {}",
                          opt.context_value);
      return false;
    }
    out.update =
        esp::EspContextKeyUpdateRaw::MakeUint64(key_id, val, lifetime, op);
  }

  if (!esp::ValidateContextKeyUpdate(out.update, false)) {
    error = "invalid context key update parameters";
    return false;
  }
  return true;
}

[[nodiscard]] std::uint32_t ResolveIpcCollectionStringFlags(
    const ipc::IpcRequestOptions& opt) noexcept {
  std::uint32_t flags = opt.collection_string_flags_set
                            ? opt.collection_string_flags
                            : esp::kCollectionStringFlagSupportPatternMatch;
  if (opt.case_sensitive) {
    flags |= esp::kCollectionStringFlagCaseSensitive;
  }
  if (opt.no_pattern_match) {
    flags &= ~esp::kCollectionStringFlagSupportPatternMatch;
  }
  return flags;
}

[[nodiscard]] bool HasCustomIpcCollectionOptions(
    const ipc::IpcRequestOptions& opt) noexcept {
  return opt.collection_string_flags_set || opt.no_pattern_match ||
         opt.case_sensitive || !opt.collection_add.empty() ||
         !opt.collection_remove.empty() || opt.replace_all;
}

[[nodiscard]] bool RunCustomIpcCollectionSpec(
    esp::EspSession& session, const ipc::IpcRequestOptions& opt,
    bool open_existing, const esp::Guid* explicit_col_id,
    esp::Guid& out_col_id) {
  out_col_id = esp::Guid{};
  model::RuleDocument doc;
  model::CollectionSpec spec{};
  spec.name = "ipc";
  spec.type = opt.collection_type;
  spec.lifetime = opt.collection_lifetime;
  spec.stringFlags = ResolveIpcCollectionStringFlags(opt);
  spec.hasStringFlags = true;
  spec.supportPatternMatch =
      (spec.stringFlags & esp::kCollectionStringFlagSupportPatternMatch) != 0u;
  spec.removeAllExisting = opt.replace_all;
  spec.open = open_existing;
  if (explicit_col_id != nullptr && !esp::IsNull(*explicit_col_id)) {
    spec.guid = *explicit_col_id;
    spec.hasGuid = true;
  }
  for (const std::string& v : opt.collection_add) {
    spec.entryUpdates.push_back(
        model::CollectionEntrySpec{v, esp::kCollectionUpdateAdd});
    spec.entries.push_back(v);
  }
  for (const std::string& v : opt.collection_remove) {
    spec.entryUpdates.push_back(
        model::CollectionEntrySpec{v, esp::kCollectionUpdateRemove});
  }
  doc.collections.push_back(std::move(spec));

  bool ok = session.InstallDocumentCollections(doc);
  const esp::Collection col = session.FindNamedCollection("ipc");
  if (!col) {
    return false;
  }
  (void)session.GetCollectionId(col, out_col_id);
  if (!session.EnumerateCollectionEntries(
          col, open_existing ? 0u : opt.collection_type)) {
    ok = false;
  }
  return ok;
}

[[nodiscard]] esp::EspResult HoldOrPumpWithStop(
    esp::EspSession& session, bool has_queue, bool iocp, unsigned duration_ms,
    unsigned max_events, bool hold_full_duration, HANDLE stop_event) {
  if (duration_ms == 0) {
    return esp::kOk;
  }
  const ULONGLONG start_tick = GetTickCount64();
  if (has_queue) {
    const esp::EspResult pump_hr =
        iocp ? session.PumpNotificationsIocp(duration_ms, max_events,
                                             stop_event)
             : session.PumpNotifications(duration_ms, max_events, stop_event);
    if (esp::Failed(pump_hr)) {
      return pump_hr;
    }
    if (!hold_full_duration) {
      return esp::kOk;
    }
    const ULONGLONG elapsed = GetTickCount64() - start_tick;
    if (elapsed >= duration_ms) {
      return esp::kOk;
    }
    const DWORD remaining = static_cast<DWORD>(duration_ms - elapsed);
    if (stop_event != nullptr) {
      (void)WaitForSingleObject(stop_event, remaining);
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds{remaining});
    }
    return esp::kOk;
  }
  if (stop_event != nullptr) {
    (void)WaitForSingleObject(stop_event, duration_ms);
  } else {
    std::this_thread::sleep_for(std::chrono::milliseconds{duration_ms});
  }
  return esp::kOk;
}

void CleanIpcOrphanClients(const esp::EspApi& api, const esp::Guid* skip_self,
                           bool release_persistent) {
  esp::EspSession probe(api);
  probe.SetQuietOutput(true);
  int count = 0;
  std::vector<esp::Guid> ids;
  if (!probe.EnumerateClients(count, &ids) || ids.empty()) {
    return;
  }
  for (const esp::Guid& id : ids) {
    if (skip_self != nullptr && !esp::IsNull(*skip_self) &&
        GuidEquals(id, *skip_self)) {
      continue;
    }
    if (!release_persistent) {
      esp::EspSession checker(api);
      checker.SetQuietOutput(true);
      if (checker.ConnectExisting(id)) {
        int p3 = 0;
        int p4 = 0;
        const bool ok3 = checker.EnumerateRuleIds(
            static_cast<int>(esp::kRuleLifetimePersisted), p3);
        const bool ok4 = checker.EnumerateRuleIds(
            static_cast<int>(esp::kRuleLifetimePersistedEarlyBoot), p4);
        checker.Disconnect();
        if (!ok3 || !ok4 || p3 > 0 || p4 > 0) {
          continue;
        }
      } else {
        continue;
      }
    }
    (void)probe.UnregisterClientId(id);
  }
}

[[nodiscard]] bool ClearQueuesOnSession(esp::EspSession& session) {
  for (int lifetime = 1; lifetime <= 3; ++lifetime) {
    int count = 0;
    std::vector<esp::Guid> ids;
    if (!session.EnumerateEventQueueIds(lifetime, count, &ids)) {
      return false;
    }
    for (const auto& id : ids) {
      if (!session.ClearQueueById(id)) {
        return false;
      }
    }
  }
  return true;
}

[[nodiscard]] model::ParseOutcome BuildDefaultIpcNotifyRuleDocument(
    std::string_view explicit_kind) {
  const DWORD self_pid = GetCurrentProcessId();
  const std::string_view canon = esp::CanonicalQueryKind(explicit_kind);
  std::string event_name = "FoCreate";
  std::string query_kind = "fileobject";
  if (canon == "registry-key-object" || canon == "registry") {
    event_name = "RegSetValueKey";
    query_kind = std::string(canon);
  } else if (canon == "ktm") {
    event_name = "KtmTransactionCommit";
    query_kind = "ktm";
  } else if (!canon.empty() && canon != "unknown" && canon != "event" &&
             canon != "client") {
    query_kind = std::string(canon);
  }
  ipc::IpcRequestOptions empty_opt{};
  const model::ClientSpec unique_client =
      UniqueIpcClientSpec("esptool-ipc-nf", empty_opt);
  const std::string filter_xml =
      canon == "ktm"
          ? std::string{}
          : std::format(
                "<filter type=\"10\" scope=\"actor\" property=\"6\" op=\"eq\" "
                "value=\"{}\"/>",
                self_pid);
  const std::string xml = std::format(
      "<esptool>"
      "<client name=\"{}\" altitude=\"{}\"/>"
      "<rules>"
      "<rule name=\"auto-notify\" event=\"{}\" action=\"notify\">"
      "{}"
      "<query kind=\"{}\" properties=\"1\"/>"
      "</rule>"
      "</rules>"
      "</esptool>",
      unique_client.name, unique_client.altitude, event_name, filter_xml,
      query_kind);
  return model::ParseRuleText(xml);
}

[[nodiscard]] bool SpawnIpcFoCreateTrigger(std::wstring& path_out) {
  wchar_t directory[MAX_PATH] = {};
  if (GetTempPathW(static_cast<DWORD>(std::size(directory)), directory) == 0) {
    return false;
  }
  wchar_t path[MAX_PATH] = {};
  if (GetTempFileNameW(directory, L"esp", 0, path) == 0) {
    return false;
  }
  UniqueHandle file(CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr));
  if (!file) {
    return false;
  }
  file.reset();
  path_out.assign(path);
  return true;
}

[[nodiscard]] bool SpawnIpcRegSetValueTrigger() {
  HKEY key = nullptr;
  const std::wstring subkey = L"Software\\esptool_ipc_notify_probe_" +
                              std::to_wstring(GetCurrentProcessId());
  if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr,
                      REG_OPTION_VOLATILE, KEY_SET_VALUE | DELETE, nullptr,
                      &key, nullptr) != ERROR_SUCCESS) {
    return false;
  }
  const DWORD value = 1;
  const LONG status = RegSetValueExW(
      key, L"Probe", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
      sizeof(value));
  RegCloseKey(key);
  RegDeleteKeyW(HKEY_CURRENT_USER, subkey.c_str());
  return status == ERROR_SUCCESS;
}

[[nodiscard]] bool SpawnIpcKtmCommitTrigger() {
  HMODULE ktm =
      LoadLibraryExW(L"ktmw32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
  if (ktm == nullptr || k32 == nullptr) {
    if (ktm != nullptr) {
      FreeLibrary(ktm);
    }
    return false;
  }
  using CreateTransactionFn = HANDLE(WINAPI*)(
      LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
  using CommitTransactionFn = BOOL(WINAPI*)(HANDLE);
  using CreateFileTransactedWFn = HANDLE(WINAPI*)(
      LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE,
      HANDLE, PUSHORT, PVOID);
  const auto create_tx = reinterpret_cast<CreateTransactionFn>(
      GetProcAddress(ktm, "CreateTransaction"));
  const auto commit_tx = reinterpret_cast<CommitTransactionFn>(
      GetProcAddress(ktm, "CommitTransaction"));
  const auto create_file_tx = reinterpret_cast<CreateFileTransactedWFn>(
      GetProcAddress(k32, "CreateFileTransactedW"));
  bool ok = false;
  if (create_tx != nullptr && commit_tx != nullptr &&
      create_file_tx != nullptr) {
    wchar_t temp_dir[MAX_PATH]{};
    const DWORD dir_len = GetTempPathW(MAX_PATH, temp_dir);
    const std::wstring temp_file =
        dir_len > 0
            ? (std::wstring(temp_dir, dir_len) + L"esptool_ipc_txf_" +
               std::to_wstring(GetCurrentProcessId()) + L"_" +
               std::to_wstring(GetTickCount64()) + L".txt")
            : std::wstring{};
    wchar_t desc[] = L"esptool-ipc-ktm-probe";
    const HANDLE tx = create_tx(nullptr, nullptr, 0, 0, 0, 0, desc);
    if (tx != nullptr && tx != INVALID_HANDLE_VALUE) {
      if (!temp_file.empty()) {
        const HANDLE fh = create_file_tx(
            temp_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr, tx, nullptr, nullptr);
        if (fh != nullptr && fh != INVALID_HANDLE_VALUE) {
          const char payload[] = "txf";
          DWORD written = 0;
          (void)WriteFile(fh, payload, sizeof(payload) - 1, &written, nullptr);
          CloseHandle(fh);
        }
      }
      ok = (commit_tx(tx) != FALSE);
      CloseHandle(tx);
    }
    if (!temp_file.empty()) {
      DeleteFileW(temp_file.c_str());
    }
  }
  FreeLibrary(ktm);
  return ok;
}

[[nodiscard]] bool SpawnIpcProcessCreateTrigger(DWORD& child_pid,
                                                UniqueHandle& child_process) {
  child_pid = 0;
  child_process.reset();
  STARTUPINFOW info{};
  info.cb = sizeof(info);
  PROCESS_INFORMATION process{};
  std::wstring image = L"C:\\Windows\\System32\\cmd.exe";
  std::wstring command =
      L"C:\\Windows\\System32\\cmd.exe /c ping -n 20 127.0.0.1 >nul";
  if (!CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &info, &process)) {
    return false;
  }
  child_pid = process.dwProcessId;
  child_process.reset(process.hProcess);
  UniqueHandle thread_handle(process.hThread);
  return child_pid != 0;
}

void WINAPI ServiceMainEntry(DWORD, LPWSTR*) {
  ScmRuntimeState& scm = GlobalScmState();
  ServiceConfig cfg;
  std::shared_ptr<ProtectedService> instance;
  {
    std::scoped_lock lock(scm.mutex);
    cfg = scm.pending_config;
    cfg.on_ready = []() { ReportScmStatus(SERVICE_RUNNING, NO_ERROR, 0); };
    instance = std::make_shared<ProtectedService>(cfg);
    scm.instance = instance;
  }

  const SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(
      cfg.service_name.c_str(), &ProtectedService::ServiceCtrlHandlerEx,
      nullptr);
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

  ReportScmStatus(SERVICE_START_PENDING, NO_ERROR, kStopWaitHintMs);
  DWORD exit_code = NO_ERROR;
  try {
    exit_code = instance->Run();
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
  if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
    ReportScmStatus(SERVICE_STOP_PENDING, NO_ERROR, kStopWaitHintMs);
    std::shared_ptr<ProtectedService> kept;
    {
      ScmRuntimeState& scm = GlobalScmState();
      std::scoped_lock lock(scm.mutex);
      kept = scm.instance;
    }
    if (kept) {
      kept->RequestStop();
    } else if (context != nullptr) {
      static_cast<ProtectedService*>(context)->RequestStop();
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
    const unsigned permission =
        config_.permission != 0u
            ? config_.permission
            : (QueryCurrentProcess().IsAntimalwareLight()
                   ? kWespPermissionFull
                   : kWespPermissionRestricted);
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
      if (!stop_requested_.load() &&
          (api_->IsLoaded() || api_->ResolvedCount() > 0)) {
        ipc::IpcRequestOptions default_opt{};
        model::ClientSpec client =
            UniqueIpcClientSpec("esptool-service", default_opt);
        if (session_->Connect(client)) {
          // Pre-create the service event queue synchronously before serving so
          // incoming IPC requests never race with connection setup.
          (void)session_->CreateQueue();
        } else {
          Log::Warn("client registration failed; the service keeps serving");
        }
      }
    }
  }

  if (config_.on_ready) {
    config_.on_ready();
  }
  if (ready_event_) {
    SetEvent(ready_event_.get());
  }
  Log::Info(std::format("esptool service is listening on pipe '{}'",
                        text::ToUtf8(config_.pipe_name)));

  std::thread duration_thread;
  if (config_.duration_ms > 0 && stop_event_) {
    duration_thread = std::thread([this]() {
      if (WaitForSingleObject(stop_event_.get(), config_.duration_ms) ==
          WAIT_TIMEOUT) {
        Log::Info(std::format("esptool service duration {} ms elapsed; stopping",
                              config_.duration_ms));
        RequestStop();
      }
    });
  }

  const ipc::RequestHandler handler = [this](const ipc::Request& request,
                                             ipc::Response& response) {
    std::scoped_lock lock(session_mutex_);
    if (!api_ || !session_) {
      response.status = esp::kModNotFound;
      response.payload = "espclient.dll is not loaded";
      return;
    }
    HandleServiceRequest(*api_, *session_, request,
                         response, stop_event_.get(), config_.provision);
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

  RequestStop();
  if (duration_thread.joinable()) {
    duration_thread.join();
  }

  // Perform session_.Disconnect() once on the main service thread under
  // session_mutex_ after PipeServer has exited.
  {
    std::scoped_lock lock(session_mutex_);
    if (session_) {
      session_->Disconnect();
      session_.reset();
    }
    if (api_) {
      api_->Unload();
      api_.reset();
    }
  }

  Log::Info("esptool service stopped");
  return NO_ERROR;
}

std::wstring BuildServiceBinaryPathName(
    std::wstring_view service_name, std::wstring_view pipe_name,
    std::wstring_view dll_path, std::wstring_view binary_path,
    bool no_provision, std::wstring_view log_path, std::wstring_view level,
    std::wstring_view permission) {
  const std::wstring eff_service =
      service_name.empty() ? std::wstring(L"esptool")
                           : std::wstring(service_name);
  const std::wstring eff_pipe =
      pipe_name.empty() ? eff_service : std::wstring(pipe_name);
  const std::wstring eff_log = log_path.empty()
                                   ? (std::wstring(binary_path) + L".log")
                                   : std::wstring(log_path);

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
  cmd += process::QuoteCommandArgument(eff_log);
  if (!level.empty()) {
    cmd += L" --level ";
    cmd += process::QuoteCommandArgument(level);
  }
  if (!permission.empty()) {
    cmd += L" --permission ";
    cmd += process::QuoteCommandArgument(permission);
  }
  if (no_provision) {
    cmd += L" --no-provision";
  }
  return cmd;
}

bool Install(const std::wstring& service_name, const std::wstring& pipe_name,
             const std::wstring& dll_path, const std::wstring& binary_path,
             const std::wstring& display_name, bool no_provision,
             std::string& error, std::wstring_view log_path,
             std::wstring_view level, std::wstring_view permission) {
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

  const std::wstring command_line =
      BuildServiceBinaryPathName(service_name, pipe_name, dll_path, binary_path,
                                 no_provision, log_path, level, permission);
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
                          const ipc::Request& request,
                          ipc::Response& response, HANDLE stop_event,
                          bool service_provision) {
  session.BeginRequest();
  const bool connected = static_cast<bool>(session.ClientHandle());
  response.status = esp::kOk;
  response.payload.clear();
  const ipc::IpcRequestOptions& opt = request.options;
  const bool want_json = opt.json;
  bool response_is_json = false;
  auto emit_json = [&](JsonWriter& jw) {
    response.payload = jw.Take();
    response_is_json = true;
  };
  auto execute_rule_id_mutation = [&](std::uint32_t update_type,
                                      std::string_view raw_rids,
                                      std::string_view cmd_label) {
    std::vector<esp::Guid> rids;
    if (!cli::ParseRuleIds(raw_rids, rids)) {
      response.status = esp::kInvalidArg;
      response.payload = "expected a nonempty list of rule GUIDs";
      return;
    }
    esp::EspSession* target = &session;
    std::unique_ptr<esp::EspSession> sub;
    if (!opt.guid.empty()) {
      esp::Guid cid{};
      if (!ParseGuidStr(opt.guid, cid)) {
        response.status = esp::kInvalidArg;
        response.payload = "invalid --guid";
        return;
      }
      sub = std::make_unique<esp::EspSession>(api);
      sub->SetQuietOutput(true);
      sub->SetUnregisterOnDisconnect(false);
      if (!sub->ConnectExisting(cid)) {
        response.status = LastFailureOrDefault(*sub);
        response.payload = "EspConnectClient failed";
        sub->Disconnect();
        return;
      }
      target = sub.get();
    }
    bool ok = false;
    if (update_type == esp::kRuleUpdateTypeEnable) {
      ok = target->EnableRulesByIds(rids);
    } else if (update_type == esp::kRuleUpdateTypeDisable) {
      ok = target->DisableRulesByIds(rids);
    } else {
      ok = target->DeleteRulesByIds(rids);
    }
    if (!ok) {
      response.status = LastFailureOrDefault(*target);
    }
    if (sub) {
      sub->Disconnect();
    }
    if (want_json) {
      JsonWriter jw;
      jw.BeginEnvelope(ok, cmd_label, response.status);
      jw.Key("update_type").Uint64(update_type);
      if (update_type == esp::kRuleUpdateTypeEnable) {
        jw.Key("enabled").Bool(ok);
      } else if (update_type == esp::kRuleUpdateTypeDisable) {
        jw.Key("disabled").Bool(ok);
      } else {
        jw.Key("removed").Bool(ok);
      }
      jw.Key("rule_ids").BeginArray();
      for (const esp::Guid& g : rids) {
        jw.String(FormatGuidVal(g));
      }
      jw.EndArray();
      jw.EndEnvelope();
      emit_json(jw);
    } else {
      response.payload =
          std::format("{} {}", cmd_label, ok ? "ok" : "fail");
    }
  };

  const bool query = request.kind == ipc::RequestKind::Refs ||
                     request.kind == ipc::RequestKind::Query;
  const bool notify_query = query && opt.from_notify;
  const int selectors = !opt.enable_rule.empty() + !opt.disable_rule.empty() +
                        !opt.remove_rule.empty() + !opt.rule_id.empty();
  const bool explicit_write = opt.context_set || opt.context_remove;
  const bool has_context = opt.context_enum || HasCustomIpcContextOptions(opt);
  const auto invalid_id = [](std::string_view value) {
    esp::Guid id{};
    return !value.empty() && (!ParseGuidStr(value, id) || esp::IsNull(id));
  };
  // A structured request may arrive without the CLI. Validate the decoded
  // selection before opening a client or updating any session state.
  if (invalid_id(opt.guid) || invalid_id(opt.mvi_guid) ||
      invalid_id(opt.queue_guid)) {
    response.status = esp::kInvalidArg;
    response.payload = "expected a nonzero client or queue GUID";
  } else if (request.kind == ipc::RequestKind::Unregister && opt.all &&
             !opt.guid.empty()) {
    response.status = esp::kInvalidArg;
    response.payload = "select either --guid or --all";
  } else if (selectors && request.kind != ipc::RequestKind::Rules &&
             request.kind != ipc::RequestKind::RemoveRules &&
             request.kind != ipc::RequestKind::EnableRule &&
             request.kind != ipc::RequestKind::DisableRule &&
             request.kind != ipc::RequestKind::DeleteRule) {
    response.status = esp::kInvalidArg;
    response.payload = "rule selectors require a rule mutation command";
  } else if (query && !cli::ValidateQuerySelection(
                 opt.kind, request.kind == ipc::RequestKind::Refs,
                 notify_query, opt.duplicate, has_context, opt.properties,
                 opt.supported, response.payload)) {
    response.status = esp::kInvalidArg;
  } else if ((query || request.kind == ipc::RequestKind::Context) &&
      (opt.context_enum || notify_query) && HasCustomIpcContextOptions(opt) &&
      !explicit_write) {
    response.status = esp::kInvalidArg;
    response.payload = "context updates require --context-set or --context-remove";
  } else if (opt.require_all_properties &&
             (!query || (!notify_query && opt.kind.empty()))) {
    response.status = esp::kInvalidArg;
    response.payload = "--require-all-properties requires a property family";
  } else if (request.kind == ipc::RequestKind::Monitor && opt.expect_zero &&
             (opt.duration_ms == 0 || opt.max_notifications == 0)) {
    response.status = esp::kInvalidArg;
    response.payload = "--expect-zero requires positive --duration and --max";
  } else if (selectors > 1 || (opt.expect_zero && opt.allow_zero) ||
             (opt.context_set && opt.context_remove)) {
    response.status = esp::kInvalidArg;
    response.payload = "conflicting request options";
  }
  if (esp::Failed(response.status)) {
    if (want_json) {
      JsonWriter jw;
      jw.BeginEnvelope(false, CommandLabelForKind(request.kind), response.status);
      jw.Key("error").String(response.payload);
      jw.EndEnvelope();
      emit_json(jw);
    }
    return;
  }
  // Notification queries share the complete rules path through submission.
  // Keep request.kind unchanged so replies carry the requested operation.
  const auto dispatch = notify_query ? ipc::RequestKind::Rules : request.kind;
  switch (dispatch) {
    case ipc::RequestKind::Ping: {
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(true, "ping", esp::kOk);
        jw.Key("reply").String("pong");
        jw.EndEnvelope();
        emit_json(jw);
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

      const DWORD service_pid = GetCurrentProcessId();
      const std::string dll_utf8 = ResolveLoadedDllPathUtf8(api);

      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(response.status == esp::kOk,
                         request.kind == ipc::RequestKind::Trust ? "trust"
                                                                 : "status",
                         response.status);
        jw.Key("pid").Uint64(service_pid);
        jw.Key("dll").String(dll_utf8);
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
        emit_json(jw);
      } else {
        response.payload = std::format(
            "{}\npid={} dll={}\naccount={} tcb={}\nattribute={}\nifeo-wesp={}\n"
            "ifeo-note={}\nconnect={}",
            prot.Describe(), service_pid, dll_utf8,
            is_sys ? "SYSTEM" : "not-SYSTEM",
            tcb.present ? (tcb.enabled ? "enabled" : "present") : "absent",
            attribute.Describe(), ifeo.Describe(), ifeo.CompatibilityNote(),
            session_ok ? "ok" : "pending_or_failed");
      }
      break;
    }

    case ipc::RequestKind::Exports: {
      const bool all_resolved = api.ResolvedCount() == api.PeExportCount();
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(all_resolved, "exports",
                         all_resolved ? esp::kOk : esp::kModNotFound);
        jw.Key("resolved").Uint64(api.ResolvedCount());
        jw.Key("total").Uint64(api.PeExportCount());
        jw.Key("missing_count").Uint64(api.Missing().size());
        jw.Key("exports").BeginArray();
        for (const auto& descriptor : api.Exports()) {
          jw.BeginObject();
          jw.Key("name").String(descriptor.name);
          jw.Key("arity").Uint64(descriptor.arity);
          jw.Key("resolved").Bool(descriptor.address != nullptr);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        response.payload = std::format("resolved {} of {}", api.ResolvedCount(),
                                       api.PeExportCount());
      }
      break;
    }

    case ipc::RequestKind::Connect: {
      std::string qopt_err;
      if (!ValidateIpcQueueOptions(opt, qopt_err)) {
        response.status = esp::kInvalidArg;
        response.payload = std::move(qopt_err);
        break;
      }
      esp::Guid explicit_qid{};
      const esp::Guid* qid_ptr = nullptr;
      if (!opt.queue_guid.empty()) {
        if (!ParseGuidStr(opt.queue_guid, explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "--queue-guid is not a valid GUID";
          break;
        }
        qid_ptr = &explicit_qid;
      }
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      ApplyIpcQueueOptions(sub, opt);
      const bool connected_ok =
          sub.Connect(UniqueIpcClientSpec("esptool-ipc-conn", opt));
      const bool queue_ok =
          connected_ok &&
          sub.CreateQueue(esp::kEventQueueLifetimeClientSession, qid_ptr);
      const bool armed_ok = queue_ok && sub.ConnectAndArm();
      const bool ok = connected_ok && queue_ok && armed_ok;
      if (ok && opt.duration_set && opt.duration_ms > 0) {
        if (stop_event != nullptr) {
          (void)WaitForSingleObject(stop_event, opt.duration_ms);
        } else {
          std::this_thread::sleep_for(std::chrono::milliseconds{opt.duration_ms});
        }
      }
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
        emit_json(jw);
      } else {
        response.payload =
            std::format("connect {} client-id={}", ok ? "ok" : "fail", cid);
      }
      break;
    }

    case ipc::RequestKind::Exercise: {
      esp::IsolatedForwardOptions fwd;
      fwd.dll_path = ResolveLoadedDllPathUtf8(api);
      fwd.no_provision = !service_provision;
      fwd.altitude = opt.altitude;
      fwd.client_name = opt.client_name;
      fwd.client_name_set = opt.client_name_set;
      fwd.mvi_guid = opt.mvi_guid;
      fwd.mvi_guid_requested = opt.mvi_guid_requested;
      fwd.json = opt.json;

      // Run EspExercise against a disposable sub-session so in-process probing
      // of queue/client exports can never corrupt the persistent service session.
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      if (!opt.isolated) {
        (void)sub.Connect(UniqueIpcClientSpec("esptool-ipc-ex", opt));
      }
      esp::EspExercise exercise(api, sub, std::move(fwd));
      const std::vector<esp::ExportOutcome> outcomes =
          opt.isolated ? exercise.RunIsolated() : exercise.RunInProcess();
      sub.Disconnect();
      std::size_t resolved = 0;
      std::size_t invoked = 0;
      std::size_t succeeded = 0;
      std::size_t failed = 0;
      std::size_t faulted = 0;
      for (const esp::ExportOutcome& outcome : outcomes) {
        if (outcome.resolved) {
          ++resolved;
        }
        if (outcome.invoked) {
          ++invoked;
        }
        if (outcome.invoked && outcome.stage != "exception" &&
            esp::Succeeded(static_cast<esp::EspResult>(outcome.result))) {
          ++succeeded;
        } else if (outcome.invoked) {
          ++failed;
        }
        if (outcome.stage == "exception") {
          ++faulted;
        }
      }
      const bool sweep_ok = (faulted == 0 && resolved > 0 && invoked == resolved);
      if (!sweep_ok) {
        response.status = esp::kFail;
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(sweep_ok, "exercise", response.status);
        jw.Key("isolated").Bool(opt.isolated);
        jw.Key("total").Uint64(outcomes.size());
        jw.Key("resolved").Uint64(resolved);
        jw.Key("invoked").Uint64(invoked);
        jw.Key("succeeded").Uint64(succeeded);
        jw.Key("failed").Uint64(failed);
        jw.Key("seh_fault_count").Uint64(faulted);
        jw.Key("exports").BeginArray();
        for (const auto& outcome : outcomes) {
          const auto hr = static_cast<esp::EspResult>(outcome.result);
          jw.BeginObject();
          jw.Key("name").String(outcome.name);
          jw.Key("arity").Uint64(outcome.arity);
          jw.Key("stage").String(outcome.stage);
          jw.Key("resolved").Bool(outcome.resolved);
          jw.Key("invoked").Bool(outcome.invoked);
          jw.Key("result").String(esp::HexResult(hr));
          jw.Key("fault").Bool(outcome.stage == "exception");
          jw.Key("detail").String(outcome.detail);
          jw.EndObject();
        }
        jw.EndArray();
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        response.payload = std::format(
            "exercised {}, resolved {}, invoked {}, succeeded {}, failed {}, "
            "faulted {}",
            outcomes.size(), resolved, invoked, succeeded, failed, faulted);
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
      if (api.Find(target) == nullptr) {
        response.status = esp::kInvalidArg;
        response.payload = std::format("unknown export: {}", target);
        break;
      }
      // Run CallOne against a disposable sub-session so queue/client probes
      // never mutate or poison the persistent service session.
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      if (!esp::EspExercise::IsExcluded(target)) {
        (void)sub.Connect(UniqueIpcClientSpec("esptool-ipc-c1", opt));
      }
      esp::Guid out_guid{};
      bool caught = false;
      const std::int64_t raw =
          esp::EspExercise::CallOne(api, sub, target, &out_guid, &caught);
      sub.Disconnect();
      const auto hr = static_cast<esp::EspResult>(raw);
      response.status = caught && esp::Succeeded(hr) ? esp::kFail : hr;
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(!caught && esp::Succeeded(hr), "call-one", hr);
        jw.Key("export").String(target);
        jw.Key("fault").Bool(caught);
        jw.Key("detail").String(esp::DescribeResult(hr));
        if (!caught && esp::Succeeded(hr) && !esp::IsNull(out_guid)) {
          jw.Key("guid").String(FormatGuidVal(out_guid));
        }
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        response.payload = std::format("{} {} {}", target, esp::HexResult(hr),
                                       esp::DescribeResult(hr));
        if (caught) {
          response.payload += " fault=true";
        } else if (esp::Succeeded(hr) && !esp::IsNull(out_guid)) {
          response.payload += std::format(" guid={}", FormatGuidVal(out_guid));
        }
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
        emit_json(jw);
      } else {
        response.payload =
            std::format("matched={}", matched ? "true" : "false");
      }
      break;
    }

    case ipc::RequestKind::Rules:
    case ipc::RequestKind::PersistRules:
    case ipc::RequestKind::Monitor: {
      if (selectors != 0 &&
          (request.kind != ipc::RequestKind::Rules || !request.payload.empty() ||
           !opt.rule_id.empty() || opt.all_client || opt.lifetime_set ||
           opt.clear_queue)) {
        response.status = esp::kInvalidArg;
        response.payload = "rule mutation requires one action and no XML";
        break;
      }
      std::string qopt_err;
      if (!ValidateIpcQueueOptions(opt, qopt_err)) {
        response.status = esp::kInvalidArg;
        response.payload = std::move(qopt_err);
        break;
      }
      esp::Guid explicit_qid{};
      const esp::Guid* qid_ptr = nullptr;
      if (!opt.queue_guid.empty()) {
        if (!ParseGuidStr(opt.queue_guid, explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "--queue-guid is not a valid GUID";
          break;
        }
        qid_ptr = &explicit_qid;
      }
      std::uint8_t sc_mem_pct = 0;
      std::uint8_t sc_rec_pct = 0;
      const bool has_state_cb = !opt.state_callback.empty();
      if (has_state_cb &&
          !ParseIpcStateCallbackSpec(opt.state_callback, sc_mem_pct,
                                     sc_rec_pct)) {
        response.status = esp::kInvalidArg;
        response.payload = std::format("invalid --state-callback spec: {}",
                                       opt.state_callback);
        break;
      }
      if (request.kind == ipc::RequestKind::Rules && request.payload.empty()) {
        if (!opt.remove_rule.empty()) {
          execute_rule_id_mutation(esp::kRuleUpdateTypeRemove, opt.remove_rule,
                                   "rules");
          break;
        }
        if (!opt.enable_rule.empty()) {
          execute_rule_id_mutation(esp::kRuleUpdateTypeEnable, opt.enable_rule,
                                   "rules");
          break;
        }
        if (!opt.disable_rule.empty()) {
          execute_rule_id_mutation(esp::kRuleUpdateTypeDisable,
                                   opt.disable_rule, "rules");
          break;
        }
      }
      const std::string raw_kind = text::ToLowerAscii(opt.kind);
      std::string explicit_kind =
          request.kind == ipc::RequestKind::Refs && raw_kind == "event"
              ? std::string{}
              : raw_kind;
      if (notify_query && explicit_kind.empty() && !opt.properties.empty()) {
        explicit_kind = "process";
      }
      const auto family = esp::CanonicalQueryKind(explicit_kind);
      if (notify_query && (opt.context_enum || HasCustomIpcContextOptions(opt)) &&
          (family == "client" || family == "event")) {
        response.status = esp::kInvalidArg;
        response.payload = "notification context requires an object reference";
        break;
      }
      const bool used_default_doc = notify_query && request.payload.empty();
      if (used_default_doc && (family == "client" || family == "event")) {
        response.status = esp::kInvalidArg;
        response.payload = "this notification query requires a rule document";
        break;
      }
      const auto parsed = used_default_doc
                              ? BuildDefaultIpcNotifyRuleDocument(explicit_kind)
                              : model::ParseRuleText(request.payload);
      if (!parsed.ok) {
        response.status = esp::kInvalidArg;
        response.payload = std::format("parse error: {}", parsed.error);
        break;
      }
      model::RuleDocument doc = parsed.document;
      if (request.kind == ipc::RequestKind::PersistRules) {
        if (std::ranges::any_of(doc.rules, [](const auto& rule) {
              return rule.modifier_override &&
                     *rule.modifier_override < esp::kRuleLifetimePersisted;
            })) {
          response.status = esp::kInvalidArg;
          response.payload = "persist-rules requires a persisted lifetime";
          break;
        }
        for (model::RuleSpec& s : doc.rules) {
          if (s.lifetime != model::RuleLifetime::PersistedEarlyBoot) {
            s.lifetime = model::RuleLifetime::Persisted;
          }
        }
      }
      std::vector<unsigned> explicit_props;
      IpcContextUpdateStorage context;
      const bool update_context = notify_query && HasCustomIpcContextOptions(opt);
      if (notify_query && !opt.properties.empty() &&
          !cli::ParsePropertyIds(explicit_kind, opt.properties, explicit_props)) {
        response.status = esp::kInvalidArg;
        response.payload = "invalid --properties";
        break;
      }
      if (update_context &&
          !BuildIpcContextUpdate(opt, opt.context_remove, context,
                                 response.payload)) {
        response.status = esp::kInvalidArg;
        break;
      }
      auto& cspec = doc.client;
      if (opt.client_name_set) {
        cspec.name = opt.client_name;
      }
      if (!opt.altitude.empty()) {
        cspec.altitude = opt.altitude;
      }
      if (!opt.guid.empty()) {
        esp::Guid override_id{};
        if (!ParseGuidStr(opt.guid, override_id)) {
          response.status = esp::kInvalidArg;
          response.payload = "--guid is not a valid GUID";
          break;
        }
        cspec.guid = override_id;
        cspec.hasGuid = true;
      } else if (!cspec.hasGuid && !opt.mvi_guid.empty()) {
        esp::Guid mvi_id{};
        if (!ParseGuidStr(opt.mvi_guid, mvi_id)) {
          response.status = esp::kInvalidArg;
          response.payload = "--mvi-guid is not a valid GUID";
          break;
        }
        cspec.guid = mvi_id;
        cspec.hasGuid = true;
      } else if (!cspec.hasGuid && opt.mvi_guid_requested) {
        GUID raw{};
        const HRESULT generated = CoCreateGuid(&raw);
        if (FAILED(generated)) {
          response.status = generated;
          response.payload = "could not generate a client GUID";
          break;
        }
        cspec.guid = std::bit_cast<esp::Guid>(raw);
        cspec.guid.data1 = kMviClientGuidData1;
        cspec.hasGuid = true;
      }

      const auto plan = esp::BuildRulePlan(doc);
      if (!plan.ok) {
        response.status = esp::kInvalidArg;
        response.payload = plan.error;
        break;
      }
      const bool needs_queue = esp::DocumentNeedsQueue(doc);
      const bool requires_queue =
          request.kind == ipc::RequestKind::Monitor || notify_query ||
          opt.clear_queue || has_state_cb || qid_ptr != nullptr || opt.iocp ||
          opt.queue_buffers_set || opt.max_workers_set;
      if (!needs_queue && requires_queue) {
        response.status = esp::kInvalidArg;
        response.payload = "requested operation requires a notification queue";
        break;
      }
      const bool has_persisted_rule =
          std::ranges::any_of(doc.rules, [](const model::RuleSpec& spec) {
            const std::uint32_t rl = spec.modifier_override.value_or(
                static_cast<std::uint32_t>(spec.lifetime));
            return rl >= esp::kRuleLifetimePersisted;
          });

      if (opt.fresh) {
        const esp::Guid self_cid =
            connected ? session.ClientId() : esp::Guid{};
        CleanIpcOrphanClients(api, connected ? &self_cid : nullptr, true);
      }

      // Use a dedicated sub-session whenever client identity/persistence
      // differs from the persistent service session.
      const bool use_sub_session = notify_query ||
          request.kind == ipc::RequestKind::PersistRules ||
          has_persisted_rule || cspec.hasGuid || opt.client_name_set ||
          !opt.altitude.empty();
      std::unique_ptr<esp::EspSession> sub_holder;
      esp::EspSession* target_session = &session;
      bool reattached_existing = false;
      if (use_sub_session) {
        sub_holder = std::make_unique<esp::EspSession>(api);
        sub_holder->SetQuietOutput(true);
        target_session = sub_holder.get();
        if (cspec.hasGuid &&
            (!opt.guid.empty() || opt.add_or_replace || opt.replace_all)) {
          if (target_session->ConnectExisting(cspec.guid)) {
            target_session->SetUnregisterOnDisconnect(false);
            reattached_existing = true;
          }
        }
        if (!reattached_existing && !target_session->Connect(cspec)) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspConnectClient failed";
          target_session->Disconnect();
          break;
        }
      } else if (!connected) {
        if (!session.Connect(UniqueIpcClientSpec("esptool-service", opt))) {
          response.status = LastFailureOrDefault(session);
          response.payload = "EspConnectClient failed";
          break;
        }
      }

      ScopedIpcQueueOptions scoped_qopts(*target_session, opt);
      target_session->SetRequireAllProperties(opt.require_all_properties);
      if (needs_queue) {
        bool queue_ready = target_session->QueueHandle() &&
                           qid_ptr == nullptr &&
                           esp::DocumentRequiredQueueLifetime(doc) ==
                               esp::kEventQueueLifetimeClientSession;
        if (!queue_ready && reattached_existing && qid_ptr != nullptr) {
          if (target_session->OpenQueueById(*qid_ptr)) {
            queue_ready = true;
          } else if (LastFailureOrDefault(*target_session) != esp::kNotFound) {
            response.status = LastFailureOrDefault(*target_session);
            response.payload = "EspOpenEventQueue failed";
            break;
          }
        }
        if (!queue_ready &&
            !target_session->CreateQueue(
                esp::DocumentRequiredQueueLifetime(doc), qid_ptr)) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspCreateEventQueue failed";
          break;
        }
      }

      struct ScopedStateCbGuard {
        esp::EspSession* session_ptr = nullptr;
        bool active = false;
        ~ScopedStateCbGuard() {
          if (active && session_ptr != nullptr) {
            (void)session_ptr->RemoveQueueStateChangeCallback();
          }
        }
      } state_cb_guard{target_session, false};

      if (needs_queue && has_state_cb) {
        if (!target_session->SetQueueStateChangeCallback(sc_mem_pct,
                                                         sc_rec_pct)) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspSetEventQueueStateChangeCallback failed";
          break;
        }
        // Always clean up state callback on the persistent service queue so
        // subsequent IPC calls with --state-callback do not hit 0x8007139F.
        if (!sub_holder) {
          state_cb_guard.active = true;
        }
      }
      if (opt.clear_queue && !target_session->ClearQueue()) {
        response.status = LastFailureOrDefault(*target_session);
        response.payload = "EspClearEventQueue failed";
        break;
      }

      if (!opt.add_or_replace && !opt.replace_all) {
        if (!target_session->RemoveAllRules()) {
          response.status = LastFailureOrDefault(*target_session);
          response.payload = "EspRemoveAllRulesForClient failed";
          break;
        }
      }
      const std::uint32_t utype = opt.add_or_replace
                                      ? esp::kRuleUpdateTypeAddOrReplace
                                      : esp::kRuleUpdateTypeAdd;
      const std::uint32_t uflags = opt.replace_all
                                       ? esp::kRuleUpdateFlagRemoveAllExisting
                                       : esp::kRuleUpdateFlagsNone;
      const esp::InstallStatus installed =
          target_session->InstallRules(doc, utype, uflags);
      // Existing registrations are never owned by the temporary session.
      // Retain a new registration only after a persistent rule commits.
      // A mixed document can partially succeed on transient rules alone.
      if (std::ranges::any_of(target_session->RuleResults(), [](const auto& row) {
            return row.committed && row.lifetime >= esp::kRuleLifetimePersisted;
          })) {
        target_session->SetUnregisterOnDisconnect(false);
      }
      const bool persist = request.kind == ipc::RequestKind::PersistRules;
      if (installed != esp::InstallStatus::Complete) {
        response.status = LastFailureOrDefault(*target_session);
      }
      const bool verified = persist && installed != esp::InstallStatus::Failed &&
                            target_session->VerifyPersistedRules();
      if (installed == esp::InstallStatus::Complete && persist && !verified) {
        response.status = LastFailureOrDefault(*target_session);
      } else if (installed == esp::InstallStatus::Complete && notify_query) {
        auto& sub = *target_session;
        sub.SetNotifyQueryMode();
        if (update_context) {
          sub.SetNotifyContextUpdate(context.update);
        }
        const bool need_cli_recipe =
            !explicit_props.empty() || update_context || opt.context_enum ||
            (!explicit_kind.empty() && !used_default_doc);
        if (need_cli_recipe) {
          model::QueryRecipe cli_recipe{};
          cli_recipe.kind = explicit_kind;
          cli_recipe.properties = std::move(explicit_props);
          cli_recipe.context_set = update_context;
          cli_recipe.context_enum = opt.context_enum;
          sub.AddNotifyQueryRecipe(0, std::move(cli_recipe));
        }
        const bool wants_reg = std::ranges::any_of(
            parsed.document.rules, [](const model::RuleSpec& s) {
              return s.eventType == esp::kEventRegSetValueKey;
            });
        const bool wants_ktm = std::ranges::any_of(
            parsed.document.rules, [](const model::RuleSpec& s) {
              return s.eventType == esp::kEventKtmTransactionCommit;
            });
        const bool wants_fo = std::ranges::any_of(
            parsed.document.rules, [](const model::RuleSpec& s) {
              return s.eventType == esp::kEventFoCreate;
            });
        std::wstring fo_path;
        UniqueHandle child_process;
        if (wants_reg) {
          (void)SpawnIpcRegSetValueTrigger();
        } else if (wants_ktm) {
          (void)SpawnIpcKtmCommitTrigger();
        } else if (wants_fo) {
          if (SpawnIpcFoCreateTrigger(fo_path)) {
            sub.SetNotifyFallbackPath(fo_path);
          }
        } else {
          DWORD child_pid = 0;
          if (SpawnIpcProcessCreateTrigger(child_pid, child_process)) {
            sub.SetNotifyFallbackPid(static_cast<int>(child_pid));
          }
        }
        const esp::EspResult pump_hr =
            opt.iocp
                ? sub.PumpNotificationsIocp(opt.duration_ms, 1, stop_event)
                : sub.PumpNotifications(opt.duration_ms, 1, stop_event);
        if (esp::Failed(pump_hr)) {
          response.status = pump_hr;
        } else if (sub.NotificationsReceived() == 0) {
          response.status = esp::kTimeout;
        } else if (!sub.LastNotifyQueryOk()) {
          response.status = LastFailureOrDefault(sub);
        }
        if (child_process) {
          TerminateProcess(child_process.get(), 0);
          WaitForSingleObject(child_process.get(), kIpcNotifyChildWaitMs);
        }
        if (!fo_path.empty()) {
          DeleteFileW(fo_path.c_str());
        }
      } else if (installed == esp::InstallStatus::Complete &&
                 (request.kind == ipc::RequestKind::Monitor ||
                  (opt.duration_set && opt.duration_ms > 0))) {
        const unsigned max_ev =
            request.kind == ipc::RequestKind::Monitor
                ? opt.max_notifications
                : (opt.max_notifications_set
                       ? opt.max_notifications
                       : std::numeric_limits<unsigned>::max());
        const bool hold_full = request.kind != ipc::RequestKind::Monitor;
        const auto pump_hr = HoldOrPumpWithStop(
            *target_session, needs_queue, opt.iocp, opt.duration_ms, max_ev,
            hold_full, stop_event);
        if (esp::Failed(pump_hr)) {
          response.status = pump_hr;
        } else if (request.kind == ipc::RequestKind::Monitor) {
          const unsigned got = target_session->NotificationsReceived();
          if (target_session->PumpStats().armed == 0) {
            response.status = esp::kFail;
          } else if (opt.expect_zero) {
            if (got != 0u ||
                target_session->PumpStats().stop_reason != "timeout") {
              response.status = esp::kFail;
            }
          } else if (!opt.allow_zero && got == 0u) {
            response.status = esp::kTimeout;
          }
        }
      }

      const auto& rule_summaries = target_session->InstalledRuleSummaries();
      const std::string cid_str = FormatGuidVal(target_session->ClientId());
      const unsigned notif_count = target_session->NotificationsReceived();

      const auto cmd_label = CommandLabelForKind(request.kind);
      const std::string out_kind =
          explicit_kind.empty() ? "notify"
                                : std::string(family);
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(response.status == esp::kOk, cmd_label,
                         response.status);
        jw.Key("client_id").String(cid_str);
        jw.Key("parsed_rules").Uint64(doc.rules.size());
        jw.Key("received").Uint64(notif_count);
        target_session->WritePumpDiagnostics(jw);
        target_session->WriteRuleResults(jw);
        if (persist) {
          jw.Key("count").Uint64(rule_summaries.size());
          jw.Key("verified").Bool(verified);
        }
        if (notify_query) {
          const auto& sub = *target_session;
          jw.Key("kind").String(out_kind);
          jw.Key("context_key_count").Uint64(sub.DecodedContextKeys().size());
          sub.WriteQueryResults(jw);
        }
        jw.Key("notifications").Uint64(notif_count);
        jw.Key("rule_ids").BeginArray();
        for (const auto& rule : rule_summaries) {
          jw.String(FormatGuidVal(rule.id));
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
        emit_json(jw);
      } else {
        if (notify_query) {
          const auto& sub = *target_session;
          const bool query_ok = esp::Succeeded(response.status);
          std::string txt = std::format(
              "{} kind={} {} properties={}",
              request.kind == ipc::RequestKind::Refs ? "refs" : "query",
              out_kind, query_ok ? "ok" : "fail",
              sub.QueriedProperties().size());
          for (const auto& qp : sub.QueriedProperties()) {
            txt += std::format("\nprop {}:{} ({}) = {}", qp.family,
                               qp.property_id, qp.property_name, qp.json_value);
          }
          response.payload = std::move(txt);
          break;
        }
        std::string txt = std::format(
            "parsed {} rules, install {}, client-id={}", doc.rules.size(),
            installed == esp::InstallStatus::Complete
                ? "succeeded"
                : (installed == esp::InstallStatus::Partial ? "partial"
                                                            : "failed"),
            cid_str);
        if (request.kind == ipc::RequestKind::Monitor ||
            (opt.duration_set && opt.duration_ms > 0)) {
          txt += std::format("\nreceived {} notifications", notif_count);
        }
        if (persist) {
          txt += verified ? "\nverified" : "\nverification incomplete";
        }
        if (esp::Failed(response.status)) {
          txt += std::format("\nfailed {}", esp::HexResult(response.status));
        }
        response.payload = std::move(txt);
      }
      break;
    }

    case ipc::RequestKind::EnumRules: {
      if (opt.lifetime_set &&
          (opt.collection_lifetime < 1 || opt.collection_lifetime > 4)) {
        response.status = esp::kInvalidArg;
        response.payload = "enum-rules --lifetime must be 1..4";
        break;
      }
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
        emit_json(jw);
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
      if (!request.payload.empty() ||
          (!opt.enable_rule.empty() && request.kind != ipc::RequestKind::EnableRule) ||
          (!opt.disable_rule.empty() && request.kind != ipc::RequestKind::DisableRule) ||
          (!opt.remove_rule.empty() && request.kind != ipc::RequestKind::DeleteRule &&
           request.kind != ipc::RequestKind::RemoveRules) ||
          (selectors != 0 && (opt.all_client || opt.lifetime_set || opt.clear_queue))) {
        response.status = esp::kInvalidArg;
        response.payload = "conflicting rule selectors or scope";
        break;
      }
      std::string raw_rids;
      if (request.kind == ipc::RequestKind::EnableRule) {
        raw_rids = !opt.enable_rule.empty() ? opt.enable_rule : opt.rule_id;
        execute_rule_id_mutation(esp::kRuleUpdateTypeEnable, raw_rids,
                                 "enable-rule");
        break;
      }
      if (request.kind == ipc::RequestKind::DisableRule) {
        raw_rids = !opt.disable_rule.empty() ? opt.disable_rule : opt.rule_id;
        execute_rule_id_mutation(esp::kRuleUpdateTypeDisable, raw_rids,
                                 "disable-rule");
        break;
      }
      if (request.kind == ipc::RequestKind::DeleteRule) {
        raw_rids = !opt.remove_rule.empty() ? opt.remove_rule : opt.rule_id;
        execute_rule_id_mutation(esp::kRuleUpdateTypeRemove, raw_rids,
                                 "delete-rule");
        break;
      }
      raw_rids = !opt.remove_rule.empty() ? opt.remove_rule : opt.rule_id;
      if (!raw_rids.empty()) {
        execute_rule_id_mutation(esp::kRuleUpdateTypeRemove, raw_rids,
                                 "remove-rules");
        break;
      }

      if (opt.lifetime_set && !opt.all_client &&
          (opt.collection_lifetime < 1 || opt.collection_lifetime > 4)) {
        response.status = esp::kInvalidArg;
        response.payload = "remove-rules --lifetime must be 1..4";
        break;
      }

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

      bool ok = (opt.lifetime_set && !opt.all_client)
                    ? target->RemoveRulesForLifetime(
                          static_cast<int>(opt.collection_lifetime))
                    : target->RemoveAllRules();
      if (ok && opt.clear_queue) {
        if (!ClearQueuesOnSession(*target)) {
          ok = false;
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
        jw.BeginEnvelope(ok, "remove-rules", response.status);
        jw.Key("removed").Bool(ok);
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        response.payload = std::format("remove-rules {}", ok ? "ok" : "fail");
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
      std::vector<std::optional<esp::ClientDescriptorInfo>> descs(ids.size());
      if (ok && (opt.descriptor || !opt.guid.empty())) {
        for (std::size_t i = 0; i < ids.size(); ++i) {
          esp::ClientDescriptorInfo info{};
          if (session.QueryClientDescriptor(ids[i], info)) {
            descs[i] = std::move(info);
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
          if (descs[i].has_value()) {
            jw.BeginObject();
            jw.Key("id").String(FormatGuidVal(ids[i]));
            jw.Key("name").String(text::ToUtf8(descs[i]->name));
            jw.Key("altitude").String(text::ToUtf8(descs[i]->altitude));
            jw.EndObject();
          } else {
            jw.String(FormatGuidVal(ids[i]));
          }
        }
        jw.EndArray();
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        std::string txt = std::format(
            "{} {}", opt.connected ? "connected-clients" : "registered-clients",
            count);
        for (std::size_t i = 0; i < ids.size(); ++i) {
          if (descs[i].has_value()) {
            txt += std::format("\nclient {} name=\"{}\" altitude=\"{}\"",
                               FormatGuidVal(ids[i]),
                               text::ToUtf8(descs[i]->name),
                               text::ToUtf8(descs[i]->altitude));
          } else {
            txt += std::format("\nclient {}", FormatGuidVal(ids[i]));
          }
        }
        response.payload = std::move(txt);
      }
      break;
    }

    case ipc::RequestKind::Queues: {
      std::string qopt_err;
      if (!ValidateIpcQueueOptions(opt, qopt_err)) {
        response.status = esp::kInvalidArg;
        response.payload = std::move(qopt_err);
        break;
      }
      if (opt.lifetime_set &&
          (opt.collection_lifetime < 1 || opt.collection_lifetime > 3)) {
        response.status = esp::kInvalidArg;
        response.payload = "queues --lifetime must be 1..3";
        break;
      }
      esp::Guid explicit_qid{};
      const esp::Guid* qid_ptr = nullptr;
      if (!opt.queue_guid.empty()) {
        if (!ParseGuidStr(opt.queue_guid, explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "queues --queue-guid is not a valid GUID";
          break;
        }
        qid_ptr = &explicit_qid;
      }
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
        ApplyIpcQueueOptions(*sub, opt);
        sub->SetUnregisterOnDisconnect(false);
        if (!sub->ConnectExisting(cid)) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        target = sub.get();
      } else if (qid_ptr != nullptr) {
        sub = std::make_unique<esp::EspSession>(api);
        sub->SetQuietOutput(true);
        ApplyIpcQueueOptions(*sub, opt);
        if (!sub->Connect(UniqueIpcClientSpec("esptool-ipc-queues", opt))) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "EspConnectClient failed";
          sub->Disconnect();
          break;
        }
        const std::uint32_t create_life =
            opt.lifetime_set ? opt.collection_lifetime
                             : esp::kEventQueueLifetimeClientSession;
        if (!sub->CreateQueue(create_life, qid_ptr) ||
            (opt.clear_queue && !sub->ClearQueue())) {
          response.status = LastFailureOrDefault(*sub);
          response.payload = "queue creation or clear failed";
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
      std::vector<std::pair<int, std::string>> queue_items;
      esp::Guid active_svc_qid{};
      bool has_active_svc_qid = false;
      bool cleared_active_svc_queue = false;
      if (opt.clear_queue && target->QueueHandle()) {
        if (sub && qid_ptr != nullptr) {
          active_svc_qid = *qid_ptr;
          has_active_svc_qid = true;
          cleared_active_svc_queue = true;
        } else {
          has_active_svc_qid = target->GetQueueId(active_svc_qid);
        }
      }
      for (int life = first_l; life <= last_l; ++life) {
        int c = 0;
        std::vector<esp::Guid> qids;
        if (!target->EnumerateEventQueueIds(life, c, &qids)) {
          ok = false;
          break;
        }
        total += c;
        if (opt.clear_queue) {
          for (const esp::Guid& qid : qids) {
            if (has_active_svc_qid && GuidEquals(qid, active_svc_qid)) {
              if (cleared_active_svc_queue) {
                continue;
              }
              cleared_active_svc_queue = true;
              ok = target->ClearQueue();
            } else {
              ok = target->ClearQueueById(qid);
            }
            if (!ok) {
              break;
            }
          }
          if (!ok) {
            break;
          }
        }
        for (const esp::Guid& qid : qids) {
          queue_items.emplace_back(life, FormatGuidVal(qid));
        }
      }
      if (ok && !sub && opt.clear_queue && target->QueueHandle() &&
          !cleared_active_svc_queue &&
          (!opt.lifetime_set ||
           opt.collection_lifetime == esp::kEventQueueLifetimeClientSession)) {
        if (!target->ClearQueue()) {
          ok = false;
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
        emit_json(jw);
      } else {
        std::string txt = std::format("queues {}", total);
        for (const auto& [life, qid_str] : queue_items) {
          txt += std::format("\nqueue {} (lifetime={})", qid_str, life);
        }
        response.payload = std::move(txt);
      }
      break;
    }

    case ipc::RequestKind::OpenQueue: {
      std::string qopt_err;
      if (!ValidateIpcQueueOptions(opt, qopt_err)) {
        response.status = esp::kInvalidArg;
        response.payload = std::move(qopt_err);
        break;
      }
      if (opt.lifetime_set &&
          (opt.collection_lifetime < 1 || opt.collection_lifetime > 3)) {
        response.status = esp::kInvalidArg;
        response.payload = "open-queue --lifetime must be 1..3";
        break;
      }
      esp::Guid explicit_qid{};
      bool has_positional_qid = false;
      bool has_flag_qid = false;
      const std::string_view raw_qid = text::Trim(request.payload);
      if (!request.payload.empty()) {
        if (!opt.queue_guid.empty() || !ParseGuidStr(raw_qid, explicit_qid) ||
            esp::IsNull(explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "open-queue expects a single nonzero queue GUID";
          break;
        }
        has_positional_qid = true;
      } else if (!opt.queue_guid.empty()) {
        if (!ParseGuidStr(opt.queue_guid, explicit_qid)) {
          response.status = esp::kInvalidArg;
          response.payload = "open-queue --queue-guid is not a valid GUID";
          break;
        }
        has_flag_qid = true;
      }

      esp::EspSession owner(api);
      owner.SetQuietOutput(true);
      ApplyIpcQueueOptions(owner, opt);
      bool opened = false;
      esp::Guid qid = explicit_qid;
      const std::uint32_t create_life =
          opt.lifetime_set ? opt.collection_lifetime
                           : esp::kEventQueueLifetimeClientSession;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        owner.SetUnregisterOnDisconnect(false);
        if (owner.ConnectExisting(cid)) {
          if (has_positional_qid || has_flag_qid) {
            opened = owner.OpenQueueById(qid);
            if (opened && opt.clear_queue && !owner.ClearQueue()) {
              opened = false;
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
                if (opened && opt.clear_queue && !owner.ClearQueue()) {
                  opened = false;
                }
              }
            }
          }
        }
      } else if (has_positional_qid) {
        if (owner.Connect(UniqueIpcClientSpec("esptool-ipc-oq", opt))) {
          opened = owner.OpenQueueById(qid);
          if (opened && opt.clear_queue && !owner.ClearQueue()) {
            opened = false;
          }
        }
      } else {
        const esp::Guid* create_qid = has_flag_qid ? &explicit_qid : nullptr;
        if (owner.Connect(UniqueIpcClientSpec("esptool-ipc-oq", opt)) &&
            owner.CreateQueue(create_life, create_qid)) {
          if (has_flag_qid) {
            qid = explicit_qid;
            opened = owner.OpenQueueById(qid);
          } else if (owner.GetQueueId(qid)) {
            opened = owner.OpenQueueById(qid);
          }
          if (opened && opt.clear_queue && !owner.ClearQueue()) {
            opened = false;
          }
        }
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
        emit_json(jw);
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
          int expected = 0;
          const bool skip_self =
              connected && !esp::IsNull(session.ClientId());
          for (const esp::Guid& id : ids) {
            if (skip_self && GuidEquals(id, session.ClientId())) {
              continue;
            }
            ++expected;
            if (sub.UnregisterClientId(id)) {
              ++cleared;
            }
          }
          ok = (cleared == expected);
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
        emit_json(jw);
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
        emit_json(jw);
      } else {
        response.payload = std::move(text_lines);
      }
      break;
    }

    case ipc::RequestKind::Query:
    case ipc::RequestKind::Refs: {
      const std::string raw_kind = text::ToLowerAscii(opt.kind);
      const std::string canon_kind =
          raw_kind.empty() ? "all"
                           : std::string(esp::CanonicalQueryKind(raw_kind));

      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      sub.SetRequireAllProperties(opt.require_all_properties);
      bool sub_connected = false;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub.SetUnregisterOnDisconnect(false);
        sub_connected = sub.ConnectExisting(cid);
      } else {
        sub_connected = sub.Connect(UniqueIpcClientSpec("esptool-ipc-q", opt));
      }
      if (!sub_connected) {
        response.status = LastFailureOrDefault(sub);
        response.payload = "EspConnectClient failed";
        sub.Disconnect();
        break;
      }

      bool ok = true;
      std::string explicit_error;
      int ipc_obj_type = 0;
      std::uint64_t ipc_obj_id = 0;
      const bool supported_only =
          opt.properties.empty() && !opt.supported.empty() && !opt.duplicate &&
          !HasCustomIpcContextOptions(opt) && !opt.context_enum;
      if (request.kind == ipc::RequestKind::Query && raw_kind.empty()) {
        ok = sub.QueryAllProperties();
      } else if (canon_kind == "client") {
        if (opt.properties.empty() && opt.supported.empty()) {
          response.status = esp::kInvalidArg;
          response.payload = "query --kind client requires --properties or --supported";
          break;
        }
        std::vector<unsigned> ids;
        if (!opt.properties.empty()) {
          if (!cli::ParsePropertyIds(canon_kind, opt.properties, ids) ||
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
          if (!cli::ParseSupportedProbeIds(canon_kind, opt.supported, sids)) {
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
                 (supported_only || !esp::KindHasReferenceCreate(raw_kind))) {
        if (esp::SupportExportForKind(canon_kind) == nullptr) {
          response.status = esp::kInvalidArg;
          response.payload = std::format("unknown query kind: {}", raw_kind);
          sub.Disconnect();
          break;
        }
        if (!opt.supported.empty()) {
          std::vector<unsigned> sids;
          if (!cli::ParseSupportedProbeIds(canon_kind, opt.supported, sids)) {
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
        if (!opt.properties.empty() && !esp::KindHasReferenceCreate(raw_kind)) {
          explicit_error = std::format(
              "query --kind {} has no standalone reference create; use "
              "--from-notify",
              raw_kind);
          response.status = esp::kInvalidArg;
          ok = false;
        } else if (opt.supported.empty()) {
          explicit_error = std::format(
              "query --kind {} requires --supported (or --from-notify)",
              raw_kind);
          response.status = esp::kInvalidArg;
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
              if (!cli::ParsePropertyIds(canon_kind, opt.properties, ids) ||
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
              if (!cli::ParseSupportedProbeIds(canon_kind, opt.supported, sids)) {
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
            if (HasCustomIpcContextOptions(opt)) {
              IpcContextUpdateStorage ctx_storage;
              std::string ctx_err;
              if (!BuildIpcContextUpdate(opt, opt.context_remove, ctx_storage,
                                         ctx_err)) {
                response.status = esp::kInvalidArg;
                explicit_error = std::move(ctx_err);
                ok = false;
              } else if (!sub.SetEventObjectContextKey(view,
                                                       ctx_storage.update)) {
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
        if (!explicit_error.empty()) {
          jw.Key("error").String(explicit_error);
        }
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
        sub.WriteQueryResults(jw);
        jw.EndEnvelope();
        emit_json(jw);
      } else if (!explicit_error.empty()) {
        response.payload = std::move(explicit_error);
      } else {
        std::string txt = std::format(
            "{} kind={} {} properties={} supported={}",
            request.kind == ipc::RequestKind::Refs ? "refs" : "query",
            canon_kind, ok ? "ok" : "fail", sub.QueriedProperties().size(),
            sub.SupportedProbes().size());
        if (request.kind == ipc::RequestKind::Refs && ok) {
          txt += std::format(" object_type={} object_id={}", ipc_obj_type,
                             ipc_obj_id);
        }
        for (const auto& qp : sub.QueriedProperties()) {
          txt += std::format("\nprop {}:{} ({}) = {}", qp.family,
                             qp.property_id, qp.property_name, qp.json_value);
        }
        for (const auto& sp : sub.SupportedProbes()) {
          txt += std::format("\nsupported {}:{} = {}", sp.kind, sp.property_id,
                             sp.supported != 0 ? "yes" : "no");
        }
        response.payload = std::move(txt);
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
      if (opt.collection_string_flags_set && opt.collection_string_flags > 3u) {
        response.status = esp::kInvalidArg;
        response.payload = "collections --collection-string-flags must be 0..3";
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

      const bool custom_ops = HasCustomIpcCollectionOptions(opt);
      if (opt.guid.empty() && opt.open_collection && custom_ops) {
        response.status = esp::kInvalidArg;
        response.payload =
            "collections --open with custom mutations requires --guid "
            "<client-guid>";
        break;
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
          if (custom_ops) {
            if (opt.open_collection) {
              esp::Guid target_col{};
              if (open_ptr != nullptr) {
                target_col = *open_ptr;
              } else {
                const bool listed = opt.collection_lifetime_set && !opt.all_client
                    ? sub.EnumerateCollectionIds(
                          static_cast<int>(opt.collection_lifetime), total, &ids)
                    : sub.EnumerateAllCollectionsForClient(total, &ids);
                if (!listed) {
                  response.status = LastFailureOrDefault(sub);
                } else if (ids.empty()) {
                  response.status = esp::kNotFound;
                } else {
                  target_col = ids.front();
                }
              }
              esp::Guid resolved_id{};
              ok = !esp::IsNull(target_col) &&
                   RunCustomIpcCollectionSpec(sub, opt, true, &target_col,
                                              resolved_id);
            } else {
              esp::Guid created_id{};
              ok = RunCustomIpcCollectionSpec(sub, opt, false, open_ptr,
                                              created_id);
            }
            if (ok && opt.enum_ids) {
              if (opt.collection_lifetime_set && !opt.all_client) {
                if (!sub.EnumerateCollectionIds(
                        static_cast<int>(opt.collection_lifetime), total,
                        &ids)) {
                  ok = false;
                }
              } else if (!sub.EnumerateAllCollectionsForClient(total, &ids)) {
                ok = false;
              }
            }
          } else {
            ok = (opt.collection_lifetime_set && !opt.all_client)
                     ? sub.EnumerateCollectionIds(
                           static_cast<int>(opt.collection_lifetime), total,
                           &ids)
                     : sub.EnumerateAllCollectionsForClient(total, &ids);
            if (ok && (opt.open_collection || open_ptr != nullptr)) {
              const esp::Guid target =
                  open_ptr != nullptr
                      ? *open_ptr
                      : (!ids.empty() ? ids.front() : esp::Guid{});
              if (esp::IsNull(target)) {
                response.status = esp::kNotFound;
                ok = false;
              } else {
                esp::Collection opened{};
                ok = sub.OpenNamedCollection(target, opened) &&
                     sub.EnumerateCollectionEntries(opened);
              }
            }
          }
        }
      } else if (sub.Connect(UniqueIpcClientSpec("esptool-ipc-col", opt))) {
        const bool create_with_custom_guid =
            (open_ptr != nullptr && !opt.open_collection);
        if (custom_ops || create_with_custom_guid) {
          esp::Guid created_id{};
          ok = RunCustomIpcCollectionSpec(sub, opt, opt.open_collection,
                                          open_ptr, created_id);
          if (ok && opt.enum_ids) {
            int id_count = 0;
            std::vector<esp::Guid> ids;
            if (!sub.EnumerateCollectionIds(
                    static_cast<int>(opt.collection_lifetime), id_count,
                    &ids)) {
              ok = false;
            }
          }
        } else {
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
      }
      if (!ok && esp::Succeeded(response.status)) {
        response.status = LastFailureOrDefault(sub);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "collections", response.status);
        jw.Key("client_id").String(FormatGuidVal(sub.ClientId()));
        jw.Key("reattached").Bool(!opt.guid.empty());
        jw.Key("entries_read").Bool(std::ranges::any_of(
            sub.Steps(), [](const auto& step) {
              return step.ok && step.step == "EspEnumerateCollectionEntries";
            }));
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
        emit_json(jw);
      } else {
        std::string txt = std::format(
            "collections {} entries={} ids={}", ok ? "ok" : "fail",
            sub.CollectionEntries().size(),
            sub.EnumeratedCollectionIds().size());
        for (const esp::Guid& cid : sub.EnumeratedCollectionIds()) {
          txt += std::format("\ncollection {}", FormatGuidVal(cid));
        }
        response.payload = std::move(txt);
      }
      sub.Disconnect();
      break;
    }

    case ipc::RequestKind::Context: {
      const bool custom_ctx = HasCustomIpcContextOptions(opt);
      IpcContextUpdateStorage custom_storage;
      if (custom_ctx) {
        std::string ctx_err;
        if (!BuildIpcContextUpdate(opt, opt.context_remove, custom_storage,
                                   ctx_err)) {
          response.status = esp::kInvalidArg;
          response.payload = std::move(ctx_err);
          break;
        }
      }
      esp::EspSession sub(api);
      sub.SetQuietOutput(true);
      bool connected_ctx = false;
      if (!opt.guid.empty()) {
        esp::Guid cid{};
        if (!ParseGuidStr(opt.guid, cid)) {
          response.status = esp::kInvalidArg;
          response.payload = "invalid --guid";
          break;
        }
        sub.SetUnregisterOnDisconnect(false);
        connected_ctx = sub.ConnectExisting(cid);
      } else {
        connected_ctx =
            sub.Connect(UniqueIpcClientSpec("esptool-ipc-ctx", opt));
      }
      bool ok = false;
      if (connected_ctx) {
        if (custom_ctx) {
          ok = sub.SetClientContextKey(custom_storage.update);
          if (ok &&
              (opt.context_enum ||
               custom_storage.update.operation != esp::kContextKeyOpDelete)) {
            int count = 0;
            if (!sub.EnumerateClientContextKeys(count)) {
              ok = false;
            }
          }
        } else if (opt.context_enum) {
          int count = 0;
          ok = sub.EnumerateClientContextKeys(count);
        } else {
          ok = sub.ExerciseContextKeys();
        }
      }
      if (!ok) {
        response.status = LastFailureOrDefault(sub);
      }
      if (want_json) {
        JsonWriter jw;
        jw.BeginEnvelope(ok, "context", response.status);
        jw.Key("client_id").String(FormatGuidVal(sub.ClientId()));
        jw.Key("reattached").Bool(!opt.guid.empty());
        jw.Key("count").Uint64(sub.DecodedContextKeys().size());
        jw.Key("keys").BeginArray();
        for (const auto& ck : sub.DecodedContextKeys()) {
          jw.RawValue(ck.json_value);
        }
        jw.EndArray();
        jw.EndEnvelope();
        emit_json(jw);
      } else {
        std::string txt =
            std::format("context {} keys={}", ok ? "ok" : "fail",
                        sub.DecodedContextKeys().size());
        for (const auto& ck : sub.DecodedContextKeys()) {
          txt += std::format("\nkey {}", ck.json_value);
        }
        response.payload = std::move(txt);
      }
      sub.Disconnect();
      break;
    }
  }

  if (want_json && !response_is_json) {
    const bool ok = (response.status == esp::kOk);
    JsonWriter jw;
    jw.BeginEnvelope(ok, CommandLabelForKind(request.kind), response.status);
    if (ok) {
      jw.Key("message").String(response.payload);
    } else {
      jw.Key("error").String(response.payload);
    }
    jw.EndEnvelope();
    response.payload = jw.Take();
  }
}

int RunForeground(const std::wstring& pipe_name, const std::wstring& dll_path,
                  bool provision, DWORD duration_ms, unsigned permission) {
  if (pipe_name.empty()) {
    return static_cast<int>(ERROR_INVALID_PARAMETER);
  }
  ServiceConfig cfg;
  cfg.service_name = pipe_name;
  cfg.pipe_name = pipe_name;
  cfg.dll_path = dll_path;
  cfg.provision = provision;
  cfg.permission = permission;
  cfg.require_system_tcb = provision;
  cfg.duration_ms = duration_ms;

  Log::Info("esptool foreground service starting");
  ProtectedService svc(std::move(cfg));
  ScopedForegroundCtrlHandler ctrl_guard(&svc);
  const DWORD rc = svc.Run();
  Log::Info("esptool foreground service stopped");
  return static_cast<int>(rc);
}

int RunForeground(const std::wstring& pipe_name, bool provision) {
  return RunForeground(pipe_name, L"", provision, 0, 0);
}

int RunService(const std::wstring& service_name, const std::wstring& pipe_name,
               const std::wstring& dll_path, bool provision,
               unsigned permission) {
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
    scm.pending_config.permission = permission;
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
  return RunService(service_name, service_name, L"", provision, 0);
}

}  // namespace esptool::ppl
