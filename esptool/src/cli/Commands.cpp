// CLI command handlers, conditional token-mutation gating, stateful client
// reattachment, full IPC dispatch, and RFC 8259 `--json` envelopes.

#include "cli/Commands.h"

#include <Windows.h>
#include <combaseapi.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <format>
#include <limits>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "cli/Options.h"
#include "esp/EspApi.h"
#include "esp/EspEventIds.h"
#include "esp/EspEventSchema.h"
#include "esp/EspExercise.h"
#include "esp/EspFilterAbi.h"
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
#include "ppl/ProtectedService.h"
#include "ppl/Protection.h"
#include "ppl/TokenAttribute.h"
#include "process/SameImage.h"
#include "util/JsonWriter.h"
#include "util/Log.h"
#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"

namespace esptool::cli {
namespace {

constexpr unsigned kUniqueAltitudeBase = 450000;
constexpr unsigned kUniqueAltitudeSpan = 40000;
constexpr int kLifetimeFfiMin = 1;
constexpr int kLifetimeFfiMax = 4;

void PrintSeparator() {
  std::printf("------------------------------------------------------------\n");
}

void EmitJsonEnvelope(JsonWriter& jw) {
  std::printf("%s\n", jw.Str().c_str());
}

void EmitJsonError(std::string_view command, esp::EspResult hr,
                   std::string_view message, std::string_view usage_text = {}) {
  JsonWriter jw;
  jw.BeginEnvelope(false, command, hr);
  jw.Key("error").String(message);
  if (!usage_text.empty()) {
    jw.Key("usage").String(usage_text);
  }
  jw.EndEnvelope();
  EmitJsonEnvelope(jw);
}

[[nodiscard]] int Fail(const std::string& message) {
  std::fprintf(stderr, "%s\n", message.c_str());
  return kExitRuntimeError;
}

[[nodiscard]] int Fail(const Options& options, const std::string& message,
                       esp::EspResult hr = esp::kFail) {
  std::fprintf(stderr, "%s\n", message.c_str());
  if (options.json) {
    EmitJsonError(options.command, hr, message);
  }
  return kExitRuntimeError;
}

[[nodiscard]] int FailUsage(const std::string& message) {
  std::fprintf(stderr, "%s\n", message.c_str());
  return kExitInvalidArgs;
}

[[nodiscard]] int FailUsage(const Options& options,
                            const std::string& message) {
  std::fprintf(stderr, "%s\n", message.c_str());
  if (options.json) {
    EmitJsonError(options.command, esp::kInvalidArg, message);
  }
  return kExitInvalidArgs;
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

// Strict RFC 8259 JSON validator used to verify whether an IPC server payload
// is already a valid JSON object envelope before passing it through verbatim.
class StrictJsonValidator {
 public:
  explicit StrictJsonValidator(std::string_view input) noexcept : s_(input) {}

  [[nodiscard]] bool ValidateObject() noexcept {
    SkipWs();
    if (!ParseObject()) {
      return false;
    }
    SkipWs();
    return pos_ == s_.size();
  }

 private:
  void SkipWs() noexcept {
    while (pos_ < s_.size() &&
           (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' ||
            s_[pos_] == '\n')) {
      ++pos_;
    }
  }

  [[nodiscard]] bool ParseValue(unsigned depth) noexcept {
    if (depth > 64u) {
      return false;
    }
    SkipWs();
    if (pos_ >= s_.size()) {
      return false;
    }
    const char ch = s_[pos_];
    if (ch == '{') {
      return ParseObject(depth + 1u);
    }
    if (ch == '[') {
      return ParseArray(depth + 1u);
    }
    if (ch == '"') {
      return ParseString();
    }
    if (ch == 't') {
      return ConsumeLiteral("true");
    }
    if (ch == 'f') {
      return ConsumeLiteral("false");
    }
    if (ch == 'n') {
      return ConsumeLiteral("null");
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
      return ParseNumber();
    }
    return false;
  }

  [[nodiscard]] bool ConsumeLiteral(std::string_view lit) noexcept {
    if (s_.substr(pos_).starts_with(lit)) {
      pos_ += lit.size();
      return true;
    }
    return false;
  }

  [[nodiscard]] bool ParseString() noexcept {
    if (pos_ >= s_.size() || s_[pos_] != '"') {
      return false;
    }
    ++pos_;
    while (pos_ < s_.size()) {
      const unsigned char ch = static_cast<unsigned char>(s_[pos_++]);
      if (ch == '"') {
        return true;
      }
      if (ch < 0x20u) {
        return false;
      }
      if (ch == '\\') {
        if (pos_ >= s_.size()) {
          return false;
        }
        const char esc = s_[pos_++];
        switch (esc) {
          case '"':
          case '\\':
          case '/':
          case 'b':
          case 'f':
          case 'n':
          case 'r':
          case 't':
            break;
          case 'u': {
            if (pos_ + 4u > s_.size()) {
              return false;
            }
            for (std::size_t i = 0; i < 4u; ++i) {
              const char h = s_[pos_++];
              const bool is_hex = (h >= '0' && h <= '9') ||
                                  (h >= 'a' && h <= 'f') ||
                                  (h >= 'A' && h <= 'F');
              if (!is_hex) {
                return false;
              }
            }
            break;
          }
          default:
            return false;
        }
      }
    }
    return false;
  }

  [[nodiscard]] bool ParseNumber() noexcept {
    if (pos_ < s_.size() && s_[pos_] == '-') {
      ++pos_;
    }
    if (pos_ >= s_.size()) {
      return false;
    }
    if (s_[pos_] == '0') {
      ++pos_;
    } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
        ++pos_;
      }
    } else {
      return false;
    }
    if (pos_ < s_.size() && s_[pos_] == '.') {
      ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return false;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return false;
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
        ++pos_;
      }
    }
    return true;
  }

  [[nodiscard]] bool ParseObject(unsigned depth = 0u) noexcept {
    if (pos_ >= s_.size() || s_[pos_] != '{') {
      return false;
    }
    ++pos_;
    SkipWs();
    if (pos_ < s_.size() && s_[pos_] == '}') {
      ++pos_;
      return true;
    }
    for (;;) {
      SkipWs();
      if (!ParseString()) {
        return false;
      }
      SkipWs();
      if (pos_ >= s_.size() || s_[pos_] != ':') {
        return false;
      }
      ++pos_;
      if (!ParseValue(depth)) {
        return false;
      }
      SkipWs();
      if (pos_ >= s_.size()) {
        return false;
      }
      if (s_[pos_] == '}') {
        ++pos_;
        return true;
      }
      if (s_[pos_] != ',') {
        return false;
      }
      ++pos_;
    }
  }

  [[nodiscard]] bool ParseArray(unsigned depth) noexcept {
    if (pos_ >= s_.size() || s_[pos_] != '[') {
      return false;
    }
    ++pos_;
    SkipWs();
    if (pos_ < s_.size() && s_[pos_] == ']') {
      ++pos_;
      return true;
    }
    for (;;) {
      if (!ParseValue(depth)) {
        return false;
      }
      SkipWs();
      if (pos_ >= s_.size()) {
        return false;
      }
      if (s_[pos_] == ']') {
        ++pos_;
        return true;
      }
      if (s_[pos_] != ',') {
        return false;
      }
      ++pos_;
    }
  }

  std::string_view s_;
  std::size_t pos_ = 0;
};

[[nodiscard]] bool IsValidJsonObject(std::string_view text) noexcept {
  StrictJsonValidator validator(text);
  return validator.ValidateObject();
}

[[nodiscard]] esp::EspResult LastSessionError(
    const esp::EspSession& session,
    esp::EspResult fallback = esp::kFail) noexcept {
  for (auto it = session.Steps().rbegin(); it != session.Steps().rend(); ++it) {
    if (!it->ok && esp::Failed(it->result)) {
      return it->result;
    }
  }
  return fallback;
}

[[nodiscard]] std::string FormatGuidValue(const esp::Guid& id) {
  const auto octets = std::bit_cast<std::array<std::uint8_t, 16>>(id);
  return text::FormatGuid(octets);
}

[[nodiscard]] bool ParseGuidText(std::string_view raw, esp::Guid& out) {
  std::array<std::uint8_t, text::kGuidOctets> bytes{};
  if (!text::ParseGuid(raw, bytes)) {
    return false;
  }
  out = std::bit_cast<esp::Guid>(bytes);
  return true;
}

[[nodiscard]] int RequireTcbOrFail(const Options& options,
                                   const CommandEnvironment& env) {
  if (env.require_tcb) {
    const int rc = env.require_tcb();
    if (rc != kExitOk && options.json) {
      EmitJsonError(
          options.command, esp::kAccessDenied,
          "this command requires a process launched as NT AUTHORITY\\SYSTEM");
    }
    return rc;
  }
  std::string error;
  if (!ppl::RequireSystemWithTcb(error)) {
    return Fail(options, error, esp::kAccessDenied);
  }
  return kExitOk;
}

[[nodiscard]] esp::Guid GenerateMviGuid() {
  GUID raw{};
  if (SUCCEEDED(CoCreateGuid(&raw))) {
    esp::Guid id = std::bit_cast<esp::Guid>(raw);
    id.data1 = ppl::kMviClientGuidData1;
    return id;
  }
  esp::Guid fallback{};
  fallback.data1 = ppl::kMviClientGuidData1;
  fallback.data2 = static_cast<std::uint16_t>(GetCurrentProcessId() & 0xFFFFu);
  fallback.data3 = static_cast<std::uint16_t>(GetTickCount64() & 0xFFFFu);
  return fallback;
}

[[nodiscard]] model::ClientSpec UniqueClientSpec(std::string_view prefix) {
  static std::atomic<unsigned> g_client_seq{0};
  const unsigned seq = ++g_client_seq;
  const unsigned base = static_cast<unsigned>(GetTickCount64() & 0xFFFFFFFFu) ^
                        static_cast<unsigned>(GetCurrentProcessId());
  const unsigned stamp = base ^ (seq * 2654435761u);
  const unsigned alt_offset = (base + seq * 137u) % kUniqueAltitudeSpan;
  model::ClientSpec spec;
  spec.name = std::format("{}-{:08x}", prefix, stamp);
  spec.altitude = std::to_string(kUniqueAltitudeBase + alt_offset);
  return spec;
}

[[nodiscard]] model::ClientSpec BuildSessionClientSpec(
    std::string_view prefix, const Options& options) {
  model::ClientSpec spec = UniqueClientSpec(prefix);
  if (options.client_name_set && !options.client_name.empty()) {
    spec.name = options.client_name;
  }
  if (!options.altitude.empty()) {
    spec.altitude = options.altitude;
  }
  const std::string& guid_text =
      !options.guid.empty() ? options.guid : options.mvi_guid;
  if (!guid_text.empty()) {
    esp::Guid parsed{};
    if (ParseGuidText(guid_text, parsed)) {
      spec.guid = parsed;
      spec.hasGuid = true;
    }
  } else if (options.mvi_guid_requested) {
    spec.guid = GenerateMviGuid();
    spec.hasGuid = true;
  }
  return spec;
}

struct TrustSnapshot {
  bool is_system = false;
  bool elevated = false;
  ppl::PrivilegeState tcb{};
  ppl::ProtectionState protection{};
  ppl::TokenAttributeState attribute{};
  std::string attribute_error;
  bool have_attribute = false;
  ppl::CodeIntegrityState ci{};
  ppl::SecureBootState secure_boot{};
  ppl::IfeoWespState ifeo{};
};

[[nodiscard]] TrustSnapshot CaptureTrustSnapshot(
    std::wstring_view ifeo_exe_override = {}) {
  TrustSnapshot s;
  s.is_system = ppl::IsSystemAccount();
  s.elevated = ppl::IsElevated();
  s.tcb = ppl::QueryPrivilege(SE_TCB_NAME);
  s.protection = ppl::QueryCurrentProcess();
  s.have_attribute = ppl::QueryWespPermission(s.attribute, s.attribute_error);
  s.ci = ppl::QueryCodeIntegrity();
  s.secure_boot = ppl::QuerySecureBootEnabled();
  s.ifeo = ppl::QueryIfeoWespPermissions(ifeo_exe_override);
  return s;
}

void PrintTrustSnapshot(const TrustSnapshot& s) {
  std::printf("account: %s\n", s.is_system ? "SYSTEM" : "not-SYSTEM");
  std::printf("elevated: %s\n", s.elevated ? "yes" : "no");
  std::printf(
      "tcb: %s\n",
      s.tcb.present ? (s.tcb.enabled ? "enabled" : "present") : "absent");
  std::printf("protection: %s\n", s.protection.Describe().c_str());
  std::printf("attribute: %s\n", s.attribute.Describe().c_str());
  if ((!s.have_attribute || !s.attribute.present) &&
      !s.attribute_error.empty()) {
    std::printf("attribute-error: %s\n", s.attribute_error.c_str());
  }
  std::printf("codeintegrity: %s\n", s.ci.Describe().c_str());
  if (s.secure_boot.queried) {
    std::printf("secureboot: %s\n", s.secure_boot.enabled ? "on" : "off");
  } else {
    std::printf("secureboot: unknown (%s)\n", s.secure_boot.error.c_str());
  }
  std::printf("ifeo-wesp: %s\n", s.ifeo.Describe().c_str());
  std::printf("ifeo-note: %s\n", s.ifeo.CompatibilityNote().c_str());
}

void WriteTrustSnapshotJson(JsonWriter& jw, const TrustSnapshot& s) {
  jw.Key("account").String(s.is_system ? "SYSTEM" : "not-SYSTEM");
  jw.Key("elevated").Bool(s.elevated);
  jw.Key("tcb").String(
      s.tcb.present ? (s.tcb.enabled ? "enabled" : "present") : "absent");
  jw.Key("protection").BeginObject();
  jw.Key("level").Uint64(s.protection.level);
  jw.Key("is_am_ppl").Bool(s.protection.IsAntimalwarePpl());
  jw.Key("audit").Bool(s.protection.audit != 0);
  jw.Key("describe").String(s.protection.Describe());
  jw.EndObject();
  jw.Key("attribute").BeginObject();
  jw.Key("present").Bool(s.attribute.present);
  jw.Key("version").Uint64(s.attribute.version);
  jw.Key("permissions").Uint64(s.attribute.permission);
  jw.Key("debug_attributes").Uint64(s.attribute.debug_attributes);
  jw.Key("flags").Uint64(s.attribute.flags);
  jw.Key("describe").String(s.attribute.Describe());
  jw.EndObject();
  jw.Key("codeintegrity").BeginObject();
  jw.Key("options").Uint64(s.ci.options);
  jw.Key("test_signing").Bool(s.ci.TestSigning());
  jw.Key("hvci").Bool(s.ci.HvciEnabled());
  jw.Key("describe").String(s.ci.Describe());
  jw.EndObject();
  jw.Key("secureboot")
      .String(s.secure_boot.queried ? (s.secure_boot.enabled ? "on" : "off")
                                    : "unknown");
  jw.Key("ifeo").BeginObject();
  jw.Key("image").String(s.ifeo.image_name);
  jw.Key("present").Bool(s.ifeo.key_present && s.ifeo.value_present);
  jw.Key("valid_dword").Bool(s.ifeo.valid_dword);
  jw.Key("permissions").Uint64(s.ifeo.permissions);
  jw.Key("os_build").Uint64(s.ifeo.os_version.build);
  jw.Key("os_ubr").Uint64(s.ifeo.os_version.ubr);
  jw.Key("supported_by_kernel")
      .Bool(s.ifeo.os_version.SupportsIfeoWespPermissions());
  jw.Key("describe").String(s.ifeo.Describe());
  jw.Key("compatibility_note").String(s.ifeo.CompatibilityNote());
  jw.EndObject();
}

// Applies `--ifeo-tag` when passed as an option on status/trust/token or
// standalone `ifeo-tag` command. Returns 0 on success, 1 on registry write
// error, 2 on invalid spec.
[[nodiscard]] int MaybeApplyIfeoTagOption(const Options& options,
                                          ppl::IfeoWespState& out_state,
                                          bool& applied) {
  applied = false;
  std::string raw_spec = options.ifeo_tag;
  if (raw_spec.empty() && options.command == "ifeo-tag" &&
      !options.positional.empty()) {
    raw_spec = options.positional[0];
  }
  if (raw_spec.empty()) {
    if (options.command == "ifeo-tag") {
      return FailUsage(options, "ifeo-tag requires <exe>:<1|2|clear>");
    }
    return kExitOk;
  }
  ppl::ParsedIfeoTagSpec parsed;
  std::string err;
  if (!ppl::ParseIfeoTagSpec(raw_spec, parsed, err)) {
    return FailUsage(options, err);
  }
  if (!ppl::ApplyIfeoTag(parsed, out_state, err)) {
    return Fail(options, err);
  }
  applied = true;
  return kExitOk;
}

[[nodiscard]] bool CommandNeedsSystemContext(const Options& options) {
  return options.command == "token" && !options.positional.empty() &&
         options.positional[0] != "status";
}

[[nodiscard]] ProvisioningContext ProbeCurrentTrustContext() {
  ProvisioningContext ctx;
  ctx.is_system = ppl::IsSystemAccount();
  const auto tcb = ppl::QueryPrivilege(SE_TCB_NAME);
  ctx.is_tcb = tcb.present && tcb.enabled;

  const auto prot = ppl::QueryCurrentProcess();
  if (!prot.queried || prot.query_status < 0) {
    ctx.probe_ok = false;
    ctx.error =
        std::format("failed to query process protection: status 0x{:08X}",
                    static_cast<std::uint32_t>(prot.query_status));
    return ctx;
  }
  ctx.is_ppl = prot.IsAntimalwareLight();

  const auto ci = ppl::QueryCodeIntegrity();
  if (!ci.queried || ci.query_status < 0) {
    ctx.probe_ok = false;
    ctx.error =
        std::format("failed to query code integrity policy: status 0x{:08X}",
                    static_cast<std::uint32_t>(ci.query_status));
    return ctx;
  }
  ctx.test_signing = ci.TestSigning();

  ppl::TokenAttributeState attr;
  std::string attr_err;
  if (!ppl::QueryWespPermission(attr, attr_err)) {
    ctx.probe_ok = false;
    ctx.error = std::format(
        "failed to query primary token security attributes: {}", attr_err);
    return ctx;
  }
  ctx.attribute_present = attr.present;
  ctx.attribute_permission = attr.permission;
  ctx.probe_ok = true;
  return ctx;
}

[[nodiscard]] int HopToWorker(const Options& options, const TrustPlan& plan,
                              const CommandEnvironment& env) {
  const bool need_token_mutation =
      plan.clean_needed || plan.stamp_needed || options.clear_attribute;
  if (need_token_mutation) {
    if (const int status = RequireTcbOrFail(options, env); status != 0) {
      return status;
    }
    Log::Info("parent: SYSTEM+TCB verified, launching worker");
  } else {
    Log::Info("parent: launching worker without token mutation");
  }
  const process::LaunchOutcome launched =
      env.launch_worker ? env.launch_worker(options)
                        : process::LaunchWorker(options);
  if (!launched.created) {
    if (Log::WouldLog(LogLevel::Error)) {
      Log::Error(
          std::format("parent: worker launch failed: {}", launched.error));
    }
    return Fail(options, launched.error);
  }
  if (Log::WouldLog(LogLevel::Info)) {
    Log::Info(std::format("parent: worker exited {}", launched.exit_code));
  }
  return static_cast<int>(launched.exit_code);
}

// Gates RequireSystemWithTcb() strictly on token security attribute mutation
// (`plan.clean_needed || plan.stamp_needed || options.clear_attribute`).
// Unattributed / `--no-provision` / `--permission none` / `--no-elevate` runs
// proceed directly under the current process token.
[[nodiscard]] int PrepareThisProcess(const Options& options,
                                     const TrustPlan& plan,
                                     const CommandEnvironment& env) {
  if (env.prepare_process) {
    return env.prepare_process(options, plan);
  }
  const bool need_token_mutation =
      plan.clean_needed || plan.stamp_needed || options.clear_attribute;
  if (!need_token_mutation) {
    return kExitOk;
  }
  if (const int status = RequireTcbOrFail(options, env); status != 0) {
    return status;
  }
  if (plan.clean_needed || options.clear_attribute) {
    std::string delete_error;
    if (!ppl::DeleteWespPermission(delete_error)) {
      return Fail(options,
                  std::format("could not clear {}: {}",
                              ppl::kWespPermissionClaim, delete_error));
    }
    if (Log::WouldLog(LogLevel::Info)) {
      Log::Info(std::format(
          "worker: pre-existing {} attribute cleared for test-signing "
          "compatibility",
          ppl::kWespPermissionClaim));
    }
  }
  if (plan.stamp_needed) {
    std::string error;
    if (!ppl::SetWespPermission(plan.target_permission, error)) {
      return Fail(options, std::format("could not set {}: {}",
                                       ppl::kWespPermissionClaim, error));
    }
    if (Log::WouldLog(LogLevel::Info)) {
      Log::Info(std::format("worker: {} set to {}", ppl::kWespPermissionClaim,
                            plan.target_permission));
    }
  }
  return kExitOk;
}

void PrintSteps(const esp::EspSession& session) {
  for (const esp::StepResult& step : session.Steps()) {
    std::printf("%-4s %-40s %-10s %s\n", step.ok ? "ok" : "fail",
                step.step.c_str(), esp::HexResult(step.result).c_str(),
                esp::DescribeResult(step.result).c_str());
  }
}

void PrintWarnings(const esp::EspSession& session) {
  for (const std::string& warning : session.Warnings()) {
    std::printf("warning: %s\n", warning.c_str());
    Log::Warn(warning);
  }
}

void LogSteps(const esp::EspSession& session) {
  if (!Log::WouldLog(LogLevel::Info)) {
    return;
  }
  for (const esp::StepResult& step : session.Steps()) {
    Log::Info(std::format("{} {} {} {}", step.ok ? "ok" : "fail", step.step,
                          esp::HexResult(step.result),
                          esp::DescribeResult(step.result)));
  }
}

void ReportSession(const esp::EspSession& session, bool log_steps,
                   bool suppress_stdout = false) {
  if (!suppress_stdout) {
    PrintSteps(session);
  }
  if (log_steps || suppress_stdout) {
    LogSteps(session);
  }
  if (!suppress_stdout) {
    PrintWarnings(session);
  } else {
    for (const std::string& warning : session.Warnings()) {
      Log::Warn(warning);
    }
  }
}

void WriteStepsJson(JsonWriter& jw, const esp::EspSession& session) {
  jw.Key("steps").BeginArray();
  for (const esp::StepResult& step : session.Steps()) {
    jw.BeginObject();
    jw.Key("step").String(step.step);
    jw.Key("ok").Bool(step.ok);
    jw.Key("hresult").String(JsonWriter::FormatHresult(step.result));
    jw.Key("detail").String(esp::DescribeResult(step.result));
    jw.EndObject();
  }
  jw.EndArray();
}

// Resolves a stateful client GUID for reattachment from `--guid` or `--rules`
// `<client guid="{...}"/>` metadata. Returns false and fills `error` when
// `--guid` or `--rules` is malformed (`exit 2`).
[[nodiscard]] bool ResolveReattachClientGuid(const Options& options,
                                             esp::Guid& out_guid,
                                             bool& out_has_guid,
                                             std::string& error) {
  error.clear();
  out_guid = esp::Guid{};
  out_has_guid = false;

  if (!options.guid.empty()) {
    if (!ParseGuidText(options.guid, out_guid)) {
      error = std::format("{} --guid is not a valid GUID", options.command);
      return false;
    }
    out_has_guid = true;
    return true;
  }

  if (!options.rules_path.empty()) {
    const model::ParseOutcome parsed = model::ParseRuleFile(options.rules_path);
    if (!parsed.ok) {
      error = std::format("rule parse error: {}", parsed.error);
      return false;
    }
    if (parsed.document.client.hasGuid) {
      out_guid = parsed.document.client.guid;
      out_has_guid = true;
    }
  }
  return true;
}

[[nodiscard]] int RunExports(const esp::EspApi& api, const Options& options) {
  const std::vector<std::string> missing = api.Missing();
  const bool ok = api.ResolvedCount() == api.PeExportCount();
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(ok, "exports", ok ? esp::kOk : esp::kModNotFound);
    jw.Key("resolved").Uint64(api.ResolvedCount());
    jw.Key("total").Uint64(api.PeExportCount());
    jw.Key("missing_count").Uint64(missing.size());
    jw.Key("exports").BeginArray();
    for (const esp::ExportDescriptor& d : api.Exports()) {
      jw.BeginObject();
      jw.Key("name").String(d.name);
      jw.Key("arity").Uint64(d.arity);
      jw.Key("resolved").Bool(d.address != nullptr);
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
    return kExitOk;
  }

  PrintSeparator();
  std::printf("%-44s %-6s %s\n", "export", "arity", "resolved");
  for (const esp::ExportDescriptor& descriptor : api.Exports()) {
    std::printf("%-44s %-6u %s\n", descriptor.name.c_str(),
                static_cast<unsigned>(descriptor.arity),
                descriptor.address != nullptr ? "yes" : "no");
  }
  PrintSeparator();
  std::printf("resolved %zu of %zu\n", api.ResolvedCount(),
              api.PeExportCount());
  std::printf("missing %zu:", missing.size());
  for (const std::string& name : missing) {
    std::printf(" %s", name.c_str());
  }
  std::printf("\n");
  return kExitOk;
}

[[nodiscard]] int RunStatus(const esp::EspApi& api, const Options& options) {
  ppl::IfeoWespState tag_state;
  bool tag_applied = false;
  if (const int rc = MaybeApplyIfeoTagOption(options, tag_state, tag_applied);
      rc != kExitOk) {
    return rc;
  }
  const std::wstring ifeo_target =
      tag_applied ? text::ToUtf16(tag_state.image_name) : std::wstring{};
  const TrustSnapshot snap = CaptureTrustSnapshot(ifeo_target);
  const std::string dll_utf8 = ResolveLoadedDllPathUtf8(api);

  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(true, "status", esp::kOk);
    jw.Key("dll").String(dll_utf8);
    jw.Key("resolved").Uint64(api.ResolvedCount());
    jw.Key("total").Uint64(api.PeExportCount());
    WriteTrustSnapshotJson(jw, snap);
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
    return kExitOk;
  }

  std::printf("dll: %s\n", dll_utf8.c_str());
  std::printf("resolved %zu of %zu\n", api.ResolvedCount(),
              api.PeExportCount());
  PrintTrustSnapshot(snap);
  return kExitOk;
}

void ApplyQueueSessionOptions(esp::EspSession& session,
                              const Options& options) noexcept {
  if (options.max_workers_set) {
    session.SetQueueMaxWorkerThreads(options.max_workers);
  }
  if (options.queue_buffers_set) {
    session.SetQueueArmCount(options.queue_buffers);
  }
}

[[nodiscard]] int RunConnect(const esp::EspApi& api, const Options& options) {
  esp::Guid explicit_qid{};
  const esp::Guid* qid_ptr = nullptr;
  if (!options.queue_guid.empty()) {
    if (!ParseGuidText(options.queue_guid, explicit_qid)) {
      return FailUsage(options, "--queue-guid is not a valid GUID");
    }
    qid_ptr = &explicit_qid;
  }
  const TrustSnapshot snap = CaptureTrustSnapshot();
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  ApplyQueueSessionOptions(session, options);
  const model::ClientSpec client =
      BuildSessionClientSpec("esptool-conn", options);
  const bool connected = session.Connect(client);
  const bool queue_ok =
      connected &&
      session.CreateQueue(esp::kEventQueueLifetimeClientSession, qid_ptr);
  const bool armed = queue_ok && session.ConnectAndArm();
  const bool ok = connected && queue_ok && armed;
  if (ok && options.duration_set && options.duration_ms > 0) {
    Log::Info(std::format("connect: holding connected session for {} ms",
                          options.duration_ms));
    std::this_thread::sleep_for(
        std::chrono::milliseconds{options.duration_ms});
  }
  const esp::EspResult hr =
      ok ? esp::kOk : LastSessionError(session, esp::kFail);
  const std::string cid = FormatGuidValue(session.ClientId());

  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "connect", hr);
    jw.Key("client_id").String(cid);
    jw.Key("queue_created").Bool(queue_ok);
    jw.Key("armed").Bool(armed);
    WriteTrustSnapshotJson(jw, snap);
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  PrintTrustSnapshot(snap);
  PrintSeparator();
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

enum class RulesPrep {
  FailedConnect,
  FailedQueue,
  FailedRemoveRules,
  FailedInstall,
  Partial,
  Ok,
};

unsigned CleanOrphanClients(const esp::EspApi& api,
                            std::string_view command) {
  esp::EspSession probe(api);
  probe.SetQuietOutput(true);
  int count = 0;
  std::vector<esp::Guid> ids;
  if (!probe.EnumerateClients(count, &ids) || ids.empty()) {
    return 0;
  }
  unsigned cleared = 0;
  for (const esp::Guid& id : ids) {
    if (probe.UnregisterClientId(id)) {
      ++cleared;
    }
  }
  if (cleared > 0 && Log::WouldLog(LogLevel::Info)) {
    Log::Info(std::format(
        "{}: released {} leftover disconnected client(s) on start", command,
        cleared));
  }
  return cleared;
}

[[nodiscard]] bool ParseStateCallbackSpec(std::string_view spec,
                                          std::uint8_t& out_mem_pct,
                                          std::uint8_t& out_rec_pct) noexcept {
  // wesp.sys Opcode 6 (fltmgr::connect_callback) validates both threshold
  // percentages strictly to 1..99 with RecoveryThreshold < MemoryThreshold.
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
      mem < 1u || mem > 99u || rec < 1u || rec > 99u) {
    return false;
  }
  if (rec >= mem) {
    return false;
  }
  out_mem_pct = static_cast<std::uint8_t>(mem);
  out_rec_pct = static_cast<std::uint8_t>(rec);
  return true;
}

[[nodiscard]] std::string FormatCapabilitiesMask(std::uint32_t caps) {
  if (caps == 0) {
    return "NONE";
  }
  std::string out;
  const auto add_flag = [&](std::uint32_t bit, const char* label) {
    if ((caps & bit) != 0u) {
      if (!out.empty()) {
        out += "|";
      }
      out += label;
    }
  };
  add_flag(esp::kEventCapMonitor, "MONITOR");
  add_flag(esp::kEventCapBlock, "BLOCK");
  add_flag(esp::kEventCapAllow, "ALLOW");
  add_flag(esp::kEventCapNotifyOnCompletion, "NOTIFY_ON_COMPLETION");
  add_flag(esp::kEventCapModify, "MODIFY");
  return out.empty() ? std::format("0x{:X}", caps) : out;
}

[[nodiscard]] RulesPrep PrepareRulesSession(const esp::EspApi& api,
                                            esp::EspSession& session,
                                            const model::RuleDocument& document,
                                            const Options& options,
                                            const ProvisioningContext& ctx,
                                            const TrustPlan& plan) {
  if (options.enforce_compat) {
    Log::Info(
        "rules: --enforce-compat is a deprecated no-op; native Action=5 "
        "(BLOCK) is used");
  }
  if (options.bypass_eventtype) {
    Log::Info("rules: --bypass-eventtype is a deprecated no-op");
  }

  const bool has_persisted_rule =
      std::ranges::any_of(document.rules, [](const model::RuleSpec& spec) {
        const std::uint32_t rl = spec.modifier_override.value_or(
            static_cast<std::uint32_t>(spec.lifetime));
        return rl >= esp::kRuleLifetimePersisted;
      });
  if (has_persisted_rule && !HasEffectiveTier0Capability(options, ctx, plan)) {
    const char* msg =
        "persisted rules (lifetime >= 3) require effective Tier 0 full "
        "permission; Tier 1 / --permission monitoring cannot install persisted "
        "rules";
    Log::Error(msg);
    std::fprintf(stderr, "%s\n", msg);
    return RulesPrep::FailedConnect;
  }

  model::ClientSpec effective_client = document.client;
  if (!options.guid.empty()) {
    esp::Guid override_id{};
    if (!ParseGuidText(options.guid, override_id)) {
      Log::Error("rules: --guid is not a valid GUID");
      return RulesPrep::FailedConnect;
    }
    effective_client.guid = override_id;
    effective_client.hasGuid = true;
  } else if (!effective_client.hasGuid && !options.mvi_guid.empty()) {
    esp::Guid mvi_id{};
    if (ParseGuidText(options.mvi_guid, mvi_id)) {
      effective_client.guid = mvi_id;
      effective_client.hasGuid = true;
    }
  } else if (!effective_client.hasGuid && options.mvi_guid_requested) {
    effective_client.guid = GenerateMviGuid();
    effective_client.hasGuid = true;
  }

  if (options.fresh) {
    (void)CleanOrphanClients(api, options.command);
  }
  bool connected = false;
  bool reattached_existing = false;
  if (effective_client.hasGuid &&
      (!options.guid.empty() || options.add_or_replace ||
       options.replace_all)) {
    if (session.ConnectExisting(effective_client.guid)) {
      session.SetUnregisterOnDisconnect(false);
      connected = true;
      reattached_existing = true;
    }
  }
  if (!connected && !session.Connect(effective_client)) {
    return RulesPrep::FailedConnect;
  }

  ApplyQueueSessionOptions(session, options);
  if (esp::DocumentNeedsQueue(document)) {
    esp::Guid explicit_qid{};
    const esp::Guid* qid_ptr = nullptr;
    if (!options.queue_guid.empty()) {
      if (!ParseGuidText(options.queue_guid, explicit_qid)) {
        Log::Error("rules: --queue-guid is not a valid GUID");
        return RulesPrep::FailedQueue;
      }
      qid_ptr = &explicit_qid;
    }
    bool queue_ready = false;
    if (reattached_existing && qid_ptr != nullptr) {
      if (session.OpenQueueById(*qid_ptr)) {
        queue_ready = true;
      } else if (LastSessionError(session) != esp::kNotFound) {
        return RulesPrep::FailedQueue;
      }
    }
    if (!queue_ready &&
        !session.CreateQueue(esp::DocumentRequiredQueueLifetime(document),
                             qid_ptr)) {
      return RulesPrep::FailedQueue;
    }
    if (!options.state_callback.empty()) {
      std::uint8_t mem_pct = 0;
      std::uint8_t rec_pct = 0;
      if (!ParseStateCallbackSpec(options.state_callback, mem_pct, rec_pct) ||
          !session.SetQueueStateChangeCallback(mem_pct, rec_pct)) {
        return RulesPrep::FailedQueue;
      }
    }
    if (options.clear_queue && !session.ClearQueue()) {
      return RulesPrep::FailedQueue;
    }
  }
  if (!options.add_or_replace && !options.replace_all) {
    if (!session.RemoveAllRules()) {
      Log::Error("rules: EspRemoveAllRulesForClient failed on start");
      return RulesPrep::FailedRemoveRules;
    }
  }
  const std::uint32_t update_type = options.add_or_replace
                                        ? esp::kRuleUpdateTypeAddOrReplace
                                        : esp::kRuleUpdateTypeAdd;
  const std::uint32_t update_flags = options.replace_all
                                         ? esp::kRuleUpdateFlagRemoveAllExisting
                                         : esp::kRuleUpdateFlagsNone;
  const esp::InstallStatus status =
      session.InstallRules(document, update_type, update_flags);
  if (std::ranges::any_of(session.RuleResults(), [](const auto& rule) {
        return rule.committed && rule.lifetime >= esp::kRuleLifetimePersisted;
      })) {
    session.SetUnregisterOnDisconnect(false);
  }
  if (status == esp::InstallStatus::Failed) {
    return RulesPrep::FailedInstall;
  }
  if (status == esp::InstallStatus::Partial) {
    return RulesPrep::Partial;
  }
  return RulesPrep::Ok;
}

[[nodiscard]] std::vector<std::string> CollectInstalledRuleIds(
    esp::EspSession& session) {
  std::vector<std::string> out;
  for (const auto& rule : session.InstalledRuleSummaries()) {
    if (!esp::IsNull(rule.id)) {
      out.push_back(FormatGuidValue(rule.id));
    }
  }
  return out;
}

void PrintInstalledRuleIds(esp::EspSession& session) {
  std::printf("client-id %s\n", FormatGuidValue(session.ClientId()).c_str());
  for (const std::string& rid : CollectInstalledRuleIds(session)) {
    std::printf("rule-id %s\n", rid.c_str());
  }
}

[[nodiscard]] int RunRuleIdMutation(const esp::EspApi& api,
                                    const Options& options,
                                    std::uint32_t update_type,
                                    std::string_view raw_rule_ids,
                                    std::string_view command_name) {
  if (options.guid.empty()) {
    return FailUsage(options, "rule ID mutation requires --guid <client-guid>");
  }
  esp::Guid client_id{};
  if (!ParseGuidText(options.guid, client_id)) {
    return FailUsage(options, "--guid is not a valid GUID");
  }
  std::vector<esp::Guid> rule_ids;
  if (!ParseRuleIds(raw_rule_ids, rule_ids)) {
    return FailUsage(options, "expected a list of nonzero rule GUIDs");
  }
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  session.SetUnregisterOnDisconnect(false);
  if (!session.ConnectExisting(client_id)) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, command_name, hr);
      jw.Key("client_id").String(options.guid);
      WriteStepsJson(jw, session);
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }
  bool ok = false;
  if (update_type == esp::kRuleUpdateTypeRemove) {
    ok = session.DeleteRulesByIds(rule_ids);
  } else if (update_type == esp::kRuleUpdateTypeEnable) {
    ok = session.EnableRulesByIds(rule_ids);
  } else if (update_type == esp::kRuleUpdateTypeDisable) {
    ok = session.DisableRulesByIds(rule_ids);
  }
  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, command_name, hr);
    jw.Key("client_id").String(FormatGuidValue(client_id));
    jw.Key("update_type").Uint64(update_type);
    jw.Key("rule_ids").BeginArray();
    for (const esp::Guid& rid : rule_ids) {
      jw.String(FormatGuidValue(rid));
    }
    jw.EndArray();
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] model::ParseOutcome Preflight(model::ParseOutcome parsed,
                                              std::string_view command,
                                              const Options& options) {
  if (!parsed.ok) return parsed;
  auto& client = parsed.document.client;
  if (options.client_name_set) client.name = options.client_name;
  if (!options.altitude.empty()) client.altitude = options.altitude;
  if (!esp::DocumentNeedsQueue(parsed.document) &&
      (command == "monitor" || options.from_notify || options.clear_queue ||
       options.iocp || options.queue_buffers_set || options.max_workers_set ||
       !options.state_callback.empty() ||
       !options.queue_guid.empty())) {
    parsed.ok = false;
    parsed.error = "requested operation requires a notification queue";
    return parsed;
  }
  if (command == "persist-rules") {
    for (auto& spec : parsed.document.rules) {
      if (spec.modifier_override && *spec.modifier_override < esp::kRuleLifetimePersisted) {
        parsed.ok = false;
        parsed.error = "persist-rules requires an effective lifetime of 3 or 4";
        return parsed;
      }
      if (spec.lifetime != model::RuleLifetime::PersistedEarlyBoot) {
        spec.lifetime = model::RuleLifetime::Persisted;
      }
    }
  }
  if (command != "validate" && command != "plan") {
    const auto preview = esp::BuildRulePlan(parsed.document);
    if (!preview.ok) {
      parsed.ok = false;
      parsed.error = preview.error;
    }
  }
  return parsed;
}

[[nodiscard]] std::optional<model::ParseOutcome> LoadRuleDocument(
    const Options& options, std::string_view command) {
  if (options.rules_path.empty()) {
    const std::string msg = std::format("{} requires --rules <path>", command);
    std::fprintf(stderr, "%s\n", msg.c_str());
    if (options.json) {
      EmitJsonError(command, esp::kInvalidArg, msg);
    }
    return std::nullopt;
  }
  return Preflight(model::ParseRuleFile(options.rules_path), command, options);
}

[[nodiscard]] int RunRules(const esp::EspApi& api, const Options& options,
                           const ProvisioningContext& ctx,
                           const TrustPlan& plan) {
  if (!options.state_callback.empty()) {
    std::uint8_t mem_pct = 0;
    std::uint8_t rec_pct = 0;
    if (!ParseStateCallbackSpec(options.state_callback, mem_pct, rec_pct)) {
      return FailUsage(options, std::format("invalid --state-callback spec: {}",
                                            options.state_callback));
    }
  }
  if (options.rules_path.empty()) {
    if (!options.remove_rule.empty()) {
      return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeRemove,
                               options.remove_rule, "rules");
    }
    if (!options.enable_rule.empty()) {
      return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeEnable,
                               options.enable_rule, "rules");
    }
    if (!options.disable_rule.empty()) {
      return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeDisable,
                               options.disable_rule, "rules");
    }
  }
  const auto parsed = LoadRuleDocument(options, "rules");
  if (!parsed) {
    return kExitInvalidArgs;
  }
  if (!parsed->ok) {
    return FailUsage(options, std::format("rule parse error: {}", parsed->error));
  }
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  const RulesPrep prep =
      PrepareRulesSession(api, session, parsed->document, options, ctx, plan);
  if (prep == RulesPrep::FailedRemoveRules) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "rules", hr);
      WriteStepsJson(jw, session);
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }
  const bool installed = prep == RulesPrep::Ok;
  const auto installed_ids = CollectInstalledRuleIds(session);
  if (installed && !options.json) {
    PrintInstalledRuleIds(session);
  }
  if (prep == RulesPrep::Partial) {
    Log::Error(
        "rules: partial install; the committed rules are active but at least "
        "one rule was refused");
  }
  if (!options.json) {
    ReportSession(session, false);
  }
  esp::EspResult pump_hr = esp::kOk;
  if (installed && options.duration_set && options.duration_ms > 0) {
    if (!options.json) {
      std::printf("rules-hold %u\n", options.duration_ms);
    }
    const ULONGLONG start_tick = GetTickCount64();
    if (esp::DocumentNeedsQueue(parsed->document)) {
      Log::Info("rules: rules installed, pumping notifications");
      const unsigned max_events =
          options.max_notifications_set ? options.max_notifications
                                        : std::numeric_limits<unsigned>::max();
      pump_hr =
          options.iocp
              ? session.PumpNotificationsIocp(options.duration_ms, max_events)
              : session.PumpNotifications(options.duration_ms, max_events);
      Log::Info(std::format("rules: received {} notifications",
                            session.NotificationsReceived()));
      if (esp::Succeeded(pump_hr)) {
        const ULONGLONG elapsed = GetTickCount64() - start_tick;
        if (elapsed < options.duration_ms) {
          std::this_thread::sleep_for(
              std::chrono::milliseconds{options.duration_ms - elapsed});
        }
      }
    } else {
      Log::Info(
          "rules: holding session (in-path rules active, no user-mode queue)");
      std::this_thread::sleep_for(
          std::chrono::milliseconds{options.duration_ms});
    }
    Log::Info("rules: hold complete");
  }

  const bool run_ok = installed && esp::Succeeded(pump_hr);
  const esp::EspResult hr =
      !installed ? LastSessionError(session, esp::kFail) : pump_hr;
  const std::string cid = FormatGuidValue(session.ClientId());
  const unsigned notif_count = session.NotificationsReceived();
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(run_ok, "rules", hr);
    jw.Key("client_id").String(cid);
    jw.Key("parsed_rules").Uint64(parsed->document.rules.size());
    jw.Key("notifications").Uint64(notif_count);
    session.WriteRuleResults(jw);
    session.WritePumpDiagnostics(jw);
    jw.Key("rule_ids").BeginArray();
    for (const std::string& rid : installed_ids) {
      jw.String(rid);
    }
    jw.EndArray();
    jw.Key("by_rule").BeginArray();
    for (const auto& rs : session.InstalledRuleSummaries()) {
      jw.BeginObject();
      jw.Key("id").String(FormatGuidValue(rs.id));
      jw.Key("name").String(rs.name);
      jw.Key("event_type").Uint64(rs.event_type);
      jw.Key("hits").Uint64(rs.hits);
      jw.EndObject();
    }
    jw.EndArray();
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return run_ok ? kExitOk : kExitRuntimeError;
  }

  session.Disconnect();
  Log::Info("rules: session disconnected");
  return run_ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunMonitor(const esp::EspApi& api, const Options& options,
                             const ProvisioningContext& ctx,
                             const TrustPlan& plan) {
  if (!options.state_callback.empty()) {
    std::uint8_t mem_pct = 0;
    std::uint8_t rec_pct = 0;
    if (!ParseStateCallbackSpec(options.state_callback, mem_pct, rec_pct)) {
      return FailUsage(options, std::format("invalid --state-callback spec: {}",
                                            options.state_callback));
    }
  }
  const auto parsed = LoadRuleDocument(options, "monitor");
  if (!parsed) {
    return kExitInvalidArgs;
  }
  if (!parsed->ok) {
    const std::string message =
        std::format("rule parse error: {}", parsed->error);
    Log::Error(message);
    return FailUsage(options, message);
  }
  if (Log::WouldLog(LogLevel::Info)) {
    Log::Info(std::format("monitor: parsed {} rules from {}",
                          parsed->document.rules.size(), options.rules_path));
  }
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  const RulesPrep prep =
      PrepareRulesSession(api, session, parsed->document, options, ctx, plan);
  if (prep != RulesPrep::Ok) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "monitor", hr);
      jw.Key("received").Uint64(0);
      session.WriteRuleResults(jw);
      session.WritePumpDiagnostics(jw);
      WriteStepsJson(jw, session);
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, true);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }
  Log::Info("monitor: rules installed, pumping");
  const esp::EspResult pump_hr =
      options.iocp
          ? session.PumpNotificationsIocp(options.duration_ms,
                                          options.max_notifications)
          : session.PumpNotifications(options.duration_ms,
                                      options.max_notifications);
  const unsigned received = session.NotificationsReceived();
  const bool pump_ok = esp::Succeeded(pump_hr) && session.PumpStats().armed != 0;
  const bool ok = pump_ok &&
                  (options.expect_zero
                       ? (received == 0u && session.PumpStats().stop_reason == "timeout")
                       : (options.allow_zero ? true : (received > 0u)));
  const esp::EspResult hr =
      !pump_ok ? (esp::Failed(pump_hr) ? pump_hr : esp::kFail)
               : (ok ? esp::kOk
                     : (options.expect_zero ? esp::kFail : esp::kTimeout));

  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "monitor", hr);
    jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
    jw.Key("received").Uint64(received);
    session.WriteRuleResults(jw);
    session.WritePumpDiagnostics(jw);
    jw.Key("by_rule").BeginArray();
    for (const auto& rs : session.InstalledRuleSummaries()) {
      jw.BeginObject();
      jw.Key("id").String(FormatGuidValue(rs.id));
      jw.Key("name").String(rs.name);
      jw.Key("event_type").Uint64(rs.event_type);
      jw.Key("hits").Uint64(rs.hits);
      jw.EndObject();
    }
    jw.EndArray();
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  ReportSession(session, true);
  std::printf("received %u notifications\n", received);
  for (const auto& rs : session.InstalledRuleSummaries()) {
    std::printf("rule-hits %s name=\"%s\" event=%u hits=%u\n",
                FormatGuidValue(rs.id).c_str(), rs.name.c_str(), rs.event_type,
                rs.hits);
  }
  if (Log::WouldLog(LogLevel::Info)) {
    Log::Info(std::format("monitor: received {}", received));
  }
  session.Disconnect();
  Log::Info("monitor: session disconnected");
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunClients(const esp::EspApi& api, const Options& options) {
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  std::vector<esp::Guid> ids;
  int count = 0;
  bool ok = true;

  if (!options.guid.empty()) {
    esp::Guid target{};
    if (!ParseGuidText(options.guid, target)) {
      return FailUsage(options, "clients --guid is not a valid GUID");
    }
    ids.push_back(target);
    count = 1;
  } else if (options.connected) {
    ok = session.EnumerateConnectedClients(count, &ids);
  } else {
    ok = session.EnumerateClients(count, &ids);
  }

  const bool fetch_desc = options.descriptor || !options.guid.empty();
  std::vector<std::optional<esp::DecodedClientDescriptor>> descriptors(
      ids.size());
  if (ok && fetch_desc) {
    for (std::size_t i = 0; i < ids.size(); ++i) {
      esp::ClientDescriptorInfo info{};
      if (session.QueryClientDescriptor(ids[i], info)) {
        esp::DecodedClientDescriptor d{};
        d.client_id = info.id;
        d.client_id_text = FormatGuidValue(info.id);
        d.client_name = text::ToUtf8(info.name);
        d.altitude = text::ToUtf8(info.altitude);
        descriptors[i] = std::move(d);
      } else {
        ok = false;
      }
    }
  }

  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "clients", hr);
    jw.Key("connected_only").Bool(options.connected);
    jw.Key("count").Int64(count);
    jw.Key("clients").BeginArray();
    for (std::size_t i = 0; i < ids.size(); ++i) {
      const std::string gstr = FormatGuidValue(ids[i]);
      if (descriptors[i].has_value()) {
        jw.BeginObject();
        jw.Key("id").String(gstr);
        jw.Key("name").String(descriptors[i]->client_name);
        jw.Key("altitude").String(descriptors[i]->altitude);
        jw.EndObject();
      } else {
        jw.String(gstr);
      }
    }
    jw.EndArray();
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  std::printf("%s %d\n",
              options.connected ? "connected-clients" : "registered-clients",
              count);
  for (std::size_t i = 0; i < ids.size(); ++i) {
    const std::string gstr = FormatGuidValue(ids[i]);
    if (descriptors[i].has_value()) {
      std::printf("client %s name=\"%s\" altitude=\"%s\"\n", gstr.c_str(),
                  descriptors[i]->client_name.c_str(),
                  descriptors[i]->altitude.c_str());
    } else {
      std::printf("client %s\n", gstr.c_str());
    }
  }
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunQueues(const esp::EspApi& api, const Options& options) {
  if (options.lifetime_set &&
      (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
    return FailUsage(options, "queues --lifetime must be 1..3");
  }
  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  esp::Guid explicit_qid{};
  const esp::Guid* qid_ptr = nullptr;
  if (!options.queue_guid.empty()) {
    if (!ParseGuidText(options.queue_guid, explicit_qid)) {
      return FailUsage(options, "queues --queue-guid is not a valid GUID");
    }
    qid_ptr = &explicit_qid;
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  ApplyQueueSessionOptions(session, options);
  bool connected = false;
  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(reattach_id);
  } else {
    connected =
        session.Connect(BuildSessionClientSpec("esptool-queues", options));
    if (connected && (options.clear_queue || qid_ptr != nullptr)) {
      const std::uint32_t create_life =
          options.lifetime_set ? options.collection_lifetime
                               : esp::kEventQueueLifetimeClientSession;
      connected = session.CreateQueue(create_life, qid_ptr) &&
                  (!options.clear_queue || session.ClearQueue());
    }
  }
  if (!connected) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "queues", hr);
      jw.Key("total").Int64(0);
      jw.Key("queues").BeginArray().EndArray();
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }

  bool ok = true;
  int total = 0;
  std::vector<std::pair<int, std::vector<esp::Guid>>> by_lifetime;
  const int first_life =
      options.lifetime_set ? static_cast<int>(options.collection_lifetime) : 1;
  const int last_life =
      options.lifetime_set ? static_cast<int>(options.collection_lifetime) : 3;

  for (int life = first_life; life <= last_life; ++life) {
    int count = 0;
    std::vector<esp::Guid> ids;
    if (!session.EnumerateEventQueueIds(life, count, &ids)) {
      ok = false;
    }
    total += count;
    if (has_reattach && options.clear_queue) {
      for (const esp::Guid& qid : ids) {
        if (!session.ClearQueueById(qid)) {
          ok = false;
        }
      }
    }
    by_lifetime.emplace_back(life, std::move(ids));
  }

  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "queues", hr);
    jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
    jw.Key("reattached").Bool(has_reattach);
    jw.Key("total").Int64(total);
    jw.Key("queues").BeginArray();
    for (const auto& [life, ids] : by_lifetime) {
      for (const esp::Guid& qid : ids) {
        jw.BeginObject();
        jw.Key("lifetime").Int64(life);
        jw.Key("id").String(FormatGuidValue(qid));
        jw.EndObject();
      }
    }
    jw.EndArray();
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  std::printf("queues %d\n", total);
  for (const auto& [life, ids] : by_lifetime) {
    std::printf("queues-lifetime-%d %zu\n", life, ids.size());
    for (const esp::Guid& qid : ids) {
      std::printf("queue %s (lifetime=%d)\n", FormatGuidValue(qid).c_str(),
                  life);
    }
  }
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunCapabilities(const esp::EspApi& api,
                                  const Options& options) {
  std::vector<std::uint32_t> target_events;
  if (!options.event_filter.empty()) {
    std::uint64_t num = 0;
    if (text::ParseUnsigned(options.event_filter, num) && num > 0 &&
        num <= std::numeric_limits<std::uint32_t>::max() &&
        esp::IsSparseEventType(static_cast<std::uint32_t>(num))) {
      target_events.push_back(static_cast<std::uint32_t>(num));
    } else if (const auto resolved =
                   esp::ResolveEventTypeByName(options.event_filter);
               resolved.has_value() && *resolved != 0) {
      target_events.push_back(*resolved);
    } else {
      return FailUsage(
          options,
          std::format("unknown --event value: {}", options.event_filter));
    }
  } else {
    for (const esp::EventSchemaEntry& entry : esp::kEventSchemas) {
      if (entry.event_type != 0) {
        target_events.push_back(entry.event_type);
      }
    }
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  if (!session.Connect(BuildSessionClientSpec("esptool-caps", options))) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "capabilities", hr);
      jw.Key("count").Uint64(0);
      jw.Key("events").BeginArray().EndArray();
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }

  struct CapRecord {
    std::uint32_t event_type = 0;
    std::string_view name;
    std::uint32_t caps = 0;
    bool ok = false;
  };
  std::vector<CapRecord> rows;
  rows.reserve(target_events.size());
  bool all_ok = true;
  for (const std::uint32_t ev : target_events) {
    std::uint32_t caps = 0;
    const bool ok = session.GetEventCapabilities(ev, caps);
    if (!ok) {
      all_ok = false;
    }
    const auto* schema = esp::FindEventSchema(ev);
    rows.push_back(CapRecord{
        ev, schema != nullptr ? schema->pascal_name : "Unknown", caps, ok});
  }

  const esp::EspResult hr = all_ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(all_ok, "capabilities", hr);
    jw.Key("count").Uint64(rows.size());
    jw.Key("events").BeginArray();
    for (const CapRecord& r : rows) {
      jw.BeginObject();
      jw.Key("event").Uint64(r.event_type);
      jw.Key("name").String(r.name);
      jw.Key("caps").Uint64(r.caps);
      jw.Key("flags").String(FormatCapabilitiesMask(r.caps));
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return all_ok ? kExitOk : kExitRuntimeError;
  }

  for (const CapRecord& row : rows) {
    std::printf("capability %-4u %-32.*s 0x%02X %s\n", row.event_type,
                static_cast<int>(row.name.size()), row.name.data(), row.caps,
                FormatCapabilitiesMask(row.caps).c_str());
  }
  ReportSession(session, false);
  session.Disconnect();
  return all_ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunMatchPattern(const esp::EspApi& api,
                                  const Options& options) {
  if (!options.pattern_set || !options.input_set) {
    return FailUsage(
        options,
        "match-pattern requires --pattern <wesp_glob> and --input <text>");
  }
  bool matched = false;
  esp::EspResult hr = esp::kOk;
  const bool ok = esp::MatchPatternWithApi(
      api, text::ToUtf16(options.pattern),
      text::ToUtf16(options.pattern_input), options.ignore_case, matched, hr);
  if (!ok) {
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(false, "match-pattern",
                       esp::Failed(hr) ? hr : esp::kFail);
      jw.Key("pattern").String(options.pattern);
      jw.Key("input").String(options.pattern_input);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitRuntimeError;
    }
    return Fail(std::format("EspStringMatchesPattern failed: {} ({})",
                            esp::HexResult(hr), esp::DescribeResult(hr)));
  }
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(true, "match-pattern", esp::kOk);
    jw.Key("matched").Bool(matched);
    jw.Key("ignore_case").Bool(options.ignore_case);
    jw.Key("pattern").String(options.pattern);
    jw.Key("input").String(options.pattern_input);
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
    return kExitOk;
  }
  std::printf("matched=%s\n", matched ? "true" : "false");
  return kExitOk;
}

[[nodiscard]] int RunUnregister(const esp::EspApi& api,
                                const Options& options) {
  if (options.all) {
    esp::EspSession session(api);
    session.SetQuietOutput(options.json);
    int count = 0;
    std::vector<esp::Guid> ids;
    if (!session.EnumerateClients(count, &ids)) {
      const esp::EspResult hr = LastSessionError(session);
      if (options.json) {
        JsonWriter jw;
        jw.BeginEnvelope(false, "unregister", hr);
        jw.Key("unregistered").Int64(0);
        jw.EndEnvelope();
        session.Disconnect();
        EmitJsonEnvelope(jw);
      } else {
        ReportSession(session, false);
        session.Disconnect();
      }
      return kExitRuntimeError;
    }
    int cleared = 0;
    for (const esp::Guid& id : ids) {
      if (session.UnregisterClientId(id)) {
        ++cleared;
      }
    }
    const bool ok = cleared == static_cast<int>(ids.size());
    const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(ok, "unregister", hr);
      jw.Key("unregistered").Int64(cleared);
      jw.Key("total").Int64(static_cast<std::int64_t>(ids.size()));
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
      return ok ? kExitOk : kExitRuntimeError;
    }
    std::printf("unregistered %d\n", cleared);
    ReportSession(session, false);
    session.Disconnect();
    return ok ? kExitOk : kExitRuntimeError;
  }
  if (options.guid.empty()) {
    return FailUsage(options, "unregister requires --guid or --all");
  }
  esp::Guid id{};
  if (!ParseGuidText(options.guid, id)) {
    return FailUsage(options, "unregister --guid is not a valid GUID");
  }
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  const bool ok = session.UnregisterClientId(id);
  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(ok, "unregister", hr);
    jw.Key("guid").String(FormatGuidValue(id));
    jw.Key("unregistered").Int64(ok ? 1 : 0);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunEnumRules(const esp::EspApi& api, const Options& options) {
  if (options.lifetime_set &&
      (options.collection_lifetime < 1 || options.collection_lifetime > 4)) {
    return FailUsage(options, "enum-rules --lifetime must be 1..4");
  }
  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  bool connected = false;
  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(reattach_id);
  } else {
    connected = session.Connect(BuildSessionClientSpec("esptool-er", options));
  }
  if (!connected) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "enum-rules", hr);
      jw.Key("count").Int64(0);
      jw.Key("rules").BeginArray().EndArray();
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }

  int total_count = 0;
  std::vector<esp::Guid> all_ids;
  bool ok = true;
  std::array<int, 4> by_lifetime{};

  if (options.lifetime_set) {
    const int life = static_cast<int>(options.collection_lifetime);
    ok = session.EnumerateRuleIds(life, total_count, &all_ids);
    if (life >= 1 && life <= 4) {
      by_lifetime[static_cast<std::size_t>(life - 1)] = total_count;
    }
  } else {
    if (!session.EnumerateAllRules(total_count, &all_ids)) {
      ok = false;
    }
    for (int lifetime = kLifetimeFfiMin; lifetime <= kLifetimeFfiMax;
         ++lifetime) {
      int lcount = 0;
      if (!session.EnumerateRuleIds(lifetime, lcount)) {
        ok = false;
      }
      by_lifetime[static_cast<std::size_t>(lifetime - 1)] = lcount;
    }
  }

  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "enum-rules", hr);
    jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
    jw.Key("reattached").Bool(has_reattach);
    jw.Key("count").Int64(total_count);
    jw.Key("rules").BeginArray();
    for (const esp::Guid& rid : all_ids) {
      jw.String(FormatGuidValue(rid));
    }
    jw.EndArray();
    jw.Key("by_lifetime").BeginObject();
    for (int lifetime = kLifetimeFfiMin; lifetime <= kLifetimeFfiMax;
         ++lifetime) {
      jw.Key(std::to_string(lifetime))
          .Int64(by_lifetime[static_cast<std::size_t>(lifetime - 1)]);
    }
    jw.EndObject();
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  std::printf("rules %d\n", total_count);
  for (const esp::Guid& rid : all_ids) {
    std::printf("rule %s\n", FormatGuidValue(rid).c_str());
  }
  if (!options.lifetime_set) {
    for (int lifetime = kLifetimeFfiMin; lifetime <= kLifetimeFfiMax;
         ++lifetime) {
      std::printf("rules-lifetime-%d %d\n", lifetime,
                  by_lifetime[static_cast<std::size_t>(lifetime - 1)]);
    }
  }
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunRemoveRules(const esp::EspApi& api,
                                 const Options& options) {
  if (options.lifetime_set && !options.all_client &&
      (options.collection_lifetime < 1 || options.collection_lifetime > 4)) {
    return FailUsage(options, "remove-rules --lifetime must be 1..4");
  }
  const std::string target_rule =
      !options.remove_rule.empty() ? options.remove_rule : options.rule_id;
  if (!target_rule.empty()) {
    return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeRemove,
                             target_rule, "remove-rules");
  }

  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  bool connected = false;
  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(reattach_id);
  } else {
    connected =
        session.Connect(BuildSessionClientSpec("esptool-remrules", options));
  }
  if (!connected) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(false, "remove-rules", hr);
      jw.Key("removed").Bool(false);
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(session, false);
      session.Disconnect();
    }
    return kExitRuntimeError;
  }

  bool ok = (options.lifetime_set && !options.all_client)
                ? session.RemoveRulesForLifetime(
                      static_cast<int>(options.collection_lifetime))
                : session.RemoveAllRules();
  if (ok && options.clear_queue) {
    for (int life = 1; life <= 3; ++life) {
      int qcount = 0;
      std::vector<esp::Guid> qids;
      if (!session.EnumerateEventQueueIds(life, qcount, &qids)) {
        ok = false;
        continue;
      }
      for (const esp::Guid& qid : qids) {
        if (!session.ClearQueueById(qid)) {
          ok = false;
        }
      }
    }
  }
  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);

  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "remove-rules", hr);
    jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
    jw.Key("reattached").Bool(has_reattach);
    jw.Key("removed").Bool(ok);
    if (options.lifetime_set && !options.all_client) {
      jw.Key("lifetime").Uint64(options.collection_lifetime);
    }
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunPersistRules(const esp::EspApi& api,
                                  const Options& options,
                                  const ProvisioningContext& ctx,
                                  const TrustPlan& plan) {
  const auto parsed = LoadRuleDocument(options, "persist-rules");
  if (!parsed) {
    return kExitInvalidArgs;
  }
  if (!parsed->ok) {
    return FailUsage(options,
                     std::format("rule parse error: {}", parsed->error));
  }
  if (!HasEffectiveTier0Capability(options, ctx, plan)) {
    return Fail(
        options,
        "persist-rules requires effective Tier 0 full permission; Tier 1 / "
        "--permission monitoring cannot install persisted rules",
        esp::kAccessDenied);
  }
  const auto& document = parsed->document;
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  const RulesPrep prep =
      PrepareRulesSession(api, session, document, options, ctx, plan);
  const auto rule_ids = CollectInstalledRuleIds(session);
  const bool verified = (prep == RulesPrep::Ok || prep == RulesPrep::Partial) &&
                        session.VerifyPersistedRules();
  const bool ok = prep == RulesPrep::Ok && verified;
  const int count = static_cast<int>(rule_ids.size());
  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  const std::string cid = FormatGuidValue(session.ClientId());

  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "persist-rules", hr);
    jw.Key("client_id").String(cid);
    jw.Key("count").Int64(count);
    jw.Key("verified").Bool(verified);
    session.WriteRuleResults(jw);
    jw.Key("rule_ids").BeginArray();
    for (const std::string& rid : rule_ids) {
      jw.String(rid);
    }
    jw.EndArray();
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  if (prep == RulesPrep::Ok) {
    PrintInstalledRuleIds(session);
  }
  std::printf("persist-rules %d\n", count);
  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunOpenQueue(const esp::EspApi& api, const Options& options) {
  if (options.lifetime_set &&
      (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
    return FailUsage(options, "open-queue --lifetime must be 1..3");
  }
  esp::Guid explicit_qid{};
  bool has_explicit_qid = false;
  bool has_queue_guid_flag = false;
  if (!options.positional.empty()) {
    if (!ParseGuidText(options.positional[0], explicit_qid)) {
      return FailUsage(options,
                       "open-queue <queue-guid> is not a valid GUID");
    }
    has_explicit_qid = true;
  } else if (!options.queue_guid.empty()) {
    if (!ParseGuidText(options.queue_guid, explicit_qid)) {
      return FailUsage(options,
                       "open-queue --queue-guid is not a valid GUID");
    }
    has_queue_guid_flag = true;
  }

  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  if (has_reattach || has_explicit_qid) {
    esp::EspSession session(api);
    session.SetQuietOutput(options.json);
    ApplyQueueSessionOptions(session, options);
    if (has_reattach) {
      session.SetUnregisterOnDisconnect(false);
    }
    bool opened = false;
    esp::Guid opened_qid = explicit_qid;
    const bool open_direct = has_explicit_qid || has_queue_guid_flag;
    const bool connected =
        has_reattach
            ? session.ConnectExisting(reattach_id)
            : session.Connect(BuildSessionClientSpec("esptool-oq", options));
    if (connected) {
      if (open_direct) {
        opened = session.OpenQueueById(opened_qid);
        if (opened && options.clear_queue) {
          opened = session.ClearQueue();
        }
      } else {
        const int first_l =
            options.lifetime_set ? static_cast<int>(options.collection_lifetime)
                                 : 1;
        const int last_l =
            options.lifetime_set ? static_cast<int>(options.collection_lifetime)
                                 : 3;
        for (int life = first_l; life <= last_l && !opened; ++life) {
          int c = 0;
          std::vector<esp::Guid> qids;
          if (session.EnumerateEventQueueIds(life, c, &qids) && !qids.empty()) {
            opened_qid = qids.front();
            opened = session.OpenQueueById(opened_qid);
            if (opened && options.clear_queue) {
              opened = session.ClearQueue();
            }
            break;
          }
        }
      }
    }
    const esp::EspResult hr = opened ? esp::kOk : LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      JsonWriter jw;
      jw.BeginEnvelope(opened, "open-queue", hr);
      jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
      jw.Key("reattached").Bool(has_reattach);
      jw.Key("queue_id").String(FormatGuidValue(opened_qid));
      WriteStepsJson(jw, session);
      jw.EndEnvelope();
      session.Disconnect();
      EmitJsonEnvelope(jw);
      return opened ? kExitOk : kExitRuntimeError;
    }
    std::printf("open-queue %s\n", opened ? "ok" : "fail");
    ReportSession(session, false);
    session.Disconnect();
    return opened ? kExitOk : kExitRuntimeError;
  }

  esp::EspSession owner(api);
  owner.SetQuietOutput(options.json);
  ApplyQueueSessionOptions(owner, options);
  const esp::Guid* create_qid = has_queue_guid_flag ? &explicit_qid : nullptr;
  const std::uint32_t create_life =
      options.lifetime_set ? options.collection_lifetime
                           : esp::kEventQueueLifetimeClientSession;
  if (!owner.Connect(BuildSessionClientSpec("esptool-oq1", options)) ||
      !owner.CreateQueue(create_life, create_qid)) {
    const esp::EspResult hr = LastSessionError(owner);
    if (options.json) {
      LogSteps(owner);
      JsonWriter jw;
      jw.BeginEnvelope(false, "open-queue", hr);
      WriteStepsJson(jw, owner);
      jw.EndEnvelope();
      owner.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(owner, false);
      owner.Disconnect();
    }
    return kExitRuntimeError;
  }
  esp::Guid id{};
  if ((options.clear_queue && !owner.ClearQueue()) || !owner.GetQueueId(id)) {
    const esp::EspResult hr = LastSessionError(owner);
    if (options.json) {
      LogSteps(owner);
      JsonWriter jw;
      jw.BeginEnvelope(false, "open-queue", hr);
      WriteStepsJson(jw, owner);
      jw.EndEnvelope();
      owner.Disconnect();
      EmitJsonEnvelope(jw);
    } else {
      ReportSession(owner, false);
      owner.Disconnect();
    }
    return kExitRuntimeError;
  }
  esp::EspSession opener(api);
  opener.SetQuietOutput(options.json);
  const bool second_session =
      opener.Connect(UniqueClientSpec("esptool-oq2")) &&
      opener.OpenQueueById(id);
  bool opened = second_session;
  if (!opened) {
    opened = owner.OpenQueueById(id);
  }
  const esp::EspResult hr = opened ? esp::kOk : LastSessionError(owner);

  if (options.json) {
    LogSteps(owner);
    LogSteps(opener);
    JsonWriter jw;
    jw.BeginEnvelope(opened, "open-queue", hr);
    jw.Key("queue_id").String(FormatGuidValue(id));
    jw.Key("opened").Bool(opened);
    jw.EndEnvelope();
    opener.Disconnect();
    owner.Disconnect();
    EmitJsonEnvelope(jw);
    return opened ? kExitOk : kExitRuntimeError;
  }

  std::printf("open-queue %s\n", opened ? "ok" : "fail");
  ReportSession(owner, false);
  ReportSession(opener, false);
  opener.Disconnect();
  owner.Disconnect();
  return opened ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunTrust(const esp::EspApi& api, const Options& options) {
  ppl::IfeoWespState tag_state;
  bool tag_applied = false;
  if (const int rc = MaybeApplyIfeoTagOption(options, tag_state, tag_applied);
      rc != kExitOk) {
    return rc;
  }
  const std::wstring ifeo_target =
      tag_applied ? text::ToUtf16(tag_state.image_name) : std::wstring{};
  const TrustSnapshot snap = CaptureTrustSnapshot(ifeo_target);

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  const bool connected =
      session.Connect(BuildSessionClientSpec("esptool-trust", options));
  const bool queue_ok = connected && session.CreateQueue();
  const esp::EspResult hr = connected ? esp::kOk : LastSessionError(session);
  const std::string cid = FormatGuidValue(session.ClientId());

  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(connected, "trust", hr);
    jw.Key("client_id").String(cid);
    jw.Key("mvi_guid").Bool(session.ClientId().data1 ==
                            ppl::kMviClientGuidData1);
    jw.Key("queue_created").Bool(queue_ok);
    WriteTrustSnapshotJson(jw, snap);
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return connected ? kExitOk : kExitRuntimeError;
  }

  PrintTrustSnapshot(snap);
  PrintSeparator();
  ReportSession(session, false);
  session.Disconnect();
  return connected ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int ResolvePid(std::string_view text) {
  if (text.empty() || text::EqualsIgnoreCase(text, "self")) {
    return static_cast<int>(GetCurrentProcessId());
  }
  std::uint64_t parsed = 0;
  if (!text::ParseUnsigned(text, parsed) ||
      parsed > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
    return -1;
  }
  return static_cast<int>(parsed);
}

[[nodiscard]] int ResolveTid(std::string_view text) {
  if (text.empty() || text::EqualsIgnoreCase(text, "self")) {
    return static_cast<int>(GetCurrentThreadId());
  }
  std::uint64_t parsed = 0;
  if (!text::ParseUnsigned(text, parsed) ||
      parsed > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
    return -1;
  }
  return static_cast<int>(parsed);
}

[[nodiscard]] bool ParseGuidOption(std::string_view text, esp::Guid& out) {
  return ParseGuidText(text, out);
}

[[nodiscard]] bool ParseFileIdHex(std::string_view text,
                                  esp::FileIdDescriptorRaw& out) {
  std::string hex;
  for (const char ch : text) {
    if (ch == '-' || ch == ' ' || ch == ':') {
      continue;
    }
    hex.push_back(ch);
  }
  if (hex.size() != 32) {
    return false;
  }
  out = esp::FileIdDescriptorRaw{};
  out.kind = esp::kFileIdDescriptorKind;
  for (std::size_t index = 0; index < 16; ++index) {
    std::string token = "0x";
    token.push_back(hex[index * 2]);
    token.push_back(hex[index * 2 + 1]);
    std::uint64_t byte = 0;
    if (!text::ParseUnsigned(token, byte) || byte > 255) {
      return false;
    }
    out.file_id[index] = static_cast<std::uint8_t>(byte);
  }
  return true;
}

constexpr DWORD kProcessCreateTriggerWaitMs = 2000;
constexpr std::wstring_view kCmdImagePath = L"C:\\Windows\\System32\\cmd.exe";

[[nodiscard]] bool IsWin32ImagePath(std::string_view path) noexcept {
  if (path.size() >= 3 && path[1] == ':' &&
      (path[2] == '\\' || path[2] == '/')) {
    return true;
  }
  return path.starts_with("\\\\");
}

[[nodiscard]] bool FilenameEqualsCmdExe(std::string_view path) noexcept {
  const std::size_t slash = path.find_last_of("\\/");
  const std::string_view name =
      slash == std::string_view::npos ? path : path.substr(slash + 1);
  return text::EqualsIgnoreCase(name, "cmd.exe");
}

[[nodiscard]] std::string_view Win32PathFromLeaf(std::string_view value) {
  std::string_view path = value;
  if (path.starts_with(esp::kNtPathPrefix)) {
    path = path.substr(esp::kNtPathPrefix.size());
  }
  if (IsWin32ImagePath(path)) {
    return path;
  }
  return {};
}

void FindProcessEqualsLeaf(const model::FilterNode& node, bool under_not,
                           std::string& found) {
  if (!found.empty()) {
    return;
  }
  if (node.kind == model::FilterKind::Not) {
    for (const model::FilterNode& child : node.children) {
      FindProcessEqualsLeaf(child, true, found);
    }
    return;
  }
  if (node.kind == model::FilterKind::Leaf) {
    if (!under_not && node.type == esp::kFilterCtorProcess &&
        node.comparand == static_cast<std::int32_t>(esp::kStringComparandMin) &&
        !node.value.empty()) {
      found = node.value;
    }
    return;
  }
  for (const model::FilterNode& child : node.children) {
    FindProcessEqualsLeaf(child, under_not, found);
  }
}

[[nodiscard]] std::string ProcessCreateEqualsImage(
    const model::RuleDocument& document) {
  std::string found;
  for (const model::RuleSpec& spec : document.rules) {
    if (spec.eventType != esp::kEventProcessCreate) {
      continue;
    }
    if (!spec.filters.empty()) {
      for (const model::FilterNode& root : spec.filters) {
        FindProcessEqualsLeaf(root, false, found);
        if (!found.empty()) {
          break;
        }
      }
    } else {
      FindProcessEqualsLeaf(spec.filter, false, found);
    }
    if (!found.empty()) {
      break;
    }
  }
  return found;
}

[[nodiscard]] bool SpawnProcessCreateTrigger(
    const model::RuleDocument& document, DWORD& child_pid,
    esptool::UniqueHandle& child_process) {
  child_pid = 0;
  child_process.reset();
  const std::string leaf = ProcessCreateEqualsImage(document);
  const std::string_view win32 = Win32PathFromLeaf(leaf);
  const bool use_cmd = leaf.empty() || FilenameEqualsCmdExe(leaf) ||
                       (!win32.empty() && FilenameEqualsCmdExe(win32));
  STARTUPINFOW info{};
  info.cb = sizeof(info);
  PROCESS_INFORMATION process{};
  BOOL created = FALSE;
  std::wstring image;
  std::wstring command;
  if (use_cmd) {
    image.assign(kCmdImagePath);
    command = L"C:\\Windows\\System32\\cmd.exe /c ping -n 20 127.0.0.1 >nul";
    created =
        CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &info, &process);
  } else if (!win32.empty()) {
    image = text::ToUtf16(win32);
    command = L"\"";
    command += image;
    command += L"\"";
    created =
        CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &info, &process);
  } else {
    image.assign(kCmdImagePath);
    command = L"C:\\Windows\\System32\\cmd.exe /c ping -n 20 127.0.0.1 >nul";
    created =
        CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &info, &process);
  }
  if (!created) {
    return false;
  }
  child_pid = process.dwProcessId;
  child_process.reset(process.hProcess);
  esptool::UniqueHandle thread_handle(process.hThread);
  return child_pid != 0;
}

[[nodiscard]] bool SpawnFoCreateTrigger(std::wstring& path_out) {
  wchar_t directory[MAX_PATH] = {};
  if (GetTempPathW(static_cast<DWORD>(std::size(directory)), directory) == 0) {
    return false;
  }
  wchar_t path[MAX_PATH] = {};
  if (GetTempFileNameW(directory, L"esp", 0, path) == 0) {
    return false;
  }
  esptool::UniqueHandle file(CreateFileW(path, GENERIC_WRITE, 0, nullptr,
                                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                         nullptr));
  if (!file) {
    return false;
  }
  file.reset();
  path_out.assign(path);
  return true;
}

[[nodiscard]] bool DocumentWantsFoTrigger(
    const model::RuleDocument& document) noexcept {
  return std::ranges::any_of(document.rules, [](const model::RuleSpec& spec) {
    return spec.eventType == esp::kEventFoCreate;
  });
}

[[nodiscard]] bool DocumentWantsRegSetValueTrigger(
    const model::RuleDocument& document) noexcept {
  return std::ranges::any_of(document.rules, [](const model::RuleSpec& spec) {
    return spec.eventType == esp::kEventRegSetValueKey;
  });
}

[[nodiscard]] bool DocumentWantsKtmCommitTrigger(
    const model::RuleDocument& document) noexcept {
  return std::ranges::any_of(document.rules, [](const model::RuleSpec& spec) {
    return spec.eventType == esp::kEventKtmTransactionCommit;
  });
}

[[nodiscard]] bool SpawnRegSetValueTrigger() {
  HKEY key = nullptr;
  const std::wstring subkey =
      L"Software\\esptool_notify_probe_" + std::to_wstring(GetCurrentProcessId());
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

[[nodiscard]] bool SpawnKtmCommitTrigger() {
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
            ? (std::wstring(temp_dir, dir_len) + L"esptool_txf_" +
               std::to_wstring(GetCurrentProcessId()) + L"_" +
               std::to_wstring(GetTickCount64()) + L".txt")
            : std::wstring{};
    wchar_t desc[] = L"esptool-ktm-probe";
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

struct CliContextUpdateStorage {
  std::wstring str_buf;
  std::vector<std::uint8_t> bin_buf;
  esp::EspContextKeyUpdateRaw update{};
};

[[nodiscard]] bool ParseCliHexBytes(std::string_view raw,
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

[[nodiscard]] std::optional<std::uint32_t> ParseContextOpValue(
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

[[nodiscard]] std::optional<std::uint32_t> ParseContextTransformValue(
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

[[nodiscard]] bool BuildCliContextUpdate(const Options& options,
                                         bool force_remove,
                                         CliContextUpdateStorage& out,
                                         std::string& error) {
  out = CliContextUpdateStorage{};
  error.clear();

  std::int32_t key_id = esp::kContextKeyId;
  if (!options.context_key.empty()) {
    std::uint64_t parsed_key = 0;
    if (!text::ParseUnsigned(text::Trim(options.context_key), parsed_key) ||
        parsed_key > 0x7FFFFFFFu) {
      error = std::format("invalid --context-key: {}", options.context_key);
      return false;
    }
    key_id = static_cast<std::int32_t>(parsed_key);
  }

  std::uint32_t lifetime = esp::kContextKeyLifetimeClientSession;
  if (!options.context_lifetime.empty()) {
    const std::string_view life = text::Trim(options.context_lifetime);
    if (life == "2" || text::EqualsIgnoreCase(life, "boot-session")) {
      lifetime = esp::kContextKeyLifetimeBootSession;
    } else if (life != "1" && !text::EqualsIgnoreCase(life, "client-session")) {
      error = std::format("invalid --context-lifetime: {}",
                          options.context_lifetime);
      return false;
    }
  }

  std::uint32_t op = esp::kContextKeyOpCreateOrReplace;
  if (force_remove) {
    op = esp::kContextKeyOpDelete;
  } else if (!options.context_op.empty()) {
    const auto parsed_op = ParseContextOpValue(options.context_op);
    if (!parsed_op) {
      error = std::format("invalid --context-op: {}", options.context_op);
      return false;
    }
    op = *parsed_op;
  } else if (!options.context_transform.empty()) {
    op = esp::kContextKeyOpModify;
  }

  if (op == esp::kContextKeyOpDelete) {
    out.update = esp::EspContextKeyUpdateRaw::MakeDelete(key_id, lifetime);
    return esp::ValidateContextKeyUpdate(out.update, false);
  }

  if (op == esp::kContextKeyOpModify) {
    const auto tf = ParseContextTransformValue(options.context_transform);
    if (!tf) {
      error =
          "--context-op modify requires --context-transform "
          "<add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>";
      return false;
    }
    std::uint64_t rhs = (*tf == esp::kContextKeyModifyBitNot) ? 0ULL : 1ULL;
    if (!options.context_value.empty()) {
      if (!text::ParseUnsigned(text::Trim(options.context_value), rhs)) {
        error = std::format("invalid integer --context-value for modify: {}",
                            options.context_value);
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

  const std::string_view vt = text::Trim(options.context_value_type);
  if (vt == "2" || text::EqualsIgnoreCase(vt, "string") ||
      text::EqualsIgnoreCase(vt, "str") ||
      text::EqualsIgnoreCase(vt, "unicode")) {
    out.str_buf = text::ToUtf16(options.context_value);
    out.update = esp::EspContextKeyUpdateRaw::MakeString(key_id, out.str_buf,
                                                         lifetime, op);
  } else if (vt == "3" || text::EqualsIgnoreCase(vt, "binary") ||
             text::EqualsIgnoreCase(vt, "bin") ||
             text::EqualsIgnoreCase(vt, "hex")) {
    if (!ParseCliHexBytes(options.context_value, out.bin_buf)) {
      error = std::format("invalid hex --context-value for binary type: {}",
                          options.context_value);
      return false;
    }
    out.update = esp::EspContextKeyUpdateRaw::MakeBinary(
        key_id, out.bin_buf.data(),
        static_cast<std::uint32_t>(out.bin_buf.size()), lifetime, op);
  } else {
    std::uint64_t val = esp::kDefaultContextKeyValue;
    if (!options.context_value.empty() &&
        !text::ParseUnsigned(text::Trim(options.context_value), val)) {
      error = std::format("invalid integer --context-value: {}",
                          options.context_value);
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

[[nodiscard]] bool HasCustomContextCliOptions(const Options& options) noexcept {
  return options.context_set || options.context_remove ||
         !options.context_key.empty() || !options.context_value.empty() ||
         !options.context_value_type.empty() || !options.context_op.empty() ||
         !options.context_transform.empty() ||
         !options.context_lifetime.empty();
}

[[nodiscard]] bool ApplyOptionalRefOps(esp::EspSession& session,
                                       const Options& options,
                                       const std::string& kind,
                                       esp::ObjectReference& ref,
                                       esp::EventObject view) {
  bool ok = true;
  if (options.duplicate) {
    esp::ObjectReference copy;
    if (session.DuplicateReference(ref, copy)) {
      session.CloseReference(copy);
    } else {
      ok = false;
    }
  }
  std::vector<unsigned> ids;
  if (!options.properties.empty()) {
    if (!ParsePropertyIds(kind, options.properties, ids) || ids.empty()) {
      return false;
    }
    if (kind != "event" &&
        !session.QueryKind(kind, view, ids.data(),
                           static_cast<unsigned>(ids.size()))) {
      ok = false;
    }
  }
  if (!options.supported.empty()) {
    std::vector<unsigned> sup_ids;
    if (!ParseSupportedProbeIds(kind, options.supported, sup_ids)) {
      return false;
    }
    for (const unsigned prop_id : sup_ids) {
      std::uint32_t supported = 0;
      if (!session.IsPropertySupported(kind, prop_id, supported)) {
        ok = false;
      }
    }
  }
  if (HasCustomContextCliOptions(options)) {
    CliContextUpdateStorage storage;
    std::string ctx_err;
    if (!BuildCliContextUpdate(options, options.context_remove, storage,
                               ctx_err)) {
      std::fprintf(stderr, "%s\n", ctx_err.c_str());
      ok = false;
    } else if (!session.SetEventObjectContextKey(view, storage.update)) {
      ok = false;
    }
  }
  if (options.context_enum && !session.EnumerateEventObjectContextKeys(view)) {
    ok = false;
  }
  return ok;
}

[[nodiscard]] bool CreateReferenceForKind(esp::EspSession& session,
                                          const Options& options,
                                          const std::string& kind,
                                          esp::ObjectReference& ref) {
  if (kind == "process" || kind == "process-token") {
    const int pid = ResolvePid(options.pid);
    if (pid < 0) {
      return false;
    }
    const char* export_name = kind == "process"
                                  ? "EspCreateProcessReference"
                                  : "EspCreateProcessTokenReference";
    return session.CreatePidReference(export_name, pid, ref);
  }
  if (kind == "thread" || kind == "thread-token") {
    const int tid = ResolveTid(options.tid);
    if (tid < 0) {
      return false;
    }
    const char* export_name = kind == "thread"
                                  ? "EspCreateThreadReference"
                                  : "EspCreateThreadTokenReference";
    return session.CreatePidReference(export_name, tid, ref);
  }
  if (kind == "token") {
    if (!options.tid.empty() && options.pid.empty()) {
      const int tid = ResolveTid(options.tid);
      if (tid < 0) {
        return false;
      }
      return session.CreatePidReference("EspCreateThreadTokenReference", tid,
                                        ref);
    }
    const int pid = ResolvePid(options.pid);
    if (pid < 0) {
      return false;
    }
    return session.CreatePidReference("EspCreateProcessTokenReference", pid,
                                      ref);
  }
  if (kind == "desktop") {
    const std::wstring name = options.object_name.empty()
                                  ? std::wstring(L"Default")
                                  : text::ToUtf16(options.object_name);
    return session.CreateDesktopReference(name, ref);
  }
  if (kind == "volume") {
    esp::Guid volume{};
    if (!ParseGuidOption(options.volume, volume)) {
      return false;
    }
    return session.CreateVolumeReference(volume, ref);
  }
  if (kind == "registry" || kind == "registry-key") {
    if (options.path.empty()) {
      return false;
    }
    return session.CreatePathReference("EspCreateRegistryKeyReference",
                                       esp::ExpandFilterValue(options.path),
                                       ref);
  }
  if (kind == "disk") {
    if (options.path.empty()) {
      return false;
    }
    return session.CreatePathReference("EspCreateDiskReference",
                                       esp::ExpandFilterValue(options.path),
                                       ref);
  }
  if (kind == "pipe") {
    if (options.path.empty()) {
      return false;
    }
    return session.CreatePathReference("EspCreatePipeReference",
                                       esp::ExpandFilterValue(options.path),
                                       ref);
  }
  if (kind == "mailslot") {
    if (options.path.empty()) {
      return false;
    }
    return session.CreatePathReference("EspCreateMailslotReference",
                                       esp::ExpandFilterValue(options.path),
                                       ref);
  }
  if (kind == "file" || kind == "stream" || kind == "filestream") {
    if (!options.file_id.empty()) {
      esp::Guid volume{};
      esp::FileIdDescriptorRaw file_id{};
      if (!ParseGuidOption(options.volume, volume) ||
          !ParseFileIdHex(options.file_id, file_id)) {
        return false;
      }
      if (kind == "stream" || kind == "filestream") {
        const std::wstring stream = text::ToUtf16(options.stream);
        return session.CreateStreamByIdReference(
            volume, file_id, stream.empty() ? nullptr : stream.c_str(), ref);
      }
      return session.CreateFileIdReference(volume, file_id, ref);
    }
    if (options.path.empty()) {
      return false;
    }
    const char* export_name = (kind == "stream" || kind == "filestream")
                                  ? "EspCreateFileStreamReferenceByPath"
                                  : "EspCreateFileReferenceByPath";
    return session.CreatePathReference(
        export_name, esp::ExpandFilterValue(options.path), ref);
  }
  if (kind == "event") {
    std::uint64_t event_id = 0;
    if (!text::ParseUnsigned(options.event_id, event_id) || event_id == 0) {
      return false;
    }
    return session.CreateEventObjectById(event_id, ref);
  }
  return false;
}

[[nodiscard]] model::ParseOutcome BuildDefaultNotifyRuleDocument(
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
  const model::ClientSpec unique_client = UniqueClientSpec("esptool-nf");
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

void PrintQueryJson(const esp::EspSession& session, std::string_view command,
                    std::string_view kind, bool ok, esp::EspResult hr,
                    bool notification = false) {
  JsonWriter jw;
  jw.BeginEnvelope(ok, command, hr);
  jw.Key("kind").String(kind);
  if (notification) {
    jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
    jw.Key("received").Uint64(session.NotificationsReceived());
    jw.Key("context_key_count").Uint64(session.DecodedContextKeys().size());
    session.WriteRuleResults(jw);
    session.WritePumpDiagnostics(jw);
  }
  session.WriteQueryResults(jw);
  jw.EndEnvelope();
  EmitJsonEnvelope(jw);
}

void PrintCollectionsJson(const esp::EspSession& session, bool ok,
                          esp::EspResult hr, bool reattached) {
  JsonWriter jw;
  jw.BeginEnvelope(ok, "collections", hr);
  jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
  jw.Key("reattached").Bool(reattached);
  jw.Key("entries_read").Bool(std::ranges::any_of(session.Steps(), [](const auto& step) {
    return step.step == "EspEnumerateCollectionEntries" && esp::Succeeded(step.result);
  }));
  jw.Key("count").Uint64(session.CollectionEntries().size());
  jw.Key("entries").BeginArray();
  for (const auto& ce : session.CollectionEntries()) {
    jw.RawValue(ce.json_value);
  }
  jw.EndArray();
  jw.Key("collection_ids").BeginArray();
  for (const esp::Guid& cid : session.EnumeratedCollectionIds()) {
    jw.String(FormatGuidValue(cid));
  }
  jw.EndArray();
  jw.EndEnvelope();
  EmitJsonEnvelope(jw);
}

void PrintContextJson(const esp::EspSession& session, bool ok,
                      esp::EspResult hr, bool reattached) {
  JsonWriter jw;
  jw.BeginEnvelope(ok, "context", hr);
  jw.Key("client_id").String(FormatGuidValue(session.ClientId()));
  jw.Key("reattached").Bool(reattached);
  jw.Key("count").Uint64(session.DecodedContextKeys().size());
  jw.Key("keys").BeginArray();
  for (const auto& ck : session.DecodedContextKeys()) {
    jw.RawValue(ck.json_value);
  }
  jw.EndArray();
  jw.EndEnvelope();
  EmitJsonEnvelope(jw);
}

[[nodiscard]] int RunNotifyDrivenQueryOrRefs(
    const esp::EspApi& api, const Options& options,
    const ProvisioningContext& ctx, const TrustPlan& plan,
    std::string_view caller_cmd, std::string_view explicit_kind) {
  if (explicit_kind.empty() && !options.properties.empty()) explicit_kind = "process";
  const bool used_default_doc = options.rules_path.empty();
  std::optional<model::ParseOutcome> parsed;
  if (used_default_doc) {
    parsed = Preflight(BuildDefaultNotifyRuleDocument(explicit_kind), caller_cmd, options);
  } else {
    parsed = LoadRuleDocument(options, caller_cmd);
  }
  if (!parsed) {
    return kExitInvalidArgs;
  }
  if (!parsed->ok) {
    return FailUsage(options,
                     std::format("rule parse error: {}", parsed->error));
  }
  std::vector<unsigned> explicit_props;
  if (!options.properties.empty() &&
      !ParsePropertyIds(explicit_kind.empty() ? "process" : explicit_kind,
                        options.properties, explicit_props)) {
    return FailUsage(options, "invalid --properties");
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  session.SetRequireAllProperties(options.require_all_properties);
  session.SetNotifyQueryMode();
  CliContextUpdateStorage storage;
  const bool write_context = options.context_set || options.context_remove;
  if (write_context) {
    std::string error;
    if (!BuildCliContextUpdate(options, options.context_remove, storage, error)) {
      return FailUsage(options, error);
    }
    session.SetNotifyContextUpdate(storage.update);
  }
  const RulesPrep prep =
      PrepareRulesSession(api, session, parsed->document, options, ctx, plan);
  if (prep != RulesPrep::Ok) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintQueryJson(session, caller_cmd,
                     explicit_kind.empty() ? "notify" : explicit_kind, false,
                     hr, true);
    } else {
      ReportSession(session, true);
    }
    session.Disconnect();
    return kExitRuntimeError;
  }

  // Avoid duplicating the query already carried by BuildDefaultNotifyRuleDocument
  // when no explicit --properties / --context-* overrides were supplied.
  const bool need_cli_recipe =
      !explicit_props.empty() || write_context || options.context_enum ||
      (!explicit_kind.empty() && !used_default_doc);
  if (need_cli_recipe) {
    model::QueryRecipe cli_recipe{};
    cli_recipe.kind = std::string(explicit_kind);
    cli_recipe.properties = std::move(explicit_props);
    cli_recipe.context_set = write_context;
    cli_recipe.context_enum = options.context_enum;
    session.AddNotifyQueryRecipe(0, std::move(cli_recipe));
  }

  std::wstring fo_path;
  esptool::UniqueHandle child_process;
  if (DocumentWantsRegSetValueTrigger(parsed->document)) {
    (void)SpawnRegSetValueTrigger();
  } else if (DocumentWantsKtmCommitTrigger(parsed->document)) {
    (void)SpawnKtmCommitTrigger();
  } else if (DocumentWantsFoTrigger(parsed->document)) {
    if (SpawnFoCreateTrigger(fo_path)) {
      session.SetNotifyFallbackPath(fo_path);
    }
  } else {
    DWORD child_pid = 0;
    if (SpawnProcessCreateTrigger(parsed->document, child_pid, child_process)) {
      session.SetNotifyFallbackPid(static_cast<int>(child_pid));
    }
  }

  const esp::EspResult pump_hr =
      options.iocp ? session.PumpNotificationsIocp(options.duration_ms, 1)
                   : session.PumpNotifications(options.duration_ms, 1);
  const bool query_ok = esp::Succeeded(pump_hr) &&
                        session.NotificationsReceived() > 0 &&
                        session.LastNotifyQueryOk();

  const esp::EspResult hr =
      esp::Failed(pump_hr)
          ? pump_hr
          : (query_ok ? esp::kOk : LastSessionError(session, esp::kTimeout));
  if (options.json) {
    LogSteps(session);
    PrintQueryJson(session, caller_cmd,
                   explicit_kind.empty() ? "notify" : explicit_kind, query_ok,
                   hr, true);
  } else {
    ReportSession(session, true);
  }
  session.Disconnect();
  if (child_process) {
    TerminateProcess(child_process.get(), 0);
    WaitForSingleObject(child_process.get(), kProcessCreateTriggerWaitMs);
  }
  if (!fo_path.empty()) {
    DeleteFileW(fo_path.c_str());
  }
  return query_ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunQuery(const esp::EspApi& api, const Options& options,
                           const ProvisioningContext& ctx,
                           const TrustPlan& plan) {
  if (options.from_notify) {
    return RunNotifyDrivenQueryOrRefs(api, options, ctx, plan, "query",
                                      text::ToLowerAscii(options.kind));
  }
  if (options.kind.empty()) {
    esp::EspSession session(api);
    session.SetQuietOutput(options.json);
    session.SetRequireAllProperties(options.require_all_properties);
    const bool ok =
        session.Connect(BuildSessionClientSpec("esptool-query", options)) &&
        session.QueryAllProperties();
    const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintQueryJson(session, "query", "all", ok, hr);
    } else {
      ReportSession(session, false);
    }
    session.Disconnect();
    return ok ? kExitOk : kExitRuntimeError;
  }

  const std::string kind = text::ToLowerAscii(options.kind);
  const std::string query_kind(esp::CanonicalQueryKind(kind));
  if (query_kind == "client") {
    if (options.properties.empty() && options.supported.empty()) {
      return FailUsage(
          options, "query --kind client requires --properties or --supported");
    }
    std::vector<unsigned> check_ids;
    if (!options.properties.empty() &&
        (!ParsePropertyIds(query_kind, options.properties, check_ids) ||
         check_ids.empty())) {
      return FailUsage(options, "invalid --properties");
    }
    if (!options.supported.empty() &&
        !ParseSupportedProbeIds(query_kind, options.supported, check_ids)) {
      return FailUsage(options, "invalid --supported");
    }
  } else if (esp::QueryExportForKind(query_kind) == nullptr ||
             !esp::KindHasReferenceCreate(kind)) {
    if (esp::SupportExportForKind(query_kind) == nullptr) {
      return FailUsage(options, std::format("unknown query kind: {}", kind));
    }
    if (options.supported.empty() && options.properties.empty()) {
      return FailUsage(
          options,
          std::format(
              "query --kind {} requires --supported (or --from-notify --rules)",
              kind));
    }
    std::vector<unsigned> check_sup;
    if (!options.supported.empty() &&
        !ParseSupportedProbeIds(query_kind, options.supported, check_sup)) {
      return FailUsage(options, "invalid --supported");
    }
  } else {
    std::vector<unsigned> check_ids;
    if (!options.properties.empty() &&
        (!ParsePropertyIds(query_kind, options.properties, check_ids) ||
         check_ids.empty())) {
      return FailUsage(options, "invalid --properties");
    }
    if (!options.supported.empty() &&
        !ParseSupportedProbeIds(query_kind, options.supported, check_ids)) {
      return FailUsage(options, "invalid --supported");
    }
  }

  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  session.SetRequireAllProperties(options.require_all_properties);
  bool connected = false;
  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(reattach_id);
  } else {
    connected =
        session.Connect(BuildSessionClientSpec("esptool-query", options));
  }
  if (!connected) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintQueryJson(session, "query", query_kind, false, hr);
    } else {
      ReportSession(session, false);
    }
    session.Disconnect();
    return kExitRuntimeError;
  }

  bool ok = true;
  esp::ObjectReference ref;
  esp::EventObject view;
  const bool supported_only =
      options.properties.empty() && !options.supported.empty() &&
      !options.duplicate && !HasCustomContextCliOptions(options) &&
      !options.context_enum && esp::SupportExportForKind(query_kind) != nullptr;
  if (query_kind == "client") {
    std::vector<unsigned> ids;
    if (!options.properties.empty() &&
        ParsePropertyIds(query_kind, options.properties, ids) && !ids.empty()) {
      if (!session.QueryKind(query_kind, view, ids.data(),
                             static_cast<unsigned>(ids.size()))) {
        ok = false;
      }
    }
    if (!options.supported.empty()) {
      std::vector<unsigned> sup_ids;
      if (ParseSupportedProbeIds(query_kind, options.supported, sup_ids)) {
        for (const unsigned prop_id : sup_ids) {
          std::uint32_t supported = 0;
          if (!session.IsPropertySupported(query_kind, prop_id, supported)) {
            ok = false;
          }
        }
      }
    }
  } else if (supported_only || esp::QueryExportForKind(query_kind) == nullptr ||
             !esp::KindHasReferenceCreate(kind)) {
    if (!options.supported.empty()) {
      std::vector<unsigned> sup_ids;
      if (ParseSupportedProbeIds(query_kind, options.supported, sup_ids)) {
        for (const unsigned prop_id : sup_ids) {
          std::uint32_t supported = 0;
          if (!session.IsPropertySupported(query_kind, prop_id, supported)) {
            ok = false;
          }
        }
      }
    }
    if (!options.properties.empty()) {
      std::fprintf(stderr,
                   "query --kind %s has no standalone reference create; use "
                   "--from-notify --rules <xml>\n",
                   kind.c_str());
      ok = false;
    }
  } else {
    ok = CreateReferenceForKind(session, options, kind, ref);
    if (ok) {
      if (!session.UnwrapReference(ref, view) || !view) {
        ok = false;
      } else {
        if (options.properties.empty() && options.supported.empty() &&
            query_kind != "event") {
          const unsigned def_prop = 1u;
          if (!session.QueryKind(query_kind, view, &def_prop, 1u)) {
            ok = false;
          }
        }
        if (ok && !ApplyOptionalRefOps(session, options, query_kind, ref,
                                       view)) {
          ok = false;
        }
      }
      session.CloseReference(ref);
    }
  }

  const esp::EspResult hr =
      ok ? esp::kOk : LastSessionError(session, esp::kInvalidArg);
  if (options.json) {
    LogSteps(session);
    PrintQueryJson(session, "query", query_kind, ok, hr);
  } else {
    ReportSession(session, false);
  }
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunRefs(const esp::EspApi& api, const Options& options,
                          const ProvisioningContext& ctx,
                          const TrustPlan& plan) {
  std::string kind = text::ToLowerAscii(options.kind);
  if (kind.empty() && !options.positional.empty()) {
    kind = text::ToLowerAscii(options.positional[0]);
  }
  if (kind.empty()) {
    return FailUsage(options,
                     "refs requires a kind (process, file, event, ...)");
  }
  if (options.from_notify) {
    return RunNotifyDrivenQueryOrRefs(
        api, options, ctx, plan, "refs",
        kind == "event" ? std::string_view{} : std::string_view{kind});
  }
  if (kind == "fileobject" || kind == "registry-key-object" || kind == "ktm") {
    std::fprintf(stderr,
                 "refs --kind %s has no standalone reference create; use "
                 "--from-notify\n",
                 kind.c_str());
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  session.SetRequireAllProperties(options.require_all_properties);
  bool connected = false;
  esp::Guid explicit_guid{};
  const bool has_explicit_guid =
      !options.guid.empty() && ParseGuidText(options.guid, explicit_guid);
  if (has_explicit_guid) {
    // A --guid refs invocation is a reusable simulated-EDR identity: try to
    // reattach to an existing registered client with that GUID and keep the
    // client registered (state 2) across invocations so boot-session
    // EventContextKeys (owned per client GUID by wesp.sys) remain reachable
    // for a subsequent --guid --context-enum invocation.
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(explicit_guid);
  }
  if (!connected &&
      !session.Connect(BuildSessionClientSpec("esptool-refs", options))) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintQueryJson(session, "refs", kind, false, hr);
    } else {
      ReportSession(session, false);
    }
    session.Disconnect();
    return kExitRuntimeError;
  }

  esp::ObjectReference ref;
  bool ok = CreateReferenceForKind(session, options, kind, ref);
  int obj_type = 0;
  std::uint64_t obj_id = 0;
  if (ok) {
    if (!options.json) {
      std::printf("ref created kind=%s\n", kind.c_str());
    }
    esp::EventObject view;
    if (!session.UnwrapReference(ref, view) || !view) {
      ok = false;
    } else {
      (void)session.GetEventObjectType(view, obj_type);
      (void)session.GetEventObjectId(view, obj_id);
      if (!ApplyOptionalRefOps(session, options,
                               std::string(esp::CanonicalQueryKind(kind)), ref,
                               view)) {
        ok = false;
      }
    }
    session.CloseReference(ref);
  }

  const esp::EspResult hr =
      ok ? esp::kOk : LastSessionError(session, esp::kInvalidArg);
  if (options.json) {
    LogSteps(session);
    JsonWriter jw;
    jw.BeginEnvelope(ok, "refs", hr);
    jw.Key("kind").String(kind);
    jw.Key("object_type").Int64(obj_type);
    jw.Key("object_id").Uint64(obj_id);
    session.WriteQueryResults(jw);
    jw.Key("context_key_count").Uint64(session.DecodedContextKeys().size());
    jw.Key("context_keys").BeginArray();
    for (const auto& ck : session.DecodedContextKeys()) {
      jw.RawValue(ck.json_value);
    }
    jw.EndArray();
    WriteStepsJson(jw, session);
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  ReportSession(session, false);
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] std::uint32_t ResolveCliCollectionStringFlags(
    const Options& options) noexcept {
  std::uint32_t flags = options.collection_string_flags_set
                            ? options.collection_string_flags
                            : esp::kCollectionStringFlagSupportPatternMatch;
  if (options.case_sensitive) {
    flags |= esp::kCollectionStringFlagCaseSensitive;
  }
  if (options.no_pattern_match) {
    flags &= ~esp::kCollectionStringFlagSupportPatternMatch;
  }
  return flags;
}

[[nodiscard]] bool HasCustomCollectionCliOptions(
    const Options& options) noexcept {
  return options.collection_string_flags_set || options.no_pattern_match ||
         options.case_sensitive || !options.collection_add.empty() ||
         !options.collection_remove.empty() || options.replace_all;
}

[[nodiscard]] bool RunCustomCollectionSpec(
    esp::EspSession& session, const Options& options, bool open_existing,
    const esp::Guid* explicit_col_id, esp::Guid& out_col_id) {
  out_col_id = esp::Guid{};
  model::RuleDocument doc;
  model::CollectionSpec spec{};
  spec.name = "cli";
  spec.type = options.collection_type;
  spec.lifetime = options.collection_lifetime;
  spec.stringFlags = ResolveCliCollectionStringFlags(options);
  spec.hasStringFlags = true;
  spec.supportPatternMatch =
      (spec.stringFlags & esp::kCollectionStringFlagSupportPatternMatch) != 0u;
  spec.removeAllExisting = options.replace_all;
  spec.open = open_existing;
  if (explicit_col_id != nullptr && !esp::IsNull(*explicit_col_id)) {
    spec.guid = *explicit_col_id;
    spec.hasGuid = true;
  }
  for (const std::string& v : options.collection_add) {
    spec.entryUpdates.push_back(
        model::CollectionEntrySpec{v, esp::kCollectionUpdateAdd});
    spec.entries.push_back(v);
  }
  for (const std::string& v : options.collection_remove) {
    spec.entryUpdates.push_back(
        model::CollectionEntrySpec{v, esp::kCollectionUpdateRemove});
  }
  doc.collections.push_back(std::move(spec));

  bool ok = session.InstallDocumentCollections(doc);
  const esp::Collection col = session.FindNamedCollection("cli");
  if (!col) {
    return false;
  }
  (void)session.GetCollectionId(col, out_col_id);
  if (!session.EnumerateCollectionEntries(
          col, open_existing ? 0u : options.collection_type)) {
    ok = false;
  }
  return ok;
}

[[nodiscard]] int RunCollections(const esp::EspApi& api,
                                 const Options& options) {
  if (options.collection_lifetime_set &&
      (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
    return FailUsage(options, "collections --collection-lifetime must be 1..3");
  }
  if (options.collection_type_set &&
      (options.collection_type < 1 || options.collection_type > 3)) {
    return FailUsage(options, "collections --type must be 1..3");
  }

  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  esp::Guid explicit_col_id{};
  const esp::Guid* open_ptr = nullptr;
  if (!options.collection_id.empty()) {
    if (!ParseGuidOption(options.collection_id, explicit_col_id)) {
      return FailUsage(options,
                       "collections --collection-id is not a valid GUID");
    }
    open_ptr = &explicit_col_id;
  }

  const bool custom_ops = HasCustomCollectionCliOptions(options);
  if (!has_reattach && options.open_collection && custom_ops) {
    return FailUsage(
        options,
        "collections --open with custom mutations requires --guid "
        "<client-guid>");
  }
  esp::EspSession session(api);
  session.SetQuietOutput(options.json);

  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    if (!session.ConnectExisting(reattach_id)) {
      const esp::EspResult hr = LastSessionError(session);
      if (options.json) {
        LogSteps(session);
        PrintCollectionsJson(session, false, hr, true);
      } else {
        ReportSession(session, false);
      }
      session.Disconnect();
      return kExitRuntimeError;
    }

    bool ok = true;
    int count = 0;
    std::vector<esp::Guid> ids;
    if (custom_ops) {
      esp::Guid target_col{};
      if (options.open_collection) {
        if (open_ptr != nullptr) {
          target_col = *open_ptr;
        } else {
          if (options.collection_lifetime_set && !options.all_client) {
            (void)session.EnumerateCollectionIds(
                static_cast<int>(options.collection_lifetime), count, &ids);
          } else {
            (void)session.EnumerateAllCollectionsForClient(count, &ids);
          }
          if (!ids.empty()) {
            target_col = ids.front();
          }
        }
        esp::Guid resolved_id{};
        ok = !esp::IsNull(target_col) &&
             RunCustomCollectionSpec(session, options, true, &target_col,
                                     resolved_id);
      } else {
        esp::Guid created_id{};
        ok = RunCustomCollectionSpec(session, options, false, open_ptr,
                                     created_id);
      }
      if (options.enum_ids) {
        if (options.collection_lifetime_set && !options.all_client) {
          if (!session.EnumerateCollectionIds(
                  static_cast<int>(options.collection_lifetime), count, &ids)) {
            ok = false;
          }
        } else if (!session.EnumerateAllCollectionsForClient(count, &ids)) {
          ok = false;
        }
      }
    } else {
      if (options.collection_lifetime_set && !options.all_client) {
        ok = session.EnumerateCollectionIds(
            static_cast<int>(options.collection_lifetime), count, &ids);
      } else {
        ok = session.EnumerateAllCollectionsForClient(count, &ids);
      }
      if (ok && (options.open_collection || open_ptr != nullptr)) {
        const esp::Guid target =
            open_ptr != nullptr ? *open_ptr
                                : (!ids.empty() ? ids.front() : esp::Guid{});
        esp::Collection opened{};
        ok = !esp::IsNull(target) && session.OpenNamedCollection(target, opened) &&
             session.EnumerateCollectionEntries(opened);
      }
    }
    const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintCollectionsJson(session, ok, hr, true);
    } else {
      if (!custom_ops || options.enum_ids) {
        std::printf("collections %d\n", count);
        for (const esp::Guid& cid : ids) {
          std::printf("collection %s\n", FormatGuidValue(cid).c_str());
        }
      }
      ReportSession(session, false);
    }
    session.Disconnect();
    return ok ? kExitOk : kExitRuntimeError;
  }

  const bool create_with_custom_guid =
      (open_ptr != nullptr && !options.open_collection);
  const bool extended = options.enum_ids || options.open_collection ||
                        options.collection_type_set ||
                        options.collection_lifetime_set || open_ptr != nullptr;
  if (!session.Connect(BuildSessionClientSpec("esptool-col", options))) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintCollectionsJson(session, false, hr, false);
    } else {
      ReportSession(session, false);
    }
    session.Disconnect();
    return kExitRuntimeError;
  }
  bool ok = false;
  if (custom_ops || create_with_custom_guid) {
    esp::Guid created_id{};
    ok = RunCustomCollectionSpec(session, options, options.open_collection,
                                 open_ptr, created_id);
    if (ok && options.enum_ids) {
      int id_count = 0;
      std::vector<esp::Guid> ids;
      if (!session.EnumerateCollectionIds(
              static_cast<int>(options.collection_lifetime), id_count, &ids)) {
        ok = false;
      }
    }
  } else {
    ok = extended ? session.ExerciseCollectionsExtended(
                        static_cast<int>(options.collection_lifetime),
                        options.enum_ids || options.collection_lifetime_set,
                        options.open_collection || open_ptr != nullptr,
                        open_ptr, options.collection_type)
                  : session.ExerciseCollections();
  }
  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    PrintCollectionsJson(session, ok, hr, false);
  } else {
    ReportSession(session, false);
  }
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunContext(const esp::EspApi& api, const Options& options) {
  esp::Guid reattach_id{};
  bool has_reattach = false;
  std::string reattach_err;
  if (!ResolveReattachClientGuid(options, reattach_id, has_reattach,
                                 reattach_err)) {
    return FailUsage(options, reattach_err);
  }

  const bool custom_ctx = HasCustomContextCliOptions(options);
  CliContextUpdateStorage custom_storage;
  if (custom_ctx) {
    std::string ctx_err;
    if (!BuildCliContextUpdate(options, options.context_remove, custom_storage,
                               ctx_err)) {
      return FailUsage(options, ctx_err);
    }
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  bool connected = false;
  if (has_reattach) {
    session.SetUnregisterOnDisconnect(false);
    connected = session.ConnectExisting(reattach_id);
  } else {
    connected = session.Connect(BuildSessionClientSpec("esptool-ctx", options));
  }
  if (!connected) {
    const esp::EspResult hr = LastSessionError(session);
    if (options.json) {
      LogSteps(session);
      PrintContextJson(session, false, hr, has_reattach);
    } else {
      ReportSession(session, false);
    }
    session.Disconnect();
    return kExitRuntimeError;
  }

  bool ok = false;
  if (custom_ctx) {
    ok = session.SetClientContextKey(custom_storage.update);
    if (ok && (options.context_enum ||
               custom_storage.update.operation != esp::kContextKeyOpDelete)) {
      int count = 0;
      if (!session.EnumerateClientContextKeys(count)) {
        ok = false;
      }
    }
  } else if (options.context_enum && !options.context_set) {
    int count = 0;
    ok = session.EnumerateClientContextKeys(count);
  } else {
    ok = session.ExerciseContextKeys();
  }

  const esp::EspResult hr = ok ? esp::kOk : LastSessionError(session);
  if (options.json) {
    LogSteps(session);
    PrintContextJson(session, ok, hr, has_reattach);
  } else {
    ReportSession(session, false);
  }
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunExercise(const esp::EspApi& api, const Options& options) {
  esp::IsolatedForwardOptions fwd;
  fwd.dll_path = options.dll_path;
  fwd.altitude = options.altitude;
  fwd.client_name = options.client_name;
  fwd.client_name_set = options.client_name_set;
  fwd.mvi_guid = options.mvi_guid;
  fwd.mvi_guid_requested = options.mvi_guid_requested;
  fwd.permission = options.permission;
  fwd.no_provision = options.no_provision;
  fwd.no_auto_provision = options.no_auto_provision;
  fwd.force_provision = options.force_provision;
  fwd.level = options.level;
  fwd.log_path = options.log_path;
  fwd.log_set = options.log_set;
  fwd.json = options.json;

  esp::EspSession session(api);
  session.SetQuietOutput(options.json);
  if (!options.isolated) {
    (void)session.Connect(BuildSessionClientSpec("esptool-ex", options));
  }
  esp::EspExercise exercise(api, session, std::move(fwd));
  const std::vector<esp::ExportOutcome> outcomes =
      options.isolated ? exercise.RunIsolated() : exercise.RunInProcess();

  std::size_t resolved = 0;
  std::size_t invoked = 0;
  std::size_t ok_count = 0;
  std::size_t failed = 0;
  std::size_t faulted = 0;
  for (const esp::ExportOutcome& outcome : outcomes) {
    if (outcome.resolved) {
      ++resolved;
    }
    if (outcome.invoked) {
      ++invoked;
    }
    if (outcome.invoked && outcome.stage != "exception" && outcome.result >= 0) {
      ++ok_count;
    }
    if (outcome.invoked && (outcome.stage == "exception" || outcome.result < 0)) {
      ++failed;
    }
    if (outcome.stage == "exception") {
      ++faulted;
    }
  }

  const bool sweep_ok = (faulted == 0 && resolved > 0 && invoked == resolved);
  const esp::EspResult sweep_hr = sweep_ok ? esp::kOk : esp::kFail;

  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(sweep_ok, "exercise", sweep_hr);
    jw.Key("isolated").Bool(options.isolated);
    jw.Key("total").Uint64(outcomes.size());
    jw.Key("resolved").Uint64(resolved);
    jw.Key("invoked").Uint64(invoked);
    jw.Key("succeeded").Uint64(ok_count);
    jw.Key("failed").Uint64(failed);
    jw.Key("seh_fault_count").Uint64(faulted);
    jw.Key("exports").BeginArray();
    for (const esp::ExportOutcome& outcome : outcomes) {
      const esp::EspResult hr = static_cast<esp::EspResult>(outcome.result);
      jw.BeginObject();
      jw.Key("name").String(outcome.name);
      jw.Key("arity").Uint64(outcome.arity);
      jw.Key("resolved").Bool(outcome.resolved);
      jw.Key("invoked").Bool(outcome.invoked);
      jw.Key("stage").String(outcome.stage);
      jw.Key("result").String(esp::HexResult(hr));
      jw.Key("fault").Bool(outcome.stage == "exception");
      jw.Key("detail").String(outcome.detail);
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return sweep_ok ? kExitOk : kExitRuntimeError;
  }

  PrintSeparator();
  std::printf("%-44s %-6s %-10s %-12s %-10s %s\n", "export", "arity",
              "resolved", "invoked", "result", "detail");
  for (const esp::ExportOutcome& outcome : outcomes) {
    const esp::EspResult result = static_cast<esp::EspResult>(outcome.result);
    std::printf("%-44s %-6u %-10s %-12s %-10s %s\n", outcome.name.c_str(),
                static_cast<unsigned>(outcome.arity),
                outcome.resolved ? "resolved" : "unresolved",
                outcome.invoked ? "invoked" : "not-invoked",
                esp::HexResult(result).c_str(), outcome.detail.c_str());
  }
  PrintSeparator();
  std::printf(
      "total %zu, resolved %zu, invoked %zu, ok %zu, failed %zu, faulted %zu\n",
      outcomes.size(), resolved, invoked, ok_count, failed, faulted);
  session.Disconnect();
  return sweep_ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunCallOne(const esp::EspApi& api, const Options& options) {
  if (options.positional.empty()) {
    return FailUsage(options, "call-one requires <name>");
  }
  const std::string& export_name = options.positional[0];
  if (!options.raw_exit && api.Find(export_name) == nullptr) {
    return FailUsage(options, std::format("unknown export: {}", export_name));
  }

  esp::EspSession session(api);
  session.SetQuietOutput(options.json || options.raw_exit);
  (void)session.Connect(BuildSessionClientSpec("esptool-c1", options));
  esp::Guid out_guid{};
  bool caught = false;
  const std::int64_t raw =
      esp::EspExercise::CallOne(api, session, export_name, &out_guid, &caught);
  const esp::EspResult result = static_cast<esp::EspResult>(raw);
  const bool ok = esp::Succeeded(result) && !caught;

  if (options.raw_exit) {
    session.Disconnect();
    const auto* descriptor = api.Find(export_name);
    if (options.worker_stage == "exercise" && descriptor != nullptr &&
        descriptor->address && !esp::EspExercise::IsExcluded(export_name)) {
      DWORD written = 0;
      const process::ExerciseResult packet{static_cast<DWORD>(result), caught ? 1u : 0u};
      if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &packet, sizeof(packet),
                     &written, nullptr) || written != sizeof(packet)) {
        return kExitRuntimeError;
      }
    }
    return static_cast<int>(static_cast<std::uint32_t>(result));
  }

  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(ok, "call-one", result);
    jw.Key("export").String(export_name);
    jw.Key("fault").Bool(caught);
    jw.Key("detail").String(esp::DescribeResult(result));
    if (ok && !esp::IsNull(out_guid)) {
      jw.Key("guid").String(FormatGuidValue(out_guid));
    }
    jw.EndEnvelope();
    session.Disconnect();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }

  if (ok && !esp::IsNull(out_guid) &&
      (export_name == "EspGetRuleId" || export_name == "EspGetEventQueueId" ||
       export_name == "EspGetCollectionId")) {
    std::printf("%s %s %s guid=%s\n", export_name.c_str(),
                esp::HexResult(result).c_str(),
                esp::DescribeResult(result).c_str(),
                FormatGuidValue(out_guid).c_str());
  } else {
    std::printf("%s %s %s\n", export_name.c_str(),
                esp::HexResult(result).c_str(),
                esp::DescribeResult(result).c_str());
  }
  session.Disconnect();
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunToken(const Options& options) {
  if (options.positional.empty()) {
    return FailUsage(options,
                     "token requires a subcommand: status|set|clear");
  }
  ppl::IfeoWespState tag_state;
  bool tag_applied = false;
  if (const int rc = MaybeApplyIfeoTagOption(options, tag_state, tag_applied);
      rc != kExitOk) {
    return rc;
  }
  const std::wstring ifeo_target =
      tag_applied ? text::ToUtf16(tag_state.image_name) : std::wstring{};
  const std::string& sub = options.positional[0];
  if (sub == "status") {
    const TrustSnapshot snap = CaptureTrustSnapshot(ifeo_target);
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "token", esp::kOk);
      jw.Key("subcommand").String("status");
      WriteTrustSnapshotJson(jw, snap);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    PrintTrustSnapshot(snap);
    return kExitOk;
  }

  std::string error;
  if (sub == "set") {
    if (options.permission_none) {
      return FailUsage(
          options,
          "token set requires full (2) or restricted (1); use token clear to "
          "remove WESP://Permission");
    }
    unsigned permission = ResolvePermission(options);
    if (options.positional.size() >= 2) {
      const std::optional<unsigned> parsed =
          ParsePermission(options.positional[1]);
      if (!parsed) {
        return FailUsage(
            options,
            std::format("unknown permission: {}", options.positional[1]));
      }
      permission = *parsed;
    }
    if (!ppl::SetWespPermission(permission, error)) {
      return Fail(options, error);
    }
    const TrustSnapshot snap = CaptureTrustSnapshot(ifeo_target);
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "token", esp::kOk);
      jw.Key("subcommand").String("set");
      WriteTrustSnapshotJson(jw, snap);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    PrintTrustSnapshot(snap);
    return kExitOk;
  }
  if (sub == "clear") {
    if (!ppl::DeleteWespPermission(error)) {
      return Fail(options, error);
    }
    const TrustSnapshot snap = CaptureTrustSnapshot(ifeo_target);
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "token", esp::kOk);
      jw.Key("subcommand").String("clear");
      WriteTrustSnapshotJson(jw, snap);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    PrintTrustSnapshot(snap);
    return kExitOk;
  }
  return FailUsage(options, std::format("unknown token subcommand: {}", sub));
}

[[nodiscard]] int RunProvision(const Options& options) {
  const TrustSnapshot snap = CaptureTrustSnapshot();
  const bool ok = snap.is_system && snap.have_attribute && snap.attribute.present;
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(ok, "provision", ok ? esp::kOk : esp::kAccessDenied);
    WriteTrustSnapshotJson(jw, snap);
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
    return ok ? kExitOk : kExitRuntimeError;
  }
  PrintTrustSnapshot(snap);
  return ok ? kExitOk : kExitRuntimeError;
}

[[nodiscard]] int RunIfeoTag(const Options& options) {
  ppl::IfeoWespState state;
  bool applied = false;
  const int rc = MaybeApplyIfeoTagOption(options, state, applied);
  if (rc != kExitOk) {
    return rc;
  }
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(true, "ifeo-tag", esp::kOk);
    jw.Key("image").String(state.image_name);
    jw.Key("present").Bool(state.key_present && state.value_present);
    jw.Key("valid_dword").Bool(state.valid_dword);
    jw.Key("permissions").Uint64(state.permissions);
    jw.Key("describe").String(state.Describe());
    jw.Key("compatibility_note").String(state.CompatibilityNote());
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
    return kExitOk;
  }
  std::printf("ifeo-wesp: %s\n", state.Describe().c_str());
  std::printf("ifeo-note: %s\n", state.CompatibilityNote().c_str());
  return kExitOk;
}

[[nodiscard]] int RunPpl(const Options& options) {
  if (options.positional.empty()) {
    return FailUsage(options, "ppl requires a subcommand: status");
  }
  const std::string& sub = options.positional[0];
  if (sub == "status") {
    const ppl::ProtectionState prot = ppl::QueryCurrentProcess();
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "ppl", esp::kOk);
      jw.Key("level").Uint64(prot.level);
      jw.Key("is_am_ppl").Bool(prot.IsAntimalwarePpl());
      jw.Key("audit").Bool(prot.audit != 0);
      jw.Key("describe").String(prot.Describe());
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    std::printf("ppl: %s\n", prot.Describe().c_str());
    return kExitOk;
  }
  return FailUsage(options, std::format("unknown ppl subcommand: {}", sub));
}

[[nodiscard]] int RunServiceCommand(const Options& options,
                                    const CommandEnvironment& env) {
  if (options.positional.empty()) {
    return FailUsage(
        options,
        "service requires a subcommand: install|uninstall|run|foreground");
  }
  const std::string& sub = options.positional[0];
  const std::wstring service_name = text::ToUtf16(options.service_name);
  const std::wstring pipe_name = text::ToUtf16(options.pipe_name);
  const std::wstring dll_path = text::ToUtf16(options.dll_path);
  const std::wstring log_path =
      options.log_set ? text::ToUtf16(options.log_path) : std::wstring{};
  const std::wstring level_wide = text::ToUtf16(options.level);
  const std::wstring perm_wide = text::ToUtf16(options.permission);
  const unsigned svc_perm =
      (!options.permission.empty() && !options.permission_none)
          ? ParsePermission(options.permission).value_or(0u)
          : 0u;
  const bool svc_provision = !options.no_provision && !options.permission_none;
  std::string error;

  if (sub == "install") {
    const std::wstring executable = process::CurrentImagePath();
    if (executable.empty()) {
      return Fail(options, "could not resolve the executable path");
    }
    if (!ppl::Install(service_name, pipe_name, dll_path, executable,
                      service_name, !svc_provision, error, log_path, level_wide,
                      options.permission_none ? std::wstring_view{}
                                              : std::wstring_view{perm_wide})) {
      return Fail(options, error);
    }
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "service", esp::kOk);
      jw.Key("subcommand").String("install");
      jw.Key("service").String(options.service_name);
      jw.Key("pipe").String(options.pipe_name);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    std::printf("service installed: %s\n", options.service_name.c_str());
    return kExitOk;
  }
  if (sub == "uninstall") {
    if (!ppl::Uninstall(service_name, error)) {
      return Fail(options, error);
    }
    if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "service", esp::kOk);
      jw.Key("subcommand").String("uninstall");
      jw.Key("service").String(options.service_name);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
      return kExitOk;
    }
    std::printf("service removed: %s\n", options.service_name.c_str());
    return kExitOk;
  }
  if (sub == "foreground") {
    // A foreground host listens on the selected pipe. A zero duration
    // keeps the host running until shutdown.
    const std::uint32_t fg_duration =
        options.duration_set ? options.duration_ms : 0u;
    int rc = 0;
    if (env.service_foreground_timed) {
      rc = env.service_foreground_timed(pipe_name, dll_path, svc_provision,
                                        fg_duration);
    } else if (env.service_foreground) {
      rc = env.service_foreground(pipe_name, dll_path, svc_provision);
    } else {
      rc = ppl::RunForeground(pipe_name, dll_path, svc_provision, fg_duration,
                              svc_perm);
    }
    if (rc != 0 && options.json) {
      EmitJsonError("service", esp::kFail,
                    std::format("service foreground failed (error {})", rc));
    } else if (options.json) {
      JsonWriter jw;
      jw.BeginEnvelope(true, "service", esp::kOk);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
    }
    return rc == 0 ? kExitOk : kExitRuntimeError;
  }
  if (sub == "run") {
    const int dispatcher = ppl::RunService(service_name, pipe_name, dll_path,
                                           svc_provision, svc_perm);
    if (dispatcher != 0) {
      const std::string msg =
          std::format("service dispatcher failed (error {})", dispatcher);
      return Fail(options, msg);
    }
    return kExitOk;
  }
  return FailUsage(options, std::format("unknown service subcommand: {}", sub));
}

void PopulateIpcRequestOptions(const Options& src,
                               ipc::IpcRequestOptions& dst) {
  dst.guid = src.guid;
  dst.collection_id = src.collection_id;
  dst.mvi_guid = src.mvi_guid;
  dst.client_name = src.client_name;
  dst.altitude = src.altitude;
  dst.kind = src.kind;
  dst.pid = src.pid;
  dst.tid = src.tid;
  dst.path = src.path;
  dst.file_id = src.file_id;
  dst.volume = src.volume;
  dst.stream = src.stream;
  dst.object_name = src.object_name;
  dst.event_id = src.event_id;
  dst.properties = src.properties;
  dst.supported = src.supported;
  dst.event_filter = src.event_filter;
  dst.pattern = src.pattern;
  dst.pattern_input = src.pattern_input;
  dst.rule_id = src.rule_id;
  dst.remove_rule = src.remove_rule;
  dst.enable_rule = src.enable_rule;
  dst.disable_rule = src.disable_rule;
  dst.state_callback = src.state_callback;
  dst.context_key = src.context_key;
  dst.context_value = src.context_value;
  dst.context_value_type = src.context_value_type;
  dst.context_op = src.context_op;
  dst.context_transform = src.context_transform;
  dst.context_lifetime = src.context_lifetime;
  dst.queue_guid = src.queue_guid;
  dst.collection_add = src.collection_add;
  dst.collection_remove = src.collection_remove;
  dst.duration_ms = src.duration_ms;
  dst.max_notifications = src.max_notifications;
  dst.collection_type = src.collection_type;
  dst.collection_lifetime = src.collection_lifetime;
  dst.collection_string_flags = src.collection_string_flags;
  dst.max_workers = src.max_workers;
  dst.queue_buffers = src.queue_buffers;
  dst.duration_set = src.duration_set;
  dst.max_notifications_set = src.max_notifications_set;
  dst.collection_type_set = src.collection_type_set;
  dst.lifetime_set = src.lifetime_set;
  dst.collection_lifetime_set = src.collection_lifetime_set;
  dst.collection_string_flags_set = src.collection_string_flags_set;
  dst.no_pattern_match = src.no_pattern_match;
  dst.case_sensitive = src.case_sensitive;
  dst.max_workers_set = src.max_workers_set;
  dst.queue_buffers_set = src.queue_buffers_set;
  dst.client_name_set = src.client_name_set;
  dst.pattern_set = src.pattern_set;
  dst.input_set = src.input_set;
  dst.mvi_guid_requested = src.mvi_guid_requested;
  dst.isolated = src.isolated;
  dst.json = src.json;
  dst.iocp = src.iocp;
  dst.enforce_compat = src.enforce_compat;
  dst.add_or_replace = src.add_or_replace;
  dst.replace_all = src.replace_all;
  dst.fresh = src.fresh;
  dst.all = src.all;
  dst.all_client = src.all_client;
  dst.connected = src.connected;
  dst.descriptor = src.descriptor;
  dst.clear_queue = src.clear_queue;
  dst.ignore_case = src.ignore_case;
  dst.from_notify = src.from_notify;
  dst.duplicate = src.duplicate;
  dst.context_set = src.context_set;
  dst.context_enum = src.context_enum;
  dst.context_remove = src.context_remove;
  dst.require_all_properties = src.require_all_properties;
  dst.expect_zero = src.expect_zero;
  dst.allow_zero = src.allow_zero;
  dst.enum_ids = src.enum_ids;
  dst.open_collection = src.open_collection;
}

[[nodiscard]] bool ReadUtf8FileRaw(std::string_view utf8_path,
                                   std::string& out_bytes,
                                   std::string& out_error) {
  out_bytes.clear();
  out_error.clear();
  const std::wstring wide = text::ToUtf16(utf8_path);
  UniqueHandle file(CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                nullptr));
  if (!file) {
    out_error = text::Win32Message("could not open the rule file", GetLastError());
    return false;
  }
  LARGE_INTEGER sz{};
  if (!GetFileSizeEx(file.get(), &sz) || sz.QuadPart < 0 ||
      sz.QuadPart > 64LL * 1024 * 1024) {
    out_error = "rule file size is out of bounds";
    return false;
  }
  out_bytes.resize(static_cast<std::size_t>(sz.QuadPart));
  std::size_t read_total = 0;
  while (read_total < out_bytes.size()) {
    DWORD chunk = 0;
    const DWORD want = static_cast<DWORD>(
        std::min<std::size_t>(out_bytes.size() - read_total, 64 * 1024));
    if (!ReadFile(file.get(), out_bytes.data() + read_total, want, &chunk,
                  nullptr)) {
      out_error = text::Win32Message("could not read the rule file", GetLastError());
      return false;
    }
    if (chunk == 0) {
      break;
    }
    read_total += chunk;
  }
  out_bytes.resize(read_total);
  return true;
}

[[nodiscard]] std::optional<ipc::RequestKind> MapIpcSubcommand(
    std::string_view sub) noexcept {
  if (sub == "ping") return ipc::RequestKind::Ping;
  if (sub == "status") return ipc::RequestKind::Status;
  if (sub == "exports") return ipc::RequestKind::Exports;
  if (sub == "exercise") return ipc::RequestKind::Exercise;
  if (sub == "rules") return ipc::RequestKind::Rules;
  if (sub == "connect") return ipc::RequestKind::Connect;
  if (sub == "persist-rules") return ipc::RequestKind::PersistRules;
  if (sub == "enum-rules") return ipc::RequestKind::EnumRules;
  if (sub == "remove-rules") return ipc::RequestKind::RemoveRules;
  if (sub == "monitor") return ipc::RequestKind::Monitor;
  if (sub == "clients") return ipc::RequestKind::Clients;
  if (sub == "queues") return ipc::RequestKind::Queues;
  if (sub == "open-queue") return ipc::RequestKind::OpenQueue;
  if (sub == "unregister") return ipc::RequestKind::Unregister;
  if (sub == "refs") return ipc::RequestKind::Refs;
  if (sub == "query") return ipc::RequestKind::Query;
  if (sub == "collections") return ipc::RequestKind::Collections;
  if (sub == "context") return ipc::RequestKind::Context;
  if (sub == "capabilities") return ipc::RequestKind::Capabilities;
  if (sub == "trust") return ipc::RequestKind::Trust;
  if (sub == "call-one") return ipc::RequestKind::CallOne;
  if (sub == "match-pattern") return ipc::RequestKind::MatchPattern;
  if (sub == "enable-rule") return ipc::RequestKind::EnableRule;
  if (sub == "disable-rule") return ipc::RequestKind::DisableRule;
  if (sub == "delete-rule") return ipc::RequestKind::DeleteRule;
  return std::nullopt;
}

[[nodiscard]] bool ValidateRuleIdCsv(std::string_view raw, std::string& error) {
  error.clear();
  std::vector<esp::Guid> ids;
  if (ParseRuleIds(raw, ids)) return true;
  error = "expected a list of nonzero rule GUIDs";
  return false;
}

[[nodiscard]] bool ValidateRefsKindAndArgs(const Options& options,
                                           std::string_view raw_kind,
                                           std::string& error) {
  error.clear();
  const std::string kind = text::ToLowerAscii(raw_kind);
  if (kind.empty()) {
    error = "refs requires a kind (process, file, event, ...)";
    return false;
  }
  if (kind == "fileobject" || kind == "registry-key-object" || kind == "ktm") {
    return true;
  }
  if (kind == "process" || kind == "process-token") {
    if (!options.pid.empty() && ResolvePid(options.pid) < 0) {
      error = std::format("invalid --pid: {}", options.pid);
      return false;
    }
    return true;
  }
  if (kind == "thread" || kind == "thread-token") {
    if (!options.tid.empty() && ResolveTid(options.tid) < 0) {
      error = std::format("invalid --tid: {}", options.tid);
      return false;
    }
    return true;
  }
  if (kind == "token") {
    if (!options.pid.empty() && ResolvePid(options.pid) < 0) {
      error = std::format("invalid --pid: {}", options.pid);
      return false;
    }
    if (!options.tid.empty() && ResolveTid(options.tid) < 0) {
      error = std::format("invalid --tid: {}", options.tid);
      return false;
    }
    return true;
  }
  if (kind == "desktop") {
    return true;
  }
  if (kind == "volume") {
    if (options.from_notify) {
      return true;
    }
    esp::Guid vol{};
    if (!ParseGuidOption(options.volume, vol)) {
      error = "refs volume requires --volume <guid>";
      return false;
    }
    return true;
  }
  if (kind == "registry" || kind == "registry-key" || kind == "disk" ||
      kind == "pipe" || kind == "mailslot") {
    if (!options.from_notify && options.path.empty()) {
      error = std::format("refs {} requires --path <path>", kind);
      return false;
    }
    return true;
  }
  if (kind == "file" || kind == "stream" || kind == "filestream") {
    if (options.from_notify) {
      return true;
    }
    if (!options.file_id.empty()) {
      esp::Guid vol{};
      esp::FileIdDescriptorRaw fid{};
      if (!ParseGuidOption(options.volume, vol)) {
        error = std::format("refs {} --file-id requires --volume <guid>", kind);
        return false;
      }
      if (!ParseFileIdHex(options.file_id, fid)) {
        error = std::format("invalid --file-id: {}", options.file_id);
        return false;
      }
      return true;
    }
    if (options.path.empty()) {
      error = std::format("refs {} requires --path <path> or --file-id <hex32> "
                          "--volume <guid>",
                          kind);
      return false;
    }
    return true;
  }
  if (kind == "event") {
    if (options.from_notify) {
      return true;
    }
    std::uint64_t event_id = 0;
    if (!text::ParseUnsigned(options.event_id, event_id) || event_id == 0) {
      error = "refs event requires --event-id <id> (or --from-notify)";
      return false;
    }
    return true;
  }
  error = std::format("unknown refs kind: {}", kind);
  return false;
}

[[nodiscard]] int RunIpc(const Options& options) {
  if (options.positional.empty()) {
    return FailUsage(
        options,
        "ipc requires a subcommand: ping|status|exports|connect|rules|"
        "persist-rules|enum-rules|remove-rules|enable-rule|disable-rule|"
        "delete-rule|monitor|clients|queues|open-queue|unregister|refs|query|"
        "collections|context|capabilities|trust|exercise|call-one|"
        "match-pattern");
  }
  const std::string& sub = options.positional[0];
  const auto mapped = MapIpcSubcommand(sub);
  if (!mapped.has_value()) {
    return FailUsage(options, std::format("unknown ipc subcommand: {}", sub));
  }

  ipc::Request request;
  request.kind = *mapped;
  request.has_options = true;
  PopulateIpcRequestOptions(options, request.options);

  auto maybe_extract_reattach_guid = [&]() -> bool {
    if (request.options.guid.empty() && !options.rules_path.empty()) {
      esp::Guid cid{};
      bool has_cid = false;
      std::string err;
      if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
        (void)FailUsage(options, err);
        return false;
      }
      if (has_cid) {
        request.options.guid = FormatGuidValue(cid);
      }
    }
    return true;
  };

  if (request.kind == ipc::RequestKind::Rules ||
      request.kind == ipc::RequestKind::PersistRules ||
      request.kind == ipc::RequestKind::Monitor) {
    const bool has_rule_id_mut =
        request.kind == ipc::RequestKind::Rules &&
        options.rules_path.empty() && options.positional.size() < 2 &&
        (!options.remove_rule.empty() || !options.enable_rule.empty() ||
         !options.disable_rule.empty());
    if (has_rule_id_mut) {
      if (options.guid.empty()) {
        return FailUsage(options,
                         "rule ID mutation requires --guid <client-guid>");
      }
      const std::string& raw_ids =
          !options.remove_rule.empty()
              ? options.remove_rule
              : (!options.enable_rule.empty() ? options.enable_rule
                                              : options.disable_rule);
      std::string id_err;
      if (!ValidateRuleIdCsv(raw_ids, id_err)) {
        return FailUsage(options, id_err);
      }
    } else {
      // Accept both `--rules <path>` and positional `esptool ipc rules <path>` /
      // `esptool ipc persist-rules <path>`.
      std::string rules_file = options.rules_path;
      if (!options.rules_path.empty() && options.positional.size() >= 2) {
        return FailUsage(
            options, "cannot specify both --rules and a positional rule path");
      }
      if (rules_file.empty() && options.positional.size() >= 2) {
        rules_file = options.positional[1];
      }
      if (rules_file.empty()) {
        return FailUsage(options,
                         std::format("ipc {} requires --rules <path>", sub));
      }
      std::string raw_xml;
      std::string io_err;
      if (!ReadUtf8FileRaw(rules_file, raw_xml, io_err)) {
        return FailUsage(options, std::format("{}: {}", io_err, rules_file));
      }
      if (raw_xml.size() > ipc::kMaxFrameBytes) {
        return FailUsage(options, "rule file exceeds 4 MiB IPC frame limit");
      }
      const auto check = Preflight(model::ParseRuleText(raw_xml), sub, options);
      if (!check.ok) {
        return FailUsage(options,
                         std::format("rule parse error: {}", check.error));
      }
      request.payload = std::move(raw_xml);
    }
  } else if (request.kind == ipc::RequestKind::CallOne) {
    if (options.positional.size() < 2) {
      return FailUsage(options, "ipc call-one requires <name>");
    }
    const std::string& target = options.positional[1];
    if (!options.raw_exit) {
      esp::EspApi catalog_check;
      if (catalog_check.Find(target) == nullptr) {
        return FailUsage(options, std::format("unknown export: {}", target));
      }
    }
    request.options.call_one_target = target;
    request.payload = target;
  } else if (request.kind == ipc::RequestKind::Refs) {
    if (request.options.kind.empty() && options.positional.size() >= 2) {
      request.options.kind = options.positional[1];
    }
    if (request.options.kind.empty()) {
      return FailUsage(options, "ipc refs requires a kind");
    }
    std::string ref_err;
    if (!ValidateRefsKindAndArgs(options, request.options.kind, ref_err)) {
      return FailUsage(options, ref_err);
    }
    if (options.from_notify && !options.rules_path.empty()) {
      std::string raw_xml;
      std::string io_err;
      if (!ReadUtf8FileRaw(options.rules_path, raw_xml, io_err)) {
        return FailUsage(
            options, std::format("{}: {}", io_err, options.rules_path));
      }
      const auto check = Preflight(model::ParseRuleText(raw_xml), sub, options);
      if (!check.ok) {
        return FailUsage(options,
                         std::format("rule parse error: {}", check.error));
      }
      request.payload = std::move(raw_xml);
    }
  } else if (request.kind == ipc::RequestKind::Query) {
    if (options.from_notify && !options.rules_path.empty()) {
      std::string raw_xml;
      std::string io_err;
      if (!ReadUtf8FileRaw(options.rules_path, raw_xml, io_err)) {
        return FailUsage(
            options, std::format("{}: {}", io_err, options.rules_path));
      }
      const auto check = Preflight(model::ParseRuleText(raw_xml), sub, options);
      if (!check.ok) {
        return FailUsage(options,
                         std::format("rule parse error: {}", check.error));
      }
      request.payload = std::move(raw_xml);
    } else if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::MatchPattern) {
    if (!options.pattern_set || !options.input_set) {
      return FailUsage(options,
                       "ipc match-pattern requires --pattern and --input");
    }
  } else if (request.kind == ipc::RequestKind::EnumRules) {
    if (options.descriptor || options.connected) {
      return FailUsage(
          options,
          "ipc enum-rules does not accept --descriptor or --connected");
    }
    if (options.lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 4)) {
      return FailUsage(options, "ipc enum-rules --lifetime must be 1..4");
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::RemoveRules) {
    if (options.lifetime_set && !options.all_client &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 4)) {
      return FailUsage(options, "ipc remove-rules --lifetime must be 1..4");
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::EnableRule ||
             request.kind == ipc::RequestKind::DisableRule ||
             request.kind == ipc::RequestKind::DeleteRule) {
    const std::string& raw_ids =
        request.kind == ipc::RequestKind::EnableRule
            ? (!options.enable_rule.empty() ? options.enable_rule
                                            : options.rule_id)
            : (request.kind == ipc::RequestKind::DisableRule
                   ? (!options.disable_rule.empty() ? options.disable_rule
                                                    : options.rule_id)
                   : (!options.remove_rule.empty() ? options.remove_rule
                                                   : options.rule_id));
    std::string id_err;
    if (!ValidateRuleIdCsv(raw_ids, id_err)) {
      return FailUsage(options, id_err);
    }
  } else if (request.kind == ipc::RequestKind::Queues) {
    if (options.lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options, "ipc queues --lifetime must be 1..3");
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::OpenQueue) {
    if (options.lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options, "ipc open-queue --lifetime must be 1..3");
    }
    if (options.positional.size() >= 2) {
      esp::Guid qid{};
      if (!ParseGuidText(options.positional[1], qid)) {
        return FailUsage(options,
                         "ipc open-queue <queue-guid> is not a valid GUID");
      }
      request.payload = options.positional[1];
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::Collections) {
    if (options.collection_lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options,
                       "ipc collections --collection-lifetime must be 1..3");
    }
    if (options.collection_type_set &&
        (options.collection_type < 1 || options.collection_type > 3)) {
      return FailUsage(options, "ipc collections --type must be 1..3");
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::Context) {
    if (options.from_notify) {
      return FailUsage(options, "ipc context does not accept --from-notify");
    }
    if (!maybe_extract_reattach_guid()) {
      return kExitInvalidArgs;
    }
  } else if (request.kind == ipc::RequestKind::Status ||
             request.kind == ipc::RequestKind::Trust) {
    if (!options.ifeo_tag.empty()) {
      return FailUsage(options,
                       std::format("ipc {} does not accept --ifeo-tag", sub));
    }
  } else if (request.kind == ipc::RequestKind::Unregister) {
    if (!options.all && options.guid.empty()) {
      return FailUsage(options, "ipc unregister requires --guid or --all");
    }
  }

  ipc::PipeClient client;
  DWORD io_timeout_ms = 15000u;
  if (request.kind == ipc::RequestKind::Exercise) {
    io_timeout_ms = 180000u;
  } else if (request.kind == ipc::RequestKind::Monitor ||
             request.kind == ipc::RequestKind::Rules ||
             request.kind == ipc::RequestKind::PersistRules ||
             request.kind == ipc::RequestKind::Query ||
             request.kind == ipc::RequestKind::Refs ||
             request.kind == ipc::RequestKind::Connect) {
    const std::uint64_t scaled =
        std::uint64_t{options.duration_ms} + std::uint64_t{15000u};
    io_timeout_ms = static_cast<DWORD>(
        std::clamp<std::uint64_t>(scaled, 15000u, 3600000u));
  }
  client.SetIoTimeout(io_timeout_ms);

  std::string error;
  if (!client.Connect(text::ToUtf16(options.pipe_name), error)) {
    return Fail(options, error);
  }
  ipc::Response response;
  if (!client.Exchange(request, response, error)) {
    client.Close();
    return Fail(options, error);
  }
  client.Close();

  if (request.kind == ipc::RequestKind::CallOne && options.raw_exit) {
    return static_cast<int>(static_cast<std::uint32_t>(response.status));
  }

  const bool ok = request.kind == ipc::RequestKind::CallOne
                      ? esp::Succeeded(static_cast<esp::EspResult>(response.status))
                      : response.status == 0;
  if (options.json) {
    const std::string_view trimmed = text::Trim(response.payload);
    if (!trimmed.empty() && IsValidJsonObject(trimmed)) {
      std::printf("%.*s\n", static_cast<int>(trimmed.size()), trimmed.data());
    } else {
      JsonWriter jw;
      jw.BeginEnvelope(ok, sub, response.status);
      jw.Key(ok ? "message" : "error").String(response.payload);
      jw.EndEnvelope();
      EmitJsonEnvelope(jw);
    }
    return ok ? kExitOk : kExitRuntimeError;
  }

  if (!ok) {
    std::fprintf(stderr, "ipc %s failed (status 0x%08X): %s\n", sub.c_str(),
                 static_cast<std::uint32_t>(response.status),
                 response.payload.c_str());
  }
  std::printf("status %d\n%s\n", static_cast<int>(response.status),
              response.payload.c_str());
  return ok ? kExitOk : kExitRuntimeError;
}

// Run before trust probing, worker launch, DLL resolution or registration.
[[nodiscard]] int RunOffline(const Options& options) {
  const auto parsed = LoadRuleDocument(options, options.command);
  if (!parsed) return kExitInvalidArgs;
  if (!parsed->ok) return FailUsage(options, parsed->error);
  const auto preview = esp::BuildRulePlan(parsed->document);
  if (!preview.ok) return FailUsage(options, preview.error);
  const auto& client = parsed->document.client;
  const auto identity = !options.guid.empty() ? options.guid :
                        client.hasGuid ? FormatGuidValue(client.guid) :
                        !options.mvi_guid.empty() ? options.mvi_guid :
                        options.mvi_guid_requested ? "generated-mvi" : "generated";
  const auto replacement = options.replace_all ? "replace-on-first-commit" :
                           options.add_or_replace ? "upsert" : "remove-before-install";
  const auto cleanup = options.fresh ? "all-disconnected" : "none";
  if (options.json) {
    JsonWriter jw;
    jw.BeginEnvelope(true, options.command, esp::kOk);
    jw.Key("offline").Bool(true);
    jw.Key("valid").Bool(true);
    if (options.command == "plan") {
      jw.Key("client_id").String(identity);
      jw.Key("cleanup_scope").String(cleanup);
      jw.Key("replacement").String(replacement);
      jw.Key("add_or_replace").Bool(options.add_or_replace);
      jw.Key("clear_queue").Bool(options.clear_queue);
      jw.Key("requested_queue_id").String(options.queue_guid);
      preview.WriteJson(jw);
    }
    jw.EndEnvelope();
    EmitJsonEnvelope(jw);
  } else {
    std::printf("Valid offline. Live authorization and acceptance remain unchecked.\n");
    if (options.command == "plan") {
      std::printf("Client %s\nCleanup %s\nReplacement %s\nClear queue %s\nRequested queue %s\nUpdate %s\n%s\n",
                  identity.c_str(), cleanup, replacement, options.clear_queue ? "yes" : "no",
                  options.queue_guid.empty() ? "unspecified" : options.queue_guid.c_str(),
                  options.add_or_replace ? "upsert" : "add", preview.Describe().c_str());
    }
  }
  return kExitOk;
}

[[nodiscard]] int ValidateUsageBeforeHop(const Options& options) {
  constexpr std::string_view kKnownCommands[] = {
      "exports",       "status",       "connect",      "rules",
      "persist-rules", "enum-rules",   "remove-rules", "enable-rule",
      "disable-rule",  "delete-rule",  "monitor",      "clients",
      "queues",        "open-queue",   "capabilities", "match-pattern",
      "unregister",    "trust",        "query",        "refs",
      "collections",   "context",      "exercise",     "call-one",
      "ppl",           "token",        "provision",    "ifeo-tag",
      "service",       "ipc",           "validate",    "plan",
  };
  if (std::ranges::find(kKnownCommands, options.command) ==
      std::end(kKnownCommands)) {
    if (options.json) {
      return FailUsage(options,
                       std::format("unknown command: {}", options.command));
    }
    std::printf("%s\n", Usage().c_str());
    return kExitInvalidArgs;
  }

  if (!options.guid.empty()) {
    esp::Guid parsed_guid{};
    if (!ParseGuidText(options.guid, parsed_guid) || esp::IsNull(parsed_guid)) {
      return FailUsage(options, "--guid is not a valid GUID");
    }
  }
  if (!options.collection_id.empty()) {
    esp::Guid parsed_col{};
    if (!ParseGuidText(options.collection_id, parsed_col)) {
      return FailUsage(options, "--collection-id is not a valid GUID");
    }
  }
  if (!options.queue_guid.empty()) {
    esp::Guid parsed_queue{};
    if (!ParseGuidText(options.queue_guid, parsed_queue) || esp::IsNull(parsed_queue)) {
      return FailUsage(options, "--queue-guid is not a valid GUID");
    }
  }

  if (!options.state_callback.empty()) {
    std::uint8_t mem = 0;
    std::uint8_t rec = 0;
    if (!ParseStateCallbackSpec(options.state_callback, mem, rec)) {
      return FailUsage(options, std::format("invalid --state-callback spec: {}",
                                            options.state_callback));
    }
  }

  const std::string& cmd = options.command;
  const std::string_view op = cmd == "ipc" && !options.positional.empty()
                                  ? options.positional.front() : cmd;
  const std::size_t first = cmd == "ipc" ? 1u : 0u;
  if (op == "open-queue" && options.positional.size() > first) {
    esp::Guid id{};
    if (options.positional.size() != first + 1 || !options.queue_guid.empty() ||
        !ParseGuidText(options.positional[first], id) || esp::IsNull(id)) {
      return FailUsage(options, "open-queue requires a single nonzero queue GUID when specified");
    }
  }
  const bool installs = op == "rules" || op == "monitor" || op == "persist-rules";
  const bool positional_xml = cmd == "ipc" && installs && options.rules_path.empty();
  if ((installs || op == "remove-rules" || op == "enable-rule" ||
       op == "disable-rule" || op == "delete-rule" || op == "unregister" ||
       op == "plan" || op == "validate") &&
      options.positional.size() > first + (positional_xml ? 1u : 0u)) {
    return FailUsage(options, "unexpected positional argument");
  }
  if (op == "query" || op == "refs") {
    const bool positional_kind = op == "refs" && options.kind.empty() &&
                                 options.positional.size() > first;
    if (options.positional.size() > first + (positional_kind ? 1u : 0u)) {
      return FailUsage(options, "unexpected positional argument");
    }
    std::string error;
    if (!ValidateQuerySelection(
            positional_kind ? options.positional[first] : options.kind, op == "refs",
            options.from_notify, options.duplicate,
            options.context_enum || HasCustomContextCliOptions(options),
            options.properties, options.supported, error)) {
      return FailUsage(options, error);
    }
  }
  if (op == "monitor" && options.expect_zero &&
      (options.duration_ms == 0 || options.max_notifications == 0)) {
    return FailUsage(options, "--expect-zero requires a positive duration and notification limit");
  }
  if (op == "unregister" && options.all && !options.guid.empty()) {
    return FailUsage(options, "select either --guid or --all");
  }
  if (options.require_all_properties && op != "query" && op != "refs") {
    return FailUsage(options, "--require-all-properties requires query or refs");
  }
  if (op == "query" && options.require_all_properties && options.kind.empty() &&
      !options.from_notify) {
    return FailUsage(options, "--require-all-properties requires a property family");
  }
  if (op == "query" && options.from_notify &&
      (options.context_set || options.context_remove || options.context_enum) &&
      (text::EqualsIgnoreCase(options.kind, "event") ||
       text::EqualsIgnoreCase(options.kind, "client"))) {
    return FailUsage(options, "notification context requires an object kind");
  }
  if (op == "query" && options.from_notify && options.rules_path.empty() &&
      (text::EqualsIgnoreCase(options.kind, "event") ||
       text::EqualsIgnoreCase(options.kind, "client"))) {
    return FailUsage(options, "this notification query requires a rule document");
  }
  if (options.from_notify && (options.duplicate || !options.supported.empty())) {
    return FailUsage(options, "--from-notify does not accept --duplicate or --supported");
  }
  if ((op == "context" || op == "query" || op == "refs") &&
      (options.context_enum || options.from_notify) &&
      !options.context_set && !options.context_remove && HasCustomContextCliOptions(options)) {
    return FailUsage(options, "context updates require --context-set or --context-remove");
  }
  if (options.from_notify && (options.context_set || options.context_remove)) {
    CliContextUpdateStorage storage;
    std::string error;
    if (!BuildCliContextUpdate(options, options.context_remove, storage, error)) {
      return FailUsage(options, error);
    }
  }
  if (!options.remove_rule.empty() || !options.enable_rule.empty() ||
      !options.disable_rule.empty() || !options.rule_id.empty()) {
    if (op != "rules" && op != "remove-rules" && op != "enable-rule" &&
        op != "disable-rule" && op != "delete-rule") {
      return FailUsage(options, "rule selectors require a rule mutation command");
    }
    const bool remove = !options.remove_rule.empty();
    const bool enable = !options.enable_rule.empty();
    const bool disable = !options.disable_rule.empty();
    const int selectors = remove + enable + disable + !options.rule_id.empty();
    if (selectors > 1 ||
        options.all_client || options.lifetime_set || options.clear_queue ||
        (remove && op != "rules" && op != "remove-rules" && op != "delete-rule") ||
        (enable && op != "rules" && op != "enable-rule") ||
        (disable && op != "rules" && op != "disable-rule") ||
        (op == "rules" && (!options.rule_id.empty() ||
          !options.rules_path.empty() || (cmd == "ipc" && options.positional.size() > 1)))) {
      return FailUsage(options, "conflicting rule selection");
    }
    std::string error;
    const auto& ids = remove ? options.remove_rule : enable ? options.enable_rule :
                      disable ? options.disable_rule : options.rule_id;
    if (!ValidateRuleIdCsv(ids, error)) return FailUsage(options, error);
  }
  if (cmd == "rules" || cmd == "monitor" || cmd == "persist-rules") {
    if (cmd == "rules" && options.rules_path.empty() &&
        (!options.remove_rule.empty() || !options.enable_rule.empty() ||
         !options.disable_rule.empty())) {
      if (options.guid.empty()) {
        return FailUsage(options,
                         "rule ID mutation requires --guid <client-guid>");
      }
      esp::Guid cid{};
      if (!ParseGuidText(options.guid, cid)) {
        return FailUsage(options, "--guid is not a valid GUID");
      }
      const std::string& raw_ids =
          !options.remove_rule.empty()
              ? options.remove_rule
              : (!options.enable_rule.empty() ? options.enable_rule
                                              : options.disable_rule);
      std::string id_err;
      if (!ValidateRuleIdCsv(raw_ids, id_err)) {
        return FailUsage(options, id_err);
      }
      return kExitOk;
    }
    const auto parsed = LoadRuleDocument(options, cmd);
    if (!parsed) {
      return kExitInvalidArgs;
    }
    if (!parsed->ok) {
      return FailUsage(options,
                       std::format("rule parse error: {}", parsed->error));
    }
    return kExitOk;
  }

  if (cmd == "enable-rule" || cmd == "disable-rule" || cmd == "delete-rule") {
    if (options.guid.empty()) {
      return FailUsage(
          options, std::format("{} requires --guid <client-guid>", cmd));
    }
    esp::Guid cid{};
    if (!ParseGuidText(options.guid, cid)) {
      return FailUsage(options, "--guid is not a valid GUID");
    }
    const std::string& raw_ids =
        cmd == "enable-rule"
            ? (!options.enable_rule.empty() ? options.enable_rule
                                            : options.rule_id)
            : (cmd == "disable-rule"
                   ? (!options.disable_rule.empty() ? options.disable_rule
                                                    : options.rule_id)
                   : (!options.remove_rule.empty() ? options.remove_rule
                                                   : options.rule_id));
    std::string id_err;
    if (!ValidateRuleIdCsv(raw_ids, id_err)) {
      return FailUsage(options, id_err);
    }
    return kExitOk;
  }

  if (cmd == "unregister") {
    if (!options.all) {
      if (options.guid.empty()) {
        return FailUsage(options, "unregister requires --guid or --all");
      }
      esp::Guid cid{};
      if (!ParseGuidText(options.guid, cid)) {
        return FailUsage(options, "unregister --guid is not a valid GUID");
      }
    }
    return kExitOk;
  }

  if (cmd == "call-one" && options.positional.empty()) {
    return FailUsage(options, "call-one requires <name>");
  }
  if (cmd == "match-pattern" && (!options.pattern_set || !options.input_set)) {
    return FailUsage(
        options,
        "match-pattern requires --pattern <wesp_glob> and --input <text>");
  }
  if (cmd == "refs") {
    const std::string kind =
        !options.kind.empty()
            ? options.kind
            : (!options.positional.empty() ? options.positional[0]
                                           : std::string{});
    std::string ref_err;
    if (!ValidateRefsKindAndArgs(options, kind, ref_err)) {
      return FailUsage(options, ref_err);
    }
  }
  if (cmd == "enum-rules" || cmd == "remove-rules") {
    if (cmd == "enum-rules" && (options.descriptor || options.connected)) {
      return FailUsage(
          options, "enum-rules does not accept --descriptor or --connected");
    }
    if (options.lifetime_set && !options.all_client &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 4)) {
      return FailUsage(options, std::format("{} --lifetime must be 1..4", cmd));
    }
    esp::Guid cid{};
    bool has_cid = false;
    std::string err;
    if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
      return FailUsage(options, err);
    }
  }
  if (cmd == "queues") {
    if (options.lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options, "queues --lifetime must be 1..3");
    }
    esp::Guid cid{};
    bool has_cid = false;
    std::string err;
    if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
      return FailUsage(options, err);
    }
  }
  if (cmd == "query" && !options.from_notify) {
    esp::Guid cid{};
    bool has_cid = false;
    std::string err;
    if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
      return FailUsage(options, err);
    }
  }
  if (cmd == "collections") {
    if (options.collection_lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options,
                       "collections --collection-lifetime must be 1..3");
    }
    if (options.collection_type_set &&
        (options.collection_type < 1 || options.collection_type > 3)) {
      return FailUsage(options, "collections --type must be 1..3");
    }
    esp::Guid cid{};
    bool has_cid = false;
    std::string err;
    if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
      return FailUsage(options, err);
    }
  }
  if (cmd == "context" || cmd == "open-queue") {
    if (cmd == "context" && options.from_notify) {
      return FailUsage(options, "context does not accept --from-notify");
    }
    if (cmd == "context" && HasCustomContextCliOptions(options)) {
      CliContextUpdateStorage tmp_storage;
      std::string ctx_err;
      if (!BuildCliContextUpdate(options, options.context_remove, tmp_storage,
                                 ctx_err)) {
        return FailUsage(options, ctx_err);
      }
    }
    if (cmd == "open-queue" && options.lifetime_set &&
        (options.collection_lifetime < 1 || options.collection_lifetime > 3)) {
      return FailUsage(options, "open-queue --lifetime must be 1..3");
    }
    esp::Guid cid{};
    bool has_cid = false;
    std::string err;
    if (!ResolveReattachClientGuid(options, cid, has_cid, err)) {
      return FailUsage(options, err);
    }
  }
  if (cmd == "capabilities" && !options.event_filter.empty()) {
    std::uint64_t num = 0;
    const bool valid_num =
        text::ParseUnsigned(options.event_filter, num) && num > 0 &&
        num <= std::numeric_limits<std::uint32_t>::max() &&
        esp::IsSparseEventType(static_cast<std::uint32_t>(num));
    const auto resolved = esp::ResolveEventTypeByName(options.event_filter);
    if (!valid_num && (!resolved.has_value() || *resolved == 0)) {
      return FailUsage(
          options,
          std::format("unknown --event value: {}", options.event_filter));
    }
  }
  if (cmd == "token") {
    if (options.positional.empty()) {
      return FailUsage(options,
                       "token requires a subcommand: status|set|clear");
    }
    const std::string& sub = options.positional[0];
    if (sub != "status" && sub != "set" && sub != "clear") {
      return FailUsage(options, std::format("unknown token subcommand: {}", sub));
    }
    if (sub == "set") {
      if (options.permission_none) {
        return FailUsage(options,
                         "token set requires full (2) or restricted (1)");
      }
      if (options.positional.size() >= 2 &&
          !ParsePermission(options.positional[1]).has_value()) {
        return FailUsage(
            options,
            std::format("unknown permission: {}", options.positional[1]));
      }
    }
  }
  if (cmd == "ppl") {
    if (options.positional.empty()) {
      return FailUsage(options, "ppl requires a subcommand: status");
    }
    if (options.positional[0] != "status") {
      return FailUsage(
          options,
          std::format("unknown ppl subcommand: {}", options.positional[0]));
    }
  }
  if (cmd == "service") {
    if (options.positional.empty()) {
      return FailUsage(
          options,
          "service requires a subcommand: install|uninstall|run|foreground");
    }
    const std::string& sub = options.positional[0];
    if (sub != "install" && sub != "uninstall" && sub != "run" &&
        sub != "foreground") {
      return FailUsage(options,
                       std::format("unknown service subcommand: {}", sub));
    }
  }
  return kExitOk;
}

[[nodiscard]] int EnsureWorkerOrTcb(const Options& options,
                                    const TrustPlan& plan,
                                    const CommandEnvironment& env) {
  if (CommandNeedsWorker(options)) {
    return PrepareThisProcess(options, plan, env);
  }
  if (CommandNeedsSystemContext(options)) {
    return RequireTcbOrFail(options, env);
  }
  return kExitOk;
}

[[nodiscard]] std::optional<int> DispatchLocal(const Options& options,
                                const CommandEnvironment& env) {
  const std::string& command = options.command;
  if (command == "ppl") {
    return RunPpl(options);
  }
  if (command == "service") {
    return RunServiceCommand(options, env);
  }
  if (command == "ipc") {
    return RunIpc(options);
  }
  if (command == "token") {
    return RunToken(options);
  }
  if (command == "provision") {
    return RunProvision(options);
  }
  if (command == "ifeo-tag") {
    return RunIfeoTag(options);
  }
  return std::nullopt;
}

[[nodiscard]] int DispatchEsp(const Options& options,
                              const ProvisioningContext& ctx,
                              const TrustPlan& plan,
                              const CommandEnvironment& env) {
  const std::wstring explicit_path = options.dll_path.empty()
                                         ? std::wstring()
                                         : text::ToUtf16(options.dll_path);
  std::unique_ptr<esp::EspApi> api_holder;
  if (env.esp_api_factory) {
    api_holder = env.esp_api_factory(explicit_path);
    if (!api_holder ||
        (!api_holder->IsLoaded() && api_holder->ResolvedCount() == 0)) {
      const std::string message =
          (api_holder && !api_holder->LastErrorMessage().empty())
              ? api_holder->LastErrorMessage()
              : "could not load espclient.dll";
      Log::Error(message);
      std::fprintf(stderr, "%s\n", message.c_str());
      if (options.json) {
        EmitJsonError(options.command, esp::kModNotFound, message);
      }
      return kExitInvalidArgs;
    }
  } else {
    api_holder = std::make_unique<esp::EspApi>();
    if (!api_holder->Load(explicit_path)) {
      const std::string message = api_holder->LastErrorMessage();
      Log::Error(message);
      std::fprintf(stderr, "%s\n", message.c_str());
      if (options.json) {
        EmitJsonError(options.command, esp::kModNotFound, message);
      }
      return kExitInvalidArgs;
    }
  }
  const esp::EspApi& api = *api_holder;

  const std::string& command = options.command;
  if (command == "exports") {
    return RunExports(api, options);
  }
  if (command == "status") {
    return RunStatus(api, options);
  }
  if (command == "connect") {
    return RunConnect(api, options);
  }
  if (command == "rules") {
    return RunRules(api, options, ctx, plan);
  }
  if (command == "monitor") {
    return RunMonitor(api, options, ctx, plan);
  }
  if (command == "clients") {
    return RunClients(api, options);
  }
  if (command == "queues") {
    return RunQueues(api, options);
  }
  if (command == "capabilities") {
    return RunCapabilities(api, options);
  }
  if (command == "match-pattern") {
    return RunMatchPattern(api, options);
  }
  if (command == "unregister") {
    return RunUnregister(api, options);
  }
  if (command == "enum-rules") {
    return RunEnumRules(api, options);
  }
  if (command == "remove-rules") {
    return RunRemoveRules(api, options);
  }
  if (command == "enable-rule") {
    const std::string target =
        !options.enable_rule.empty() ? options.enable_rule : options.rule_id;
    return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeEnable, target,
                             "enable-rule");
  }
  if (command == "disable-rule") {
    const std::string target =
        !options.disable_rule.empty() ? options.disable_rule : options.rule_id;
    return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeDisable, target,
                             "disable-rule");
  }
  if (command == "delete-rule") {
    const std::string target =
        !options.remove_rule.empty() ? options.remove_rule : options.rule_id;
    return RunRuleIdMutation(api, options, esp::kRuleUpdateTypeRemove, target,
                             "delete-rule");
  }
  if (command == "persist-rules") {
    return RunPersistRules(api, options, ctx, plan);
  }
  if (command == "open-queue") {
    return RunOpenQueue(api, options);
  }
  if (command == "trust") {
    return RunTrust(api, options);
  }
  if (command == "query") {
    return RunQuery(api, options, ctx, plan);
  }
  if (command == "refs") {
    return RunRefs(api, options, ctx, plan);
  }
  if (command == "collections") {
    return RunCollections(api, options);
  }
  if (command == "context") {
    return RunContext(api, options);
  }
  if (command == "exercise") {
    return RunExercise(api, options);
  }
  if (command == "call-one") {
    return RunCallOne(api, options);
  }
  std::printf("%s\n", Usage().c_str());
  return kExitInvalidArgs;
}

}  // namespace

// Split drops empty fields. Reject them before interpreting a selection.
static bool HasEmptyField(std::string_view raw) {
  for (;;) {
    const auto end = raw.find(',');
    if (text::Trim(raw.substr(0, end)).empty()) return true;
    if (end == std::string_view::npos) return false;
    raw.remove_prefix(end + 1);
  }
}

bool ParseRuleIds(std::string_view raw, std::vector<esp::Guid>& out) {
  out.clear();
  if (HasEmptyField(raw)) return false;
  for (const auto& token : text::Split(raw, ',')) {
    esp::Guid id{};
    if (!ParseGuidText(text::Trim(token), id) || esp::IsNull(id)) {
      out.clear();
      return false;
    }
    out.push_back(id);
  }
  return !out.empty();
}

[[nodiscard]] bool ParsePropertyIds(std::string_view kind,
                                    std::string_view text,
                                    std::vector<unsigned>& out) {
  out.clear();
  if (text.empty()) {
    return true;
  }
  if (HasEmptyField(text)) return false;
  const std::optional<std::int32_t> ctor =
      esp::ResolveFilterConstructorByName(kind);
  for (const std::string& part : text::Split(std::string(text), ',')) {
    const std::string_view trimmed = text::Trim(part);
    if (trimmed.empty()) {
      return false;
    }
    if (trimmed.size() > 8 &&
        esp::EqualsAsciiCaseInsensitive(trimmed.substr(0, 8), "context:")) {
      std::uint64_t ctx_key = 0;
      if (!text::ParseUnsigned(trimmed.substr(8), ctx_key) ||
          ctx_key > esp::kContextKeyMaxId) {
        return false;
      }
      out.push_back(esp::MakeContextKeyPropertyId(
          static_cast<std::uint32_t>(ctx_key)));
      continue;
    }
    std::uint64_t parsed = 0;
    if (text::ParseUnsigned(trimmed, parsed)) {
      if (parsed == 0 || parsed > std::numeric_limits<unsigned>::max()) {
        return false;
      }
      out.push_back(static_cast<unsigned>(parsed));
      continue;
    }
    if (ctor.has_value()) {
      if (const auto prop_id = esp::ResolvePropertyByName(*ctor, trimmed)) {
        out.push_back(*prop_id);
        continue;
      }
    }
    return false;
  }
  return true;
}

[[nodiscard]] bool ParseSupportedProbeIds(std::string_view kind,
                                          std::string_view text,
                                          std::vector<unsigned>& out) {
  out.clear();
  if (text.empty()) {
    return true;
  }
  const std::string_view trimmed_all = text::Trim(text);
  if (text::EqualsIgnoreCase(trimmed_all, "all")) {
    if (const auto ctor = esp::ResolveFilterConstructorByName(kind)) {
      for (const esp::PropertySchemaEntry& entry : esp::kPropertySchemas) {
        if (entry.ctor == *ctor && entry.property_id != 0) {
          out.push_back(entry.property_id);
        }
      }
    }
    return !out.empty();
  }
  // Context keys identify dynamic values, not entries in the SDK support table.
  return ParsePropertyIds(kind, text, out) && !out.empty() &&
         std::ranges::all_of(out, [](unsigned id) {
           return id > 0 && id <= esp::kContextKeyMaxId;
         });
}

bool ValidateQuerySelection(
    std::string_view kind, bool refs, bool from_notify, bool duplicate,
    bool context, std::string_view properties, std::string_view supported,
    std::string& error) {
  const auto reject = [&](const char* message) {
    error = message;
    return false;
  };
  error.clear();
  const auto lower = text::ToLowerAscii(kind);
  auto family = esp::CanonicalQueryKind(lower);
  if (refs && family.empty()) return reject("refs requires a kind");
  if (from_notify && (duplicate || !supported.empty())) {
    return reject("--from-notify does not accept --duplicate or --supported");
  }
  if (from_notify && (family.empty() || (refs && family == "event"))) {
    // An unqualified property list selects the process slot.
    family = "process";
  }
  if (family.empty()) {
    if (duplicate || context || !properties.empty() || !supported.empty()) {
      return reject("query options require a property family");
    }
    return true;
  }
  if (!esp::QueryExportForKind(family) && !esp::SupportExportForKind(family)) {
    return reject("unknown query kind");
  }
  const bool object = from_notify ? family != "client" && family != "event"
                                  : esp::KindHasReferenceCreate(lower) ||
                                        (refs && family == "event");
  if (!object && (context || duplicate)) {
    return reject("context and duplication require an object reference");
  }
  std::vector<unsigned> ids;
  if (!properties.empty() && (!ParsePropertyIds(family, properties, ids) || ids.empty())) {
    return reject("invalid --properties");
  }
  if (!ParseSupportedProbeIds(family, supported, ids)) return reject("invalid --supported");
  return true;
}

ProvisioningContext QueryProvisioningContext() {
  return ProbeCurrentTrustContext();
}

int DispatchCommand(const Options& options, const CommandEnvironment& env) {
  if (options.help || options.command.empty()) {
    if (options.json) {
      if (options.help) {
        JsonWriter jw;
        jw.BeginEnvelope(true, "help", esp::kOk);
        jw.Key("usage").String(Usage());
        jw.EndEnvelope();
        EmitJsonEnvelope(jw);
      } else {
        EmitJsonError("", esp::kInvalidArg, "no command specified", Usage());
      }
    } else {
      std::printf("%s\n", Usage().c_str());
    }
    return options.help ? kExitOk : kExitInvalidArgs;
  }
  if (!options.level.empty()) {
    LogLevel parsed_level = LogLevel::Info;
    if (!ParseLevel(options.level, parsed_level)) {
      return FailUsage(options,
                       std::format("invalid value for --level: {}",
                                   options.level));
    }
  }
  if (options.log_set && options.log_path.empty()) {
    return FailUsage(options, "could not open the log file: ");
  }

  if (const int usage_rc = ValidateUsageBeforeHop(options);
      usage_rc != kExitOk) {
    return usage_rc;
  }

  if (options.command == "validate" || options.command == "plan") {
    return RunOffline(options);
  }
  Options effective_options = options;

  const ProvisioningContext ctx = env.provisioning_probe
                                      ? env.provisioning_probe()
                                      : QueryProvisioningContext();
  if (!ctx.probe_ok && CommandNeedsWorker(options)) {
    return Fail(options, std::format("trust probe failed: {}", ctx.error));
  }

  TrustPlan plan;
  std::string plan_error;
  if (!EvaluateTrustPlan(effective_options, ctx, plan, plan_error)) {
    return FailUsage(options, plan_error);
  }
  std::optional<esp::Guid> xml_client_guid;
  if (!effective_options.rules_path.empty()) {
    const model::ParseOutcome xml_probe =
        model::ParseRuleFile(effective_options.rules_path);
    if (xml_probe.ok && xml_probe.document.client.hasGuid) {
      xml_client_guid = xml_probe.document.client.guid;
    }
  }
  if (!ValidateRetailMviGate(
          effective_options, ctx, plan, plan_error,
          xml_client_guid ? &(*xml_client_guid) : nullptr)) {
    return FailUsage(options, plan_error);
  }

  const bool record_explicit_provision =
      options.command == "service" && !options.positional.empty() &&
      options.positional[0] == "install";
  const bool is_service_runtime =
      options.command == "service" && !options.positional.empty() &&
      (options.positional[0] == "foreground" || options.positional[0] == "run");
  if (plan.auto_no_provision_applied && !record_explicit_provision) {
    effective_options.no_provision = true;
    if ((CommandNeedsWorker(effective_options) || is_service_runtime) &&
        Log::WouldLog(LogLevel::Info)) {
      Log::Info(
          "auto-provision: test-signing active on non-PPL process; "
          "automatic --no-provision selected");
    }
  }
  if (plan.clean_needed) {
    effective_options.clear_attribute = true;
  }

  if (effective_options.command == "persist-rules" &&
      !effective_options.rules_path.empty() &&
      !HasEffectiveTier0Capability(effective_options, ctx, plan)) {
    return Fail(
        options,
        "persist-rules requires effective Tier 0 full permission; Tier 1 / "
        "--permission monitoring cannot install persisted rules",
        esp::kAccessDenied);
  }

  if (plan.child_required && !effective_options.worker) {
    return HopToWorker(effective_options, plan, env);
  }

  const int prepared = EnsureWorkerOrTcb(effective_options, plan, env);
  if (prepared != kExitOk) {
    return prepared;
  }
  if (const auto local = DispatchLocal(effective_options, env)) {
    return *local;
  }
  return DispatchEsp(effective_options, ctx, plan, env);
}

int Dispatch(const Options& options) {
  return DispatchCommand(options, CommandEnvironment{});
}

}  // namespace esptool::cli
