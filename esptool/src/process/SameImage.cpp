// CreateProcessW of this image, deduplicated PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
// and pre-`--` Win32 worker flag splicing.

#include "process/SameImage.h"

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <Windows.h>
#include <processthreadsapi.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <string_view>
#include <vector>

#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"
#include "util/UniqueWin.h"

namespace esptool::process {
namespace {

constexpr wchar_t kWorkerFlag[] = L"--worker";
constexpr wchar_t kWorkerStageFlag[] = L"--worker-stage";
constexpr wchar_t kWorkerStageEqPrefix[] = L"--worker-stage=";
constexpr wchar_t kNoElevateFlag[] = L"--no-elevate";
constexpr wchar_t kForceHopFlag[] = L"--force-hop";
constexpr wchar_t kDoubleDash[] = L"--";
constexpr DWORD kTerminateDrainMs = 5000;

[[nodiscard]] bool FlagTakesSeparateValue(std::wstring_view tok) noexcept {
  constexpr std::wstring_view kValueFlags[] = {
      L"--dll",
      L"--rules",
      L"--log",
      L"--pipe",
      L"--service",
      L"--level",
      L"--permission",
      L"--guid",
      L"--collection-id",
      L"--kind",
      L"--pid",
      L"--tid",
      L"--path",
      L"--file-id",
      L"--volume",
      L"--stream",
      L"--name",
      L"--event-id",
      L"--properties",
      L"--supported",
      L"--client-name",
      L"--altitude",
      L"--ifeo-tag",
      L"--state-callback",
      L"--event",
      L"--pattern",
      L"--input",
      L"--rule-id",
      L"--remove-rule",
      L"--enable-rule",
      L"--disable-rule",
      L"--context-key",
      L"--context-value",
      L"--context-value-type",
      L"--context-op",
      L"--context-transform",
      L"--context-lifetime",
      L"--queue-guid",
      L"--collection-add",
      L"--collection-remove",
      L"--duration",
      L"--max",
      L"--type",
      L"--lifetime",
      L"--collection-lifetime",
      L"--collection-string-flags",
      L"--max-workers",
      L"--queue-buffers",
  };
  for (const std::wstring_view f : kValueFlags) {
    if (tok == f) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] bool LooksLikeGuidToken(std::wstring_view tok) {
  if (tok.empty() || tok[0] == L'-') {
    return false;
  }
  std::array<std::uint8_t, text::kGuidOctets> bytes{};
  return text::ParseGuid(text::ToUtf8(tok), bytes);
}

[[nodiscard]] constexpr bool IsCmdSpace(wchar_t ch) noexcept {
  return ch == L' ' || ch == L'\t';
}

[[nodiscard]] bool UsableStdHandle(HANDLE handle) noexcept {
  return handle != nullptr && handle != INVALID_HANDLE_VALUE;
}

[[nodiscard]] std::wstring BuildCommandLine(
    const std::wstring& image, std::span<const std::wstring> arguments) {
  std::wstring command_line = QuoteCommandArgument(image);
  for (const std::wstring& argument : arguments) {
    command_line.push_back(L' ');
    command_line.append(QuoteCommandArgument(argument));
  }
  return command_line;
}

[[nodiscard]] UniqueLaunchAttributeList MakeHandleList(
    std::span<HANDLE> handles, std::vector<std::byte>& buffer,
    std::string& error) {
  SIZE_T bytes = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
  if (bytes == 0) {
    error = text::Win32Message(
        "InitializeProcThreadAttributeList size probe failed", GetLastError());
    return {};
  }
  buffer.assign(bytes, std::byte{});
  auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
  if (!InitializeProcThreadAttributeList(list, 1, 0, &bytes)) {
    error = text::Win32Message("InitializeProcThreadAttributeList failed",
                               GetLastError());
    buffer.clear();
    return {};
  }
  UniqueLaunchAttributeList owned(list);
  if (!UpdateProcThreadAttribute(
          owned.get(), 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(),
          handles.size() * sizeof(HANDLE), nullptr, nullptr)) {
    error = text::Win32Message("UpdateProcThreadAttribute(HANDLE_LIST) failed",
                               GetLastError());
    return {};
  }
  return owned;
}

void SpliceFlagsIntoPreDashList(std::vector<std::wstring>& pre_dash,
                                std::wstring_view worker_stage,
                                std::span<const std::wstring> extra_flags) {
  const std::wstring effective_stage =
      worker_stage.empty() ? std::wstring(L"worker")
                           : std::wstring(worker_stage);
  pre_dash.emplace_back(kWorkerStageFlag);
  pre_dash.push_back(effective_stage);
  pre_dash.emplace_back(kNoElevateFlag);

  for (const std::wstring& flag : extra_flags) {
    if (flag.empty()) {
      continue;
    }
    if (std::find(pre_dash.begin(), pre_dash.end(), flag) == pre_dash.end()) {
      pre_dash.push_back(flag);
    }
  }
}

}  // namespace

std::wstring QuoteCommandArgument(std::wstring_view argument) {
  const bool needs_quotes =
      argument.empty() ||
      argument.find_first_of(L" \t\n\v\"") != std::wstring_view::npos;
  if (!needs_quotes) {
    return std::wstring(argument);
  }

  std::wstring quoted;
  quoted.push_back(L'"');
  std::size_t backslashes = 0;
  for (const wchar_t ch : argument) {
    if (ch == L'\\') {
      ++backslashes;
      continue;
    }
    if (ch == L'"') {
      quoted.append(backslashes * 2 + 1, L'\\');
      quoted.push_back(L'"');
      backslashes = 0;
      continue;
    }
    quoted.append(backslashes, L'\\');
    quoted.push_back(ch);
    backslashes = 0;
  }
  quoted.append(backslashes * 2, L'\\');
  quoted.push_back(L'"');
  return quoted;
}

std::vector<ParsedCommandToken> TokenizeWin32CommandLine(
    std::wstring_view command_line) {
  std::vector<ParsedCommandToken> tokens;
  std::size_t pos = 0;
  const std::size_t len = command_line.size();

  while (pos < len && IsCmdSpace(command_line[pos])) {
    ++pos;
  }
  if (pos >= len) {
    return tokens;
  }

  // Parse argv[0] per CommandLineToArgvW rules.
  {
    ParsedCommandToken exe_token;
    if (command_line[pos] == L'"') {
      exe_token.was_quoted = true;
      ++pos;
      while (pos < len && command_line[pos] != L'"') {
        exe_token.value.push_back(command_line[pos++]);
      }
      if (pos < len && command_line[pos] == L'"') {
        ++pos;
      }
    } else {
      while (pos < len && !IsCmdSpace(command_line[pos])) {
        exe_token.value.push_back(command_line[pos++]);
      }
    }
    tokens.push_back(std::move(exe_token));
  }

  // Parse argv[1..] with standard 2n / 2n+1 backslash-before-quote rules.
  for (;;) {
    while (pos < len && IsCmdSpace(command_line[pos])) {
      ++pos;
    }
    if (pos >= len) {
      break;
    }

    ParsedCommandToken current;
    bool in_quotes = false;
    std::size_t backslashes = 0;

    while (pos < len) {
      const wchar_t ch = command_line[pos];
      if (ch == L'\\') {
        ++backslashes;
        ++pos;
        continue;
      }
      if (ch == L'"') {
        current.value.append(backslashes / 2, L'\\');
        if ((backslashes % 2) == 0) {
          current.was_quoted = true;
          if (in_quotes && (pos + 1 < len) && command_line[pos + 1] == L'"') {
            current.value.push_back(L'"');
            pos += 2;
          } else {
            in_quotes = !in_quotes;
            ++pos;
          }
        } else {
          current.value.push_back(L'"');
          ++pos;
        }
        backslashes = 0;
        continue;
      }

      current.value.append(backslashes, L'\\');
      backslashes = 0;
      if (!in_quotes && IsCmdSpace(ch)) {
        break;
      }
      current.value.push_back(ch);
      ++pos;
    }

    current.value.append(backslashes, L'\\');
    tokens.push_back(std::move(current));
  }

  return tokens;
}

std::wstring SpliceWorkerCommandLine(
    std::wstring_view command_line, std::wstring_view worker_stage,
    std::span<const std::wstring> extra_flags) {
  const std::vector<ParsedCommandToken> parsed =
      TokenizeWin32CommandLine(command_line);
  if (parsed.empty()) {
    return {};
  }

  std::vector<std::wstring> pre_dash;
  std::vector<ParsedCommandToken> post_dash;
  bool seen_double_dash = false;

  for (std::size_t i = 1; i < parsed.size(); ++i) {
    const ParsedCommandToken& tok = parsed[i];
    if (seen_double_dash) {
      post_dash.push_back(tok);
      continue;
    }
    if (!tok.was_quoted && tok.value == kDoubleDash) {
      seen_double_dash = true;
      continue;
    }
    if (tok.value == kWorkerFlag || tok.value == kNoElevateFlag ||
        tok.value == kForceHopFlag ||
        std::wstring_view(tok.value).starts_with(kWorkerStageEqPrefix)) {
      continue;
    }
    if (tok.value == kWorkerStageFlag) {
      if (i + 1 < parsed.size() &&
          !(!parsed[i + 1].was_quoted && parsed[i + 1].value == kDoubleDash)) {
        ++i;
      }
      continue;
    }
    if (FlagTakesSeparateValue(tok.value)) {
      pre_dash.push_back(tok.value);
      if (i + 1 < parsed.size()) {
        pre_dash.push_back(parsed[++i].value);
      }
      continue;
    }
    if (tok.value == L"--mvi-guid") {
      pre_dash.push_back(tok.value);
      if (i + 1 < parsed.size() && LooksLikeGuidToken(parsed[i + 1].value)) {
        pre_dash.push_back(parsed[++i].value);
      }
      continue;
    }
    pre_dash.push_back(tok.value);
  }

  SpliceFlagsIntoPreDashList(pre_dash, worker_stage, extra_flags);

  std::wstring rebuilt = QuoteCommandArgument(parsed[0].value);
  for (const std::wstring& arg : pre_dash) {
    rebuilt.push_back(L' ');
    rebuilt.append(QuoteCommandArgument(arg));
  }
  if (seen_double_dash) {
    rebuilt.append(L" --");
    for (const ParsedCommandToken& arg : post_dash) {
      rebuilt.push_back(L' ');
      if (arg.was_quoted && arg.value == kDoubleDash) {
        rebuilt.append(L"\"--\"");
      } else {
        rebuilt.append(QuoteCommandArgument(arg.value));
      }
    }
  }
  return rebuilt;
}

std::vector<std::wstring> BuildWorkerArguments(
    const cli::Options& options, std::wstring_view worker_stage) {
  std::vector<std::wstring> pre_dash;
  std::vector<std::wstring> post_dash;
  bool seen_double_dash = false;

  for (std::size_t i = 0; i < options.tokens.size(); ++i) {
    const std::wstring& tok = options.tokens[i];
    if (seen_double_dash) {
      post_dash.push_back(tok);
      continue;
    }
    if (tok == kDoubleDash) {
      seen_double_dash = true;
      continue;
    }
    if (tok == kWorkerFlag || tok == kNoElevateFlag || tok == kForceHopFlag ||
        tok.starts_with(L"--force-hop=") || tok.starts_with(L"--no-elevate=") ||
        std::wstring_view(tok).starts_with(kWorkerStageEqPrefix)) {
      continue;
    }
    if (tok == kWorkerStageFlag) {
      if (i + 1 < options.tokens.size() && options.tokens[i + 1] != kDoubleDash) {
        ++i;
      }
      continue;
    }
    if (FlagTakesSeparateValue(tok)) {
      pre_dash.push_back(tok);
      if (i + 1 < options.tokens.size()) {
        pre_dash.push_back(options.tokens[++i]);
      }
      continue;
    }
    if (tok == L"--mvi-guid") {
      pre_dash.push_back(tok);
      if (i + 1 < options.tokens.size() &&
          LooksLikeGuidToken(options.tokens[i + 1])) {
        pre_dash.push_back(options.tokens[++i]);
      }
      continue;
    }
    pre_dash.push_back(tok);
  }

  std::vector<std::wstring> extra;
  if (options.no_provision) {
    extra.emplace_back(L"--no-provision");
  }
  if (options.clear_attribute) {
    extra.emplace_back(L"--clear-attribute");
  }
  if (options.no_auto_provision) {
    extra.emplace_back(L"--no-auto-provision");
  }
  if (options.force_provision) {
    extra.emplace_back(L"--force-provision");
  }

  SpliceFlagsIntoPreDashList(pre_dash, worker_stage, extra);

  if (seen_double_dash) {
    pre_dash.emplace_back(kDoubleDash);
    pre_dash.insert(pre_dash.end(), post_dash.begin(), post_dash.end());
  }
  return pre_dash;
}

bool CollectUniqueStdHandles(std::span<const HANDLE> candidates,
                             bool mark_inheritable,
                             std::vector<HANDLE>& out_handles,
                             std::string& error) {
  error.clear();
  out_handles.clear();
  out_handles.reserve(candidates.size());

  for (const HANDLE handle : candidates) {
    if (!UsableStdHandle(handle)) {
      continue;
    }
    DWORD flags = 0;
    if (!GetHandleInformation(handle, &flags)) {
      // Skip non-kernel / invalid pseudo-handles rather than aborting valid
      // sibling handles; if none remain valid, PROC_THREAD_ATTRIBUTE_HANDLE_LIST
      // is cleanly omitted.
      continue;
    }
    if (std::find(out_handles.begin(), out_handles.end(), handle) !=
        out_handles.end()) {
      continue;
    }
    if (mark_inheritable && (flags & HANDLE_FLAG_INHERIT) == 0) {
      if (!SetHandleInformation(handle, HANDLE_FLAG_INHERIT,
                                HANDLE_FLAG_INHERIT)) {
        error = text::Win32Message(
            "SetHandleInformation(HANDLE_FLAG_INHERIT) failed", GetLastError());
        return false;
      }
    }
    out_handles.push_back(handle);
  }
  return true;
}

std::wstring CurrentImagePath() {
  std::wstring buffer(MAX_PATH, L'\0');
  for (;;) {
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(),
                                            static_cast<DWORD>(buffer.size()));
    if (length == 0) {
      return {};
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      buffer.resize(length);
      return buffer;
    }
    buffer.resize(buffer.size() * 2);
  }
}

LaunchOutcome RunSameImage(std::span<const std::wstring> arguments,
                           const LaunchOptions& options) {
  LaunchOutcome outcome;
  const std::wstring image = CurrentImagePath();
  if (image.empty()) {
    outcome.error = "could not resolve the current executable path";
    return outcome;
  }

  std::wstring command_line = BuildCommandLine(image, arguments);

  STARTUPINFOEXW startup_ex{};
  startup_ex.StartupInfo.cb = sizeof(startup_ex.StartupInfo);
  std::vector<std::byte> attribute_buffer;
  UniqueLaunchAttributeList attribute_list;
  DWORD creation_flags = options.hidden ? CREATE_NO_WINDOW : 0;
  BOOL inherit_handles = FALSE;

  // The isolated exercise has one private output pipe. A child that exits
  // during setup never writes an API result. Never inherit unrelated handles.
  UniqueHandle result_read;
  UniqueHandle result_write;
  if (options.capture_result) {
    HANDLE reader{}, writer{};
    if (!CreatePipe(&reader, &writer, nullptr, 0)) {
      outcome.error = text::Win32Message("CreatePipe failed", GetLastError());
      return outcome;
    }
    result_read.reset(reader);
    result_write.reset(writer);
  }
  const HANDLE std_input = options.capture_result ? nullptr : GetStdHandle(STD_INPUT_HANDLE);
  const HANDLE std_output = options.capture_result ? result_write.get() : GetStdHandle(STD_OUTPUT_HANDLE);
  const HANDLE std_error = options.capture_result ? nullptr : GetStdHandle(STD_ERROR_HANDLE);
  std::vector<HANDLE> inherited_handles;
  if (options.inherit_stdio || options.capture_result) {
    const std::array<HANDLE, 3> candidates{std_input, std_output, std_error};
    if (!CollectUniqueStdHandles(candidates, true, inherited_handles,
                                 outcome.error)) {
      return outcome;
    }
    if ((options.require_stdout || options.capture_result) &&
        std::ranges::find(inherited_handles, std_output) == inherited_handles.end()) {
      outcome.error = "required worker output channel unavailable";
      return outcome;
    }
    if (!inherited_handles.empty()) {
      attribute_list = MakeHandleList(
          std::span<HANDLE>(inherited_handles.data(), inherited_handles.size()),
          attribute_buffer, outcome.error);
      if (!attribute_list) {
        return outcome;
      }
      const auto valid_or_null = [&](HANDLE h) noexcept -> HANDLE {
        return std::find(inherited_handles.begin(), inherited_handles.end(),
                         h) != inherited_handles.end()
                   ? h
                   : nullptr;
      };
      startup_ex.StartupInfo.cb = sizeof(startup_ex);
      startup_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
      startup_ex.StartupInfo.hStdInput = valid_or_null(std_input);
      startup_ex.StartupInfo.hStdOutput = valid_or_null(std_output);
      startup_ex.StartupInfo.hStdError = valid_or_null(std_error);
      startup_ex.lpAttributeList = attribute_list.get();
      creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
      inherit_handles = TRUE;
    }
  }

  PROCESS_INFORMATION information{};
  const BOOL created = CreateProcessW(
      image.c_str(), command_line.data(), nullptr, nullptr, inherit_handles,
      creation_flags, nullptr, nullptr, &startup_ex.StartupInfo, &information);
  if (!created) {
    outcome.error = text::Win32Message("CreateProcessW failed", GetLastError());
    return outcome;
  }

  outcome.spawned = true;
  result_write.reset();
  UniqueHandle process(information.hProcess);
  UniqueHandle thread(information.hThread);
  information.hProcess = nullptr;
  information.hThread = nullptr;

  const DWORD waited = WaitForSingleObject(process.get(), options.wait_ms);
  if (waited == WAIT_TIMEOUT) {
    outcome.timed_out = true;
    if (options.terminate_on_timeout) {
      TerminateProcess(process.get(), options.timeout_exit_code);
      WaitForSingleObject(process.get(), kTerminateDrainMs);
      outcome.exit_code = options.timeout_exit_code;
    } else {
      outcome.error = "the worker process did not finish in time";
      return outcome;
    }
  } else if (waited != WAIT_OBJECT_0) {
    outcome.error =
        text::Win32Message("WaitForSingleObject failed", GetLastError());
    return outcome;
  }

  if (!outcome.timed_out || !options.terminate_on_timeout) {
    DWORD exit_code = 0;
    if (!GetExitCodeProcess(process.get(), &exit_code)) {
      outcome.error =
          text::Win32Message("GetExitCodeProcess failed", GetLastError());
      return outcome;
    }
    outcome.exit_code = exit_code;
  }

  if (options.capture_result && !outcome.timed_out) {
    ExerciseResult packet{};
    DWORD bytes = 0;
    DWORD available = 0;
    outcome.result_confirmed =
        PeekNamedPipe(result_read.get(), nullptr, 0, nullptr, &available, nullptr) &&
        available == sizeof(packet) &&
        ReadFile(result_read.get(), &packet, sizeof(packet), &bytes, nullptr) &&
        bytes == sizeof(packet) && packet.result == outcome.exit_code && packet.caught <= 1;
    outcome.caught = outcome.result_confirmed && packet.caught == 1;
  }
  outcome.created = true;
  return outcome;
}

LaunchOutcome LaunchWorker(const cli::Options& options) {
  LaunchOutcome outcome;
  if (options.worker) {
    outcome.error = "internal error: worker process attempted a parent hop";
    return outcome;
  }
  const std::vector<std::wstring> arguments =
      BuildWorkerArguments(options, L"worker");
  LaunchOptions launch;
  launch.inherit_stdio = true;
  const DWORD stdout_type = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
  launch.require_stdout = options.json || stdout_type == FILE_TYPE_PIPE ||
                          stdout_type == FILE_TYPE_DISK;
  launch.wait_ms = INFINITE;
  outcome = RunSameImage(arguments, launch);
  if (!outcome.spawned && !launch.require_stdout) {
    // Session 0 SYSTEM parents can have restricted desktop/console state.
    // Retry with inherit-none; never inherit-all.
    launch.inherit_stdio = false;
    LaunchOutcome retry = RunSameImage(arguments, launch);
    if (retry.created) {
      retry.error.clear();
      return retry;
    }
    if (!outcome.error.empty() && !retry.error.empty()) {
      retry.error = std::format("{}; retry without stdio inherit: {}",
                                outcome.error, retry.error);
    }
    return retry;
  }
  return outcome;
}

}  // namespace esptool::process
