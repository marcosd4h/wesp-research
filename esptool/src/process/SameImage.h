#pragma once

#include <Windows.h>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cli/Options.h"
#include "esp/EspTypes.h"

namespace esptool::process {

// How a same-image child is created and waited on.
struct LaunchOptions {
  bool inherit_stdio = false;
  bool hidden = false;
  bool capture_result = false;
  bool require_stdout = false;
  std::uint32_t wait_ms = 0xFFFFFFFFu;
  bool terminate_on_timeout = false;
  std::uint32_t timeout_exit_code =
      static_cast<std::uint32_t>(esp::kStatusCancelled);
};

// Written to the private output pipe only after the worker invokes an export.
struct ExerciseResult {
  std::uint32_t result;
  std::uint32_t caught;
};

// Result of CreateProcessW and waiting for the child.
struct LaunchOutcome {
  bool created = false;
  bool spawned = false;
  bool result_confirmed = false;
  bool caught = false;
  bool timed_out = false;
  std::uint32_t exit_code = 1;
  std::string error;
};

// Parsed Win32 command-line token preserving whether quotes were present.
struct ParsedCommandToken {
  std::wstring value;
  bool was_quoted = false;
};

// Absolute path of this image via GetModuleFileNameW. Empty on failure.
[[nodiscard]] std::wstring CurrentImagePath();

// Microsoft CommandLineToArgvW-compatible quote escaper for one argument.
[[nodiscard]] std::wstring QuoteCommandArgument(std::wstring_view argument);

// Tokenizes a raw Win32 command line (starting with argv[0]) using exact
// CommandLineToArgvW backslash/quote rules.
[[nodiscard]] std::vector<ParsedCommandToken> TokenizeWin32CommandLine(
    std::wstring_view command_line);

// Splices `--worker-stage <stage>`, `--no-elevate`, and `extra_flags` strictly
// before the first standalone unquoted `--` token in `command_line`, preserving
// exact Win32 argument quoting.
[[nodiscard]] std::wstring SpliceWorkerCommandLine(
    std::wstring_view command_line, std::wstring_view worker_stage = L"worker",
    std::span<const std::wstring> extra_flags = {});

// Builds the deduplicated worker argument vector from parsed `Options`,
// splicing `--worker-stage <stage>` and `--no-elevate` strictly before the
// first `--` token.
[[nodiscard]] std::vector<std::wstring> BuildWorkerArguments(
    const cli::Options& options, std::wstring_view worker_stage = L"worker");

// Validates each candidate std HANDLE (`!= nullptr`, `!= INVALID_HANDLE_VALUE`,
// `GetHandleInformation` succeeds), optionally marks `HANDLE_FLAG_INHERIT`, and
// deduplicates identical HANDLE values (e.g. `hStdOutput == hStdError` under
// `2>&1`) so `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` never receives duplicates.
[[nodiscard]] bool CollectUniqueStdHandles(std::span<const HANDLE> candidates,
                                           bool mark_inheritable,
                                           std::vector<HANDLE>& out_handles,
                                           std::string& error);

// Hardened CreateProcess of this module.
// lpApplicationName is GetModuleFileNameW (absolute, no PATH search).
[[nodiscard]] LaunchOutcome RunSameImage(
    std::span<const std::wstring> arguments, const LaunchOptions& options = {});

// Parent hop. Takes Options so a tokens-only call does not compile.
// Fails closed if options.worker is already set. Splices `--worker-stage worker`
// and `--no-elevate` strictly before `--`, then waits infinitely.
[[nodiscard]] LaunchOutcome LaunchWorker(const cli::Options& options);

}  // namespace esptool::process
