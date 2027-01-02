#include <doctest.h>

#include "TestSupport.h"
#include "cli/Options.h"
#include "process/SameImage.h"
#include "util/UniqueHandle.h"

#include <Windows.h>
#include <shellapi.h>

#include <array>
#include <string>
#include <string_view>
#include <vector>

using esptool::cli::Options;
using esptool::cli::ParseOptions;
using esptool::process::BuildWorkerArguments;
using esptool::process::CollectUniqueStdHandles;
using esptool::process::CurrentImagePath;
using esptool::process::LaunchOutcome;
using esptool::process::LaunchWorker;
using esptool::process::ParsedCommandToken;
using esptool::process::SpliceWorkerCommandLine;
using esptool::process::TokenizeWin32CommandLine;
using esptool::test::WideArgv;

namespace {

constexpr std::string_view kWorkerHopError =
    "internal error: worker process attempted a parent hop";

}  // namespace

TEST_CASE("CurrentImagePath matches GetModuleFileNameW of this image") {
  std::vector<wchar_t> buffer(MAX_PATH);
  DWORD length = 0;
  for (;;) {
    length = GetModuleFileNameW(nullptr, buffer.data(),
                                static_cast<DWORD>(buffer.size()));
    REQUIRE(length != 0);
    if (static_cast<std::size_t>(length) < buffer.size()) {
      break;
    }
    buffer.resize(buffer.size() * 2);
  }
  const std::wstring expected(buffer.data(), length);
  CHECK(CurrentImagePath() == expected);
}

TEST_CASE("LaunchWorker fails closed when Options.worker is already set") {
  Options options;
  options.worker = true;
  const LaunchOutcome outcome = LaunchWorker(options);
  CHECK_FALSE(outcome.created);
  CHECK(outcome.error == kWorkerHopError);
}

TEST_CASE("CollectUniqueStdHandles deduplicates hStdOutput == hStdError (2>&1) and omits empty lists") {
  // 1. Empty / invalid candidates produce an empty handle list (omitting PROC_THREAD_ATTRIBUTE_HANDLE_LIST).
  {
    const std::array<HANDLE, 3> empty_cands{nullptr, INVALID_HANDLE_VALUE,
                                            nullptr};
    std::vector<HANDLE> unique;
    std::string error;
    REQUIRE(CollectUniqueStdHandles(empty_cands, false, unique, error));
    CHECK(unique.empty());
  }

  // 2. Redirected `2>&1` where stdout and stderr share a single anonymous pipe write HANDLE.
  {
    HANDLE read_raw = nullptr;
    HANDLE write_raw = nullptr;
    REQUIRE(CreatePipe(&read_raw, &write_raw, nullptr, 0) != FALSE);
    esptool::UniqueHandle read_pipe(read_raw);
    esptool::UniqueHandle write_pipe(write_raw);

    const std::array<HANDLE, 3> dup_cands{nullptr, write_pipe.get(),
                                          write_pipe.get()};
    std::vector<HANDLE> unique;
    std::string error;
    REQUIRE(CollectUniqueStdHandles(dup_cands, true, unique, error));
    REQUIRE(unique.size() == 1);
    CHECK(unique[0] == write_pipe.get());

    // Also verify UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
    // succeeds with the deduplicated 1-element list (whereas duplicate handles fail with 87).
    SIZE_T attr_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_bytes);
    REQUIRE(attr_bytes > 0);
    std::vector<std::byte> attr_buf(attr_bytes);
    auto* list =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
    REQUIRE(InitializeProcThreadAttributeList(list, 1, 0, &attr_bytes) !=
            FALSE);
    CHECK(UpdateProcThreadAttribute(
              list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unique.data(),
              unique.size() * sizeof(HANDLE), nullptr, nullptr) != FALSE);
    DeleteProcThreadAttributeList(list);
  }
}

TEST_CASE("SpliceWorkerCommandLine and BuildWorkerArguments splice --worker-stage and --no-elevate strictly before --") {
  const std::wstring parent_cmd =
      L"\"C:\\Program Files\\WESP Tools\\esptool.exe\" monitor --verbose "
      L"\"--\" -- --literal \"space arg\" \"quote\\\"arg\\\\\"";

  const std::wstring extra_flags[] = {L"--no-provision"};
  const std::wstring spliced =
      SpliceWorkerCommandLine(parent_cmd, L"stage1", extra_flags);

  // Verify against Windows' own CommandLineToArgvW!
  int argc = 0;
  LPWSTR* argv = CommandLineToArgvW(spliced.c_str(), &argc);
  REQUIRE(argv != nullptr);

  std::vector<std::wstring> actual_args;
  for (int i = 0; i < argc; ++i) {
    actual_args.emplace_back(argv[i]);
  }
  LocalFree(argv);

  // Expected order:
  // [0] C:\Program Files\WESP Tools\esptool.exe
  // [1] monitor
  // [2] --verbose
  // [3] -- (was quoted "--" before the standalone --!)
  // [4] --worker-stage
  // [5] stage1
  // [6] --no-elevate
  // [7] --no-provision
  // [8] -- (standalone delimiter)
  // [9] --literal
  // [10] space arg
  // [11] quote"arg(trailing-backslash)
  REQUIRE(actual_args.size() == 12);
  CHECK(actual_args[0] == L"C:\\Program Files\\WESP Tools\\esptool.exe");
  CHECK(actual_args[1] == L"monitor");
  CHECK(actual_args[2] == L"--verbose");
  CHECK(actual_args[3] == L"--");
  CHECK(actual_args[4] == L"--worker-stage");
  CHECK(actual_args[5] == L"stage1");
  CHECK(actual_args[6] == L"--no-elevate");
  CHECK(actual_args[7] == L"--no-provision");
  CHECK(actual_args[8] == L"--");
  CHECK(actual_args[9] == L"--literal");
  CHECK(actual_args[10] == L"space arg");
  CHECK(actual_args[11] == L"quote\"arg\\");

  // Also verify BuildWorkerArguments from parsed Options re-parses cleanly in child!
  WideArgv parent_argv({L"monitor", L"--force-hop", L"--", L"--literal",
                        L"space arg"});
  Options parent_opt;
  std::string parse_err;
  REQUIRE(ParseOptions(parent_argv.argc(), parent_argv.argv(), parent_opt,
                       parse_err));
  parent_opt.no_provision = true;

  const std::vector<std::wstring> worker_tokens =
      BuildWorkerArguments(parent_opt, L"worker");
  std::vector<std::wstring> child_storage;
  child_storage.push_back(L"esptool");
  for (const std::wstring& w : worker_tokens) {
    child_storage.push_back(w);
  }
  std::vector<wchar_t*> child_ptrs;
  for (std::wstring& w : child_storage) {
    child_ptrs.push_back(w.data());
  }
  Options child_opt;
  REQUIRE(ParseOptions(static_cast<int>(child_ptrs.size()), child_ptrs.data(),
                       child_opt, parse_err));
  CHECK(child_opt.worker);
  CHECK(child_opt.worker_stage == "worker");
  CHECK(child_opt.no_elevate);
  CHECK(child_opt.no_provision);
  CHECK_FALSE(child_opt.force_hop);
  REQUIRE(child_opt.positional.size() == 2);
  CHECK(child_opt.positional[0] == "--literal");
  CHECK(child_opt.positional[1] == "space arg");
}

TEST_CASE("Worker forwarding preserves escaped selectors and the intended rule ID") {
  WideArgv args({L"remove-rules", L"--force-hop", L"--client-name=--rule-id=literal",
                 L"--rule-id={22334455-6677-8899-AABB-CCDDEEFF0011}"});
  Options parent;
  std::string error;
  REQUIRE(ParseOptions(args.argc(), args.argv(), parent, error));
  auto tokens = BuildWorkerArguments(parent, L"worker");
  std::vector<wchar_t*> argv{args.argv()[0]};
  for (auto& token : tokens) argv.push_back(token.data());
  Options child;
  REQUIRE(ParseOptions(static_cast<int>(argv.size()), argv.data(), child, error));
  CHECK(child.worker);
  CHECK(child.client_name == "--rule-id=literal");
  CHECK(child.rule_id == "{22334455-6677-8899-AABB-CCDDEEFF0011}");
}

TEST_CASE("Worker command lines preserve option values that resemble separators or worker flags") {
  // 1. SpliceWorkerCommandLine preserves `--context-value --`, `--pattern --worker`,
  //    `--input --force-hop`, and `--client-name --worker-stage` without stripping or
  //    misclassifying them, while still splicing before a real `--` separator.
  const std::wstring raw =
      L"esptool.exe match-pattern --pattern --worker --input --force-hop "
      L"--client-name --worker-stage --context-value-type string "
      L"--context-value -- -- --trailing";
  const std::wstring spliced = SpliceWorkerCommandLine(raw, L"stage2");

  const auto tokens = TokenizeWin32CommandLine(spliced);
  std::vector<std::wstring> args;
  args.reserve(tokens.size());
  for (const ParsedCommandToken& t : tokens) {
    args.push_back(t.value);
  }
  std::vector<wchar_t*> argv;
  for (std::wstring& a : args) {
    argv.push_back(a.data());
  }
  Options parsed;
  std::string err;
  REQUIRE(ParseOptions(static_cast<int>(argv.size()), argv.data(), parsed, err));
  CHECK(parsed.worker);
  CHECK(parsed.worker_stage == "stage2");
  CHECK(parsed.no_elevate);
  CHECK(parsed.pattern == "--worker");
  CHECK(parsed.pattern_input == "--force-hop");
  CHECK(parsed.client_name == "--worker-stage");
  CHECK(parsed.context_value == "--");
  REQUIRE(parsed.positional.size() == 1);
  CHECK(parsed.positional[0] == "--trailing");

  // 2. BuildWorkerArguments preserves the same tricky values on round-trip.
  WideArgv parent_argv({
      L"context",
      L"--context-key",
      L"1",
      L"--context-value-type",
      L"string",
      L"--context-value",
      L"--",
      L"--client-name",
      L"--no-elevate",
      L"--force-hop",
  });
  Options parent_opt;
  REQUIRE(ParseOptions(parent_argv.argc(), parent_argv.argv(), parent_opt, err));
  const std::vector<std::wstring> worker_tokens =
      BuildWorkerArguments(parent_opt, L"stage1");

  std::vector<std::wstring> child_storage;
  child_storage.push_back(L"esptool");
  for (const std::wstring& w : worker_tokens) {
    child_storage.push_back(w);
  }
  std::vector<wchar_t*> child_ptrs;
  for (std::wstring& w : child_storage) {
    child_ptrs.push_back(w.data());
  }
  Options child_opt;
  REQUIRE(ParseOptions(static_cast<int>(child_ptrs.size()), child_ptrs.data(),
                       child_opt, err));
  CHECK(child_opt.worker);
  CHECK(child_opt.no_elevate);
  CHECK_FALSE(child_opt.force_hop);
  CHECK(child_opt.context_value == "--");
  CHECK(child_opt.client_name == "--no-elevate");
}
