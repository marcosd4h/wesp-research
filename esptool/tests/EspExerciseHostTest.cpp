#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspCore.h"
#include "esp/EspExercise.h"
#include "esp/EspRefAbi.h"
#include "esp/EspSession.h"
#include "process/SameImage.h"

namespace {

std::array<std::uintptr_t, 5> g_probe_args{};
int g_exercise_alloc_buffers = 0;
int g_exercise_freed_buffers = 0;
int g_exercise_created_refs = 0;
int g_exercise_closed_refs = 0;
void* g_last_closed_ref_wrapper = nullptr;

std::int64_t __fastcall ProbeStub5(std::uintptr_t a0, std::uintptr_t a1,
                                   std::uintptr_t a2, std::uintptr_t a3,
                                   std::uintptr_t a4) {
  g_probe_args = {a0, a1, a2, a3, a4};
  return esptool::esp::kInvalidArg;
}

esptool::esp::EspResult __fastcall ExerciseEnumStub(int* count, void** out) {
  *count = 1;
  ++g_exercise_alloc_buffers;
  *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xBEEF0001u));
  return esptool::esp::kOk;
}

void __fastcall ExerciseFreeMemoryStub(void* ptr) {
  if (ptr != nullptr) {
    ++g_exercise_freed_buffers;
  }
}

esptool::esp::EspResult __fastcall ExerciseCreateRefStub(void**, int,
                                                         void** out) {
  ++g_exercise_created_refs;
  *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xCAFE0002u));
  return esptool::esp::kOk;
}

esptool::esp::EspResult __fastcall ExerciseCloseRefStub(void** wrapper) {
  if (wrapper != nullptr) {
    ++g_exercise_closed_refs;
    g_last_closed_ref_wrapper = wrapper;
  }
  return esptool::esp::kOk;
}

}  // namespace

TEST_CASE("CallOne on excluded _DllMainCRTStartup returns kInvalidArg") {
  using esptool::esp::EspApi;
  using esptool::esp::EspExercise;
  using esptool::esp::EspSession;
  using esptool::esp::kInvalidArg;
  using esptool::esp::kModNotFound;

  const EspApi api;
  EspSession session(api);
  CHECK_FALSE(api.IsLoaded());

  CHECK(EspExercise::CallOne(api, session, "_DllMainCRTStartup") ==
        kInvalidArg);
  // EspCreateFileStreamReferenceById takes five arguments.
  CHECK(EspExercise::CallOne(api, session,
                             "EspCreateFileStreamReferenceById") ==
        kModNotFound);
}

TEST_CASE("CallOne on unknown or unresolved catalog names returns kModNotFound") {
  using esptool::esp::EspApi;
  using esptool::esp::EspExercise;
  using esptool::esp::EspSession;
  using esptool::esp::kModNotFound;

  const EspApi api;
  EspSession session(api);
  CHECK_FALSE(api.IsLoaded());

  CHECK(EspExercise::CallOne(api, session, "no-such-export") == kModNotFound);
  CHECK(EspExercise::CallOne(api, session, "EspCreateRule") == kModNotFound);
}

TEST_CASE("RunInProcess on an unloaded EspApi seeds 121 outcomes with excluded_count == 1") {
  using esptool::esp::EspApi;
  using esptool::esp::EspExercise;
  using esptool::esp::EspSession;
  using esptool::esp::ExportOutcome;

  const EspApi api;
  EspSession session(api);
  CHECK_FALSE(api.IsLoaded());
  CHECK(api.ExportCount() == 121);
  CHECK(api.PeExportCount() == 120);
  CHECK(api.ResolvedCount() == 0);

  EspExercise exercise(api, session);
  const std::vector<ExportOutcome> outcomes = exercise.RunInProcess();
  CHECK(outcomes.size() == 121);

  std::size_t excluded_count = 0;
  for (const ExportOutcome& outcome : outcomes) {
    CHECK_FALSE(outcome.invoked);

    if (EspExercise::IsExcluded(outcome.name)) {
      ++excluded_count;
      CHECK(outcome.name == "_DllMainCRTStartup");
      const bool mentions_excluded =
          outcome.detail.find("excluded") != std::string::npos;
      CHECK(mentions_excluded);
    } else {
      const bool mentions_not_exported =
          outcome.detail.find("not exported") != std::string::npos;
      CHECK(mentions_not_exported);
    }
  }
  CHECK(excluded_count == 1);
}

TEST_CASE("CallOne populates valid 5-arg and 40B context-key probe layouts") {
  using esptool::esp::EspApi;
  using esptool::esp::EspContextKeyUpdateRaw;
  using esptool::esp::EspExercise;
  using esptool::esp::EspSession;
  using esptool::esp::FileIdDescriptorRaw;

  EspApi api;
  REQUIRE(api.BindExport("EspCreateFileStreamReferenceById",
                         reinterpret_cast<FARPROC>(&ProbeStub5)));
  REQUIRE(api.BindExport("EspSetEventQueueStateChangeCallback",
                         reinterpret_cast<FARPROC>(&ProbeStub5)));
  REQUIRE(api.BindExport("EspSetClientContextKey",
                         reinterpret_cast<FARPROC>(&ProbeStub5)));
  REQUIRE(api.BindExport("EspInitUnicodeString",
                         reinterpret_cast<FARPROC>(&ProbeStub5)));
  EspSession session(api);

  g_probe_args.fill(0xFFFFFFFFu);
  (void)EspExercise::CallOne(api, session, "EspCreateFileStreamReferenceById");
  REQUIRE(g_probe_args[2] != 0);
  const auto* fid =
      reinterpret_cast<const FileIdDescriptorRaw*>(g_probe_args[2]);
  CHECK(fid->dw_size == 24);
  CHECK(fid->kind == 2);
  CHECK(g_probe_args[3] == 0);
  CHECK(g_probe_args[4] != 0);

  g_probe_args.fill(0xFFFFFFFFu);
  (void)EspExercise::CallOne(api, session,
                             "EspSetEventQueueStateChangeCallback");
  CHECK(g_probe_args[3] == 50);
  CHECK(g_probe_args[4] == 1);

  g_probe_args.fill(0);
  (void)EspExercise::CallOne(api, session, "EspSetClientContextKey");
  REQUIRE(g_probe_args[1] != 0);
  CHECK((g_probe_args[1] & 7u) == 0);
  const auto* ctx =
      reinterpret_cast<const EspContextKeyUpdateRaw*>(g_probe_args[1]);
  CHECK(ctx->operation == esptool::esp::kContextKeyOpDelete);

  g_probe_args.fill(0);
  static std::wstring captured_init_src;
  REQUIRE(api.BindExport(
      "EspInitUnicodeString",
      reinterpret_cast<FARPROC>(+[](const wchar_t* src,
                                    esptool::esp::EspUnicodeStringRaw* dst)
                                    -> esptool::esp::EspResult {
        g_probe_args[0] = reinterpret_cast<std::uintptr_t>(src);
        g_probe_args[1] = reinterpret_cast<std::uintptr_t>(dst);
        captured_init_src = src != nullptr ? std::wstring(src) : std::wstring{};
        return esptool::esp::kOk;
      })));
  (void)EspExercise::CallOne(api, session, "EspInitUnicodeString");
  REQUIRE(g_probe_args[0] != 0);
  REQUIRE(g_probe_args[1] != 0);
  CHECK((g_probe_args[1] & 7u) == 0);
  CHECK(captured_init_src ==
        std::wstring_view(esptool::esp::kDefaultClientNameWide));

  static std::wstring captured_pat;
  static std::uint16_t captured_in_len = 0;
  static const wchar_t* captured_in_buf = nullptr;
  REQUIRE(api.BindExport(
      "EspStringMatchesPattern",
      reinterpret_cast<FARPROC>(
          +[](const esptool::esp::EspUnicodeStringRaw* in_u,
              const esptool::esp::EspUnicodeStringRaw* pat_u,
              int* matched) -> esptool::esp::EspResult {
            g_probe_args[0] = reinterpret_cast<std::uintptr_t>(in_u);
            g_probe_args[1] = reinterpret_cast<std::uintptr_t>(pat_u);
            g_probe_args[2] = reinterpret_cast<std::uintptr_t>(matched);
            captured_in_len = in_u != nullptr ? in_u->byte_length : 0;
            captured_in_buf = in_u != nullptr ? in_u->buffer : nullptr;
            if (pat_u != nullptr && pat_u->buffer != nullptr) {
              captured_pat.assign(pat_u->buffer,
                                  pat_u->byte_length / sizeof(wchar_t));
            }
            return esptool::esp::kOk;
          })));
  g_probe_args.fill(0);
  (void)EspExercise::CallOne(api, session, "EspStringMatchesPattern");
  REQUIRE(g_probe_args[0] != 0);
  REQUIRE(g_probe_args[1] != 0);
  REQUIRE(g_probe_args[2] != 0);
  CHECK((g_probe_args[0] & 7u) == 0);
  CHECK((g_probe_args[1] & 7u) == 0);
  CHECK(captured_in_len > 0);
  CHECK(captured_in_buf != nullptr);
  CHECK(captured_pat ==
        std::wstring_view(esptool::esp::kDefaultClientNameWide));
}

TEST_CASE("EspExercise RunInProcess and CallOne free heap buffers and close references") {
  using esptool::esp::EspApi;
  using esptool::esp::EspExercise;
  using esptool::esp::EspSession;

  g_exercise_alloc_buffers = 0;
  g_exercise_freed_buffers = 0;
  g_exercise_created_refs = 0;
  g_exercise_closed_refs = 0;
  g_last_closed_ref_wrapper = nullptr;

  EspApi api;
  REQUIRE(api.BindExport("EspEnumerateRegisteredClients",
                         reinterpret_cast<FARPROC>(&ExerciseEnumStub)));
  REQUIRE(api.BindExport("EspFreeMemory",
                         reinterpret_cast<FARPROC>(&ExerciseFreeMemoryStub)));
  REQUIRE(api.BindExport("EspCreateProcessReference",
                         reinterpret_cast<FARPROC>(&ExerciseCreateRefStub)));
  REQUIRE(api.BindExport("EspCloseEventObjectReference",
                         reinterpret_cast<FARPROC>(&ExerciseCloseRefStub)));
  EspSession session(api);

  CHECK(EspExercise::CallOne(api, session, "EspEnumerateRegisteredClients") ==
        0);
  CHECK(g_exercise_alloc_buffers == 1);
  CHECK(g_exercise_freed_buffers == 1);

  CHECK(EspExercise::CallOne(api, session, "EspCreateProcessReference") == 0);
  CHECK(g_exercise_created_refs == 1);
  CHECK(g_exercise_closed_refs == 1);
  CHECK(g_last_closed_ref_wrapper ==
        reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xCAFE0002u)));

  EspExercise exercise(api, session);
  const auto outcomes = exercise.RunInProcess();
  CHECK(outcomes.size() == 121);
  CHECK(g_exercise_alloc_buffers == 2);
  CHECK(g_exercise_freed_buffers == 2);
  CHECK(g_exercise_created_refs == 2);
  CHECK(g_exercise_closed_refs == 2);
}

TEST_CASE("Export exercise uses matching prototypes and calls all 120 PE exports") {
  using namespace esptool::esp;

  static int temp_rules_created = 0;
  static int temp_rules_closed = 0;
  static int alloc_notifs = 0;
  static int free_notifs = 0;
  static std::uint64_t mock_notif_buf[16]{};

  temp_rules_created = 0;
  temp_rules_closed = 0;
  alloc_notifs = 0;
  free_notifs = 0;

  EspApi api;
  for (const ExportDescriptor& desc : api.Exports()) {
    if (desc.is_pe_export) {
      REQUIRE(api.BindExport(desc.name, reinterpret_cast<FARPROC>(&ProbeStub5)));
    }
  }
  REQUIRE(api.BindExport(
      "EspRegisterClient",
      reinterpret_cast<FARPROC>(
          +[](ClientRegisterDescriptor*) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspConnectClient",
      reinterpret_cast<FARPROC>(+[](Guid*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xC11E0001u));
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspDisconnectClient",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspUnregisterClient",
      reinterpret_cast<FARPROC>(+[](Guid*) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspCreateEventQueue",
      reinterpret_cast<FARPROC>(+[](void**, void*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xE00E0002u));
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspConnectEventQueueWithCallback",
      reinterpret_cast<FARPROC>(
          +[](void**, std::uint32_t, void*, void*) -> EspResult {
            return kOk;
          })));
  REQUIRE(api.BindExport(
      "EspDisconnectEventQueue",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspCloseEventQueue",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspCreateRule",
      reinterpret_cast<FARPROC>(+[](const void*, void** out) -> EspResult {
        ++temp_rules_created;
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xABCD0003u));
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspCloseRule",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
        ++temp_rules_closed;
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspGetRuleId",
      reinterpret_cast<FARPROC>(+[](void** rule_wrapper, Guid* out) -> EspResult {
        g_probe_args[0] = reinterpret_cast<std::uintptr_t>(rule_wrapper);
        out->data1 = 0x778899AAu;
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspAllocateEventNotification",
      reinterpret_cast<FARPROC>(+[]() -> void* {
        ++alloc_notifs;
        return mock_notif_buf;
      })));
  REQUIRE(api.BindExport(
      "EspFreeEventNotification",
      reinterpret_cast<FARPROC>(+[](void* ptr) {
        if (ptr == mock_notif_buf) {
          ++free_notifs;
        }
      })));

  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));

  // 1. EspGetEventCapabilities receives ClientHandle (NOT QueueHandle) and event 1000
  g_probe_args.fill(0);
  (void)EspExercise::CallOne(api, session, "EspGetEventCapabilities");
  CHECK(g_probe_args[0] ==
        reinterpret_cast<std::uintptr_t>(session.ClientHandle().get()));
  CHECK(g_probe_args[1] == 1000u);
  CHECK(g_probe_args[2] != 0);

  // 2. EspGetRuleId creates temp rule, passes RuleHandle, returns GUID, closes rule
  g_probe_args.fill(0);
  Guid got_rule_id{};
  CHECK(EspExercise::CallOne(api, session, "EspGetRuleId", &got_rule_id) == kOk);
  CHECK(g_probe_args[0] == 0xABCD0003u);
  CHECK(got_rule_id.data1 == 0x778899AAu);
  CHECK(temp_rules_created == 1);
  CHECK(temp_rules_closed == 1);

  // 3. All 6 path reference exports receive 24B PathDescriptorRaw* (L"C:" on Disk)
  const char* path_exports[] = {
      "EspCreateFileReferenceByPath",
      "EspCreateFileStreamReferenceByPath",
      "EspCreateRegistryKeyReference",
      "EspCreateDiskReference",
      "EspCreatePipeReference",
      "EspCreateMailslotReference",
  };
  for (const char* exp_name : path_exports) {
    g_probe_args.fill(0);
    (void)EspExercise::CallOne(api, session, exp_name);
    REQUIRE(g_probe_args[1] != 0);
    const auto* pd = reinterpret_cast<const PathDescriptorRaw*>(g_probe_args[1]);
    CHECK((pd->kind == kPathDescriptorKindDos ||
           pd->kind == kPathDescriptorKindNt));
    CHECK(pd->byte_length > 0);
    CHECK(pd->buffer != nullptr);
    if (std::string_view(exp_name) == "EspCreateDiskReference") {
      CHECK(pd->kind == kPathDescriptorKindDos);
      CHECK(std::wstring_view(pd->buffer, pd->byte_length / sizeof(wchar_t)) ==
            L"C:");
    }
  }

  // 4. Full 120-PE-export in-process sweep invokes all 120 PE exports (0 skipped)
  EspExercise exercise(api, session);
  const auto outcomes = exercise.RunInProcess();
  CHECK(outcomes.size() == 121);
  std::size_t resolved = 0;
  std::size_t invoked = 0;
  for (const ExportOutcome& o : outcomes) {
    if (o.resolved) {
      ++resolved;
    }
    if (o.invoked) {
      ++invoked;
    }
  }
  CHECK(resolved == 120);
  CHECK(invoked == 120);
  CHECK(alloc_notifs == 1);
  CHECK(free_notifs == 1);

  session.Disconnect();
}

TEST_CASE("Notification cleanup handles exceptions and missing exports, unregister uses a synthetic ID and queue probes disconnect") {
  using namespace esptool::esp;

  static Guid seen_unreg_guid{};
  static int disconnect_calls = 0;
  static int alloc_calls = 0;
  seen_unreg_guid = Guid{};
  disconnect_calls = 0;
  alloc_calls = 0;

  EspApi api;
  REQUIRE(api.BindExport(
      "EspRegisterClient",
      reinterpret_cast<FARPROC>(
          +[](ClientRegisterDescriptor*) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspConnectClient",
      reinterpret_cast<FARPROC>(+[](Guid*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xC11E0099u));
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspDisconnectClient",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  REQUIRE(api.BindExport(
      "EspUnregisterClient",
      reinterpret_cast<FARPROC>(+[](Guid* id) -> EspResult {
        if (id != nullptr) {
          seen_unreg_guid = *id;
        }
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspCreateEventQueue",
      reinterpret_cast<FARPROC>(+[](void**, void*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xE00E0099u));
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspConnectEventQueueWithCallback",
      reinterpret_cast<FARPROC>(
          +[](void**, std::uint32_t, void*, void*) -> EspResult {
            return kOk;
          })));
  REQUIRE(api.BindExport(
      "EspConnectEventQueueWithIocp",
      reinterpret_cast<FARPROC>(
          +[](void**, std::uint32_t, HANDLE* out_iocp) -> EspResult {
            *out_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
            return *out_iocp != nullptr ? kOk : kFail;
          })));
  REQUIRE(api.BindExport(
      "EspDisconnectEventQueue",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
        ++disconnect_calls;
        return kOk;
      })));
  REQUIRE(api.BindExport(
      "EspCloseEventQueue",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  // Bind EspAllocateEventNotification WITHOUT EspFreeEventNotification first.
  REQUIRE(api.BindExport(
      "EspAllocateEventNotification",
      reinterpret_cast<FARPROC>(+[]() -> std::int64_t {
        ++alloc_calls;
        return static_cast<std::int64_t>(static_cast<std::int32_t>(0xC0000005u));
      })));

  EspSession session(api);
  esptool::model::ClientSpec spec{};
  spec.guid.data1 = 0xDEADBEEFu;
  spec.hasGuid = true;
  REQUIRE(session.Connect(spec));

  // Missing EspFreeEventNotification returns kModNotFound without allocating.
  CHECK(EspExercise::CallOne(api, session, "EspAllocateEventNotification") ==
        kModNotFound);
  CHECK(alloc_calls == 0);

  // Negative SEH exception return does not dereference or crash.
  REQUIRE(api.BindExport(
      "EspFreeEventNotification",
      reinterpret_cast<FARPROC>(+[](void*) {})));
  CHECK(EspExercise::CallOne(api, session, "EspAllocateEventNotification") ==
        kStatusAccessViolation);
  CHECK(alloc_calls == 1);

  // EspUnregisterClient probe must NOT pass session.ClientId().
  CHECK(EspExercise::CallOne(api, session, "EspUnregisterClient") == kOk);
  CHECK(seen_unreg_guid != session.ClientId());

  // CallOne queue-connect probes invoke EspDisconnectEventQueue on cleanup.
  disconnect_calls = 0;
  CHECK(EspExercise::CallOne(api, session, "EspConnectEventQueueWithCallback") ==
        kOk);
  CHECK(disconnect_calls == 1);
  CHECK(EspExercise::CallOne(api, session, "EspConnectEventQueueWithIocp") ==
        kOk);
  CHECK(disconnect_calls == 2);

  session.Disconnect();
}

TEST_CASE("Isolated exercise distinguishes worker failures from returned API status") {
  using namespace esptool::esp;
  esptool::process::LaunchOutcome worker;
  ExportOutcome outcome;
  outcome.name = "EspGetRuleId";
  outcome.resolved = true;
  worker.error = "synthetic launch failure";
  EspExercise::ClassifyIsolated(outcome, worker);
  CHECK(outcome.stage == "startup");
  CHECK_FALSE(outcome.invoked);
  CHECK(outcome.result == kFail);
  CHECK(outcome.detail == worker.error);

  worker = {};
  worker.spawned = true;
  worker.created = true;
  for (const std::uint32_t code : {0u, 1u, 2u, 0x80070005u}) {
    worker.exit_code = code;
    EspExercise::ClassifyIsolated(outcome, worker);
    CHECK(outcome.stage == "startup");
    CHECK_FALSE(outcome.invoked);
  }
  worker.exit_code = static_cast<std::uint32_t>(kStatusAccessViolation);
  EspExercise::ClassifyIsolated(outcome, worker);
  CHECK(outcome.stage == "exception");
  CHECK_FALSE(outcome.invoked);
  CHECK(outcome.result == kStatusAccessViolation);

  worker.result_confirmed = true;
  for (const std::uint32_t code : {0u, 1u, 0x80070005u, 0xC0000005u, 0xD0000005u}) {
    worker.exit_code = code;
    EspExercise::ClassifyIsolated(outcome, worker);
    CHECK(outcome.stage == "api");
    CHECK(outcome.invoked);
    CHECK(outcome.result == static_cast<EspResult>(code));
  }
  worker.caught = true;
  EspExercise::ClassifyIsolated(outcome, worker);
  CHECK(outcome.stage == "exception");
  CHECK(outcome.invoked);
  worker.timed_out = true;
  worker.exit_code = static_cast<std::uint32_t>(kStatusCancelled);
  EspExercise::ClassifyIsolated(outcome, worker);
  CHECK(outcome.stage == "timeout");
  CHECK_FALSE(outcome.invoked);
  CHECK(outcome.result == kStatusCancelled);
  CHECK(outcome.name == "EspGetRuleId");
  CHECK(outcome.resolved);
}

TEST_CASE("Exercise and call-one distinguish a returned code from caught SEH") {
  using namespace esptool::esp;
  EspApi api;
  EspSession session(api);
  EspExercise exercise(api, session);
  constexpr auto name = "EspGetCollectionId";
  bool caught = true;
  for (const bool raise : {false, true}) {
    const auto normal = +[](void**, Guid*) -> EspResult {
      return kStatusAccessViolation;
    };
    const auto fault = +[](void**, Guid*) -> EspResult {
      RaiseException(static_cast<DWORD>(kStatusAccessViolation), 0, 0, nullptr);
      return kFail;
    };
    REQUIRE(api.BindExport(name, reinterpret_cast<FARPROC>(raise ? fault : normal)));
    const auto status = EspExercise::CallOne(api, session, name, nullptr, &caught);
    CHECK(static_cast<EspResult>(status) == kStatusAccessViolation);
    CHECK(caught == raise);
    const auto results = exercise.RunInProcess();
    const auto found = std::ranges::find(results, name, &ExportOutcome::name);
    REQUIRE(found != results.end());
    CHECK(found->invoked);
    CHECK(found->result == kStatusAccessViolation);
    CHECK(found->stage == (raise ? "exception" : "api"));
  }
}

TEST_CASE("Call-one publishes GUIDs only from successful output arguments") {
  using namespace esptool::esp;
  EspApi api;
  REQUIRE(api.BindExport("EspConnectClient",
      reinterpret_cast<FARPROC>(+[](Guid*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(std::uintptr_t{0x1000u});
        return kOk;
      })));
  REQUIRE(api.BindExport("EspDisconnectClient",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; })));
  EspSession session(api);
  Guid client{};
  client.data1 = 123;
  REQUIRE(session.ConnectExisting(client));
  REQUIRE(session.ClientId() == client);
  for (const auto* name : {"EspGetCollectionId", "EspGetEventQueueId", "EspGetRuleId"}) {
    Guid result = client;
    REQUIRE(api.BindExport(name, reinterpret_cast<FARPROC>(
        +[](void**, Guid*) -> EspResult { return kOk; })));
    CHECK(EspExercise::CallOne(api, session, name, &result) == kOk);
    CHECK(IsNull(result));
    REQUIRE(api.BindExport(name, reinterpret_cast<FARPROC>(
        +[](void**, Guid* id) -> EspResult { id->data1 = 456; return kOk; })));
    CHECK(EspExercise::CallOne(api, session, name, &result) == kOk);
    CHECK(result.data1 == 456);
    REQUIRE(api.BindExport(name, reinterpret_cast<FARPROC>(
        +[](void**, Guid* id) -> EspResult { id->data1 = 789; return kAccessDenied; })));
    const auto raw = EspExercise::CallOne(api, session, name, &result);
    CHECK(static_cast<EspResult>(raw) == kAccessDenied);
    CHECK(IsNull(result));
  }
}
