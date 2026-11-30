#include <doctest.h>

#include "esp/EspApi.h"
#include "esp/EspCore.h"
#include "esp/EspRuleAbi.h"
#include "ipc/PipeChannel.h"
#include "ppl/ProtectedService.h"

#include <Windows.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <latch>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using esptool::esp::ClientRegisterDescriptor;
using esptool::esp::EspApi;
using esptool::esp::EspPropertyRaw;
using esptool::esp::EspResult;
using esptool::esp::EspUnicodeStringRaw;
using esptool::esp::Guid;
using esptool::esp::RuleDescriptor;
using esptool::esp::kActionBlock;
using esptool::esp::kOk;
using esptool::ipc::PipeClient;
using esptool::ipc::Request;
using esptool::ipc::RequestKind;
using esptool::ipc::Response;
using esptool::ppl::BuildServiceBinaryPathName;
using esptool::ppl::ProtectedService;
using esptool::ppl::ServiceConfig;

namespace {

struct ConcurrencyMockTracker {
  std::atomic<int> active_in_session{0};
  std::atomic<int> overlap_violations{0};
  std::atomic<int> connect_client_calls{0};
  std::atomic<int> create_queue_calls{0};
  std::atomic<int> close_queue_calls{0};
  std::atomic<int> disconnect_client_calls{0};
  std::atomic<int> remove_all_rules_calls{0};
  std::atomic<int> create_rule_calls{0};
  std::atomic<int> close_rule_calls{0};
  std::atomic<int> block_rules_seen{0};
  std::atomic<int> non_zero_modify_on_block{0};
  std::atomic<std::uintptr_t> handle_seed{0x9000};
  Guid last_opened_queue{};

  struct SessionCallGuard {
    ConcurrencyMockTracker& tracker;
    explicit SessionCallGuard(ConcurrencyMockTracker& t) noexcept : tracker(t) {
      if (tracker.active_in_session.fetch_add(1) != 0) {
        ++tracker.overlap_violations;
      }
      // Yield briefly to widen the window for any unserialized concurrent thread.
      SwitchToThread();
    }
    ~SessionCallGuard() { tracker.active_in_session.fetch_sub(1); }
  };

  void* NextPtr() noexcept {
    return reinterpret_cast<void*>(++handle_seed);
  }
};

ConcurrencyMockTracker* g_svc_mock = nullptr;

void __fastcall MockFreeMem(void* p) { std::free(p); }

EspResult __fastcall MockRegClient(ClientRegisterDescriptor*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockConnClient(Guid*, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->connect_client_calls;
  *out = g_svc_mock->NextPtr();
  return kOk;
}
EspResult __fastcall MockDiscClient(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->disconnect_client_calls;
  return kOk;
}
EspResult __fastcall MockUnregClient(Guid*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockCreateQueue(void**, void*, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->create_queue_calls;
  *out = g_svc_mock->NextPtr();
  return kOk;
}
EspResult __fastcall MockCloseQueue(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->close_queue_calls;
  return kOk;
}
EspResult __fastcall MockRemoveAllRules(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->remove_all_rules_calls;
  return kOk;
}
EspResult __fastcall MockCreateRule(const RuleDescriptor* desc, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->create_rule_calls;
  if (desc != nullptr && desc->action_selector == kActionBlock) {
    ++g_svc_mock->block_rules_seen;
    if (desc->event_modify_count != 0) {
      ++g_svc_mock->non_zero_modify_on_block;
    }
  }
  if (out != nullptr) {
    *out = g_svc_mock->NextPtr();
  }
  return kOk;
}
EspResult __fastcall MockCloseRule(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->close_rule_calls;
  return kOk;
}
EspResult __fastcall MockOpenQueue(void**, const Guid* qid, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  if (qid != nullptr) {
    g_svc_mock->last_opened_queue = *qid;
  }
  if (out != nullptr) {
    *out = g_svc_mock->NextPtr();
  }
  return kOk;
}
EspResult __fastcall MockGetRuleId(void**, Guid* id) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  if (id != nullptr) {
    id->data1 = 0x11223344u;
  }
  return kOk;
}
EspResult __fastcall MockUpdateRules(void**, std::uint32_t, std::uint32_t,
                                     const void*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockEnumRuleIds(void**, int, int* count, void** list) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 1;
  auto* id = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  id->data1 = 0x11223344u;
  *list = id;
  return kOk;
}
EspResult __fastcall MockEnumAllRules(void**, int* count, void** list) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 1;
  auto* id = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  id->data1 = 0x11223344u;
  *list = id;
  return kOk;
}
EspResult __fastcall MockGetCaps(void**, int, std::uint32_t* caps) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *caps = 0x03u;
  return kOk;
}
EspResult __fastcall MockCreateProcRef(void**, int, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *out = g_svc_mock->NextPtr();
  return kOk;
}
EspResult __fastcall MockUnwrapRef(void**, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *out = g_svc_mock->NextPtr();
  return kOk;
}
EspResult __fastcall MockCloseRef(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockQueryProcProps(const void*, int count,
                                        const unsigned* ids, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  auto* arr = static_cast<EspPropertyRaw*>(
      std::calloc(static_cast<std::size_t>(count), sizeof(EspPropertyRaw)));
  for (int i = 0; i < count; ++i) {
    arr[i].property_id = ids[i];
    arr[i].type = 5;
    arr[i].raw_value = 42u;
  }
  *out = arr;
  return kOk;
}
EspResult __fastcall MockMatchPattern(const EspUnicodeStringRaw*,
                                      const EspUnicodeStringRaw*,
                                      int* matched) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *matched = 1;
  return kOk;
}

std::unique_ptr<EspApi> MakeServiceMockApi(const std::wstring& dll_path,
                                           std::wstring* recorded_dll) {
  if (recorded_dll != nullptr) {
    *recorded_dll = dll_path;
  }
  auto api = std::make_unique<EspApi>();
  (void)api->BindExport("EspFreeMemory", reinterpret_cast<FARPROC>(&MockFreeMem));
  (void)api->BindExport("EspRegisterClient",
                        reinterpret_cast<FARPROC>(&MockRegClient));
  (void)api->BindExport("EspConnectClient",
                        reinterpret_cast<FARPROC>(&MockConnClient));
  (void)api->BindExport("EspDisconnectClient",
                        reinterpret_cast<FARPROC>(&MockDiscClient));
  (void)api->BindExport("EspUnregisterClient",
                        reinterpret_cast<FARPROC>(&MockUnregClient));
  (void)api->BindExport("EspCreateEventQueue",
                        reinterpret_cast<FARPROC>(&MockCreateQueue));
  (void)api->BindExport("EspOpenEventQueue",
                        reinterpret_cast<FARPROC>(&MockOpenQueue));
  (void)api->BindExport("EspCloseEventQueue",
                        reinterpret_cast<FARPROC>(&MockCloseQueue));
  (void)api->BindExport("EspRemoveAllRulesForClient",
                        reinterpret_cast<FARPROC>(&MockRemoveAllRules));
  (void)api->BindExport("EspCreateRule",
                        reinterpret_cast<FARPROC>(&MockCreateRule));
  (void)api->BindExport("EspCloseRule",
                        reinterpret_cast<FARPROC>(&MockCloseRule));
  (void)api->BindExport("EspGetRuleId",
                        reinterpret_cast<FARPROC>(&MockGetRuleId));
  (void)api->BindExport("EspUpdateRules",
                        reinterpret_cast<FARPROC>(&MockUpdateRules));
  (void)api->BindExport("EspEnumerateRuleIds",
                        reinterpret_cast<FARPROC>(&MockEnumRuleIds));
  (void)api->BindExport("EspEnumerateAllRulesForClient",
                        reinterpret_cast<FARPROC>(&MockEnumAllRules));
  (void)api->BindExport("EspGetEventCapabilities",
                        reinterpret_cast<FARPROC>(&MockGetCaps));
  (void)api->BindExport("EspCreateProcessReference",
                        reinterpret_cast<FARPROC>(&MockCreateProcRef));
  (void)api->BindExport("EspGetEventObjectFromReference",
                        reinterpret_cast<FARPROC>(&MockUnwrapRef));
  (void)api->BindExport("EspCloseEventObjectReference",
                        reinterpret_cast<FARPROC>(&MockCloseRef));
  (void)api->BindExport("EspQueryProcessProperties",
                        reinterpret_cast<FARPROC>(&MockQueryProcProps));
  (void)api->BindExport("EspStringMatchesPattern",
                        reinterpret_cast<FARPROC>(&MockMatchPattern));
  return api;
}

struct ServiceThreadGuard {
  ProtectedService& service;
  std::thread& thread;
  ~ServiceThreadGuard() {
    service.RequestStop();
    if (thread.joinable()) {
      thread.join();
    }
  }
};

}  // namespace

TEST_CASE("BuildServiceBinaryPathName quotes --service, --pipe, --dll, and --no-provision") {
  const std::wstring cmd = BuildServiceBinaryPathName(
      L"Custom Svc", L"custom_pipe", L"C:\\Dir With Space\\espclient.dll",
      L"C:\\Program Files\\WESP\\esptool.exe", true);
  CHECK(cmd.find(L"\"C:\\Program Files\\WESP\\esptool.exe\" service run") == 0);
  CHECK(cmd.find(L"--service \"Custom Svc\"") != std::wstring::npos);
  CHECK(cmd.find(L"--pipe custom_pipe") != std::wstring::npos);
  CHECK(cmd.find(L"--dll \"C:\\Dir With Space\\espclient.dll\"") !=
        std::wstring::npos);
  CHECK(cmd.find(L"--no-provision") != std::wstring::npos);
}

TEST_CASE("ProtectedService serializes 16 concurrent IPC client threads under session_mutex_, calls CreateQueue(), and stops cleanly via ServiceCtrlHandlerEx") {
  ConcurrencyMockTracker tracker;
  g_svc_mock = &tracker;

  const std::wstring pipe_name =
      L"esptool-ut-svc-conc-" + std::to_wstring(GetCurrentProcessId());
  std::wstring seen_dll;

  ServiceConfig cfg;
  cfg.service_name = L"esptool-ut-svc";
  cfg.pipe_name = pipe_name;
  cfg.dll_path = L"C:\\mock\\custom_espclient.dll";
  cfg.provision = false;
  cfg.require_system_tcb = false;
  cfg.pipe_connect_timeout_ms = 500;
  cfg.pipe_io_timeout_ms = 2000;
  cfg.api_factory = [&](const std::wstring& dll) {
    return MakeServiceMockApi(dll, &seen_dll);
  };

  ProtectedService service(std::move(cfg));
  DWORD service_exit = ERROR_INTERNAL_ERROR;
  std::thread service_thread([&] { service_exit = service.Run(); });
  ServiceThreadGuard svc_guard{service, service_thread};
  REQUIRE(service.WaitUntilReady(5000));
  CHECK(service.IsRunning());
  CHECK(seen_dll == L"C:\\mock\\custom_espclient.dll");

  // Flood 16 concurrent client threads issuing mixed IPC requests (including
  // native unpatched Action=5 BLOCK rules + notify rules + JSON queries) while
  // ServiceCtrlHandlerEx(SERVICE_CONTROL_STOP) fires concurrently!
  constexpr int kThreads = 16;
  std::latch start_latch(kThreads);
  std::atomic<int> completed_exchanges{0};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);

  const char* kBlockAndNotifyXml =
      "<esptool>"
      "<rules>"
      "<rule name=\"native-block\" event=\"ProcessCreate\" action=\"5\"/>"
      "<rule name=\"notify-proc\" event=\"ProcessCreate\" action=\"1\"/>"
      "</rules>"
      "</esptool>";

  for (int i = 0; i < kThreads; ++i) {
    workers.emplace_back([&, i] {
      start_latch.arrive_and_wait();
      for (int round = 0; round < 3; ++round) {
        PipeClient client;
        std::string err;
        if (!client.Connect(pipe_name, err)) {
          break;  // Allowed once SERVICE_CONTROL_STOP closes standby pipes
        }
        Request req;
        req.has_options = true;
        req.options.json = true;
        switch ((i + round) % 5) {
          case 0:
            req.kind = RequestKind::Rules;
            req.payload = kBlockAndNotifyXml;
            break;
          case 1:
            req.kind = RequestKind::EnumRules;
            break;
          case 2:
            req.kind = RequestKind::Capabilities;
            req.options.event_filter = "ProcessCreate";
            break;
          case 3:
            req.kind = RequestKind::Query;
            req.options.kind = "process";
            req.options.pid = "self";
            req.options.properties = "6";
            break;
          default:
            req.kind = RequestKind::Status;
            break;
        }
        Response resp;
        if (client.Exchange(req, resp, err) && resp.status == 0) {
          ++completed_exchanges;
        }
      }
      if (i == kThreads - 1) {
        // Trigger SCM stop callback from a concurrent worker thread!
        (void)ProtectedService::ServiceCtrlHandlerEx(
            SERVICE_CONTROL_STOP, 0, nullptr, &service);
      }
    });
  }

  for (std::thread& w : workers) {
    w.join();
  }
  service.RequestStop();
  service_thread.join();

  CHECK(service_exit == NO_ERROR);
  CHECK(tracker.overlap_violations.load() == 0);
  CHECK(tracker.connect_client_calls.load() >= 1);
  CHECK(tracker.connect_client_calls.load() ==
        tracker.disconnect_client_calls.load());
  CHECK(tracker.create_queue_calls.load() >= 1);
  CHECK(tracker.create_queue_calls.load() ==
        tracker.close_queue_calls.load());
  CHECK(tracker.create_rule_calls.load() == tracker.close_rule_calls.load());
  CHECK(tracker.block_rules_seen.load() >= 1);
  CHECK(tracker.non_zero_modify_on_block.load() == 0);
  CHECK(completed_exchanges.load() >= 4);

  // Verify zero named-pipe instances remain open after shutdown.
  const std::wstring full_pipe = L"\\\\.\\pipe\\" + pipe_name;
  const HANDLE post_stop_probe =
      CreateFileW(full_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                  OPEN_EXISTING, 0, nullptr);
  CHECK(post_stop_probe == INVALID_HANDLE_VALUE);
  if (post_stop_probe != INVALID_HANDLE_VALUE) {
    CloseHandle(post_stop_probe);
  }

  g_svc_mock = nullptr;
}

TEST_CASE("ProtectedService sequential ipc rules closes prior rules, trims rule GUIDs, and honors explicit OpenQueue GUID") {
  ConcurrencyMockTracker tracker;
  g_svc_mock = &tracker;

  const std::wstring pipe_name =
      L"esptool-ut-svc-seq-" + std::to_wstring(GetCurrentProcessId());
  ServiceConfig cfg;
  cfg.service_name = L"esptool-ut-seq";
  cfg.pipe_name = pipe_name;
  cfg.provision = false;
  cfg.require_system_tcb = false;
  cfg.pipe_connect_timeout_ms = 500;
  cfg.pipe_io_timeout_ms = 2000;
  cfg.api_factory = [](const std::wstring& dll) {
    return MakeServiceMockApi(dll, nullptr);
  };

  ProtectedService service(std::move(cfg));
  std::thread service_thread([&] { (void)service.Run(); });
  ServiceThreadGuard svc_guard{service, service_thread};
  REQUIRE(service.WaitUntilReady(5000));

  const char* kSingleRuleXml =
      "<esptool><rules><rule name=\"r1\" event=\"ProcessCreate\" action=\"1\"/></rules></esptool>";

  // First ipc rules install on persistent session:
  {
    PipeClient c;
    std::string err;
    REQUIRE(c.Connect(pipe_name, err));
    Request req;
    req.kind = RequestKind::Rules;
    req.has_options = true;
    req.options.json = true;
    req.payload = kSingleRuleXml;
    Response resp;
    REQUIRE(c.Exchange(req, resp, err));
    CHECK(resp.status == 0);
  }
  const int close_before_second = tracker.close_rule_calls.load();

  // Second ipc rules install on persistent session MUST RemoveAllRules + CloseRule
  // and return strictly 1 rule_id (never accumulating stale rule handles/IDs):
  {
    PipeClient c;
    std::string err;
    REQUIRE(c.Connect(pipe_name, err));
    Request req;
    req.kind = RequestKind::Rules;
    req.has_options = true;
    req.options.json = true;
    req.payload = kSingleRuleXml;
    Response resp;
    REQUIRE(c.Exchange(req, resp, err));
    CHECK(resp.status == 0);
    CHECK(tracker.remove_all_rules_calls.load() >= 2);
    CHECK(tracker.close_rule_calls.load() > close_before_second);
    // Verify rule_ids array contains exactly 1 GUID (no comma separating 2 GUIDs):
    const auto pos = resp.payload.find("\"rule_ids\":[");
    REQUIRE(pos != std::string::npos);
    const auto end = resp.payload.find(']', pos);
    REQUIRE(end != std::string::npos);
    const std::string slice = resp.payload.substr(pos, end - pos);
    CHECK(slice.find(',') == std::string::npos);
  }

  // EnableRule trims comma-separated GUIDs and emits `"command":"enable-rule"`:
  {
    PipeClient c;
    std::string err;
    REQUIRE(c.Connect(pipe_name, err));
    Request req;
    req.kind = RequestKind::EnableRule;
    req.has_options = true;
    req.options.json = true;
    req.options.enable_rule =
        " {11223344-0000-0000-0000-000000000000} , {22334455-0000-0000-0000-000000000000} ";
    Response resp;
    REQUIRE(c.Exchange(req, resp, err));
    CHECK(resp.status == 0);
    CHECK(resp.payload.find("\"command\":\"enable-rule\"") != std::string::npos);
  }

  // OpenQueue honors explicit queue GUID in request.payload:
  {
    PipeClient c;
    std::string err;
    REQUIRE(c.Connect(pipe_name, err));
    Request req;
    req.kind = RequestKind::OpenQueue;
    req.has_options = true;
    req.options.json = true;
    req.options.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
    req.payload = "{778899AA-0000-0000-0000-000000000000}";
    Response resp;
    REQUIRE(c.Exchange(req, resp, err));
    CHECK(resp.status == 0);
    CHECK(tracker.last_opened_queue.data1 == 0x778899AAu);
  }

  service.RequestStop();
  service_thread.join();
  g_svc_mock = nullptr;
}
