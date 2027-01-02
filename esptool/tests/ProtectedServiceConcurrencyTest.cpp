#include <doctest.h>

#include "esp/EspApi.h"
#include "esp/EspCore.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspSession.h"
#include "ipc/PipeChannel.h"
#include "ppl/ProtectedService.h"

#include <Windows.h>

#include <atomic>
#include <chrono>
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
  std::atomic<int> register_client_calls{0};
  std::atomic<int> unregister_client_calls{0};
  std::atomic<int> enumerate_client_calls{0};
  std::atomic<int> update_rule_calls{0};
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
  Guid last_created_queue_guid{};
  std::uint32_t last_max_workers = 0xFFFFFFFFu;
  std::atomic<int> arm_calls{0};
  std::atomic<int> clear_queue_calls{0};
  std::uint32_t update_type = 0;
  std::uint32_t update_flags = 0;
  std::uint8_t last_state_mem_pct = 0;
  std::uint8_t last_state_rec_pct = 0;
  esptool::esp::EspCollectionDescriptorRaw last_col_desc{};
  std::uint32_t last_col_upd_flags = 0;
  std::uint32_t last_col_upd_count = 0;
  int current_col_type = 2;
  std::atomic<int> client_context_writes{0};
  esptool::esp::EspContextKeyUpdateRaw last_client_ctx{};
  esptool::esp::EspContextKeyUpdateRaw last_obj_ctx{};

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
  ++g_svc_mock->register_client_calls;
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
  ++g_svc_mock->unregister_client_calls;
  return kOk;
}
EspResult __fastcall MockCreateQueue(void**, void* raw_desc, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->create_queue_calls;
  if (raw_desc != nullptr) {
    const auto* desc =
        static_cast<const esptool::esp::EventQueueDescriptor*>(raw_desc);
    g_svc_mock->last_created_queue_guid = desc->id;
  }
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
  ++g_svc_mock->update_rule_calls;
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
EspResult __fastcall MockConnectQueueCb(void**, std::uint32_t max_w, void*,
                                        void*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  g_svc_mock->last_max_workers = max_w;
  return kOk;
}
void* __stdcall MockAllocNotif() {
  return std::calloc(1, 64);
}
void __fastcall MockFreeNotif(void* p) { std::free(p); }
EspResult __fastcall MockArmNotif(void**, void*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->arm_calls;
  return kOk;
}
EspResult __fastcall MockClearQueue(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  ++g_svc_mock->clear_queue_calls;
  return kOk;
}
EspResult __fastcall MockSetStateCb(void**, void*, void*, std::uint8_t mem,
                                    std::uint8_t rec) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  g_svc_mock->last_state_mem_pct = mem;
  g_svc_mock->last_state_rec_pct = rec;
  return kOk;
}
EspResult __fastcall MockRemoveStateCb(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockCreateCol(void**, const void* raw, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  if (raw != nullptr) {
    std::memcpy(&g_svc_mock->last_col_desc, raw,
                sizeof(g_svc_mock->last_col_desc));
    g_svc_mock->current_col_type =
        static_cast<int>(g_svc_mock->last_col_desc.collection_type);
  }
  *out = g_svc_mock->NextPtr();
  return kOk;
}
EspResult __fastcall MockCloseCol(void**) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  return kOk;
}
EspResult __fastcall MockGetColType(void**, int* out_type) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *out_type = g_svc_mock->current_col_type;
  return kOk;
}
EspResult __fastcall MockUpdateCol(void**, std::uint32_t flags,
                                   std::uint32_t count, const void*) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  g_svc_mock->last_col_upd_flags = flags;
  g_svc_mock->last_col_upd_count = count;
  return kOk;
}
EspResult __fastcall MockEnumColEntries(void**, int* count, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 0;
  *out = nullptr;
  return kOk;
}
EspResult __fastcall MockEnumCollectionIds(void**, int, int* count, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 0;
  *out = nullptr;
  return kOk;
}
EspResult __fastcall MockSetClientCtx(void**, const void* raw) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  if (raw != nullptr) {
    ++g_svc_mock->client_context_writes;
    std::memcpy(&g_svc_mock->last_client_ctx, raw,
                sizeof(g_svc_mock->last_client_ctx));
  }
  return kOk;
}
EspResult __fastcall MockEnumClientCtx(void**, int* count, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 0;
  *out = nullptr;
  return kOk;
}
EspResult __fastcall MockSetObjCtx(const void*, const void* raw) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  if (raw != nullptr) {
    std::memcpy(&g_svc_mock->last_obj_ctx, raw, sizeof(g_svc_mock->last_obj_ctx));
  }
  return kOk;
}
EspResult __fastcall MockEnumObjCtx(const void*, int* count, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 0;
  *out = nullptr;
  return kOk;
}
EspResult __fastcall MockEnumQueueIds(void**, int, int* count, void** out) {
  ConcurrencyMockTracker::SessionCallGuard g(*g_svc_mock);
  *count = 0;
  *out = nullptr;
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
  (void)api->BindExport("EspConnectEventQueueWithCallback",
                        reinterpret_cast<FARPROC>(&MockConnectQueueCb));
  (void)api->BindExport("EspAllocateEventNotification",
                        reinterpret_cast<FARPROC>(&MockAllocNotif));
  (void)api->BindExport("EspFreeEventNotification",
                        reinterpret_cast<FARPROC>(&MockFreeNotif));
  (void)api->BindExport("EspArmEventNotification",
                        reinterpret_cast<FARPROC>(&MockArmNotif));
  (void)api->BindExport("EspClearEventQueue",
                        reinterpret_cast<FARPROC>(&MockClearQueue));
  (void)api->BindExport("EspSetEventQueueStateChangeCallback",
                        reinterpret_cast<FARPROC>(&MockSetStateCb));
  (void)api->BindExport("EspRemoveEventQueueStateChangeCallback",
                        reinterpret_cast<FARPROC>(&MockRemoveStateCb));
  (void)api->BindExport("EspCreateCollection",
                        reinterpret_cast<FARPROC>(&MockCreateCol));
  (void)api->BindExport("EspCloseCollection",
                        reinterpret_cast<FARPROC>(&MockCloseCol));
  (void)api->BindExport("EspGetCollectionType",
                        reinterpret_cast<FARPROC>(&MockGetColType));
  (void)api->BindExport("EspUpdateCollection",
                        reinterpret_cast<FARPROC>(&MockUpdateCol));
  (void)api->BindExport("EspEnumerateCollectionEntries",
                        reinterpret_cast<FARPROC>(&MockEnumColEntries));
  (void)api->BindExport("EspEnumerateCollectionIds",
                        reinterpret_cast<FARPROC>(&MockEnumCollectionIds));
  (void)api->BindExport("EspSetClientContextKey",
                        reinterpret_cast<FARPROC>(&MockSetClientCtx));
  (void)api->BindExport("EspEnumerateAllClientContextKeys",
                        reinterpret_cast<FARPROC>(&MockEnumClientCtx));
  (void)api->BindExport("EspSetEventObjectContextKey",
                        reinterpret_cast<FARPROC>(&MockSetObjCtx));
  (void)api->BindExport("EspEnumerateAllEventObjectContextKeys",
                        reinterpret_cast<FARPROC>(&MockEnumObjCtx));
  (void)api->BindExport("EspEnumerateEventQueueIds",
                        reinterpret_cast<FARPROC>(&MockEnumQueueIds));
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

TEST_CASE("IPC validates scope, verifies persisted GUIDs and preserves queue ownership") {
  using namespace esptool::esp;
  ConcurrencyMockTracker tracker;
  g_svc_mock = &tracker;
  auto api = MakeServiceMockApi(L"", nullptr);
  EspSession session(*api);
  session.SetQuietOutput(true);
  auto send = [&](const Request& req) {
    Response reply;
    esptool::ppl::HandleServiceRequest(*api, session, req, reply);
    return reply;
  };
  Request req;
  req.has_options = true;
  req.options.json = true;
  const char* client = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
  req.options.guid = client;

  SUBCASE("refuse conflicting or malformed selectors before attachment") {
    req.kind = RequestKind::RemoveRules;
    req.options.enable_rule = client;
    CHECK(send(req).status == kInvalidArg);
    req.options.rule_id = client;
    CHECK(send(req).status == kInvalidArg);
    req.options.enable_rule.clear();
    req.options.rule_id = " ";
    CHECK(send(req).status == kInvalidArg);
    req.kind = RequestKind::Rules;
    req.options.rule_id.clear();
    req.options.remove_rule = client;
    req.options.all_client = true;
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.connect_client_calls.load() == 0);
    CHECK(tracker.remove_all_rules_calls.load() == 0);
  }
  SUBCASE("rule mutation rejects incomplete lists and positional payloads") {
    req.kind = RequestKind::RemoveRules;
    for (const auto& list : {std::string(",") + client, std::string(client) + ", ",
                             std::string(client) + ",," + client,
                             std::string(client) + ",  ," + client}) {
      req.options.rule_id = list;
      CHECK(send(req).status == kInvalidArg);
    }
    req.options.rule_id.clear();
    req.payload = client;
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.connect_client_calls.load() == 0);
    CHECK(tracker.update_rule_calls.load() == 0);
    CHECK(tracker.remove_all_rules_calls.load() == 0);
    req.payload.clear();
    req.options.rule_id = client;
    CHECK(send(req).status == kOk);
    CHECK(tracker.update_rule_calls.load() == 1);
    CHECK(tracker.remove_all_rules_calls.load() == 0);
  }
  SUBCASE("reject object operations without an object and malformed query lists") {
    req.kind = RequestKind::Query;
    req.options.context_set = true;
    req.options.context_key = "7";
    req.options.kind = "client";
    req.options.properties = "1";
    CHECK(send(req).status == kInvalidArg);
    req.options.kind = "event";
    req.options.properties.clear();
    req.options.supported = "1";
    CHECK(send(req).status == kInvalidArg);
    req.options.context_key.clear();
    req.options.context_set = false;
    req.options.duplicate = true;
    CHECK(send(req).status == kInvalidArg);
    req.options.kind = "client";
    CHECK(send(req).status == kInvalidArg);
    req.options.duplicate = false;
    req.options.kind = "process";
    req.options.supported = "pid,,6";
    CHECK(send(req).status == kInvalidArg);
    req.options.supported.clear();
    for (auto kind : {RequestKind::Query, RequestKind::Refs}) {
      req.kind = kind;
      for (const char* ids : {" ", ",", ",pid", "pid,,6", "6, ", "0"}) {
        req.options.properties = ids;
        CHECK(send(req).status == kInvalidArg);
      }
    }
    CHECK(tracker.connect_client_calls.load() == 0);
    CHECK(tracker.client_context_writes.load() == 0);
  }
  SUBCASE("invalid notification query or client settings cannot begin cleanup") {
    REQUIRE(api->BindExport("EspEnumerateRegisteredClients",
        reinterpret_cast<FARPROC>(+[](int* count, void** ids) -> EspResult {
          ++g_svc_mock->enumerate_client_calls;
          *count = 0;
          *ids = nullptr;
          return kOk;
        })));
    // If validation regresses, stop before any notification trigger.
    REQUIRE(api->BindExport("EspCreateEventQueue",
        reinterpret_cast<FARPROC>(+[](void**, void*, void**) -> EspResult {
          return kAccessDenied;
        })));
    req.options.fresh = true;
    req.options.from_notify = true;
    req.payload = R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)";
    for (auto kind : {RequestKind::Query, RequestKind::Refs}) {
      req.kind = kind;
      req.options.kind = "unknown-family";
      CHECK(send(req).status == kInvalidArg);
      req.options.kind = "process";
      req.options.properties = "pid, ";
      CHECK(send(req).status == kInvalidArg);
      req.options.properties.clear();
    }
    req.kind = RequestKind::Rules;
    req.options.kind.clear();
    req.options.from_notify = false;
    constexpr auto zero = "{00000000-0000-0000-0000-000000000000}";
    req.options.guid = zero;
    CHECK(send(req).status == kInvalidArg);
    req.options.guid.clear();
    req.options.queue_guid = zero;
    CHECK(send(req).status == kInvalidArg);
    req.options.queue_guid.clear();
    auto queue = req;
    queue.kind = RequestKind::OpenQueue;
    queue.payload = zero;
    CHECK(send(queue).status == kInvalidArg);
    queue.payload = "{33445566-1122-3344-5566-778899AABBCC}";
    queue.options.queue_guid = queue.payload;
    CHECK(send(queue).status == kInvalidArg);
    auto query = req;
    query.kind = RequestKind::Query;
    query.options.from_notify = true;
    query.options.rule_id = queue.payload;
    CHECK(send(query).status == kInvalidArg);
    req.options.altitude.assign(257, '1');
    CHECK(send(req).status == kInvalidArg);
    req.options.altitude.clear();
    req.options.client_name_set = true;
    req.options.client_name.assign(255, 'a');
    req.options.client_name += "\xF0\x9F\x98\x80";  // Two UTF-16 units.
    CHECK(send(req).status == kInvalidArg);
    req.options.client_name.clear();
    CHECK(send(req).status == kInvalidArg);
    req.options.client_name_set = false;
    req.payload = R"(<esptool><rule event="ProcessCreate" action="no-notify"/></esptool>)";
    req.options.max_workers_set = true;
    req.options.max_workers = 1;
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.enumerate_client_calls.load() == 0);
    CHECK(tracker.register_client_calls.load() == 0);
    CHECK(tracker.connect_client_calls.load() == 0);
    CHECK(tracker.remove_all_rules_calls.load() == 0);
    CHECK(tracker.update_rule_calls.load() == 0);
    req.options.max_workers_set = false;
    req.options.fresh = false;
    req.options.client_name_set = true;
    req.options.client_name.assign(254, 'a');
    req.options.client_name += "\xF0\x9F\x98\x80";
    req.options.altitude.assign(256, '1');
    CHECK(send(req).status == kOk);
    CHECK(tracker.update_rule_calls.load() == 1);
  }
  SUBCASE("persisted precommit failure releases only the registration it created") {
    REQUIRE(api->BindExport("EspCreateEventQueue",
        reinterpret_cast<FARPROC>(+[](void**, void*, void**) -> EspResult {
          return kAccessDenied;
        })));
    req.kind = RequestKind::PersistRules;
    req.payload = R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)";
    CHECK(send(req).status == kAccessDenied);
    CHECK(tracker.register_client_calls.load() == 0);
    CHECK(tracker.unregister_client_calls.load() == 0);
    req.options.guid.clear();
    CHECK(send(req).status == kAccessDenied);
    CHECK(tracker.register_client_calls.load() == 1);
    CHECK(tracker.unregister_client_calls.load() == 1);
    CHECK(tracker.remove_all_rules_calls.load() == 0);
    CHECK(tracker.update_rule_calls.load() == 0);
  }
  SUBCASE("only a committed persistent rule retains a new registration") {
    REQUIRE(api->BindExport("EspGetRuleId",
        reinterpret_cast<FARPROC>(+[](void**, Guid* id) -> EspResult {
          id->data1 = 0x11223343u +
              static_cast<std::uint32_t>(g_svc_mock->create_rule_calls.load());
          return kOk;
        })));
    REQUIRE(api->BindExport("EspUpdateRules",
        reinterpret_cast<FARPROC>(+[](void**, std::uint32_t, std::uint32_t,
                                     const RuleUpdateEntry*) -> EspResult {
          return ++g_svc_mock->update_rule_calls == 1 ? kOk : kAccessDenied;
        })));
    req.options.guid.clear();
    req.payload =
        R"(<esptool><rule name="first" event="ProcessCreate" action="no-notify"/>)"
        R"(<rule name="second" event="FoCreate" lifetime="persisted" action="no-notify"/></esptool>)";
    SUBCASE("first rule promoted to persistent") {
      req.kind = RequestKind::PersistRules;
    }
    SUBCASE("first rule remains transient") {
      req.kind = RequestKind::Rules;
    }
    const auto reply = send(req);
    CHECK(reply.status == kAccessDenied);
    CHECK(reply.payload.find("\"committed\":true") != std::string::npos);
    CHECK(reply.payload.find("\"committed\":false") != std::string::npos);
    CHECK(tracker.update_rule_calls.load() == 2);
    CHECK(tracker.register_client_calls.load() == 1);
    CHECK(tracker.unregister_client_calls.load() ==
          (req.kind == RequestKind::Rules ? 1 : 0));
  }
  SUBCASE("notification context needs an object before attaching or installing") {
    req.kind = RequestKind::Query;
    req.options.from_notify = true;
    req.payload =
        R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)";
    req.options.kind = "client";
    req.options.context_enum = true;
    CHECK(send(req).status == kInvalidArg);
    req.options.kind = "event";
    req.options.context_enum = false;
    req.options.context_set = true;
    CHECK(send(req).status == kInvalidArg);
    req.options.context_set = false;
    req.payload.clear();
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.connect_client_calls.load() == 0);
    CHECK(tracker.create_rule_calls.load() == 0);
  }
  SUBCASE("read-only context enumeration never writes") {
    req.kind = RequestKind::Context;
    req.options.context_enum = true;
    req.options.context_key = "7";
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.connect_client_calls.load() == 0);
    req.options.context_key.clear();
    CHECK(send(req).status == kOk);
    CHECK(tracker.client_context_writes.load() == 0);
  }
  SUBCASE("support probes preserve explicitly requested context operations") {
    REQUIRE(api->BindExport("EspIsProcessPropertySupported",
        reinterpret_cast<FARPROC>(+[](void**, unsigned id, std::uint32_t* supported) -> EspResult {
          *supported = id == 6;
          return kOk;
        })));
    req.kind = RequestKind::Query;
    req.options.kind = "process";
    req.options.pid = "self";
    req.options.supported = "pid";
    req.options.context_set = true;
    req.options.context_key = "7";
    const auto reply = send(req);
    CHECK(reply.status == kOk);
    CHECK(reply.payload.find("\"supported\":true") != std::string::npos);
    CHECK(tracker.last_obj_ctx.key_id == 7);
  }
  SUBCASE("open requires a collection target") {
    req.kind = RequestKind::Collections;
    req.options.open_collection = true;
    const auto reply = send(req);
    CHECK(reply.status == kNotFound);
    CHECK(reply.payload.find("\"entries_read\":false") != std::string::npos);
  }
  SUBCASE("verify the actual persisted rule and distinguish unrelated IDs from read errors") {
    req.kind = RequestKind::PersistRules;
    req.payload = R"(<esptool><rule name="r" event="ProcessCreate" action="no-notify"/></esptool>)";
    const auto good = send(req);
    CHECK(good.status == kOk);
    CHECK(good.payload.find("\"verified\":true") != std::string::npos);
    REQUIRE(api->BindExport("EspEnumerateRuleIds",
        reinterpret_cast<FARPROC>(+[](void**, int, int* count, void** ids) -> EspResult {
          *count = 1;
          auto* unrelated = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
          unrelated->data1 = 99;
          *ids = unrelated;
          return kOk;
        })));
    const auto missing = send(req);
    CHECK(missing.status == kNotFound);
    CHECK(missing.payload.find("\"committed\":true") != std::string::npos);
    CHECK(missing.payload.find("\"verified\":false") != std::string::npos);
    REQUIRE(api->BindExport("EspEnumerateRuleIds",
        reinterpret_cast<FARPROC>(+[](void**, int, int*, void**) -> EspResult {
          return kAccessDenied;
        })));
    CHECK(send(req).status == kAccessDenied);
  }
  SUBCASE("query and refs preserve replacement scope, even on refusal") {
    REQUIRE(api->BindExport("EspUpdateRules",
        reinterpret_cast<FARPROC>(+[](void**, std::uint32_t flags, std::uint32_t,
                                      const RuleUpdateEntry* entry) -> EspResult {
          g_svc_mock->update_type = entry->operation;
          g_svc_mock->update_flags = flags;
          return kAccessDenied;  // Stop before any trigger or receive.
        })));
    req.options.from_notify = true;
    req.payload = R"(<esptool><rule name="m" event="ProcessCreate" action="notify"/></esptool>)";
    for (const auto kind : {RequestKind::Query, RequestKind::Refs}) {
      req.kind = kind;
      req.options.kind = kind == RequestKind::Refs ? "event" : "";
      req.options.add_or_replace = true;
      req.options.replace_all = false;
      CHECK(send(req).status == kAccessDenied);
      CHECK(tracker.update_type == kRuleUpdateTypeAddOrReplace);
      CHECK(tracker.update_flags == kRuleUpdateFlagsNone);
      req.options.add_or_replace = false;
      req.options.replace_all = true;
      CHECK(send(req).status == kAccessDenied);
      CHECK(tracker.update_type == kRuleUpdateTypeAdd);
      CHECK(tracker.update_flags == kRuleUpdateFlagRemoveAllExisting);
      req.options.add_or_replace = true;
      CHECK(send(req).status == kAccessDenied);
      CHECK(tracker.update_type == kRuleUpdateTypeAddOrReplace);
      CHECK(tracker.update_flags == kRuleUpdateFlagRemoveAllExisting);
    }
    CHECK(tracker.remove_all_rules_calls.load() == 0);
    const auto connections = tracker.connect_client_calls.load();
    req.options.supported = "pid";
    CHECK(send(req).status == kInvalidArg);
    CHECK(tracker.connect_client_calls.load() == connections);
  }
  SUBCASE("a second queue uses the active client without replacing its handle") {
    Guid id{};
    id.data1 = 13;
    REQUIRE(session.ConnectExisting(id));
    REQUIRE(session.CreateQueue());
    const auto queue = session.QueueHandle().abi();
    REQUIRE(api->BindExport("EspGetEventQueueId",
        reinterpret_cast<FARPROC>(+[](void**, Guid* current) -> EspResult {
          current->data1 = 1;
          return kOk;
        })));
    REQUIRE(api->BindExport("EspEnumerateEventQueueIds",
        reinterpret_cast<FARPROC>(+[](void**, int, int* count, void** list) -> EspResult {
          *count = 2;
          auto* ids = static_cast<Guid*>(std::calloc(2, sizeof(Guid)));
          ids[0].data1 = 1;
          ids[1].data1 = 2;
          *list = ids;
          return kOk;
        })));
    req.kind = RequestKind::Queues;
    req.options.guid.clear();
    req.options.lifetime_set = true;
    req.options.clear_queue = true;
    CHECK(send(req).status == kOk);
    CHECK(session.QueueHandle().abi() == queue);
    CHECK(tracker.connect_client_calls.load() == 1);
    CHECK(tracker.clear_queue_calls.load() == 2);
    CHECK(tracker.last_opened_queue.data1 == 2);
    CHECK(tracker.close_queue_calls.load() == 1);
  }
  SUBCASE("positive success codes survive call-one") {
    REQUIRE(api->BindExport("EspGetEventCapabilities",
        reinterpret_cast<FARPROC>(+[](void**, int, std::uint32_t*) -> EspResult {
          return 1;
        })));
    req.kind = RequestKind::CallOne;
    req.options.call_one_target = "EspGetEventCapabilities";
    const auto reply = send(req);
    CHECK(reply.status == 1);
    CHECK(reply.payload.find("\"ok\":true") != std::string::npos);
    CHECK(reply.payload.find("\"guid\"") == std::string::npos);
  }
  session.Disconnect();
  g_svc_mock = nullptr;
}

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
  // block rules, notification rules and JSON queries) while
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
        const ULONGLONG wait_t0 = GetTickCount64();
        while (tracker.block_rules_seen.load() == 0 &&
               (GetTickCount64() - wait_t0) < 2000) {
          Sleep(5);
        }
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

TEST_CASE("Protected service accepts wire version 2 options, reports PID and DLL and stops after the requested duration") {
  using namespace esptool::esp;
  ConcurrencyMockTracker tracker;
  g_svc_mock = &tracker;

  const std::wstring pipe_name =
      L"esptool-ut-svc-v2-" + std::to_wstring(GetCurrentProcessId());
  ServiceConfig cfg;
  cfg.service_name = L"esptool-ut-v2";
  cfg.pipe_name = pipe_name;
  cfg.dll_path = L"C:\\mock\\espclient.dll";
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

  auto send_req = [&](const Request& req, Response& resp) {
    PipeClient c;
    std::string err;
    REQUIRE(c.Connect(pipe_name, err));
    REQUIRE(c.Exchange(req, resp, err));
  };

  // 1. Status (JSON & text) includes service PID and dll field.
  {
    Request req;
    req.kind = RequestKind::Status;
    req.has_options = true;
    req.options.json = true;
    Response resp;
    send_req(req, resp);
    CHECK(resp.status == 0);
    const std::string expected_pid =
        "\"pid\":" + std::to_string(GetCurrentProcessId());
    CHECK(resp.payload.find(expected_pid) != std::string::npos);
    CHECK(resp.payload.find("\"dll\":") != std::string::npos);

    req.options.json = false;
    Response text_resp;
    send_req(req, text_resp);
    CHECK(text_resp.status == 0);
    CHECK(text_resp.payload.find("pid=" + std::to_string(GetCurrentProcessId())) !=
          std::string::npos);
    CHECK(text_resp.payload.find("dll=") != std::string::npos);
  }

  // 2. Collections wire-v2 options: no_pattern_match + case_sensitive + add/remove.
  {
    tracker.last_col_desc = {};
    tracker.last_col_upd_flags = 0;
    tracker.last_col_upd_count = 0;
    Request req;
    req.kind = RequestKind::Collections;
    req.has_options = true;
    req.options.json = true;
    req.options.collection_type = 2;
    req.options.no_pattern_match = true;
    req.options.case_sensitive = true;
    req.options.replace_all = true;
    req.options.collection_add = {"a.exe"};
    req.options.collection_remove = {"b.exe"};
    Response resp;
    send_req(req, resp);
    CHECK(resp.status == 0);
    CHECK(tracker.last_col_desc.string_flags ==
          kCollectionStringFlagCaseSensitive);
    CHECK(tracker.last_col_upd_flags == kCollectionUpdateFlagRemoveAllExisting);
    CHECK(tracker.last_col_upd_count == 2u);

    // Explicit collection_string_flags = 3 (both bits), and invalid = 99 fails closed.
    tracker.last_col_desc = {};
    Request explicit_flags = req;
    explicit_flags.options.no_pattern_match = false;
    explicit_flags.options.case_sensitive = false;
    explicit_flags.options.collection_string_flags = 3u;
    explicit_flags.options.collection_string_flags_set = true;
    Response resp2;
    send_req(explicit_flags, resp2);
    CHECK(resp2.status == 0);
    CHECK(tracker.last_col_desc.string_flags == 3u);

    Request bad_flags = req;
    bad_flags.options.collection_string_flags = 99u;
    bad_flags.options.collection_string_flags_set = true;
    Response bad_resp;
    send_req(bad_flags, bad_resp);
    CHECK(bad_resp.status != 0);
  }

  // 3. Context wire-v2 options: string create + modify/transform on client and refs.
  {
    tracker.last_client_ctx = {};
    Request req;
    req.kind = RequestKind::Context;
    req.has_options = true;
    req.options.json = true;
    req.options.context_key = "5";
    req.options.context_value_type = "string";
    req.options.context_value = "svc-tag";
    req.options.context_op = "create";
    Response resp;
    send_req(req, resp);
    CHECK(resp.status == 0);
    CHECK(tracker.last_client_ctx.key_id == 5);
    CHECK(tracker.last_client_ctx.operation == kContextKeyOpCreate);
    CHECK(tracker.last_client_ctx.value_kind == kContextKeyValueUnicodeString);

    tracker.last_client_ctx = {};
    Request mod_req;
    mod_req.kind = RequestKind::Context;
    mod_req.has_options = true;
    mod_req.options.json = true;
    mod_req.options.context_key = "7";
    mod_req.options.context_op = "modify";
    mod_req.options.context_transform = "add";
    mod_req.options.context_value = "9";
    Response mod_resp;
    send_req(mod_req, mod_resp);
    CHECK(mod_resp.status == 0);
    CHECK(tracker.last_client_ctx.operation == kContextKeyOpModify);
    CHECK(tracker.last_client_ctx.numeric_modify_op == kContextKeyModifyAdd);
    CHECK(tracker.last_client_ctx.value.u64_val == 9ULL);

    tracker.last_obj_ctx = {};
    Request ref_req;
    ref_req.kind = RequestKind::Refs;
    ref_req.has_options = true;
    ref_req.options.json = true;
    ref_req.options.kind = "process";
    ref_req.options.pid = "self";
    ref_req.options.context_key = "11";
    ref_req.options.context_op = "modify";
    ref_req.options.context_transform = "bitxor";
    ref_req.options.context_value = "3";
    Response ref_resp;
    send_req(ref_req, ref_resp);
    CHECK(ref_resp.status == 0);
    CHECK(tracker.last_obj_ctx.key_id == 11);
    CHECK(tracker.last_obj_ctx.operation == kContextKeyOpModify);
    CHECK(tracker.last_obj_ctx.numeric_modify_op == kContextKeyModifyBitXor);
    CHECK(tracker.last_obj_ctx.value.u64_val == 3ULL);
  }

  // 4. Queue wire-v2 options: Connect + OpenQueue + Rules (queue_guid, max_workers,
  //    queue_buffers, state_callback, clear_queue).
  {
    tracker.last_created_queue_guid = {};
    tracker.last_max_workers = 0xFFFFFFFFu;
    tracker.arm_calls = 0;
    Request conn_req;
    conn_req.kind = RequestKind::Connect;
    conn_req.has_options = true;
    conn_req.options.json = true;
    conn_req.options.queue_guid = "{33445566-1122-3344-5566-778899AABBCC}";
    conn_req.options.max_workers = 3u;
    conn_req.options.max_workers_set = true;
    conn_req.options.queue_buffers = 5u;
    conn_req.options.queue_buffers_set = true;
    Response conn_resp;
    send_req(conn_req, conn_resp);
    CHECK(conn_resp.status == 0);
    CHECK(tracker.last_created_queue_guid.data1 == 0x33445566u);
    CHECK(tracker.last_max_workers == 3u);
    CHECK(tracker.arm_calls.load() == 5);

    // OpenQueue falls back to options.queue_guid when payload is empty.
    tracker.last_opened_queue = {};
    Request oq_req;
    oq_req.kind = RequestKind::OpenQueue;
    oq_req.has_options = true;
    oq_req.options.json = true;
    oq_req.options.queue_guid = "{8899AABB-0000-0000-0000-000000000000}";
    oq_req.options.max_workers = 2u;
    oq_req.options.max_workers_set = true;
    Response oq_resp;
    send_req(oq_req, oq_resp);
    CHECK(oq_resp.status == 0);
    CHECK(tracker.last_opened_queue.data1 == 0x8899AABBu);

    // Rules consumes state_callback + clear_queue + max_workers/queue_buffers.
    tracker.last_state_mem_pct = 0;
    tracker.last_state_rec_pct = 0;
    tracker.clear_queue_calls = 0;
    Request rules_req;
    rules_req.kind = RequestKind::Rules;
    rules_req.has_options = true;
    rules_req.options.json = true;
    rules_req.options.state_callback = "80:40";
    rules_req.options.clear_queue = true;
    rules_req.options.max_workers = 2u;
    rules_req.options.max_workers_set = true;
    rules_req.options.queue_buffers = 2u;
    rules_req.options.queue_buffers_set = true;
    rules_req.payload =
        "<esptool><rules><rule name=\"r1\" event=\"ProcessCreate\" action=\"1\"/></rules></esptool>";
    Response rules_resp;
    send_req(rules_req, rules_resp);
    CHECK(rules_resp.status == 0);
    CHECK(tracker.last_state_mem_pct == 80u);
    CHECK(tracker.last_state_rec_pct == 40u);
    CHECK(tracker.clear_queue_calls.load() >= 1);

    // Invalid state_callback (0:0 or 50:50) fails closed.
    Request bad_sc = rules_req;
    bad_sc.options.state_callback = "50:50";
    Response bad_sc_resp;
    send_req(bad_sc, bad_sc_resp);
    CHECK(bad_sc_resp.status != 0);
  }

  service.RequestStop();
  service_thread.join();

  // 5. ProtectedService with duration_ms auto-stops cleanly without RequestStop.
  {
    ServiceConfig timed_cfg;
    timed_cfg.service_name = L"esptool-ut-timed";
    timed_cfg.pipe_name =
        L"esptool-ut-svc-timed-" + std::to_wstring(GetCurrentProcessId());
    timed_cfg.provision = false;
    timed_cfg.require_system_tcb = false;
    timed_cfg.duration_ms = 120;
    timed_cfg.pipe_connect_timeout_ms = 200;
    timed_cfg.pipe_io_timeout_ms = 500;
    timed_cfg.api_factory = [](const std::wstring& dll) {
      return MakeServiceMockApi(dll, nullptr);
    };
    ProtectedService timed_service(std::move(timed_cfg));
    const auto t0 = std::chrono::steady_clock::now();
    const DWORD exit_code = timed_service.Run();
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count();
    CHECK(exit_code == NO_ERROR);
    CHECK(elapsed >= 80);
    CHECK(elapsed < 3000);
  }

  g_svc_mock = nullptr;
}

TEST_CASE("Protected service handles IPC startup, queue reuse, client descriptors, rule changes and unregister scope") {
  // 1. BuildServiceBinaryPathName forwards --permission, --log, --level.
  {
    const std::wstring cmd = BuildServiceBinaryPathName(
        L"MySvc", L"my_pipe", L"C:\\esp.dll", L"C:\\esptool.exe", false,
        L"C:\\Logs With Space\\svc.log", L"debug", L"restricted");
    CHECK(cmd.find(L"--permission restricted") != std::wstring::npos);
    CHECK(cmd.find(L"--log \"C:\\Logs With Space\\svc.log\"") !=
          std::wstring::npos);
    CHECK(cmd.find(L"--level debug") != std::wstring::npos);
    CHECK(cmd.find(L"--no-provision") == std::wstring::npos);
  }

  // 2. Synchronous connect before on_ready & single-connect
  //    ipc monitor callback delivery after >100 ms (no 50 ms reset/reconnect loop).
  {
    struct MonitorMockState {
      std::atomic<int> cb_connect_calls{0};
      std::atomic<int> cb_disconnect_calls{0};
      std::atomic<int> complete_calls{0};
      std::atomic<int> state_cb_set_calls{0};
      std::atomic<int> state_cb_remove_calls{0};
      std::atomic<bool> state_cb_active{false};
      std::atomic<int> unreg_calls{0};
      std::atomic<int> close_queue_calls{0};
      std::atomic<int> clear_queue_calls{0};
      std::atomic<bool> fail_clear_queue{false};
      std::atomic<bool> fail_completion{false};
      std::atomic<bool> fail_rearm{false};
      std::atomic<bool> fail_update_rules{false};
      std::atomic<bool> include_self_in_enum{false};
      Guid service_client_id{};
      bool has_service_client_id = false;
      std::vector<Guid> unregistered_ids;
      std::vector<std::wstring> registered_names;
      void (*saved_cb)(void*, void*) = nullptr;
      void* saved_ctx = nullptr;
      std::atomic<bool> delivered{false};
      std::thread delivery_thread;
    };
    static MonitorMockState* g_mon = nullptr;
    MonitorMockState mon;
    g_mon = &mon;

    ConcurrencyMockTracker tracker;
    g_svc_mock = &tracker;

    std::atomic<bool> on_ready_fired{false};
    const std::wstring pipe_name =
        L"esptool-ut-svc-reg-" + std::to_wstring(GetCurrentProcessId());
    ServiceConfig cfg;
    cfg.service_name = L"esptool-ut-reg";
    cfg.pipe_name = pipe_name;
    cfg.provision = false;
    cfg.require_system_tcb = false;
    cfg.pipe_connect_timeout_ms = 500;
    cfg.pipe_io_timeout_ms = 2000;
    cfg.on_ready = [&]() { on_ready_fired.store(true); };
    cfg.api_factory = [](const std::wstring& dll) {
      auto api = MakeServiceMockApi(dll, nullptr);
      (void)api->BindExport(
          "EspRegisterClient",
          reinterpret_cast<FARPROC>(
              +[](ClientRegisterDescriptor* desc) -> EspResult {
                if (desc != nullptr) {
                  if (!g_mon->has_service_client_id) {
                    g_mon->service_client_id = desc->id;
                    g_mon->has_service_client_id = true;
                  }
                  if (desc->name != nullptr) {
                    g_mon->registered_names.emplace_back(desc->name);
                  }
                }
                return kOk;
              }));
      (void)api->BindExport(
          "EspUnregisterClient",
          reinterpret_cast<FARPROC>(+[](Guid* g) -> EspResult {
            ++g_mon->unreg_calls;
            if (g != nullptr) {
              if (g_mon->has_service_client_id &&
                  *g == g_mon->service_client_id) {
                return static_cast<EspResult>(0x800700AAu);  // ERROR_BUSY
              }
              g_mon->unregistered_ids.push_back(*g);
            }
            return kOk;
          }));
      (void)api->BindExport(
          "EspCloseEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            ++g_mon->close_queue_calls;
            return kOk;
          }));
      (void)api->BindExport(
          "EspClearEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            ++g_mon->clear_queue_calls;
            return g_mon->fail_clear_queue.load() ? esptool::esp::kAccessDenied
                                                  : kOk;
          }));
      (void)api->BindExport(
          "EspConnectEventQueueWithCallback",
          reinterpret_cast<FARPROC>(
              +[](void**, std::uint32_t, void* cb, void* ctx) -> EspResult {
                ++g_mon->cb_connect_calls;
                g_mon->saved_cb =
                    reinterpret_cast<void (*)(void*, void*)>(cb);
                g_mon->saved_ctx = ctx;
                return kOk;
              }));
      (void)api->BindExport(
          "EspDisconnectEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            ++g_mon->cb_disconnect_calls;
            return kOk;
          }));
      (void)api->BindExport(
          "EspArmEventNotification",
          reinterpret_cast<FARPROC>(+[](void**, void* notif) -> EspResult {
            if (g_mon->delivered.load() && g_mon->fail_rearm.load()) {
              return esptool::esp::kAccessDenied;
            }
            if (!g_mon->delivered.exchange(true) &&
                g_mon->saved_cb != nullptr) {
              auto cb = g_mon->saved_cb;
              void* ctx = g_mon->saved_ctx;
              if (g_mon->delivery_thread.joinable()) {
                g_mon->delivery_thread.join();
              }
              g_mon->delivery_thread = std::thread([cb, ctx, notif]() {
                // Delay delivery beyond two 50 ms polling intervals.
                Sleep(110);
                cb(notif, ctx);
              });
            }
            return kOk;
          }));
      (void)api->BindExport(
          "EspCompleteEventNotification",
          reinterpret_cast<FARPROC>(+[](void**, void*) -> EspResult {
            ++g_mon->complete_calls;
            return g_mon->fail_completion.load() ? esptool::esp::kAccessDenied
                                                 : kOk;
          }));
      (void)api->BindExport(
          "EspSetEventQueueStateChangeCallback",
          reinterpret_cast<FARPROC>(
              +[](void**, void*, void*, std::uint8_t,
                  std::uint8_t) -> EspResult {
                ++g_mon->state_cb_set_calls;
                if (g_mon->state_cb_active.exchange(true)) {
                  // Mimic wesp.sys STATUS_INVALID_DEVICE_STATE (0x8007139F)
                  // if a previous state callback was leaked!
                  return static_cast<EspResult>(0x8007139Fu);
                }
                return kOk;
              }));
      (void)api->BindExport(
          "EspRemoveEventQueueStateChangeCallback",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            ++g_mon->state_cb_remove_calls;
            g_mon->state_cb_active.store(false);
            return kOk;
          }));
      (void)api->BindExport(
          "EspUpdateRules",
          reinterpret_cast<FARPROC>(
              +[](void**, std::uint32_t, std::uint32_t,
                  const void*) -> EspResult {
                return g_mon->fail_update_rules.load()
                           ? esptool::esp::kAccessDenied
                           : kOk;
              }));
      (void)api->BindExport(
          "EspEnumerateRegisteredClients",
          reinterpret_cast<FARPROC>(+[](int* count, void** list) -> EspResult {
            if (g_mon->include_self_in_enum.load() &&
                g_mon->has_service_client_id) {
              *count = 3;
              auto* arr = static_cast<Guid*>(std::calloc(3, sizeof(Guid)));
              arr[0] = g_mon->service_client_id;
              arr[1].data1 = 0x10000001u;
              arr[2].data1 = 0x20000002u;
              *list = arr;
              return kOk;
            }
            *count = 2;
            auto* arr = static_cast<Guid*>(std::calloc(2, sizeof(Guid)));
            arr[0].data1 = 0x10000001u;
            arr[1].data1 = 0x20000002u;
            *list = arr;
            return kOk;
          }));
      (void)api->BindExport(
          "EspQueryClientDescriptor",
          reinterpret_cast<FARPROC>(
              +[](const Guid* g, void** out) -> EspResult {
                // Fail descriptor lookup on first client, succeed on second.
                if (g == nullptr || g->data1 == 0x10000001u) {
                  return esptool::esp::kAccessDenied;
                }
                auto* raw = static_cast<std::byte*>(
                    std::calloc(1, sizeof(ClientRegisterDescriptor) + 64));
                auto* desc = reinterpret_cast<ClientRegisterDescriptor*>(raw);
                desc->id = *g;
                auto* nbuf = reinterpret_cast<wchar_t*>(
                    raw + sizeof(ClientRegisterDescriptor));
                std::memcpy(nbuf, L"second-client", 14 * sizeof(wchar_t));
                desc->name = nbuf;
                *out = raw;
                return kOk;
              }));
      return api;
    };

    ProtectedService service(std::move(cfg));
    std::thread service_thread([&] { (void)service.Run(); });
    ServiceThreadGuard svc_guard{service, service_thread};
    REQUIRE(service.WaitUntilReady(5000));
    CHECK(on_ready_fired.load());

    auto send = [&](const Request& req, Response& resp) {
      PipeClient client;
      std::string err;
      REQUIRE(client.Connect(pipe_name, err));
      REQUIRE(client.Exchange(req, resp, err));
    };

    // Very first status request is already synchronously connected!
    {
      Request st;
      st.kind = RequestKind::Status;
      st.has_options = true;
      st.options.json = true;
      Response resp;
      send(st, resp);
      CHECK(resp.status == 0);
      CHECK(resp.payload.find("\"connected\":true") != std::string::npos);
    }

    // ipc monitor connects ONCE, accumulates notification delivered at 110ms,
    // emits both "received":1 and "notifications":1, and disconnects cleanly.
    {
      mon.cb_connect_calls = 0;
      mon.cb_disconnect_calls = 0;
      mon.complete_calls = 0;
      mon.delivered = false;
      Request mreq;
      mreq.kind = RequestKind::Monitor;
      mreq.has_options = true;
      mreq.options.json = true;
      mreq.options.duration_ms = 600;
      mreq.options.duration_set = true;
      mreq.options.max_notifications = 1;
      mreq.options.max_notifications_set = true;
      mreq.payload =
          "<esptool><rule name=\"m1\" event=\"ProcessCreate\" action=\"notify\"/></esptool>";
      Response mresp;
      send(mreq, mresp);
      if (mon.delivery_thread.joinable()) {
        mon.delivery_thread.join();
      }
      CHECK(mresp.status == 0);
      CHECK(mon.cb_connect_calls.load() == 1);
      CHECK(mon.cb_disconnect_calls.load() == 1);
      CHECK(mon.complete_calls.load() == 1);
      CHECK(mresp.payload.find("\"received\":1") != std::string::npos);
      CHECK(mresp.payload.find("\"notifications\":1") != std::string::npos);
    }

    // A no-queue request cannot prove zero delivery and must not reuse the
    // preceding successful result, even with the same long-lived connection.
    {
      Request req;
      req.kind = RequestKind::Monitor;
      req.has_options = true;
      req.options.json = true;
      req.options.duration_set = true;
      req.options.duration_ms = 10;
      req.options.expect_zero = true;
      req.payload =
          R"(<esptool><rule event="ProcessCreate" action="no-notify"/></esptool>)";
      Response reply;
      const auto removed = tracker.remove_all_rules_calls.load();
      const auto created = tracker.create_rule_calls.load();
      auto reject_before_install = [&]() {
        send(req, reply);
        CHECK(reply.status == esptool::esp::kInvalidArg);
        CHECK(tracker.remove_all_rules_calls.load() == removed);
        CHECK(tracker.create_rule_calls.load() == created);
      };
      reject_before_install();
      req.kind = RequestKind::Rules;
      req.options.duration_set = false;
      req.options.expect_zero = false;
      req.options.iocp = true;
      reject_before_install();
      req.options.iocp = false;
      req.options.queue_buffers_set = true;  // Explicit even at default count.
      reject_before_install();
      req.options.queue_buffers_set = false;
      req.options.clear_queue = true;
      reject_before_install();
      req.options.clear_queue = false;
      Request zero = req;
      zero.kind = RequestKind::Monitor;
      zero.options.expect_zero = true;
      zero.payload =
          R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)";
      zero.options.duration_ms = 0;
      send(zero, reply);
      CHECK(reply.status == esptool::esp::kInvalidArg);
      zero.options.duration_ms = 100;
      zero.options.max_notifications = 0;
      send(zero, reply);
      CHECK(reply.status == esptool::esp::kInvalidArg);
      CHECK(tracker.remove_all_rules_calls.load() == removed);
      CHECK(tracker.create_rule_calls.load() == created);
      send(req, reply);
      CHECK(reply.status == kOk);
      CHECK(reply.payload.find("\"notifications\":0") != std::string::npos);
      CHECK(reply.payload.find("\"first_failure\":\"0x00000000\"") != std::string::npos);
    }
    {
      Request req;
      req.kind = RequestKind::Monitor;
      req.has_options = true;
      req.options.json = true;
      req.options.duration_set = true;
      req.options.duration_ms = 600;
      req.options.max_notifications_set = true;
      req.options.max_notifications = 2;
      req.payload =
          R"(<esptool><rule name="m1" event="ProcessCreate" action="notify"/></esptool>)";
      for (bool completion : {true, false}) {
        mon.delivered = false;
        mon.fail_completion = completion;
        mon.fail_rearm = !completion;
        Response reply;
        send(req, reply);
        if (mon.delivery_thread.joinable()) {
          mon.delivery_thread.join();
        }
        CHECK(reply.status == esptool::esp::kAccessDenied);
        CHECK(reply.payload.find("\"received\":1") != std::string::npos);
        CHECK(reply.payload.find(completion ? "\"completed\":0" : "\"completed\":1") != std::string::npos);
        CHECK(reply.payload.find(completion ? "completion_failed" : "rearm_failed") != std::string::npos);
        CHECK(reply.payload.find(completion ? "\"rearm_failures\":0" : "\"rearm_failures\":1") != std::string::npos);
      }
      mon.fail_completion = false;
      mon.fail_rearm = false;
      const int removed = tracker.remove_all_rules_calls.load();
      const int created = tracker.create_rule_calls.load();
      mon.fail_clear_queue = true;
      req.kind = RequestKind::Rules;
      req.options.duration_set = false;
      req.options.clear_queue = true;
      Response reply;
      send(req, reply);
      CHECK(reply.status == esptool::esp::kAccessDenied);
      CHECK(tracker.remove_all_rules_calls.load() == removed);
      CHECK(tracker.create_rule_calls.load() == created);
      mon.fail_clear_queue = false;
    }

    // Two consecutive ipc rules --state-callback calls on persistent queue
    // clean up via EspRemoveEventQueueStateChangeCallback and both succeed!
    {
      mon.state_cb_set_calls = 0;
      mon.state_cb_remove_calls = 0;
      Request sc_req;
      sc_req.kind = RequestKind::Rules;
      sc_req.has_options = true;
      sc_req.options.json = true;
      sc_req.options.state_callback = "80:40";
      sc_req.payload =
          "<esptool><rule name=\"s1\" event=\"ProcessCreate\" action=\"notify\"/></esptool>";
      Response r1;
      Response r2;
      send(sc_req, r1);
      send(sc_req, r2);
      CHECK(r1.status == 0);
      CHECK(r2.status == 0);
      CHECK(mon.state_cb_set_calls.load() == 2);
      CHECK(mon.state_cb_remove_calls.load() == 2);
    }

    // ipc queues --clear-queue without --guid does NOT close persistent queue,
    // and propagates EspClearEventQueue failure.
    {
      mon.close_queue_calls = 0;
      mon.clear_queue_calls = 0;
      mon.fail_clear_queue = false;
      Request qreq;
      qreq.kind = RequestKind::Queues;
      qreq.has_options = true;
      qreq.options.json = true;
      qreq.options.clear_queue = true;
      Response qresp;
      send(qreq, qresp);
      CHECK(qresp.status == 0);
      CHECK(mon.clear_queue_calls.load() == 1);
      CHECK(mon.close_queue_calls.load() == 0);

      mon.fail_clear_queue = true;
      Response qfail;
      send(qreq, qfail);
      CHECK(qfail.status != 0);
      CHECK(mon.close_queue_calls.load() == 0);
      mon.fail_clear_queue = false;
    }

    // ipc clients --descriptor preserves 1:1 alignment when client[0] fails.
    {
      Request creq;
      creq.kind = RequestKind::Clients;
      creq.has_options = true;
      creq.options.json = true;
      creq.options.descriptor = true;
      Response cresp;
      send(creq, cresp);
      // client[0] descriptor lookup fails -> non-zero status, but JSON still preserves
      // 1:1 alignment: client[0] (0x10000001) has no name, client[1] (0x20000002) has "second-client".
      CHECK(cresp.status != 0);
      const std::size_t pos1 = cresp.payload.find("10000001");
      const std::size_t pos2 = cresp.payload.find("20000002");
      const std::size_t pos_name = cresp.payload.find("second-client");
      REQUIRE(pos1 != std::string::npos);
      REQUIRE(pos2 != std::string::npos);
      REQUIRE(pos_name != std::string::npos);
      CHECK(pos_name > pos2);
    }

    // rule mutations on ipc rules (empty XML) and
    // enable-rule/disable-rule emit "enabled"/"disabled" (NOT "removed").
    {
      Request en;
      en.kind = RequestKind::EnableRule;
      en.has_options = true;
      en.options.json = true;
      en.options.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      en.options.rule_id = "{AABBCCDD-1111-2222-3333-444455556666}";
      Response en_resp;
      send(en, en_resp);
      CHECK(en_resp.status == 0);
      CHECK(en_resp.payload.find("\"enabled\":true") != std::string::npos);
      CHECK(en_resp.payload.find("\"removed\"") == std::string::npos);

      Request dis = en;
      dis.kind = RequestKind::DisableRule;
      Response dis_resp;
      send(dis, dis_resp);
      CHECK(dis_resp.status == 0);
      CHECK(dis_resp.payload.find("\"disabled\":true") != std::string::npos);
      CHECK(dis_resp.payload.find("\"removed\"") == std::string::npos);

      Request rules_mut;
      rules_mut.kind = RequestKind::Rules;
      rules_mut.has_options = true;
      rules_mut.options.json = true;
      rules_mut.options.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      rules_mut.options.disable_rule = "{AABBCCDD-1111-2222-3333-444455556666}";
      Response rm_resp;
      send(rules_mut, rm_resp);
      CHECK(rm_resp.status == 0);
      CHECK(rm_resp.payload.find("\"disabled\":true") != std::string::npos);
    }

    // empty --client-name rejected; persisted XML under ipc rules keeps
    // client registered; failed PersistRules reverts to unregister-on-disconnect.
    {
      Request empty_name;
      empty_name.kind = RequestKind::Rules;
      empty_name.has_options = true;
      empty_name.options.json = true;
      empty_name.options.client_name = "";
      empty_name.options.client_name_set = true;
      empty_name.payload =
          "<esptool><rule name=\"r\" event=\"ProcessCreate\" action=\"no-notify\"/></esptool>";
      Response en_resp;
      send(empty_name, en_resp);
      CHECK(en_resp.status != 0);

      mon.unreg_calls = 0;
      Request persist_xml;
      persist_xml.kind = RequestKind::Rules;
      persist_xml.has_options = true;
      persist_xml.options.json = true;
      persist_xml.payload =
          "<esptool><client name=\"xml-persisted\" altitude=\"385300\"/>"
          "<rule name=\"p\" event=\"ProcessCreate\" lifetime=\"persisted\" action=\"no-notify\"/></esptool>";
      Response p_resp;
      send(persist_xml, p_resp);
      CHECK(p_resp.status == 0);
      CHECK(mon.unreg_calls.load() == 0);

      mon.unreg_calls = 0;
      mon.fail_update_rules = true;
      Request persist_fail;
      persist_fail.kind = RequestKind::PersistRules;
      persist_fail.has_options = true;
      persist_fail.options.json = true;
      persist_fail.payload =
          "<esptool><rule name=\"pf\" event=\"ProcessCreate\" action=\"no-notify\"/></esptool>";
      Response pf_resp;
      send(persist_fail, pf_resp);
      mon.fail_update_rules = false;
      CHECK(pf_resp.status != 0);
      CHECK(mon.unreg_calls.load() == 1);
    }

    // exports ok:false on partial mock,
    // invalid lifetime rejected, unknown call-one export rejected, collections --open
    // with custom ops without --guid rejected.
    {
      Request exp;
      exp.kind = RequestKind::Exports;
      exp.has_options = true;
      exp.options.json = true;
      Response exp_resp;
      send(exp, exp_resp);
      CHECK(exp_resp.status == 0);
      CHECK(exp_resp.payload.find("\"ok\":false") != std::string::npos);

      Request bad_lt;
      bad_lt.kind = RequestKind::EnumRules;
      bad_lt.has_options = true;
      bad_lt.options.json = true;
      bad_lt.options.collection_lifetime = 9;
      bad_lt.options.lifetime_set = true;
      Response lt_resp;
      send(bad_lt, lt_resp);
      CHECK(lt_resp.status != 0);
      CHECK(lt_resp.payload.find("\"ok\":false") != std::string::npos);

      Request bad_call;
      bad_call.kind = RequestKind::CallOne;
      bad_call.has_options = true;
      bad_call.options.json = true;
      bad_call.options.call_one_target = "EspDoesNotExist123";
      Response bc_resp;
      send(bad_call, bc_resp);
      CHECK(bc_resp.status == esptool::esp::kInvalidArg);
      CHECK(bc_resp.payload.find("\"ok\":false") != std::string::npos);

      Request bad_col;
      bad_col.kind = RequestKind::Collections;
      bad_col.has_options = true;
      bad_col.options.json = true;
      bad_col.options.open_collection = true;
      bad_col.options.collection_add = {"foo"};
      Response col_resp;
      send(bad_col, col_resp);
      CHECK(col_resp.status == esptool::esp::kInvalidArg);
    }

    // ipc unregister --all skips service's own ClientId.
    {
      mon.include_self_in_enum = true;
      mon.unreg_calls = 0;
      mon.unregistered_ids.clear();
      Request ureq;
      ureq.kind = RequestKind::Unregister;
      ureq.has_options = true;
      ureq.options.json = true;
      ureq.options.all = true;
      Response uresp;
      send(ureq, uresp);
      mon.include_self_in_enum = false;
      CHECK(uresp.status == 0);
      CHECK(mon.unreg_calls.load() == 2);
    }

    service.RequestStop();
    service_thread.join();
    if (mon.delivery_thread.joinable()) {
      mon.delivery_thread.join();
    }
    g_mon = nullptr;
    g_svc_mock = nullptr;
  }
}

TEST_CASE("ProtectedService isolates RequestKind::Exercise and CallOne from persistent session and propagates PumpNotifications errors") {
  using namespace esptool::esp;

  struct IsolationMockState {
    std::atomic<std::uintptr_t> seed{0xA000};
    void* persistent_client = nullptr;
    void* persistent_queue = nullptr;
    Guid persistent_client_id{};
    bool has_persistent_client = false;

    std::atomic<int> client_connects{0};
    std::atomic<int> client_disconnects{0};
    std::atomic<int> client_unregisters{0};
    std::atomic<int> queue_creates{0};
    std::atomic<int> queue_opens{0};
    std::atomic<int> queue_closes{0};
    std::atomic<bool> persistent_queue_connected{false};
    std::atomic<int> persistent_queue_mutated_during_probe{0};
    std::atomic<int> persistent_client_mutated_during_probe{0};
    std::atomic<bool> probe_phase{false};

    std::atomic<EspResult> clear_override{kOk};
    std::atomic<EspResult> connect_cb_override{kOk};
    std::atomic<EspResult> connect_iocp_override{kOk};
    std::atomic<EspResult> arm_override{kOk};

    void (*saved_cb)(void*, void*) = nullptr;
    void* saved_ctx = nullptr;
    std::atomic<bool> delivered{false};
    std::thread delivery_thread;

    void* NextHandle() noexcept {
      return reinterpret_cast<void*>(++seed);
    }
  };
  static IsolationMockState* g_iso = nullptr;
  IsolationMockState iso;
  g_iso = &iso;

  ConcurrencyMockTracker tracker;
  g_svc_mock = &tracker;

  const std::wstring pipe_name =
      L"esptool-ut-svc-iso-" + std::to_wstring(GetCurrentProcessId());
  ServiceConfig cfg;
  cfg.service_name = L"esptool-ut-iso";
  cfg.pipe_name = pipe_name;
  cfg.provision = false;
  cfg.require_system_tcb = false;
  cfg.pipe_connect_timeout_ms = 500;
  cfg.pipe_io_timeout_ms = 2000;
  cfg.api_factory = [](const std::wstring& dll) {
    auto api = MakeServiceMockApi(dll, nullptr);
    (void)api->BindExport(
        "EspRegisterClient",
        reinterpret_cast<FARPROC>(
            +[](ClientRegisterDescriptor* desc) -> EspResult {
              if (desc != nullptr && !g_iso->has_persistent_client) {
                g_iso->persistent_client_id = desc->id;
                g_iso->has_persistent_client = true;
              }
              return kOk;
            }));
    (void)api->BindExport(
        "EspConnectClient",
        reinterpret_cast<FARPROC>(+[](Guid*, void** out) -> EspResult {
          ++g_iso->client_connects;
          void* h = g_iso->NextHandle();
          if (g_iso->persistent_client == nullptr) {
            g_iso->persistent_client = h;
          }
          *out = h;
          return kOk;
        }));
    (void)api->BindExport(
        "EspDisconnectClient",
        reinterpret_cast<FARPROC>(+[](void** client) -> EspResult {
          if (client == nullptr) {
            return kInvalidArg;
          }
          ++g_iso->client_disconnects;
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(client) == g_iso->persistent_client) {
            ++g_iso->persistent_client_mutated_during_probe;
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspUnregisterClient",
        reinterpret_cast<FARPROC>(+[](Guid* id) -> EspResult {
          ++g_iso->client_unregisters;
          if (id != nullptr && g_iso->probe_phase.load() &&
              *id == g_iso->persistent_client_id) {
            ++g_iso->persistent_client_mutated_during_probe;
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspCreateEventQueue",
        reinterpret_cast<FARPROC>(+[](void** client, void*, void** out) -> EspResult {
          ++g_iso->queue_creates;
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(client) == g_iso->persistent_client) {
            ++g_iso->persistent_client_mutated_during_probe;
          }
          void* h = g_iso->NextHandle();
          if (g_iso->persistent_queue == nullptr) {
            g_iso->persistent_queue = h;
          }
          *out = h;
          return kOk;
        }));
    (void)api->BindExport(
        "EspOpenEventQueue",
        reinterpret_cast<FARPROC>(+[](void** client, const Guid*, void** out) -> EspResult {
          ++g_iso->queue_opens;
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(client) == g_iso->persistent_client) {
            ++g_iso->persistent_client_mutated_during_probe;
          }
          if (out != nullptr) {
            *out = g_iso->NextHandle();
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspCloseEventQueue",
        reinterpret_cast<FARPROC>(+[](void** queue) -> EspResult {
          if (queue == nullptr) {
            return kInvalidArg;
          }
          ++g_iso->queue_closes;
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(queue) == g_iso->persistent_queue) {
            ++g_iso->persistent_queue_mutated_during_probe;
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspRemoveAllRulesForClient",
        reinterpret_cast<FARPROC>(+[](void** client) -> EspResult {
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(client) == g_iso->persistent_client) {
            ++g_iso->persistent_client_mutated_during_probe;
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspClearEventQueue",
        reinterpret_cast<FARPROC>(+[](void** queue) -> EspResult {
          if (g_iso->probe_phase.load() &&
              static_cast<void*>(queue) == g_iso->persistent_queue) {
            ++g_iso->persistent_queue_mutated_during_probe;
          }
          return g_iso->clear_override.load();
        }));
    (void)api->BindExport(
        "EspConnectEventQueueWithCallback",
        reinterpret_cast<FARPROC>(
            +[](void** queue, std::uint32_t, void* cb, void* ctx) -> EspResult {
              if (queue == nullptr) {
                return kInvalidArg;
              }
              const EspResult ov = g_iso->connect_cb_override.load();
              if (ov != kOk) {
                return ov;
              }
              if (static_cast<void*>(queue) == g_iso->persistent_queue) {
                if (g_iso->probe_phase.load()) {
                  ++g_iso->persistent_queue_mutated_during_probe;
                }
                // Mimic real wesp.sys: connecting an already-connected queue fails
                // with ERROR_INVALID_STATE (0x8007139F).
                if (g_iso->persistent_queue_connected.exchange(true)) {
                  return kInvalidState;
                }
                g_iso->saved_cb = reinterpret_cast<void (*)(void*, void*)>(cb);
                g_iso->saved_ctx = ctx;
              }
              return kOk;
            }));
    (void)api->BindExport(
        "EspConnectEventQueueWithIocp",
        reinterpret_cast<FARPROC>(
            +[](void** queue, std::uint32_t, HANDLE* out_iocp) -> EspResult {
              if (queue == nullptr || out_iocp == nullptr) {
                return kInvalidArg;
              }
              const EspResult ov = g_iso->connect_iocp_override.load();
              if (ov != kOk) {
                return ov;
              }
              if (static_cast<void*>(queue) == g_iso->persistent_queue) {
                if (g_iso->probe_phase.load()) {
                  ++g_iso->persistent_queue_mutated_during_probe;
                }
                if (g_iso->persistent_queue_connected.exchange(true)) {
                  return kInvalidState;
                }
              }
              *out_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
              return *out_iocp != nullptr ? kOk : kFail;
            }));
    (void)api->BindExport(
        "EspDisconnectEventQueue",
        reinterpret_cast<FARPROC>(+[](void** queue) -> EspResult {
          if (queue == nullptr) {
            return kInvalidArg;
          }
          if (static_cast<void*>(queue) == g_iso->persistent_queue) {
            if (g_iso->probe_phase.load()) {
              ++g_iso->persistent_queue_mutated_during_probe;
            }
            g_iso->persistent_queue_connected.store(false);
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspArmEventNotification",
        reinterpret_cast<FARPROC>(+[](void** queue, void* notif) -> EspResult {
          if (queue == nullptr || notif == nullptr) {
            return kInvalidArg;
          }
          const EspResult ov = g_iso->arm_override.load();
          if (ov != kOk) {
            return ov;
          }
          if (static_cast<void*>(queue) == g_iso->persistent_queue &&
              !g_iso->delivered.exchange(true) && g_iso->saved_cb != nullptr) {
            auto cb = g_iso->saved_cb;
            void* ctx = g_iso->saved_ctx;
            if (g_iso->delivery_thread.joinable()) {
              g_iso->delivery_thread.join();
            }
            g_iso->delivery_thread = std::thread([cb, ctx, notif]() {
              Sleep(20);
              cb(notif, ctx);
            });
          }
          return kOk;
        }));
    (void)api->BindExport(
        "EspCompleteEventNotification",
        reinterpret_cast<FARPROC>(+[](void*) -> EspResult { return kOk; }));
    return api;
  };

  ProtectedService service(std::move(cfg));
  std::thread service_thread([&] { (void)service.Run(); });
  ServiceThreadGuard svc_guard{service, service_thread};
  REQUIRE(service.WaitUntilReady(5000));
  REQUIRE(iso.persistent_client != nullptr);
  REQUIRE(iso.persistent_queue != nullptr);

  auto send = [&](const Request& req, Response& resp) {
    PipeClient client;
    std::string err;
    REQUIRE(client.Connect(pipe_name, err));
    REQUIRE(client.Exchange(req, resp, err));
  };

  // 1. Run RequestKind::Exercise (in-process) and RequestKind::CallOne probes.
  //    They MUST execute against isolated temporary sessions and NEVER touch the
  //    persistent service client or queue handle.
  iso.probe_phase.store(true);
  {
    Request ex;
    ex.kind = RequestKind::Exercise;
    ex.has_options = true;
    ex.options.json = true;
    Response ex_resp;
    send(ex, ex_resp);
    CHECK(ex_resp.status == 0);
    CHECK(ex_resp.payload.find("\"command\":\"exercise\"") != std::string::npos);

    Request c1;
    c1.kind = RequestKind::CallOne;
    c1.has_options = true;
    c1.options.json = true;
    c1.options.call_one_target = "EspClearEventQueue";
    Response c1_resp;
    send(c1, c1_resp);
    CHECK(c1_resp.status == 0);
    CHECK(c1_resp.payload.find("\"export\":\"EspClearEventQueue\"") !=
          std::string::npos);

    // A failing API return with NT error bits is still an API result.
    const auto raw_failure = static_cast<EspResult>(0xC0000001u);
    iso.clear_override.store(raw_failure);
    send(c1, c1_resp);
    CHECK(c1_resp.status == raw_failure);
    CHECK(c1_resp.payload.find("\"fault\":false") != std::string::npos);
    send(ex, ex_resp);
    CHECK(ex_resp.status == kOk);
    CHECK(ex_resp.payload.find("\"seh_fault_count\":0") != std::string::npos);
    CHECK(ex_resp.payload.find("0xC0000001") != std::string::npos);
    iso.clear_override.store(kOk);

    Request c2 = c1;
    c2.options.call_one_target = "EspDisconnectEventQueue";
    Response c2_resp;
    send(c2, c2_resp);
    CHECK(c2_resp.status == 0);

    Request c3 = c1;
    c3.options.call_one_target = "EspRemoveAllRulesForClient";
    Response c3_resp;
    send(c3, c3_resp);
    CHECK(c3_resp.status == 0);
  }
  iso.probe_phase.store(false);

  CHECK(iso.persistent_queue_mutated_during_probe.load() == 0);
  CHECK(iso.persistent_client_mutated_during_probe.load() == 0);
  CHECK_FALSE(iso.persistent_queue_connected.load());

  // 2. Subsequent RequestKind::Monitor on the persistent service session MUST
  //    succeed cleanly and receive the notification.
  const char* kMonXml =
      "<esptool><rule name=\"m1\" event=\"ProcessCreate\" action=\"notify\"/></esptool>";
  {
    iso.delivered.store(false);
    Request mreq;
    mreq.kind = RequestKind::Monitor;
    mreq.has_options = true;
    mreq.options.json = true;
    mreq.options.duration_ms = 500;
    mreq.options.duration_set = true;
    mreq.options.max_notifications = 1;
    mreq.options.max_notifications_set = true;
    mreq.payload = kMonXml;
    Response mresp;
    send(mreq, mresp);
    if (iso.delivery_thread.joinable()) {
      iso.delivery_thread.join();
    }
    CHECK(mresp.status == 0);
    CHECK(mresp.payload.find("\"received\":1") != std::string::npos);
    CHECK_FALSE(iso.persistent_queue_connected.load());
  }

  // 3. PumpNotifications error propagation: ConnectQueueToCallback,
  //    ConnectQueueToIocp, and ArmNotifications failures MUST propagate their
  //    exact EspResult (NEVER disguised as kTimeout 0x800705B4 or masked as kOk
  //    by allow_zero / expect_zero).
  {
    iso.connect_cb_override.store(kInvalidState);
    Request mreq;
    mreq.kind = RequestKind::Monitor;
    mreq.has_options = true;
    mreq.options.json = true;
    mreq.options.duration_ms = 500;
    mreq.options.duration_set = true;
    mreq.options.max_notifications = 1;
    mreq.options.max_notifications_set = true;
    mreq.payload = kMonXml;
    Response r_cb;
    send(mreq, r_cb);
    CHECK(r_cb.status == kInvalidState);
    CHECK(r_cb.status != kTimeout);

    // Even with allow_zero / expect_zero, a failed queue connect MUST fail.
    mreq.options.allow_zero = true;
    Response r_cb_az;
    send(mreq, r_cb_az);
    CHECK(r_cb_az.status == kInvalidState);
    mreq.options.allow_zero = false;
    iso.connect_cb_override.store(kOk);

    iso.connect_iocp_override.store(kAccessDenied);
    mreq.options.iocp = true;
    Response r_iocp;
    send(mreq, r_iocp);
    CHECK(r_iocp.status == kAccessDenied);
    CHECK(r_iocp.status != kTimeout);
    mreq.options.iocp = false;
    iso.connect_iocp_override.store(kOk);

    iso.arm_override.store(kOutOfMemory);
    Response r_arm;
    send(mreq, r_arm);
    CHECK(r_arm.status == kOutOfMemory);
    CHECK(r_arm.status != kTimeout);
    CHECK_FALSE(iso.persistent_queue_connected.load());
    iso.arm_override.store(kOk);
  }

  service.RequestStop();
  service_thread.join();
  if (iso.delivery_thread.joinable()) {
    iso.delivery_thread.join();
  }
  CHECK(iso.client_connects.load() == iso.client_disconnects.load());
  CHECK(iso.queue_creates.load() + iso.queue_opens.load() ==
        iso.queue_closes.load());
  g_iso = nullptr;
  g_svc_mock = nullptr;
}
