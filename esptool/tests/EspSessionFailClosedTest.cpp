#include <doctest.h>

#include "esp/EspApi.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspSession.h"
#include "model/RuleDocument.h"
#include "model/RuleParser.h"
#include "util/UniqueHandle.h"

#include <Windows.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace esptool::esp;
using esptool::UniqueHandle;
using esptool::model::ClientSpec;
using esptool::model::CollectionSpec;
using esptool::model::RuleDocument;

namespace {

[[nodiscard]] bool HasWarning(const EspSession& session,
                              std::string_view needle) {
  for (const std::string& warning : session.Warnings()) {
    if (warning.find(needle) != std::string::npos) {
      return true;
    }
  }
  return false;
}

struct MockRuntime {
  int alloc_buffers = 0;
  int freed_buffers = 0;
  int create_file_id_calls = 0;
  int create_stream_id_calls = 0;
  int open_queue_calls = 0;
  int close_queue_calls = 0;
  std::uint32_t last_iocp_threads = 0xFFFFFFFFu;
  HANDLE created_iocp = nullptr;
  const void* last_obj_ctx_target = nullptr;
  const void* last_obj_enum_target = nullptr;
  EspContextKeyUpdateRaw last_ctx_update{};
  EspCollectionDescriptorRaw last_collection_desc{};
  std::uint32_t last_collection_update_flags = 0;
  std::uint32_t last_collection_update_count = 0;
  std::uint32_t last_collection_update_op = 0;
  int current_collection_type = static_cast<int>(kCollectionTypeString);
  bool fail_update_collection = false;
  int close_collection_calls = 0;
  EspSession::QueueStateChangeAbi state_change_cb = nullptr;
  void* state_change_ctx = nullptr;
  std::uint8_t last_mem_threshold = 0;
  std::uint8_t last_rec_threshold = 0;
  int remove_state_cb_calls = 0;
  std::vector<void*> completed_notifications;
  std::vector<void*> armed_notifications;
  std::vector<std::string> sequence;
  bool return_empty_enum = false;
  int next_handle_seed = 0x1000;
  int next_notif_seed = 0;
  std::array<std::array<std::byte, 64>, 4> notif_Pool{};

  void* NextHandle() noexcept {
    const auto v = static_cast<std::uintptr_t>(++next_handle_seed);
    return reinterpret_cast<void*>(v);
  }
};

MockRuntime* g_mock = nullptr;

void* AllocMockBytes(std::size_t bytes) {
  ++g_mock->alloc_buffers;
  void* mem = std::calloc(1, bytes);
  return mem;
}

void __fastcall MockFreeMemory(void* ptr) {
  if (ptr != nullptr) {
    ++g_mock->freed_buffers;
    g_mock->sequence.emplace_back("EspFreeMemory");
    std::free(ptr);
  }
}

EspResult __fastcall MockRegisterClient(ClientRegisterDescriptor*) {
  g_mock->sequence.emplace_back("EspRegisterClient");
  return kOk;
}

EspResult __fastcall MockConnectClient(Guid*, void** out) {
  g_mock->sequence.emplace_back("EspConnectClient");
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockDisconnectClient(void**) {
  g_mock->sequence.emplace_back("EspDisconnectClient");
  return kOk;
}

EspResult __fastcall MockUnregisterClient(Guid*) {
  g_mock->sequence.emplace_back("EspUnregisterClient");
  return kOk;
}

EspResult __fastcall MockCreateQueue(void**, void* raw_desc, void** out) {
  const auto* desc = static_cast<const EventQueueDescriptor*>(raw_desc);
  if (desc == nullptr || desc->queue_type != 1 ||
      desc->notification_version != 1) {
    return kInvalidArg;
  }
  g_mock->sequence.emplace_back("EspCreateEventQueue");
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockOpenQueue(void**, Guid*, void** out) {
  ++g_mock->open_queue_calls;
  g_mock->sequence.emplace_back("EspOpenEventQueue");
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockCloseQueue(void**) {
  ++g_mock->close_queue_calls;
  g_mock->sequence.emplace_back("EspCloseEventQueue");
  return kOk;
}

EspResult __fastcall MockConnectQueueIocp(void** queue,
                                          std::uint32_t max_threads,
                                          HANDLE* out_iocp) {
  if (queue == nullptr || out_iocp == nullptr) {
    return kInvalidArg;
  }
  g_mock->last_iocp_threads = max_threads;
  g_mock->sequence.emplace_back("EspConnectEventQueueWithIocp");
  HANDLE port =
      CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, max_threads);
  g_mock->created_iocp = port;
  *out_iocp = port;
  return port != nullptr ? kOk : kFail;
}

void* __stdcall MockAllocateNotification() {
  const int idx = g_mock->next_notif_seed++;
  g_mock->sequence.emplace_back("EspAllocateEventNotification");
  return g_mock->notif_Pool[static_cast<std::size_t>(idx % 4)].data();
}

EspResult __fastcall MockArmNotification(void**, void* notif) {
  g_mock->armed_notifications.push_back(notif);
  g_mock->sequence.emplace_back("EspArmEventNotification");
  return kOk;
}

EspResult __fastcall MockCompleteNotification(void* notif) {
  g_mock->completed_notifications.push_back(notif);
  g_mock->sequence.emplace_back("EspCompleteEventNotification");
  return kOk;
}

void __fastcall MockFreeNotification(void*) {
  g_mock->sequence.emplace_back("EspFreeEventNotification");
}

EspResult __fastcall MockEnumerateClients(int* count, void** list) {
  if (g_mock->return_empty_enum) {
    *count = 0;
    *list = nullptr;
    return kOk;
  }
  *count = 2;
  auto* arr = static_cast<Guid*>(AllocMockBytes(sizeof(Guid) * 2));
  arr[0].data1 = 0xAA;
  arr[1].data1 = 0xBB;
  *list = arr;
  return kOk;
}

EspResult __fastcall MockQueryClientDescriptor(Guid* id, void** out) {
  const std::size_t total = sizeof(ClientRegisterDescriptor) + 64;
  auto* block = static_cast<std::byte*>(AllocMockBytes(total));
  auto* desc = reinterpret_cast<ClientRegisterDescriptor*>(block);
  auto* name_buf = reinterpret_cast<wchar_t*>(
      block + sizeof(ClientRegisterDescriptor));
  auto* alt_buf = name_buf + 16;
  wcscpy_s(name_buf, 16, L"mock-client");
  wcscpy_s(alt_buf, 16, L"385000");
  desc->id = *id;
  desc->name = name_buf;
  desc->altitude = alt_buf;
  *out = desc;
  return kOk;
}

EspResult __fastcall MockEnumerateRuleIds(void**, int, int* count,
                                          void** list) {
  *count = 1;
  auto* arr = static_cast<Guid*>(AllocMockBytes(sizeof(Guid)));
  arr[0].data1 = 0x1111;
  *list = arr;
  return kOk;
}

EspResult __fastcall MockEnumerateAllRules(void**, int* count, void** list) {
  *count = 1;
  auto* arr = static_cast<Guid*>(AllocMockBytes(sizeof(Guid)));
  arr[0].data1 = 0x2222;
  *list = arr;
  return kOk;
}

EspResult __fastcall MockCreateProcessRef(void**, int, void** out) {
  g_mock->sequence.emplace_back("EspCreateProcessReference");
  *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xCAFE1000u));
  return kOk;
}

EspResult __fastcall MockGetObjectFromRef(void** ref, void** out_view) {
  if (ref != reinterpret_cast<void**>(static_cast<std::uintptr_t>(0xCAFE1000u))) {
    return kInvalidArg;
  }
  *out_view = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xBEEF2000u));
  return kOk;
}

EspResult __fastcall MockCloseObjectRef(void**) {
  g_mock->sequence.emplace_back("EspCloseEventObjectReference");
  return kOk;
}

EspResult __fastcall MockCreateFileIdRef(void**, const Guid*, const void*,
                                         void** out) {
  ++g_mock->create_file_id_calls;
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockCreateStreamByIdRef(void**, const Guid*, const void*,
                                             const wchar_t*, void** out) {
  ++g_mock->create_stream_id_calls;
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockSetClientContextKey(void**, const void* raw_upd) {
  if ((reinterpret_cast<std::uintptr_t>(raw_upd) & 7u) != 0) {
    return kInvalidArg;
  }
  g_mock->last_ctx_update =
      *static_cast<const EspContextKeyUpdateRaw*>(raw_upd);
  return kOk;
}

EspResult __fastcall MockEnumClientContextKeys(void**, int* count,
                                               void** out_keys) {
  *count = 1;
  auto* info = static_cast<EspContextKeyInfoRaw*>(
      AllocMockBytes(sizeof(EspContextKeyInfoRaw)));
  info->key_id = g_mock->last_ctx_update.key_id;
  info->lifetime = g_mock->last_ctx_update.lifetime;
  info->value_type = kContextKeyValueUint64;
  info->value.u64_val = g_mock->last_ctx_update.value.u64_val;
  *out_keys = info;
  return kOk;
}

EspResult __fastcall MockSetObjectContextKey(const void* target,
                                             const void* raw_upd) {
  g_mock->last_obj_ctx_target = target;
  if ((reinterpret_cast<std::uintptr_t>(raw_upd) & 7u) != 0) {
    return kInvalidArg;
  }
  g_mock->last_ctx_update =
      *static_cast<const EspContextKeyUpdateRaw*>(raw_upd);
  return kOk;
}

EspResult __fastcall MockEnumObjectContextKeys(const void* target, int* count,
                                               void** out_keys) {
  g_mock->last_obj_enum_target = target;
  *count = 1;
  auto* info = static_cast<EspContextKeyInfoRaw*>(
      AllocMockBytes(sizeof(EspContextKeyInfoRaw)));
  info->key_id = 1;
  info->lifetime = 1;
  info->value_type = kContextKeyValueUint64;
  info->value.u64_val = kDefaultContextKeyValue;
  *out_keys = info;
  return kOk;
}

EspResult __fastcall MockCreateCollection(void**, const void* raw_desc,
                                          void** out) {
  g_mock->last_collection_desc =
      *static_cast<const EspCollectionDescriptorRaw*>(raw_desc);
  g_mock->current_collection_type =
      static_cast<int>(g_mock->last_collection_desc.collection_type);
  g_mock->sequence.emplace_back("EspCreateCollection");
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockOpenCollection(void**, const Guid*, void** out) {
  g_mock->sequence.emplace_back("EspOpenCollection");
  *out = g_mock->NextHandle();
  return kOk;
}

EspResult __fastcall MockGetCollectionType(void** col, int* out_type) {
  if (col == nullptr || out_type == nullptr) {
    return kInvalidArg;
  }
  *out_type = g_mock->current_collection_type;
  return kOk;
}

EspResult __fastcall MockCloseCollection(void**) {
  ++g_mock->close_collection_calls;
  g_mock->sequence.emplace_back("EspCloseCollection");
  return kOk;
}

EspResult __fastcall MockUpdateCollection(void** col, unsigned flags,
                                          unsigned entry_count,
                                          const void* entries) {
  if (g_mock->fail_update_collection) {
    return kInvalidArg;
  }
  // Exact espclient.dll id=1077 & id=235 ABI enforcement:
  // non-null collection, flags <= 1, entry_count >= 1, 8-byte aligned entries.
  if (col == nullptr || flags > kCollectionUpdateFlagRemoveAllExisting ||
      entry_count == 0 || entries == nullptr ||
      (reinterpret_cast<std::uintptr_t>(entries) & 7u) != 0) {
    return kInvalidArg;
  }
  const auto op = *static_cast<const std::uint32_t*>(entries);
  if (op != esptool::esp::kCollectionUpdateAdd &&
      op != esptool::esp::kCollectionUpdateRemove) {
    return kInvalidArg;
  }
  if (g_mock->current_collection_type ==
      static_cast<int>(esptool::esp::kCollectionTypeBinary)) {
    const auto* bin =
        static_cast<const esptool::esp::CollectionBinaryUpdateEntry*>(entries);
    if (bin->data == nullptr) {
      return kInvalidArg;
    }
  } else if (g_mock->current_collection_type ==
             static_cast<int>(esptool::esp::kCollectionTypeString)) {
    const auto* str =
        static_cast<const esptool::esp::CollectionUpdateEntry*>(entries);
    if (str->utf16_bytes > 0 && str->text == nullptr) {
      return kInvalidArg;
    }
  }
  g_mock->last_collection_update_flags = flags;
  g_mock->last_collection_update_count = entry_count;
  g_mock->last_collection_update_op = op;
  return kOk;
}

EspResult __fastcall MockEnumCollectionIds(void**, int lifetime, int* count,
                                           void** out) {
  *count = 1;
  auto* g = static_cast<Guid*>(AllocMockBytes(sizeof(Guid)));
  g->data1 = static_cast<std::uint32_t>(lifetime);
  *out = g;
  return kOk;
}

EspResult __fastcall MockEnumEventQueueIds(void**, int lifetime, int* count,
                                           void** out) {
  *count = 1;
  auto* g = static_cast<Guid*>(AllocMockBytes(sizeof(Guid)));
  g->data1 = static_cast<std::uint32_t>(0x900 + lifetime);
  *out = g;
  return kOk;
}

EspResult __fastcall MockSetStateChangeCallback(void**, void* cb, void* ctx,
                                                std::uint8_t mem_pct,
                                                std::uint8_t rec_pct) {
  g_mock->state_change_cb =
      reinterpret_cast<EspSession::QueueStateChangeAbi>(cb);
  g_mock->state_change_ctx = ctx;
  g_mock->last_mem_threshold = mem_pct;
  g_mock->last_rec_threshold = rec_pct;
  g_mock->sequence.emplace_back("EspSetEventQueueStateChangeCallback");
  return kOk;
}

EspResult __fastcall MockRemoveStateChangeCallback(void**) {
  ++g_mock->remove_state_cb_calls;
  g_mock->state_change_cb = nullptr;
  g_mock->state_change_ctx = nullptr;
  g_mock->sequence.emplace_back("EspRemoveEventQueueStateChangeCallback");
  return kOk;
}

void BindMockApi(EspApi& api) {
  (void)api.BindExport("EspFreeMemory",
                       reinterpret_cast<FARPROC>(&MockFreeMemory));
  (void)api.BindExport("EspRegisterClient",
                       reinterpret_cast<FARPROC>(&MockRegisterClient));
  (void)api.BindExport("EspConnectClient",
                       reinterpret_cast<FARPROC>(&MockConnectClient));
  (void)api.BindExport("EspDisconnectClient",
                       reinterpret_cast<FARPROC>(&MockDisconnectClient));
  (void)api.BindExport("EspUnregisterClient",
                       reinterpret_cast<FARPROC>(&MockUnregisterClient));
  (void)api.BindExport("EspCreateEventQueue",
                       reinterpret_cast<FARPROC>(&MockCreateQueue));
  (void)api.BindExport("EspOpenEventQueue",
                       reinterpret_cast<FARPROC>(&MockOpenQueue));
  (void)api.BindExport("EspCloseEventQueue",
                       reinterpret_cast<FARPROC>(&MockCloseQueue));
  (void)api.BindExport("EspSetEventQueueStateChangeCallback",
                       reinterpret_cast<FARPROC>(&MockSetStateChangeCallback));
  (void)api.BindExport("EspRemoveEventQueueStateChangeCallback",
                       reinterpret_cast<FARPROC>(&MockRemoveStateChangeCallback));
  (void)api.BindExport("EspConnectEventQueueWithIocp",
                       reinterpret_cast<FARPROC>(&MockConnectQueueIocp));
  (void)api.BindExport("EspAllocateEventNotification",
                       reinterpret_cast<FARPROC>(&MockAllocateNotification));
  (void)api.BindExport("EspArmEventNotification",
                       reinterpret_cast<FARPROC>(&MockArmNotification));
  (void)api.BindExport("EspCompleteEventNotification",
                       reinterpret_cast<FARPROC>(&MockCompleteNotification));
  (void)api.BindExport("EspFreeEventNotification",
                       reinterpret_cast<FARPROC>(&MockFreeNotification));
  (void)api.BindExport("EspEnumerateRegisteredClients",
                       reinterpret_cast<FARPROC>(&MockEnumerateClients));
  (void)api.BindExport("EspEnumerateConnectedClients",
                       reinterpret_cast<FARPROC>(&MockEnumerateClients));
  (void)api.BindExport("EspQueryClientDescriptor",
                       reinterpret_cast<FARPROC>(&MockQueryClientDescriptor));
  (void)api.BindExport("EspEnumerateRuleIds",
                       reinterpret_cast<FARPROC>(&MockEnumerateRuleIds));
  (void)api.BindExport("EspEnumerateAllRulesForClient",
                       reinterpret_cast<FARPROC>(&MockEnumerateAllRules));
  (void)api.BindExport("EspCreateProcessReference",
                       reinterpret_cast<FARPROC>(&MockCreateProcessRef));
  (void)api.BindExport("EspGetEventObjectFromReference",
                       reinterpret_cast<FARPROC>(&MockGetObjectFromRef));
  (void)api.BindExport("EspCloseEventObjectReference",
                       reinterpret_cast<FARPROC>(&MockCloseObjectRef));
  (void)api.BindExport("EspCreateFileReferenceById",
                       reinterpret_cast<FARPROC>(&MockCreateFileIdRef));
  (void)api.BindExport("EspCreateFileStreamReferenceById",
                       reinterpret_cast<FARPROC>(&MockCreateStreamByIdRef));
  (void)api.BindExport("EspSetClientContextKey",
                       reinterpret_cast<FARPROC>(&MockSetClientContextKey));
  (void)api.BindExport("EspEnumerateAllClientContextKeys",
                       reinterpret_cast<FARPROC>(&MockEnumClientContextKeys));
  (void)api.BindExport("EspSetEventObjectContextKey",
                       reinterpret_cast<FARPROC>(&MockSetObjectContextKey));
  (void)api.BindExport("EspEnumerateAllEventObjectContextKeys",
                       reinterpret_cast<FARPROC>(&MockEnumObjectContextKeys));
  (void)api.BindExport("EspCreateCollection",
                       reinterpret_cast<FARPROC>(&MockCreateCollection));
  (void)api.BindExport("EspOpenCollection",
                       reinterpret_cast<FARPROC>(&MockOpenCollection));
  (void)api.BindExport("EspGetCollectionType",
                       reinterpret_cast<FARPROC>(&MockGetCollectionType));
  (void)api.BindExport("EspCloseCollection",
                       reinterpret_cast<FARPROC>(&MockCloseCollection));
  (void)api.BindExport("EspUpdateCollection",
                       reinterpret_cast<FARPROC>(&MockUpdateCollection));
  (void)api.BindExport("EspEnumerateCollectionIds",
                       reinterpret_cast<FARPROC>(&MockEnumCollectionIds));
  (void)api.BindExport("EspEnumerateEventQueueIds",
                       reinterpret_cast<FARPROC>(&MockEnumEventQueueIds));
}

}  // namespace

TEST_CASE("EspSession Connect fails closed on an unloaded catalog") {
  EspApi api;
  EspSession session(api);

  const ClientSpec spec{};
  CHECK_FALSE(session.Connect(spec));
  CHECK(HasWarning(session, "export not available"));
  CHECK_FALSE(session.ClientHandle());
  CHECK_FALSE(session.QueueHandle());
  CHECK_FALSE(session.NotificationHandle());
  CHECK(IsNull(session.ClientId()));
}

TEST_CASE("EspSession queue methods fail closed without a client") {
  EspApi api;
  EspSession session(api);
  UniqueHandle iocp;

  CHECK_FALSE(session.CreateQueue());
  CHECK(HasWarning(session, "export not available"));
  CHECK_FALSE(session.OpenQueue(Guid{}));
  CHECK_FALSE(session.ConnectQueueToIocp(0, iocp));
  CHECK_FALSE(iocp);
  CHECK_FALSE(session.ConnectQueueToCallback(nullptr, nullptr));
  CHECK_FALSE(session.ArmNotification());
  CHECK_FALSE(session.CompleteNotification());
  CHECK_FALSE(session.ClearQueue());
  session.CloseQueue();
}

TEST_CASE("EspSession InstallRules fails closed and warns") {
  EspApi api;
  EspSession session(api);

  const RuleDocument empty;
  CHECK(session.InstallRules(empty) == InstallStatus::Failed);
  CHECK(HasWarning(session,
                   "InstallRules requires a connected client and at least one rule"));
  CHECK_FALSE(session.ClientHandle());
  CHECK_FALSE(session.QueueHandle());
  CHECK_FALSE(session.NotificationHandle());
}

TEST_CASE("EspSession query methods fail closed") {
  EspApi api;
  EspSession session(api);

  CHECK_FALSE(session.QueryKind("event", EventObject{}, nullptr, 0));
  CHECK(HasWarning(session, "EspQueryEventProperties is not exported"));

  CHECK_FALSE(session.QueryKind("not-a-kind", EventObject{}, nullptr, 0));
  CHECK(HasWarning(session, "unknown query kind: "));
}

TEST_CASE("EspSession reference factories fail closed") {
  EspApi api;
  EspSession session(api);

  ObjectReference ref;
  Guid volume{};
  volume.data1 = 1;
  const FileIdDescriptorRaw file_id{};

  CHECK_FALSE(session.CreatePidReference("EspCreateProcessReference", 4, ref));
  CHECK_FALSE(session.CreatePathReference("EspCreateFileReferenceByPath",
                                          L"C:\\tmp", ref));
  CHECK_FALSE(session.CreateDesktopReference(L"Default", ref));
  CHECK_FALSE(session.CreateVolumeReference(volume, ref));
  CHECK_FALSE(session.CreateFileIdReference(volume, file_id, ref));
  CHECK_FALSE(
      session.CreateStreamByIdReference(volume, file_id, L":$DATA", ref));
  CHECK_FALSE(session.CreateEventObjectById(1, ref));
}

TEST_CASE("EspSession reference helpers fail closed") {
  EspApi api;
  EspSession session(api);

  const ObjectReference empty_ref;
  ObjectReference duplicate;
  EventObject view;
  std::uint64_t event_id = 0;
  int event_type = 0;

  CHECK_FALSE(session.UnwrapReference(empty_ref, view));
  CHECK_FALSE(session.DuplicateReference(empty_ref, duplicate));
  CHECK_FALSE(session.GetEventObjectId(view, event_id));
  CHECK_FALSE(session.GetEventObjectType(view, event_type));
  CHECK_FALSE(session.SetEventObjectContextKey(view));
  CHECK_FALSE(session.SetEventObjectContextKey(empty_ref));
  CHECK_FALSE(session.EnumerateEventObjectContextKeys(view));
  CHECK_FALSE(session.EnumerateEventObjectContextKeys(empty_ref));
  session.CloseReference(duplicate);
}

TEST_CASE("EspSession collection methods fail closed") {
  EspApi api;
  EspSession session(api);

  Collection opened;
  Guid collection_id{};
  collection_id.data1 = 1;
  CHECK_FALSE(session.OpenNamedCollection(collection_id, opened));

  int count = 0;
  std::vector<Guid> ids;
  CHECK_FALSE(session.EnumerateCollectionIds(1, count, &ids));
  CHECK_FALSE(session.EnumerateAllCollectionsForClient(count, &ids));

  const RuleDocument empty;
  CHECK(session.InstallDocumentCollections(empty));

  RuleDocument with_collection;
  with_collection.collections.push_back(CollectionSpec{});
  CHECK_FALSE(session.InstallDocumentCollections(with_collection));

  CHECK_FALSE(session.FindNamedCollection("missing"));
  CHECK_FALSE(session.ExerciseCollections());
  CHECK_FALSE(session.ExerciseCollectionsExtended(1, true, false, nullptr, 2));
  CHECK_FALSE(session.ExerciseContextKeys());
}

TEST_CASE("EspSession client and rule methods fail closed") {
  EspApi api;
  EspSession session(api);

  CHECK_FALSE(session.OpenQueueById(Guid{}));
  CHECK_FALSE(session.ConnectExisting(Guid{}));

  int count = 0;
  std::vector<Guid> ids;
  CHECK_FALSE(session.EnumerateClients(count, &ids));
  CHECK_FALSE(session.EnumerateConnectedClients(count, &ids));
  CHECK_FALSE(session.UnregisterClientId(Guid{}));
  CHECK_FALSE(session.EnumerateRuleIds(1, count));
  CHECK_FALSE(session.EnumerateAllRules(count));
  CHECK_FALSE(session.RemoveAllRules());
  CHECK_FALSE(session.RemoveRulesForLifetime(1));

  Guid queue_id{};
  CHECK_FALSE(session.GetQueueId(queue_id));
}

TEST_CASE("EspSession CreateIocpQueue resets UniqueHandle on unloaded catalog") {
  EspApi api;
  EspSession session(api);

  UniqueHandle port;
  CHECK_FALSE(session.CreateIocpQueue(port));
  CHECK_FALSE(port);
  CHECK(HasWarning(session, "export not available"));
}

TEST_CASE("EspSession CallRaw records an unresolved EspCreateRule invoke") {
  EspApi api;
  EspSession session(api);

  const ExportDescriptor* rule = api.Find("EspCreateRule");
  REQUIRE(rule != nullptr);
  CHECK(rule->address == nullptr);

  const std::array<std::uintptr_t, EspApi::kMaxArity> none{};
  CHECK(session.CallRaw(*rule, none) == 0);
  REQUIRE(session.Steps().size() == 1);
  CHECK(session.Steps()[0].step == "call:EspCreateRule");
  CHECK(session.Steps()[0].result == 0);
}

TEST_CASE("EspSession Disconnect is safe twice") {
  EspApi api;
  EspSession session(api);

  CHECK_FALSE(session.ClientHandle());
  const auto warn_count = session.Warnings().size();
  session.Disconnect();
  session.Disconnect();
  CHECK_FALSE(session.ClientHandle());
  CHECK_FALSE(session.QueueHandle());
  CHECK(session.Warnings().size() == warn_count);
}

TEST_CASE("Mock EspSession frees all heap buffers via UniqueEspBuffer and skips nullptr") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);
  EspSession session(api);

  REQUIRE(session.Connect(ClientSpec{}));

  // Count == 0, list == nullptr skips EspFreeMemory cleanly.
  mock.return_empty_enum = true;
  int count = 0;
  std::vector<Guid> ids;
  REQUIRE(session.EnumerateClients(count, &ids));
  CHECK(count == 0);
  CHECK(ids.empty());
  CHECK(mock.alloc_buffers == 0);
  CHECK(mock.freed_buffers == 0);

  // Non-empty enumerations free every single returned buffer.
  mock.return_empty_enum = false;
  REQUIRE(session.EnumerateClients(count, &ids));
  CHECK(ids.size() == 2);
  REQUIRE(session.EnumerateConnectedClients(count, &ids));
  CHECK(ids.size() == 2);

  ClientDescriptorInfo desc_info{};
  Guid query_id{};
  query_id.data1 = 0x42;
  REQUIRE(session.QueryClientDescriptor(query_id, desc_info));
  CHECK(desc_info.name == L"mock-client");
  CHECK(desc_info.altitude == L"385000");

  REQUIRE(session.EnumerateRuleIds(1, count, &ids));
  CHECK(ids.size() == 1);
  REQUIRE(session.EnumerateAllRules(count, &ids));
  CHECK(ids.size() == 1);
  REQUIRE(session.EnumerateAllCollectionsForClient(count, &ids));
  CHECK(ids.size() == 3);
  REQUIRE(session.EnumerateEventQueueIds(1, count, &ids));
  CHECK(ids.size() == 1);
  REQUIRE(session.ExerciseContextKeys());

  CHECK(mock.alloc_buffers == mock.freed_buffers);
  CHECK(mock.freed_buffers == 10);
  session.Disconnect();
  g_mock = nullptr;
}

TEST_CASE("Mock EspSession guards FileIdDescriptorRaw kind != 2 and passes view.get() for context keys") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);
  EspSession session(api);
  REQUIRE(session.Connect(ClientSpec{}));

  Guid vol{};
  vol.data1 = 1;
  FileIdDescriptorRaw bad_id{};
  bad_id.kind = 1;  // 64-bit FileIdType instead of ExtendedFileIdType (2)
  ObjectReference out_ref;
  CHECK_FALSE(session.CreateStreamByIdReference(vol, bad_id, L":$DATA", out_ref));
  CHECK(mock.create_stream_id_calls == 0);
  CHECK_FALSE(session.CreateFileIdReference(vol, bad_id, out_ref));
  CHECK(mock.create_file_id_calls == 0);

  FileIdDescriptorRaw good_id{};
  REQUIRE(session.CreateStreamByIdReference(vol, good_id, L":$DATA", out_ref));
  CHECK(mock.create_stream_id_calls == 1);

  // ET-04: Reject null VolumeGuid and bad dw_size on CreateStreamByIdReference.
  Guid null_vol{};
  CHECK_FALSE(session.CreateStreamByIdReference(null_vol, good_id, L":$DATA",
                                                out_ref));
  CHECK(mock.create_stream_id_calls == 1);
  FileIdDescriptorRaw bad_size_id{};
  bad_size_id.dw_size = 16;
  CHECK_FALSE(
      session.CreateStreamByIdReference(vol, bad_size_id, L":$DATA", out_ref));
  CHECK(mock.create_stream_id_calls == 1);

  // Verify view.get() (0xBEEF2000) vs ref wrapper (0xCAFE1000) on context keys.
  ObjectReference proc_ref;
  REQUIRE(session.CreatePidReference("EspCreateProcessReference", 123, proc_ref));
  EventObject proc_view;
  REQUIRE(session.UnwrapReference(proc_ref, proc_view));
  REQUIRE(proc_ref.get() != proc_view.get());

  REQUIRE(session.SetEventObjectContextKey(proc_ref));
  CHECK(mock.last_obj_ctx_target == proc_view.get());
  CHECK(mock.last_obj_ctx_target != proc_ref.get());
  CHECK(mock.last_ctx_update.operation == kContextKeyOpCreateOrReplace);
  CHECK(mock.last_ctx_update.value.u64_val == kDefaultContextKeyValue);

  REQUIRE(session.EnumerateEventObjectContextKeys(proc_ref));
  CHECK(mock.last_obj_enum_target == proc_view.get());
  CHECK(mock.alloc_buffers == mock.freed_buffers);

  // Verify 28B EspCollectionDescriptorRaw StringFlags and flag 0x1 clear.
  RuleDocument doc;
  CollectionSpec cspec;
  cspec.name = "pat";
  cspec.type = 2;
  doc.collections.push_back(cspec);
  REQUIRE(session.InstallDocumentCollections(doc));
  CHECK(mock.last_collection_desc.collection_type == 2);
  CHECK(mock.last_collection_desc.lifetime == kCollectionLifetimeClientSession);
  CHECK(mock.last_collection_desc.string_flags ==
        kCollectionStringFlagSupportPatternMatch);
  const Collection col = session.FindNamedCollection("pat");
  REQUIRE(col);

  // UpdateCollection fails closed on 0 entries, nullptr, unaligned ptr, or flags > 1.
  CHECK_FALSE(session.UpdateCollection(
      col, kCollectionUpdateFlagRemoveAllExisting, 0, nullptr));
  alignas(8) std::array<std::byte, 32> unaligned_buf{};
  CHECK_FALSE(session.UpdateCollection(col, kCollectionUpdateFlagNone, 1,
                                       unaligned_buf.data() + 1));
  alignas(8) esptool::esp::CollectionUpdateEntry valid_str_entry{};
  valid_str_entry.operation = esptool::esp::kCollectionUpdateRemove;
  valid_str_entry.utf16_bytes = sizeof(wchar_t);
  valid_str_entry.text = L"_";
  CHECK_FALSE(session.UpdateCollection(col, 2u, 1, &valid_str_entry));

  // ClearCollectionEntries succeeds across STRING (2), INTEGER (1), and BINARY (3).
  for (const int ctype : {2, 1, 3}) {
    mock.current_collection_type = ctype;
    REQUIRE(session.ClearCollectionEntries(col));
    CHECK(mock.last_collection_update_flags ==
          kCollectionUpdateFlagRemoveAllExisting);
    CHECK(mock.last_collection_update_count == 1u);
    CHECK(mock.last_collection_update_op ==
          esptool::esp::kCollectionUpdateRemove);
  }

  // DeletePersistedCollection propagates ClearCollectionEntries status while
  // still closing the opened collection handle.
  Guid persisted_id{};
  persisted_id.data1 = 0x55AA;
  mock.current_collection_type = 2;
  mock.close_collection_calls = 0;
  REQUIRE(session.DeletePersistedCollection(persisted_id));
  CHECK(mock.close_collection_calls == 1);

  mock.fail_update_collection = true;
  CHECK_FALSE(session.DeletePersistedCollection(persisted_id));
  CHECK(mock.close_collection_calls == 2);
  mock.fail_update_collection = false;

  session.Disconnect();
  g_mock = nullptr;
}

TEST_CASE("Mock EspSession closes pre-existing queue in OpenQueue, handles 3-arg multi-armed IOCP, and closes queue before FreeNotification") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);
  EspSession session(api);
  REQUIRE(session.Connect(ClientSpec{}));

  // Non-queue PumpNotificationsIocp sleeps --duration.
  const auto t0 = std::chrono::steady_clock::now();
  CHECK(session.PumpNotificationsIocp(35, 10) == kOk);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  CHECK(elapsed_ms >= 25);

  // CreateQueue followed by OpenQueue closes the pre-existing queue handle.
  REQUIRE(session.CreateQueue());
  Guid qid{};
  qid.data1 = 0x777;
  REQUIRE(session.OpenQueue(qid));
  CHECK(mock.open_queue_calls == 1);
  CHECK(mock.close_queue_calls == 1);

  // Connect 3-arg IOCP with max_threads = 2, pre-arm 2 distinct notifications,
  // post both via key == 0 plus teardown key == 1, and verify handle cleanup +
  // exact per-notification Complete/Rearm + reversed Disconnect() order.
  UniqueHandle iocp;
  REQUIRE(session.ConnectQueueToIocp(2, iocp));
  CHECK(mock.last_iocp_threads == 2);
  const HANDLE raw_port = iocp.get();
  REQUIRE(raw_port != nullptr);

  Notification n1;
  Notification n2;
  REQUIRE(session.AllocateAndArmNotification(n1));
  REQUIRE(session.AllocateAndArmNotification(n2));
  REQUIRE(n1.get() != n2.get());
  mock.completed_notifications.clear();
  mock.armed_notifications.clear();

  REQUIRE(PostQueuedCompletionStatus(
      raw_port, 0, kIocpCompletionKeyNotification,
       static_cast<LPOVERLAPPED>(n2.get())));
  REQUIRE(PostQueuedCompletionStatus(
      raw_port, 0, kIocpCompletionKeyNotification,
      static_cast<LPOVERLAPPED>(n1.get())));
  REQUIRE(PostQueuedCompletionStatus(raw_port, 0, kIocpCompletionKeyTeardown,
                                     nullptr));

  session.PumpConnectedIocp(raw_port, 5000, 10);
  CHECK(session.NotificationsReceived() == 2);
  REQUIRE(mock.completed_notifications.size() == 2);
  CHECK(mock.completed_notifications[0] == n2.get());
  CHECK(mock.completed_notifications[1] == n1.get());
  REQUIRE(mock.armed_notifications.size() == 2);
  CHECK(mock.armed_notifications[0] == n2.get());
  CHECK(mock.armed_notifications[1] == n1.get());

  iocp.reset();
  DWORD handle_flags = 0;
  CHECK_FALSE(GetHandleInformation(raw_port, &handle_flags));

  mock.sequence.clear();
  session.Disconnect();

  std::size_t close_queue_idx = mock.sequence.size();
  std::size_t first_free_notif_idx = mock.sequence.size();
  std::size_t free_notif_count = 0;
  for (std::size_t i = 0; i < mock.sequence.size(); ++i) {
    if (mock.sequence[i] == "EspCloseEventQueue" &&
        close_queue_idx == mock.sequence.size()) {
      close_queue_idx = i;
    }
    if (mock.sequence[i] == "EspFreeEventNotification") {
      if (first_free_notif_idx == mock.sequence.size()) {
        first_free_notif_idx = i;
      }
      ++free_notif_count;
    }
  }
  REQUIRE(close_queue_idx < mock.sequence.size());
  REQUIRE(first_free_notif_idx < mock.sequence.size());
  CHECK(close_queue_idx < first_free_notif_idx);
  CHECK(free_notif_count == 2);

  g_mock = nullptr;
}

TEST_CASE("G-02 DISCONNECTED sentinel stops pump cleanly without Complete/Rearm and G-18 queue options") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);
  EspSession session(api);
  REQUIRE(session.Connect(ClientSpec{}));

  // G-18: CreateQueue with explicit GUID + SetQueueMaxWorkerThreads + ArmNotifications(3).
  Guid custom_qid{};
  custom_qid.data1 = 0x12345678u;
  REQUIRE(session.CreateQueue(kEventQueueLifetimeClientSession, &custom_qid));
  session.SetQueueMaxWorkerThreads(4);
  session.SetQueueArmCount(3);
  CHECK(session.QueueMaxWorkerThreads() == 4u);
  CHECK(session.QueueArmCount() == 3u);

  UniqueHandle iocp;
  REQUIRE(session.ConnectQueueToIocp(session.QueueMaxWorkerThreads(), iocp));
  CHECK(mock.last_iocp_threads == 4);
  mock.armed_notifications.clear();
  REQUIRE(session.ArmNotifications(session.QueueArmCount()));
  CHECK(mock.armed_notifications.size() == 3);

  // G-02a: A real buffered event (EventType != 0) carrying
  // ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED (0x1) MUST be delivered,
  // completed, and re-armed normally (e.g. events buffered before queue connect
  // or during early boot).
  EspNotificationDataV1Raw buffered_data{};
  buffered_data.notification_flags = kNotificationFlagDisconnected;
  buffered_data.event_type = kEventProcessCreate;
  EspEventNotificationRaw buffered_notif{};
  buffered_notif.version = kEventNotificationVersion1;
  buffered_notif.notification_data = &buffered_data;

  // G-02b: A V1 notification with EventType == 0 (ESP_EVENT_TYPE_NONE) and
  // ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED (0x1) stops PumpConnectedIocp
  // immediately without incrementing NotificationsReceived, without calling
  // EspCompleteEventNotification, and without re-arming.
  EspNotificationDataV1Raw disc_data{};
  disc_data.notification_flags = kNotificationFlagDisconnected;
  disc_data.event_type = kEventNone;
  EspEventNotificationRaw disc_notif{};
  disc_notif.version = kEventNotificationVersion1;
  disc_notif.notification_data = &disc_data;

  mock.completed_notifications.clear();
  mock.armed_notifications.clear();
  REQUIRE(PostQueuedCompletionStatus(
      iocp.get(), 0, kIocpCompletionKeyNotification,
      reinterpret_cast<LPOVERLAPPED>(&buffered_notif)));
  REQUIRE(PostQueuedCompletionStatus(
      iocp.get(), 0, kIocpCompletionKeyNotification,
      reinterpret_cast<LPOVERLAPPED>(&disc_notif)));

  session.PumpConnectedIocp(iocp.get(), 5000, 10);
  CHECK(session.QueueDisconnected());
  CHECK(session.NotificationsReceived() == 1u);
  REQUIRE(mock.completed_notifications.size() == 1u);
  CHECK(mock.completed_notifications[0] == &buffered_notif);
  REQUIRE(mock.armed_notifications.size() == 1u);
  CHECK(mock.armed_notifications[0] == &buffered_notif);

  session.Disconnect();
  CHECK_FALSE(session.QueueDisconnected());
  g_mock = nullptr;
}

TEST_CASE("EspSession state-change callback matches espclient.dll (UINT32 State, PVOID ReservedOrNull, PVOID Context) ABI") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);
  EspSession session(api);
  session.SetQuietOutput(true);
  REQUIRE(session.Connect(ClientSpec{}));
  REQUIRE(session.CreateQueue());

  REQUIRE(session.SetQueueStateChangeCallback(80, 40));
  REQUIRE(mock.state_change_cb != nullptr);
  CHECK(mock.state_change_ctx == &session);
  CHECK(mock.last_mem_threshold == 80u);
  CHECK(mock.last_rec_threshold == 40u);
  CHECK(session.StateChangesReceived() == 0u);

  // Invoke with exact espclient.dll ABI: (State, NULL, Context).
  mock.state_change_cb(1u, nullptr, mock.state_change_ctx);  // FULL
  mock.state_change_cb(2u, nullptr, mock.state_change_ctx);  // MEMORY_THRESHOLD_EXCEEDED
  mock.state_change_cb(3u, nullptr, mock.state_change_ctx);  // RECOVERED
  // Null context must be safely ignored without incrementing.
  mock.state_change_cb(1u, nullptr, nullptr);
  CHECK(session.StateChangesReceived() == 3u);

  REQUIRE(session.RemoveQueueStateChangeCallback());
  CHECK(mock.remove_state_cb_calls == 1);
  session.Disconnect();
  g_mock = nullptr;
}

TEST_CASE("CA-H01/CA-H02/CA-H18/CA-M23/CA-L10: concurrent callback pump queue + stop_event + DisconnectQueue reuse, collection rollback, $reg:/$nt: refs, and handle cleanup") {
  MockRuntime mock;
  g_mock = &mock;
  EspApi api;
  BindMockApi(api);

  // Override callback connect to capture callback + context and allow concurrent
  // worker threads to push multiple notifications without drops.
  static EspSession::QueueNotifyAbi g_cb = nullptr;
  static void* g_cb_ctx = nullptr;
  static int g_cb_disconnect_calls = 0;
  g_cb = nullptr;
  g_cb_ctx = nullptr;
  g_cb_disconnect_calls = 0;

  REQUIRE(api.BindExport(
      "EspConnectEventQueueWithCallback",
      reinterpret_cast<FARPROC>(
          +[](void**, std::uint32_t, void* cb, void* ctx) -> EspResult {
            g_cb = reinterpret_cast<EspSession::QueueNotifyAbi>(cb);
            g_cb_ctx = ctx;
            return kOk;
          })));
  REQUIRE(api.BindExport(
      "EspDisconnectEventQueue",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
        ++g_cb_disconnect_calls;
        return kOk;
      })));

  EspSession session(api);
  session.SetQuietOutput(true);
  REQUIRE(session.Connect(ClientSpec{}));
  REQUIRE(session.CreateQueue());
  session.SetQueueArmCount(4);

  // CA-H02: Concurrent 4-thread callback delivery delivers ALL 8 notifications
  // without single-slot overwrite, and DisconnectQueue runs before returning.
  std::array<EspEventNotificationRaw, 8> notifs{};
  std::array<EspNotificationDataV1Raw, 8> datas{};
  for (std::size_t i = 0; i < 8; ++i) {
    datas[i].event_id = 1000 + i;
    datas[i].event_type = kEventProcessCreate;
    notifs[i].version = kEventNotificationVersion1;
    notifs[i].notification_data = &datas[i];
  }

  std::thread producer([&]() {
    while (g_cb == nullptr) {
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    std::vector<std::thread> workers;
    for (std::size_t t = 0; t < 4; ++t) {
      workers.emplace_back([&, t]() {
        g_cb(&notifs[t * 2], g_cb_ctx);
        g_cb(&notifs[t * 2 + 1], g_cb_ctx);
      });
    }
    for (auto& w : workers) {
      w.join();
    }
  });

  CHECK(session.PumpNotifications(2000, 8) == kOk);
  producer.join();
  CHECK(session.NotificationsReceived() == 8u);
  CHECK(g_cb_disconnect_calls == 1);

  // CA-H01: Second pump with stop_event wakes promptly and re-arms existing
  // owned_notifications_ cleanly (0x8007139F avoided because DisconnectQueue ran).
  UniqueHandle stop_evt(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  REQUIRE(stop_evt);
  std::thread stopper([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    SetEvent(stop_evt.get());
  });
  mock.armed_notifications.clear();
  const auto t0 = std::chrono::steady_clock::now();
  CHECK(session.PumpNotifications(5000, 10, stop_evt.get()) == kOk);
  stopper.join();
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  CHECK(elapsed_ms < 1000);
  CHECK(mock.armed_notifications.size() == 4u);
  CHECK(g_cb_disconnect_calls == 2);

  // CA-H01 IOCP stop_event + DisconnectQueue + re-arm when owned_notifications_ non-empty.
  ResetEvent(stop_evt.get());
  std::thread stopper2([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    SetEvent(stop_evt.get());
  });
  mock.armed_notifications.clear();
  const auto t1 = std::chrono::steady_clock::now();
  CHECK(session.PumpNotificationsIocp(5000, 10, stop_evt.get()) == kOk);
  stopper2.join();
  const auto iocp_elapsed =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t1)
          .count();
  CHECK(iocp_elapsed < 1000);
  CHECK(mock.armed_notifications.size() == 4u);
  CHECK(g_cb_disconnect_calls == 3);

  // CA-M23(a): InstallDocumentCollections must NOT invoke EspUpdateCollection
  // (nor wipe via removeAllExisting) if any entry fails parsing.
  {
    const auto bad_col_doc = esptool::model::ParseRuleText(
        R"(<esptool><collections>)"
        R"(<collection name="bad_int" type="integer" removeAllExisting="true">)"
        R"(<entry>10</entry><entry>not_a_number</entry>)"
        R"(</collection>)"
        R"(</collections></esptool>)");
    REQUIRE(bad_col_doc.ok);
    const std::size_t before_steps = session.Steps().size();
    CHECK_FALSE(session.InstallDocumentCollections(bad_col_doc.document));
    CHECK_FALSE(static_cast<bool>(session.FindNamedCollection("bad_int")));
    bool called_update = false;
    for (std::size_t i = before_steps; i < session.Steps().size(); ++i) {
      if (session.Steps()[i].step == "EspUpdateCollection") {
        called_update = true;
      }
    }
    CHECK_FALSE(called_update);
  }

  // CA-M23(b): Binary collection supports 0x hex, ':', ascii:, and canonical GUID.
  {
    const auto bin_col_doc = esptool::model::ParseRuleText(
        R"(<esptool><collections>)"
        R"(<collection name="good_bin" type="binary">)"
        R"(<entry>0xdeadbeef</entry>)"
        R"(<entry>aa:bb:cc</entry>)"
        R"(<entry>ascii:wesp</entry>)"
        R"(<entry>{11223344-5566-7788-99aa-bbccddeeff00}</entry>)"
        R"(</collection>)"
        R"(</collections></esptool>)");
    REQUIRE(bin_col_doc.ok);
    CHECK(session.InstallDocumentCollections(bin_col_doc.document));
    CHECK(static_cast<bool>(session.FindNamedCollection("good_bin")));
  }

  // CA-M23(c) / BUG-05: CreatePathReference expands $reg: and $nt: prefixes.
  {
    static std::wstring last_reg_path;
    last_reg_path.clear();
    REQUIRE(api.BindExport(
        "EspCreateRegistryKeyReference",
        reinterpret_cast<FARPROC>(
            +[](void**, const PathDescriptorRaw* pd, void** out) -> EspResult {
              if (pd != nullptr && pd->buffer != nullptr) {
                last_reg_path.assign(pd->buffer,
                                     pd->byte_length / sizeof(wchar_t));
              }
              *out = reinterpret_cast<void*>(
                  static_cast<std::uintptr_t>(0xAB000001u));
              return kOk;
            })));
    ObjectReference rref;
    REQUIRE(session.CreatePathReference("EspCreateRegistryKeyReference",
                                        L"$reg:HKLM\\SOFTWARE\\Test", rref));
    CHECK(last_reg_path == L"\\Registry\\Machine\\SOFTWARE\\Test");
    session.CloseReference(rref);
  }

  // CA-H18: ExerciseCollections does not leak pre-existing collections_ handles.
  {
    mock.close_collection_calls = 0;
    Collection pre;
    REQUIRE(session.CreateCollectionRaw(
        EspCollectionDescriptorRaw{Guid{}, kCollectionTypeString,
                                   kCollectionLifetimeClientSession, 0},
        pre));
    REQUIRE(session.ExerciseCollections());
    // ExerciseCollections closed its own collection (1), while `pre` remains
    // tracked and gets closed on Disconnect().
    CHECK(mock.close_collection_calls == 1);
  }

  session.Disconnect();
  CHECK(mock.close_collection_calls >= 2);
  g_mock = nullptr;
}
