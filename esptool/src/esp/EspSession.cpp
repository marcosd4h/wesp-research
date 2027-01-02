#include "esp/EspSession.h"

#include <Windows.h>
#include <combaseapi.h>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <format>
#include <limits>
#include <string>
#include <string_view>
#include <thread>

#include "esp/EspCatalog.h"
#include "esp/EspMemoryView.h"
#include "esp/EspNotifyFormat.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspStatus.h"
#include "util/Log.h"
#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"

namespace esptool::esp {
namespace {

[[nodiscard]] bool IsReadableMemoryRange(const std::byte* pointer,
                                         std::size_t size) noexcept {
  if (pointer == nullptr || size == 0) {
    return false;
  }
  const auto start = reinterpret_cast<std::uintptr_t>(pointer);
  if (start + size < start) {
    return false;
  }
  std::uintptr_t cursor = start;
  const std::uintptr_t end = start + size;
  while (cursor < end) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) !=
        sizeof(mbi)) {
      return false;
    }
    if (mbi.State != MEM_COMMIT) {
      return false;
    }
    const DWORD protect = mbi.Protect & 0xFFu;
    const bool readable =
        protect == PAGE_READONLY || protect == PAGE_READWRITE ||
        protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0u) {
      return false;
    }
    const auto region_end =
        reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (region_end <= cursor) {
      return false;
    }
    cursor = region_end;
  }
  return true;
}

// Detects a queue-disconnect sentinel: EventType == 0 (ESP_EVENT_TYPE_NONE)
// with ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED (0x1). Real buffered events
// that occurred while the queue was disconnected (e.g. early boot or between
// EspUpdateRules and EspConnectEventQueueWithCallback) carry EventType != 0
// with flags == 0x1 and MUST be delivered, completed, and re-armed normally.
[[nodiscard]] bool IsDisconnectedNotification(const std::byte* bytes) noexcept {
  if (bytes == nullptr) {
    return false;
  }
  EspEventNotificationRaw header{};
  if (!ReadPod(bytes, 0, &header, &IsReadableMemoryRange)) {
    return false;
  }
  if (header.version != kEventNotificationVersion1 ||
      header.notification_data == nullptr) {
    return false;
  }
  const auto* data_bytes =
      reinterpret_cast<const std::byte*>(header.notification_data);
  EspNotificationDataV1Raw data{};
  if (!ReadPod(data_bytes, 0, &data, &IsReadableMemoryRange)) {
    return false;
  }
  return data.event_type == kEventNone &&
         (data.notification_flags & kNotificationFlagDisconnected) != 0u;
}

void DecodeContextKeyArray(const void* raw_keys, int count,
                           std::vector<DecodedContextKey>* out_keys) {
  if (out_keys == nullptr) {
    return;
  }
  out_keys->clear();
  if (raw_keys == nullptr || count <= 0) {
    return;
  }
  const auto bounded = static_cast<std::size_t>(std::min(count, 4096));
  const auto* base = static_cast<const std::byte*>(raw_keys);
  if (!IsCommittedReadable(base, bounded * sizeof(EspContextKeyInfoRaw))) {
    return;
  }
  out_keys->reserve(bounded);
  for (std::size_t index = 0; index < bounded; ++index) {
    EspContextKeyInfoRaw info{};
    std::memcpy(&info, base + index * sizeof(EspContextKeyInfoRaw),
                sizeof(info));
    const DecodedContextKeyEntry decoded_entry =
        DecodeContextKeyInfo(info, IsCommittedReadable);
    DecodedContextKey decoded{};
    decoded.key_id = decoded_entry.key_id;
    decoded.lifetime = decoded_entry.lifetime;
    decoded.value_type = decoded_entry.value_type;
    decoded.u64_val = decoded_entry.u64_value;
    if (!decoded_entry.string_value.empty()) {
      decoded.str_val = text::ToUtf16(decoded_entry.string_value);
    }
    decoded.bin_val = decoded_entry.binary_value;
    out_keys->push_back(std::move(decoded));
  }
}

}  // namespace

EspSession::~EspSession() { Disconnect(); }

void EspSession::BeginRequest() {
  steps_.clear();
  warnings_.clear();
  queried_properties_.clear();
  decoded_context_keys_.clear();
  supported_probes_.clear();
  decoded_collection_entries_.clear();
  enumerated_collection_ids_.clear();
  rule_results_.clear();
  notify_queries_.clear();
  notify_context_update_.reset();
  notify_fallback_pid_ = 0;
  notify_fallback_path_.clear();
  notify_query_mode_ = false;
  require_all_properties_ = false;
  last_notify_query_ok_ = true;
  state_changes_received_.store(0u, std::memory_order_relaxed);
  queue_disconnected_ = false;
  pump_ = {};
  ResetRuleHitCounts();
}

void EspSession::WritePumpDiagnostics(JsonWriter& jw) const {
  jw.Key("queue_id");
  if (IsNull(pump_.queue_id)) {
    jw.Null();
  } else {
    jw.String(text::FormatGuid(
        std::bit_cast<std::array<std::uint8_t, 16>>(pump_.queue_id)));
  }
  jw.Key("armed").Uint64(pump_.armed);
  jw.Key("skipped_unrelated").Uint64(pump_.skipped_unrelated);
  jw.Key("completed").Uint64(pump_.completed);
  jw.Key("rearmed").Uint64(pump_.rearmed);
  jw.Key("rearm_failures").Uint64(pump_.rearm_failures);
  jw.Key("stop_reason").String(pump_.stop_reason);
  jw.Key("first_failure").String(JsonWriter::FormatHresult(pump_.first_failure));
}

void EspSession::WriteQueryResults(JsonWriter& jw) const {
  jw.Key("properties").BeginArray();
  for (const auto& qp : QueriedProperties()) {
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
  jw.Key("keys").BeginArray();
  for (const auto& key : DecodedContextKeys()) {
    jw.RawValue(key.json_value);
  }
  jw.EndArray();

  jw.Key("supported").BeginArray();
  for (const auto& probe : supported_probes_) {
    jw.BeginObject();
    jw.Key("kind").String(probe.kind);
    jw.Key("id").Uint64(probe.property_id);
    jw.Key("ok").Bool(probe.ok);
    jw.Key("hresult").String(JsonWriter::FormatHresult(probe.status));
    jw.Key("supported");
    if (probe.ok) {
      jw.Bool(probe.supported != 0);
    } else {
      jw.Null();
    }
    jw.EndObject();
  }
  jw.EndArray();
}

void EspSession::Record(std::string step, EspResult result,
                        std::optional<bool> ok) {
  StepResult entry;
  entry.step = std::move(step);
  entry.result = result;
  entry.ok = ok.value_or(Succeeded(result));
  steps_.push_back(std::move(entry));
}

void EspSession::Warn(std::string message) {
  warnings_.push_back(std::move(message));
}

const ExportDescriptor* EspSession::Require(std::string_view name) {
  const ExportDescriptor* descriptor = api_.Find(name);
  if (descriptor == nullptr || descriptor->address == nullptr) {
    Warn(std::format("export not available: {}", name));
    return nullptr;
  }
  return descriptor;
}

UniqueEspBuffer EspSession::AdoptEspBuffer(void* raw) {
  if (raw == nullptr) {
    return UniqueEspBuffer{nullptr, EspBufferDeleter{nullptr}};
  }
  const auto free_fn = RequireTyped<FreeMemoryFn>("EspFreeMemory");
  return UniqueEspBuffer{raw, EspBufferDeleter{free_fn}};
}

void EspSession::TrackOwnedNotification(Notification notif) {
  if (!notif) {
    return;
  }
  const bool present = std::ranges::any_of(
      owned_notifications_,
      [&](const Notification& item) { return item.get() == notif.get(); });
  if (!present) {
    owned_notifications_.push_back(notif);
  }
}

void EspSession::FreeOwnedNotifications() {
  if (notification_) {
    TrackOwnedNotification(notification_);
    notification_.reset();
  }
  if (owned_notifications_.empty()) {
    return;
  }
  const auto fn = RequireTyped<FreeNotificationFn>("EspFreeEventNotification");
  for (Notification& notif : owned_notifications_) {
    if (notif && fn != nullptr) {
      fn(notif.abi());
    }
    notif.reset();
  }
  owned_notifications_.clear();
}

bool EspSession::Connect(const model::ClientSpec& client) {
  const auto connect_fn = RequireTyped<ConnectClientFn>("EspConnectClient");
  const auto register_fn = RequireTyped<RegisterClientFn>("EspRegisterClient");
  if (connect_fn == nullptr || register_fn == nullptr) {
    return false;
  }

  client_id_ = client.guid;
  if (IsNull(client_id_)) {
    GUID generated{};
    const HRESULT generated_hr = CoCreateGuid(&generated);
    if (FAILED(generated_hr)) {
      Record("EspConnectClient", static_cast<EspResult>(generated_hr));
      Warn("could not generate a client GUID");
      return false;
    }
    static_assert(sizeof(GUID) == sizeof(Guid));
    client_id_ = std::bit_cast<Guid>(generated);
  }

  const std::wstring name = text::ToUtf16(client.name);
  if (name.empty() || name.size() > 256) {
    Warn("client name must be 1..256 characters");
    Record("EspRegisterClient", kInvalidArg);
    return false;
  }
  const std::string_view raw_altitude = text::Trim(client.altitude);
  std::wstring altitude = text::ToUtf16(
      raw_altitude.empty() ? kDefaultClientAltitude : raw_altitude);
  if (altitude.empty() || altitude.size() > 256) {
    Warn("client altitude must be 1..256 characters");
    Record("EspRegisterClient", kInvalidArg);
    return false;
  }
  unsigned altitude_base = 0;
  bool numeric_altitude = false;
  {
    std::uint64_t parsed = 0;
    if (text::ParseUnsigned(raw_altitude.empty() ? kDefaultClientAltitude
                                                 : raw_altitude,
                            parsed) &&
        parsed != 0 && parsed <= std::numeric_limits<unsigned>::max()) {
      altitude_base = static_cast<unsigned>(parsed);
      numeric_altitude = true;
    }
  }
  ClientRegisterDescriptor descriptor{};
  descriptor.id = client_id_;
  descriptor.name = name.c_str();

  EspResult register_result = kFail;
  const unsigned max_attempts = numeric_altitude ? kAltitudeCollisionTries : 1u;
  for (unsigned attempt = 0; attempt < max_attempts; ++attempt) {
    if (attempt > 0 && numeric_altitude) {
      const unsigned bumped = altitude_base + attempt * kAltitudeCollisionStep;
      altitude = std::to_wstring(bumped);
    }
    descriptor.altitude = altitude.c_str();
    register_result = register_fn(&descriptor);
    if (register_result == kOk) {
      break;
    }
    if (register_result != kAlreadyExists) {
      break;
    }
    if (Log::WouldLog(LogLevel::Debug)) {
      Log::Debug(std::format(
          "EspRegisterClient: collision at altitude {}, retrying with bump",
          text::ToUtf8(altitude)));
    }
  }
  Record("EspRegisterClient", register_result);
  if (register_result != kOk) {
    return false;
  }
  registered_this_session_ = true;

  if (!Adopt("EspConnectClient", client_handle_,
             [&](void** slot) { return connect_fn(&client_id_, slot); })) {
    UnregisterIfOwned();
    return false;
  }
  return true;
}

bool EspSession::ConnectExisting(const Guid& id) {
  const auto connect_fn = RequireTyped<ConnectClientFn>("EspConnectClient");
  if (connect_fn == nullptr || IsNull(id)) {
    return false;
  }
  client_id_ = id;
  registered_this_session_ = false;
  return Adopt("EspConnectClient", client_handle_,
               [&](void** slot) { return connect_fn(&client_id_, slot); });
}

void EspSession::TeardownQueueGracefully() {
  if (!queue_handle_) {
    state_callback_installed_ = false;
    queue_connected_ = false;
    return;
  }
  if (state_callback_installed_) {
    (void)RemoveQueueStateChangeCallback();
  }
  if (queue_connected_) {
    const ExportDescriptor* disc_desc = api_.Find("EspDisconnectEventQueue");
    if (disc_desc != nullptr && disc_desc->address != nullptr) {
      (void)DisconnectQueue();
    } else {
      queue_connected_ = false;
    }
  }
  CloseOne(queue_handle_, "EspCloseEventQueue");
}

void EspSession::Disconnect() {
  // Remove state callback, disconnect queue, and close the event queue BEFORE
  // freeing armed/allocated notifications so zero PortListener worker threads
  // reference notification memory during teardown.
  TeardownQueueGracefully();
  FreeOwnedNotifications();
  CloseOwned(rules_, "EspCloseRule");
  installed_rule_summaries_.clear();
  CloseOwned(filters_, "EspCloseFilter");
  CloseOwned(collections_, "EspCloseCollection");
  CloseOwned(object_refs_, "EspCloseEventObjectReference");
  named_collections_.clear();
  named_collection_types_.clear();
  notify_queries_.clear();
  CloseOne(client_handle_, "EspDisconnectClient");
  path_storage_.clear();
  file_id_storage_.clear();
  binary_storage_.clear();
  integer_entries_.clear();
  binary_entries_.clear();
  fo_io_configs_.clear();
  parent_process_configs_.clear();
  ecp_descriptor_configs_.clear();
  filter_strings_.clear();
  collection_entries_.clear();
  comparand_arena_ = ComparandArena{};
  access_mod_items_.clear();
  access_mod_lists_.clear();
  fs_query_open_mods_.clear();
  property_bindings_.clear();
  context_updates_.clear();
  subrule_arrays_.clear();
  dynamic_queries_.clear();
  queue_disconnected_ = false;
  last_notify_query_ok_ = true;
  notify_context_update_.reset();
  state_changes_received_.store(0u, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    delivered_queue_.clear();
  }
  UnregisterIfOwned();
}

void EspSession::UnregisterIfOwned() {
  if (!registered_this_session_ || !unregister_on_disconnect_) {
    return;
  }
  if (const auto fn = RequireTyped<UnregisterClientFn>("EspUnregisterClient")) {
    Record("EspUnregisterClient", fn(&client_id_));
  }
  registered_this_session_ = false;
}

bool EspSession::CreateQueue(std::uint32_t lifetime, const Guid* explicit_id) {
  const auto fn = RequireTyped<CreateEventQueueFn>("EspCreateEventQueue");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  if (lifetime < kEventQueueLifetimeClientSession ||
      lifetime > kEventQueueLifetimePersisted) {
    Warn("EspCreateEventQueue lifetime must be 1..3");
    Record("EspCreateEventQueue", kInvalidArg);
    return false;
  }
  if (queue_handle_) {
    TeardownQueueGracefully();
  }
  EventQueueDescriptor descriptor{};
  if (explicit_id != nullptr) {
    descriptor.id = *explicit_id;
  }
  descriptor.lifetime = lifetime;
  queue_disconnected_ = false;
  return Adopt("EspCreateEventQueue", queue_handle_, [&](void** slot) {
    return fn(AsSharedWrapper(client_handle_), &descriptor, slot);
  });
}

bool EspSession::OpenQueue(const Guid& queue_id) {
  const auto fn = RequireTyped<OpenEventQueueFn>("EspOpenEventQueue");
  if (fn == nullptr || !client_handle_ || IsNull(queue_id)) {
    return false;
  }
  Guid mutable_id = queue_id;
  Queue opened;
  if (!Adopt("EspOpenEventQueue", opened, [&](void** slot) {
        return fn(AsSharedWrapper(client_handle_), &mutable_id, slot);
      })) {
    return false;
  }
  if (queue_handle_) {
    TeardownQueueGracefully();
  }
  queue_handle_ = opened;
  return true;
}

bool EspSession::ConnectQueueToIocp(std::uint32_t max_worker_threads,
                                    UniqueHandle& out_iocp) {
  out_iocp.reset();
  const auto fn =
      RequireTyped<ConnectQueueIocpFn>("EspConnectEventQueueWithIocp");
  if (fn == nullptr || !queue_handle_) {
    return false;
  }
  HANDLE raw_iocp = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(queue_handle_), max_worker_threads, &raw_iocp);
  Record("EspConnectEventQueueWithIocp", result);
  if (Failed(result) || !UsableKernel(raw_iocp)) {
    if (UsableKernel(raw_iocp)) {
      CloseHandle(raw_iocp);
    }
    return false;
  }
  queue_connected_ = true;
  out_iocp.reset(raw_iocp);
  return true;
}

bool EspSession::CreateIocpQueue(UniqueHandle& out_iocp,
                                 std::uint32_t max_worker_threads) {
  return ConnectQueueToIocp(max_worker_threads, out_iocp);
}

bool EspSession::EnumerateClients(int& count, std::vector<Guid>* ids) {
  const auto fn =
      RequireTyped<EnumerateClientsFn>("EspEnumerateRegisteredClients");
  if (fn == nullptr) {
    return false;
  }
  count = 0;
  void* raw_list = nullptr;
  const EspResult result = fn(&count, &raw_list);
  UniqueEspBuffer list = AdoptEspBuffer(raw_list);
  Record("EspEnumerateRegisteredClients", result);
  if (Succeeded(result) && ids != nullptr) {
    ids->clear();
    if (count > 0 && list != nullptr) {
      const auto* first = static_cast<const Guid*>(list.get());
      ids->assign(first, first + count);
    }
  }
  return Succeeded(result);
}

bool EspSession::EnumerateConnectedClients(int& count, std::vector<Guid>* ids) {
  const auto fn =
      RequireTyped<EnumerateClientsFn>("EspEnumerateConnectedClients");
  if (fn == nullptr) {
    return false;
  }
  count = 0;
  void* raw_list = nullptr;
  const EspResult result = fn(&count, &raw_list);
  UniqueEspBuffer list = AdoptEspBuffer(raw_list);
  Record("EspEnumerateConnectedClients", result);
  if (Succeeded(result) && ids != nullptr) {
    ids->clear();
    if (count > 0 && list != nullptr) {
      const auto* first = static_cast<const Guid*>(list.get());
      ids->assign(first, first + count);
    }
  }
  return Succeeded(result);
}

bool EspSession::QueryClientDescriptor(const Guid& id,
                                       ClientDescriptorInfo& out) {
  out = ClientDescriptorInfo{};
  const auto fn =
      RequireTyped<QueryClientDescriptorFn>("EspQueryClientDescriptor");
  if (fn == nullptr || IsNull(id)) {
    return false;
  }
  Guid mutable_id = id;
  void* raw_desc = nullptr;
  const EspResult result = fn(&mutable_id, &raw_desc);
  UniqueEspBuffer desc_buf = AdoptEspBuffer(raw_desc);
  Record("EspQueryClientDescriptor", result);
  if (Failed(result) || desc_buf == nullptr) {
    return false;
  }
  const auto* desc = static_cast<const ClientRegisterDescriptor*>(desc_buf.get());
  out.id = desc->id;
  if (desc->name != nullptr) {
    out.name.assign(desc->name);
  }
  if (desc->altitude != nullptr) {
    out.altitude.assign(desc->altitude);
  }
  return true;
}

bool EspSession::UnregisterClientId(const Guid& id) {
  const auto fn = RequireTyped<UnregisterClientFn>("EspUnregisterClient");
  if (fn == nullptr) {
    return false;
  }
  Guid mutable_id = id;
  const EspResult result = fn(&mutable_id);
  Record("EspUnregisterClient", result);
  return Succeeded(result);
}

bool EspSession::EnumerateRuleIds(int lifetime, int& count,
                                  std::vector<Guid>* ids) {
  const auto fn = RequireTyped<EnumerateRuleIdsFn>("EspEnumerateRuleIds");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  count = 0;
  void* raw_list = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), lifetime, &count, &raw_list);
  UniqueEspBuffer list = AdoptEspBuffer(raw_list);
  Record("EspEnumerateRuleIds", result);
  if (Succeeded(result) && ids != nullptr) {
    ids->clear();
    if (count > 0 && list != nullptr) {
      const auto* first = static_cast<const Guid*>(list.get());
      ids->assign(first, first + count);
    }
  }
  return Succeeded(result);
}

bool EspSession::EnumerateAllRules(int& count, std::vector<Guid>* ids) {
  const auto fn =
      RequireTyped<EnumerateAllRulesFn>("EspEnumerateAllRulesForClient");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  count = 0;
  void* raw_list = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), &count, &raw_list);
  UniqueEspBuffer list = AdoptEspBuffer(raw_list);
  Record("EspEnumerateAllRulesForClient", result);
  if (Succeeded(result) && ids != nullptr) {
    ids->clear();
    if (count > 0 && list != nullptr) {
      const auto* first = static_cast<const Guid*>(list.get());
      ids->assign(first, first + count);
    }
  }
  return Succeeded(result);
}

bool EspSession::RemoveAllRules() {
  const auto fn = RequireTyped<RemoveAllRulesFn>("EspRemoveAllRulesForClient");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(client_handle_));
  Record("EspRemoveAllRulesForClient", result);
  if (Succeeded(result)) {
    CloseOwned(rules_, "EspCloseRule");
    installed_rule_summaries_.clear();
  }
  return Succeeded(result);
}

bool EspSession::RemoveRulesForLifetime(int lifetime) {
  const auto fn = RequireTyped<RemoveRulesFn>("EspRemoveRulesForClient");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(client_handle_), lifetime);
  Record("EspRemoveRulesForClient", result);
  if (Succeeded(result)) {
    std::erase_if(installed_rule_summaries_, [lifetime](const auto& item) {
      return item.lifetime == static_cast<std::uint32_t>(lifetime);
    });
  }
  return Succeeded(result);
}

bool EspSession::GetQueueId(Guid& id) {
  const auto fn = RequireTyped<GetEventQueueIdFn>("EspGetEventQueueId");
  if (fn == nullptr || !queue_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(queue_handle_), &id);
  Record("EspGetEventQueueId", result);
  return Succeeded(result);
}

bool EspSession::EnumerateEventQueueIds(int lifetime, int& count,
                                        std::vector<Guid>* ids) {
  const auto fn =
      RequireTyped<EnumerateEventQueueIdsFn>("EspEnumerateEventQueueIds");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  if (lifetime < static_cast<int>(kEventQueueLifetimeClientSession) ||
      lifetime > static_cast<int>(kEventQueueLifetimePersisted)) {
    Warn("EspEnumerateEventQueueIds lifetime must be 1, 2, or 3");
    return false;
  }
  count = 0;
  void* raw_list = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), lifetime, &count, &raw_list);
  UniqueEspBuffer list = AdoptEspBuffer(raw_list);
  Record("EspEnumerateEventQueueIds", result);
  if (Succeeded(result) && ids != nullptr) {
    ids->clear();
    if (count > 0 && list != nullptr) {
      const auto* first = static_cast<const Guid*>(list.get());
      ids->assign(first, first + count);
    }
  }
  return Succeeded(result);
}

bool EspSession::DeletePersistedEventQueue(const Guid& queue_id) {
  if (!client_handle_ || IsNull(queue_id)) {
    return false;
  }
  // A persisted queue can be released once no persisted rule references
  // it and all open handles have closed.
  const auto open_fn = RequireTyped<OpenEventQueueFn>("EspOpenEventQueue");
  const auto close_fn = RequireTyped<CloseOutFn>("EspCloseEventQueue");
  if (open_fn == nullptr || close_fn == nullptr) {
    return false;
  }
  Queue opened;
  Guid mutable_id = queue_id;
  if (!Adopt("EspOpenEventQueue", opened, [&](void** slot) {
        return open_fn(AsSharedWrapper(client_handle_), &mutable_id, slot);
      })) {
    return false;
  }
  const EspResult close_result = close_fn(AsSharedWrapper(opened));
  opened.reset();
  Record("EspCloseEventQueue", close_result);
  return Succeeded(close_result);
}

bool EspSession::ConnectQueueToCallback(QueueNotifyAbi callback,
                                        EspSession* context,
                                        std::uint32_t max_worker_threads) {
  const auto fn =
      RequireTyped<ConnectQueueCallbackFn>("EspConnectEventQueueWithCallback");
  if (fn == nullptr || !queue_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(queue_handle_),
                              max_worker_threads,
                              reinterpret_cast<void*>(callback), context);
  Record("EspConnectEventQueueWithCallback", result);
  if (Succeeded(result)) {
    queue_connected_ = true;
    queue_disconnected_ = false;
    return true;
  }
  return false;
}

bool EspSession::SetQueueStateChangeCallback(
    std::uint8_t memory_threshold_pct, std::uint8_t recovery_threshold_pct) {
  const auto fn = RequireTyped<SetStateChangeCallbackFn>(
      "EspSetEventQueueStateChangeCallback");
  if (fn == nullptr || !queue_handle_) {
    return false;
  }
  const EspResult result = fn(
      AsSharedWrapper(queue_handle_),
      reinterpret_cast<void*>(&OnQueueStateChange), this, memory_threshold_pct,
      recovery_threshold_pct);
  Record("EspSetEventQueueStateChangeCallback", result);
  if (Succeeded(result)) {
    state_callback_installed_ = true;
    return true;
  }
  return false;
}

bool EspSession::RemoveQueueStateChangeCallback() {
  const auto fn = RequireTyped<RemoveStateChangeCallbackFn>(
      "EspRemoveEventQueueStateChangeCallback");
  if (fn == nullptr || !queue_handle_) {
    state_callback_installed_ = false;
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(queue_handle_));
  Record("EspRemoveEventQueueStateChangeCallback", result);
  state_callback_installed_ = false;
  return Succeeded(result);
}

bool EspSession::DisconnectQueue() {
  const auto fn =
      RequireTyped<DisconnectEventQueueFn>("EspDisconnectEventQueue");
  if (fn == nullptr || !queue_handle_) {
    queue_connected_ = false;
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(queue_handle_));
  Record("EspDisconnectEventQueue", result);
  queue_connected_ = false;
  return Succeeded(result);
}

bool EspSession::GetEventCapabilities(std::uint32_t event_type,
                                      std::uint32_t& out_caps) {
  out_caps = 0;
  const auto fn =
      RequireTyped<GetEventCapabilitiesFn>("EspGetEventCapabilities");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(client_handle_),
                              static_cast<int>(event_type), &out_caps);
  Record("EspGetEventCapabilities", result);
  return Succeeded(result);
}

bool EspSession::ConnectAndArm() {
  if (!ConnectQueueToCallback(&OnQueueNotification, this,
                              queue_max_worker_threads_)) {
    return false;
  }
  return ArmNotifications(queue_arm_count_);
}

bool EspSession::AllocateAndArmNotification(Notification& out) {
  out.reset();
  const auto allocate_fn =
      RequireTyped<AllocateNotificationFn>("EspAllocateEventNotification");
  if (allocate_fn == nullptr || !queue_handle_) {
    return false;
  }
  void* raw = allocate_fn();
  if (raw == nullptr) {
    Record("EspAllocateEventNotification", kOutOfMemory);
    return false;
  }
  out = Notification{raw};
  TrackOwnedNotification(out);
  if (!notification_) {
    notification_ = out;
  }
  Record("EspAllocateEventNotification", kOk);
  return ArmNotification(out);
}

bool EspSession::ArmNotification(Notification target) {
  const auto arm_fn =
      RequireTyped<ArmNotificationFn>("EspArmEventNotification");
  if (arm_fn == nullptr || !queue_handle_ || !target) {
    return false;
  }
  const EspResult result =
      arm_fn(AsSharedWrapper(queue_handle_), target.abi());
  const bool armed = Succeeded(result) || result == kIoPending;
  Record("EspArmEventNotification", result, armed);
  return armed;
}

bool EspSession::ArmNotification() {
  const auto allocate_fn =
      RequireTyped<AllocateNotificationFn>("EspAllocateEventNotification");
  const auto arm_fn =
      RequireTyped<ArmNotificationFn>("EspArmEventNotification");
  if (allocate_fn == nullptr || arm_fn == nullptr || !queue_handle_) {
    return false;
  }
  if (!notification_) {
    void* raw = allocate_fn();
    if (raw == nullptr) {
      Record("EspAllocateEventNotification", kOutOfMemory);
      return false;
    }
    notification_ = Notification{raw};
    TrackOwnedNotification(notification_);
    Record("EspAllocateEventNotification", kOk);
  }
  return ArmNotification(notification_);
}

bool EspSession::ArmNotifications(std::uint32_t count) {
  const std::uint32_t target_count = count > 0u ? count : 1u;
  std::uint32_t armed = 0;
  for (std::size_t i = 0;
       i < owned_notifications_.size() && armed < target_count; ++i) {
    if (!owned_notifications_[i]) {
      continue;
    }
    if (!ArmNotification(owned_notifications_[i])) {
      return false;
    }
    if (!notification_) {
      notification_ = owned_notifications_[i];
    }
    ++armed;
    ++pump_.armed;
  }
  while (armed < target_count) {
    Notification extra;
    if (!AllocateAndArmNotification(extra)) {
      return false;
    }
    ++armed;
    ++pump_.armed;
  }
  return true;
}

bool EspSession::CompleteNotification(Notification target) {
  const auto fn =
      RequireTyped<CompleteNotificationFn>("EspCompleteEventNotification");
  if (fn == nullptr || !target) {
    return false;
  }
  const EspResult result = fn(target.abi());
  Record("EspCompleteEventNotification", result);
  return Succeeded(result);
}

bool EspSession::CompleteNotification() {
  return CompleteNotification(notification_);
}

bool EspSession::ClearQueue() {
  const auto fn = RequireTyped<ClearEventQueueFn>("EspClearEventQueue");
  if (fn == nullptr || !queue_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(queue_handle_));
  Record("EspClearEventQueue", result);
  return Succeeded(result);
}

bool EspSession::ClearQueueById(const Guid& id) {
  if (!client_handle_ || IsNull(id)) {
    Record("EspOpenEventQueue", kInvalidArg);
    return false;
  }
  if (queue_handle_ && api_.Resolve("EspGetEventQueueId") != nullptr) {
    Guid active{};
    if (!GetQueueId(active)) {
      return false;
    }
    if (active == id) {
      return ClearQueue();
    }
  }
  const auto open = RequireTyped<OpenEventQueueFn>("EspOpenEventQueue");
  const auto clear = RequireTyped<ClearEventQueueFn>("EspClearEventQueue");
  const auto close = RequireTyped<CloseOutFn>("EspCloseEventQueue");
  if (!open || !clear || !close) {
    Record("clear-queue", kModNotFound);
    return false;
  }
  Guid copy = id;
  Queue other;
  if (!Adopt("EspOpenEventQueue", other, [&](void** slot) {
        return open(AsSharedWrapper(client_handle_), &copy, slot);
      })) {
    return false;
  }
  const EspResult cleared = clear(AsSharedWrapper(other));
  const EspResult closed = close(AsSharedWrapper(other));
  Record("EspClearEventQueue", cleared);
  Record("EspCloseEventQueue", closed);
  return Succeeded(cleared) && Succeeded(closed);
}

bool EspSession::CreateStringCollection(const std::wstring& value,
                                        Collection& out,
                                        std::uint32_t string_flags) {
  const auto create_fn =
      RequireTyped<CreateCollectionFn>("EspCreateCollection");
  const auto update_fn =
      RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
  if (create_fn == nullptr || update_fn == nullptr || !client_handle_ ||
      value.empty()) {
    return false;
  }
  EspCollectionDescriptorRaw collection_desc{};
  collection_desc.collection_type = kCollectionTypeString;
  collection_desc.lifetime = kCollectionLifetimeClientSession;
  collection_desc.string_flags = string_flags;
  if (!Adopt("EspCreateCollection", out, [&](void** slot) {
        return create_fn(AsSharedWrapper(client_handle_), &collection_desc,
                         slot);
      })) {
    return false;
  }
  collections_.push_back(out);
  filter_strings_.push_back(value);
  CollectionUpdateEntry entry{};
  entry.operation = kCollectionUpdateAdd;
  const std::uint64_t bytes = filter_strings_.back().size() * sizeof(wchar_t);
  if (bytes == 0 || bytes > kMaxUtf16Bytes) {
    return false;
  }
  entry.utf16_bytes = static_cast<std::uint16_t>(bytes);
  entry.text = filter_strings_.back().c_str();
  collection_entries_.push_back(entry);
  const EspResult update_result = update_fn(
      AsSharedWrapper(out), kCollectionUpdateFlagNone, 1,
      &collection_entries_.back());
  Record("EspUpdateCollection", update_result);
  return Succeeded(update_result);
}

bool EspSession::CreateIntegerCollection(std::int64_t value, Collection& out) {
  const auto create_fn =
      RequireTyped<CreateCollectionFn>("EspCreateCollection");
  const auto update_fn =
      RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
  if (create_fn == nullptr || update_fn == nullptr || !client_handle_) {
    return false;
  }
  EspCollectionDescriptorRaw collection_desc{};
  collection_desc.collection_type = kCollectionTypeInteger;
  collection_desc.lifetime = kCollectionLifetimeClientSession;
  if (!Adopt("EspCreateCollection", out, [&](void** slot) {
        return create_fn(AsSharedWrapper(client_handle_), &collection_desc,
                         slot);
      })) {
    return false;
  }
  collections_.push_back(out);
  CollectionIntegerUpdateEntry entry{};
  entry.operation = kCollectionUpdateAdd;
  entry.value = value;
  integer_entries_.push_back(entry);
  const EspResult update_result = update_fn(
      AsSharedWrapper(out), kCollectionUpdateFlagNone, 1,
      &integer_entries_.back());
  Record("EspUpdateCollection", update_result);
  return Succeeded(update_result);
}

bool EspSession::CreateBinaryCollection(
    const std::vector<std::uint8_t>& bytes, Collection& out) {
  const auto create_fn =
      RequireTyped<CreateCollectionFn>("EspCreateCollection");
  const auto update_fn =
      RequireTyped<UpdateCollectionFn>("EspUpdateCollection");
  if (create_fn == nullptr || update_fn == nullptr || !client_handle_ ||
      bytes.empty()) {
    return false;
  }
  EspCollectionDescriptorRaw collection_desc{};
  collection_desc.collection_type = kCollectionTypeBinary;
  collection_desc.lifetime = kCollectionLifetimeClientSession;
  if (!Adopt("EspCreateCollection", out, [&](void** slot) {
        return create_fn(AsSharedWrapper(client_handle_), &collection_desc,
                         slot);
      })) {
    return false;
  }
  collections_.push_back(out);
  binary_storage_.push_back(bytes);
  CollectionBinaryUpdateEntry entry{};
  entry.operation = kCollectionUpdateAdd;
  entry.byte_count = static_cast<std::uint32_t>(binary_storage_.back().size());
  entry.data = binary_storage_.back().data();
  binary_entries_.push_back(entry);
  const EspResult update_result = update_fn(
      AsSharedWrapper(out), kCollectionUpdateFlagNone, 1,
      &binary_entries_.back());
  Record("EspUpdateCollection", update_result);
  return Succeeded(update_result);
}

bool EspSession::GetRuleId(Rule rule, Guid& out_id) {
  out_id = Guid{};
  const auto fn = RequireTyped<GetRuleIdFn>("EspGetRuleId");
  if (fn == nullptr || !rule) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(rule), &out_id);
  Record("EspGetRuleId", result);
  return Succeeded(result);
}

bool EspSession::QueryAllProperties() {
  bool any = false;
  for (const char* name : kPropertyQueryExports) {
    const auto fn = RequireTyped<QueryPropertiesFn>(name);
    if (fn == nullptr) {
      continue;
    }
    void* raw_buffer = nullptr;
    const EspResult result =
        fn(AsSharedWrapper(client_handle_), 0, nullptr, &raw_buffer);
    UniqueEspBuffer buffer = AdoptEspBuffer(raw_buffer);
    Record(name, result);
    if (!quiet_output_) {
      std::printf("query-smoke %s 0x%08x (count 0, client handle)\n", name,
                  static_cast<unsigned>(result));
    }
    any = true;
  }
  return any;
}

bool EspSession::OpenQueueById(const Guid& queue_id) {
  return OpenQueue(queue_id);
}

void EspSession::CloseQueue() { TeardownQueueGracefully(); }

bool EspSession::ExerciseCollections() {
  decoded_collection_entries_.clear();
  const auto close_fn = RequireTyped<CloseCollectionFn>("EspCloseCollection");
  if (close_fn == nullptr) {
    return false;
  }
  Collection collection{};
  if (!CreateStringCollection(L"*{65535}", collection,
                              kCollectionStringFlagSupportPatternMatch) ||
      !collection) {
    return false;
  }
  const bool read = EnumerateCollectionEntries(collection, kCollectionTypeString);
  Guid id{};
  const bool identified = GetCollectionId(collection, id);
  const bool cleared = ClearAndVerifyCollection(collection);
  const void* closed_raw = collection.get();
  const EspResult close_res = close_fn(AsSharedWrapper(collection));
  Record("EspCloseCollection", close_res);
  std::erase_if(collections_, [closed_raw](const Collection& item) {
    return !item || item.get() == closed_raw;
  });
  return read && identified && cleared && Succeeded(close_res);
}

bool EspSession::SetClientContextKey(const EspContextKeyUpdateRaw& update) {
  if (!ValidateContextKeyUpdate(update, false)) {
    Record("EspSetClientContextKey", kInvalidArg);
    return false;
  }
  const auto fn =
      RequireTyped<SetClientContextKeyFn>("EspSetClientContextKey");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  const EspResult result = fn(AsSharedWrapper(client_handle_), &update);
  Record("EspSetClientContextKey", result);
  return Succeeded(result);
}

bool EspSession::EnumerateClientContextKeys(
    int& count, std::vector<DecodedContextKey>* out_keys) {
  const auto fn = RequireTyped<EnumerateClientContextKeysFn>(
      "EspEnumerateAllClientContextKeys");
  if (fn == nullptr || !client_handle_) {
    return false;
  }
  count = 0;
  void* raw_keys = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(client_handle_), &count, &raw_keys);
  UniqueEspBuffer keys = AdoptEspBuffer(raw_keys);
  Record("EspEnumerateAllClientContextKeys", result);
  if (Succeeded(result)) {
    DecodeContextKeyArray(keys.get(), count, out_keys);
    if (!quiet_output_) {
      std::printf("client-context-keys %d\n", count);
    }
    if (keys != nullptr && count > 0) {
      const auto bounded = static_cast<std::size_t>(std::min(count, 4096));
      const auto* base = static_cast<const std::byte*>(keys.get());
      if (IsCommittedReadable(base, bounded * sizeof(EspContextKeyInfoRaw))) {
        for (std::size_t idx = 0; idx < bounded; ++idx) {
          EspContextKeyInfoRaw info{};
          std::memcpy(&info, base + idx * sizeof(EspContextKeyInfoRaw),
                      sizeof(info));
          DecodedContextKeyEntry entry =
              DecodeContextKeyInfo(info, IsCommittedReadable);
          if (!quiet_output_) {
            std::printf("client-context-key[%zu] %s\n", idx,
                        entry.formatted_value.c_str());
          }
          decoded_context_keys_.push_back(std::move(entry));
        }
      }
    }
  }
  return Succeeded(result);
}

bool EspSession::ExerciseContextKeys() {
  decoded_context_keys_.clear();
  const auto set_key_fn =
      RequireTyped<SetClientContextKeyFn>("EspSetClientContextKey");
  const auto enumerate_fn = RequireTyped<EnumerateClientContextKeysFn>(
      "EspEnumerateAllClientContextKeys");
  if (set_key_fn == nullptr || enumerate_fn == nullptr || !client_handle_) {
    return false;
  }
  alignas(8) const EspContextKeyUpdateRaw update =
      EspContextKeyUpdateRaw::MakeUint64(
          kContextKeyId, kDefaultContextKeyValue,
          kContextKeyLifetimeClientSession, kContextKeyOpCreateOrReplace);
  if (!SetClientContextKey(update)) {
    return false;
  }
  int count = 0;
  std::vector<DecodedContextKey> decoded;
  return EnumerateClientContextKeys(count, &decoded);
}

void EspSession::OnQueueNotification(void* notification, void* context) {
  if (context != nullptr) {
    static_cast<EspSession*>(context)->HandleQueueNotification(
        Notification{notification});
  }
}

void __stdcall EspSession::OnQueueStateChange(std::uint32_t state, void* data,
                                              void* context) {
  static_cast<void>(data);
  if (context != nullptr) {
    static_cast<EspSession*>(context)->HandleQueueStateChange(state);
  }
}

void EspSession::HandleQueueStateChange(std::uint32_t state) noexcept {
  state_changes_received_.fetch_add(1u, std::memory_order_relaxed);
  const char* label = "UNKNOWN";
  if (state == 1) {
    label = "FULL";
  } else if (state == 2) {
    label = "MEMORY_THRESHOLD_EXCEEDED";
  } else if (state == 3) {
    label = "RECOVERED";
  }
  Log::Info(std::format("queue state change: {} ({})", state, label));
}

void EspSession::HandleQueueNotification(const Notification notification) {
  if (!notification) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    delivered_queue_.push_back(notification);
  }
  queue_cv_.notify_one();
}

void EspSession::StopPump(std::string_view reason, EspResult result) {
  if (Failed(pump_.first_failure)) {
    return;
  }
  pump_.stop_reason = reason;
  pump_.first_failure = result;
  if (Failed(result)) {
    Record(std::format("pump:{}", reason), result);
  }
}

bool EspSession::PumpReady(unsigned long long deadline, HANDLE stop_event) {
  if (stop_event != nullptr) {
    const DWORD wait = WaitForSingleObject(stop_event, 0);
    if (wait == WAIT_FAILED) {
      StopPump("wait_failed", HRESULT_FROM_WIN32(GetLastError()));
      return false;
    }
    if (wait == WAIT_OBJECT_0) {
      StopPump("cancelled");
      return false;
    }
  }
  if (GetTickCount64() >= deadline) {
    StopPump("timeout");
    return false;
  }
  return true;
}

bool EspSession::ConsumeNotification(unsigned long long deadline,
                                     unsigned max_notifications,
                                     HANDLE stop_event) {
  Notification delivered{};
  {
    std::unique_lock<std::mutex> lock(queue_mutex_);
    for (;;) {
      // Check the deadline and stop handle even if deliveries never run out.
      if (!PumpReady(deadline, stop_event)) {
        return false;
      }
      if (!delivered_queue_.empty()) {
        delivered = delivered_queue_.front();
        delivered_queue_.pop_front();
        break;
      }
      const ULONGLONG now = GetTickCount64();
      if (now >= deadline) {
        StopPump("timeout");
        return false;
      }
      const ULONGLONG remaining = deadline - now;
      const ULONGLONG slice =
          (stop_event != nullptr && remaining > 25u) ? 25u : remaining;
      (void)queue_cv_.wait_for(lock, std::chrono::milliseconds{slice},
                               [&] { return !delivered_queue_.empty(); });
    }
  }
  return EmitCompleteAndRearm(delivered, max_notifications);
}

EspSession::DeliveryMatch EspSession::MatchDelivery(
    const NotificationKeys& keys) noexcept {
  if (IsNull(keys.rule_id)) return {};
  for (auto& root : installed_rule_summaries_) {
    const auto* queries = &root.queries;
    if (root.id != keys.rule_id) {
      const auto child = std::ranges::find_if(root.child_queries, [&](const auto& item) {
        return item.first == keys.rule_id;
      });
      if (child == root.child_queries.end()) continue;
      queries = &child->second;
    }
    // Installed summaries survive BeginRequest and upserts. Only this
    // request's successful top-level submissions authorize command recipes.
    if (IsNotificationRequest() &&
        (root.event_type != keys.event_type || IsNull(root.id) ||
         !std::ranges::any_of(rule_results_, [&](const RuleResult& result) {
           return result.committed && result.id == root.id &&
                  result.event_type == keys.event_type;
         }))) {
      continue;
    }
    return {&root, queries};
  }
  return {};
}

bool EspSession::EmitCompleteAndRearm(Notification delivered,
                                      unsigned max_notifications) {
  const auto* bytes = static_cast<const std::byte*>(delivered.get());
  if (IsDisconnectedNotification(bytes)) {
    queue_disconnected_ = true;
    queue_connected_ = false;
    Record("notification:disconnected", kOk);
    StopPump("disconnected");
    return false;
  }
  NotificationKeys keys;
  const bool decoded = bytes && DecodeNotificationKeys(bytes, keys);
  const auto match = decoded ? MatchDelivery(keys) : DeliveryMatch{};
  if (decoded && IsNull(pump_.queue_id)) {
    pump_.queue_id = keys.event_queue_id;
  }
  if (IsNotificationRequest() && !decoded) {
    last_notify_query_ok_ = false;
    StopPump("query_failed", kInvalidArg);
  } else if (IsNotificationRequest() && !match.root) {
    ++pump_.skipped_unrelated;
  } else {
    ++pump_.received;
    if (match.root) ++match.root->hits;
    Log::Info(bytes ? FormatQueueNotification(bytes, pump_.received)
                    : FormatEmptyNotificationLine(pump_.received));
    Record("notification", kOk);
    if (IsNotificationRequest() || (match.queries && !match.queries->empty())) {
      const auto start = steps_.size();
      if (!QueryDelivery(keys, match)) {
        last_notify_query_ok_ = false;
        if (IsNotificationRequest() || require_all_properties_) {
          StopPump("query_failed", LastFailedStepSince(start));
        }
      }
      if (!quiet_output_) {
        std::fflush(stdout);
      }
    }
  }
  // A failed property read still leaves the delivery to acknowledge.
  const auto complete_start = steps_.size();
  if (!CompleteNotification(delivered)) {
    StopPump("completion_failed",
             LastFailedStepSince(complete_start, kModNotFound));
    return false;
  }
  ++pump_.completed;
  if (Failed(pump_.first_failure)) {
    return false;
  }
  if (pump_.received >= max_notifications) {
    StopPump("limit");
    return false;
  }
  const auto arm_start = steps_.size();
  if (!ArmNotification(delivered)) {
    ++pump_.rearm_failures;
    StopPump("rearm_failed", LastFailedStepSince(arm_start, kModNotFound));
    return false;
  }
  ++pump_.rearmed;
  return true;
}

EspResult EspSession::LastFailedStepSince(
    std::size_t start_index, EspResult fallback) const noexcept {
  for (std::size_t i = steps_.size(); i > start_index; --i) {
    const StepResult& entry = steps_[i - 1];
    if (!entry.ok && Failed(entry.result)) {
      return entry.result;
    }
  }
  return fallback;
}

EspResult EspSession::PumpNotifications(unsigned milliseconds,
                                        unsigned max_notifications,
                                        HANDLE stop_event) {
  return Pump(false, milliseconds, max_notifications, stop_event);
}

EspResult EspSession::PumpNotificationsIocp(unsigned milliseconds,
                                            unsigned max_notifications,
                                            HANDLE stop_event) {
  return Pump(true, milliseconds, max_notifications, stop_event);
}

EspResult EspSession::Pump(bool use_iocp, unsigned milliseconds,
                           unsigned max_notifications, HANDLE stop_event) {
  pump_ = {};
  queue_disconnected_ = false;
  last_notify_query_ok_ = true;
  ResetRuleHitCounts();
  if (!queue_handle_) {
    StopPump("no_queue");
    if (stop_event != nullptr) {
      const DWORD wait = WaitForSingleObject(stop_event, milliseconds);
      if (wait == WAIT_FAILED) {
        StopPump("wait_failed", HRESULT_FROM_WIN32(GetLastError()));
      } else if (wait == WAIT_OBJECT_0) {
        StopPump("cancelled");
      }
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds{milliseconds});
    }
    return LastPumpResult();
  }
  if (api_.Resolve("EspGetEventQueueId")) {
    (void)GetQueueId(pump_.queue_id);
  }
  {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    delivered_queue_.clear();
  }
  UniqueHandle iocp;
  const auto connect_start = steps_.size();
  const bool connected =
      use_iocp ? ConnectQueueToIocp(queue_max_worker_threads_, iocp)
               : ConnectQueueToCallback(&OnQueueNotification, this,
                                        queue_max_worker_threads_);
  if (!connected) {
    const auto fallback = steps_.size() == connect_start ? kModNotFound : kFail;
    StopPump("connect_failed", LastFailedStepSince(connect_start, fallback));
    return LastPumpResult();
  }

  // Finish disconnect before closing the port or reading the final result.
  {
    struct ScopedDisconnect {
      EspSession& session;
      ~ScopedDisconnect() {
        const auto start = session.steps_.size();
        if (session.queue_connected_ && !session.DisconnectQueue()) {
          session.StopPump("disconnect_failed",
                           session.LastFailedStepSince(start, kModNotFound));
        }
        std::lock_guard<std::mutex> lock(session.queue_mutex_);
        session.delivered_queue_.clear();
      }
    } guard{*this};

    const auto arm_start = steps_.size();
    if (!ArmNotifications(queue_arm_count_)) {
      StopPump("arm_failed", LastFailedStepSince(arm_start, kModNotFound));
    } else {
      Log::Info("monitor: receive armed");
      if (max_notifications == 0) {
        StopPump("limit");
      } else if (use_iocp) {
        PumpConnectedIocp(iocp.get(), milliseconds, max_notifications, stop_event);
      } else {
        const ULONGLONG deadline = GetTickCount64() + milliseconds;
        while (ConsumeNotification(deadline, max_notifications, stop_event)) {
        }
      }
    }
  }
  Log::Info(std::format("notification pump received {}", pump_.received));
  return LastPumpResult();
}

void EspSession::PumpConnectedIocp(HANDLE iocp_port, unsigned milliseconds,
                                   unsigned max_notifications,
                                   HANDLE stop_event) {
  const ULONGLONG deadline = GetTickCount64() + milliseconds;
  while (pump_.received < max_notifications && PumpReady(deadline, stop_event)) {
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) {
      StopPump("timeout");
      break;
    }
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED overlapped = nullptr;
    const ULONGLONG remaining = deadline - now;
    const DWORD wait = static_cast<DWORD>(
        (stop_event != nullptr && remaining > 25u) ? 25u : remaining);
    if (!GetQueuedCompletionStatus(iocp_port, &bytes, &key, &overlapped,
                                   wait)) {
      const DWORD error = GetLastError();
      if (error != WAIT_TIMEOUT || overlapped != nullptr) {
        StopPump("wait_failed", HRESULT_FROM_WIN32(error));
        break;
      }
      continue;
    }
    if (key == kIocpCompletionKeyTeardown) {
      StopPump("disconnected");
      break;
    }
    if (key == kIocpCompletionKeyNotification && overlapped &&
        !EmitCompleteAndRearm(Notification{overlapped}, max_notifications)) {
      break;
    }
  }
}

EspResult EspSession::CallRaw(
    const ExportDescriptor& descriptor,
    const std::array<std::uintptr_t, EspApi::kMaxArity>& arguments,
    bool* caught) {
  const EspResult result =
      static_cast<EspResult>(api_.Invoke(descriptor, arguments, caught));
  Record("call:" + descriptor.name, result);
  return result;
}

namespace {

[[nodiscard]] std::wstring LowercaseInvariant(std::wstring_view input) {
  if (input.empty()) {
    return {};
  }
  const int required = LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, input.data(),
      static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr, 0);
  if (required <= 0) {
    std::wstring fallback(input);
    for (wchar_t& ch : fallback) {
      if (ch >= L'A' && ch <= L'Z') {
        ch = static_cast<wchar_t>(ch - L'A' + L'a');
      }
    }
    return fallback;
  }
  std::wstring lowered(static_cast<std::size_t>(required), L'\0');
  const int written = LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, input.data(),
      static_cast<int>(input.size()), lowered.data(), required, nullptr,
      nullptr, 0);
  if (written > 0) {
    lowered.resize(static_cast<std::size_t>(written));
  }
  return lowered;
}

[[nodiscard]] EspResult InitNormalizedUnicodeString(
    InitUnicodeStringFn init_fn, const std::wstring& storage,
    EspUnicodeStringRaw& out) noexcept {
  out = EspUnicodeStringRaw{};
  if (storage.size() > 0x7FFFu) {
    return kInvalidArg;
  }
  if (init_fn != nullptr) {
    const EspResult hr = init_fn(storage.c_str(), &out);
    if (Failed(hr)) {
      out = EspUnicodeStringRaw{};
      return hr;
    }
  } else {
    out.byte_length = static_cast<std::uint16_t>(storage.size() * sizeof(wchar_t));
    out.buffer = storage.c_str();
  }
  // Zero padding bytes +2..+7 and normalize an empty string to
  // {0, 0, 0, nullptr}. The client rejects a non-null buffer for a zero
  // length here with 0x80070057.
  out.pad0 = 0;
  out.pad1 = 0;
  if (out.byte_length == 0) {
    out.buffer = nullptr;
  }
  return kOk;
}

}  // namespace

bool MatchPatternWithApi(const EspApi& api, std::wstring_view pattern,
                         std::wstring_view input, bool ignore_case,
                         bool& out_matched, EspResult& out_result) {
  out_matched = false;
  out_result = kModNotFound;
  const auto match_fn =
      api.Typed<StringMatchesPatternFn>("EspStringMatchesPattern");
  if (match_fn == nullptr) {
    return false;
  }
  const auto init_fn = api.Typed<InitUnicodeStringFn>("EspInitUnicodeString");

  const std::wstring norm_pattern =
      ignore_case ? LowercaseInvariant(pattern) : std::wstring(pattern);
  const std::wstring norm_input =
      ignore_case ? LowercaseInvariant(input) : std::wstring(input);

  alignas(8) EspUnicodeStringRaw u_pattern{};
  alignas(8) EspUnicodeStringRaw u_input{};

  out_result = InitNormalizedUnicodeString(init_fn, norm_pattern, u_pattern);
  if (Failed(out_result)) {
    return false;
  }
  out_result = InitNormalizedUnicodeString(init_fn, norm_input, u_input);
  if (Failed(out_result)) {
    return false;
  }

  int matched_flag = 0;
  out_result = match_fn(&u_input, &u_pattern, &matched_flag);
  if (Failed(out_result)) {
    return false;
  }
  out_matched = (matched_flag != 0);
  return true;
}

}  // namespace esptool::esp
