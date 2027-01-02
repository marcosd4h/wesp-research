#pragma once

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspCall.h"
#include "esp/EspComparandEncode.h"
#include "esp/EspEventConfigAbi.h"
#include "esp/EspFilterAttach.h"
#include "esp/EspIoConfigAbi.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspStatus.h"
#include "esp/EspTypes.h"
#include "model/RuleDocument.h"
#include "util/JsonWriter.h"
#include "util/UniqueHandle.h"

namespace esptool::esp {

constexpr ULONG_PTR kIocpCompletionKeyNotification = 0;
constexpr ULONG_PTR kIocpCompletionKeyTeardown = 1;

// RAII custom deleter for heap allocations returned by espclient.dll exports.
struct EspBufferDeleter {
  FreeMemoryFn free_fn = nullptr;
  void operator()(void* ptr) const noexcept {
    if (ptr != nullptr && free_fn != nullptr) {
      free_fn(ptr);
    }
  }
};

using UniqueEspBuffer = std::unique_ptr<void, EspBufferDeleter>;

// Decoded representation of ESP_CLIENT_DESCRIPTOR returned by
// EspQueryClientDescriptor.
struct ClientDescriptorInfo {
  Guid id{};
  std::wstring name;
  std::wstring altitude;
};

// Decoded representation of one ESP_CONTEXT_KEY_INFO entry.
struct DecodedContextKey {
  std::int32_t key_id = 0;
  std::uint32_t lifetime = 0;
  std::uint32_t value_type = 0;
  std::uint64_t u64_val = 0;
  std::wstring str_val;
  std::vector<std::uint8_t> bin_val;
};

// Result of one session operation.
struct StepResult {
  std::string step;
  EspResult result = 0;
  bool ok = false;
};

// Outcome of InstallRules. Distinguishes a complete install from a partial one
// so a caller cannot read "some rules were committed" as "every rule is armed".
enum class InstallStatus {
  Failed,    // Nothing usable was committed.
  Partial,   // Some rules were committed; at least one rule was refused.
  Complete,  // Every rule in the document was committed.
};

[[nodiscard]] bool DocumentNeedsQueue(
    const model::RuleDocument& document) noexcept;
[[nodiscard]] std::uint32_t DocumentRequiredQueueLifetime(
    const model::RuleDocument& document) noexcept;

struct RulePlan;
struct NotificationKeys;

struct PumpDiagnostics {
  Guid queue_id{};
  unsigned armed = 0;
  // Only accepted deliveries consume the request limit. Completion and rearm
  // counts include successful operations on unrelated queue traffic.
  unsigned received = 0;
  unsigned skipped_unrelated = 0;
  unsigned completed = 0;
  unsigned rearmed = 0;
  unsigned rearm_failures = 0;
  std::string stop_reason = "not_started";
  EspResult first_failure = kOk;
};

// Owns a client, an event queue, notifications, and handles created in a run.
class EspSession {
 public:
  explicit EspSession(const EspApi& api) : api_(api) {}
  ~EspSession();

  EspSession(const EspSession&) = delete;
  EspSession& operator=(const EspSession&) = delete;
  EspSession(EspSession&&) = delete;
  EspSession& operator=(EspSession&&) = delete;

  [[nodiscard]] bool Connect(const model::ClientSpec& client);
  [[nodiscard]] bool ConnectExisting(const Guid& id);
  void Disconnect();
  // Reset request results without changing the active connection or policy.
  void BeginRequest();
  [[nodiscard]] bool ClearQueueById(const Guid& id);
  [[nodiscard]] const PumpDiagnostics& PumpStats() const noexcept {
    return pump_;
  }
  void WritePumpDiagnostics(JsonWriter& jw) const;
  void WriteQueryResults(JsonWriter& jw) const;
  void SetRequireAllProperties(bool enabled) noexcept {
    require_all_properties_ = enabled;
  }
  void SetNotifyQueryMode(bool enabled = true) noexcept {
    notify_query_mode_ = enabled;
  }
  // The caller owns any pointed-to string or binary payload through the pump.
  void SetNotifyContextUpdate(const EspContextKeyUpdateRaw& update) noexcept {
    notify_context_update_ = update;
  }

  using QueueNotifyAbi = void (*)(void* notification, void* context);
  using QueueStateChangeAbi = void(__stdcall*)(std::uint32_t state, void* data,
                                               void* context);

  [[nodiscard]] bool CreateQueue(
      std::uint32_t lifetime = kEventQueueLifetimeClientSession,
      const Guid* explicit_id = nullptr);
  [[nodiscard]] bool OpenQueue(const Guid& queue_id);
  [[nodiscard]] bool ConnectQueueToIocp(std::uint32_t max_worker_threads,
                                        UniqueHandle& out_iocp);
  [[nodiscard]] bool ConnectQueueToCallback(
      QueueNotifyAbi callback, EspSession* context,
      std::uint32_t max_worker_threads = 0);
  [[nodiscard]] bool SetQueueStateChangeCallback(
      std::uint8_t memory_threshold_pct, std::uint8_t recovery_threshold_pct);
  [[nodiscard]] bool RemoveQueueStateChangeCallback();
  [[nodiscard]] bool DisconnectQueue();
  [[nodiscard]] bool AllocateAndArmNotification(Notification& out);
  [[nodiscard]] bool ArmNotification();
  [[nodiscard]] bool ArmNotification(Notification target);
  [[nodiscard]] bool ArmNotifications(std::uint32_t count);
  [[nodiscard]] bool ConnectAndArm();
  [[nodiscard]] bool CompleteNotification();
  [[nodiscard]] bool CompleteNotification(Notification target);
  [[nodiscard]] bool ClearQueue();
  [[nodiscard]] bool GetEventCapabilities(std::uint32_t event_type,
                                          std::uint32_t& out_caps);

  [[nodiscard]] InstallStatus InstallRules(
      const model::RuleDocument& document,
      std::uint32_t update_type = kRuleUpdateTypeAdd,
      std::uint32_t update_flags = kRuleUpdateFlagsNone);
  [[nodiscard]] bool DeleteRulesByIds(const std::vector<Guid>& rule_ids);
  [[nodiscard]] bool EnableRulesByIds(const std::vector<Guid>& rule_ids);
  [[nodiscard]] bool DisableRulesByIds(const std::vector<Guid>& rule_ids);
  [[nodiscard]] bool GetRuleId(Rule rule, Guid& out_id);
  struct InstalledRuleSummary {
    Guid id{};
    std::string name;
    std::uint32_t event_type = 0;
    std::uint32_t hits = 0;
    std::uint32_t lifetime = 0;
    std::vector<model::QueryRecipe> queries;
    std::vector<std::pair<Guid, std::vector<model::QueryRecipe>>> child_queries;
  };
  struct RuleResult {
    Guid id{};
    std::string name;
    std::uint32_t event_type = 0;
    std::uint32_t lifetime = 0;
    bool submitted = false;
    bool committed = false;
    bool verified = false;
    EspResult status = kFail;
  };
  void WriteRuleResults(JsonWriter& jw) const;
  [[nodiscard]] bool VerifyPersistedRules();
  [[nodiscard]] const std::vector<RuleResult>& RuleResults() const noexcept {
    return rule_results_;
  }

  [[nodiscard]] const std::vector<Rule>& InstalledRules() const noexcept {
    return rules_;
  }
  [[nodiscard]] const std::vector<InstalledRuleSummary>&
  InstalledRuleSummaries() const noexcept {
    return installed_rule_summaries_;
  }
  void ResetRuleHitCounts() noexcept {
    for (InstalledRuleSummary& item : installed_rule_summaries_) {
      item.hits = 0;
    }
  }
  [[nodiscard]] EspResult AttachFilterToDescriptor(RuleDescriptor& descriptor,
                                                   const model::RuleSpec& spec,
                                                   Filter filter);
  // Parent-chain predicate routing. Allocates `depth`
  // nested ESP_PROCESS_CONFIG records in session-stable storage, chains
  // their +384 parent_process_config pointers, writes the chain head into
  // the child process config's parent pointer slot, sets the chain-mode
  // Flags word at +0 of each nested config, and attaches `filter` at the
  // head nested config's Filter slot (+8).
  [[nodiscard]] EspResult AttachParentChainProcessFilter(
      RuleDescriptor& descriptor, FoIoConfigBlob* blob,
      const ResolvedFilterSlot& slot, Filter filter,
      const model::FilterNode& leaf);

  [[nodiscard]] bool QueryAllProperties();
  [[nodiscard]] bool QueryFromNotification(Notification target);
  [[nodiscard]] bool QueryKind(std::string_view kind, EventObject view,
                               const unsigned* ids, unsigned count);
  [[nodiscard]] bool IsPropertySupported(std::string_view kind,
                                         unsigned property_id,
                                         std::uint32_t& supported);
  [[nodiscard]] bool CreatePidReference(std::string_view export_name, int pid,
                                        ObjectReference& out);
  [[nodiscard]] bool CreatePathReference(std::string_view export_name,
                                         std::wstring_view path,
                                         ObjectReference& out);
  [[nodiscard]] bool CreateDesktopReference(std::wstring_view name,
                                            ObjectReference& out);
  [[nodiscard]] bool CreateVolumeReference(const Guid& volume,
                                           ObjectReference& out);
  [[nodiscard]] bool CreateFileIdReference(const Guid& volume,
                                           const FileIdDescriptorRaw& file_id,
                                           ObjectReference& out);
  [[nodiscard]] bool CreateStreamByIdReference(
      const Guid& volume, const FileIdDescriptorRaw& file_id,
      const wchar_t* stream_name, ObjectReference& out);
  [[nodiscard]] bool CreateEventObjectReference(const EventObject& view,
                                                ObjectReference& out);
  [[nodiscard]] bool CreateEventObjectById(std::uint64_t event_object_id,
                                           ObjectReference& out);
  [[nodiscard]] bool UnwrapReference(const ObjectReference& ref,
                                     EventObject& view);
  [[nodiscard]] bool DuplicateReference(const ObjectReference& ref,
                                        ObjectReference& out);
  [[nodiscard]] bool GetEventObjectId(const EventObject& view,
                                      std::uint64_t& id);
  [[nodiscard]] bool GetEventObjectType(const EventObject& view, int& type);

  [[nodiscard]] bool SetClientContextKey(const EspContextKeyUpdateRaw& update);
  [[nodiscard]] bool EnumerateClientContextKeys(
      int& count, std::vector<DecodedContextKey>* out_keys = nullptr);
  [[nodiscard]] bool SetEventObjectContextKey(
      const EventObject& view, const EspContextKeyUpdateRaw& update);
  [[nodiscard]] bool SetEventObjectContextKey(const EventObject& view);
  [[nodiscard]] bool SetEventObjectContextKey(const ObjectReference& ref);
  [[nodiscard]] bool EnumerateEventObjectContextKeys(
      const EventObject& view, int* out_count = nullptr,
      std::vector<DecodedContextKey>* out_keys = nullptr);
  [[nodiscard]] bool EnumerateEventObjectContextKeys(
      const ObjectReference& ref);

  void CloseReference(ObjectReference& ref);
  [[nodiscard]] bool CreateCollectionRaw(const EspCollectionDescriptorRaw& desc,
                                         Collection& out);
  [[nodiscard]] bool GetCollectionId(Collection collection, Guid& out_id);
  [[nodiscard]] bool EnumerateCollectionEntries(
      Collection collection, std::uint32_t collection_type_hint = 0);
  [[nodiscard]] bool OpenNamedCollection(const Guid& id, Collection& out);
  [[nodiscard]] bool UpdateCollection(Collection collection,
                                      std::uint32_t flags,
                                      std::uint32_t entry_count,
                                      const void* entries);
  [[nodiscard]] bool ClearCollectionEntries(Collection collection);
  [[nodiscard]] bool EnumerateCollectionIds(int lifetime, int& count,
                                            std::vector<Guid>* ids);
  [[nodiscard]] bool EnumerateAllCollectionsForClient(
      int& total_count, std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool EnumerateEventQueueIds(int lifetime, int& count,
                                            std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool DeletePersistedCollection(const Guid& collection_id);
  [[nodiscard]] bool DeletePersistedEventQueue(const Guid& queue_id);
  [[nodiscard]] bool InstallDocumentCollections(
      const model::RuleDocument& document);
  [[nodiscard]] Collection FindNamedCollection(std::string_view name) const;
  [[nodiscard]] UniqueEspBuffer AdoptEspBuffer(void* raw);
  void FreeEspBuffer(void* buffer);
  [[nodiscard]] bool ExerciseCollections();
  [[nodiscard]] bool ExerciseCollectionsExtended(int lifetime, bool enum_ids,
                                                 bool do_open,
                                                 const Guid* open_id,
                                                 std::uint32_t create_type);
  [[nodiscard]] bool ExerciseContextKeys();
  [[nodiscard]] bool OpenQueueById(const Guid& queue_id);
  void CloseQueue();

  [[nodiscard]] EspResult PumpNotifications(unsigned milliseconds,
                                            unsigned max_notifications,
                                            HANDLE stop_event = nullptr);
  [[nodiscard]] EspResult PumpNotificationsIocp(unsigned milliseconds,
                                                unsigned max_notifications,
                                                HANDLE stop_event = nullptr);
  void PumpConnectedIocp(HANDLE iocp_port, unsigned milliseconds,
                         unsigned max_notifications,
                         HANDLE stop_event = nullptr);
  [[nodiscard]] EspResult LastPumpResult() const noexcept {
    return pump_.first_failure;
  }

  void SetUnregisterOnDisconnect(bool value) noexcept {
    unregister_on_disconnect_ = value;
  }
  void SetNotifyFallbackPid(int pid) noexcept { notify_fallback_pid_ = pid; }
  void SetNotifyFallbackPath(std::wstring path) {
    notify_fallback_path_ = std::move(path);
  }
  void AddNotifyQueryRecipe(std::uint32_t event_type,
                            model::QueryRecipe recipe) {
    notify_queries_.emplace_back(event_type, std::move(recipe));
  }
  [[nodiscard]] bool LastNotifyQueryOk() const noexcept {
    return last_notify_query_ok_;
  }
  [[nodiscard]] unsigned StateChangesReceived() const noexcept {
    return state_changes_received_.load(std::memory_order_relaxed);
  }
  void SetIocpPump(bool value) noexcept { iocp_pump_ = value; }
  [[nodiscard]] bool IocpPump() const noexcept { return iocp_pump_; }
  void SetQuietOutput(bool value) noexcept { quiet_output_ = value; }
  [[nodiscard]] bool QuietOutput() const noexcept { return quiet_output_; }
  void SetQueueMaxWorkerThreads(std::uint32_t count) noexcept {
    queue_max_worker_threads_ = count;
  }
  [[nodiscard]] std::uint32_t QueueMaxWorkerThreads() const noexcept {
    return queue_max_worker_threads_;
  }
  void SetQueueArmCount(std::uint32_t count) noexcept {
    queue_arm_count_ = count > 0u ? count : 1u;
  }
  [[nodiscard]] std::uint32_t QueueArmCount() const noexcept {
    return queue_arm_count_;
  }
  [[nodiscard]] bool QueueDisconnected() const noexcept {
    return queue_disconnected_;
  }

  struct SupportedProbeResult {
    std::string kind;
    unsigned property_id = 0;
    std::uint32_t supported = 0;
    bool ok = false;
    EspResult status = kFail;
  };

  [[nodiscard]] const std::vector<DecodedEspProperty>& QueriedProperties()
      const noexcept {
    return queried_properties_;
  }
  [[nodiscard]] const std::vector<SupportedProbeResult>& SupportedProbes()
      const noexcept {
    return supported_probes_;
  }
  [[nodiscard]] const std::vector<DecodedCollectionEntry>& CollectionEntries()
      const noexcept {
    return decoded_collection_entries_;
  }
  [[nodiscard]] const std::vector<Guid>& EnumeratedCollectionIds()
      const noexcept {
    return enumerated_collection_ids_;
  }
  [[nodiscard]] const std::vector<DecodedContextKeyEntry>& DecodedContextKeys()
      const noexcept {
    return decoded_context_keys_;
  }

  [[nodiscard]] bool EnumerateClients(int& count,
                                      std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool EnumerateConnectedClients(
      int& count, std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool QueryClientDescriptor(const Guid& id,
                                           ClientDescriptorInfo& out);
  [[nodiscard]] bool UnregisterClientId(const Guid& id);
  [[nodiscard]] bool EnumerateRuleIds(int lifetime, int& count,
                                      std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool EnumerateAllRules(int& count,
                                       std::vector<Guid>* ids = nullptr);
  [[nodiscard]] bool RemoveAllRules();
  [[nodiscard]] bool RemoveRulesForLifetime(int lifetime);
  [[nodiscard]] bool GetQueueId(Guid& id);
  [[nodiscard]] bool CreateIocpQueue(UniqueHandle& out_iocp,
                                     std::uint32_t max_worker_threads = 0);

  [[nodiscard]] unsigned NotificationsReceived() const noexcept {
    return pump_.received;
  }

  [[nodiscard]] const std::vector<StepResult>& Steps() const noexcept {
    return steps_;
  }
  [[nodiscard]] const std::vector<std::string>& Warnings() const noexcept {
    return warnings_;
  }
  [[nodiscard]] Client ClientHandle() const noexcept { return client_handle_; }
  [[nodiscard]] Queue QueueHandle() const noexcept { return queue_handle_; }
  [[nodiscard]] Notification NotificationHandle() const noexcept {
    return notification_;
  }
  [[nodiscard]] const Guid& ClientId() const noexcept { return client_id_; }

  EspResult CallRaw(
      const ExportDescriptor& descriptor,
      const std::array<std::uintptr_t, EspApi::kMaxArity>& arguments,
      bool* caught = nullptr);

 private:
  [[nodiscard]] bool ClearAndVerifyCollection(Collection collection);
  void Record(std::string step, EspResult result, std::optional<bool> ok = {});
  void Warn(std::string message);
  [[nodiscard]] const ExportDescriptor* Require(std::string_view name);

  template <class Fn>
  [[nodiscard]] Fn RequireTyped(std::string_view name) {
    const ExportDescriptor* descriptor = Require(name);
    return descriptor != nullptr ? reinterpret_cast<Fn>(descriptor->address)
                                 : nullptr;
  }

  template <typename Tag>
  [[nodiscard]] static constexpr std::string_view CloserForTag() noexcept {
    if constexpr (std::is_same_v<Tag, ClientTag>) {
      return "EspDisconnectClient";
    } else if constexpr (std::is_same_v<Tag, QueueTag>) {
      return "EspCloseEventQueue";
    } else if constexpr (std::is_same_v<Tag, ObjectReferenceTag>) {
      return "EspCloseEventObjectReference";
    } else if constexpr (std::is_same_v<Tag, CollectionTag>) {
      return "EspCloseCollection";
    } else if constexpr (std::is_same_v<Tag, FilterTag>) {
      return "EspCloseFilter";
    } else if constexpr (std::is_same_v<Tag, RuleTag>) {
      return "EspCloseRule";
    } else {
      return {};
    }
  }

  template <typename Tag>
  void ReleasePreviousOwned(Opaque<Tag>& previous, void* next_raw) {
    constexpr std::string_view closer = CloserForTag<Tag>();
    if constexpr (!closer.empty()) {
      if (previous && previous.get() != next_raw) {
        const void* old_raw = previous.get();
        CloseOne(previous, closer);
        if constexpr (std::is_same_v<Tag, ObjectReferenceTag>) {
          for (ObjectReference& stored : object_refs_) {
            if (stored.get() == old_raw) {
              stored.reset();
            }
          }
        } else if constexpr (std::is_same_v<Tag, CollectionTag>) {
          for (Collection& stored : collections_) {
            if (stored.get() == old_raw) {
              stored.reset();
            }
          }
        }
      }
    }
  }

  template <typename Tag, typename Produce>
  [[nodiscard]] bool Adopt(std::string_view step, Opaque<Tag>& out,
                           Produce&& produce) {
    Opaque<Tag> previous = out;
    void* raw = nullptr;
    const EspResult result = produce(&raw);
    Record(std::string(step), result);
    if (Failed(result) || raw == nullptr) {
      ReleasePreviousOwned(previous, nullptr);
      out.reset();
      return false;
    }
    ReleasePreviousOwned(previous, raw);
    out = Opaque<Tag>{raw};
    return true;
  }

  template <typename Tag>
  void CloseOwned(std::vector<Opaque<Tag>>& handles, std::string_view closer) {
    for (Opaque<Tag>& handle : handles) {
      if (!handle) {
        continue;
      }
      if (const auto fn = RequireTyped<CloseOutFn>(closer)) {
        fn(AsSharedWrapper(handle));
      }
    }
    handles.clear();
  }

  template <typename Tag>
  void CloseOne(Opaque<Tag>& handle, std::string_view closer) {
    if (!handle) {
      return;
    }
    if (const auto fn = RequireTyped<CloseOutFn>(closer)) {
      fn(AsSharedWrapper(handle));
    }
    handle.reset();
  }

  [[nodiscard]] bool CreateStringCollection(
      const std::wstring& value, Collection& collection,
      std::uint32_t string_flags = kCollectionStringFlagSupportPatternMatch);
  [[nodiscard]] bool CreateIntegerCollection(std::int64_t value,
                                             Collection& collection);
  [[nodiscard]] bool CreateBinaryCollection(
      const std::vector<std::uint8_t>& bytes, Collection& collection);
  [[nodiscard]] bool ResolveFilterCollection(
      const model::FilterNode& node, std::uint32_t expected_collection_type,
      void*& out_collection_abi);
  [[nodiscard]] EspResult CreateLeafFilter(const model::FilterNode& node,
                                           Filter& out_filter);
  [[nodiscard]] EspResult CreateFilterTree(const model::FilterNode& node,
                                           Filter& out_filter);
  [[nodiscard]] EspResult CreateBinaryFilter(model::FilterKind kind,
                                             Filter left, Filter right,
                                             Filter& out_filter);
  [[nodiscard]] EspResult CreateNotFilter(Filter child, Filter& out_filter);
  [[nodiscard]] bool TryBuildRuleFilter(const model::RuleSpec& spec,
                                        Filter& filter);
  [[nodiscard]] EspResult BuildAndAttachRuleConfig(RuleDescriptor& descriptor,
                                                   const model::RuleSpec& spec);
  [[nodiscard]] EspResult EncodeRuleEventModify(RuleDescriptor& descriptor,
                                                const model::RuleSpec& spec);
  [[nodiscard]] bool SubmitRuleBatch(
      const std::vector<RuleUpdateEntry>& entries,
      std::uint32_t flags = kRuleUpdateFlagsNone);
  [[nodiscard]] bool ApplyRuleIdUpdates(std::uint32_t update_type,
                                        const std::vector<Guid>& rule_ids);

  static void OnQueueNotification(void* notification, void* context);
  static void __stdcall OnQueueStateChange(std::uint32_t state, void* data,
                                           void* context);
  void HandleQueueNotification(const Notification notification);
  void HandleQueueStateChange(std::uint32_t state) noexcept;
  void TeardownQueueGracefully();
  [[nodiscard]] EspResult Pump(bool iocp, unsigned milliseconds,
                               unsigned max_notifications, HANDLE stop_event);
  void StopPump(std::string_view reason, EspResult result = kOk);
  [[nodiscard]] bool PumpReady(unsigned long long deadline, HANDLE stop_event);
  struct DeliveryMatch {
    InstalledRuleSummary* root = nullptr;
    const std::vector<model::QueryRecipe>* queries = nullptr;
  };
  [[nodiscard]] bool IsNotificationRequest() const noexcept {
    return notify_query_mode_ || !notify_queries_.empty() ||
           notify_context_update_.has_value();
  }
  [[nodiscard]] DeliveryMatch MatchDelivery(const NotificationKeys& keys) noexcept;
  [[nodiscard]] bool QueryDelivery(const NotificationKeys& keys,
                                   const DeliveryMatch& match);
  [[nodiscard]] bool ConsumeNotification(unsigned long long deadline,
                                         unsigned max_notifications,
                                         HANDLE stop_event);
  [[nodiscard]] bool EmitCompleteAndRearm(Notification delivered,
                                          unsigned max_notifications);
  [[nodiscard]] static bool IsEmptyFilter(
      const model::FilterNode& node) noexcept;
  [[nodiscard]] static std::uint32_t ResolveActionSelector(
      std::uint64_t action) noexcept;
  void TrackOwnedNotification(Notification notif);
  void FreeOwnedNotifications();
  void UnregisterIfOwned();
  [[nodiscard]] EspResult LastFailedStepSince(
      std::size_t start_index, EspResult fallback = kFail) const noexcept;

  const EspApi& api_;
  bool registered_this_session_ = false;
  Client client_handle_{};
  Queue queue_handle_{};
  Notification notification_{};
  std::vector<Notification> owned_notifications_;
  std::mutex queue_mutex_;
  std::condition_variable queue_cv_;
  std::deque<Notification> delivered_queue_;
  Guid client_id_{};
  PumpDiagnostics pump_;
  friend RulePlan BuildRulePlan(const model::RuleDocument& document);
  const model::RuleDocument* planning_document_ = nullptr;
  std::vector<RuleResult> rule_results_;
  std::vector<Rule> rules_;
  std::vector<InstalledRuleSummary> installed_rule_summaries_;
  std::vector<Filter> filters_;
  std::vector<Collection> collections_;
  std::vector<std::pair<std::string, Collection>> named_collections_;
  std::vector<std::pair<std::string, std::uint32_t>> named_collection_types_;
  std::vector<ObjectReference> object_refs_;
  std::vector<std::pair<std::uint32_t, model::QueryRecipe>> notify_queries_;
  std::deque<std::wstring> path_storage_;
  std::deque<FileIdDescriptorRaw> file_id_storage_;
  std::deque<std::vector<std::uint8_t>> binary_storage_;
  std::deque<CollectionIntegerUpdateEntry> integer_entries_;
  std::deque<CollectionBinaryUpdateEntry> binary_entries_;
  std::deque<std::wstring> filter_strings_;
  std::deque<CollectionUpdateEntry> collection_entries_;
  ComparandArena comparand_arena_{};
  std::deque<std::vector<EspAccessMaskModificationRaw>> access_mod_items_;
  std::deque<EspAccessMaskModificationListRaw> access_mod_lists_;
  std::deque<EspFsQueryOpenModifyRaw> fs_query_open_mods_;
  std::deque<std::vector<EspPropertyBindingRaw>> property_bindings_;
  std::deque<std::vector<EspContextKeyUpdateRaw>> context_updates_;
  std::deque<std::vector<void*>> subrule_arrays_;
  std::deque<FoIoConfigBlob> fo_io_configs_;
  std::deque<EspProcessConfigRaw> parent_process_configs_;
  std::deque<std::vector<EspEcpDescriptorConfigRaw>> ecp_descriptor_configs_;
  std::deque<std::vector<std::int32_t>> dynamic_queries_;
  PropertyQueryStore query_store_{};
  bool unregister_on_disconnect_ = true;
  bool iocp_pump_ = false;
  bool quiet_output_ = false;
  bool queue_connected_ = false;
  bool queue_disconnected_ = false;
  std::uint32_t queue_max_worker_threads_ = 0;
  std::uint32_t queue_arm_count_ = 1;
  bool state_callback_installed_ = false;
  bool last_notify_query_ok_ = true;
  bool require_all_properties_ = false;
  bool notify_query_mode_ = false;
  std::optional<EspContextKeyUpdateRaw> notify_context_update_;
  std::atomic<unsigned> state_changes_received_{0};
  int notify_fallback_pid_ = 0;
  std::wstring notify_fallback_path_;
  std::vector<DecodedEspProperty> queried_properties_;
  std::vector<SupportedProbeResult> supported_probes_;
  std::vector<DecodedCollectionEntry> decoded_collection_entries_;
  std::vector<Guid> enumerated_collection_ids_;
  std::vector<DecodedContextKeyEntry> decoded_context_keys_;
  std::vector<StepResult> steps_;
  std::vector<std::string> warnings_;
};

[[nodiscard]] bool MatchPatternWithApi(const EspApi& api,
                                       std::wstring_view pattern,
                                       std::wstring_view input,
                                       bool ignore_case, bool& out_matched,
                                       EspResult& out_result);

}  // namespace esptool::esp
