#include "esp/EspExercise.h"

#include <Windows.h>

#include <array>
#include <cstring>
#include <cwchar>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspCall.h"
#include "esp/EspEventIds.h"
#include "esp/EspIoConfigAbi.h"
#include "esp/EspMemoryView.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspStatus.h"
#include "process/SameImage.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

constexpr unsigned kIsolatedSweepTimeoutMs = 20000;
constexpr wchar_t kProbeRegPath[] = L"HKLM\\SOFTWARE";
constexpr wchar_t kProbeDiskPath[] = L"C:";
constexpr wchar_t kProbePipePath[] = L"\\\\.\\pipe\\esptool_probe";
constexpr wchar_t kProbeMailslotPath[] = L"\\\\.\\mailslot\\esptool_probe";
constexpr wchar_t kProbeDesktopName[] = L"Default";

void NoopQueueNotification(void* notification, void* context) {
  static_cast<void>(notification);
  static_cast<void>(context);
}

void __stdcall NoopStateChangeCallback(std::uint32_t state, void* data,
                                       void* context) {
  static_cast<void>(state);
  static_cast<void>(data);
  static_cast<void>(context);
}

struct Scratch {
  FoIoConfigBlob rule_config_blob{};
  RuleDescriptor rule_desc{};
  EspContextKeyUpdateRaw context =
      EspContextKeyUpdateRaw::MakeDelete(kContextKeyId);
  EspUnicodeStringRaw unicode_out{};
  EspUnicodeStringRaw unicode_input{};
  EspUnicodeStringRaw unicode_pattern{};
  PathDescriptorRaw file_path_desc{};
  PathDescriptorRaw reg_path_desc{};
  PathDescriptorRaw disk_path_desc{};
  PathDescriptorRaw pipe_path_desc{};
  PathDescriptorRaw mailslot_path_desc{};
  FileIdDescriptorRaw file_id_desc{};
  EventQueueDescriptor queue_desc{};
  ClientRegisterDescriptor register_desc{};
  Guid guid{};
  Guid result_guid{};
  Guid unregister_probe_guid{0x11223344u,
                             0x5566u,
                             0x7788u,
                             {0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu,
                              0x01u}};
  std::uint64_t object_id = 0;
  void* handle = nullptr;
  void* handle2 = nullptr;
  void* temp_rule = nullptr;
  wchar_t wide_path[MAX_PATH]{};
  wchar_t wide_name[128]{};
  EspCollectionDescriptorRaw collection_desc{};
  int count = 0;
  int type = 0;
  std::uint32_t caps = 0;
  std::uint32_t property = 1;
  std::uint32_t reserved_pad = 0;
  std::array<std::uint32_t, 4> properties{1, 2, 3, 4};

  Scratch() {
    std::memcpy(wide_name, kDefaultClientNameWide,
                sizeof(kDefaultClientNameWide));
    FillDefaultByPath(wide_path);
    unicode_input = EspUnicodeStringRaw{
        static_cast<std::uint16_t>(std::wcslen(wide_path) * sizeof(wchar_t)),
        0, 0, wide_path};
    unicode_pattern = EspUnicodeStringRaw{
        static_cast<std::uint16_t>(std::wcslen(wide_name) * sizeof(wchar_t)),
        0, 0, wide_name};
    file_path_desc = MakePathDescriptor(wide_path);
    reg_path_desc = MakePathDescriptor(kProbeRegPath);
    disk_path_desc = MakePathDescriptor(kProbeDiskPath);
    pipe_path_desc = MakePathDescriptor(kProbePipePath);
    mailslot_path_desc = MakePathDescriptor(kProbeMailslotPath);
    InitMinimalRuleDescriptor();
  }

  void InitMinimalRuleDescriptor() noexcept {
    rule_config_blob = FoIoConfigBlob{};
    rule_desc = RuleDescriptor{};
    rule_desc.lifetime = kRuleLifetimeClientSession;
    rule_desc.event_type = kEventProcessTerminate;
    WritePtrAt(&rule_desc, kRuleEventConfigPtrOffset, rule_config_blob.bytes);
    rule_desc.action_selector = kActionNoNotify;
  }

  static void FillDefaultByPath(wchar_t* dest) {
    constexpr wchar_t kFallback[] = L"C:\\Windows\\notepad.exe";
    wchar_t directory[MAX_PATH]{};
    const UINT length = GetWindowsDirectoryW(directory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
      wcsncpy_s(dest, MAX_PATH, kFallback, _TRUNCATE);
      return;
    }
    const bool slash =
        directory[length - 1] == L'\\' || directory[length - 1] == L'/';
    if (wcscat_s(directory, slash ? L"notepad.exe" : L"\\notepad.exe") != 0) {
      wcsncpy_s(dest, MAX_PATH, kFallback, _TRUNCATE);
      return;
    }
    wcsncpy_s(dest, MAX_PATH, directory, _TRUNCATE);
  }
};

[[nodiscard]] bool Contains(std::string_view value,
                            std::string_view needle) noexcept {
  return value.find(needle) != std::string_view::npos;
}

[[nodiscard]] bool IsFilterConstructor(std::string_view name) noexcept {
  return name.starts_with("EspCreate") && Contains(name, "Filter");
}

[[nodiscard]] bool IsQuery(std::string_view name) noexcept {
  return name.starts_with("EspQuery") && Contains(name, "Properties");
}

[[nodiscard]] bool IsSupportProbe(std::string_view name) noexcept {
  return name.starts_with("EspIs") && Contains(name, "PropertySupported");
}

[[nodiscard]] bool IsReference(std::string_view name) noexcept {
  return name.starts_with("EspCreate") && Contains(name, "Reference");
}

[[nodiscard]] bool IsProcessOrThreadReference(std::string_view name) noexcept {
  return Contains(name, "Process") || Contains(name, "Thread");
}

[[nodiscard]] bool NeedsQueueHandleForProbe(std::string_view name) noexcept {
  return name == "EspConnectEventQueueWithCallback" ||
         name == "EspConnectEventQueueWithIocp" ||
         name == "EspDisconnectEventQueue" ||
         name == "EspRemoveEventQueueStateChangeCallback" ||
         name == "EspClearEventQueue" ||
         name == "EspSetEventQueueStateChangeCallback" ||
         name == "EspGetEventQueueId" || name == "EspArmEventNotification";
}

[[nodiscard]] std::uintptr_t Slot(const void* pointer) noexcept {
  return reinterpret_cast<std::uintptr_t>(pointer);
}

template <typename Tag>
[[nodiscard]] std::uintptr_t Slot(Opaque<Tag> object) noexcept {
  return Slot(object.abi());
}

using ArgVec = std::array<std::uintptr_t, EspApi::kMaxArity>;

void EnsureQueuePreparedForCallOne(std::string_view name, EspSession& session) {
  if (!NeedsQueueHandleForProbe(name) || !session.ClientHandle()) {
    return;
  }
  if (!session.QueueHandle()) {
    (void)session.CreateQueue();
  }
  if (session.QueueHandle() && name != "EspConnectEventQueueWithCallback" &&
      name != "EspConnectEventQueueWithIocp") {
    (void)session.ConnectQueueToCallback(&NoopQueueNotification, nullptr);
  }
}

[[nodiscard]] bool FillClientArguments(std::string_view name,
                                       EspSession& session, Scratch& scratch,
                                       ArgVec& arguments) {
  if (name == "EspConnectClient") {
    arguments = {Slot(&scratch.guid), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspDisconnectClient") {
    arguments = {0};
    return true;
  }
  if (name == "EspRegisterClient") {
    scratch.register_desc = {};
    scratch.register_desc.id = session.ClientId();
    scratch.register_desc.name = scratch.wide_name;
    scratch.register_desc.altitude = kDefaultClientAltitudeWide;
    arguments = {Slot(&scratch.register_desc)};
    return true;
  }
  if (name == "EspUnregisterClient") {
    arguments = {Slot(&scratch.unregister_probe_guid)};
    return true;
  }
  if (name == "EspRemoveAllRulesForClient") {
    arguments = {Slot(session.ClientHandle())};
    return true;
  }
  if (name == "EspQueryClientDescriptor") {
    arguments = {Slot(&scratch.guid), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspEnumerateConnectedClients" ||
      name == "EspEnumerateRegisteredClients") {
    arguments = {Slot(&scratch.count), Slot(&scratch.handle)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillQueueArguments(std::string_view name,
                                      EspSession& session, Scratch& scratch,
                                      ArgVec& arguments) {
  const Client client = session.ClientHandle();
  const Queue queue = session.QueueHandle();
  if (name == "EspConnectEventQueueWithCallback") {
    arguments = {Slot(queue), 0, Slot(&NoopQueueNotification), 0};
    return true;
  }
  if (name == "EspCreateEventQueue") {
    scratch.queue_desc = EventQueueDescriptor{};
    arguments = {Slot(client), Slot(&scratch.queue_desc), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspOpenEventQueue") {
    arguments = {Slot(client), Slot(&scratch.guid), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspConnectEventQueueWithIocp") {
    arguments = {Slot(queue), 0, Slot(&scratch.handle2)};
    return true;
  }
  if (name == "EspCloseEventQueue") {
    arguments = {0};
    return true;
  }
  if (name == "EspDisconnectEventQueue" ||
      name == "EspRemoveEventQueueStateChangeCallback" ||
      name == "EspClearEventQueue") {
    arguments = {Slot(queue)};
    return true;
  }
  if (name == "EspSetEventQueueStateChangeCallback") {
    arguments = {Slot(queue), Slot(&NoopStateChangeCallback), 0, 50, 1};
    return true;
  }
  if (name == "EspGetEventQueueId") {
    arguments = {Slot(queue), Slot(&scratch.result_guid)};
    return true;
  }
  if (name == "EspEnumerateEventQueueIds") {
    arguments = {Slot(client), kEventQueueLifetimeClientSession,
                 Slot(&scratch.count), Slot(&scratch.handle)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillNotificationArguments(std::string_view name,
                                             EspSession& session,
                                             Scratch& scratch,
                                             ArgVec& arguments) {
  if (name == "EspArmEventNotification") {
    arguments = {Slot(session.QueueHandle()), 0};
    return true;
  }
  if (name == "EspCompleteEventNotification" ||
      name == "EspFreeEventNotification") {
    arguments = {0};
    return true;
  }
  if (name == "EspGetEventCapabilities") {
    arguments = {Slot(session.ClientHandle()), kEventProcessCreate,
                 Slot(&scratch.caps)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillCloseArguments(std::string_view name,
                                      ArgVec& arguments) {
  if (name == "EspCloseFilter" || name == "EspCloseRule" ||
      name == "EspCloseCollection" || name == "EspCloseEventObjectReference") {
    arguments = {0};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillFilterArguments(std::string_view name, Scratch& scratch,
                                       ArgVec& arguments) {
  if (name == "EspCreateNotFilter") {
    arguments = {0, Slot(&scratch.handle2)};
    return true;
  }
  if (name == "EspCreateAndFilter" || name == "EspCreateOrFilter" ||
      name == "EspCreateXorFilter") {
    arguments = {0, 0, Slot(&scratch.handle)};
    return true;
  }
  if (IsFilterConstructor(name)) {
    if (name == "EspCreateFilter") {
      arguments = {1, 0, Slot(&scratch.handle)};
    } else {
      arguments = {1, 1, 0, Slot(&scratch.handle)};
    }
    return true;
  }
  return false;
}

[[nodiscard]] bool FillRuleArguments(const EspApi& api, std::string_view name,
                                     EspSession& session, Scratch& scratch,
                                     ArgVec& arguments) {
  const Client client = session.ClientHandle();
  if (name == "EspCreateRule") {
    scratch.InitMinimalRuleDescriptor();
    arguments = {Slot(&scratch.rule_desc), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspUpdateRules") {
    arguments = {Slot(client), 0, 0, 0};
    return true;
  }
  if (name == "EspEnumerateRuleIds") {
    arguments = {Slot(client), kRuleLifetimeClientSession, Slot(&scratch.count),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspEnumerateAllRulesForClient") {
    arguments = {Slot(client), Slot(&scratch.count), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspGetRuleId") {
    scratch.temp_rule = nullptr;
    if (const auto create_rule = api.Typed<CreateRuleFn>("EspCreateRule")) {
      scratch.InitMinimalRuleDescriptor();
      void* raw_rule = nullptr;
      if (Succeeded(create_rule(&scratch.rule_desc, &raw_rule)) &&
          raw_rule != nullptr) {
        scratch.temp_rule = raw_rule;
      }
    }
    const void* rule_abi = scratch.temp_rule != nullptr
                               ? detail::AsSharedWrapperRaw(scratch.temp_rule)
                               : nullptr;
    arguments = {Slot(rule_abi), Slot(&scratch.result_guid)};
    return true;
  }
  if (name == "EspRemoveRulesForClient") {
    arguments = {Slot(client), kRuleLifetimeClientSession};
    return true;
  }
  return false;
}

void FillByIdReference(const ExportDescriptor& descriptor, Client client,
                       Scratch& scratch, ArgVec& arguments) {
  if (descriptor.arity >= 5) {
    arguments = {Slot(client), Slot(&scratch.guid), Slot(&scratch.file_id_desc),
                 0, Slot(&scratch.handle)};
    return;
  }
  if (descriptor.arity == 4) {
    arguments = {Slot(client), Slot(&scratch.guid), Slot(&scratch.file_id_desc),
                 Slot(&scratch.handle), 0};
    return;
  }
  arguments = {Slot(client), 1, Slot(&scratch.handle), 0, 0};
}

[[nodiscard]] bool FillReferenceArguments(const ExportDescriptor& descriptor,
                                          EspSession& session, Scratch& scratch,
                                          ArgVec& arguments) {
  const std::string_view name = descriptor.name;
  const Client client = session.ClientHandle();
  if (name == "EspDuplicateEventObjectReference" ||
      name == "EspGetEventObjectFromReference") {
    arguments = {0, Slot(&scratch.handle2)};
    return true;
  }
  if (name == "EspGetEventObjectId") {
    arguments = {0, Slot(&scratch.object_id)};
    return true;
  }
  if (name == "EspGetEventObjectType") {
    arguments = {0, Slot(&scratch.type)};
    return true;
  }
  if (!IsReference(name)) {
    return false;
  }
  if (name == "EspCreateFileReferenceByPath" ||
      name == "EspCreateFileStreamReferenceByPath") {
    arguments = {Slot(client), Slot(&scratch.file_path_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateRegistryKeyReference") {
    arguments = {Slot(client), Slot(&scratch.reg_path_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateDiskReference") {
    arguments = {Slot(client), Slot(&scratch.disk_path_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreatePipeReference") {
    arguments = {Slot(client), Slot(&scratch.pipe_path_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateMailslotReference") {
    arguments = {Slot(client), Slot(&scratch.mailslot_path_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateDesktopReference") {
    arguments = {Slot(client), Slot(kProbeDesktopName), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateVolumeReference") {
    arguments = {Slot(client), Slot(&scratch.guid), Slot(&scratch.handle)};
    return true;
  }
  if (Contains(name, "ById")) {
    FillByIdReference(descriptor, client, scratch, arguments);
    return true;
  }
  if (IsProcessOrThreadReference(name)) {
    const DWORD id = Contains(name, "Thread") ? GetCurrentThreadId()
                                              : GetCurrentProcessId();
    arguments = {Slot(client), static_cast<std::uintptr_t>(id),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspCreateEventObjectReference") {
    arguments = {0, Slot(&scratch.handle2)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillQueryArguments(std::string_view name,
                                      EspSession& session, Scratch& scratch,
                                      ArgVec& arguments) {
  if (IsQuery(name)) {
    if (name == "EspQueryClientProperties") {
      arguments = {Slot(session.ClientHandle()), 1,
                   Slot(scratch.properties.data()), Slot(&scratch.handle2)};
    } else {
      arguments = {0, 0, 0, Slot(&scratch.handle2)};
    }
    return true;
  }
  if (IsSupportProbe(name)) {
    arguments = {Slot(session.ClientHandle()), scratch.property,
                 Slot(&scratch.count)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillCollectionArguments(std::string_view name,
                                           EspSession& session,
                                           Scratch& scratch,
                                           ArgVec& arguments) {
  const Client client = session.ClientHandle();
  if (name == "EspCreateCollection") {
    scratch.collection_desc = EspCollectionDescriptorRaw{};
    scratch.collection_desc.collection_type = kCollectionTypeString;
    scratch.collection_desc.lifetime = kCollectionLifetimeClientSession;
    arguments = {Slot(client), Slot(&scratch.collection_desc),
                 Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspOpenCollection") {
    arguments = {Slot(client), Slot(&scratch.guid), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspUpdateCollection") {
    arguments = {0, 0, 0, 0};
    return true;
  }
  if (name == "EspEnumerateCollectionEntries") {
    arguments = {0, Slot(&scratch.count), Slot(&scratch.handle2)};
    return true;
  }
  if (name == "EspEnumerateCollectionIds") {
    arguments = {Slot(client), kCollectionLifetimeClientSession,
                 Slot(&scratch.count), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspGetCollectionId") {
    arguments = {0, Slot(&scratch.result_guid)};
    return true;
  }
  if (name == "EspGetCollectionType") {
    arguments = {0, Slot(&scratch.type)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillContextArguments(std::string_view name,
                                        EspSession& session, Scratch& scratch,
                                        ArgVec& arguments) {
  const Client client = session.ClientHandle();
  if (name == "EspSetClientContextKey") {
    arguments = {Slot(client), Slot(&scratch.context)};
    return true;
  }
  if (name == "EspSetEventObjectContextKey") {
    arguments = {0, Slot(&scratch.context)};
    return true;
  }
  if (name == "EspEnumerateAllClientContextKeys") {
    arguments = {Slot(client), Slot(&scratch.count), Slot(&scratch.handle)};
    return true;
  }
  if (name == "EspEnumerateAllEventObjectContextKeys") {
    arguments = {0, Slot(&scratch.count), Slot(&scratch.handle2)};
    return true;
  }
  return false;
}

[[nodiscard]] bool FillUtilityArguments(std::string_view name, Scratch& scratch,
                                        ArgVec& arguments) {
  if (name == "EspInitUnicodeString") {
    scratch.unicode_out = {};
    arguments = {Slot(scratch.wide_name), Slot(&scratch.unicode_out)};
    return true;
  }
  if (name == "EspStringMatchesPattern") {
    arguments = {Slot(&scratch.unicode_input), Slot(&scratch.unicode_pattern),
                 Slot(&scratch.count)};
    return true;
  }
  if (name == "EspFreeMemory") {
    arguments = {0};
    return true;
  }
  return false;
}

[[nodiscard]] bool IsHeapBufferOutput(std::string_view name) noexcept {
  return name == "EspQueryClientDescriptor" ||
         name == "EspEnumerateConnectedClients" ||
         name == "EspEnumerateRegisteredClients" ||
         name == "EspEnumerateEventQueueIds" || name == "EspEnumerateRuleIds" ||
         name == "EspEnumerateAllRulesForClient" ||
         name == "EspEnumerateCollectionEntries" ||
         name == "EspEnumerateCollectionIds" ||
         name == "EspEnumerateAllClientContextKeys" ||
         name == "EspEnumerateAllEventObjectContextKeys" || IsQuery(name);
}

[[nodiscard]] bool IsFilterOutput(std::string_view name) noexcept {
  return IsFilterConstructor(name) || name == "EspCreateNotFilter" ||
         name == "EspCreateAndFilter" || name == "EspCreateOrFilter" ||
         name == "EspCreateXorFilter";
}

void CleanupProbeOutputs(const EspApi& api, EspSession& session,
                         std::string_view name, EspResult result,
                         Scratch& scratch) {
  if (scratch.temp_rule != nullptr) {
    if (const auto close_rule = api.Typed<CloseOutFn>("EspCloseRule")) {
      (void)close_rule(detail::AsSharedWrapperRaw(scratch.temp_rule));
    }
    scratch.temp_rule = nullptr;
  }
  if (name == "EspSetEventQueueStateChangeCallback" && Succeeded(result) &&
      session.QueueHandle()) {
    if (const auto rem_cb = api.Typed<RemoveStateChangeCallbackFn>(
            "EspRemoveEventQueueStateChangeCallback")) {
      (void)rem_cb(AsSharedWrapper(session.QueueHandle()));
    }
  }
  if (name == "EspDisconnectEventQueue" && Succeeded(result) &&
      session.QueueHandle()) {
    (void)session.ConnectQueueToCallback(&NoopQueueNotification, nullptr);
  }
  if ((name == "EspConnectEventQueueWithCallback" ||
       name == "EspConnectEventQueueWithIocp") &&
      Succeeded(result) && session.QueueHandle()) {
    if (const auto disc_fn =
            api.Typed<DisconnectEventQueueFn>("EspDisconnectEventQueue")) {
      (void)disc_fn(AsSharedWrapper(session.QueueHandle()));
    }
  }
  if (Succeeded(result)) {
    if (IsHeapBufferOutput(name)) {
      if (const auto free_fn = api.Typed<FreeMemoryFn>("EspFreeMemory")) {
        if (scratch.handle != nullptr) {
          free_fn(scratch.handle);
        }
        if (scratch.handle2 != nullptr) {
          free_fn(scratch.handle2);
        }
      }
    } else if (name == "EspConnectEventQueueWithIocp") {
      if (scratch.handle2 != nullptr &&
          scratch.handle2 != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(static_cast<HANDLE>(scratch.handle2));
      }
    } else {
      const char* closer_name = nullptr;
      if (IsReference(name) || name == "EspDuplicateEventObjectReference") {
        closer_name = "EspCloseEventObjectReference";
      } else if (IsFilterOutput(name)) {
        closer_name = "EspCloseFilter";
      } else if (name == "EspCreateRule") {
        closer_name = "EspCloseRule";
      } else if (name == "EspCreateCollection" || name == "EspOpenCollection") {
        closer_name = "EspCloseCollection";
      } else if (name == "EspCreateEventQueue" || name == "EspOpenEventQueue") {
        closer_name = "EspCloseEventQueue";
      } else if (name == "EspConnectClient") {
        closer_name = "EspDisconnectClient";
      }
      if (closer_name != nullptr) {
        if (const auto close_fn = api.Typed<CloseOutFn>(closer_name)) {
          if (scratch.handle != nullptr) {
            (void)close_fn(detail::AsSharedWrapperRaw(scratch.handle));
          }
          if (scratch.handle2 != nullptr) {
            (void)close_fn(detail::AsSharedWrapperRaw(scratch.handle2));
          }
        }
      }
    }
  }
  scratch.handle = nullptr;
  scratch.handle2 = nullptr;
}

void BuildArguments(const EspApi& api, const ExportDescriptor& descriptor,
                    EspSession& session, Scratch& scratch, ArgVec& arguments) {
  arguments.fill(0);
  scratch.guid = session.ClientId();
  scratch.result_guid = {};
  scratch.object_id = 0;
  scratch.count = 0;
  scratch.type = 0;
  scratch.caps = 0;
  scratch.handle = nullptr;
  scratch.handle2 = nullptr;
  scratch.temp_rule = nullptr;
  const std::string_view name = descriptor.name;
  if (FillClientArguments(name, session, scratch, arguments) ||
      FillQueueArguments(name, session, scratch, arguments) ||
      FillNotificationArguments(name, session, scratch, arguments) ||
      FillCloseArguments(name, arguments) ||
      FillFilterArguments(name, scratch, arguments) ||
      FillRuleArguments(api, name, session, scratch, arguments) ||
      FillReferenceArguments(descriptor, session, scratch, arguments) ||
      FillQueryArguments(name, session, scratch, arguments) ||
      FillCollectionArguments(name, session, scratch, arguments) ||
      FillContextArguments(name, session, scratch, arguments) ||
      FillUtilityArguments(name, scratch, arguments)) {
    return;
  }
}

[[nodiscard]] EspResult SafeZeroSlotAndFreeNotification(
    void* notif_ptr, bool zero_slot, FreeNotificationFn free_fn,
    bool* caught) noexcept {
  __try {
    if (zero_slot) {
      // EspAllocateEventNotification returns a zeroed, unarmed notification.
      // Keep its queue pointer at offset +88 null until the notification is armed.
      // The release operation reads that pointer.
      reinterpret_cast<void**>(notif_ptr)[11] = nullptr;
    }
    free_fn(notif_ptr);
    return kOk;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    if (caught) *caught = true;
    return static_cast<EspResult>(GetExceptionCode());
  }
}

[[nodiscard]] EspResult InvokeAllocateAndFreeNotification(
    const EspApi& api, const ExportDescriptor& descriptor, bool* caught) {
  const auto free_fn =
      api.Typed<FreeNotificationFn>("EspFreeEventNotification");
  if (free_fn == nullptr) {
    return kModNotFound;
  }
  const ArgVec empty{};
  const std::int64_t raw_ptr = api.Invoke(descriptor, empty, caught);
  if (caught && *caught) return static_cast<EspResult>(raw_ptr);
  if (raw_ptr == 0) {
    return kOutOfMemory;
  }
  if (raw_ptr < 0) {
    return static_cast<EspResult>(raw_ptr);
  }
  auto* notif_ptr =
      reinterpret_cast<void*>(static_cast<std::uintptr_t>(raw_ptr));
  return SafeZeroSlotAndFreeNotification(notif_ptr, api.IsLoaded(), free_fn, caught);
}

[[nodiscard]] bool SeedOutcome(const ExportDescriptor& descriptor,
                               ExportOutcome& outcome) {
  outcome.name = descriptor.name;
  outcome.arity = descriptor.arity;
  outcome.resolved = descriptor.address != nullptr;
  if (EspExercise::IsExcluded(descriptor.name)) {
    outcome.detail = "excluded from CallRaw";
    return false;
  }
  if (!outcome.resolved) {
    outcome.detail = "not exported by the loaded library";
    return false;
  }
  return true;
}

void AppendForwardedFlag(std::vector<std::wstring>& args,
                         const wchar_t* flag, std::string_view val) {
  if (!val.empty()) {
    args.emplace_back(flag);
    args.push_back(text::ToUtf16(val));
  }
}

}  // namespace

bool EspExercise::IsExcluded(std::string_view name) {
  return name == "_DllMainCRTStartup";
}

void EspExercise::PrepareSession() {
  if (!session_.ClientHandle()) {
    return;
  }
  if (!session_.QueueHandle()) {
    (void)session_.CreateQueue();
  }
  if (session_.QueueHandle()) {
    (void)session_.ConnectQueueToCallback(&NoopQueueNotification, nullptr);
  }
}

std::vector<ExportOutcome> EspExercise::RunInProcess() {
  PrepareSession();
  Scratch scratch;
  std::vector<ExportOutcome> outcomes;
  outcomes.reserve(api_.ExportCount());
  for (const ExportDescriptor& descriptor : api_.Exports()) {
    ExportOutcome outcome;
    if (!SeedOutcome(descriptor, outcome)) {
      outcomes.push_back(std::move(outcome));
      continue;
    }
    outcome.invoked = true;
    bool caught = false;
    if (descriptor.name == "EspAllocateEventNotification") {
      outcome.result = InvokeAllocateAndFreeNotification(api_, descriptor, &caught);
    } else {
      ArgVec arguments{};
      BuildArguments(api_, descriptor, session_, scratch, arguments);
      outcome.result = session_.CallRaw(descriptor, arguments, &caught);
      CleanupProbeOutputs(api_, session_, descriptor.name,
                          caught ? kFail : static_cast<EspResult>(outcome.result),
                          scratch);
    }
    outcome.stage = caught ? "exception" : "api";
    outcome.detail = DescribeResult(static_cast<EspResult>(outcome.result));
    outcomes.push_back(std::move(outcome));
  }
  return outcomes;
}

void EspExercise::ClassifyIsolated(ExportOutcome& outcome,
                                   const process::LaunchOutcome& worker) {
  outcome.invoked = false;
  outcome.result = static_cast<EspResult>(worker.exit_code);
  if (worker.timed_out) {
    outcome.stage = "timeout";
    outcome.detail = "worker deadline expired";
  } else if (!worker.created) {
    outcome.stage = "startup";
    outcome.result = kFail;
    outcome.detail = worker.error.empty() ? "child process creation failed"
                                          : worker.error;
  } else if (worker.result_confirmed) {
    // A returned HRESULT can have the same bits as an exception code.
    outcome.stage = worker.caught ? "exception" : "api";
    outcome.invoked = true;
    outcome.detail = DescribeResult(static_cast<EspResult>(outcome.result));
  } else if ((worker.exit_code & kNtStatusErrorMask) == kNtStatusErrorMask) {
    outcome.stage = "exception";
    outcome.detail = "worker faulted without returning an API result";
  } else {
    outcome.stage = "startup";
    outcome.detail = "worker exited without returning an API result";
  }
}

std::vector<ExportOutcome> EspExercise::RunIsolated() {
  std::vector<ExportOutcome> outcomes;
  outcomes.reserve(api_.ExportCount());
  const std::wstring host_library = !forward_.dll_path.empty()
                                        ? text::ToUtf16(forward_.dll_path)
                                        : api_.LoadedPath();
  for (const ExportDescriptor& descriptor : api_.Exports()) {
    ExportOutcome outcome;
    if (!SeedOutcome(descriptor, outcome)) {
      outcomes.push_back(std::move(outcome));
      continue;
    }
    std::vector<std::wstring> arguments;
    arguments.emplace_back(L"--worker-stage=exercise");
    if (!host_library.empty()) {
      arguments.emplace_back(L"--dll");
      arguments.push_back(host_library);
    }
    AppendForwardedFlag(arguments, L"--altitude", forward_.altitude);
    if (forward_.client_name_set) {
      arguments.emplace_back(L"--client-name");
      arguments.push_back(text::ToUtf16(forward_.client_name));
    }
    if (forward_.mvi_guid_requested && forward_.mvi_guid.empty()) {
      arguments.emplace_back(L"--mvi-guid");
    } else if (!forward_.mvi_guid.empty()) {
      arguments.emplace_back(
          std::wstring(L"--mvi-guid=") + text::ToUtf16(forward_.mvi_guid));
    }
    AppendForwardedFlag(arguments, L"--permission", forward_.permission);
    if (forward_.no_provision) {
      arguments.emplace_back(L"--no-provision");
    }
    if (forward_.no_auto_provision) {
      arguments.emplace_back(L"--no-auto-provision");
    }
    if (forward_.force_provision) {
      arguments.emplace_back(L"--force-provision");
    }
    AppendForwardedFlag(arguments, L"--level", forward_.level);
    if (forward_.log_set && !forward_.log_path.empty()) {
      arguments.emplace_back(L"--log");
      arguments.push_back(text::ToUtf16(forward_.log_path));
    }
    if (forward_.json) {
      arguments.emplace_back(L"--json");
    }
    arguments.emplace_back(L"--raw-exit");
    arguments.emplace_back(L"call-one");
    arguments.push_back(text::ToUtf16(descriptor.name));

    process::LaunchOptions launch;
    launch.hidden = true;
    launch.capture_result = true;
    launch.wait_ms = kIsolatedSweepTimeoutMs;
    launch.terminate_on_timeout = true;
    launch.timeout_exit_code = static_cast<std::uint32_t>(kStatusCancelled);
    const process::LaunchOutcome launched =
        process::RunSameImage(arguments, launch);
    ClassifyIsolated(outcome, launched);
    outcomes.push_back(std::move(outcome));
  }
  return outcomes;
}

std::int64_t EspExercise::CallOne(const EspApi& api, EspSession& session,
                                  std::string_view name, Guid* out_guid,
                                  bool* caught) {
  if (caught) *caught = false;
  if (out_guid != nullptr) {
    *out_guid = Guid{};
  }
  if (IsExcluded(name)) {
    return static_cast<std::int64_t>(kInvalidArg);
  }
  const ExportDescriptor* descriptor = api.Find(name);
  if (descriptor == nullptr || descriptor->address == nullptr) {
    return static_cast<std::int64_t>(kModNotFound);
  }
  bool fault = false;
  if (name == "EspAllocateEventNotification") {
    const auto result = InvokeAllocateAndFreeNotification(api, *descriptor, &fault);
    if (caught) *caught = fault;
    return result;
  }
  EnsureQueuePreparedForCallOne(name, session);
  Scratch scratch;
  ArgVec arguments{};
  BuildArguments(api, *descriptor, session, scratch, arguments);
  const std::int64_t raw = api.Invoke(*descriptor, arguments, &fault);
  if (caught) *caught = fault;
  if (out_guid != nullptr && !fault && Succeeded(static_cast<EspResult>(raw)) &&
      (name == "EspGetRuleId" || name == "EspGetEventQueueId" ||
       name == "EspGetCollectionId")) {
    *out_guid = scratch.result_guid;
  }
  CleanupProbeOutputs(api, session, name,
                      fault ? kFail : static_cast<EspResult>(raw), scratch);
  return raw;
}

}  // namespace esptool::esp
