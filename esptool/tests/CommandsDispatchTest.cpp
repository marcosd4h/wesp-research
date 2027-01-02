#include <doctest.h>

#include <io.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "TestSupport.h"
#include "cli/Commands.h"
#include "cli/Options.h"
#include "esp/EspApi.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "ipc/PipeChannel.h"
#include "util/JsonWriter.h"
#include "util/Log.h"

using esptool::cli::CommandEnvironment;
using esptool::cli::DispatchCommand;
using esptool::cli::Options;
using esptool::cli::ProvisioningContext;
using esptool::esp::ClientRegisterDescriptor;
using esptool::esp::EspApi;
using esptool::esp::EspContextKeyInfoRaw;
using esptool::esp::EspContextKeyUpdateRaw;
using esptool::esp::EspResult;
using esptool::esp::Guid;
using esptool::esp::kContextKeyValueUint64;
using esptool::esp::kOk;

namespace {

struct DispatchCounts {
  unsigned registrations = 0;
  unsigned connections = 0;
  unsigned enumerations = 0;
  unsigned unregistrations = 0;
  unsigned queues = 0;
};
DispatchCounts g_dispatch_calls;

int g_context_writes = 0;
int g_bulk_removals = 0;
int g_dispatch_handle_seed = 0x4000;

void* NextMockPtr() noexcept {
  return reinterpret_cast<void*>(
      static_cast<std::uintptr_t>(++g_dispatch_handle_seed));
}

void __fastcall StubFreeMemory(void* ptr) { std::free(ptr); }

EspResult __fastcall StubRegisterClient(ClientRegisterDescriptor*) {
  ++g_dispatch_calls.registrations;
  return kOk;
}
EspResult __fastcall StubConnectClient(Guid*, void** out) {
  ++g_dispatch_calls.connections;
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubDisconnectClient(void**) { return kOk; }
EspResult __fastcall StubUnregisterClient(Guid*) {
  ++g_dispatch_calls.unregistrations;
  return kOk;
}
EspResult __fastcall StubCreateQueue(void**, void*, void** out) {
  ++g_dispatch_calls.queues;
  *out = NextMockPtr();
  return kOk;
}
Guid g_last_opened_queue_id{};
EspResult g_open_queue_override = kOk;

EspResult __fastcall StubOpenQueue(void**, Guid* qid, void** out) {
  if (qid != nullptr) {
    g_last_opened_queue_id = *qid;
  }
  if (g_open_queue_override != kOk) {
    return g_open_queue_override;
  }
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubCloseQueue(void**) { return kOk; }
EspResult __fastcall StubGetQueueId(void**, Guid* out) {
  out->data1 = 0xABCD1234u;
  return kOk;
}
EspResult __fastcall StubConnectQueueCallback(void**, std::uint32_t, void*,
                                              void*) {
  return kOk;
}
void* __stdcall StubAllocNotif() {
  static std::uint64_t dummy_notif[8]{};
  return dummy_notif;
}
EspResult __fastcall StubArmNotif(void**, void*) { return kOk; }
void __fastcall StubFreeNotif(void*) {}

EspResult __fastcall StubEnumClients(int* count, void** list) {
  ++g_dispatch_calls.enumerations;
  *count = 1;
  auto* g = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  g->data1 = 0x12345678u;
  *list = g;
  return kOk;
}

EspResult __fastcall StubSetClientCtx(void**, const void*) {
  ++g_context_writes;
  return kOk;
}
EspResult __fastcall StubEnumClientCtx(void**, int* count, void** list) {
  *count = 1;
  auto* info = static_cast<EspContextKeyInfoRaw*>(
      std::calloc(1, sizeof(EspContextKeyInfoRaw)));
  info->key_id = 1;
  info->lifetime = 1;
  info->value_type = kContextKeyValueUint64;
  info->value.u64_val = 0x57455350ULL;
  *list = info;
  return kOk;
}

EspResult __fastcall StubCreateProcRef(void**, int, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubGetObjFromRef(void**, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubGetObjId(const void*, std::uint64_t* id) {
  *id = 99;
  return kOk;
}
EspResult __fastcall StubGetObjType(const void*, int* type) {
  *type = 2;
  return kOk;
}
EspResult __fastcall StubSetObjCtx(const void*, const void*) { return kOk; }
EspResult __fastcall StubEnumObjCtx(const void*, int* count, void** list) {
  *count = 0;
  *list = nullptr;
  return kOk;
}
EspResult __fastcall StubCloseObjRef(void**) { return kOk; }
EspResult __fastcall StubDupObjRef(void**, void** out) {
  *out = NextMockPtr();
  return kOk;
}

EspResult __fastcall StubStateChange5(void**, void*, void*, std::uint8_t,
                                      std::uint8_t) {
  return kOk;
}
EspResult __fastcall StubRemoveStateChange(void**) { return kOk; }
EspResult __fastcall StubClearQueue(void**) { return kOk; }
EspResult __fastcall StubDisconnectQueue(void**) { return kOk; }
EspResult __fastcall StubEnumQueueIds(void**, int, int* count, void** list) {
  *count = 1;
  auto* g = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  g->data1 = 0xFEED1234u;
  *list = g;
  return kOk;
}
EspResult __fastcall StubQueryClientDesc(Guid* id, void** out) {
  auto* raw = static_cast<std::byte*>(
      std::calloc(1, sizeof(ClientRegisterDescriptor) + 64));
  auto* desc = reinterpret_cast<ClientRegisterDescriptor*>(raw);
  desc->id = *id;
  auto* name_buf =
      reinterpret_cast<wchar_t*>(raw + sizeof(ClientRegisterDescriptor));
  std::memcpy(name_buf, L"mock-client", 12 * sizeof(wchar_t));
  auto* alt_buf = name_buf + 16;
  std::memcpy(alt_buf, L"385000", 7 * sizeof(wchar_t));
  desc->name = name_buf;
  desc->altitude = alt_buf;
  *out = raw;
  return kOk;
}
EspResult __fastcall StubGetCapabilities(void**, int, std::uint32_t* caps) {
  *caps = 0x1Fu;
  return kOk;
}
EspResult __fastcall StubRemoveRulesLifetime(void**, int) { return kOk; }
EspResult __fastcall StubInitUnicode(const wchar_t* src,
                                     esptool::esp::EspUnicodeStringRaw* dst) {
  if (dst == nullptr) {
    return esptool::esp::kInvalidArg;
  }
  const std::size_t n = src != nullptr ? wcslen(src) : 0;
  dst->byte_length = static_cast<std::uint16_t>(n * sizeof(wchar_t));
  dst->buffer = src;
  return kOk;
}
EspResult __fastcall StubMatchPattern(
    const esptool::esp::EspUnicodeStringRaw* input,
    const esptool::esp::EspUnicodeStringRaw* pattern, int* matched) {
  if (input == nullptr || pattern == nullptr || matched == nullptr) {
    return esptool::esp::kInvalidArg;
  }
  // The client rejects {0, non-NULL} with 0x80070057.
  if ((input->byte_length == 0 && input->buffer != nullptr) ||
      (pattern->byte_length == 0 && pattern->buffer != nullptr)) {
    return esptool::esp::kInvalidArg;
  }
  const std::wstring_view in_v(
      input->buffer, input->byte_length / sizeof(wchar_t));
  const std::wstring_view pat_v(
      pattern->buffer, pattern->byte_length / sizeof(wchar_t));
  // Simple deterministic WESP glob evaluator supporting '*' and '|*' literal escape
  auto eval = [](auto& self, std::wstring_view s, std::wstring_view p) -> bool {
    while (!p.empty()) {
      if (p[0] == L'|') {
        if (p.size() < 2 || s.empty() || s[0] != p[1]) {
          return false;
        }
        p.remove_prefix(2);
        s.remove_prefix(1);
      } else if (p[0] == L'*') {
        p.remove_prefix(1);
        if (p.empty()) {
          return true;
        }
        for (std::size_t i = 0; i <= s.size(); ++i) {
          if (self(self, s.substr(i), p)) {
            return true;
          }
        }
        return false;
      } else if (p[0] == L'?') {
        if (s.empty()) {
          return false;
        }
        p.remove_prefix(1);
        s.remove_prefix(1);
      } else {
        if (s.empty() || s[0] != p[0]) {
          return false;
        }
        p.remove_prefix(1);
        s.remove_prefix(1);
      }
    }
    return s.empty();
  };
  *matched = eval(eval, in_v, pat_v) ? 1 : 0;
  return kOk;
}
EspResult __fastcall StubEventPropSupported(void**, unsigned prop_id,
                                            std::uint32_t* supported) {
  *supported = (prop_id == 1u) ? 1u : 0u;
  return kOk;
}
EspResult __fastcall StubQueryProcProps(const void*, int count, const unsigned* ids,
                                        void** out) {
  auto* arr = static_cast<esptool::esp::EspPropertyRaw*>(
      std::calloc(static_cast<std::size_t>(count),
                  sizeof(esptool::esp::EspPropertyRaw)));
  for (int i = 0; i < count; ++i) {
    arr[i].property_id = ids[i];
    arr[i].type = 5;  // UINT32
    arr[i].raw_value = 1234u + static_cast<std::uint64_t>(i);
  }
  *out = arr;
  return kOk;
}
EspResult __fastcall StubCreatePathRef(void**, const void*, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubProcPropSupported(void**, unsigned id,
                                           std::uint32_t* supported) {
  if (id == 9999) return esptool::esp::kFail;
  *supported = 1u;
  return kOk;
}
EspResult __fastcall StubCreateCollection(void**, const void*, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubOpenCollection(void**, const Guid*, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubUpdateCollection(void**, std::uint32_t, std::uint32_t,
                                          const void*) {
  return kOk;
}
EspResult __fastcall StubCloseCollection(void**) { return kOk; }
EspResult __fastcall StubGetCollectionType(void**, int* type) {
  *type = static_cast<int>(esptool::esp::kCollectionTypeString);
  return kOk;
}
EspResult __fastcall StubGetCollectionId(void**, Guid* id) {
  id->data1 = 0xC011EC70u;
  return kOk;
}
int g_collection_enum_stage = 0;
EspResult __fastcall StubEnumCollectionEntries(void**, int* count, void** out) {
  if ((g_collection_enum_stage++ % 2) == 0) {
    *count = 1;
    auto* raw = static_cast<std::byte*>(
        std::calloc(1, sizeof(esptool::esp::EspCollectionEntryRaw) + 32));
    auto* ent = reinterpret_cast<esptool::esp::EspCollectionEntryRaw*>(raw);
    auto* str_buf = reinterpret_cast<wchar_t*>(
        raw + sizeof(esptool::esp::EspCollectionEntryRaw));
    std::memcpy(str_buf, L"*{65535}", 9 * sizeof(wchar_t));
    ent->string.byte_length = 8 * sizeof(wchar_t);
    ent->string.buffer = str_buf;
    *out = raw;
  } else {
    *count = 0;
    *out = nullptr;
  }
  return kOk;
}
EspResult __fastcall StubEnumCollectionIds(void**, int, int* count,
                                           void** list) {
  *count = 1;
  auto* g = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  g->data1 = 0xC011EC71u;
  *list = g;
  return kOk;
}
EspResult __fastcall StubEnumRuleIds(void**, int, int* count, void** list) {
  *count = 0;
  *list = nullptr;
  return kOk;
}
EspResult __fastcall StubEnumAllRules(void**, int* count, void** list) {
  *count = 1;
  auto* g = static_cast<Guid*>(std::calloc(1, sizeof(Guid)));
  g->data1 = 0x11223344u;
  *list = g;
  return kOk;
}
std::vector<std::uint32_t> g_update_rule_flags;
std::vector<esptool::esp::RuleUpdateEntry> g_update_rule_entries;

EspResult __fastcall StubCreateRule(const void*, void** out) {
  *out = NextMockPtr();
  return kOk;
}
EspResult __fastcall StubCloseRule(void**) { return kOk; }
EspResult __fastcall StubGetRuleId(void**, Guid* id) {
  if (id != nullptr) {
    id->data1 = 0xCAFE5555u;
  }
  return kOk;
}
EspResult __fastcall StubUpdateRules(void**, std::uint32_t flags,
                                     std::uint32_t count, const void* raw) {
  g_update_rule_flags.push_back(flags);
  const auto* entries =
      static_cast<const esptool::esp::RuleUpdateEntry*>(raw);
  if (entries != nullptr) {
    for (std::uint32_t i = 0; i < count; ++i) {
      g_update_rule_entries.push_back(entries[i]);
    }
  }
  return kOk;
}
EspResult __fastcall StubRemoveAllRules(void**) {
  ++g_bulk_removals;
  return kOk;
}

std::unique_ptr<EspApi> MakeBoundApi(const std::wstring&) {
  auto api = std::make_unique<EspApi>();
  (void)api->BindExport("EspFreeMemory",
                        reinterpret_cast<FARPROC>(&StubFreeMemory));
  (void)api->BindExport("EspRegisterClient",
                        reinterpret_cast<FARPROC>(&StubRegisterClient));
  (void)api->BindExport("EspConnectClient",
                        reinterpret_cast<FARPROC>(&StubConnectClient));
  (void)api->BindExport("EspDisconnectClient",
                        reinterpret_cast<FARPROC>(&StubDisconnectClient));
  (void)api->BindExport("EspUnregisterClient",
                        reinterpret_cast<FARPROC>(&StubUnregisterClient));
  (void)api->BindExport("EspCreateEventQueue",
                        reinterpret_cast<FARPROC>(&StubCreateQueue));
  (void)api->BindExport("EspOpenEventQueue",
                        reinterpret_cast<FARPROC>(&StubOpenQueue));
  (void)api->BindExport("EspCloseEventQueue",
                        reinterpret_cast<FARPROC>(&StubCloseQueue));
  (void)api->BindExport("EspGetEventQueueId",
                        reinterpret_cast<FARPROC>(&StubGetQueueId));
  (void)api->BindExport("EspConnectEventQueueWithCallback",
                        reinterpret_cast<FARPROC>(&StubConnectQueueCallback));
  (void)api->BindExport("EspAllocateEventNotification",
                        reinterpret_cast<FARPROC>(&StubAllocNotif));
  (void)api->BindExport("EspArmEventNotification",
                        reinterpret_cast<FARPROC>(&StubArmNotif));
  (void)api->BindExport("EspFreeEventNotification",
                        reinterpret_cast<FARPROC>(&StubFreeNotif));
  (void)api->BindExport("EspEnumerateRegisteredClients",
                        reinterpret_cast<FARPROC>(&StubEnumClients));
  (void)api->BindExport("EspSetClientContextKey",
                        reinterpret_cast<FARPROC>(&StubSetClientCtx));
  (void)api->BindExport("EspEnumerateAllClientContextKeys",
                        reinterpret_cast<FARPROC>(&StubEnumClientCtx));
  (void)api->BindExport("EspCreateProcessReference",
                        reinterpret_cast<FARPROC>(&StubCreateProcRef));
  (void)api->BindExport("EspGetEventObjectFromReference",
                        reinterpret_cast<FARPROC>(&StubGetObjFromRef));
  (void)api->BindExport("EspGetEventObjectId",
                        reinterpret_cast<FARPROC>(&StubGetObjId));
  (void)api->BindExport("EspGetEventObjectType",
                        reinterpret_cast<FARPROC>(&StubGetObjType));
  (void)api->BindExport("EspSetEventObjectContextKey",
                        reinterpret_cast<FARPROC>(&StubSetObjCtx));
  (void)api->BindExport("EspEnumerateAllEventObjectContextKeys",
                        reinterpret_cast<FARPROC>(&StubEnumObjCtx));
  (void)api->BindExport("EspCloseEventObjectReference",
                        reinterpret_cast<FARPROC>(&StubCloseObjRef));
  (void)api->BindExport("EspDuplicateEventObjectReference",
                        reinterpret_cast<FARPROC>(&StubDupObjRef));
  (void)api->BindExport("EspSetEventQueueStateChangeCallback",
                        reinterpret_cast<FARPROC>(&StubStateChange5));
  (void)api->BindExport("EspRemoveEventQueueStateChangeCallback",
                        reinterpret_cast<FARPROC>(&StubRemoveStateChange));
  (void)api->BindExport("EspClearEventQueue",
                        reinterpret_cast<FARPROC>(&StubClearQueue));
  (void)api->BindExport("EspDisconnectEventQueue",
                        reinterpret_cast<FARPROC>(&StubDisconnectQueue));
  (void)api->BindExport("EspEnumerateEventQueueIds",
                        reinterpret_cast<FARPROC>(&StubEnumQueueIds));
  (void)api->BindExport("EspEnumerateConnectedClients",
                        reinterpret_cast<FARPROC>(&StubEnumClients));
  (void)api->BindExport("EspQueryClientDescriptor",
                        reinterpret_cast<FARPROC>(&StubQueryClientDesc));
  (void)api->BindExport("EspGetEventCapabilities",
                        reinterpret_cast<FARPROC>(&StubGetCapabilities));
  (void)api->BindExport("EspRemoveRulesForClient",
                        reinterpret_cast<FARPROC>(&StubRemoveRulesLifetime));
  (void)api->BindExport("EspInitUnicodeString",
                        reinterpret_cast<FARPROC>(&StubInitUnicode));
  (void)api->BindExport("EspStringMatchesPattern",
                        reinterpret_cast<FARPROC>(&StubMatchPattern));
  (void)api->BindExport("EspIsEventPropertySupported",
                        reinterpret_cast<FARPROC>(&StubEventPropSupported));
  (void)api->BindExport("EspQueryProcessProperties",
                        reinterpret_cast<FARPROC>(&StubQueryProcProps));
  (void)api->BindExport("EspIsProcessPropertySupported",
                        reinterpret_cast<FARPROC>(&StubProcPropSupported));
  (void)api->BindExport("EspCreateRegistryKeyReference",
                        reinterpret_cast<FARPROC>(&StubCreatePathRef));
  (void)api->BindExport("EspCreateFileReferenceByPath",
                        reinterpret_cast<FARPROC>(&StubCreatePathRef));
  (void)api->BindExport("EspCreateCollection",
                        reinterpret_cast<FARPROC>(&StubCreateCollection));
  (void)api->BindExport("EspOpenCollection",
                        reinterpret_cast<FARPROC>(&StubOpenCollection));
  (void)api->BindExport("EspUpdateCollection",
                        reinterpret_cast<FARPROC>(&StubUpdateCollection));
  (void)api->BindExport("EspCloseCollection",
                        reinterpret_cast<FARPROC>(&StubCloseCollection));
  (void)api->BindExport("EspGetCollectionType",
                        reinterpret_cast<FARPROC>(&StubGetCollectionType));
  (void)api->BindExport("EspGetCollectionId",
                        reinterpret_cast<FARPROC>(&StubGetCollectionId));
  (void)api->BindExport("EspEnumerateCollectionEntries",
                        reinterpret_cast<FARPROC>(&StubEnumCollectionEntries));
  (void)api->BindExport("EspEnumerateCollectionIds",
                        reinterpret_cast<FARPROC>(&StubEnumCollectionIds));
  (void)api->BindExport("EspCreateRule",
                        reinterpret_cast<FARPROC>(&StubCreateRule));
  (void)api->BindExport("EspCloseRule",
                        reinterpret_cast<FARPROC>(&StubCloseRule));
  (void)api->BindExport("EspGetRuleId",
                        reinterpret_cast<FARPROC>(&StubGetRuleId));
  (void)api->BindExport("EspEnumerateRuleIds",
                        reinterpret_cast<FARPROC>(&StubEnumRuleIds));
  (void)api->BindExport("EspEnumerateAllRulesForClient",
                        reinterpret_cast<FARPROC>(&StubEnumAllRules));
  (void)api->BindExport("EspUpdateRules",
                        reinterpret_cast<FARPROC>(&StubUpdateRules));
  (void)api->BindExport("EspRemoveAllRulesForClient",
                        reinterpret_cast<FARPROC>(&StubRemoveAllRules));
  return api;
}

struct StdoutRedirectGuard {
  int saved_fd = -1;
  FILE* cap_file = nullptr;

  StdoutRedirectGuard(const wchar_t* path) {
    std::fflush(stdout);
    saved_fd = _dup(_fileno(stdout));
    if (saved_fd >= 0 && _wfopen_s(&cap_file, path, L"w+b") == 0 &&
        cap_file != nullptr) {
      (void)_dup2(_fileno(cap_file), _fileno(stdout));
    }
  }

  void Restore() noexcept {
    std::fflush(stdout);
    if (saved_fd >= 0) {
      (void)_dup2(saved_fd, _fileno(stdout));
      _close(saved_fd);
      saved_fd = -1;
    }
    if (cap_file != nullptr) {
      std::fclose(cap_file);
      cap_file = nullptr;
    }
  }

  ~StdoutRedirectGuard() { Restore(); }
};

[[nodiscard]] std::pair<int, std::string> CaptureDispatchStdout(
    const Options& opt, const CommandEnvironment& env) {
  esptool::test::ScopedTempFile cap_temp(
      esptool::test::UniqueTempPath(L"esptool_json_cap", L".txt"));
  int rc = -1;
  {
    StdoutRedirectGuard redirect(cap_temp.c_str());
    REQUIRE(redirect.saved_fd >= 0);
    REQUIRE(redirect.cap_file != nullptr);
    rc = DispatchCommand(opt, env);
    redirect.Restore();
  }
  FILE* rf = nullptr;
  REQUIRE(_wfopen_s(&rf, cap_temp.c_str(), L"rb") == 0);
  REQUIRE(rf != nullptr);
  std::fseek(rf, 0, SEEK_END);
  const long sz = std::ftell(rf);
  std::fseek(rf, 0, SEEK_SET);
  std::string out(sz > 0 ? static_cast<std::size_t>(sz) : 0u, '\0');
  if (sz > 0) {
    (void)std::fread(out.data(), 1, out.size(), rf);
  }
  std::fclose(rf);
  return {rc, out};
}

CommandEnvironment MakeHostMockEnv() {
  CommandEnvironment env;
  env.provisioning_probe = []() {
    ProvisioningContext ctx;
    ctx.test_signing = true;
    ctx.is_ppl = false;
    ctx.probe_ok = true;
    return ctx;
  };
  env.prepare_process = [](const Options&, const esptool::cli::TrustPlan&) {
    return 0;
  };
  env.require_tcb = []() { return 0; };
  env.esp_api_factory = &MakeBoundApi;
  return env;
}

using DispatchArgs = std::initializer_list<std::wstring_view>;

int DispatchWithMocks(const CommandEnvironment& env, bool ipc, DispatchArgs args) {
  g_dispatch_calls = {};
  g_bulk_removals = 0;
  g_context_writes = 0;
  g_update_rule_entries.clear();
  g_update_rule_flags.clear();
  esptool::test::WideArgv words(args);
  wchar_t prefix[] = L"ipc";
  std::vector<wchar_t*> argv(words.argv(), words.argv() + words.argc());
  if (ipc) argv.insert(argv.begin() + 1, prefix);
  Options parsed;
  std::string error;
  if (!esptool::cli::ParseOptions(static_cast<int>(argv.size()), argv.data(),
                                  parsed, error)) {
    return esptool::cli::kExitInvalidArgs;
  }
  // An invalid IPC request must fail before transport. Never address a real
  // endpoint even if a regression allows a connection attempt.
  parsed.pipe_name = "esptool_preflight_unused_" + std::to_string(GetCurrentProcessId());
  parsed.json = true;
  return DispatchCommand(parsed, env);
}

CommandEnvironment MakeQueueFailureEnv() {
  auto env = MakeHostMockEnv();
  env.esp_api_factory = [](const std::wstring& path) {
    auto api = MakeBoundApi(path);
    REQUIRE(api->BindExport("EspQueryClientProperties",
        reinterpret_cast<FARPROC>(&StubQueryProcProps)));
    // Stop a failed preflight before any notification trigger can run.
    REQUIRE(api->BindExport("EspCreateEventQueue", reinterpret_cast<FARPROC>(
        +[](void**, void*, void**) -> EspResult {
          ++g_dispatch_calls.queues;
          return esptool::esp::kAccessDenied;
        })));
    return api;
  };
  return env;
}

}  // namespace

TEST_CASE("DispatchCommand handles help, empty, invalid level, and empty --log exit codes") {
  CommandEnvironment env = MakeHostMockEnv();

  Options help_opt;
  help_opt.help = true;
  CHECK(DispatchCommand(help_opt, env) == 0);

  Options empty_opt;
  CHECK(DispatchCommand(empty_opt, env) == 2);

  Options bad_level;
  bad_level.command = "status";
  bad_level.level = "bogus";
  CHECK(DispatchCommand(bad_level, env) == 2);

  Options empty_log;
  empty_log.command = "status";
  empty_log.log_set = true;
  empty_log.log_path.clear();
  CHECK(DispatchCommand(empty_log, env) == 2);

  Options unknown_cmd;
  unknown_cmd.command = "not-a-valid-command";
  CHECK(DispatchCommand(unknown_cmd, env) == 2);
}

TEST_CASE("DispatchCommand routes worker hop via SameImageLaunchFn and propagates exit code") {
  CommandEnvironment env = MakeHostMockEnv();
  env.provisioning_probe = []() {
    ProvisioningContext ctx;
    ctx.test_signing = false;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    ctx.probe_ok = true;
    return ctx;
  };

  bool hop_called = false;
  env.launch_worker = [&](const Options& forwarded) {
    hop_called = true;
    CHECK(forwarded.command == "connect");
    esptool::process::LaunchOutcome outcome;
    outcome.created = true;
    outcome.exit_code = 0;
    return outcome;
  };

  Options opt;
  opt.command = "connect";
  CHECK(DispatchCommand(opt, env) == 0);
  CHECK(hop_called);

  // Worker launch failure returns exit code 1.
  env.launch_worker = [](const Options&) {
    esptool::process::LaunchOutcome outcome;
    outcome.created = false;
    outcome.error = "mock launch error";
    return outcome;
  };
  CHECK(DispatchCommand(opt, env) == 1);
}

TEST_CASE("DispatchCommand fails closed with exit 2 when EspApiFactoryFn returns unresolved API") {
  CommandEnvironment env = MakeHostMockEnv();
  env.esp_api_factory = [](const std::wstring&) {
    return std::make_unique<EspApi>();
  };

  Options opt;
  opt.command = "exports";
  CHECK(DispatchCommand(opt, env) == 2);
}

TEST_CASE("DispatchCommand executes ESP and local CLI subcommands against mock EspApi") {
  CommandEnvironment env = MakeHostMockEnv();

  {
    Options opt;
    opt.command = "exports";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "connect";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "clients";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "unregister";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.guid = "not-a-guid";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.guid = "{12345678-0000-0000-0000-000000000000}";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "open-queue";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "context";
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "refs";
    opt.kind = "process";
    opt.pid = "self";
    opt.context_set = true;
    opt.context_enum = true;
    opt.duplicate = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "call-one";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.positional = {"EspSetEventQueueStateChangeCallback"};
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "ppl";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.positional = {"bad"};
    CHECK(DispatchCommand(opt, env) == 2);
  }
  {
    Options opt;
    opt.command = "service";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.positional = {"bad"};
    CHECK(DispatchCommand(opt, env) == 2);
  }
  {
    Options opt;
    opt.command = "ipc";
    CHECK(DispatchCommand(opt, env) == 2);
    opt.positional = {"rules"};
    CHECK(DispatchCommand(opt, env) == 2);
  }
}

TEST_CASE("DispatchCommand enforces exit 2 on missing/invalid rules, --permission monitoring alias, and Tier 0 / client-name guards on persisted rules") {
  CommandEnvironment env = MakeHostMockEnv();
  int register_calls = 0;
  env.esp_api_factory = [&](const std::wstring& p) {
    auto api = MakeBoundApi(p);
    (void)api->BindExport(
        "EspRegisterClient",
        reinterpret_cast<FARPROC>(
            +[](ClientRegisterDescriptor*) -> EspResult { return kOk; }));
    return api;
  };
  (void)register_calls;

  // 1. Missing --rules returns exit 2 across rules, monitor, and persist-rules.
  for (const char* cmd : {"rules", "monitor", "persist-rules"}) {
    Options opt;
    opt.command = cmd;
    CHECK(DispatchCommand(opt, env) == 2);
  }

  // 2. ParsePermission / ParseOptions accept --permission monitoring (== 1u).
  CHECK(esptool::cli::ParsePermission("monitoring") == 1u);
  {
    wchar_t arg0[] = L"esptool";
    wchar_t arg1[] = L"status";
    wchar_t arg2[] = L"--permission";
    wchar_t arg3[] = L"monitoring";
    wchar_t* argv[] = {arg0, arg1, arg2, arg3};
    Options parsed_opt;
    std::string err;
    REQUIRE(esptool::cli::ParseOptions(4, argv, parsed_opt, err));
    CHECK(parsed_opt.permission == "monitoring");

    wchar_t arg4[] = L"--client-name";
    wchar_t arg5[] = L"";
    wchar_t* argv2[] = {arg0, arg1, arg4, arg5};
    Options cname_opt;
    REQUIRE(esptool::cli::ParseOptions(4, argv2, cname_opt, err));
    CHECK(cname_opt.client_name_set);
    CHECK(cname_opt.client_name.empty());
  }

  // 3. Write RAII ScopedTempFile rule files: one invalid event name (must exit 2)
  //    and one valid rule (for Tier 0 & empty client-name checks).
  const std::filesystem::path bad_raw_path =
      esptool::test::UniqueTempPath(L"esptool_bad_ev", L".xml");
  const std::filesystem::path good_raw_path =
      esptool::test::UniqueTempPath(L"esptool_good_ev", L".xml");
  {
    esptool::test::ScopedTempFile bad_xml(
        bad_raw_path,
        "<esptool><rule name=\"bad\" event=\"nonexistent_event\"/></esptool>");
    esptool::test::ScopedTempFile good_xml(
        good_raw_path,
        "<esptool><rule name=\"ok\" event=\"RegSetValueKey\" "
        "lifetime=\"persisted\" action=\"no-notify\"/></esptool>");

    for (const char* cmd : {"rules", "monitor", "persist-rules"}) {
      Options bad_opt;
      bad_opt.command = cmd;
      bad_opt.rules_path = bad_xml.utf8();
      CHECK(DispatchCommand(bad_opt, env) == 2);
    }

    // persist-rules and rules (lifetime=persisted) fail closed when --permission monitoring is requested!
    {
      Options mon_persist;
      mon_persist.command = "persist-rules";
      mon_persist.permission = "monitoring";
      mon_persist.no_hop = true;
      mon_persist.rules_path = good_xml.utf8();
      CHECK(DispatchCommand(mon_persist, env) == 1);

      Options mon_rules;
      mon_rules.command = "rules";
      mon_rules.permission = "monitoring";
      mon_rules.no_hop = true;
      mon_rules.rules_path = good_xml.utf8();
      CHECK(DispatchCommand(mon_rules, env) == 1);
    }

    // Empty explicit names are rejected during preflight, before registration.
    {
      Options empty_cname;
      empty_cname.command = "persist-rules";
      empty_cname.client_name_set = true;
      empty_cname.client_name.clear();
      empty_cname.rules_path = good_xml.utf8();
      CHECK(DispatchCommand(empty_cname, env) == 2);
    }
  }
  CHECK_FALSE(std::filesystem::exists(bad_raw_path));
  CHECK_FALSE(std::filesystem::exists(good_raw_path));
}

TEST_CASE("Command dispatch covers inspection, pattern matching, rule removal, query failures and export faults") {
  CommandEnvironment env = MakeHostMockEnv();

  // 1. clients --connected --descriptor --json
  {
    Options opt;
    opt.command = "clients";
    opt.connected = true;
    opt.descriptor = true;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }

  // 2. queues --clear-queue --json
  {
    Options opt;
    opt.command = "queues";
    opt.clear_queue = true;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }

  // 3. capabilities --json and --event ProcessCreate
  {
    Options opt;
    opt.command = "capabilities";
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);

    opt.event_filter = "ProcessCreate";
    CHECK(DispatchCommand(opt, env) == 0);

    opt.event_filter = "NonExistentEvent";
    CHECK(DispatchCommand(opt, env) == 2);
  }

  // 4. match-pattern runs offline (without worker hop), handles |* escape, --ignore-case, and empty ""
  {
    CommandEnvironment offline_env = env;
    offline_env.provisioning_probe = []() {
      ProvisioningContext ctx;
      ctx.test_signing = false;
      ctx.is_ppl = false;
      ctx.probe_ok = false;  // Even if trust probe fails, match-pattern does not need worker!
      ctx.error = "offline host";
      return ctx;
    };

    Options missing_pat;
    missing_pat.command = "match-pattern";
    CHECK(DispatchCommand(missing_pat, offline_env) == 2);

    Options ci_opt;
    ci_opt.command = "match-pattern";
    ci_opt.pattern = "*\\cmd.exe";
    ci_opt.pattern_set = true;
    ci_opt.pattern_input = "C:\\Windows\\System32\\CMD.EXE";
    ci_opt.input_set = true;
    ci_opt.ignore_case = true;
    ci_opt.json = true;
    CHECK(DispatchCommand(ci_opt, offline_env) == 0);

    Options esc_opt;
    esc_opt.command = "match-pattern";
    esc_opt.pattern = "foo|*bar";
    esc_opt.pattern_set = true;
    esc_opt.pattern_input = "foo*bar";
    esc_opt.input_set = true;
    CHECK(DispatchCommand(esc_opt, offline_env) == 0);

    Options empty_opt;
    empty_opt.command = "match-pattern";
    empty_opt.pattern = "";
    empty_opt.pattern_set = true;
    empty_opt.pattern_input = "";
    empty_opt.input_set = true;
    CHECK(DispatchCommand(empty_opt, offline_env) == 0);
  }

  // 5. remove-rules --lifetime 1..4 vs out-of-range
  {
    Options ok_rem;
    ok_rem.command = "remove-rules";
    ok_rem.lifetime_set = true;
    ok_rem.collection_lifetime = 1;
    CHECK(DispatchCommand(ok_rem, env) == 0);

    Options bad_rem;
    bad_rem.command = "remove-rules";
    bad_rem.lifetime_set = true;
    bad_rem.collection_lifetime = 9;
    CHECK(DispatchCommand(bad_rem, env) == 2);
  }

  // 6. query --kind event --supported all and query --kind process with context:<key> + failure exit 1
  {
    Options ev_sup;
    ev_sup.command = "query";
    ev_sup.kind = "event";
    ev_sup.supported = "all";
    ev_sup.json = true;
    CHECK(DispatchCommand(ev_sup, env) == 0);

    Options proc_q;
    proc_q.command = "query";
    proc_q.kind = "process";
    proc_q.pid = "self";
    proc_q.properties = "6,context:1";
    proc_q.json = true;
    CHECK(DispatchCommand(proc_q, env) == 0);

    // Propagates query failure as exit 1 (never silent exit 0)
    CommandEnvironment fail_q_env = env;
    fail_q_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspQueryProcessProperties",
          reinterpret_cast<FARPROC>(
              +[](const void*, int, const unsigned*, void**) -> EspResult {
                return esptool::esp::kInvalidArg;
              }));
      return api;
    };
    CHECK(DispatchCommand(proc_q, fail_q_env) == 1);
  }

  // 7. exercise returns 0 when 0 faults and returns 1 when any export faults under SEH
  {
    Options ex_opt;
    ex_opt.command = "exercise";
    ex_opt.json = true;
    CHECK(DispatchCommand(ex_opt, env) == 0);

    CommandEnvironment fault_env = env;
    fault_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspClearEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            return esptool::esp::kStatusAccessViolation;
          }));
      return api;
    };
    // An API return with these bits is distinct from a raised exception.
    CHECK(DispatchCommand(ex_opt, fault_env) == 0);
    fault_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspClearEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            RaiseException(static_cast<DWORD>(esptool::esp::kStatusAccessViolation),
                           0, 0, nullptr);
            return esptool::esp::kFail;
          }));
      return api;
    };
    CHECK(DispatchCommand(ex_opt, fault_env) == 1);
  }

  // 8. refs --kind registry-key succeeds while standalone refs --kind fileobject fails closed (exit 1)
  {
    Options reg_ref;
    reg_ref.command = "refs";
    reg_ref.kind = "registry-key";
    reg_ref.path = "HKLM\\SOFTWARE";
    CHECK(DispatchCommand(reg_ref, env) == 0);

    Options fo_ref;
    fo_ref.command = "refs";
    fo_ref.kind = "fileobject";
    fo_ref.path = "C:\\Windows\\System32\\cmd.exe";
    CHECK(DispatchCommand(fo_ref, env) == 1);
  }

  // 9. Connect/action failures on context, collections, enum-rules, and default query return exit 1 (never 0)
  {
    CommandEnvironment fail_conn_env = env;
    fail_conn_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspConnectClient",
          reinterpret_cast<FARPROC>(+[](Guid*, void**) -> EspResult {
            return esptool::esp::kInvalidArg;
          }));
      return api;
    };
    for (const char* cmd : {"context", "collections", "enum-rules", "query"}) {
      Options opt;
      opt.command = cmd;
      INFO("Subcommand expected exit 1 on Connect failure: " << cmd);
      CHECK(DispatchCommand(opt, fail_conn_env) == 1);
    }

    CommandEnvironment fail_ctx_env = env;
    fail_ctx_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspSetClientContextKey",
          reinterpret_cast<FARPROC>(+[](void**, const void*) -> EspResult {
            return esptool::esp::kInvalidArg;
          }));
      return api;
    };
    Options ctx_opt;
    ctx_opt.command = "context";
    CHECK(DispatchCommand(ctx_opt, fail_ctx_env) == 1);
  }

  // 10. --json on query, collections, and context emits single-line valid JSON without step tables
  {
    Options qj;
    qj.command = "query";
    qj.kind = "process";
    qj.pid = "self";
    qj.properties = "6";
    qj.supported = "1";
    qj.json = true;
    const auto [q_rc, q_out] = CaptureDispatchStdout(qj, env);
    CHECK(q_rc == 0);
    CHECK(q_out.starts_with(
        "{\"ok\":true,\"command\":\"query\",\"hresult\":\"0x00000000\",\"data\":{\"kind\":\"process\""));
    CHECK(q_out.find("\n") == q_out.size() - 1);

    g_collection_enum_stage = 0;
    Options cj;
    cj.command = "collections";
    cj.json = true;
    const auto [c_rc, c_out] = CaptureDispatchStdout(cj, env);
    CHECK(c_rc == 0);
    CHECK(c_out.starts_with(
        "{\"ok\":true,\"command\":\"collections\",\"hresult\":\"0x00000000\",\"data\":{"));
    CHECK(c_out.find("\"count\":1") != std::string::npos);
    CHECK(c_out.find("*{65535}") != std::string::npos);
    CHECK(c_out.find("\n") == c_out.size() - 1);

    Options xj;
    xj.command = "context";
    xj.json = true;
    const auto [x_rc, x_out] = CaptureDispatchStdout(xj, env);
    CHECK(x_rc == 0);
    CHECK(x_out.starts_with(
        "{\"ok\":true,\"command\":\"context\",\"hresult\":\"0x00000000\",\"data\":{"));
    CHECK(x_out.find("\"count\":1") != std::string::npos);
    CHECK(x_out.find("1464161104") != std::string::npos);
    CHECK(x_out.find("\n") == x_out.size() - 1);
  }
}

TEST_CASE("JsonWriter escapes control chars, backslashes, quotes, and UTF-8 per RFC 8259") {
  esptool::JsonWriter jw;
  jw.BeginEnvelope(true, "query", 0);
  std::string raw = "a\"b\\c\n\r\t";
  raw.push_back(static_cast<char>(0x01));
  raw += "ok";
  jw.Key("sample").String(raw);
  std::string bad_utf8 = "prefix";
  bad_utf8.push_back(static_cast<char>(0xFF));
  bad_utf8 += "suffix";
  jw.Key("sanitized").String(bad_utf8);
  std::string nt_utf8 = "\\";
  nt_utf8 += "??\\C:\\Dir \"Quote\"\\file_\xE4\xB8\xAD\xE6\x96\x87.exe";
  jw.Key("nt_path").String(nt_utf8);
  jw.EndEnvelope();

  const std::string text = jw.Str();
  CHECK(text.starts_with(
      "{\"ok\":true,\"command\":\"query\",\"hresult\":\"0x00000000\",\"data\":{"));
  CHECK(text.find("\"sample\":\"a\\\"b\\\\c\\n\\r\\t\\u0001ok\"") !=
        std::string::npos);
  CHECK(text.find("\"sanitized\":\"prefix\\ufffdsuffix\"") != std::string::npos);
  std::string expected_nt = "\"nt_path\":\"\\\\";
  expected_nt += "??\\\\C:\\\\Dir \\\"Quote\\\"\\\\file_\xE4\xB8\xAD\xE6\x96\x87.exe\"";
  CHECK(text.find(expected_nt) != std::string::npos);
  CHECK(text.ends_with("}}"));
}

TEST_CASE("PrepareThisProcess gates RequireTcb strictly on token mutation") {
  int tcb_calls = 0;
  CommandEnvironment env = MakeHostMockEnv();
  env.prepare_process = nullptr;
  env.require_tcb = [&]() {
    ++tcb_calls;
    return 1;
  };
  env.provisioning_probe = []() {
    ProvisioningContext ctx;
    ctx.test_signing = false;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    ctx.probe_ok = true;
    return ctx;
  };

  // `--permission none --no-elevate` requires neither clean nor stamp -> skips TCB.
  Options no_mut;
  no_mut.command = "connect";
  no_mut.permission = "none";
  no_mut.permission_none = true;
  no_mut.no_elevate = true;
  CHECK(DispatchCommand(no_mut, env) == 0);
  CHECK(tcb_calls == 0);

  // `--permission monitoring --no-elevate` without existing claim -> stamps -> requires TCB.
  Options with_stamp;
  with_stamp.command = "connect";
  with_stamp.permission = "monitoring";
  with_stamp.no_elevate = true;
  CHECK(DispatchCommand(with_stamp, env) == 1);
  CHECK(tcb_calls == 1);
}

TEST_CASE("Pre-hop validation rejects missing/bad rules and retail MVI mismatch with exit 2") {
  int hop_calls = 0;
  int tcb_calls = 0;
  CommandEnvironment env = MakeHostMockEnv();
  env.provisioning_probe = []() {
    ProvisioningContext ctx;
    ctx.test_signing = false;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    ctx.probe_ok = true;
    return ctx;
  };
  env.launch_worker = [&](const Options&) {
    ++hop_calls;
    esptool::process::LaunchOutcome out;
    out.created = true;
    out.exit_code = 0;
    return out;
  };
  env.require_tcb = [&]() {
    ++tcb_calls;
    return 0;
  };

  // Missing `--rules` returns exit 2 before worker hop.
  Options missing_rules;
  missing_rules.command = "rules";
  CHECK(DispatchCommand(missing_rules, env) == 2);
  CHECK(hop_calls == 0);
  CHECK(tcb_calls == 0);

  // Non-existent `--rules` file returns exit 2 before worker hop.
  Options bad_rules;
  bad_rules.command = "rules";
  bad_rules.rules_path = "Z:\\nonexistent_esptool_missing_test_rules.xml";
  CHECK(DispatchCommand(bad_rules, env) == 2);
  CHECK(hop_calls == 0);

  // Retail `!test_signing`: `--mvi-guid` + `--permission monitoring` -> exit 2.
  Options retail_mismatch;
  retail_mismatch.command = "trust";
  retail_mismatch.no_provision = true;
  retail_mismatch.mvi_guid_requested = true;
  retail_mismatch.permission = "monitoring";
  CHECK(DispatchCommand(retail_mismatch, env) == 2);
}

TEST_CASE("Stateful --guid ConnectExisting reattaches across enum-rules, remove-rules, collections, context, queues, and open-queue") {
  CommandEnvironment env = MakeHostMockEnv();
  const std::string client_guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";

  {
    Options opt;
    opt.command = "enum-rules";
    opt.guid = client_guid;
    opt.all_client = true;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "remove-rules";
    opt.guid = client_guid;
    opt.rule_id = "{22334455-6677-8899-AABB-CCDDEEFF0011}";
    opt.collection_lifetime = 3;
    opt.lifetime_set = true;
    opt.collection_lifetime_set = true;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 2);
    opt.lifetime_set = false;
    opt.collection_lifetime_set = false;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    g_collection_enum_stage = 0;
    Options opt;
    opt.command = "collections";
    opt.guid = client_guid;
    opt.enum_ids = true;
    opt.collection_lifetime = 3;
    opt.collection_lifetime_set = true;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "context";
    opt.guid = client_guid;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "queues";
    opt.guid = client_guid;
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
  {
    Options opt;
    opt.command = "open-queue";
    opt.guid = client_guid;
    opt.positional.push_back("{ABCD1234-0000-0000-0000-000000000000}");
    opt.json = true;
    CHECK(DispatchCommand(opt, env) == 0);
  }
}

TEST_CASE("RunIpc enforces exit 0/1/2 and supports positional ipc rules and ipc persist-rules") {
  const std::filesystem::path ipc_raw_path =
      esptool::test::UniqueTempPath(L"esptool_ipc_rule", L".xml");
  std::vector<esptool::ipc::RequestKind> seen_kinds;
  {
    esptool::test::ScopedTempFile rule_file(
        ipc_raw_path,
        "<esptool>"
        "<client name=\"p4-ipc\" guid=\"{11223344-5566-7788-99AA-BBCCDDEEFF00}\" altitude=\"385100\"/>"
        "<rules>"
        "<rule name=\"r1\" event=\"ProcessCreate\" action=\"notify\"/>"
        "</rules>"
        "</esptool>");
    const std::string rule_path_utf8 = rule_file.utf8();

    const std::string pipe_short =
        "esptool_cmd_ipc_" + std::to_string(GetCurrentProcessId());
    const std::wstring pipe_wide(pipe_short.begin(), pipe_short.end());

    esptool::ipc::PipeServer server;
    server.SetTimeouts(5000, 5000);
    std::string start_err;
    REQUIRE(server.Start(pipe_wide, start_err));

    std::thread srv_thread([&]() {
      for (int i = 0; i < 3; ++i) {
        std::string serve_err;
        const bool ok = server.ServeOne(
            [&](const esptool::ipc::Request& req,
                esptool::ipc::Response& resp) {
              seen_kinds.push_back(req.kind);
              if (req.kind == esptool::ipc::RequestKind::Status) {
                resp.status = 5;
                resp.payload = "simulated remote runtime error";
              } else {
                resp.status = 0;
                resp.payload = "{\"ok\":true}";
              }
            },
            serve_err);
        if (!ok) {
          break;
        }
      }
    });
    struct PipeServerThreadGuard {
      esptool::ipc::PipeServer& srv;
      std::thread& th;
      ~PipeServerThreadGuard() {
        srv.Stop();
        if (th.joinable()) {
          th.join();
        }
      }
    } srv_guard{server, srv_thread};

    CommandEnvironment env = MakeHostMockEnv();

    // Missing `--rules` for `ipc rules` -> exit 2 locally without contacting server.
    {
      Options bad_ipc;
      bad_ipc.command = "ipc";
      bad_ipc.pipe_name = pipe_short;
      bad_ipc.positional = {"rules"};
      CHECK(DispatchCommand(bad_ipc, env) == 2);
    }

    // Positional `ipc rules <path>` -> exit 0.
    {
      Options ok_rules;
      ok_rules.command = "ipc";
      ok_rules.pipe_name = pipe_short;
      ok_rules.positional = {"rules", rule_path_utf8};
      CHECK(DispatchCommand(ok_rules, env) == 0);
    }

    // Positional `ipc persist-rules <path>` -> exit 0.
    {
      Options ok_persist;
      ok_persist.command = "ipc";
      ok_persist.pipe_name = pipe_short;
      ok_persist.positional = {"persist-rules", rule_path_utf8};
      CHECK(DispatchCommand(ok_persist, env) == 0);
    }

    // Remote handler `response.status != 0` -> exit 1.
    {
      Options remote_err;
      remote_err.command = "ipc";
      remote_err.pipe_name = pipe_short;
      remote_err.positional = {"status"};
      CHECK(DispatchCommand(remote_err, env) == 1);
    }
  }
  CHECK_FALSE(std::filesystem::exists(ipc_raw_path));

  REQUIRE(seen_kinds.size() == 3);
  CHECK(seen_kinds[0] == esptool::ipc::RequestKind::Rules);
  CHECK(seen_kinds[1] == esptool::ipc::RequestKind::PersistRules);
  CHECK(seen_kinds[2] == esptool::ipc::RequestKind::Status);
}

TEST_CASE("HopToWorker gates RequireTcb strictly on token mutation") {
  int tcb_calls = 0;
  int hop_calls = 0;
  CommandEnvironment env = MakeHostMockEnv();
  env.provisioning_probe = []() {
    ProvisioningContext ctx;
    ctx.test_signing = false;
    ctx.is_ppl = false;
    ctx.attribute_present = false;
    ctx.probe_ok = true;
    return ctx;
  };
  env.require_tcb = [&]() {
    ++tcb_calls;
    return 1;
  };
  env.launch_worker = [&](const Options&) {
    ++hop_calls;
    esptool::process::LaunchOutcome out;
    out.created = true;
    out.exit_code = 0;
    return out;
  };

  // `--force-hop --no-provision` has clean_needed==false && stamp_needed==false -> skips RequireTcb!
  Options hop_no_mut;
  hop_no_mut.command = "connect";
  hop_no_mut.force_hop = true;
  hop_no_mut.no_provision = true;
  CHECK(DispatchCommand(hop_no_mut, env) == 0);
  CHECK(tcb_calls == 0);
  CHECK(hop_calls == 1);

  // `--force-hop --permission monitoring` stamps -> calls RequireTcb!
  Options hop_with_mut;
  hop_with_mut.command = "connect";
  hop_with_mut.force_hop = true;
  hop_with_mut.permission = "monitoring";
  CHECK(DispatchCommand(hop_with_mut, env) == 1);
  CHECK(tcb_calls == 1);
}

TEST_CASE("RunConnect fails with exit 1 on CreateQueue/ConnectAndArm failure, global --guid validation exits 2, and open-queue honors explicit queue GUID") {
  // 1. RunConnect fails with exit 1 when CreateQueue or ConnectAndArm fails:
  {
    CommandEnvironment env = MakeHostMockEnv();
    env.esp_api_factory = [](const std::wstring& path) {
      auto api = MakeBoundApi(path);
      auto fail_arm = +[](void**, void*) -> EspResult {
        return esptool::esp::kAccessDenied;
      };
      (void)api->BindExport("EspArmEventNotification",
                            reinterpret_cast<FARPROC>(fail_arm));
      return api;
    };
    Options conn;
    conn.command = "connect";
    conn.json = true;
    CHECK(DispatchCommand(conn, env) == 1);
  }

  // 2. Global `--guid` / `--collection-id` pre-hop validation returns exit 2:
  {
    const std::filesystem::path guid_raw_path =
        esptool::test::UniqueTempPath(L"esptool_guid_check", L".xml");
    {
      esptool::test::ScopedTempFile xml_file(
          guid_raw_path,
          "<esptool><client name=\"c1\" guid=\"{11223344-5566-7788-99AA-BBCCDDEEFF00}\" altitude=\"385200\"/>"
          "<rules><rule name=\"r\" event=\"ProcessCreate\" action=\"notify\"/></rules></esptool>");
      const std::string xml_utf8 = xml_file.utf8();

      int hop_calls = 0;
      CommandEnvironment env = MakeHostMockEnv();
      env.provisioning_probe = []() {
        ProvisioningContext ctx;
        ctx.test_signing = false;
        ctx.is_ppl = true;
        ctx.probe_ok = true;
        return ctx;
      };
      env.launch_worker = [&](const Options&) {
        ++hop_calls;
        esptool::process::LaunchOutcome out;
        out.created = true;
        out.exit_code = 0;
        return out;
      };

      // `rules --rules valid.xml --guid bad` -> exit 2 before hop!
      Options rules_bad_guid;
      rules_bad_guid.command = "rules";
      rules_bad_guid.rules_path = xml_utf8;
      rules_bad_guid.guid = "not-a-guid";
      CHECK(DispatchCommand(rules_bad_guid, env) == 2);
      CHECK(hop_calls == 0);

      // Retail AM-PPL (`is_ppl==true, !test_signing`) with non-MVI `<client guid="..."/>` -> exit 2!
      Options rules_ppl_non_mvi;
      rules_ppl_non_mvi.command = "rules";
      rules_ppl_non_mvi.rules_path = xml_utf8;
      CHECK(DispatchCommand(rules_ppl_non_mvi, env) == 2);
      CHECK(hop_calls == 0);

      for (const char* cmd : {"clients", "queues", "connect", "trust"}) {
        Options bad_g;
        bad_g.command = cmd;
        bad_g.guid = "bad-guid";
        CHECK(DispatchCommand(bad_g, env) == 2);
        CHECK(hop_calls == 0);
      }

      Options bad_col;
      bad_col.command = "collections";
      bad_col.collection_id = "bad-col-guid";
      CHECK(DispatchCommand(bad_col, env) == 2);
      CHECK(hop_calls == 0);
    }
    CHECK_FALSE(std::filesystem::exists(guid_raw_path));
  }

  // 3. `open-queue` and `ipc open-queue` validate and honor explicit `<queue-guid>`:
  {
    CommandEnvironment env = MakeHostMockEnv();

    Options bad_oq;
    bad_oq.command = "open-queue";
    bad_oq.positional = {"not-a-valid-guid"};
    CHECK(DispatchCommand(bad_oq, env) == 2);

    Options bad_ipc_oq;
    bad_ipc_oq.command = "ipc";
    bad_ipc_oq.positional = {"open-queue", "not-a-valid-guid"};
    CHECK(DispatchCommand(bad_ipc_oq, env) == 2);

    g_last_opened_queue_id = Guid{};
    g_open_queue_override = kOk;
    Options explicit_oq;
    explicit_oq.command = "open-queue";
    explicit_oq.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
    explicit_oq.positional = {"{88776655-0000-0000-0000-000000000000}"};
    CHECK(DispatchCommand(explicit_oq, env) == 0);
    // Must have passed explicit `{88776655-...}` (NOT `StubEnumQueueIds`'s `0xFEED1234`!):
    CHECK(g_last_opened_queue_id.data1 == 0x88776655u);

    // And when `EspOpenEventQueue` fails on that explicit GUID, returns exit 1 (never falling back):
    g_open_queue_override = esptool::esp::kInvalidArg;
    CHECK(DispatchCommand(explicit_oq, env) == 1);
    g_open_queue_override = kOk;
  }
}

TEST_CASE("DispatchCommand covers service foreground --pipe fix, ESP_RULE_UPDATE_TYPE 1..5, and --json across status/trust/ppl/token/ifeo-tag") {
  CommandEnvironment env = MakeHostMockEnv();

  // 1. `service foreground --service my-svc --pipe custom-pipe --dll C:\mock\esp.dll --no-provision`:
  //    Verify BOTH via CommandEnvironment hook AND via unmocked RunForeground FIRST_PIPE_INSTANCE check!
  {
    std::wstring captured_pipe;
    std::wstring captured_dll;
    bool captured_provision = true;
    int fg_ret = 0;

    CommandEnvironment fg_env = env;
    fg_env.service_foreground = [&](const std::wstring& pipe_name,
                                    const std::wstring& dll_path,
                                    bool provision) {
      captured_pipe = pipe_name;
      captured_dll = dll_path;
      captured_provision = provision;
      return fg_ret;
    };

    Options fg_opt;
    fg_opt.command = "service";
    fg_opt.positional = {"foreground"};
    fg_opt.service_name = "my-service-name-ignored";
    fg_opt.pipe_name = "custom-fg-pipe-name";
    fg_opt.dll_path = "C:\\mock\\espclient.dll";
    fg_opt.no_provision = true;

    CHECK(DispatchCommand(fg_opt, fg_env) == 0);
    CHECK(captured_pipe == L"custom-fg-pipe-name");
    CHECK(captured_pipe != L"my-service-name-ignored");
    CHECK(captured_dll == L"C:\\mock\\espclient.dll");
    CHECK_FALSE(captured_provision);

    fg_ret = static_cast<int>(ERROR_ACCESS_DENIED);
    CHECK(DispatchCommand(fg_opt, fg_env) == 1);

    // Real unmocked RunForeground path: pre-bind PipeServer on `options.pipe_name`
    // (leaving `options.service_name` unbound) -> hits FILE_FLAG_FIRST_PIPE_INSTANCE
    // and exits 1 immediately, proving RunServiceCommand passes `options.pipe_name`!
    const std::string live_pipe =
        "esptool_ut_fg_pipe_" + std::to_string(GetCurrentProcessId());
    const std::wstring live_pipe_w(live_pipe.begin(), live_pipe.end());
    esptool::ipc::PipeServer blocker;
    std::string start_err;
    REQUIRE(blocker.Start(live_pipe_w, start_err));

    Options unmocked_fg;
    unmocked_fg.command = "service";
    unmocked_fg.positional = {"foreground"};
    unmocked_fg.service_name =
        "esptool_ut_fg_unused_svc_" + std::to_string(GetCurrentProcessId());
    unmocked_fg.pipe_name = live_pipe;
    unmocked_fg.no_provision = true;
    CHECK(DispatchCommand(unmocked_fg, env) == 1);
    blocker.Stop();
  }

  // 2. Exercise all 5 ESP_RULE_UPDATE_TYPE values (1..5) + flag 0x1 via CLI DispatchCommand:
  {
    const std::filesystem::path upd_raw_path =
        esptool::test::UniqueTempPath(L"esptool_ut_upd15", L".xml");
    {
      esptool::test::ScopedTempFile upd_xml(
          upd_raw_path,
          "<esptool><rule name=\"u1\" event=\"FoCreate\" action=\"no-notify\"/></esptool>");
      const std::string client_guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      const std::string target_rule = "{AABBCCDD-1111-2222-3333-444455556666}";

      // UpdateType 1 = ADD (default `rules`)
      g_update_rule_flags.clear();
      g_update_rule_entries.clear();
      Options r_add;
      r_add.command = "rules";
      r_add.rules_path = upd_xml.utf8();
      r_add.json = true;
      const auto [add_rc, add_json] = CaptureDispatchStdout(r_add, env);
      CHECK(add_rc == 0);
      REQUIRE(g_update_rule_entries.size() == 1);
      CHECK(g_update_rule_entries[0].operation ==
            esptool::esp::kRuleUpdateTypeAdd);
      CHECK(g_update_rule_flags[0] == esptool::esp::kRuleUpdateFlagsNone);
      CHECK(add_json.starts_with(
          "{\"ok\":true,\"command\":\"rules\",\"hresult\":\"0x00000000\""));

      // UpdateType 2 = ADD_OR_REPLACE + flag 0x1 (`--add-or-replace --replace-all`)
      g_update_rule_flags.clear();
      g_update_rule_entries.clear();
      Options r_rep;
      r_rep.command = "rules";
      r_rep.rules_path = upd_xml.utf8();
      r_rep.guid = client_guid;
      r_rep.add_or_replace = true;
      r_rep.replace_all = true;
      r_rep.json = true;
      const auto [rep_rc, rep_json] = CaptureDispatchStdout(r_rep, env);
      CHECK(rep_rc == 0);
      REQUIRE(g_update_rule_entries.size() == 1);
      CHECK(g_update_rule_entries[0].operation ==
            esptool::esp::kRuleUpdateTypeAddOrReplace);
      CHECK(g_update_rule_flags[0] ==
            esptool::esp::kRuleUpdateFlagRemoveAllExisting);
      CHECK(rep_json.starts_with(
          "{\"ok\":true,\"command\":\"rules\",\"hresult\":\"0x00000000\""));

      // UpdateType 4 = ENABLE (`enable-rule`), 5 = DISABLE (`disable-rule`), 3 = REMOVE (`delete-rule`)
      struct MutSpec {
        const char* cmd;
        std::uint32_t expected_op;
      };
      for (const auto [cmd, exp_op] :
           {MutSpec{"enable-rule", esptool::esp::kRuleUpdateTypeEnable},
            MutSpec{"disable-rule", esptool::esp::kRuleUpdateTypeDisable},
            MutSpec{"delete-rule", esptool::esp::kRuleUpdateTypeRemove}}) {
        g_update_rule_entries.clear();
        Options m_opt;
        m_opt.command = cmd;
        m_opt.guid = client_guid;
        m_opt.rule_id = target_rule;
        m_opt.json = true;
        const auto [m_rc, m_json] = CaptureDispatchStdout(m_opt, env);
        CHECK(m_rc == 0);
        REQUIRE(g_update_rule_entries.size() == 1);
        CHECK(g_update_rule_entries[0].operation == exp_op);
        Guid stored_id{};
        std::memcpy(&stored_id,
                    reinterpret_cast<const std::byte*>(
                        &g_update_rule_entries[0]) +
                        8,
                    sizeof(stored_id));
        CHECK(stored_id.data1 == 0xAABBCCDDu);
        CHECK(m_json.find(std::string("\"command\":\"") + cmd + "\"") !=
              std::string::npos);
      }
    }
    CHECK_FALSE(std::filesystem::exists(upd_raw_path));
  }

  // 3. Verify single-line RFC 8259 `--json` output across status, trust, exports, ppl, token, and ifeo-tag usage:
  {
    for (const char* cmd : {"status", "trust"}) {
      Options opt;
      opt.command = cmd;
      opt.json = true;
      const auto [rc, out] = CaptureDispatchStdout(opt, env);
      CHECK(rc == 0);
      CHECK(out.starts_with(std::string("{\"ok\":true,\"command\":\"") + cmd +
                            "\",\"hresult\":\"0x00000000\",\"data\":{"));
      CHECK(out.find('\n') == out.size() - 1);
    }

    // `exports --json` reports ok:false when 55/120 resolved, and ok:true when 120/120 resolved:
    Options exp_opt;
    exp_opt.command = "exports";
    exp_opt.json = true;
    const auto [exp_partial_rc, exp_partial_out] =
        CaptureDispatchStdout(exp_opt, env);
    CHECK(exp_partial_rc == 0);
    CHECK(exp_partial_out.starts_with(
        "{\"ok\":false,\"command\":\"exports\",\"hresult\":\"0x8007007E\",\"data\":{\"resolved\":55,\"total\":120"));
    CHECK(exp_partial_out.find('\n') == exp_partial_out.size() - 1);

    CommandEnvironment full_exp_env = env;
    full_exp_env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      for (const auto& d : api->Exports()) {
        if (d.is_pe_export && d.address == nullptr) {
          (void)api->BindExport(d.name, reinterpret_cast<FARPROC>(&StubCloseRule));
        }
      }
      return api;
    };
    const auto [exp_full_rc, exp_full_out] =
        CaptureDispatchStdout(exp_opt, full_exp_env);
    CHECK(exp_full_rc == 0);
    CHECK(exp_full_out.starts_with(
        "{\"ok\":true,\"command\":\"exports\",\"hresult\":\"0x00000000\",\"data\":{\"resolved\":120,\"total\":120"));
    CHECK(exp_full_out.find('\n') == exp_full_out.size() - 1);

    Options ppl_opt;
    ppl_opt.command = "ppl";
    ppl_opt.positional = {"status"};
    ppl_opt.json = true;
    const auto [ppl_rc, ppl_out] = CaptureDispatchStdout(ppl_opt, env);
    CHECK(ppl_rc == 0);
    CHECK(ppl_out.starts_with(
        "{\"ok\":true,\"command\":\"ppl\",\"hresult\":\"0x00000000\",\"data\":{"));
    CHECK(ppl_out.find('\n') == ppl_out.size() - 1);

    Options tok_opt;
    tok_opt.command = "token";
    tok_opt.positional = {"status"};
    tok_opt.json = true;
    const auto [tok_rc, tok_out] = CaptureDispatchStdout(tok_opt, env);
    CHECK(tok_rc == 0);
    CHECK(tok_out.starts_with(
        "{\"ok\":true,\"command\":\"token\",\"hresult\":\"0x00000000\",\"data\":{"));
    CHECK(tok_out.find('\n') == tok_out.size() - 1);

    // Bare `ifeo-tag` without `<exe>:<1|2|clear>` fails closed with usage exit 2
    // without touching HKLM IFEO keys on the host:
    Options ifeo_missing;
    ifeo_missing.command = "ifeo-tag";
    CHECK(DispatchCommand(ifeo_missing, env) == 2);
  }
}

TEST_CASE("Command dispatch forwards context updates, collection changes, queue options and volume and desktop references") {
  using namespace esptool::esp;

  static EspContextKeyUpdateRaw g_last_client_ctx{};
  static EspContextKeyUpdateRaw g_last_obj_ctx{};
  static EspCollectionDescriptorRaw g_last_col_desc{};
  static std::uint32_t g_last_col_upd_flags = 0;
  static std::uint32_t g_last_col_upd_count = 0;
  static std::int64_t g_last_col_int0 = 0;
  static Guid g_last_created_queue_guid{};
  static std::uint32_t g_last_max_workers = 0xFFFFFFFFu;
  static int g_arm_count = 0;
  static Guid g_last_vol_ref{};
  static std::wstring g_last_desk_ref;

  CommandEnvironment env = MakeHostMockEnv();
  env.esp_api_factory = [](const std::wstring& p) {
    auto api = MakeBoundApi(p);
    (void)api->BindExport(
        "EspSetClientContextKey",
        reinterpret_cast<FARPROC>(
            +[](void**, const void* raw) -> EspResult {
              std::memcpy(&g_last_client_ctx, raw, sizeof(g_last_client_ctx));
              return kOk;
            }));
    (void)api->BindExport(
        "EspSetEventObjectContextKey",
        reinterpret_cast<FARPROC>(
            +[](const void*, const void* raw) -> EspResult {
              std::memcpy(&g_last_obj_ctx, raw, sizeof(g_last_obj_ctx));
              return kOk;
            }));
    (void)api->BindExport(
        "EspCreateCollection",
        reinterpret_cast<FARPROC>(
            +[](void**, const void* raw, void** out) -> EspResult {
              std::memcpy(&g_last_col_desc, raw, sizeof(g_last_col_desc));
              *out = NextMockPtr();
              return kOk;
            }));
    (void)api->BindExport(
        "EspUpdateCollection",
        reinterpret_cast<FARPROC>(
            +[](void**, std::uint32_t flags, std::uint32_t count,
                const void* raw) -> EspResult {
              g_last_col_upd_flags = flags;
              g_last_col_upd_count = count;
              if (g_last_col_desc.collection_type == kCollectionTypeInteger &&
                  count > 0 && raw != nullptr) {
                const auto* arr =
                    static_cast<const CollectionIntegerUpdateEntry*>(raw);
                g_last_col_int0 = arr[0].value;
              }
              return kOk;
            }));
    (void)api->BindExport(
        "EspCreateEventQueue",
        reinterpret_cast<FARPROC>(
            +[](void**, const void* raw, void** out) -> EspResult {
              const auto* desc = static_cast<const EventQueueDescriptor*>(raw);
              g_last_created_queue_guid = desc->id;
              *out = NextMockPtr();
              return kOk;
            }));
    (void)api->BindExport(
        "EspConnectEventQueueWithCallback",
        reinterpret_cast<FARPROC>(
            +[](void**, std::uint32_t max_w, void*, void*) -> EspResult {
              g_last_max_workers = max_w;
              return kOk;
            }));
    (void)api->BindExport(
        "EspArmEventNotification",
        reinterpret_cast<FARPROC>(+[](void**, void*) -> EspResult {
          ++g_arm_count;
          return kOk;
        }));
    (void)api->BindExport(
        "EspCreateVolumeReference",
        reinterpret_cast<FARPROC>(
            +[](void**, const Guid* vol, void** out) -> EspResult {
              g_last_vol_ref = *vol;
              *out = NextMockPtr();
              return kOk;
            }));
    (void)api->BindExport(
        "EspCreateDesktopReference",
        reinterpret_cast<FARPROC>(
            +[](void**, const wchar_t* name, void** out) -> EspResult {
              g_last_desk_ref = name != nullptr ? name : L"";
              *out = NextMockPtr();
              return kOk;
            }));
    return api;
  };

  // `context` with string, binary, modify+transform, and remove
  {
    g_last_client_ctx = {};
    Options ctx_str;
    ctx_str.command = "context";
    ctx_str.context_key = "5";
    ctx_str.context_value_type = "string";
    ctx_str.context_value = "wesp-tag";
    ctx_str.context_op = "create";
    ctx_str.context_lifetime = "boot-session";
    CHECK(DispatchCommand(ctx_str, env) == 0);
    CHECK(g_last_client_ctx.key_id == 5);
    CHECK(g_last_client_ctx.lifetime == kContextKeyLifetimeBootSession);
    CHECK(g_last_client_ctx.operation == kContextKeyOpCreate);
    CHECK(g_last_client_ctx.value_kind == kContextKeyValueUnicodeString);
    CHECK(g_last_client_ctx.value.unicode_string.byte_length ==
          8 * sizeof(wchar_t));

    g_last_client_ctx = {};
    Options ctx_bin;
    ctx_bin.command = "context";
    ctx_bin.context_key = "6";
    ctx_bin.context_value_type = "binary";
    ctx_bin.context_value = "deadbeef";
    CHECK(DispatchCommand(ctx_bin, env) == 0);
    CHECK(g_last_client_ctx.value_kind == kContextKeyValueBinary);
    CHECK(g_last_client_ctx.value.binary.byte_length == 4u);

    g_last_client_ctx = {};
    Options ctx_mod;
    ctx_mod.command = "context";
    ctx_mod.context_key = "7";
    ctx_mod.context_op = "modify";
    ctx_mod.context_transform = "div";
    ctx_mod.context_value = "3";
    CHECK(DispatchCommand(ctx_mod, env) == 0);
    CHECK(g_last_client_ctx.operation == kContextKeyOpModify);
    CHECK(g_last_client_ctx.numeric_modify_op == kContextKeyModifyDiv);
    CHECK(g_last_client_ctx.value.u64_val == 3ULL);

    // Invalid modify div-by-0 fails closed pre-hop with exit 2
    Options bad_mod = ctx_mod;
    bad_mod.context_value = "0";
    CHECK(DispatchCommand(bad_mod, env) == 2);

    g_last_client_ctx = {};
    Options ctx_del;
    ctx_del.command = "context";
    ctx_del.context_key = "7";
    ctx_del.context_remove = true;
    CHECK(DispatchCommand(ctx_del, env) == 0);
    CHECK(g_last_client_ctx.operation == kContextKeyOpDelete);

    // `refs` with --context-transform forwards EspContextKeyUpdateRaw to object
    g_last_obj_ctx = {};
    Options ref_mod;
    ref_mod.command = "refs";
    ref_mod.kind = "process";
    ref_mod.pid = "self";
    ref_mod.context_key = "9";
    ref_mod.context_op = "modify";
    ref_mod.context_transform = "add";
    ref_mod.context_value = "10";
    CHECK(DispatchCommand(ref_mod, env) == 0);
    CHECK(g_last_obj_ctx.key_id == 9);
    CHECK(g_last_obj_ctx.operation == kContextKeyOpModify);
    CHECK(g_last_obj_ctx.numeric_modify_op == kContextKeyModifyAdd);
    CHECK(g_last_obj_ctx.value.u64_val == 10ULL);
  }

  // `collections` with lifetime, custom GUID, stringFlags, signed INT64 add, replace-all
  {
    g_last_col_desc = {};
    g_last_col_upd_flags = 0;
    g_last_col_upd_count = 0;
    g_last_col_int0 = 0;
    g_collection_enum_stage = 1;  // return 0 entries from mock enum
    Options col;
    col.command = "collections";
    col.collection_type = kCollectionTypeInteger;
    col.collection_type_set = true;
    col.collection_lifetime = kCollectionLifetimeBootSession;
    col.collection_lifetime_set = true;
    col.collection_id = "{AABB1122-3344-5566-7788-99AABBCCDDEE}";
    col.collection_add = {"-42", "99"};
    col.replace_all = true;
    CHECK(DispatchCommand(col, env) == 0);
    CHECK(g_last_col_desc.id.data1 == 0xAABB1122u);
    CHECK(g_last_col_desc.collection_type == kCollectionTypeInteger);
    CHECK(g_last_col_desc.lifetime == kCollectionLifetimeBootSession);
    CHECK(g_last_col_upd_flags == kCollectionUpdateFlagRemoveAllExisting);
    CHECK(g_last_col_upd_count == 2u);
    CHECK(g_last_col_int0 == -42LL);

    // String collection with --no-pattern-match --case-sensitive -> StringFlags == 0x1
    g_last_col_desc = {};
    Options scol;
    scol.command = "collections";
    scol.collection_type = kCollectionTypeString;
    scol.no_pattern_match = true;
    scol.case_sensitive = true;
    scol.collection_add = {"exact.exe"};
    CHECK(DispatchCommand(scol, env) == 0);
    CHECK(g_last_col_desc.string_flags == kCollectionStringFlagCaseSensitive);
  }

  // `--queue-guid`, `--max-workers`, `--queue-buffers` on `connect` & bad GUID rejection
  {
    Options bad_qg;
    bad_qg.command = "connect";
    bad_qg.queue_guid = "not-a-guid";
    CHECK(DispatchCommand(bad_qg, env) == 2);

    g_last_created_queue_guid = {};
    g_last_max_workers = 0xFFFFFFFFu;
    g_arm_count = 0;
    Options conn;
    conn.command = "connect";
    conn.queue_guid = "{55667788-1122-3344-5566-778899AABBCC}";
    conn.max_workers = 2u;
    conn.max_workers_set = true;
    conn.queue_buffers = 4u;
    conn.queue_buffers_set = true;
    CHECK(DispatchCommand(conn, env) == 0);
    CHECK(g_last_created_queue_guid.data1 == 0x55667788u);
    CHECK(g_last_max_workers == 2u);
    CHECK(g_arm_count == 4);
  }

  // Volume and Desktop `refs` CLI dispatch
  {
    g_last_vol_ref = {};
    Options vref;
    vref.command = "refs";
    vref.kind = "volume";
    vref.volume = "{DEADBEEF-1111-2222-3333-444455556666}";
    CHECK(DispatchCommand(vref, env) == 0);
    CHECK(g_last_vol_ref.data1 == 0xDEADBEEFu);

    g_last_desk_ref.clear();
    Options dref;
    dref.command = "refs";
    dref.kind = "desktop";
    dref.object_name = "WinSta0\\Default";
    CHECK(DispatchCommand(dref, env) == 0);
    CHECK(g_last_desk_ref == L"WinSta0\\Default");
  }
}

TEST_CASE("Foreground service honors duration and validates memory and recovery thresholds") {
  CommandEnvironment env = MakeHostMockEnv();

  // `service foreground --duration 150` forwards duration_ms = 150,
  // and omitted --duration forwards duration_ms = 0 (infinite).
  {
    DWORD seen_duration = 0xFFFFFFFFu;
    std::wstring seen_pipe;
    env.service_foreground_timed = [&](const std::wstring& pipe,
                                       const std::wstring&, bool,
                                       DWORD duration_ms) -> int {
      seen_pipe = pipe;
      seen_duration = duration_ms;
      return 0;
    };

    Options fg_inf;
    fg_inf.command = "service";
    fg_inf.positional = {"foreground"};
    fg_inf.pipe_name = "ut_fg_pipe";
    CHECK(DispatchCommand(fg_inf, env) == 0);
    CHECK(seen_pipe == L"ut_fg_pipe");
    CHECK(seen_duration == 0u);

    Options fg_timed = fg_inf;
    fg_timed.duration_ms = 150u;
    fg_timed.duration_set = true;
    CHECK(DispatchCommand(fg_timed, env) == 0);
    CHECK(seen_duration == 150u);
  }

  // `--state-callback` enforces wesp.sys Opcode 6 bounds:
  // both memory and recovery thresholds in 1..99 and recovery < memory.
  {
    const std::filesystem::path rule_path =
        esptool::test::UniqueTempPath(L"esptool_sc_valid", L".xml");
    esptool::test::ScopedTempFile rule_xml(
        rule_path,
        "<esptool><rule name=\"sc\" event=\"ProcessCreate\" action=\"notify\"/></esptool>");

    for (const char* bad_spec :
         {"0:0", "100:50", "50:0", "1", "50:50", "50:80", "abc"}) {
      Options opt;
      opt.command = "rules";
      opt.rules_path = rule_xml.utf8();
      opt.state_callback = bad_spec;
      CHECK(DispatchCommand(opt, env) == 2);
    }

    for (const char* good_spec : {"80:40", "60", "2"}) {
      Options opt;
      opt.command = "rules";
      opt.rules_path = rule_xml.utf8();
      opt.state_callback = good_spec;
      CHECK(DispatchCommand(opt, env) == 0);
    }
  }
}

TEST_CASE("CLI and IPC preserve JSON errors, queue reuse, reference queries and client alignment") {
  using namespace esptool::esp;

  // 1. --json on usage errors, unknown command,
  //    inapplicable flags, bad --dll, and TCB denial emits valid JSON on stdout.
  {
    CommandEnvironment env = MakeHostMockEnv();

    Options unk;
    unk.command = "not-a-command";
    unk.json = true;
    const auto [unk_rc, unk_out] = CaptureDispatchStdout(unk, env);
    CHECK(unk_rc == 2);
    CHECK(unk_out.starts_with("{\"ok\":false,\"command\":\"not-a-command\""));

    Options bad_ref;
    bad_ref.command = "refs";
    bad_ref.kind = "section";
    bad_ref.json = true;
    const auto [br_rc, br_out] = CaptureDispatchStdout(bad_ref, env);
    CHECK(br_rc == 2);
    CHECK(br_out.starts_with("{\"ok\":false,\"command\":\"refs\""));

    Options bad_vol;
    bad_vol.command = "refs";
    bad_vol.kind = "volume";
    bad_vol.path = "C:";
    bad_vol.json = true;
    CHECK(DispatchCommand(bad_vol, env) == 2);

    Options bad_er;
    bad_er.command = "enum-rules";
    bad_er.descriptor = true;
    bad_er.json = true;
    CHECK(DispatchCommand(bad_er, env) == 2);

    Options bad_ctx;
    bad_ctx.command = "context";
    bad_ctx.from_notify = true;
    bad_ctx.json = true;
    CHECK(DispatchCommand(bad_ctx, env) == 2);

    Options bad_col;
    bad_col.command = "collections";
    bad_col.open_collection = true;
    bad_col.collection_add = {"x"};
    bad_col.json = true;
    CHECK(DispatchCommand(bad_col, env) == 2);

    // ipc call-one <nonexistent> exits 2 pre-pipe with JSON envelope.
    Options bad_ipc_call;
    bad_ipc_call.command = "ipc";
    bad_ipc_call.positional = {"call-one", "EspDoesNotExist123"};
    bad_ipc_call.json = true;
    const auto [ic_rc, ic_out] = CaptureDispatchStdout(bad_ipc_call, env);
    CHECK(ic_rc == 2);
    CHECK(ic_out.starts_with("{\"ok\":false,\"command\":\"ipc\""));

    // status --json includes "valid_dword" inside ifeo_wesp object.
    Options st;
    st.command = "status";
    st.json = true;
    const auto [st_rc, st_out] = CaptureDispatchStdout(st, env);
    CHECK(st_rc == 0);
    CHECK(st_out.find("\"valid_dword\"") != std::string::npos);
  }

  // 2. RunIpc --json wraps a non-JSON payload that happens to begin with '{'
  //    and end with '}' (e.g. two GUIDs) into a valid JSON envelope.
  {
    const std::string pipe_short =
        "esptool_json_response_ipc_" + std::to_string(GetCurrentProcessId());
    const std::wstring pipe_wide(pipe_short.begin(), pipe_short.end());
    esptool::ipc::PipeServer server;
    server.SetTimeouts(5000, 5000);
    std::string start_err;
    REQUIRE(server.Start(pipe_wide, start_err));

    std::thread srv_thread([&]() {
      std::string serve_err;
      (void)server.ServeOne(
          [](const esptool::ipc::Request&, esptool::ipc::Response& resp) {
            resp.status = static_cast<std::int32_t>(esptool::esp::kFail);
            resp.payload = "{11111111-2222-3333-4444-555555555555} -> "
                           "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
          },
          serve_err);
    });
    struct Guard {
      esptool::ipc::PipeServer& srv;
      std::thread& th;
      ~Guard() {
        srv.Stop();
        if (th.joinable()) {
          th.join();
        }
      }
    } guard{server, srv_thread};

    CommandEnvironment env = MakeHostMockEnv();
    Options ipc_opt;
    ipc_opt.command = "ipc";
    ipc_opt.pipe_name = pipe_short;
    ipc_opt.positional = {"status"};
    ipc_opt.json = true;
    const auto [rc, out] = CaptureDispatchStdout(ipc_opt, env);
    CHECK(rc == 1);
    CHECK(out.starts_with(
        "{\"ok\":false,\"command\":\"status\",\"hresult\":\"0x80004005\",\"data\":{\"error\":"));
  }

  // 3. Check queue reuse, client reattachment, reference queries and removal scope.
  {
    static int g_reg_calls = 0;
    static int g_conn_calls = 0;
    static int g_open_q_calls = 0;
    static int g_create_q_calls = 0;
    static int g_clear_q_calls = 0;
    static int g_file_ref_calls = 0;
    static int g_obj_ctx_calls = 0;
    static std::wstring g_last_reg_path;
    static EspResult g_open_q_result = kOk;

    g_reg_calls = 0;
    g_conn_calls = 0;
    g_open_q_calls = 0;
    g_create_q_calls = 0;
    g_clear_q_calls = 0;
    g_file_ref_calls = 0;
    g_obj_ctx_calls = 0;
    g_last_reg_path.clear();
    g_open_q_result = kOk;

    CommandEnvironment env = MakeHostMockEnv();
    env.esp_api_factory = [](const std::wstring& p) {
      auto api = MakeBoundApi(p);
      (void)api->BindExport(
          "EspRegisterClient",
          reinterpret_cast<FARPROC>(+[](ClientRegisterDescriptor*) -> EspResult {
            ++g_reg_calls;
            return kOk;
          }));
      (void)api->BindExport(
          "EspConnectClient",
          reinterpret_cast<FARPROC>(+[](Guid*, void** out) -> EspResult {
            ++g_conn_calls;
            *out = NextMockPtr();
            return kOk;
          }));
      (void)api->BindExport(
          "EspOpenEventQueue",
          reinterpret_cast<FARPROC>(+[](void**, Guid*, void** out) -> EspResult {
            ++g_open_q_calls;
            if (g_open_q_result != kOk) {
              return g_open_q_result;
            }
            *out = NextMockPtr();
            return kOk;
          }));
      (void)api->BindExport(
          "EspCreateEventQueue",
          reinterpret_cast<FARPROC>(
              +[](void**, void*, void** out) -> EspResult {
                ++g_create_q_calls;
                *out = NextMockPtr();
                return kOk;
              }));
      (void)api->BindExport(
          "EspClearEventQueue",
          reinterpret_cast<FARPROC>(+[](void**) -> EspResult {
            ++g_clear_q_calls;
            return kOk;
          }));
      (void)api->BindExport(
          "EspCreateFileReferenceByPath",
          reinterpret_cast<FARPROC>(
              +[](void**, const PathDescriptorRaw*, void** out) -> EspResult {
                ++g_file_ref_calls;
                *out = NextMockPtr();
                return kOk;
              }));
      (void)api->BindExport(
          "EspCreateRegistryKeyReference",
          reinterpret_cast<FARPROC>(
              +[](void**, const PathDescriptorRaw* desc,
                  void** out) -> EspResult {
                if (desc != nullptr && desc->buffer != nullptr) {
                  g_last_reg_path.assign(
                      desc->buffer,
                      static_cast<std::size_t>(desc->byte_length /
                                               sizeof(wchar_t)));
                } else {
                  g_last_reg_path.clear();
                }
                *out = NextMockPtr();
                return kOk;
              }));
      (void)api->BindExport(
          "EspSetEventObjectContextKey",
          reinterpret_cast<FARPROC>(+[](const void*, const void*) -> EspResult {
            ++g_obj_ctx_calls;
            return kOk;
          }));
      (void)api->BindExport(
          "EspIsFilePropertySupported",
          reinterpret_cast<FARPROC>(
              +[](void**, unsigned, std::uint32_t* out) -> EspResult {
                *out = 1u;
                return kOk;
              }));
      (void)api->BindExport(
          "EspIsProcessPropertySupported",
          reinterpret_cast<FARPROC>(
              +[](void**, unsigned, std::uint32_t* out) -> EspResult {
                *out = 1u;
                return kOk;
              }));
      (void)api->BindExport(
          "EspQueryClientProperties",
          reinterpret_cast<FARPROC>(
              +[](void**, int count, const unsigned* ids,
                  void** out) -> EspResult {
                auto* arr = static_cast<esptool::esp::EspPropertyRaw*>(
                    std::calloc(static_cast<std::size_t>(count),
                                sizeof(esptool::esp::EspPropertyRaw)));
                for (int i = 0; i < count; ++i) {
                  arr[i].property_id = ids[i];
                  arr[i].type = 5;
                  arr[i].raw_value = 7u;
                }
                *out = arr;
                return kOk;
              }));
      (void)api->BindExport(
          "EspEnumerateRegisteredClients",
          reinterpret_cast<FARPROC>(+[](int* count, void** list) -> EspResult {
            *count = 2;
            auto* arr = static_cast<Guid*>(std::calloc(2, sizeof(Guid)));
            arr[0].data1 = 0x11111111u;
            arr[1].data1 = 0x22222222u;
            *list = arr;
            return kOk;
          }));
      (void)api->BindExport(
          "EspQueryClientDescriptor",
          reinterpret_cast<FARPROC>(+[](Guid* g, void** out) -> EspResult {
            if (g == nullptr || g->data1 == 0x11111111u) {
              return esptool::esp::kAccessDenied;
            }
            auto* raw = static_cast<std::byte*>(
                std::calloc(1, sizeof(ClientRegisterDescriptor) + 64));
            auto* desc = reinterpret_cast<ClientRegisterDescriptor*>(raw);
            desc->id = *g;
            auto* nbuf = reinterpret_cast<wchar_t*>(
                raw + sizeof(ClientRegisterDescriptor));
            std::memcpy(nbuf, L"aligned-second", 15 * sizeof(wchar_t));
            desc->name = nbuf;
            *out = raw;
            return kOk;
          }));
      return api;
    };

    // monitor --guid <cid> --queue-guid <qid> tries OpenQueue first.
    {
      const std::filesystem::path rp =
          esptool::test::UniqueTempPath(L"esptool_queue_reuse", L".xml");
      esptool::test::ScopedTempFile rf(
          rp,
          "<esptool><rule name=\"m\" event=\"ProcessCreate\" action=\"notify\"/></esptool>");
      Options m;
      m.command = "monitor";
      m.rules_path = rf.utf8();
      m.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      m.queue_guid = "{AABBCCDD-0000-0000-0000-000000000001}";
      m.duration_ms = 10;
      m.duration_set = true;
      m.allow_zero = true;
      m.json = true;
      CHECK(DispatchCommand(m, env) == 0);
      CHECK(g_open_q_calls == 1);
      CHECK(g_create_q_calls == 0);

      // Fallback to CreateQueue when OpenQueue returns ERROR_NOT_FOUND (0x80070490).
      g_open_q_calls = 0;
      g_create_q_calls = 0;
      g_open_q_result = kNotFound;
      CHECK(DispatchCommand(m, env) == 0);
      CHECK(g_open_q_calls == 1);
      CHECK(g_create_q_calls == 1);
      g_open_q_result = kOk;
    }

    // query --kind file --supported all succeeds without --path!
    {
      g_file_ref_calls = 0;
      Options q;
      q.command = "query";
      q.kind = "file";
      q.supported = "all";
      q.json = true;
      CHECK(DispatchCommand(q, env) == 0);
      CHECK(g_file_ref_calls == 0);
    }

    // query --kind client --guid <cid> reattaches via ConnectClient (no RegisterClient).
    {
      g_reg_calls = 0;
      g_conn_calls = 0;
      Options q;
      q.command = "query";
      q.kind = "client";
      q.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      q.properties = "context:1";
      q.json = true;
      CHECK(DispatchCommand(q, env) == 0);
      CHECK(g_reg_calls == 0);
      CHECK(g_conn_calls == 1);
    }

    // refs registry-key --path "$reg:HKLM\\Software" expands $reg: prefix.
    {
      g_last_reg_path.clear();
      Options r;
      r.command = "refs";
      r.kind = "registry-key";
      r.path = "$reg:HKLM\\Software";
      r.json = true;
      CHECK(DispatchCommand(r, env) == 0);
      CHECK(g_last_reg_path == L"\\Registry\\Machine\\Software");
    }

    // refs --supported emits "supported":[...], and
    // --context-key + --context-value without --context-set invokes EspSetEventObjectContextKey.
    {
      g_obj_ctx_calls = 0;
      Options r;
      r.command = "refs";
      r.kind = "process";
      r.pid = "self";
      r.supported = "6";
      r.context_key = "5";
      r.context_value = "42";
      r.json = true;
      const auto [rc, out] = CaptureDispatchStdout(r, env);
      CHECK(rc == 0);
      CHECK(out.find("\"supported\":[") != std::string::npos);
      CHECK(g_obj_ctx_calls == 1);
    }

    // remove-rules --clear-queue invokes EspClearEventQueue (lifetimes 1..3).
    {
      g_clear_q_calls = 0;
      Options rr;
      rr.command = "remove-rules";
      rr.guid = "{11223344-5566-7788-99AA-BBCCDDEEFF00}";
      rr.clear_queue = true;
      rr.json = true;
      CHECK(DispatchCommand(rr, env) == 0);
      CHECK(g_clear_q_calls >= 1);
    }

    // clients --descriptor --json keeps 1:1 alignment when client[0] descriptor fails.
    {
      Options cl;
      cl.command = "clients";
      cl.descriptor = true;
      cl.json = true;
      const auto [rc, out] = CaptureDispatchStdout(cl, env);
      CHECK(rc == 1);
      const std::size_t pos1 = out.find("11111111");
      const std::size_t pos2 = out.find("22222222");
      const std::size_t pos_name = out.find("aligned-second");
      REQUIRE(pos1 != std::string::npos);
      REQUIRE(pos2 != std::string::npos);
      REQUIRE(pos_name != std::string::npos);
      CHECK(pos_name > pos2);
    }
  }
}

TEST_CASE("Explicit selections never broaden into unrequested updates") {
  auto env = MakeHostMockEnv();
  auto invoke = [&](std::initializer_list<std::wstring_view> args) {
    esptool::test::WideArgv argv(args);
    Options parsed;
    std::string error;
    if (!esptool::cli::ParseOptions(argv.argc(), argv.argv(), parsed, error)) {
      return esptool::cli::kExitInvalidArgs;
    }
    return DispatchCommand(parsed, env);
  };
  constexpr auto id = L"{11223344-5566-7788-99AA-BBCCDDEEFF00}";
  g_context_writes = 0;
  g_bulk_removals = 0;
  CHECK(invoke({L"remove-rules", L"--guid", id, L"--rule-id="}) == 2);
  CHECK(invoke({L"remove-rules", L"--guid", id, L"--remove-rule", L" "}) == 2);
  CHECK(invoke({L"ipc", L"remove-rules", L"--guid", id, L"--rule-id="}) == 2);
  CHECK(invoke({L"remove-rules", L"--guid", id, L"--enable-rule", id}) == 2);
  CHECK(invoke({L"unregister", L"--all", L"--guid", id}) == 2);
  CHECK(invoke({L"remove-rules", L"--guid", id, L"--rule-id", id, L"--all-client"}) == 2);
  CHECK(invoke({L"ipc", L"remove-rules", L"--guid", id, L"--rule-id", id, L"--clear-queue"}) == 2);
  esptool::test::ScopedTempFile no_queue(
      esptool::test::UniqueTempPath(L"esptool_noqueue", L".xml"),
      "<esptool><rule name=\"noq\" event=\"FoCreate\" action=\"no-notify\"/></esptool>");
  for (auto verb : {"rules", "plan", "monitor", "persist-rules"}) {
    Options request;
    request.command = verb;
    request.rules_path = no_queue.utf8();
    request.clear_queue = request.command != "monitor";
    request.fresh = true;
    CHECK(DispatchCommand(request, env) == 2);
  }
  CHECK(invoke({L"monitor", L"--rules", L"x.xml", L"--expect-zero", L"--max", L"0"}) == 2);
  CHECK(g_bulk_removals == 0);
  CHECK(invoke({L"query", L"--kind", L"client", L"--from-notify", L"--rules", L"x.xml", L"--context-enum"}) == 2);
  Options failed_probe;
  failed_probe.command = "refs";
  failed_probe.kind = "process";
  failed_probe.pid = "self";
  failed_probe.supported = "9999";
  failed_probe.json = true;
  const auto [code, json] = CaptureDispatchStdout(failed_probe, env);
  CHECK(code == 1);
  CHECK(json.find("\"supported\":null") != std::string::npos);
  CHECK(json.find("\"keys\":[") != std::string::npos);
  CHECK(json.find("\"context_keys\":[") != std::string::npos);
  CHECK(invoke({L"context", L"--guid", id, L"--context-enum", L"--context-key", L"7"}) == 2);
  CHECK(invoke({L"context", L"--context-enum"}) == 0);
  CHECK(g_context_writes == 0);
  CHECK(invoke({L"query", L"--kind", L"process", L"--pid", L"self", L"--supported", L"pid"}) == 0);
  CHECK(invoke({L"query", L"--kind", L"process", L"--pid", L"self", L"--supported", L"6"}) == 0);
  CHECK(invoke({L"query", L"--kind", L"process", L"--supported", L"0"}) == 2);
  CHECK(invoke({L"query", L"--kind", L"process", L"--supported", L"context:7"}) == 2);
}

TEST_CASE("Offline commands never probe trust, launch workers or load a DLL") {
  auto env = MakeHostMockEnv();
  int calls = 0;
  env.provisioning_probe = [&]() { ++calls; return ProvisioningContext{}; };
  env.esp_api_factory = [&](const std::wstring&) {
    ++calls;
    return std::unique_ptr<EspApi>{};
  };
  for (const char* command : {"validate", "plan"}) {
    Options check;
    check.command = command;
    check.json = true;
    check.fresh = true;
    check.force_hop = true;
    check.rules_path = (esptool::test::RulesDirPath() / "monitor_process_create.xml").string();
    CHECK(DispatchCommand(check, env) == 0);
    check.rules_path.clear();
    CHECK(DispatchCommand(check, env) == 2);
  }
  CHECK(calls == 0);
}

TEST_CASE("Direct and IPC preflight reject ambiguous scope before client operations") {
  const auto env = MakeQueueFailureEnv();
  constexpr auto client = L"{11223344-5566-7788-99AA-BBCCDDEEFF00}";
  constexpr auto rule = L"{22334455-6677-8899-AABB-CCDDEEFF0011}";
  constexpr auto zero = L"{00000000-0000-0000-0000-000000000000}";
  esptool::test::ScopedTempFile xml(
      esptool::test::UniqueTempPath(L"esp_notify", L".xml"),
      R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)");
  esptool::test::ScopedTempFile silent(
      esptool::test::UniqueTempPath(L"esp_silent", L".xml"),
      R"(<esptool><rule event="ProcessCreate" action="no-notify"/></esptool>)");
  const std::wstring too_long(257, L'1');
  for (bool ipc : {false, true}) {
    CAPTURE(ipc);
    const auto reject = [&](DispatchArgs args) {
      std::string command;
      for (auto token : args) command += esptool::text::ToUtf8(token) + " ";
      CAPTURE(command);
      CHECK(DispatchWithMocks(env, ipc, args) == 2);
      CHECK(g_dispatch_calls.enumerations == 0);
      CHECK(g_dispatch_calls.unregistrations == 0);
      CHECK(g_dispatch_calls.registrations == 0);
      CHECK(g_dispatch_calls.connections == 0);
      CHECK(g_dispatch_calls.queues == 0);
      CHECK(g_bulk_removals == 0);
      CHECK(g_update_rule_entries.empty());
      CHECK(g_context_writes == 0);
    };
    reject({L"remove-rules", L"--guid", client, rule});
    for (const auto* option : {L"--client-name", L"--rules", L"--properties", L"--altitude"}) {
      for (const auto* selector : {L"--rule-id=", L"--remove-rule="}) {
        reject({L"remove-rules", L"--guid", client, option, std::wstring(selector) + rule});
      }
      reject({L"remove-rules", L"--guid", client, option, L"--lifetime=1"});
    }
    reject({L"remove-rules", L"--guid", client, L"--", L"--rule-id", rule});
    reject({L"remove-rules", L"--guid", client, L"--rule-id", rule, L"extra"});
    reject({L"enable-rule", L"--guid", client, L"--rule-id", rule, L"extra"});
    reject({L"delete-rule", L"--guid", client, L"--rule-id", zero});
    reject({L"open-queue", zero});
    reject({L"open-queue", L"--queue-guid", zero});
    reject({L"open-queue", client, rule});
    reject({L"open-queue", client, L"--queue-guid", rule});
    for (const auto* verb : {L"monitor", L"persist-rules"}) {
      reject({verb, L"--rules", xml.c_str(), L"--rule-id", rule, L"--fresh"});
      reject({verb, L"--rules", xml.c_str(), L"--remove-rule", rule, L"--fresh"});
    }
    for (const auto& ids : {std::wstring(L",") + rule, std::wstring(rule) + L",",
                            std::wstring(rule) + L",," + rule,
                            std::wstring(rule) + L",  ," + rule}) {
      reject({L"remove-rules", L"--guid", client, L"--rule-id", ids});
      reject({L"rules", L"--guid", client, L"--remove-rule", ids});
    }
    reject({L"query", L"--kind", L"client", L"--properties", L"1",
            L"--context-set", L"--context-key", L"7"});
    reject({L"query", L"--kind", L"event", L"--supported", L"1",
            L"--context-set", L"--context-key", L"7"});
    reject({L"query", L"--kind", L"client", L"--duplicate"});
    reject({L"query", L"--kind", L"event", L"--supported", L"1", L"--duplicate"});
    reject({L"query", L"--kind", L"process", L"--pid", L"self",
            L"--supported", L"pid,,6"});
    for (const auto* command : {L"query", L"refs"}) {
      reject({command, L"--from-notify", L"--rules", xml.c_str(), L"--kind",
              L"unknown-family", L"--fresh"});
      for (const auto* value : {L",", L",pid", L"pid, ", L"pid,,6", L"0"}) {
        reject({command, L"--from-notify", L"--rules", xml.c_str(), L"--kind",
                L"process", L"--properties", value, L"--fresh"});
      }
    }
    reject({L"rules", L"--rules", xml.c_str(), L"--guid", zero, L"--fresh"});
    reject({L"rules", L"--rules", xml.c_str(), L"--queue-guid", zero, L"--fresh"});
    reject({L"rules", L"--rules", xml.c_str(), L"--altitude", too_long, L"--fresh"});
    reject({L"rules", L"--rules", xml.c_str(), L"--client-name", too_long, L"--fresh"});
    reject({L"rules", L"--rules", xml.c_str(), L"--client-name", L"", L"--fresh"});
    reject({L"rules", L"--rules", silent.c_str(), L"--max-workers", L"1", L"--fresh"});
  }

  // The same dispatcher must still distinguish targeted and bulk removal.
  REQUIRE(DispatchWithMocks(env, false,
      {L"remove-rules", L"--guid", client, L"--rule-id", rule}) == 0);
  CHECK(g_bulk_removals == 0);
  REQUIRE(g_update_rule_entries.size() == 1);
  CHECK(g_update_rule_entries.front().operation == esptool::esp::kRuleUpdateTypeRemove);
  CHECK(g_update_rule_entries.front().rule_id.data1 == 0x22334455u);
  CHECK(DispatchWithMocks(env, false, {L"remove-rules", L"--guid", client}) == 0);
  CHECK(g_bulk_removals == 1);
  CHECK(g_update_rule_entries.empty());
  CHECK(DispatchWithMocks(env, false,
      {L"context", L"--context-set", L"--context-key", L"7"}) == 0);
  CHECK(g_context_writes == 1);
}

TEST_CASE("Client preflight uses effective UTF-16 names and altitudes for XML and CLI") {
  const auto env = MakeQueueFailureEnv();
  esptool::test::ScopedTempFile xml(
      esptool::test::UniqueTempPath(L"esp_client", L".xml"),
      R"(<esptool><rule event="ProcessCreate" action="no-notify"/></esptool>)");
  esptool::test::ScopedTempFile bad_guid(
      esptool::test::UniqueTempPath(L"esp_zero_client", L".xml"),
      R"(<esptool><client guid="{00000000-0000-0000-0000-000000000000}"/>)"
      R"(<rule event="ProcessCreate" action="no-notify"/></esptool>)");
  esptool::test::ScopedTempFile long_xml(
      esptool::test::UniqueTempPath(L"esp_long_client", L".xml"),
      "<esptool><client name=\"" + std::string(257, 'x') +
          "\"/><rule event=\"ProcessCreate\" action=\"no-notify\"/></esptool>");
  const auto boundary = std::wstring(254, L'x') + L"\U0001F600";
  const std::wstring altitude(256, L'1');
  for (const auto* command : {L"validate", L"plan", L"rules"}) {
    const auto invoke = [&](DispatchArgs args) { return DispatchWithMocks(env, false, args); };
    CHECK(invoke({command, L"--rules", bad_guid.c_str(), L"--fresh"}) == 2);
    CHECK(g_dispatch_calls.enumerations == 0);
    CHECK(invoke({command, L"--rules", long_xml.c_str(), L"--fresh"}) == 2);
    CHECK(g_dispatch_calls.enumerations == 0);
    CHECK(invoke({command, L"--rules", xml.c_str(), L"--client-name", boundary + L"x"}) == 2);
    CHECK(invoke({command, L"--rules", xml.c_str(), L"--client-name", L""}) == 2);
    CHECK(invoke({command, L"--rules", xml.c_str(), L"--altitude", altitude + L"1"}) == 2);
    CHECK(invoke({command, L"--rules", xml.c_str(), L"--max-workers", L"1"}) == 2);
    CHECK(invoke({command, L"--rules", xml.c_str(), L"--guid",
                  L"00000000-0000-0000-0000-000000000000"}) == 2);
    CHECK(invoke({command, L"--rules", long_xml.c_str(), L"--client-name", boundary,
                  L"--altitude", altitude}) == 0);
  }
}

TEST_CASE("A failed queue releases only an owned registration with no persisted commit") {
  auto env = MakeQueueFailureEnv();
  esptool::test::ScopedTempFile xml(
      esptool::test::UniqueTempPath(L"esp_queue_failure", L".xml"),
      R"(<esptool><rule event="ProcessCreate" action="notify"/></esptool>)");
  for (const auto* command : {L"rules", L"persist-rules"}) {
    CHECK(DispatchWithMocks(env, false, {command, L"--rules", xml.c_str()}) == 1);
    CHECK(g_dispatch_calls.registrations == 1);
    CHECK(g_dispatch_calls.connections == 1);
    CHECK(g_dispatch_calls.queues == 1);
    CHECK(g_dispatch_calls.unregistrations == 1);
    CHECK(g_bulk_removals == 0);
    CHECK(g_update_rule_entries.empty());
    CHECK(DispatchWithMocks(env, false, {command, L"--rules", xml.c_str(), L"--guid",
          L"{11223344-5566-7788-99AA-BBCCDDEEFF00}"}) == 1);
    CHECK(g_dispatch_calls.registrations == 0);
    CHECK(g_dispatch_calls.connections == 1);
    CHECK(g_dispatch_calls.queues == 1);
    CHECK(g_dispatch_calls.unregistrations == 0);
    CHECK(g_bulk_removals == 0);
    CHECK(g_update_rule_entries.empty());
  }

  // Reject the second rule. Only persist-rules promotes the first commit.
  env.esp_api_factory = [](const std::wstring& path) {
    auto api = MakeBoundApi(path);
    REQUIRE(api->BindExport("EspGetRuleId", reinterpret_cast<FARPROC>(
        +[](void** handle, Guid* id) -> EspResult {
          id->data1 = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(handle));
          return kOk;
        })));
    REQUIRE(api->BindExport("EspUpdateRules", reinterpret_cast<FARPROC>(
        +[](void** owner, std::uint32_t flags, std::uint32_t count,
            const void* raw) -> EspResult {
          (void)StubUpdateRules(owner, flags, count, raw);
          return g_update_rule_entries.size() == 1 ? kOk : esptool::esp::kAccessDenied;
        })));
    return api;
  };
  esptool::test::ScopedTempFile mixed(
      esptool::test::UniqueTempPath(L"esp_partial", L".xml"),
      R"(<esptool><rule name="first" event="ProcessCreate" action="no-notify"/>)"
      R"(<rule name="second" event="FoCreate" lifetime="persisted" action="no-notify"/></esptool>)");
  CHECK(DispatchWithMocks(env, false, {L"rules", L"--rules", mixed.c_str()}) == 1);
  CHECK(g_update_rule_entries.size() == 2);
  CHECK(g_dispatch_calls.unregistrations == 1);
  CHECK(DispatchWithMocks(env, false, {L"persist-rules", L"--rules", mixed.c_str()}) == 1);
  CHECK(g_update_rule_entries.size() == 2);
  CHECK(g_dispatch_calls.unregistrations == 0);
}
