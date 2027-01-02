#include <doctest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <vector>

#include "cli/Options.h"
#include "esp/EspApi.h"
#include "esp/EspCatalog.h"
#include "esp/EspEventIds.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspSession.h"
#include "ipc/PipeChannel.h"
#include "model/RuleParser.h"
#include "ppl/ProtectedService.h"

using namespace esptool::esp;
using esptool::model::ParseRuleText;

namespace {

[[nodiscard]] std::uint32_t U32At(const void* base, std::size_t off) noexcept {
  std::uint32_t v = 0;
  std::memcpy(&v, static_cast<const std::byte*>(base) + off, sizeof(v));
  return v;
}

[[nodiscard]] void* PtrAt(const void* base, std::size_t off) noexcept {
  void* p = nullptr;
  std::memcpy(&p, static_cast<const std::byte*>(base) + off, sizeof(p));
  return p;
}

struct RuleAbiMock {
  int seed = 0x9000;
  std::uint32_t last_queue_lifetime = 0;
  std::vector<RuleDescriptor> created_rules;
  std::vector<EspAccessMaskModificationListRaw> captured_mod_lists;
  std::vector<EspAccessMaskModificationRaw> captured_mod_first_items;
  std::vector<std::uint32_t> captured_fs_mods;
  std::vector<RuleUpdateEntry> submitted_entries;
  std::vector<unsigned> submitted_flags;

  void* Next() noexcept {
    return reinterpret_cast<void*>(static_cast<std::uintptr_t>(++seed));
  }
};

RuleAbiMock* g_rmock = nullptr;

EspResult __fastcall MockRReg(ClientRegisterDescriptor*) { return kOk; }
EspResult __fastcall MockRConn(Guid*, void** out) {
  *out = g_rmock->Next();
  return kOk;
}
EspResult __fastcall MockRClose(void**) { return kOk; }
EspResult __fastcall MockRUnreg(Guid*) { return kOk; }
EspResult __fastcall MockRQueue(void**, void* raw_desc, void** out) {
  const auto* desc = static_cast<const EventQueueDescriptor*>(raw_desc);
  g_rmock->last_queue_lifetime = desc->lifetime;
  *out = reinterpret_cast<void*>(0xBEEF0001ull);
  return kOk;
}
EspResult __fastcall MockRTypedFilter(int, int, const void*, void** out) {
  *out = g_rmock->Next();
  return kOk;
}
EspResult __fastcall MockRUntypedFilter(int, const void*, void** out) {
  *out = g_rmock->Next();
  return kOk;
}
EspResult __fastcall MockRCreateRule(RuleDescriptor* desc, void** out) {
  if (desc == nullptr || out == nullptr) {
    return kInvalidArg;
  }
  // Assert esptool's fail-closed guardrail: esptool must never submit a
  // non-zero EventModify.Type on Action == 5 (BLOCK) (espclient.dll itself
  // validates EventModify only against (EventType, EventModify.Type) and would
  // accept BLOCK + EventModify.Type = 3 on FoCreate 2000, where wesp.sys
  // FLT_PREOP_COMPLETE supersedes the DesiredAccess rewrite).
  if (desc->action_selector == kActionBlock && desc->event_modify_count != 0) {
    return kInvalidArg;
  }
  g_rmock->created_rules.push_back(*desc);
  if (desc->event_modify_count >= 1 && desc->event_modify_count <= 3) {
    const auto* list = static_cast<const EspAccessMaskModificationListRaw*>(
        desc->event_modify_ptr);
    REQUIRE(list != nullptr);
    g_rmock->captured_mod_lists.push_back(*list);
    if (list->count > 0 && list->items != nullptr) {
      g_rmock->captured_mod_first_items.push_back(list->items[0]);
    }
  } else if (desc->event_modify_count == 4) {
    const auto* fs =
        static_cast<const EspFsQueryOpenModifyRaw*>(desc->event_modify_ptr);
    REQUIRE(fs != nullptr);
    g_rmock->captured_fs_mods.push_back(fs->should_veto_binding);
  }
  *out = g_rmock->Next();
  return kOk;
}
EspResult __fastcall MockRUpdateRules(void**, unsigned flags, unsigned count,
                                      const RuleUpdateEntry* entries) {
  g_rmock->submitted_flags.push_back(flags);
  for (unsigned i = 0; i < count; ++i) {
    g_rmock->submitted_entries.push_back(entries[i]);
  }
  return kOk;
}

void BindRuleAbiMock(EspApi& api) {
  (void)api.BindExport("EspRegisterClient", reinterpret_cast<FARPROC>(&MockRReg));
  (void)api.BindExport("EspConnectClient",
                       reinterpret_cast<FARPROC>(&MockRConn));
  (void)api.BindExport("EspDisconnectClient",
                       reinterpret_cast<FARPROC>(&MockRClose));
  (void)api.BindExport("EspUnregisterClient",
                       reinterpret_cast<FARPROC>(&MockRUnreg));
  (void)api.BindExport("EspCreateEventQueue",
                       reinterpret_cast<FARPROC>(&MockRQueue));
  (void)api.BindExport("EspCloseEventQueue",
                       reinterpret_cast<FARPROC>(&MockRClose));
  (void)api.BindExport("EspCreateFilter",
                       reinterpret_cast<FARPROC>(&MockRUntypedFilter));
  for (std::size_t i = 1; i < kTypedFilterExports.size(); ++i) {
    (void)api.BindExport(kTypedFilterExports[i],
                         reinterpret_cast<FARPROC>(&MockRTypedFilter));
  }
  (void)api.BindExport("EspCloseFilter",
                       reinterpret_cast<FARPROC>(&MockRClose));
  (void)api.BindExport("EspCreateRule",
                       reinterpret_cast<FARPROC>(&MockRCreateRule));
  (void)api.BindExport("EspCloseRule", reinterpret_cast<FARPROC>(&MockRClose));
  (void)api.BindExport("EspRemoveAllRulesForClient",
                       reinterpret_cast<FARPROC>(&MockRClose));
  (void)api.BindExport("EspUpdateRules",
                       reinterpret_cast<FARPROC>(&MockRUpdateRules));
}

}  // namespace

TEST_CASE("Native Action = 5 (BLOCK) installs across all 33 BLOCK events with EventModify.Type == 0 and zero DLL patching") {
  RuleAbiMock mock;
  g_rmock = &mock;
  EspApi api;
  BindRuleAbiMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));

  constexpr std::array<std::uint32_t, 32> kRuntimeBlockEvents = {
      1000, 2000, 2001, 2002, 2003, 3000, 3001, 3002, 3003, 3004, 3005,
      3006, 3008, 4000, 4002, 5000, 6000, 7000, 7001, 7002, 7003, 7004,
      7005, 7006, 7007, 7008, 7009, 7010, 7011, 7012, 7013, 7014,
  };

  std::string xml = "<esptool>";
  for (const std::uint32_t ev : kRuntimeBlockEvents) {
    xml += std::format(
        R"(<rule name="blk-{}" eventType="{}" action="block" disposition="access_denied"/>)",
        ev, ev);
  }
  xml +=
      R"(<rule name="blk-9000" eventType="9000" lifetime="persisted-early-boot" action="block" disposition="bad_image"/>)";
  xml += "</esptool>";

  const auto parsed = ParseRuleText(xml);
  REQUIRE(parsed.ok);
  REQUIRE(session.InstallRules(parsed.document) == InstallStatus::Complete);
  REQUIRE(mock.created_rules.size() == 33);

  for (std::size_t i = 0; i < 32; ++i) {
    CHECK(mock.created_rules[i].action_selector == kActionBlock);
    CHECK(mock.created_rules[i].event_modify_count == 0u);
    CHECK(U32At(&mock.created_rules[i], kRuleBlockReasonOffset) ==
          kBlockReasonAccessDenied);
    CHECK(PtrAt(&mock.created_rules[i], kRuleBlockQueueOffset) == nullptr);
  }
  CHECK(mock.created_rules[32].event_type == 9000u);
  CHECK(mock.created_rules[32].lifetime == kRuleLifetimePersistedEarlyBoot);
  CHECK(mock.created_rules[32].event_modify_count == 0u);
  CHECK(U32At(&mock.created_rules[32], kRuleBlockReasonOffset) ==
        kBlockReasonBadImage);

  // Non-BLOCK event (8000) and wrong reason (4 on 2000) fail closed.
  const auto bad_block = ParseRuleText(
      R"(<esptool><rule name="no-blk" eventType="8000" action="block"/></esptool>)");
  REQUIRE(bad_block.ok);
  CHECK(session.InstallRules(bad_block.document) == InstallStatus::Failed);

  const auto bad_reason = ParseRuleText(
      R"(<esptool><rule name="bad-rsn" eventType="2000" action="block" disposition="bad_image"/></esptool>)");
  REQUIRE(bad_reason.ok);
  CHECK(session.InstallRules(bad_reason.document) == InstallStatus::Failed);

  //ProtectedService HandleServiceRequest accepts native BLOCK on 1000 without refusal.
  esptool::ipc::Request req{};
  esptool::ipc::Response resp{};
  req.kind = esptool::ipc::RequestKind::Rules;
  req.payload =
      R"(<esptool><rule name="ipc-blk" event="ProcessCreate" action="block"><filter type="10" property="20" op="contains" value="scratch_probe.exe"/></rule></esptool>)";
  esptool::ppl::HandleServiceRequest(api, session, true, req, resp);
  CHECK(resp.status == 0);

  // --enforce-compat remains accepted as a deprecated CLI no-op flag.
  wchar_t arg0[] = L"esptool";
  wchar_t arg1[] = L"rules";
  wchar_t arg2[] = L"--enforce-compat";
  wchar_t* argv[] = {arg0, arg1, arg2};
  esptool::cli::Options opts;
  std::string opt_err;
  REQUIRE(esptool::cli::ParseOptions(3, argv, opts, opt_err));
  CHECK(opts.enforce_compat);

  session.Disconnect();
  g_rmock = nullptr;
}

TEST_CASE("Actions 1..9, RuleFlags 0x1|0x2, optional notify queues (+1120/+1112), multi-subrule exclusion, EventModify 1..4, and UpdateType 1..5") {
  RuleAbiMock mock;
  g_rmock = &mock;
  EspApi api;
  BindRuleAbiMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue(kEventQueueLifetimePersisted));
  CHECK(mock.last_queue_lifetime == kEventQueueLifetimePersisted);
  void* const qptr = session.QueueHandle().abi();
  REQUIRE(qptr != nullptr);

  // Multi-subrule Action = 7 + Action 5 notify (+1120) + Action 6 notify (+1112)
  // + Action 2 paired with pre-op RuleFlags |= 0x2 + EventModify 1..4!
  const auto doc = ParseRuleText(
      R"(<esptool>)"
      R"(<rule name="sub1" event="FoCreate" subrule="true" action="continue-subrule"/>)"
      R"(<rule name="sub2" event="FoCreate" subrule="true" action="no-notify"/>)"
      R"(<rule name="parent7" event="FoCreate" orderGroup="10" notifyOnCompletion="true" action="match-subrules">)"
      R"(<subrule ref="sub1"/><subrule ref="sub2"/>)"
      R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
      R"(</rule>)"
      R"(<rule name="post2" event="FoCreate" action="notify-on-completion"/>)"
      R"(<rule name="blk-ntf" event="FoCreate" action="block" notify="true"/>)"
      R"(<rule name="alw-ntf" event="BootLoadDriver" lifetime="persisted-early-boot" action="allow" notify="true"/>)"
      R"(<rule name="mod-ob1" event="ObCreateHandle" action="continue-rule">)"
      R"(<modify type="ob-create" accessToSet="0x0" accessToClear="0x1"/>)"
      R"(</rule>)"
      R"(<rule name="mod-ob2" event="ObDuplicateHandle" action="no-notify">)"
      R"(<modify type="ob-duplicate" accessToSet="0x0" accessToClear="0x2"/>)"
      R"(</rule>)"
      R"(<rule name="mod-fs4" event="FsQueryOpenFile" disabled="true" action="no-notify">)"
      R"(<modify type="fs-query-open" shouldVetoBinding="true"/>)"
      R"(</rule>)"
      R"(</esptool>)");
  REQUIRE(doc.ok);

  mock.created_rules.clear();
  mock.submitted_entries.clear();
  mock.submitted_flags.clear();
  REQUIRE(session.InstallRules(doc.document, kRuleUpdateTypeAddOrReplace,
                               kRuleUpdateFlagRemoveAllExisting) ==
          InstallStatus::Complete);

  // 9 rules created via EspCreateRule, but ONLY 7 top-level entries submitted
  // to EspUpdateRules (sub1 and sub2 excluded from top-level entries!).
  REQUIRE(mock.created_rules.size() == 9);
  REQUIRE(mock.submitted_entries.size() == 7);
  CHECK(mock.submitted_flags[0] == kRuleUpdateFlagRemoveAllExisting);
  CHECK(mock.submitted_flags[1] == kRuleUpdateFlagsNone);
  for (const RuleUpdateEntry& e : mock.submitted_entries) {
    CHECK(e.operation == kRuleUpdateTypeAddOrReplace);
  }

  // Verify parent7: Action 7, SubrulesCount == 2 at +1112, Subrules* at +1120,
  // RuleFlags == 0x2, OrderGroup == 10, EventModify.Type == 3 (16B).
  const RuleDescriptor& p7 = mock.created_rules[2];
  CHECK(p7.action_selector == kActionMatchSubrules);
  CHECK(p7.opaque16 == 10u);
  CHECK(p7.flags == kRuleFlagNotifyOnCompletion);
  CHECK(U32At(&p7, kRuleSubruleCountOffset) == 2u);
  CHECK(PtrAt(&p7, kRuleSubruleArrayOffset) != nullptr);
  CHECK(p7.event_modify_count == kEventModifyTypeFoCreate);
  CHECK(p7.event_modify_size == 16u);

  // Verify blk-ntf: Reason at +1112, Queue at +1120!
  const RuleDescriptor& bntf = mock.created_rules[4];
  CHECK(bntf.action_selector == kActionBlock);
  CHECK(U32At(&bntf, kRuleBlockReasonOffset) == kBlockReasonNotFound);
  CHECK(PtrAt(&bntf, kRuleBlockQueueOffset) == qptr);

  // Verify alw-ntf: Queue at +1112!
  const RuleDescriptor& antf = mock.created_rules[5];
  CHECK(antf.action_selector == kActionAllow);
  CHECK(PtrAt(&antf, kRuleAllowQueueOffset) == qptr);

  // Verify mod-ob1 (Action 8 non-queue + EventModify 1) and mod-fs4 (RuleFlags 0x1 + EventModify 4, 4B).
  const RuleDescriptor& ob1 = mock.created_rules[6];
  CHECK(ob1.action_selector == kActionContinueMatchingNextRule);
  CHECK(ob1.event_queue == nullptr);
  CHECK(ob1.event_modify_count == kEventModifyTypeObCreateHandle);

  const RuleDescriptor& fs4 = mock.created_rules[8];
  CHECK(fs4.flags == kRuleFlagDisabled);
  CHECK(fs4.event_modify_count == kEventModifyTypeFsQueryOpenFile);
  CHECK(fs4.event_modify_size == 4u);
  REQUIRE(mock.captured_fs_mods.size() == 1);
  CHECK(mock.captured_fs_mods[0] == 1u);
  REQUIRE(mock.captured_mod_first_items.size() == 3);
  CHECK(mock.captured_mod_first_items[0].access_to_set == 0x80u);
  CHECK(mock.captured_mod_first_items[0].access_to_clear == 0x2u);

  // esptool fail-closed guardrail: combining Action = 5 (BLOCK) with <modify>
  // is rejected locally (FLT_PREOP_COMPLETE supersedes DesiredAccess rewrite on 2000).
  const auto blk_mod = ParseRuleText(
      R"(<esptool><rule name="bad-bm" event="FoCreate" action="block"><modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/></rule></esptool>)");
  REQUIRE(blk_mod.ok);
  CHECK(session.InstallRules(blk_mod.document) == InstallStatus::Failed);

  // Verify UpdateType 3 (REMOVE), 4 (ENABLE), and 5 (DISABLE) write 16B GUID at +8..+23!
  Guid g{};
  g.data1 = 0xCAFE1234u;
  g.data4[7] = 0x77u;
  mock.submitted_entries.clear();
  REQUIRE(session.DisableRulesByIds({g}));
  REQUIRE(session.EnableRulesByIds({g}));
  REQUIRE(session.DeleteRulesByIds({g}));
  REQUIRE(mock.submitted_entries.size() == 3);
  CHECK(mock.submitted_entries[0].operation == kRuleUpdateTypeDisable);
  CHECK(mock.submitted_entries[1].operation == kRuleUpdateTypeEnable);
  CHECK(mock.submitted_entries[2].operation == kRuleUpdateTypeRemove);
  for (const RuleUpdateEntry& e : mock.submitted_entries) {
    CHECK(std::memcmp(reinterpret_cast<const std::byte*>(&e) + 8, &g, 16) == 0);
  }

  session.Disconnect();
  g_rmock = nullptr;
}

TEST_CASE("Standalone Action=7 subrule queue requirements, empty client name guard, and context-write binary hex parity") {
  RuleAbiMock mock;
  g_rmock = &mock;
  EspApi api;
  BindRuleAbiMock(api);

  // 1. <client name=""/> fails closed on Connect instead of defaulting to "esptool".
  {
    const auto empty_client = ParseRuleText(
        R"(<esptool><client name=""/><rule name="r" event="FoCreate" action="no-notify"/></esptool>)");
    REQUIRE(empty_client.ok);
    CHECK(empty_client.document.client.name.empty());
    EspSession bad_sess(api);
    CHECK_FALSE(bad_sess.Connect(empty_client.document.client));
  }

  // 2. Standalone Action=7 parent with Action=1 subrule:
  //    DocumentNeedsQueue is true, persisted parent escalates queue lifetime to PERSISTED (3),
  //    and InstallRules fails closed without queue and succeeds once queue is created.
  {
    const auto sub_doc = ParseRuleText(
        R"(<esptool>)"
        R"(<rule name="s1" event="RegSetValueKey" lifetime="persisted" subrule="true" action="notify"/>)"
        R"(<rule name="p7" event="RegSetValueKey" lifetime="persisted" action="match-subrules">)"
        R"(<subrule ref="s1"/>)"
        R"(</rule></esptool>)");
    REQUIRE(sub_doc.ok);
    CHECK(DocumentNeedsQueue(sub_doc.document));
    CHECK(DocumentRequiredQueueLifetime(sub_doc.document) ==
          kEventQueueLifetimePersisted);

    EspSession no_q_sess(api);
    REQUIRE(no_q_sess.Connect(esptool::model::ClientSpec{}));
    CHECK(no_q_sess.InstallRules(sub_doc.document) == InstallStatus::Failed);

    // Block notify="true" without queue also fails closed.
    const auto blk_ntf_doc = ParseRuleText(
        R"(<esptool><rule name="bn" event="FoCreate" action="block" notify="true"/></esptool>)");
    REQUIRE(blk_ntf_doc.ok);
    CHECK(DocumentNeedsQueue(blk_ntf_doc.document));
    CHECK(no_q_sess.InstallRules(blk_ntf_doc.document) == InstallStatus::Failed);
    no_q_sess.Disconnect();

    EspSession ok_sess(api);
    REQUIRE(ok_sess.Connect(esptool::model::ClientSpec{}));
    REQUIRE(ok_sess.CreateQueue(DocumentRequiredQueueLifetime(sub_doc.document)));
    mock.created_rules.clear();
    mock.submitted_entries.clear();
    REQUIRE(ok_sess.InstallRules(sub_doc.document) == InstallStatus::Complete);
    REQUIRE(mock.created_rules.size() == 2);
    CHECK(mock.created_rules[0].event_queue != nullptr);
    REQUIRE(mock.submitted_entries.size() == 1);
    ok_sess.Disconnect();
  }

  // 3. <context-write valueType="binary" value="0x01020304"/> decodes 4 raw bytes (not 10 ASCII chars),
  //    empty string encodes {0, nullptr}, and >0x7FFF-wchar string fails closed.
  {
    EspSession ctx_sess(api);
    REQUIRE(ctx_sess.Connect(esptool::model::ClientSpec{}));
    mock.created_rules.clear();
    const auto ctx_doc = ParseRuleText(
        R"(<esptool><rule name="cw-bin" event="FoCreate" action="no-notify">)"
        R"(<context-write target="client" key="1" valueType="binary" value="0x01020304"/>)"
        R"(<context-write target="client" key="2" valueType="string" value=""/>)"
        R"(</rule></esptool>)");
    REQUIRE(ctx_doc.ok);
    REQUIRE(ctx_sess.InstallRules(ctx_doc.document) == InstallStatus::Complete);
    REQUIRE(mock.created_rules.size() == 1);
    const RuleDescriptor& cdesc = mock.created_rules[0];
    REQUIRE(U32At(&cdesc, 112) == 2u);
    const auto* captured_updates =
        static_cast<const EspContextKeyUpdateRaw*>(PtrAt(&cdesc, 120));
    REQUIRE(captured_updates != nullptr);
    CHECK(captured_updates[0].value_kind == kContextKeyValueBinary);
    REQUIRE(captured_updates[0].value.binary.byte_length == 4u);
    const auto* raw_b = static_cast<const std::uint8_t*>(
        captured_updates[0].value.binary.buffer);
    REQUIRE(raw_b != nullptr);
    CHECK(raw_b[0] == 0x01u);
    CHECK(raw_b[1] == 0x02u);
    CHECK(raw_b[2] == 0x03u);
    CHECK(raw_b[3] == 0x04u);

    CHECK(captured_updates[1].value_kind == kContextKeyValueUnicodeString);
    CHECK(captured_updates[1].value.unicode_string.byte_length == 0u);
    CHECK(captured_updates[1].value.unicode_string.buffer == nullptr);

    esptool::model::RuleDocument over_doc = ctx_doc.document;
    over_doc.rules[0].contextWrites[1].value.assign(0x8000u, 'Z');
    CHECK(ctx_sess.InstallRules(over_doc) == InstallStatus::Failed);
    ctx_sess.Disconnect();
  }

  g_rmock = nullptr;
}

TEST_CASE("Ignore supports modification and queue-free completion while block enforces the boot driver reason") {
  RuleAbiMock mock;
  g_rmock = &mock;
  EspApi api;
  BindRuleAbiMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));

  // 1. Action=4 (IGNORE) + <modify> + notifyOnCompletion="true" (RuleFlags 0x2)
  //    installs without an event queue, preserving EventModify and RuleFlags=0x2.
  const auto ign_doc = ParseRuleText(
      R"(<esptool>)"
      R"(<rule name="ign-mod-noc" event="FoCreate" action="ignore" notifyOnCompletion="true">)"
      R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
      R"(</rule>)"
      R"(<rule name="ign-reg-noc" event="RegCreateKey" action="ignore" notifyOnCompletion="true">)"
      R"(<query kind="registry" scope="result" properties="1"/>)"
      R"(</rule>)"
      R"(</esptool>)");
  REQUIRE(ign_doc.ok);
  CHECK_FALSE(DocumentNeedsQueue(ign_doc.document));
  REQUIRE(session.InstallRules(ign_doc.document) == InstallStatus::Complete);
  REQUIRE(mock.created_rules.size() == 2);

  const RuleDescriptor& ign_fo = mock.created_rules[0];
  CHECK(ign_fo.action_selector == kActionIgnore);
  CHECK(ign_fo.flags == kRuleFlagNotifyOnCompletion);
  CHECK(ign_fo.event_queue == nullptr);
  CHECK(ign_fo.event_modify_count == kEventModifyTypeFoCreate);
  CHECK(ign_fo.event_modify_size == sizeof(EspAccessMaskModificationListRaw));
  REQUIRE(mock.captured_mod_first_items.size() == 1);
  CHECK(mock.captured_mod_first_items[0].access_to_set == 0x80u);
  CHECK(mock.captured_mod_first_items[0].access_to_clear == 0x2u);

  const RuleDescriptor& ign_reg = mock.created_rules[1];
  CHECK(ign_reg.action_selector == kActionIgnore);
  CHECK(ign_reg.flags == kRuleFlagNotifyOnCompletion);
  CHECK(ign_reg.event_queue == nullptr);

  // 2. Action=5 (BLOCK) + <modify> fails closed in esptool before EspCreateRule
  //    (esptool guardrail: FLT_PREOP_COMPLETE supersedes DesiredAccess rewrite
  //    on 2000; espclient.dll itself only checks EventType compatibility).
  const std::size_t created_before_bad_block = mock.created_rules.size();
  const auto blk_mod = ParseRuleText(
      R"(<esptool><rule name="blk-mod" event="FoCreate" action="block">)"
      R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
      R"(</rule></esptool>)");
  REQUIRE(blk_mod.ok);
  CHECK(session.InstallRules(blk_mod.document) == InstallStatus::Failed);
  CHECK(mock.created_rules.size() == created_before_bad_block);

  // 3. ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL (5) accepted on 9000, rejected on 2000.
  const auto boot_crit = ParseRuleText(
      R"(<esptool><rule name="blk-9000-crit" event="BootLoadDriver" lifetime="persisted-early-boot" action="block" disposition="bad_image_boot_critical"/></esptool>)");
  REQUIRE(boot_crit.ok);
  REQUIRE(session.InstallRules(boot_crit.document) == InstallStatus::Complete);
  REQUIRE(mock.created_rules.size() == created_before_bad_block + 1);
  CHECK(mock.created_rules.back().event_type == kEventBootLoadDriver);
  CHECK(U32At(&mock.created_rules.back(), kRuleBlockReasonOffset) ==
        kBlockReasonBadImageBootCritical);

  const auto bad_crit_runtime = ParseRuleText(
      R"(<esptool><rule name="blk-2000-crit" event="FoCreate" action="block" disposition="bad_image_boot_critical"/></esptool>)");
  REQUIRE(bad_crit_runtime.ok);
  CHECK(session.InstallRules(bad_crit_runtime.document) == InstallStatus::Failed);

  session.Disconnect();
  g_rmock = nullptr;
}

TEST_CASE("XML preflight and committed summaries survive repeated and refused updates") {
  RuleAbiMock mock;
  g_rmock = &mock;
  EspApi api;
  BindRuleAbiMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue(kEventQueueLifetimePersisted));
  for (const auto* part : {R"(action="4294967297"/>)", R"(action="notify"><filter/></rule>)"}) {
    const auto doc = ParseRuleText(
        std::string(R"(<esptool><rule event="ProcessCreate" )") + part + "</esptool>");
    const bool accepted = doc.ok && session.InstallRules(doc.document) == InstallStatus::Complete;
    CHECK_FALSE(accepted);
    CHECK(mock.created_rules.empty());
  }
  auto fixed = ParseRuleText(
      R"(<esptool><rule id="{EC001200-1469-4C33-8689-AC1024567123}" name="repeat" )"
      R"(event="ProcessCreate" action="notify" lifetime="persisted">)"
      R"(<query kind="process" properties="6"/><query kind="process" properties="6,20"/>)"
      R"(</rule></esptool>)");
  REQUIRE(fixed.ok);
  for (int i = 0; i < 2; ++i) {
    REQUIRE(session.InstallRules(fixed.document, kRuleUpdateTypeAddOrReplace) ==
            InstallStatus::Complete);
  }
  REQUIRE(session.InstalledRuleSummaries().size() == 1);
  CHECK(session.InstalledRuleSummaries().front().name == "repeat");
  REQUIRE(session.RuleResults().size() == 1);
  CHECK(session.RuleResults().front().committed);
  const auto* cfg = PtrAt(&mock.created_rules.back(), kRuleEventConfigPtrOffset);
  REQUIRE(cfg != nullptr);
  const auto* slot = ResolveEventObjectSlotByKind(kEventProcessCreate, "process", "", false);
  REQUIRE(slot != nullptr);
  CHECK(U32At(cfg, slot->query_count_offset) == 2);
  const auto* props = static_cast<const std::int32_t*>(PtrAt(cfg, slot->query_ptr_offset));
  REQUIRE(props != nullptr);
  CHECK(props[0] == 6);
  CHECK(props[1] == 20);

  mock.created_rules.emplace_back();
  (void)api.BindExport("EspEnumerateRuleIds", reinterpret_cast<FARPROC>(
      +[](void**, int lifetime, int* count, void** ids) -> EspResult {
        if (lifetime != 3) return kInvalidArg;
        *count = 1;
        *ids = &g_rmock->created_rules.back().id;
        return kOk;
      }));
  (void)api.BindExport("EspFreeMemory", reinterpret_cast<FARPROC>(+[](void*) {}));
  CHECK_FALSE(session.VerifyPersistedRules());
  CHECK_FALSE(session.RuleResults().front().verified);
  mock.created_rules.back().id = fixed.document.rules[0].id;
  CHECK(session.VerifyPersistedRules());
  CHECK(session.RuleResults().front().verified);
  (void)api.BindExport("EspUpdateRules", reinterpret_cast<FARPROC>(
      +[](void**, unsigned, unsigned, const RuleUpdateEntry*) -> EspResult {
        return kAccessDenied;
      }));
  fixed.document.rules[0].name = "failed";
  CHECK(session.InstallRules(fixed.document, kRuleUpdateTypeAddOrReplace,
                             kRuleUpdateFlagRemoveAllExisting) == InstallStatus::Failed);
  REQUIRE(session.InstalledRuleSummaries().size() == 1);
  CHECK(session.InstalledRuleSummaries().front().name == "repeat");
  REQUIRE(session.RuleResults().size() == 1);
  CHECK(session.RuleResults().front().submitted);
  CHECK_FALSE(session.RuleResults().front().committed);
  CHECK(session.RuleResults().front().status == kAccessDenied);
  session.Disconnect();
  g_rmock = nullptr;
}
