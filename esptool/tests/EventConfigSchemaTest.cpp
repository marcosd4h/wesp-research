#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspCatalog.h"
#include "esp/EspEventConfigAbi.h"
#include "esp/EspEventSchema.h"
#include "esp/EspFilterAttach.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspSession.h"
#include "model/RuleParser.h"

using namespace esptool::esp;
using esptool::model::FilterKind;
using esptool::model::FilterNode;
using esptool::model::ParseRuleText;
using esptool::model::RuleSpec;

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

struct SchemaMockState {
  int handle_seed = 0x5000;
  int and_calls = 0;
  RuleDescriptor last_rule_desc{};
  FoIoConfigBlob last_blob_copy{};
  bool had_blob = false;

  void* Next() noexcept {
    return reinterpret_cast<void*>(static_cast<std::uintptr_t>(++handle_seed));
  }
};

SchemaMockState* g_sstate = nullptr;

EspResult __fastcall MockRegClient(ClientRegisterDescriptor*) { return kOk; }
EspResult __fastcall MockConnClient(Guid*, void** out) {
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockDiscClient(void**) { return kOk; }
EspResult __fastcall MockUnregClient(Guid*) { return kOk; }
EspResult __fastcall MockCreateQ(void**, void*, void** out) {
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockCloseQ(void**) { return kOk; }
EspResult __fastcall MockTypedFilter(int, int, const void*, void** out) {
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockUntypedFilter(int, const void*, void** out) {
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockAndFilter(void**, void**, void** out) {
  ++g_sstate->and_calls;
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockNotFilter(void**, void** out) {
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockCloseHandle(void**) { return kOk; }
EspResult __fastcall MockCreateRule(RuleDescriptor* desc, void** out) {
  g_sstate->last_rule_desc = *desc;
  void* bptr = PtrAt(desc, kRuleEventConfigPtrOffset);
  g_sstate->had_blob = (bptr != nullptr);
  if (bptr != nullptr) {
    std::memcpy(&g_sstate->last_blob_copy, bptr, sizeof(FoIoConfigBlob));
  }
  *out = g_sstate->Next();
  return kOk;
}
EspResult __fastcall MockUpdateRules(void**, unsigned, unsigned,
                                     const RuleUpdateEntry*) {
  return kOk;
}

void BindSchemaMock(EspApi& api) {
  (void)api.BindExport("EspRegisterClient",
                       reinterpret_cast<FARPROC>(&MockRegClient));
  (void)api.BindExport("EspConnectClient",
                       reinterpret_cast<FARPROC>(&MockConnClient));
  (void)api.BindExport("EspDisconnectClient",
                       reinterpret_cast<FARPROC>(&MockDiscClient));
  (void)api.BindExport("EspUnregisterClient",
                       reinterpret_cast<FARPROC>(&MockUnregClient));
  (void)api.BindExport("EspCreateEventQueue",
                       reinterpret_cast<FARPROC>(&MockCreateQ));
  (void)api.BindExport("EspCloseEventQueue",
                       reinterpret_cast<FARPROC>(&MockCloseQ));
  (void)api.BindExport("EspCreateFilter",
                       reinterpret_cast<FARPROC>(&MockUntypedFilter));
  for (std::size_t i = 1; i < kTypedFilterExports.size(); ++i) {
    (void)api.BindExport(kTypedFilterExports[i],
                         reinterpret_cast<FARPROC>(&MockTypedFilter));
  }
  (void)api.BindExport("EspCreateAndFilter",
                       reinterpret_cast<FARPROC>(&MockAndFilter));
  (void)api.BindExport("EspCreateOrFilter",
                       reinterpret_cast<FARPROC>(&MockAndFilter));
  (void)api.BindExport("EspCreateXorFilter",
                       reinterpret_cast<FARPROC>(&MockAndFilter));
  (void)api.BindExport("EspCreateNotFilter",
                       reinterpret_cast<FARPROC>(&MockNotFilter));
  (void)api.BindExport("EspCloseFilter",
                       reinterpret_cast<FARPROC>(&MockCloseHandle));
  (void)api.BindExport("EspCreateRule",
                       reinterpret_cast<FARPROC>(&MockCreateRule));
  (void)api.BindExport("EspCloseRule",
                       reinterpret_cast<FARPROC>(&MockCloseHandle));
  (void)api.BindExport("EspUpdateRules",
                       reinterpret_cast<FARPROC>(&MockUpdateRules));
}

}  // namespace

TEST_CASE("EventSchema covers 0 + 46 active events with exact blob_size, union tags, filter/query offsets, and all 19 ESP_*_CONFIG structs") {
  CHECK(kEventSchemas.size() == 47);

  struct ExpectedEventRow {
    std::uint32_t event_type;
    std::size_t blob_size;
    std::uint32_t caps_mask;
    std::uint8_t boot_support;
    std::uint32_t modify_type;
  };
  constexpr std::array<ExpectedEventRow, 47> kExpectedRows = {{
      {0, 0, 0x00, 0, 0},       {1, 536, 0x01, 0, 0},
      {2, 520, 0x01, 0, 0},     {3, 520, 0x01, 0, 0},
      {1000, 1328, 0x03, 0, 0}, {1001, 392, 0x01, 0, 0},
      {1002, 880, 0x01, 0, 0},  {2000, 1760, 0x1B, 0, 3},
      {2001, 1728, 0x03, 0, 0}, {2002, 1408, 0x0B, 0, 0},
      {2003, 1448, 0x0B, 0, 0}, {2004, 1384, 0x09, 0, 0},
      {3000, 1432, 0x0B, 0, 0}, {3001, 1400, 0x0B, 0, 0},
      {3002, 1864, 0x0B, 0, 0}, {3003, 1424, 0x0B, 0, 0},
      {3004, 1424, 0x0B, 0, 0}, {3005, 1440, 0x0B, 0, 0},
      {3006, 1400, 0x0B, 0, 0}, {3007, 1416, 0x19, 0, 4},
      {3008, 1848, 0x0B, 0, 0}, {3009, 1832, 0x09, 0, 0},
      {3010, 64, 0x01, 0, 0},   {3011, 64, 0x01, 0, 0},
      {4000, 1528, 0x0B, 0, 0}, {4001, 128, 0x01, 0, 0},
      {4002, 1568, 0x0B, 0, 0}, {5000, 1680, 0x0B, 0, 0},
      {6000, 1648, 0x0B, 0, 0}, {7000, 384, 0x1B, 1, 0},
      {7001, 336, 0x1B, 1, 0},  {7002, 192, 0x0B, 1, 0},
      {7003, 344, 0x0B, 1, 0},  {7004, 280, 0x0B, 1, 0},
      {7005, 216, 0x0B, 1, 0},  {7006, 240, 0x0B, 1, 0},
      {7007, 600, 0x0B, 1, 0},  {7008, 232, 0x0B, 1, 0},
      {7009, 208, 0x0B, 1, 0},  {7010, 232, 0x0B, 1, 0},
      {7011, 600, 0x0B, 1, 0},  {7012, 320, 0x0B, 1, 0},
      {7013, 224, 0x0B, 1, 0},  {7014, 224, 0x0B, 1, 0},
      {8000, 576, 0x19, 0, 1},  {8001, 1360, 0x19, 0, 2},
      {9000, 224, 0x07, 2, 0},
  }};

  for (std::size_t i = 0; i < kExpectedRows.size(); ++i) {
    const ExpectedEventRow& exp = kExpectedRows[i];
    const EventSchemaEntry* entry = FindEventSchema(exp.event_type);
    INFO("Event ID: " << exp.event_type);
    REQUIRE(entry != nullptr);
    CHECK(kEventSchemas[i].event_type == exp.event_type);
    CHECK(entry->blob_size == exp.blob_size);
    CHECK(entry->caps_mask == exp.caps_mask);
    CHECK(entry->boot_support == exp.boot_support);
    CHECK(entry->modify_type == exp.modify_type);

    for (const ObjectSlotSpec& slot : entry->object_slots) {
      CHECK(slot.target == SlotTarget::EventBlob);
      CHECK(slot.mode_flags_offset + 8 == slot.filter_offset);
      CHECK(slot.mode_flags_offset + 32 == slot.include_offset);
      CHECK(slot.mode_flags_offset + 48 == slot.query_count_offset);
      CHECK(slot.mode_flags_offset + 56 == slot.query_ptr_offset);
      CHECK(slot.query_ptr_offset + 8 <= entry->blob_size);
      if (slot.union_tag_offset != kNoSlotOffset) {
        CHECK(slot.union_tag_offset + 4 <= entry->blob_size);
        CHECK(slot.union_tag_value != 0u);
      }
    }
    for (const ValueSlotSpec& vslot : entry->value_slots) {
      CHECK(vslot.filter_offset + 8 <= entry->blob_size);
      CHECK(vslot.comparison_type != EspComparisonType::None);
    }
  }

  // Verify top-level RuleDescriptor fallback filter & query offsets.
  REQUIRE(kRuleDescriptorFallbackSlots.size() == 16);
  CHECK(kRuleDescriptorFallbackSlots[0].filter_offset == 40);
  CHECK(kRuleDescriptorFallbackSlots[0].query_count_offset == 64);
  CHECK(kRuleDescriptorFallbackSlots[1].filter_offset == 104);
  CHECK(kRuleDescriptorFallbackSlots[1].query_count_offset == 128);
  CHECK(kRuleDescriptorFallbackSlots[2].mode_flags_offset == 160);
  CHECK(kRuleDescriptorFallbackSlots[2].filter_offset == 168);
  CHECK(kRuleDescriptorFallbackSlots[3].mode_flags_offset == 224);
  CHECK(kRuleDescriptorFallbackSlots[3].filter_offset == 232);
  CHECK(kRuleDescriptorFallbackSlots[4].mode_flags_offset == 680);
  CHECK(kRuleDescriptorFallbackSlots[4].filter_offset == 688);
  CHECK(kRuleDescriptorFallbackSlots[5].mode_flags_offset == 744);
  CHECK(kRuleDescriptorFallbackSlots[5].filter_offset == 752);
  CHECK(kRuleDescriptorFallbackSlots[6].mode_flags_offset == 808);
  CHECK(kRuleDescriptorFallbackSlots[10].mode_flags_offset == 288);

  // Exhaustively verify all 19 official ESP_*_CONFIG rule value/composite structs:
  // 1. ESP_INTEGER_CONFIG (16B) & 2. ESP_BOOL_CONFIG (16B)
  CHECK(sizeof(EspIntegerConfigRaw) == 16);
  CHECK(offsetof(EspIntegerConfigRaw, filter) == 0);
  CHECK(offsetof(EspIntegerConfigRaw, binding_key) == 8);
  CHECK(sizeof(EspBoolConfigRaw) == 16);
  CHECK(offsetof(EspBoolConfigRaw, filter) == 0);
  CHECK(offsetof(EspBoolConfigRaw, binding_key) == 8);

  // 3. ESP_STRING_CONFIG (24B) & 4. ESP_BINARY_CONFIG (24B)
  CHECK(sizeof(EspStringConfigRaw) == 24);
  CHECK(offsetof(EspStringConfigRaw, filter) == 0);
  CHECK(offsetof(EspStringConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspStringConfigRaw, include_in_notification) == 16);
  CHECK(sizeof(EspBinaryConfigRaw) == 24);
  CHECK(offsetof(EspBinaryConfigRaw, filter) == 0);
  CHECK(offsetof(EspBinaryConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspBinaryConfigRaw, include_in_notification) == 16);

  // 5. ESP_PATH_CONFIG (24B: +0 Filter, +8 BindingKey, +16 Include, +20 NotificationFormat)
  CHECK(sizeof(EspPathConfigRaw) == 24);
  CHECK(offsetof(EspPathConfigRaw, filter) == 0);
  CHECK(offsetof(EspPathConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspPathConfigRaw, include_in_notification) == 16);
  CHECK(offsetof(EspPathConfigRaw, notification_format) == 20);
  EspPathConfigRaw pc{};
  pc.include_in_notification = 1u;
  NormalizePathConfigFormat(pc);
  CHECK(pc.notification_format == kEspPathFormatNt);
  pc.notification_format = kEspPathFormatDos;
  NormalizePathConfigFormat(pc);
  CHECK(pc.notification_format == kEspPathFormatDos);
  pc.include_in_notification = 0u;
  NormalizePathConfigFormat(pc);
  CHECK(pc.notification_format == kEspPathFormatNone);

  // 6. ESP_BYTE_RANGE_CONFIG (24B)
  CHECK(sizeof(EspByteRangeConfigRaw) == 24);
  CHECK(offsetof(EspByteRangeConfigRaw, filter) == 0);
  CHECK(offsetof(EspByteRangeConfigRaw, offset_binding_key) == 8);
  CHECK(offsetof(EspByteRangeConfigRaw, length_binding_key) == 16);

  // 7. ESP_SID_CONFIG (24B), 8. ESP_SECURITY_DESCRIPTOR_CONFIG (24B), 9. ESP_MEMORY_ADDRESS_BASIC_CONFIG (24B)
  CHECK(sizeof(EspSidConfigRaw) == 24);
  CHECK(offsetof(EspSidConfigRaw, filter) == 0);
  CHECK(offsetof(EspSidConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspSidConfigRaw, include_in_notification) == 16);
  CHECK(sizeof(EspSecurityDescriptorConfigRaw) == 24);
  CHECK(offsetof(EspSecurityDescriptorConfigRaw, filter) == 0);
  CHECK(offsetof(EspSecurityDescriptorConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspSecurityDescriptorConfigRaw, include_in_notification) == 16);
  CHECK(sizeof(EspMemoryAddressBasicConfigRaw) == 24);
  CHECK(offsetof(EspMemoryAddressBasicConfigRaw, filter) == 0);
  CHECK(offsetof(EspMemoryAddressBasicConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspMemoryAddressBasicConfigRaw, include_in_notification) == 16);

  // 10. ESP_NETWORK_IP_ADDRESS_CONFIG (8B) & 11. ESP_NETWORK_PORT_CONFIG (8B)
  CHECK(sizeof(EspNetworkIpAddressConfigRaw) == 8);
  CHECK(offsetof(EspNetworkIpAddressConfigRaw, filter) == 0);
  CHECK(sizeof(EspNetworkPortConfigRaw) == 8);
  CHECK(offsetof(EspNetworkPortConfigRaw, filter) == 0);

  // 12. ESP_EA_LIST_CONFIG (16B), 13. ESP_ECP_DESCRIPTOR_CONFIG (24B), 14. ESP_ECP_LIST_CONFIG (24B)
  CHECK(sizeof(EspEaListConfigRaw) == 16);
  CHECK(offsetof(EspEaListConfigRaw, filter) == 0);
  CHECK(offsetof(EspEaListConfigRaw, include_in_notification) == 8);
  CHECK(offsetof(EspEaListConfigRaw, include_ea_value_buffers) == 12);
  EspEaListConfigRaw ea{};
  ea.include_ea_value_buffers = 1u;
  PropagateParentNotificationInclusion(ea);
  CHECK(ea.include_in_notification == 1u);

  CHECK(sizeof(EspEcpDescriptorConfigRaw) == 24);
  CHECK(offsetof(EspEcpDescriptorConfigRaw, ecp) == 0);
  CHECK(offsetof(EspEcpDescriptorConfigRaw, include_in_notification) == 16);
  CHECK(offsetof(EspEcpDescriptorConfigRaw, include_ecp_context) == 20);
  EspEcpDescriptorConfigRaw ecp_desc{};
  ecp_desc.include_ecp_context = 1u;
  PropagateParentNotificationInclusion(ecp_desc);
  CHECK(ecp_desc.include_in_notification == 1u);

  CHECK(sizeof(EspEcpListConfigRaw) == 24);
  CHECK(offsetof(EspEcpListConfigRaw, filter) == 0);
  CHECK(offsetof(EspEcpListConfigRaw, descriptors_count) == 8);
  CHECK(offsetof(EspEcpListConfigRaw, descriptors) == 16);

  // 15. ESP_REG_DATA_CONFIG (24B) & 16. ESP_REG_VALUE_QUERY_CONFIG (64B)
  CHECK(sizeof(EspRegDataConfigRaw) == 24);
  CHECK(offsetof(EspRegDataConfigRaw, filter) == 0);
  CHECK(offsetof(EspRegDataConfigRaw, binding_key) == 8);
  CHECK(offsetof(EspRegDataConfigRaw, binding_key_data_type) == 16);
  CHECK(offsetof(EspRegDataConfigRaw, include_in_notification) == 20);
  CHECK(sizeof(EspRegValueQueryConfigRaw) == 64);
  CHECK(offsetof(EspRegValueQueryConfigRaw, data_config) == 32);
  CHECK(offsetof(EspRegValueQueryConfigRaw, include_in_notification) == 56);
  EspRegValueQueryConfigRaw rv{};
  rv.data_config.include_in_notification = 1u;
  PropagateParentNotificationInclusion(rv);
  CHECK(rv.include_in_notification == 1u);

  // 17. ESP_REMOTE_CLIENT_CONFIG (88B), 18. ESP_ACCESS_STATE_CONFIG (152B), 19. ESP_IO_OPERATION_CONFIG (1384B)
  CHECK(sizeof(EspRemoteClientConfigRaw) == 88);
  CHECK(offsetof(EspRemoteClientConfigRaw, share_name_config) == 16);
  CHECK(offsetof(EspRemoteClientConfigRaw, user_sid_config) == 40);
  CHECK(offsetof(EspRemoteClientConfigRaw, ip_address_config) == 64);
  CHECK(offsetof(EspRemoteClientConfigRaw, port_config) == 72);
  CHECK(offsetof(EspRemoteClientConfigRaw, include_in_notification) == 80);
  EspRemoteClientConfigRaw rc{};
  rc.user_sid_config.include_in_notification = 1u;
  PropagateParentNotificationInclusion(rc);
  CHECK(rc.include_in_notification == 1u);

  CHECK(sizeof(EspAccessStateConfigRaw) == 152);
  CHECK(offsetof(EspAccessStateConfigRaw, security_descriptor_config) == 64);
  CHECK(offsetof(EspAccessStateConfigRaw, subject_token_config) == 88);

  CHECK(sizeof(EspIoOperationConfigRaw) == 1384);
  CHECK(offsetof(EspIoOperationConfigRaw, requestor_thread_config) == 16);
  CHECK(offsetof(EspIoOperationConfigRaw, requestor_process_config) == 536);
  CHECK(offsetof(EspIoOperationConfigRaw, target_file_object_config) == 928);
  CHECK(offsetof(EspIoOperationConfigRaw, irp_flags_config) == 1320);
  CHECK(offsetof(EspIoOperationConfigRaw, io_priority_hint_config) == 1368);
}

TEST_CASE("AttachFilterToDescriptor routes exact offsets, preserves ModeFlags == 0, and fails closed on unroutable filters and queries") {
  SchemaMockState state;
  g_sstate = &state;
  EspApi api;
  BindSchemaMock(api);
  EspSession session(api);
  void* const fake_ptr = reinterpret_cast<void*>(0xCAFEBEE0ull);
  const Filter fake_filter{fake_ptr};

  // 1. <not><filter type="10" property="20" .../></not> on 1000 attaches at blob + 8 with 0 bindings.
  {
    RuleDescriptor desc{};
    RuleSpec spec;
    spec.eventType = kEventProcessCreate;
    spec.action = kActionNotify;
    FilterNode leaf;
    leaf.type = kFilterCtorProcess;
    leaf.propertyId = 20;
    leaf.value = "*csrss.exe";
    spec.filter.kind = FilterKind::Not;
    spec.filter.children.push_back(leaf);

    REQUIRE(Succeeded(session.AttachFilterToDescriptor(desc, spec, fake_filter)));
    const auto* blob = static_cast<const FoIoConfigBlob*>(
        PtrAt(&desc, kRuleEventConfigPtrOffset));
    REQUIRE(blob != nullptr);
    CHECK(U32At(blob->bytes, 0) == 0u);
    CHECK(PtrAt(blob->bytes, 8) == fake_ptr);
    CHECK(U32At(blob->bytes, 36) == 0u);
    CHECK(PtrAt(blob->bytes, 40) == nullptr);
  }

  // 2. 7003 (RegSetValueKey) routes RegistryKeyFilter (8) to nested +72 (*+0==0, *+64==0).
  {
    RuleDescriptor desc{};
    RuleSpec spec;
    spec.eventType = kEventRegSetValueKey;
    spec.action = kActionNotify;
    spec.filter.type = kFilterCtorRegistryKey;
    spec.filter.propertyId = 1;
    spec.filter.value = "\\Registry\\Machine\\*";

    REQUIRE(Succeeded(session.AttachFilterToDescriptor(desc, spec, fake_filter)));
    const auto* blob = static_cast<const FoIoConfigBlob*>(
        PtrAt(&desc, kRuleEventConfigPtrOffset));
    REQUIRE(blob != nullptr);
    CHECK(U32At(blob->bytes, 0) == 0u);
    CHECK(U32At(blob->bytes, 64) == 0u);
    CHECK(PtrAt(blob->bytes, 72) == fake_ptr);
  }

  // 3. 8000 (ObCreateHandle) DesktopFilter (2) sets TargetObjectTag = 10 at +0, *+8==0, Filter at +16.
  {
    RuleDescriptor desc{};
    RuleSpec spec;
    spec.eventType = kEventObCreateHandle;
    spec.action = kActionNotify;
    spec.filter.type = kFilterCtorDesktop;
    spec.filter.propertyId = 1;
    spec.filter.value = "*Default*";

    REQUIRE(Succeeded(session.AttachFilterToDescriptor(desc, spec, fake_filter)));
    const auto* blob = static_cast<const FoIoConfigBlob*>(
        PtrAt(&desc, kRuleEventConfigPtrOffset));
    REQUIRE(blob != nullptr);
    CHECK(U32At(blob->bytes, 0) == 10u);
    CHECK(U32At(blob->bytes, 8) == 0u);
    CHECK(PtrAt(blob->bytes, 16) == fake_ptr);
  }

  // 4. 2000 (FoCreate) FileFilter (5) sets TargetUnionTag = 1 at +1056, *+1128==0, Filter at +1136.
  {
    RuleDescriptor desc{};
    RuleSpec spec;
    spec.eventType = kEventFoCreate;
    spec.action = kActionNotify;
    spec.filter.type = kFilterCtorFile;
    spec.filter.propertyId = 2;
    spec.filter.value = "32";

    REQUIRE(Succeeded(session.AttachFilterToDescriptor(desc, spec, fake_filter)));
    const auto* blob = static_cast<const FoIoConfigBlob*>(
        PtrAt(&desc, kRuleEventConfigPtrOffset));
    REQUIRE(blob != nullptr);
    CHECK(U32At(blob->bytes, 1056) == 1u);
    CHECK(U32At(blob->bytes, 1128) == 0u);
    CHECK(PtrAt(blob->bytes, 1136) == fake_ptr);
  }

  // 5. 5000 (PipeCreate) and 6000 (MailslotCreate) keep *+1384==0, Filter at +1392, Include at +1416, ContextKeyConfig +1400/+1408 untouched.
  for (const auto [ev, ctor] :
       {std::pair{kEventPipeCreate, kFilterCtorPipe},
        std::pair{kEventMailslotCreate, kFilterCtorMailslot}}) {
    RuleDescriptor desc{};
    RuleSpec spec;
    spec.eventType = ev;
    spec.action = kActionNotify;
    spec.filter.type = ctor;
    spec.filter.propertyId = 1;
    spec.filter.value = "*probe*";

    REQUIRE(Succeeded(session.AttachFilterToDescriptor(desc, spec, fake_filter)));
    const auto* blob = static_cast<const FoIoConfigBlob*>(
        PtrAt(&desc, kRuleEventConfigPtrOffset));
    REQUIRE(blob != nullptr);
    CHECK(U32At(blob->bytes, 1384) == 0u);
    CHECK(PtrAt(blob->bytes, 1392) == fake_ptr);
    CHECK(U32At(blob->bytes, 1400) == 0u);
    CHECK(PtrAt(blob->bytes, 1408) == nullptr);
    CHECK(U32At(blob->bytes, 1416) == 1u);
    CHECK(U32At(blob->bytes, 1432) == 2u);
    CHECK(PtrAt(blob->bytes, 1440) != nullptr);
  }

  // 6. Fail-closed kInvalidArg on unroutable filter (PipeFilter 14 on 7000) and unroutable <query> (kind="pipe" on 7000).
  {
    RuleDescriptor desc{};
    RuleSpec bad_filter;
    bad_filter.eventType = kEventRegCreateKey;
    bad_filter.filter.type = kFilterCtorPipe;
    bad_filter.filter.propertyId = 1;
    bad_filter.filter.value = "*";
    CHECK(session.AttachFilterToDescriptor(desc, bad_filter, fake_filter) ==
          kInvalidArg);

    RuleSpec bad_query;
    bad_query.eventType = kEventRegCreateKey;
    esptool::model::QueryRecipe qr;
    qr.kind = "pipe";
    qr.properties = {1};
    bad_query.queries.push_back(qr);
    CHECK(session.AttachFilterToDescriptor(desc, bad_query, Filter{}) ==
          kInvalidArg);
  }

  g_sstate = nullptr;
}

TEST_CASE("InstallRules routes multi-slot <filter> siblings to separate slots and left-folds same-slot siblings via EspCreateAndFilter") {
  SchemaMockState state;
  g_sstate = &state;
  EspApi api;
  BindSchemaMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue());

  // Distinct slots: Process (10) -> blob + 8 AND Client (1) -> RuleDescriptor + 104 (0 And calls!).
  const auto multi_slot = ParseRuleText(
      R"(<esptool><rule name="distinct" event="ProcessCreate" action="notify">)"
      R"(<filter type="10" property="20" op="contains" value="cmd.exe"/>)"
      R"(<filter type="1" property="1" op="eq" value="1"/>)"
      R"(</rule></esptool>)");
  REQUIRE(multi_slot.ok);
  state.and_calls = 0;
  REQUIRE(session.InstallRules(multi_slot.document) == InstallStatus::Complete);
  CHECK(state.and_calls == 0);
  REQUIRE(state.had_blob);
  CHECK(PtrAt(state.last_blob_copy.bytes, 8) != nullptr);
  CHECK(PtrAt(&state.last_rule_desc, 104) != nullptr);

  // Same slot: three Process (10) siblings -> left-folded via 2 EspCreateAndFilter calls into blob + 8!
  const auto same_slot = ParseRuleText(
      R"(<esptool><rule name="same" event="ProcessCreate" action="notify">)"
      R"(<filter type="10" property="6" op="gt" value="4"/>)"
      R"(<filter type="10" property="13" op="eq" value="1"/>)"
      R"(<filter type="10" property="20" op="contains" value="cmd.exe"/>)"
      R"(</rule></esptool>)");
  REQUIRE(same_slot.ok);
  state.and_calls = 0;
  REQUIRE(session.InstallRules(same_slot.document) == InstallStatus::Complete);
  CHECK(state.and_calls == 2);
  CHECK(PtrAt(state.last_blob_copy.bytes, 8) != nullptr);

  session.Disconnect();
  g_sstate = nullptr;
}

TEST_CASE("PropagateNestedDomainInclusions on 3002, 3008, and 3009 sets +1432/+1456/+1472 Include without corrupting context_config.updates") {
  using namespace esptool::esp;
  SchemaMockState state;
  g_sstate = &state;
  EspApi api;
  BindSchemaMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue());

  // 1. Event 3002 (FsSetFileInformation): ParentOfTarget FileObjectConfig at +1400
  //    (+1424 context_config.updates, +1432 Include; +1528 union_tag=1, +1536 FileStream, +1600 File).
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="fs3002-parent" event="FsSetFileInformation" action="notify">)"
        R"(<query kind="file" scope="parent" properties="2"/>)"
        R"(<context-write target="fileobject" scope="parent" key="5" valueType="integer" value="99"/>)"
        R"(<context-write target="ktm" scope="parent" key="6" valueType="integer" value="77"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    REQUIRE(state.had_blob);
    const std::uint8_t* b = state.last_blob_copy.bytes;
    CHECK(U32At(b, 1528) == kFoTargetFileStream);
    CHECK(U32At(b, 1600 + 32) == 1u);  // File Include
    CHECK(U32At(b, 1536 + 32) == 1u);  // FileStream Include propagated
    CHECK(U32At(b, 1400 + 32) == 1u);  // Parent FileObject Include at +1432
    const void* parent_ctx_ptr = PtrAt(b, 1400 + 24);
    CHECK(parent_ctx_ptr != nullptr);
    CHECK((reinterpret_cast<std::uintptr_t>(parent_ctx_ptr) & 0xFFFFFFFFull) != 1ull);
  }

  // 2. Event 3008 (FsLockFile): LockOwner ProcessConfig at +1424 (+1448 context_config.updates, +1456 Include, +1488 Token).
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="fs3008-owner" event="FsLockFile" action="notify">)"
        R"(<query kind="token" scope="lock-owner" properties="8"/>)"
        R"(<context-write target="process" scope="lock-owner" key="7" valueType="integer" value="11"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    const std::uint8_t* b = state.last_blob_copy.bytes;
    CHECK(U32At(b, 1488 + 32) == 1u);  // LockOwner Token Include at +1520
    CHECK(U32At(b, 1424 + 32) == 1u);  // LockOwner Process Include at +1456
    const void* owner_ctx_ptr = PtrAt(b, 1424 + 24);
    CHECK(owner_ctx_ptr != nullptr);
    CHECK((reinterpret_cast<std::uintptr_t>(owner_ctx_ptr) & 0xFFFFFFFFull) != 1ull);
  }

  // 3. Event 3009 (FsUnlockFile): LockOwner ProcessConfig at +1440 (+1464 context_config.updates, +1472 Include, +1504 Token).
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="fs3009-owner" event="FsUnlockFile" action="notify">)"
        R"(<query kind="token" scope="lock-owner" properties="8"/>)"
        R"(<context-write target="process" scope="lock-owner" key="8" valueType="integer" value="22"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    const std::uint8_t* b = state.last_blob_copy.bytes;
    CHECK(U32At(b, 1504 + 32) == 1u);  // LockOwner Token Include at +1536
    CHECK(U32At(b, 1440 + 32) == 1u);  // LockOwner Process Include at +1472
    const void* owner_ctx_ptr = PtrAt(b, 1440 + 24);
    CHECK(owner_ctx_ptr != nullptr);
    CHECK((reinterpret_cast<std::uintptr_t>(owner_ctx_ptr) & 0xFFFFFFFFull) != 1ull);
  }

  // 4. Event 4000 (VolumeMount): has no TargetFileObject in IRP_MJ_VOLUME_MOUNT;
  //    kCfgFileObjectIncludeOffset (+960) MUST remain 0 so wesp.sys RelatedObjectCollection
  //    does not abort notification construction on unavailable FileObject, while Volume
  //    at +1384 (+1416 Include) and Thread/Process remain included.
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="vol4000-mount" event="VolumeMount" action="notify"/>)"
        R"(</esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    const std::uint8_t* b = state.last_blob_copy.bytes;
    CHECK(U32At(b, kCfgThreadIncludeOffset) == 1u);
    CHECK(U32At(b, kCfgProcessIncludeOffset) == 1u);
    CHECK(U32At(b, kCfgFileObjectIncludeOffset) == 0u);
    CHECK(U32At(b, 1384 + kObjCfgIncludeRelOffset) == 1u);
  }

  session.Disconnect();
  g_sstate = nullptr;
}

TEST_CASE("G-03 IoBase value slots, G-04 AccessState slots, and G-08 nested domain slots") {
  using namespace esptool::esp;

  // G-03 / CA-M16 / CA-L04: All 19 minifilter I/O events expose all 5
  // ESP_IO_OPERATION_CONFIG base value slots AND all 4 requestor-thread-image
  // slots (+272/+336/+400/+464).
  constexpr std::array<std::uint32_t, 19> kIoEvents = {
      2000, 2001, 2002, 2003, 2004, 3000, 3001, 3002, 3003, 3004,
      3005, 3006, 3007, 3008, 3009, 4000, 4002, 5000, 6000,
  };
  for (const std::uint32_t ev : kIoEvents) {
    INFO("IO Event: " << ev);
    CHECK(ResolveEventValueSlot(ev, "IoFlags") != nullptr);
    CHECK(ResolveEventValueSlot(ev, "IrpFlags") != nullptr);
    CHECK(ResolveEventValueSlot(ev, "OperationFlags") != nullptr);
    CHECK(ResolveEventValueSlot(ev, "RequestorModeIsKernelMode") != nullptr);
    CHECK(ResolveEventValueSlot(ev, "IoPriorityHint") != nullptr);
    const auto rti_fs =
        ResolveEventFilterSlot(ev, kFilterCtorFileStream, "requestor-thread-image");
    const auto rti_f =
        ResolveEventFilterSlot(ev, kFilterCtorFile, "requestor-thread-image");
    const auto rti_v =
        ResolveEventFilterSlot(ev, kFilterCtorVolume, "requestor-thread-image");
    const auto rti_d =
        ResolveEventFilterSlot(ev, kFilterCtorDisk, "requestor-thread-image");
    REQUIRE(rti_fs.has_value());
    REQUIRE(rti_f.has_value());
    REQUIRE(rti_v.has_value());
    REQUIRE(rti_d.has_value());
    CHECK(rti_fs->mode_flags_offset == 272u);
    CHECK(rti_f->mode_flags_offset == 336u);
    CHECK(rti_v->mode_flags_offset == 400u);
    CHECK(rti_d->mode_flags_offset == 464u);
  }

  // G-04: All 6 AccessState fields on FoCreate(2000), FoOpen(2001), PipeCreate(5000), MailslotCreate(6000).
  struct AccessStateExpect {
    std::uint32_t ev;
    std::size_t base;
  };
  for (const AccessStateExpect& ex :
       {AccessStateExpect{2000, 1592}, AccessStateExpect{2001, 1576},
        AccessStateExpect{5000, 1528}, AccessStateExpect{6000, 1496}}) {
    INFO("AccessState Event: " << ex.ev);
    const auto* f = ResolveEventValueSlot(ex.ev, "AccessState.Flags");
    const auto* rem = ResolveEventValueSlot(ex.ev, "AccessState.RemainingDesiredAccess");
    const auto* prev = ResolveEventValueSlot(ex.ev, "AccessState.PreviouslyGrantedAccess");
    const auto* orig = ResolveEventValueSlot(ex.ev, "AccessState.OriginalGrantedAccess");
    const auto* sd = ResolveEventValueSlot(ex.ev, "AccessState.SecurityDescriptor");
    REQUIRE(f != nullptr);
    REQUIRE(rem != nullptr);
    REQUIRE(prev != nullptr);
    REQUIRE(orig != nullptr);
    REQUIRE(sd != nullptr);
    CHECK(f->filter_offset == ex.base);
    CHECK(rem->filter_offset == ex.base + 16);
    CHECK(prev->filter_offset == ex.base + 32);
    CHECK(orig->filter_offset == ex.base + 48);
    CHECK(sd->filter_offset == ex.base + 64);
    const auto subj = ResolveEventFilterSlot(ex.ev, kFilterCtorToken, "subject");
    REQUIRE(subj.has_value());
    CHECK(subj->mode_flags_offset == ex.base + 88);
  }

  // G-08: Nested domain slots across Thread, ProcessCreate, I/O, Volume/Pipe/Mailslot, Reg, Ob.
  CHECK(ResolveEventFilterSlot(1, kFilterCtorToken, "owning-process")->mode_flags_offset == 192);
  CHECK(ResolveEventFilterSlot(1000, kFilterCtorFileStream, "process-image")->mode_flags_offset == 128);
  CHECK(ResolveEventFilterSlot(1000, kFilterCtorProcess, "creator")->mode_flags_offset == 936);
  CHECK(ResolveEventFilterSlot(2002, kFilterCtorVolume, "fileobject-volume")->union_tag_value == kFoTargetVolume);
  CHECK(ResolveEventFilterSlot(2002, kFilterCtorPipe, "target")->union_tag_value == kFoTargetPipe);
  CHECK(ResolveEventFilterSlot(4000, kFilterCtorToken, "requestor")->mode_flags_offset == 600);
  CHECK(ResolveEventFilterSlot(5000, kFilterCtorToken, "requestor")->mode_flags_offset == 600);
  CHECK(ResolveEventFilterSlot(6000, kFilterCtorToken, "requestor")->mode_flags_offset == 600);
  CHECK(ResolveEventFilterSlot(7000, kFilterCtorRegistryKey, "result", {}, EspComparisonType::None, true)->mode_flags_offset == 256);
  CHECK(ResolveEventFilterSlot(7001, kFilterCtorRegistryKey, "result", {}, EspComparisonType::None, true)->mode_flags_offset == 208);
  CHECK(ResolveEventFilterSlot(7007, kFilterCtorKtm, "file-ktm")->mode_flags_offset == 256);
  CHECK(ResolveEventFilterSlot(8001, kFilterCtorToken, "source")->mode_flags_offset == 592);
  CHECK(ResolveEventFilterSlot(8001, kFilterCtorToken, "target-process")->mode_flags_offset == 984);
  CHECK(ResolveEventFilterSlot(7000, kFilterCtorFileStream, "actor-image")->mode_flags_offset == 808);
  CHECK(ResolveEventFilterSlot(7000, kFilterCtorProcess, "actor-thread-process")->mode_flags_offset == 288);
}

TEST_CASE("G-01 parent-chain fixes, G-06 objectFlags, G-07 ECP descriptors, G-12/G-13 rule install") {
  using namespace esptool::esp;
  SchemaMockState state;
  g_sstate = &state;
  EspApi api;
  BindSchemaMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue());

  // 1. G-01: scope="ancestors" defaults to walk flag 0x08 at depth 1 (not dead no-op),
  //    and parentDepth="3" attaches filter at depth 3 (not depth 1).
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="anc-walk" event="ProcessCreate" action="notify">)"
        R"(<filter type="process" scope="ancestors" property="20" op="contains" value="cmd.exe"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    const auto* head = static_cast<const EspProcessConfigRaw*>(
        PtrAt(state.last_blob_copy.bytes, kProcessParentConfigPtrRelOffset));
    REQUIRE(head != nullptr);
    CHECK(head->base.mode_flags == kProcessFlagFilterMatchAnyParent);
    CHECK(head->base.mode_flags == 0x08u);
    CHECK(head->base.object_config.filter != nullptr);
    CHECK(head->parent_process_config == nullptr);

    const auto doc3 = ParseRuleText(
        R"(<esptool><rule name="depth3" event="ProcessCreate" action="notify">)"
        R"(<filter type="process" scope="parent" parentDepth="3" parentFlags="0x09" property="6" op="gt" value="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc3.ok);
    REQUIRE(session.InstallRules(doc3.document) == InstallStatus::Complete);
    const auto* n1 = static_cast<const EspProcessConfigRaw*>(
        PtrAt(state.last_blob_copy.bytes, kProcessParentConfigPtrRelOffset));
    REQUIRE(n1 != nullptr);
    CHECK(n1->base.object_config.filter == nullptr);
    REQUIRE(n1->parent_process_config != nullptr);
    CHECK(n1->parent_process_config->base.object_config.filter == nullptr);
    REQUIRE(n1->parent_process_config->parent_process_config != nullptr);
    const auto* n3 = n1->parent_process_config->parent_process_config;
    CHECK(n3->base.object_config.filter != nullptr);
    CHECK(n3->base.mode_flags == 0x09u);
  }

  // 2. G-01: RuleDescriptor actor CurrentProcessConfig (+680, parent ptr +1064) on RegCreateKey (7000)
  //    AND parent <query>/<bind-property>/<context-write> + inclusion propagation.
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="reg-actor-parent" event="RegCreateKey" action="notify">)"
        R"(<and scope="ancestors" parentFlags="0x11" parentDepth="2" processFlags="0x02">)"
        R"(<filter type="process" property="20" op="contains" value="powershell.exe"/>)"
        R"(<filter type="process" property="6" op="gt" value="4"/>)"
        R"(</and>)"
        R"(<query kind="process" scope="parent" parentDepth="2" properties="6,20"/>)"
        R"(<bind-property target="process" scope="parent" parentDepth="2" property="6" key="88"/>)"
        R"(<context-write target="process" scope="parent" parentDepth="2" key="3" valueType="integer" value="5"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(session.InstallRules(doc.document) == InstallStatus::Complete);
    const auto* desc_bytes =
        reinterpret_cast<const std::uint8_t*>(&state.last_rule_desc);
    CHECK(U32At(desc_bytes, 680) == 0x02u);  // child CurrentProcessConfig Flags
    CHECK(U32At(desc_bytes, 680 + kObjCfgIncludeRelOffset) == 1u);  // propagated!
    const auto* p1 = static_cast<const EspProcessConfigRaw*>(PtrAt(desc_bytes, 680 + 384));
    REQUIRE(p1 != nullptr);
    CHECK(p1->base.object_config.include_in_notification == 1u);
    REQUIRE(p1->parent_process_config != nullptr);
    const auto* p2 = p1->parent_process_config;
    CHECK(p2->base.mode_flags == 0x11u);
    CHECK(p2->base.object_config.filter != nullptr);
    CHECK(p2->base.object_config.include_in_notification == 1u);
    CHECK(p2->base.properties_count == 2u);
    CHECK(p2->base.object_config.bindings_count == 1u);
    CHECK(p2->base.object_config.context_config.updates_count == 1u);
  }

  // 3. G-01: ObCreateHandle (8000) parent-chain sets union tag +0 = 2, and
  //    ObDuplicateHandle (8001) supports scope="source-parent" (+528+384).
  {
    const auto ob8000 = ParseRuleText(
        R"(<esptool><rule name="ob8000-p" event="ObCreateHandle" action="notify">)"
        R"(<filter type="process" scope="parent" property="6" op="gt" value="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ob8000.ok);
    REQUIRE(session.InstallRules(ob8000.document) == InstallStatus::Complete);
    CHECK(U32At(state.last_blob_copy.bytes, 0) == 2u);  // TargetObjectType = Process
    CHECK(PtrAt(state.last_blob_copy.bytes, 8 + 384) != nullptr);

    const auto ob8001 = ParseRuleText(
        R"(<esptool><rule name="ob8001-sp" event="ObDuplicateHandle" action="notify">)"
        R"(<filter type="process" scope="source-parent" property="6" op="gt" value="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ob8001.ok);
    REQUIRE(session.InstallRules(ob8001.document) == InstallStatus::Complete);
    CHECK(PtrAt(state.last_blob_copy.bytes, 528 + 384) != nullptr);

    // Union-tag conflict atomicity (#20 Finding 2): TargetObjectType=1 (Thread)
    // must NOT have Thread.Flags at +8 mutated when a conflicting Process
    // scope="parent" filter with objectFlags="0x01" fails closed.
    RuleDescriptor conflict_desc{};
    const auto ob8000_thread = ParseRuleText(
        R"(<esptool><rule name="ob8000-thr" event="ObCreateHandle" action="notify">)"
        R"(<filter type="thread" property="1" op="gt" value="0"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ob8000_thread.ok);
    REQUIRE(session.AttachFilterToDescriptor(
                conflict_desc, ob8000_thread.document.rules[0],
                Filter{reinterpret_cast<void*>(0x6001)}) == kOk);
    auto* conflict_blob = static_cast<FoIoConfigBlob*>(
        PtrAt(&conflict_desc, kRuleEventConfigPtrOffset));
    REQUIRE(conflict_blob != nullptr);
    REQUIRE(U32At(conflict_blob->bytes, 0) == 1u);
    REQUIRE(U32At(conflict_blob->bytes, 8) == 0u);
    const auto ob8000_parent_conflict = ParseRuleText(
        R"(<esptool><rule name="ob8000-p-conf" event="ObCreateHandle" action="notify">)"
        R"(<filter type="process" scope="parent" objectFlags="0x01" property="6" op="gt" value="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ob8000_parent_conflict.ok);
    const auto resolved_p =
        ResolveEventFilterSlot(kEventObCreateHandle, kFilterCtorProcess, "parent");
    REQUIRE(resolved_p.has_value());
    CHECK(session.AttachParentChainProcessFilter(
              conflict_desc, conflict_blob, *resolved_p,
              Filter{reinterpret_cast<void*>(0x6002)},
              ob8000_parent_conflict.document.rules[0].filter) == kInvalidArg);
    CHECK(U32At(conflict_blob->bytes, 0) == 1u);
    CHECK(U32At(conflict_blob->bytes, 8) == 0u);
    CHECK(PtrAt(conflict_blob->bytes, 8 + 384) == nullptr);
  }

  // 4. G-06: skipIfAbsent="true" accepted on Thread/Process/Token/FileStream/FileObject/Disk/Ktm,
  //    rejected fail-closed on Pipe/Volume/Desktop/Mailslot/RegistryKey/RegistryKeyObject.
  {
    const auto ok_skip = ParseRuleText(
        R"(<esptool><rule name="skip-ok" event="FoCreate" action="notify">)"
        R"(<filter type="thread" scope="requestor" skipIfAbsent="true" property="1" op="gt" value="0"/>)"
        R"(<filter type="fileobject" skipIfAbsent="true" property="1" op="contains" value="test"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ok_skip.ok);
    REQUIRE(session.InstallRules(ok_skip.document) == InstallStatus::Complete);
    CHECK(U32At(state.last_blob_copy.bytes, 16) == 1u);
    CHECK(U32At(state.last_blob_copy.bytes, 928) == 1u);

    const auto bad_pipe = ParseRuleText(
        R"(<esptool><rule name="skip-pipe" event="PipeCreate" action="notify">)"
        R"(<filter type="pipe" skipIfAbsent="true" property="1" op="contains" value="p"/>)"
        R"(</rule></esptool>)");
    REQUIRE(bad_pipe.ok);
    CHECK(session.InstallRules(bad_pipe.document) == InstallStatus::Failed);

    const auto bad_vol = ParseRuleText(
        R"(<esptool><rule name="skip-vol" event="VolumeDismount" action="notify">)"
        R"(<filter type="volume" skipIfAbsent="true" property="1" op="contains" value="C"/>)"
        R"(</rule></esptool>)");
    REQUIRE(bad_vol.ok);
    CHECK(session.InstallRules(bad_vol.document) == InstallStatus::Failed);

    const auto bad_reg = ParseRuleText(
        R"(<esptool><rule name="skip-reg" event="RegCreateKey" action="notify">)"
        R"(<filter type="registry" skipIfAbsent="true" property="1" op="contains" value="Software"/>)"
        R"(</rule></esptool>)");
    REQUIRE(bad_reg.ok);
    CHECK(session.InstallRules(bad_reg.document) == InstallStatus::Failed);
  }

  // 5. G-07 ECP descriptors, G-12 RemoteClient/RegValueQuery standalone Include, G-13 ByteRange lengthKey.
  {
    const auto ecp_rc = ParseRuleText(
        R"(<esptool><rule name="ecp-rc" event="FoCreate" action="notify">)"
        R"(<include-value field="EcpList" ecpGuid="{11111111-2222-3333-4444-555555555555}" includeEcpContext="true"/>)"
        R"(<include-value field="EcpList" ecpGuid="{22222222-3333-4444-5555-666666666666}" includeEcpContext="false"/>)"
        R"(<include-value field="RemoteClient.IpAddress"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ecp_rc.ok);
    REQUIRE(session.InstallRules(ecp_rc.document) == InstallStatus::Complete);
    const std::uint8_t* b = state.last_blob_copy.bytes;
    CHECK(U32At(b, 1480 + 8) == 2u);
    const auto* descs = static_cast<const EspEcpDescriptorConfigRaw*>(PtrAt(b, 1480 + 16));
    REQUIRE(descs != nullptr);
    CHECK(descs[0].include_in_notification == 1u);
    CHECK(descs[0].include_ecp_context == 1u);
    CHECK(descs[1].include_in_notification == 1u);
    CHECK(descs[1].include_ecp_context == 0u);
    CHECK(U32At(b, 1584) == 1u);  // RemoteClient.IncludeInNotification

    const auto reg_inc = ParseRuleText(
        R"(<esptool><rule name="reg-vq-inc" event="RegSetValueKey" action="notify">)"
        R"(<include-value field="OldData.DataType"/>)"
        R"(<include-value field="NewData.DataSize"/>)"
        R"(</rule></esptool>)");
    REQUIRE(reg_inc.ok);
    REQUIRE(session.InstallRules(reg_inc.document) == InstallStatus::Complete);
    CHECK(U32At(state.last_blob_copy.bytes, 272) == 1u);
    CHECK(U32At(state.last_blob_copy.bytes, 336) == 1u);

    const auto br_doc = ParseRuleText(
        R"(<esptool><rule name="br-len-only" event="FoRead" action="notify">)"
        R"(<bind-property field="ReadRange" lengthKey="77"/>)"
        R"(</rule></esptool>)");
    REQUIRE(br_doc.ok);
    REQUIRE(session.InstallRules(br_doc.document) == InstallStatus::Complete);
    std::uint64_t off_k = 0;
    std::uint64_t len_k = 0;
    std::memcpy(&off_k, state.last_blob_copy.bytes + 1384 + 8, sizeof(off_k));
    std::memcpy(&len_k, state.last_blob_copy.bytes + 1384 + 16, sizeof(len_k));
    CHECK(off_k == 0u);
    CHECK(len_k == 77u);
  }

  // 6. CA-M19: modifyKind override is validated against the event's supported
  //    ESP_EVENT_MODIFY kind.
  {
    const auto bad_mk = ParseRuleText(
        R"(<esptool><rule name="mk-bad" event="FoCreate" action="notify" modifyKind="1">)"
        R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
        R"(</rule></esptool>)");
    REQUIRE(bad_mk.ok);
    CHECK(session.InstallRules(bad_mk.document) == InstallStatus::Failed);

    const auto mk_no_mod = ParseRuleText(
        R"(<esptool><rule name="mk-nomod" event="FoCreate" action="notify" modifyKind="3"/></esptool>)");
    REQUIRE(mk_no_mod.ok);
    CHECK(session.InstallRules(mk_no_mod.document) == InstallStatus::Failed);

    const auto ok_mk = ParseRuleText(
        R"(<esptool><rule name="mk-ok" event="FoCreate" action="notify" modifyKind="3">)"
        R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
        R"(</rule></esptool>)");
    REQUIRE(ok_mk.ok);
    CHECK(session.InstallRules(ok_mk.document) == InstallStatus::Complete);
  }

  // 7. CA-M21: Sibling <filter scope="parent"> roots AND-fold cleanly,
  //    and objectFlags on parent nested Token applies to sub_bytes (+64).
  {
    const auto sib_parent = ParseRuleText(
        R"(<esptool><rule name="sib-p" event="ProcessCreate" action="notify">)"
        R"(<filter type="process" scope="parent" property="6" op="gt" value="4"/>)"
        R"(<filter type="process" scope="parent" property="13" op="eq" value="1"/>)"
        R"(<filter type="token" scope="parent" skipIfAbsent="true" property="11" op="ge" value="0x2000"/>)"
        R"(</rule></esptool>)");
    REQUIRE(sib_parent.ok);
    REQUIRE(session.InstallRules(sib_parent.document) ==
            InstallStatus::Complete);
    const auto* p1 = static_cast<const EspProcessConfigRaw*>(
        PtrAt(state.last_blob_copy.bytes, 384));
    REQUIRE(p1 != nullptr);
    CHECK(p1->base.object_config.filter != nullptr);
    CHECK(p1->token_config.mode_flags == 1u);
    CHECK(p1->token_config.object_config.filter != nullptr);
  }

  // 8. CA-H17: Transitive multi-level subrules (A -> B -> C) stay live and
  //    escalate DocumentRequiredQueueLifetime to Persisted (3).
  {
    const auto nested_sub = ParseRuleText(
        R"(<esptool>)"
        R"(<rule name="leaf_c" event="ProcessCreate" subrule="true" action="notify"/>)"
        R"(<rule name="mid_b" event="ProcessCreate" subrule="true" action="match-subrules"><subrule ref="leaf_c"/></rule>)"
        R"(<rule name="top_a" event="ProcessCreate" lifetime="persisted" action="match-subrules"><subrule ref="mid_b"/></rule>)"
        R"(</esptool>)");
    REQUIRE(nested_sub.ok);
    CHECK(DocumentRequiredQueueLifetime(nested_sub.document) ==
          kEventQueueLifetimePersisted);
    const std::size_t rules_before = session.InstalledRules().size();
    REQUIRE(session.InstallRules(nested_sub.document) ==
            InstallStatus::Complete);
    // All 3 rules (leaf_c, mid_b, top_a) must remain tracked (grandchild not closed).
    CHECK(session.InstalledRules().size() - rules_before == 3u);
  }

  // 9. CA-H17: Failed/mismatched EspGetRuleId closes handle and does NOT commit.
  {
    REQUIRE(api.BindExport(
        "EspGetRuleId",
        reinterpret_cast<FARPROC>(+[](void**, Guid* out) -> EspResult {
          *out = Guid{};  // Null GUID -> rejected!
          return kOk;
        })));
    const auto bad_id_doc = ParseRuleText(
        R"(<esptool><rule name="null-id" event="ProcessCreate" action="notify"/></esptool>)");
    REQUIRE(bad_id_doc.ok);
    const std::size_t before = session.InstalledRules().size();
    CHECK(session.InstallRules(bad_id_doc.document) == InstallStatus::Failed);
    CHECK(session.InstalledRules().size() == before);
  }

  session.Disconnect();
  g_sstate = nullptr;
}

TEST_CASE("P5-WRE-08: IsValidDomainObjectFlags matches espclient.dll across all 14 domain object configs") {
  using namespace esptool::esp;

  // 1. 6 single-flag SKIP_IF_OBJECT_ABSENT configs accept strictly Flags < 2 (0 or 1).
  constexpr std::array<std::int32_t, 6> kSingleFlagCtors = {
      kFilterCtorThread,     kFilterCtorToken, kFilterCtorFileObject,
      kFilterCtorFileStream, kFilterCtorDisk,  kFilterCtorKtm,
  };
  for (const std::int32_t ctor : kSingleFlagCtors) {
    INFO("Single-flag ctor: " << ctor);
    CHECK(IsValidDomainObjectFlags(ctor, 0x00u));
    CHECK(IsValidDomainObjectFlags(ctor, kObjFlagSkipIfObjectAbsent));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x02u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x04u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x08u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x10u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x1Fu));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x20u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0xFFFFFFFFu));
  }

  // 2. ESP_PROCESS_CONFIG accepts 0x00..0x1F with 0x08 & 0x10 mutually exclusive.
  for (std::uint32_t flags = 0x00u; flags <= 0x3Fu; ++flags) {
    INFO("Process flags: " << flags);
    const bool expected = (flags < 0x20u) && ((flags & 0x18u) != 0x18u);
    CHECK(IsValidDomainObjectFlags(kFilterCtorProcess, flags) == expected);
  }
  CHECK_FALSE(IsValidDomainObjectFlags(kFilterCtorProcess, 0xFFFFFFFFu));

  // 3. Remaining 7 domain object configs enforce Flags == 0 strictly.
  constexpr std::array<std::int32_t, 7> kZeroFlagCtors = {
      kFilterCtorFile,        kFilterCtorVolume,
      kFilterCtorRegistryKey, kFilterCtorRegistryKeyObject,
      kFilterCtorDesktop,     kFilterCtorPipe,
      kFilterCtorMailslot,
  };
  for (const std::int32_t ctor : kZeroFlagCtors) {
    INFO("Zero-flag ctor: " << ctor);
    CHECK(IsValidDomainObjectFlags(ctor, 0x00u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x01u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x02u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x08u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x10u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x20u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0xFFFFFFFFu));
  }

  // Non-domain constructors (Client, Event, Untyped) also reject non-zero flags.
  for (const std::int32_t ctor :
       {kFilterCtorUntyped, kFilterCtorClient, kFilterCtorEvent}) {
    CHECK(IsValidDomainObjectFlags(ctor, 0x00u));
    CHECK_FALSE(IsValidDomainObjectFlags(ctor, 0x01u));
  }
}
