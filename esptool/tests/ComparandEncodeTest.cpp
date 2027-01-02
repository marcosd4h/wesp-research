#include <doctest.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>

#include "esp/EspApi.h"
#include "esp/EspCatalog.h"
#include "esp/EspComparandEncode.h"
#include "esp/EspSession.h"
#include "model/RuleDocument.h"
#include "model/RuleParser.h"

using namespace esptool::esp;
using esptool::model::FilterKind;
using esptool::model::FilterNode;
using esptool::model::ParseRuleText;

namespace {

struct FilterFoldMock {
  int next_handle = 0x7000;
  int created_handles = 0;
  int closed_handles = 0;
  int binary_combines = 0;
  int typed_calls = 0;
  int fail_typed_call = 0;
  int untyped_filter_calls = 0;
  int last_untyped_cmp = 0;

  void* AllocHandle() noexcept {
    ++created_handles;
    return reinterpret_cast<void*>(static_cast<std::uintptr_t>(++next_handle));
  }
};

FilterFoldMock* g_fmock = nullptr;

EspResult __fastcall MockReg(ClientRegisterDescriptor*) { return kOk; }
EspResult __fastcall MockConn(Guid*, void** out) {
  *out = reinterpret_cast<void*>(0x1001ull);
  return kOk;
}
EspResult __fastcall MockNoopClose(void**) { return kOk; }
EspResult __fastcall MockUnreg(Guid*) { return kOk; }
EspResult __fastcall MockQueue(void**, void*, void** out) {
  *out = reinterpret_cast<void*>(0x1002ull);
  return kOk;
}
EspResult __fastcall MockCreateTyped(int, int, const void*, void** out) {
  if (++g_fmock->typed_calls == g_fmock->fail_typed_call) return kInvalidArg;
  *out = g_fmock->AllocHandle();
  return kOk;
}
EspResult __fastcall MockCreateUntyped(int cmp, const void*, void** out) {
  ++g_fmock->untyped_filter_calls;
  g_fmock->last_untyped_cmp = cmp;
  *out = g_fmock->AllocHandle();
  return kOk;
}
EspResult __fastcall MockCombine(void**, void**, void** out) {
  ++g_fmock->binary_combines;
  *out = g_fmock->AllocHandle();
  return kOk;
}
EspResult __fastcall MockCloseFilter(void**) {
  ++g_fmock->closed_handles;
  return kOk;
}
EspResult __fastcall MockCreateRuleOk(RuleDescriptor*, void** out) {
  *out = reinterpret_cast<void*>(0x2001ull);
  return kOk;
}
EspResult __fastcall MockUpdateRulesOk(void**, unsigned, unsigned,
                                       const RuleUpdateEntry*) {
  return kOk;
}

void BindFoldMock(EspApi& api) {
  (void)api.BindExport("EspRegisterClient", reinterpret_cast<FARPROC>(&MockReg));
  (void)api.BindExport("EspConnectClient", reinterpret_cast<FARPROC>(&MockConn));
  (void)api.BindExport("EspDisconnectClient",
                       reinterpret_cast<FARPROC>(&MockNoopClose));
  (void)api.BindExport("EspUnregisterClient",
                       reinterpret_cast<FARPROC>(&MockUnreg));
  (void)api.BindExport("EspCreateEventQueue",
                       reinterpret_cast<FARPROC>(&MockQueue));
  (void)api.BindExport("EspCloseEventQueue",
                       reinterpret_cast<FARPROC>(&MockNoopClose));
  (void)api.BindExport("EspCreateFilter",
                       reinterpret_cast<FARPROC>(&MockCreateUntyped));
  for (std::size_t i = 1; i < kTypedFilterExports.size(); ++i) {
    (void)api.BindExport(kTypedFilterExports[i],
                         reinterpret_cast<FARPROC>(&MockCreateTyped));
  }
  (void)api.BindExport("EspCreateAndFilter",
                       reinterpret_cast<FARPROC>(&MockCombine));
  (void)api.BindExport("EspCreateOrFilter",
                       reinterpret_cast<FARPROC>(&MockCombine));
  (void)api.BindExport("EspCreateXorFilter",
                       reinterpret_cast<FARPROC>(&MockCombine));
  (void)api.BindExport("EspCreateNotFilter",
                       reinterpret_cast<FARPROC>(&MockNoopClose));
  (void)api.BindExport("EspCloseFilter",
                       reinterpret_cast<FARPROC>(&MockCloseFilter));
  (void)api.BindExport("EspCreateRule",
                       reinterpret_cast<FARPROC>(&MockCreateRuleOk));
  (void)api.BindExport("EspCloseRule",
                       reinterpret_cast<FARPROC>(&MockNoopClose));
  (void)api.BindExport("EspUpdateRules",
                       reinterpret_cast<FARPROC>(&MockUpdateRulesOk));
}

}  // namespace

TEST_CASE("EncodeFilterComparand encodes all 18 official ESP_COMPARISON_TYPE structs and rejects Comparand 0") {
  ComparandArena arena;
  EncodedComparand enc{};

  void* const fake_int_col = reinterpret_cast<void*>(0xAA01ull);
  void* const fake_str_col = reinterpret_cast<void*>(0xAA02ull);
  void* const fake_bin_col = reinterpret_cast<void*>(0xAA03ull);
  const CollectionResolverFn resolver =
      [&](const FilterNode&, std::uint32_t expected_type, void*& out_col) {
        if (expected_type == kCollectionTypeInteger) {
          out_col = fake_int_col;
          return true;
        }
        if (expected_type == kCollectionTypeString) {
          out_col = fake_str_col;
          return true;
        }
        if (expected_type == kCollectionTypeBinary) {
          out_col = fake_bin_col;
          return true;
        }
        return false;
      };

  // Comparand 0 is always rejected fail-closed.
  {
    FilterNode bad;
    bad.type = kFilterCtorProcess;
    bad.propertyId = 20;
    bad.hasComparand = true;
    bad.comparand = 0;
    bad.value = "x";
    CHECK(EncodeFilterComparand(bad, arena, enc, resolver) == kInvalidArg);
  }

  // 1: CONTEXT_KEY (64B) on Process context key (0x80000005).
  {
    FilterNode n;
    n.type = kFilterCtorProcess;
    n.propertyId = ESP_PROCESS_PROPERTY_ID_CONTEXT_KEY(5);
    n.opName = "exists";
    REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::ContextKey);
    CHECK(enc.payload_size == 64);
    CHECK((reinterpret_cast<std::uintptr_t>(enc.payload) & 7u) == 0u);
    CHECK(static_cast<const EspContextKeyComparisonRaw*>(enc.payload)
              ->comparison_type == 1u);

    // ContextKey on FFI 3 (type == 0) returns kNotImplemented.
    FilterNode untyped_ctx;
    untyped_ctx.type = 0;
    untyped_ctx.comparandType = 1;
    untyped_ctx.opName = "exists";
    CHECK(EncodeFilterComparand(untyped_ctx, arena, enc, resolver) ==
          kNotImplemented);
  }

  // 2: BOOL (16B).
  {
    FilterNode n;
    n.type = kFilterCtorProcess;
    n.propertyId = 11;  // IS_WOW64
    n.opName = "ne";
    n.value = "true";
    REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Bool);
    CHECK(enc.payload_size == 16);
    const auto* raw = static_cast<const EspBoolComparisonRaw*>(enc.payload);
    CHECK(raw->comparison_type == 2u);
    CHECK(raw->source_type == kEspValueSourceRaw);
    CHECK(raw->raw_or_binding_key == 1u);
  }

  // 3: INTEGER (56B) with all 9 numerical transforms (1..9), all 11 ops (1..11),
  // and divide/modulo-by-zero rejection.
  {
    FilterNode n;
    n.type = kFilterCtorProcess;
    n.propertyId = 6;  // PID
    n.opName = "all_bits_set";
    REQUIRE(ParseNumericalTransformSpecs(
        "add:1,sub:2,mul:3,div:4,mod:5,bitand:6,bitor:7,bitxor:8,bitnot",
        n.lhsTransforms));
    REQUIRE(ParseNumericalTransformSpecs("bitnot", n.rhsTransforms));
    n.value = "0x10";
    REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Integer);
    CHECK(enc.payload_size == 56);
    const auto* raw = static_cast<const EspIntegerComparisonRaw*>(enc.payload);
    CHECK(raw->comparison_type == 7u);
    REQUIRE(raw->lhs_transform_list.transforms_count == 9u);
    for (std::uint32_t t = 1; t <= 9; ++t) {
      CHECK(raw->lhs_transform_list.transforms[t - 1].type == t);
      if (t < 9) {
        CHECK(raw->lhs_transform_list.transforms[t - 1].value == t);
      } else {
        CHECK(raw->lhs_transform_list.transforms[t - 1].value == 0u);
      }
    }
    CHECK(raw->u.value.transform_list.transforms_count == 1u);
    CHECK(raw->u.value.transform_list.transforms[0].type ==
          kEspTransformBitwiseNot);

    // Exercise integer ops 1..10 (value) and op 11 (IS_IN_COLLECTION).
    for (int op = 1; op <= 10; ++op) {
      FilterNode op_node;
      op_node.type = kFilterCtorProcess;
      op_node.propertyId = 6;
      op_node.hasComparand = true;
      op_node.comparand = op;
      op_node.value = "42";
      REQUIRE(EncodeFilterComparand(op_node, arena, enc, resolver) == kOk);
      CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
                ->comparison_type == static_cast<std::uint32_t>(op));
    }
    FilterNode int_col;
    int_col.type = kFilterCtorProcess;
    int_col.propertyId = 6;
    int_col.collectionName = "pids";
    REQUIRE(EncodeFilterComparand(int_col, arena, enc, resolver) == kOk);
    CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
              ->comparison_type == 11u);
    CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
              ->u.collection == fake_int_col);

    std::vector<esptool::model::NumericTransformSpec> bad_div;
    CHECK_FALSE(ParseNumericalTransformSpecs("div:0", bad_div));
    CHECK_FALSE(ParseNumericalTransformSpecs("mod:0", bad_div));
  }

  // 4: STRING (32B): +12 case_sensitive == 1 when caseSensitive=true, 0 when
  // caseInsensitive/default, op="contains" wildcard escaping, and collection (4).
  {
    CHECK(offsetof(EspStringComparisonRaw, u) +
              offsetof(EspStringValueSourceRaw, case_sensitive) ==
          12);

    FilterNode n;
    n.type = kFilterCtorProcess;
    n.propertyId = 1;  // COMMAND_LINE
    n.opName = "contains";
    n.caseSensitive = true;
    n.value = "a*b?c|d";
    REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::String);
    CHECK(enc.payload_size == 32);
    const auto* raw = static_cast<const EspStringComparisonRaw*>(enc.payload);
    CHECK(raw->comparison_type == 3u);
    CHECK(raw->u.value.case_sensitive == 1u);
    std::uint32_t cs_at_12 = 0;
    std::memcpy(&cs_at_12, static_cast<const std::byte*>(enc.payload) + 12,
                sizeof(cs_at_12));
    CHECK(cs_at_12 == 1u);
    CHECK(std::wstring_view(raw->u.value.u.raw.buffer,
                            raw->u.value.u.raw.byte_length / sizeof(wchar_t)) ==
          L"*a|*b|?c||d*");

    FilterNode n_ci;
    n_ci.type = kFilterCtorProcess;
    n_ci.propertyId = 1;
    n_ci.opName = "eq";
    n_ci.caseSensitive = false;
    n_ci.value = "cmd.exe";
    REQUIRE(EncodeFilterComparand(n_ci, arena, enc, resolver) == kOk);
    std::memcpy(&cs_at_12, static_cast<const std::byte*>(enc.payload) + 12,
                sizeof(cs_at_12));
    CHECK(cs_at_12 == 0u);

    FilterNode str_col;
    str_col.type = kFilterCtorProcess;
    str_col.propertyId = 20;
    str_col.collectionName = "paths";
    REQUIRE(EncodeFilterComparand(str_col, arena, enc, resolver) == kOk);
    CHECK(static_cast<const EspStringComparisonRaw*>(enc.payload)
              ->comparison_type == 4u);
    CHECK(static_cast<const EspStringComparisonRaw*>(enc.payload)
              ->u.collection == fake_str_col);
  }

  // 5: STRING_LIST (40B): File:17 ADS_NAMES with CONTAINS (1) & DOES_NOT_CONTAIN (2).
  {
    for (const auto [op_str, exp_op] :
         {std::pair{"contains", kEspListContains},
          std::pair{"does_not_contain", kEspListDoesNotContain}}) {
      FilterNode n;
      n.type = kFilterCtorFile;
      n.propertyId = 17;
      n.opName = op_str;
      n.value = "*Zone.Identifier*";
      REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
      CHECK(enc.comparison_type == EspComparisonType::StringList);
      CHECK(enc.payload_size == 40);
      const auto* raw =
          static_cast<const EspStringListComparisonShape*>(enc.payload);
      CHECK(raw->comparison_type == exp_op);
      CHECK(raw->string.comparison_type == 3u);
    }
  }

  // 6: BINARY (48B): File:1 FILE_ID_128.
  {
    FilterNode n;
    n.type = kFilterCtorFile;
    n.propertyId = 1;
    n.opName = "eq";
    n.value = "0x0102030405060708090a0b0c0d0e0f10";
    REQUIRE(EncodeFilterComparand(n, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Binary);
    CHECK(enc.payload_size == 48);
    CHECK(static_cast<const EspBinaryComparisonRaw*>(enc.payload)
              ->u.value.u.raw.byte_length == 16u);
  }

  // 7: EA_LIST (104B) & 8: ECP_LIST (120B): both 1=CONTAINS and 2=DOES_NOT_CONTAIN.
  {
    for (const auto [op_str, exp_op] :
         {std::pair{"contains", kEspListContains},
          std::pair{"does_not_contain", kEspListDoesNotContain}}) {
      FilterNode ea;
      ea.type = 0;
      ea.field = "ExtendedAttributes";
      ea.opName = op_str;
      ea.eaName = "MyEa";
      ea.eaValue = "0x4142";
      REQUIRE(EncodeFilterComparand(ea, arena, enc, resolver) == kOk);
      CHECK(enc.comparison_type == EspComparisonType::EaList);
      CHECK(enc.payload_size == 104);
      CHECK(static_cast<const EspEaListComparisonRaw*>(enc.payload)
                ->comparison_type == exp_op);

      FilterNode ecp;
      ecp.type = 0;
      ecp.field = "EcpList";
      ecp.opName = op_str;
      ecp.ecpGuid = "{11111111-2222-3333-4444-555555555555}";
      ecp.ecpIsFromUserMode = true;
      REQUIRE(EncodeFilterComparand(ecp, arena, enc, resolver) == kOk);
      CHECK(enc.comparison_type == EspComparisonType::EcpList);
      CHECK(enc.payload_size == 120);
      CHECK(static_cast<const EspEcpListComparisonRaw*>(enc.payload)
                ->comparison_type == exp_op);
    }
  }

  // 9: BYTE_RANGE (24B) + zero-length and u64 overflow rejection.
  {
    FilterNode br;
    br.type = 0;
    br.comparandType = 9;
    br.opName = "overlaps";
    br.hasByteRange = true;
    br.rangeOffset = 4096;
    br.rangeLength = 8192;
    REQUIRE(EncodeFilterComparand(br, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::ByteRange);
    CHECK(enc.payload_size == 24);

    br.rangeLength = 0;
    CHECK(EncodeFilterComparand(br, arena, enc, resolver) == kInvalidArg);
    br.rangeOffset = std::numeric_limits<std::uint64_t>::max() - 10;
    br.rangeLength = 20;
    CHECK(EncodeFilterComparand(br, arena, enc, resolver) == kInvalidArg);
  }

  // 10: REG_DATA (64B).
  {
    FilterNode rd;
    rd.type = 0;
    rd.field = "NewData";
    rd.regDataType = 2;
    rd.opName = "contains";
    rd.value = "RunOnce";
    REQUIRE(EncodeFilterComparand(rd, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::RegData);
    CHECK(enc.payload_size == 64);
  }

  // 11: SID (16B), 12: TOKEN_GROUPS (80B), 13: TOKEN_PRIVILEGES (112B).
  {
    FilterNode sid;
    sid.type = kFilterCtorToken;
    sid.propertyId = 10;  // USER_SID
    sid.sidFormat = 3;
    sid.value = "S-1-5-18";
    REQUIRE(EncodeFilterComparand(sid, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Sid);
    CHECK(enc.payload_size == 16);

    for (const auto [op_str, exp_op] :
         {std::pair{"contains", kEspListContains},
          std::pair{"does_not_contain", kEspListDoesNotContain}}) {
      FilterNode tg;
      tg.type = kFilterCtorToken;
      tg.propertyId = 4;  // ESP_TOKEN_PROPERTY_ID_GROUPS
      tg.opName = op_str;
      tg.value = "S-1-5-32-544";
      tg.tokenAttributes = "all_bits_set:0x4";
      REQUIRE(EncodeFilterComparand(tg, arena, enc, resolver) == kOk);
      CHECK(enc.comparison_type == EspComparisonType::TokenGroups);
      CHECK(enc.payload_size == 80);
      CHECK(static_cast<const EspTokenGroupsComparisonRaw*>(enc.payload)
                ->comparison_type == exp_op);

      FilterNode tp;
      tp.type = kFilterCtorToken;
      tp.propertyId = 7;  // ESP_TOKEN_PROPERTY_ID_PRIVILEGES
      tp.opName = op_str;
      tp.value = "SeDebugPrivilege";
      REQUIRE(EncodeFilterComparand(tp, arena, enc, resolver) == kOk);
      CHECK(enc.comparison_type == EspComparisonType::TokenPrivileges);
      CHECK(enc.payload_size == 112);
      CHECK(static_cast<const EspTokenPrivilegesComparisonRaw*>(enc.payload)
                ->comparison_type == exp_op);
    }
  }

  // 14: PATH (40B): ESP_PATH_FORMAT 1=DOS and 2=NT on FFI 3 (type == 0),
  // rejected on FFI 4..18 (Process:20).
  {
    FilterNode dos_path;
    dos_path.type = 0;
    dos_path.field = "ImagePath";
    dos_path.pathFormat = 1;  // 1 = ESP_PATH_FORMAT_DOS
    dos_path.opName = "match";
    dos_path.value = "C:\\Windows\\System32\\*.dll";
    REQUIRE(EncodeFilterComparand(dos_path, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Path);
    CHECK(enc.payload_size == 40);
    CHECK(static_cast<const EspPathComparisonRaw*>(enc.payload)->format == 1u);

    FilterNode ok_path;
    ok_path.type = 0;
    ok_path.field = "ImagePath";
    ok_path.pathFormat = 2;  // 2 = ESP_PATH_FORMAT_NT
    ok_path.opName = "match";
    ok_path.value = "*\\evil.sys";
    REQUIRE(EncodeFilterComparand(ok_path, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::Path);
    CHECK(enc.payload_size == 40);
    CHECK(static_cast<const EspPathComparisonRaw*>(enc.payload)->format == 2u);

    FilterNode bad_path;
    bad_path.type = kFilterCtorProcess;
    bad_path.propertyId = 20;
    bad_path.comparandType = 14;
    bad_path.value = "*cmd.exe";
    CHECK(EncodeFilterComparand(bad_path, arena, enc, resolver) == kInvalidArg);
  }

  // 15: NETWORK_IP_ADDRESS (56B) using BINARY collection & 16: NETWORK_PORT (16B) using INTEGER collection.
  {
    FilterNode ip;
    ip.type = 0;
    ip.field = "RemoteClient.IpAddress";
    ip.collectionName = "ips";
    REQUIRE(EncodeFilterComparand(ip, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::NetworkIpAddress);
    CHECK(enc.payload_size == 56);
    CHECK(static_cast<const EspNetworkIpAddressComparisonRaw*>(enc.payload)
              ->u.collection == fake_bin_col);

    FilterNode subnet;
    subnet.type = 0;
    subnet.field = "RemoteClient.IpAddress";
    subnet.value = "10.0.0.0/8";
    REQUIRE(EncodeFilterComparand(subnet, arena, enc, resolver) == kOk);
    CHECK(static_cast<const EspNetworkIpAddressComparisonRaw*>(enc.payload)
              ->u.range.range_type == 2u);

    FilterNode port;
    port.type = 0;
    port.field = "RemoteClient.Port";
    port.collectionName = "ports";
    REQUIRE(EncodeFilterComparand(port, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::NetworkPort);
    CHECK(enc.payload_size == 16);
    CHECK(static_cast<const EspNetworkPortComparisonRaw*>(enc.payload)
              ->u.collection == fake_int_col);
  }

  // 17: MEMORY_ADDRESS_BASIC (448B, PartitionId at +168) & 18: SECURITY_DESCRIPTOR (80B).
  {
    CHECK(offsetof(EspMemoryAddressBasicComparisonRaw, partition_id) == 168);
    FilterNode mbi;
    mbi.type = 0;
    mbi.comparandType = 17;
    mbi.mbiFields[3] = "eq:7";       // PartitionId at +168
    mbi.mbiFields[6] = "eq:0x40";    // PAGE_EXECUTE_READWRITE at +336
    REQUIRE(EncodeFilterComparand(mbi, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::MemoryAddressBasic);
    CHECK(enc.payload_size == 448);
    const auto* raw_mbi =
        static_cast<const EspMemoryAddressBasicComparisonRaw*>(enc.payload);
    CHECK(raw_mbi->partition_id.comparison_type == 1u);
    CHECK(raw_mbi->partition_id.u.value.raw_or_binding_key == 7u);
    std::uint32_t part_op_at_168 = 0;
    std::uint64_t part_val_at_216 = 0;
    std::memcpy(&part_op_at_168,
                static_cast<const std::byte*>(enc.payload) + 168,
                sizeof(part_op_at_168));
    std::memcpy(&part_val_at_216,
                static_cast<const std::byte*>(enc.payload) + 168 + 48,
                sizeof(part_val_at_216));
    CHECK(part_op_at_168 == 1u);
    CHECK(part_val_at_216 == 7u);
    CHECK(raw_mbi->protect.u.value.raw_or_binding_key == 0x40u);

    FilterNode sd;
    sd.type = kFilterCtorRegistryKey;
    sd.propertyId = 4;  // SECURITY_DESCRIPTOR
    sd.sdOwner = "S-1-5-18";
    sd.sdRaw = "O:SYG:SYD:(A;;GA;;;SY)";
    REQUIRE(EncodeFilterComparand(sd, arena, enc, resolver) == kOk);
    CHECK(enc.comparison_type == EspComparisonType::SecurityDescriptor);
    CHECK(enc.payload_size == 80);
  }

  // Token:1 (DEFAULT_DACL) returns kNotImplemented in filter compilation.
  {
    FilterNode tok1;
    tok1.type = kFilterCtorToken;
    tok1.propertyId = 1;
    tok1.sdOwner = "S-1-5-18";
    CHECK(EncodeFilterComparand(tok1, arena, enc, resolver) == kNotImplemented);
  }
}

TEST_CASE("CreateFilterTree left-folds 4+ children with zero leaked handles on success and mid-fold failure, and allows Token:1 in <query>") {
  FilterFoldMock mock;
  g_fmock = &mock;
  EspApi api;
  BindFoldMock(api);
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue());

  // A structurally invalid fourth comparison must fail before SDK calls.
  auto mid_fail = ParseRuleText(
      R"(<esptool><rule name="leak-check" event="ProcessCreate" action="notify">)"
      R"(<and>)"
      R"(<filter type="10" property="6" op="gt" value="4"/>)"
      R"(<filter type="10" property="13" op="eq" value="1"/>)"
      R"(<filter type="10" property="11" op="eq" value="0"/>)"
      R"(<filter type="10" property="6" op="eq" value="not_an_int"/>)"
      R"(</and></rule></esptool>)");
  REQUIRE(mid_fail.ok);
  CHECK(session.InstallRules(mid_fail.document) == InstallStatus::Failed);
  CHECK(mock.typed_calls == 0);
  CHECK(mock.created_handles == 0);

  // The same expression with valid data reaches the live constructor adapter.
  // Fail its fourth call and check the original intermediate-handle cleanup.
  mid_fail.document.rules.at(0).filters.at(0).children.at(3).value = "7";
  mock.fail_typed_call = 4;
  CHECK(session.InstallRules(mid_fail.document) == InstallStatus::Failed);
  CHECK(mock.typed_calls == 4);
  CHECK(mock.binary_combines == 2);
  // 3 leaf handles + 2 intermediate And handles = 5 created, and all 5 closed!
  CHECK(mock.created_handles == 5);
  CHECK(mock.closed_handles == 5);

  // 2. Token:1 <query kind="token" properties="1"/> succeeds, and FFI 3 EspCreateFilter dispatches on 1002 ImagePath!
  mock.untyped_filter_calls = 0;
  const auto ok_doc = ParseRuleText(
      R"(<esptool>)"
      R"(<rule name="tok-query" event="ProcessCreate" action="notify">)"
      R"(<query kind="token" properties="1"/>)"
      R"(</rule>)"
      R"(<rule name="img-path" event="ProcessLoadImage" action="notify">)"
      R"(<filter type="0" field="ImagePath" format="nt" op="match" value="*\test.dll"/>)"
      R"(</rule>)"
      R"(</esptool>)");
  REQUIRE(ok_doc.ok);
  REQUIRE(session.InstallRules(ok_doc.document) == InstallStatus::Complete);
  CHECK(mock.untyped_filter_calls == 1);
  CHECK(mock.last_untyped_cmp == static_cast<int>(EspComparisonType::Path));

  session.Disconnect();
  CHECK(mock.created_handles == mock.closed_handles);
  g_fmock = nullptr;
}

TEST_CASE("Explicit empty value, >0x7FFF wchar overflow guard, 9000 RegistryPath expansion, and inline hex binary collection") {
  ComparandArena arena;
  EncodedComparand enc{};

  // 1. Explicit value="" from XML encodes {0, non-null L""},
  //    while missing value fails closed.
  const auto explicit_empty = ParseRuleText(
      R"(<esptool><rule name="empty-str" event="ProcessCreate" action="notify">)"
      R"(<filter type="10" property="18" op="eq" value=""/>)"
      R"(</rule></esptool>)");
  REQUIRE(explicit_empty.ok);
  REQUIRE(explicit_empty.document.rules[0].filter.hasValue);
  REQUIRE(EncodeFilterComparand(explicit_empty.document.rules[0].filter, arena,
                                enc) == kOk);
  const auto* empty_sc = static_cast<const EspStringComparisonRaw*>(enc.payload);
  CHECK(empty_sc->u.value.u.raw.byte_length == 0u);
  REQUIRE(empty_sc->u.value.u.raw.buffer != nullptr);
  CHECK(empty_sc->u.value.u.raw.buffer[0] == L'\0');

  const auto missing_val = ParseRuleText(
      R"(<esptool><rule name="no-val" event="ProcessCreate" action="notify">)"
      R"(<filter type="10" property="18" op="eq"/>)"
      R"(</rule></esptool>)");
  REQUIRE(missing_val.ok);
  CHECK_FALSE(missing_val.document.rules[0].filter.hasValue);
  CHECK(EncodeFilterComparand(missing_val.document.rules[0].filter, arena, enc) ==
        kInvalidArg);

  // 2. >0x7FFF wchar strings fail closed instead of uint16_t wraparound.
  EspUnicodeStringRaw over_raw{};
  CHECK_FALSE(
      arena.TryStoreUnicodeString(std::wstring(0x8000u, L'A'), true, over_raw));
  FilterNode over_node;
  over_node.type = kFilterCtorProcess;
  over_node.propertyId = 18;
  over_node.hasValue = true;
  over_node.value.assign(0x8000u, 'A');
  CHECK(EncodeFilterComparand(over_node, arena, enc) == kInvalidArg);

  // 3. BootLoadDriver (9000) field="RegistryPath" value="HKLM\..." expands hive prefix with format=2 (NT).
  const auto boot_reg = ParseRuleText(
      R"(<esptool><rule name="boot-reg" event="BootLoadDriver" lifetime="persisted-early-boot" action="5" disposition="4">)"
      R"(<filter type="0" field="RegistryPath" op="equals" value="HKLM\System\CurrentControlSet\Services\SampleDrv"/>)"
      R"(</rule></esptool>)");
  REQUIRE(boot_reg.ok);
  REQUIRE(EncodeFilterComparand(boot_reg.document.rules[0].filter, arena, enc) ==
          kOk);
  CHECK(enc.comparison_type == EspComparisonType::Path);
  const auto* path_raw = static_cast<const EspPathComparisonRaw*>(enc.payload);
  CHECK(path_raw->format == 2u);
  REQUIRE(path_raw->comparison.u.value.u.raw.buffer != nullptr);
  CHECK(std::wstring_view(path_raw->comparison.u.value.u.raw.buffer)
            .starts_with(L"\\Registry\\Machine\\"));

  // 4. Inline hex binary literal in_collection via EspSession::ResolveFilterCollection.
  FilterFoldMock mock;
  g_fmock = &mock;
  EspApi api;
  BindFoldMock(api);
  (void)api.BindExport(
      "EspCreateCollection",
      reinterpret_cast<FARPROC>(+[](void**, const void*, void** out) -> EspResult {
        *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xBEEF01u));
        return kOk;
      }));
  (void)api.BindExport(
      "EspUpdateCollection",
      reinterpret_cast<FARPROC>(
          +[](void**, std::uint32_t, int count, const void*) -> EspResult {
            return count == 1 ? kOk : kInvalidArg;
          }));
  (void)api.BindExport(
      "EspCloseCollection",
      reinterpret_cast<FARPROC>(+[](void**) -> EspResult { return kOk; }));
  (void)api.BindExport(
      "EspCreateFileFilter",
      reinterpret_cast<FARPROC>(
          +[](int, int, const void*, void** out) -> EspResult {
            *out = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xBEEF02u));
            return kOk;
          }));
  EspSession session(api);
  REQUIRE(session.Connect(esptool::model::ClientSpec{}));
  REQUIRE(session.CreateQueue());
  const auto hex_coll = ParseRuleText(
      R"(<esptool><rule name="file-id-coll" event="FoCreate" action="notify">)"
      R"(<filter type="5" property="1" op="in_collection" value="0x0102030405060708090a0b0c0d0e0f10"/>)"
      R"(</rule></esptool>)");
  REQUIRE(hex_coll.ok);
  CHECK(session.InstallRules(hex_coll.document) == InstallStatus::Complete);
  session.Disconnect();
  g_fmock = nullptr;
}

TEST_CASE("Composite comparands accept subpredicate overrides, inferred empty types and signed integers") {
  using namespace esptool::esp;
  using namespace esptool::model;

  // ParseComparandSignedInt64 handles negative decimal values.
  std::int64_t signed_val = 0;
  REQUIRE(ParseComparandSignedInt64("-42", signed_val));
  CHECK(signed_val == -42);
  REQUIRE(ParseComparandSignedInt64("0x10", signed_val));
  CHECK(signed_val == 16);

  void* fake_int_col = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xA1));
  void* fake_str_col = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xA2));
  void* fake_bin_col = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0xA3));
  CollectionResolverFn typed_resolver = [&](const FilterNode& n, std::uint32_t t,
                                            void*& out) -> bool {
    if (n.collectionName == "int_col" && t == kCollectionTypeInteger) {
      out = fake_int_col;
      return true;
    }
    if (n.collectionName == "str_col" && t == kCollectionTypeString) {
      out = fake_str_col;
      return true;
    }
    if (n.collectionName == "bin_col" && t == kCollectionTypeBinary) {
      out = fake_bin_col;
      return true;
    }
    return false;
  };

  ComparandArena arena;
  EncodedComparand enc{};

  // ContextKey & RegData empty-value type inference via named collection.
  {
    FilterNode ck_int;
    ck_int.type = kFilterCtorProcess;
    ck_int.propertyId = 0x80000001u;
    ck_int.collectionName = "int_col";
    REQUIRE(EncodeFilterComparand(ck_int, arena, enc, typed_resolver) == kOk);
    const auto* raw = static_cast<const EspContextKeyComparisonRaw*>(enc.payload);
    CHECK(raw->comparison_type == 3u);  // INTEGER
    CHECK(raw->comparison.integer.comparison_type == 11u);
    CHECK(raw->comparison.integer.u.collection == fake_int_col);

    FilterNode rd_bin;
    rd_bin.type = 0;
    rd_bin.field = "NewData";
    rd_bin.collectionName = "bin_col";
    REQUIRE(EncodeFilterComparand(rd_bin, arena, enc, typed_resolver) == kOk);
    const auto* rdraw = static_cast<const EspRegDataComparisonRaw*>(enc.payload);
    CHECK(rdraw->comparison_type == 3u);  // BINARY
    CHECK(rdraw->comparison.binary.comparison_type == 3u);
    CHECK(rdraw->comparison.binary.u.collection == fake_bin_col);

    FilterNode ck_bk;
    ck_bk.type = kFilterCtorProcess;
    ck_bk.propertyId = 0x80000002u;
    ck_bk.opName = "gt";
    ck_bk.hasBindingKey = true;
    ck_bk.bindingKey = 99u;
    REQUIRE(EncodeFilterComparand(ck_bk, arena, enc, typed_resolver) == kOk);
    const auto* ckraw = static_cast<const EspContextKeyComparisonRaw*>(enc.payload);
    CHECK(ckraw->comparison_type == 3u);  // INTEGER inferred from "gt"
    CHECK(ckraw->comparison.integer.u.value.source_type == kEspValueSourceBindingKey);
    CHECK(ckraw->comparison.integer.u.value.raw_or_binding_key == 99u);
  }

  // EcpList with ecpGuidOp="ne", ecpContentsOp="ne", offsets/lengths.
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="ecp-sub" event="FoCreate" action="notify">)"
        R"(<filter type="0" field="EcpList" listOp="contains" )"
        R"(ecpGuid="{11111111-2222-3333-4444-555555555555}" ecpGuidOp="ne" )"
        R"(ecpContents="0xdeadbeef" ecpContentsOp="ne" ecpContentsLhsOffset="4" ecpContentsLhsLength="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(EncodeFilterComparand(doc.document.rules[0].filter, arena, enc,
                                  typed_resolver) == kOk);
    const auto* ecp = static_cast<const EspEcpListComparisonRaw*>(enc.payload);
    CHECK(ecp->ecp.comparison_type == 2u);  // NOT_EQUALS
    CHECK(ecp->contents.comparison_type == 2u);
    CHECK(ecp->contents.lhs_offset == 4u);
    CHECK(ecp->contents.lhs_length == 4u);
  }

  // EaList, TokenGroups, TokenPrivileges, MemoryAddressBasic, SecurityDescriptor sub-overrides.
  {
    const auto doc = ParseRuleText(
        R"(<esptool><rule name="sd-sub" event="FsSetFileSecurity" action="notify">)"
        R"(<filter type="0" field="SecurityDescriptor" )"
        R"(sdOwner="S-1-5-18" sdOwnerOp="ne" sdGroupBindingKey="55" )"
        R"(sdRaw="0x01020304" sdRawOp="ne" sdRawLhsOffset="2" sdRawLhsLength="4"/>)"
        R"(</rule></esptool>)");
    REQUIRE(doc.ok);
    REQUIRE(EncodeFilterComparand(doc.document.rules[0].filter, arena, enc,
                                  typed_resolver) == kOk);
    const auto* sd =
        static_cast<const EspSecurityDescriptorComparisonRaw*>(enc.payload);
    CHECK(sd->owner.comparison_type == 2u);
    CHECK(sd->primary_group.format == 1u);
    CHECK(sd->primary_group.sid.binding_key == 55u);
    CHECK(sd->raw.comparison_type == 2u);
    CHECK(sd->raw.lhs_offset == 2u);
    CHECK(sd->raw.lhs_length == 4u);

    const auto mbi_doc = ParseRuleText(
        R"(<esptool><rule name="mbi-sub" event="ProcessLoadImage" action="notify">)"
        R"(<filter type="0" field="ImageBaseBasic" protect="0x40" protectOp="any_bit_set" protectLhsTransforms="bitand:0xff" regionSizeCollection="int_col"/>)"
        R"(</rule></esptool>)");
    REQUIRE(mbi_doc.ok);
    REQUIRE(EncodeFilterComparand(mbi_doc.document.rules[0].filter, arena, enc,
                                  typed_resolver) == kOk);
    const auto* mbi =
        static_cast<const EspMemoryAddressBasicComparisonRaw*>(enc.payload);
    CHECK(mbi->protect.comparison_type == 9u);  // IS_ANY_FLAG_SET
    CHECK(mbi->protect.lhs_transform_list.transforms_count == 1u);
    CHECK(mbi->region_size.comparison_type == 11u);  // IS_IN_COLLECTION
    CHECK(mbi->region_size.u.collection == fake_int_col);
  }
}

TEST_CASE("Integer comparands accept the full UINT64 range, leading plus and negative two's complement values") {
  using namespace esptool::esp;
  using esptool::model::FilterNode;

  ComparandArena arena;
  EncodedComparand enc{};

  // Full UINT64 max (18446744073709551615) and high-bit hex (0x8000000000000001).
  {
    FilterNode umax;
    umax.type = kFilterCtorProcess;
    umax.propertyId = 6;  // PROCESS_ID
    umax.opName = "eq";
    umax.value = "18446744073709551615";
    REQUIRE(EncodeFilterComparand(umax, arena, enc) == kOk);
    const auto* raw = static_cast<const EspIntegerComparisonRaw*>(enc.payload);
    CHECK(raw->u.value.raw_or_binding_key ==
          std::numeric_limits<std::uint64_t>::max());

    FilterNode high_hex = umax;
    high_hex.value = "0x8000000000000001";
    REQUIRE(EncodeFilterComparand(high_hex, arena, enc) == kOk);
    CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
              ->u.value.raw_or_binding_key == 0x8000000000000001ULL);

    FilterNode plus_lit = umax;
    plus_lit.value = "+42";
    REQUIRE(EncodeFilterComparand(plus_lit, arena, enc) == kOk);
    CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
              ->u.value.raw_or_binding_key == 42ULL);

    FilterNode neg_lit = umax;
    neg_lit.value = "-42";
    REQUIRE(EncodeFilterComparand(neg_lit, arena, enc) == kOk);
    CHECK(static_cast<const EspIntegerComparisonRaw*>(enc.payload)
              ->u.value.raw_or_binding_key ==
          static_cast<std::uint64_t>(-42LL));

    std::int64_t parsed = 0;
    CHECK(ParseComparandSignedInt64("18446744073709551615", parsed));
    CHECK(static_cast<std::uint64_t>(parsed) ==
          std::numeric_limits<std::uint64_t>::max());
    CHECK(ParseComparandSignedInt64("+42", parsed));
    CHECK(parsed == 42LL);
    CHECK(ParseComparandSignedInt64("-9223372036854775808", parsed));
    CHECK(parsed == std::numeric_limits<std::int64_t>::min());
  }
}

TEST_CASE("Binary values preserve byte order and typed comparands validate collection, transform and path options") {
  using namespace esptool::esp;
  using esptool::model::FilterNode;

  // plain 32-hex-char raw binary must NOT be byte-swapped as a GUID.
  {
    std::vector<std::uint8_t> raw_bytes;
    REQUIRE(ParseBinaryFilterBytes("0102030405060708090a0b0c0d0e0f10", false,
                                   raw_bytes));
    REQUIRE(raw_bytes.size() == 16u);
    CHECK(raw_bytes[0] == 0x01u);
    CHECK(raw_bytes[1] == 0x02u);
    CHECK(raw_bytes[2] == 0x03u);
    CHECK(raw_bytes[3] == 0x04u);

    // 0x explicit hex also preserves exact byte order.
    std::vector<std::uint8_t> hex0x;
    REQUIRE(ParseBinaryFilterBytes("0x0102030405060708090a0b0c0d0e0f10", true,
                                   hex0x));
    REQUIRE(hex0x.size() == 16u);
    CHECK(hex0x[0] == 0x01u);
    CHECK(hex0x[3] == 0x04u);

    // allow_ascii_raw=true keeps 32-char ASCII hex as 32 ASCII bytes.
    std::vector<std::uint8_t> ascii_raw;
    REQUIRE(ParseBinaryFilterBytes("0102030405060708090a0b0c0d0e0f10", true,
                                   ascii_raw));
    CHECK(ascii_raw.size() == 32u);

    // Canonical GUID syntax ({8-4-4-4-12}, 8-4-4-4-12) and explicit guid:
    // prefix DO parse as Windows GUIDs (LE Data1..Data3).
    std::vector<std::uint8_t> g1, g2, g3;
    REQUIRE(ParseBinaryFilterBytes("{01020304-0506-0708-090a-0b0c0d0e0f10}",
                                   false, g1));
    REQUIRE(ParseBinaryFilterBytes("01020304-0506-0708-090a-0b0c0d0e0f10",
                                   false, g2));
    REQUIRE(ParseBinaryFilterBytes("guid:0102030405060708090a0b0c0d0e0f10",
                                   false, g3));
    REQUIRE(g1.size() == 16u);
    CHECK(g1[0] == 0x04u);
    CHECK(g1[3] == 0x01u);
    CHECK(g1 == g2);
    CHECK(g1 == g3);
  }

  // StringList + op="contains" + collection="..." encodes op=4 (IS_IN_COLLECTION).
  {
    ComparandArena arena;
    EncodedComparand enc{};
    int dummy_col = 0;
    FilterNode sl;
    sl.type = kFilterCtorFile;
    sl.propertyId = 17;  // ADS_NAMES (StringList)
    sl.opName = "contains";
    sl.collectionName = "str_col";
    REQUIRE(EncodeFilterComparand(
                sl, arena, enc,
                [&](const FilterNode&, std::uint32_t expected_type,
                    void*& out_col) {
                  CHECK(expected_type == kCollectionTypeString);
                  out_col = &dummy_col;
                  return true;
                }) == kOk);
    const auto* raw =
        static_cast<const EspStringListComparisonShape*>(enc.payload);
    CHECK(raw->comparison_type == kEspListContains);
    CHECK(raw->string.comparison_type == 4u);  // IS_IN_COLLECTION
    CHECK(raw->string.u.collection == &dummy_col);
  }

  // negative values rejected on unsigned ordered integer ops (lt/le/gt/ge)
  // and div/mod transforms, while preserved on eq/ne/bitmask.
  {
    ComparandArena arena;
    EncodedComparand enc{};
    FilterNode neg_lt;
    neg_lt.type = kFilterCtorProcess;
    neg_lt.propertyId = 6;
    neg_lt.opName = "lt";
    neg_lt.value = "-1";
    CHECK(EncodeFilterComparand(neg_lt, arena, enc) == kInvalidArg);

    neg_lt.opName = "ge";
    CHECK(EncodeFilterComparand(neg_lt, arena, enc) == kInvalidArg);

    std::vector<esptool::model::NumericTransformSpec> tfs;
    CHECK_FALSE(ParseNumericalTransformSpecs("div:-2", tfs));
    CHECK_FALSE(ParseNumericalTransformSpecs("mod:-5", tfs));
  }

  // unified hyphenated & symbolic transform names.
  {
    std::vector<esptool::model::NumericTransformSpec> tfs;
    REQUIRE(ParseNumericalTransformSpecs(
        "bitwise-and:0xff,bitwise-or:0x10,bitwise-xor:0x1,bitwise-not,+:2,-:1,*:3,/:2,%:5,&:7,|:8,^:9,~",
        tfs));
    CHECK(tfs.size() == 13u);
    CHECK(tfs[0].op == kEspTransformBitwiseAnd);
    CHECK(tfs[3].op == kEspTransformBitwiseNot);
    CHECK(tfs[6].op == kEspTransformMultiply);
    CHECK(tfs[12].op == kEspTransformBitwiseNot);
  }

  // case-insensitive NT path format auto-detection in Path comparand.
  {
    ComparandArena arena;
    EncodedComparand enc{};
    for (const char* nt_path : {"\\device\\harddiskvolume1\\a.exe",
                                "\\REGISTRY\\MACHINE\\Software",
                                "\\SystemRoot\\System32\\cmd.exe",
                                "\\GLOBAL??\\C:\\a.txt"}) {
      FilterNode p;
      p.type = 0;
      p.field = "ImagePath";
      p.opName = "eq";
      p.value = nt_path;
      REQUIRE(EncodeFilterComparand(p, arena, enc) == kOk);
      const auto* raw = static_cast<const EspPathComparisonRaw*>(enc.payload);
      CHECK(raw->format == 2u);
    }
  }
}
