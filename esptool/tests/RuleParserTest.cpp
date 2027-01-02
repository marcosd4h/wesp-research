#include <doctest.h>

#include <Windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdio>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "TestSupport.h"
#include "esp/EspComparandEncode.h"
#include "esp/EspEventIds.h"
#include "esp/EspEventSchema.h"
#include "esp/EspRulePlan.h"
#include "util/JsonWriter.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspRuleAbi.h"
#include "model/RuleParser.h"
#include "util/StrHelpers.h"

#pragma comment(lib, "bcrypt.lib")

using esptool::esp::kCollectionTypeString;
using esptool::esp::kEventFoCreate;
using esptool::esp::kEventProcessCreate;
using esptool::esp::kEventRegCreateKey;
using esptool::esp::kStringComparandCollection;
using esptool::model::FilterKind;
using esptool::model::ParseOutcome;
using esptool::model::ParseRuleFile;
using esptool::model::ParseRuleText;
using esptool::model::RuleLifetime;
using esptool::test::RulesFile;

namespace {

[[nodiscard]] bool Has(const std::string& text, std::string_view needle) {
  return text.find(needle) != std::string::npos;
}

[[nodiscard]] std::string Doc(std::string_view body) {
  std::string xml;
  xml.reserve(body.size() + 20);
  xml += "<esptool>";
  xml += body;
  xml += "</esptool>";
  return xml;
}

[[nodiscard]] ParseOutcome MustOk(std::string xml) {
  ParseOutcome outcome = ParseRuleText(std::move(xml));
  INFO(outcome.error);
  REQUIRE(outcome.ok);
  CHECK(outcome.error.empty());
  return outcome;
}

void MustFail(std::string xml, std::string_view needle) {
  const ParseOutcome outcome = ParseRuleText(std::move(xml));
  REQUIRE_FALSE(outcome.ok);
  CHECK(Has(outcome.error, needle));
}

[[nodiscard]] std::string FormattedGuid(const esptool::esp::Guid& guid) {
  const auto octets = std::bit_cast<std::array<std::uint8_t, 16>>(guid);
  return esptool::text::FormatGuid(octets);
}

}  // namespace

TEST_CASE("ParseRuleText rejects non-esptool, empty, self-closing, and malformed documents") {
  MustFail("<rules></rules>", "root element must be <esptool>");
  MustFail("", "the rule document is empty");
  MustFail("not xml at all", "the rule document is empty");
  MustFail("<esptool/>", "the <esptool> root element is not closed");
  MustFail("<esptool><rule", "the XML document is not well formed");
}

TEST_CASE("ParseRuleText maps all 46 active event names and fails closed on unknown event names") {
  for (const auto& entry : esptool::esp::kEventSchemas) {
    if (entry.event_type == 0) {
      continue;
    }
    const auto by_pascal = MustOk(Doc(
        std::string("<rule name=\"r\" event=\"") +
        std::string(entry.pascal_name) + "\"/>"));
    REQUIRE(by_pascal.document.rules.size() == 1);
    CHECK(by_pascal.document.rules[0].eventType == entry.event_type);

    const auto by_snake = MustOk(Doc(
        std::string("<rule name=\"r\" event=\"") +
        std::string(entry.snake_name) + "\"/>"));
    REQUIRE(by_snake.document.rules.size() == 1);
    CHECK(by_snake.document.rules[0].eventType == entry.event_type);
  }

  // Unknown event name without numeric eventType MUST fail closed.
  MustFail(Doc(R"(<rule name="r" event="NonExistentEventName"/>)"),
           "unknown rule event name");

  // Explicit numeric eventType still overrides event label.
  const auto override_ok =
      MustOk(Doc(R"(<rule name="r" event="UnknownEvent" eventType="1000"/>)"));
  CHECK(override_ok.document.rules.front().eventType == kEventProcessCreate);
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate" eventType="not-a-number"/>)"),
      "rule eventType is not a number");
}

TEST_CASE("ParseRuleText parses all 4 ESP_RULE_LIFETIME values and rejects unknown lifetimes") {
  CHECK(MustOk(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="client-session"/>)"))
            .document.rules[0].lifetime == RuleLifetime::ClientSession);
  CHECK(MustOk(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="transient"/>)"))
            .document.rules[0].lifetime == RuleLifetime::ClientSession);
  CHECK(MustOk(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="boot-session"/>)"))
            .document.rules[0].lifetime == RuleLifetime::BootSession);
  CHECK(MustOk(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="persisted"/>)"))
            .document.rules[0].lifetime == RuleLifetime::Persisted);
  CHECK(MustOk(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="persistent"/>)"))
            .document.rules[0].lifetime == RuleLifetime::Persisted);
  CHECK(MustOk(Doc(R"(<rule name="r" event="BootLoadDriver" lifetime="persisted-early-boot"/>)"))
            .document.rules[0].lifetime == RuleLifetime::PersistedEarlyBoot);

  MustFail(Doc(R"(<rule name="r" event="ProcessCreate" lifetime="sticky"/>)"),
           "rule lifetime must be");
}

TEST_CASE("ParseRuleText rejects invalid filter attributes including comparand 0") {
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate"><filter type="x"/></rule>)"),
      "filter type is not a number");
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate"><filter comparand="x"/></rule>)"),
      "filter comparand is not a number");
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate"><filter comparand="0"/></rule>)"),
      "comparand 0 (NONE) is not valid");
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate"><filter operand="x"/></rule>)"),
      "filter operand is not a number");
  MustFail(
      Doc(R"(<rule name="r" event="ProcessCreate"><filter property="x"/></rule>)"),
      "filter property is not a number");
}

TEST_CASE("ParseRuleText preserves top-level <filter> siblings in rule.filters without cross-family And wrapping") {
  const auto outcome = MustOk(Doc(R"(<rule name="r" event="ProcessCreate">)"
                                  R"(<filter type="10" property="20" value="a"/>)"
                                  R"(<filter type="1" property="1" value="1"/>)"
                                  R"(</rule>)"));
  REQUIRE(outcome.document.rules.size() == 1);
  const auto& rule = outcome.document.rules.front();
  REQUIRE(rule.filters.size() == 2);
  CHECK(rule.filters[0].type == 10);
  CHECK(rule.filters[0].propertyId == 20);
  CHECK(rule.filters[1].type == 1);
  CHECK(rule.filters[1].propertyId == 1);
}

TEST_CASE("ParseRuleText builds N-ary combinator trees with 3+ children") {
  const auto and_tree = MustOk(Doc(
      R"(<rule name="r" event="ProcessCreate">)"
      R"(<and>)"
      R"(<filter type="10" property="6" op="gt" value="4"/>)"
      R"(<filter type="10" property="13" op="eq" value="1"/>)"
      R"(<filter type="10" property="20" op="contains" value="cmd.exe"/>)"
      R"(<filter type="10" property="11" op="eq" value="0"/>)"
      R"(</and></rule>)"));
  REQUIRE(and_tree.document.rules.size() == 1);
  CHECK(and_tree.document.rules[0].filter.kind == FilterKind::And);
  CHECK(and_tree.document.rules[0].filter.children.size() == 4);
}

TEST_CASE("ParseRuleText parses all 9 ESP_RULE_ACTION names, RuleFlags, id, orderGroup, subrule, modify, bind-property, and context-write") {
  const auto outcome = MustOk(Doc(
      R"(<rule name="child" id="{11111111-2222-3333-4444-555555555555}" )"
      R"(event="FoCreate" subrule="true" action="continue-subrule"/>)"
      R"(<rule name="parent" id="{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}" )"
      R"(orderGroup="42" event="FoCreate" disabled="true" )"
      R"(notifyOnCompletion="true" action="match-subrules">)"
      R"(<subrule ref="child"/>)"
      R"(<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>)"
      R"(<bind-property target="process" property="PID" key="7"/>)"
      R"(<context-write target="client" key="3" lifetime="boot-session" op="create-or-replace" valueType="integer" value="99"/>)"
      R"(</rule>)"));
  REQUIRE(outcome.document.rules.size() == 2);
  const auto& child = outcome.document.rules[0];
  CHECK(child.subrule);
  CHECK(child.actionName == "continue-subrule");
  CHECK(FormattedGuid(child.id) == "{11111111-2222-3333-4444-555555555555}");

  const auto& parent = outcome.document.rules[1];
  CHECK(parent.hasOrderGroup);
  CHECK(parent.orderGroup == 42u);
  CHECK(parent.flags == (esptool::esp::kRuleFlagDisabled |
                         esptool::esp::kRuleFlagNotifyOnCompletion));
  REQUIRE(parent.subruleRefs.size() == 1);
  CHECK(parent.subruleRefs[0] == "child");
  REQUIRE(parent.modifications.size() == 1);
  CHECK(parent.modifications[0].type == esptool::esp::kEventModifyTypeFoCreate);
  CHECK(parent.modifications[0].accessToSet == 0x80u);
  CHECK(parent.modifications[0].accessToClear == 0x2u);
  REQUIRE(parent.bindings.size() == 1);
  CHECK(parent.bindings[0].propertyId == 6u);
  CHECK(parent.bindings[0].bindingKey == 7u);
  REQUIRE(parent.contextWrites.size() == 1);
  CHECK(parent.contextWrites[0].keyId == 3u);
  CHECK(parent.contextWrites[0].lifetime == 2u);

  // Overlapping accessToSet & accessToClear is rejected fail-closed.
  MustFail(Doc(R"(<rule name="bad" event="FoCreate" action="no-notify">)"
               R"(<modify type="fo-create" accessToSet="0x2" accessToClear="0x2"/>)"
               R"(</rule>)"),
           "disjoint");

  // Unknown action name is rejected fail-closed, whereas "block" and "allow" succeed.
  const auto blk_doc = MustOk(Doc(
      R"(<rule name="b" event="FoCreate" action="block" disposition="bad_image" modifyKind="3"/>)"));
  CHECK(blk_doc.document.rules[0].block_reason_override == 4u);
  CHECK(blk_doc.document.rules[0].modify_kind_override == 3u);
  CHECK(MustOk(Doc(R"(<rule name="v" event="FoCreate" action="block" disposition="virus"/>)"))
            .document.rules[0].block_reason_override == 1u);
  CHECK(MustOk(Doc(R"(<rule name="a" event="BootLoadDriver" lifetime="persisted-early-boot" action="allow" notify="true"/>)"))
            .document.rules[0].notify);
  MustFail(Doc(R"(<rule name="r" event="FoCreate" action="not_an_action"/>)"),
           "rule action is not a number or a known action name");
}

TEST_CASE("ParseRuleFile loads safely scoped enforce_fo_create_empty_rewrite.xml") {
  const ParseOutcome outcome =
      ParseRuleFile(RulesFile("enforce_fo_create_empty_rewrite.xml"));
  INFO(outcome.error);
  REQUIRE(outcome.ok);
  REQUIRE(outcome.document.rules.size() == 1);
  const auto& rule = outcome.document.rules[0];
  CHECK(rule.eventType == kEventFoCreate);
  CHECK(rule.action == 1u);
  REQUIRE(rule.modifications.size() == 1);
  CHECK(rule.modifications[0].accessToSet == 0x80u);
  CHECK(rule.modifications[0].accessToClear == 0x2u);
  REQUIRE(rule.filters.size() == 1);
  CHECK_FALSE(rule.filters[0].value.empty());
}

namespace {

[[nodiscard]] bool ReadAllBytes(const std::filesystem::path& path,
                                std::vector<std::uint8_t>& out) {
  out.clear();
  std::FILE* f = nullptr;
  if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || f == nullptr) {
    return false;
  }
  if (std::fseek(f, 0, SEEK_END) != 0) {
    std::fclose(f);
    return false;
  }
  const long len = std::ftell(f);
  if (len < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
    std::fclose(f);
    return false;
  }
  out.resize(static_cast<std::size_t>(len));
  if (len > 0 &&
      std::fread(out.data(), 1, out.size(), f) != out.size()) {
    std::fclose(f);
    return false;
  }
  std::fclose(f);
  return true;
}

[[nodiscard]] std::string ComputeSha256Hex(const std::filesystem::path& path) {
  std::vector<std::uint8_t> bytes;
  if (!ReadAllBytes(path, bytes)) {
    return {};
  }
  std::array<std::uint8_t, 32> hash{};
  std::uint8_t dummy = 0;
  PUCHAR ptr = bytes.empty() ? &dummy : bytes.data();
  const NTSTATUS status =
      BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, ptr,
                 static_cast<ULONG>(bytes.size()), hash.data(),
                 static_cast<ULONG>(hash.size()));
  if (status < 0) {
    return {};
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (const std::uint8_t b : hash) {
    out.push_back(kHex[(b >> 4) & 0xFu]);
    out.push_back(kHex[b & 0xFu]);
  }
  return out;
}

[[nodiscard]] std::string ExtractJsonStringField(std::string_view obj,
                                                 std::string_view key) {
  const std::string pattern = "\"" + std::string(key) + "\"";
  const std::size_t kpos = obj.find(pattern);
  if (kpos == std::string_view::npos) {
    return {};
  }
  const std::size_t colon = obj.find(':', kpos + pattern.size());
  if (colon == std::string_view::npos) {
    return {};
  }
  const std::size_t q1 = obj.find('"', colon + 1);
  if (q1 == std::string_view::npos) {
    return {};
  }
  const std::size_t q2 = obj.find('"', q1 + 1);
  if (q2 == std::string_view::npos) {
    return {};
  }
  return std::string(obj.substr(q1 + 1, q2 - q1 - 1));
}

}  // namespace

TEST_CASE("ManifestSha256 matches 100 percent of github/rules XML files") {
  const std::filesystem::path rules_dir = esptool::test::RulesDirPath();
  const std::filesystem::path manifest_path =
      esptool::test::SmokeDirPath() / L"rules.manifest.json";

  std::vector<std::filesystem::path> xml_files;
  for (const auto& entry : std::filesystem::directory_iterator(rules_dir)) {
    if (entry.is_regular_file() && entry.path().extension() == L".xml") {
      xml_files.push_back(entry.path());
    }
  }
  std::ranges::sort(xml_files);
  REQUIRE(xml_files.size() >= 150);

  std::vector<std::uint8_t> raw_manifest;
  REQUIRE(ReadAllBytes(manifest_path, raw_manifest));
  const std::string json_text(
      reinterpret_cast<const char*>(raw_manifest.data()), raw_manifest.size());

  const std::size_t count_key = json_text.find("\"count\"");
  REQUIRE(count_key != std::string::npos);
  const std::size_t count_colon = json_text.find(':', count_key);
  REQUIRE(count_colon != std::string::npos);
  std::size_t cstart = count_colon + 1;
  while (cstart < json_text.size() &&
         (json_text[cstart] == ' ' || json_text[cstart] == '\t')) {
    ++cstart;
  }
  std::size_t cend = cstart;
  while (cend < json_text.size() && json_text[cend] >= '0' &&
         json_text[cend] <= '9') {
    ++cend;
  }
  std::uint64_t declared_count = 0;
  REQUIRE(esptool::text::ParseUnsigned(
      std::string_view(json_text).substr(cstart, cend - cstart),
      declared_count));
  CHECK(declared_count == xml_files.size());

  const std::size_t arr_pos = json_text.find("\"rules\"");
  REQUIRE(arr_pos != std::string::npos);
  std::map<std::string, std::string> manifest_hashes;
  std::map<std::string, std::string_view> manifest_entries;
  std::size_t pos = json_text.find('[', arr_pos);
  REQUIRE(pos != std::string::npos);
  while (true) {
    const std::size_t open_brace = json_text.find('{', pos);
    if (open_brace == std::string::npos) {
      break;
    }
    const std::size_t close_brace = json_text.find('}', open_brace);
    REQUIRE(close_brace != std::string::npos);
    const std::string_view item = std::string_view(json_text).substr(
        open_brace, close_brace - open_brace + 1);
    const std::string file_name = ExtractJsonStringField(item, "file");
    const std::string sha = ExtractJsonStringField(item, "sha256");
    const std::string tier = ExtractJsonStringField(item, "tier");
    REQUIRE_FALSE(file_name.empty());
    CHECK(sha.size() == 64);
    CHECK((tier == "tier1" || tier == "negative"));
    CHECK(manifest_hashes.emplace(file_name, sha).second);
    manifest_entries.emplace(file_name, item);
    pos = close_brace + 1;
  }

  CHECK(manifest_hashes.size() == xml_files.size());
  for (const std::filesystem::path& xml_path : xml_files) {
    const std::string leaf =
        esptool::text::ToUtf8(xml_path.filename().native());
    INFO(leaf);
    const auto it = manifest_hashes.find(leaf);
    REQUIRE(it != manifest_hashes.end());
    CHECK(ComputeSha256Hex(xml_path) == it->second);
    const auto item = manifest_entries.at(leaf);
    const auto doc = ParseRuleFile(esptool::text::ToUtf8(xml_path.native()));
    const auto plan = doc.ok ? esptool::esp::BuildRulePlan(doc.document)
                             : esptool::esp::RulePlan{};
    const auto tier = ExtractJsonStringField(item, "tier");
    INFO(plan.error);
    CHECK((tier == "tier1") == plan.ok);
    if (!plan.ok) continue;
    for (const std::string_view field : {"event_types", "actions"}) {
      INFO(field);
      const auto key = item.find('"' + std::string(field) + '"');
      REQUIRE(key != std::string_view::npos);
      const auto begin = item.find('[', key);
      const auto end = item.find(']', begin);
      REQUIRE(begin != std::string_view::npos);
      REQUIRE(end != std::string_view::npos);
      std::set<std::uint64_t> expected;
      for (const auto& token : esptool::text::Split(
               item.substr(begin + 1, end - begin - 1), ',')) {
        std::uint64_t number = 0;
        REQUIRE(esptool::text::ParseUnsigned(esptool::text::Trim(token), number));
        CHECK(expected.insert(number).second);
      }
      std::set<std::uint64_t> actual;
      for (const auto& row : plan.rules) {
        actual.insert(field == "event_types" ? row.event_type : row.action);
      }
      CHECK(actual == expected);
    }
  }
}

TEST_CASE("CorpusXmlValidation parses all tier1 XML rules and rejects malformed negative fixtures") {
  const std::filesystem::path rules_dir = esptool::test::RulesDirPath();
  const std::set<std::string> parse_fail_fixtures = {
      "fixture_collection_open_missing_guid.xml",
      "fixture_process_create_process_bad_eventtype.xml",
  };
  const std::set<std::string> semantic_neg_fixtures = {
      "deny_registry_object.xml",
      "fixture_combinator_invalid_eventtype.xml",
      "fixture_skip_if_absent_pipe_rejected.xml",
  };

  std::set<std::uint32_t> covered_events;
  std::set<std::uint32_t> covered_block_events;
  std::set<std::uint32_t> covered_actions;
  std::set<std::uint32_t> covered_modifies;
  std::size_t tier1_count = 0;

  for (const auto& entry : std::filesystem::directory_iterator(rules_dir)) {
    if (!entry.is_regular_file() || entry.path().extension() != L".xml") {
      continue;
    }
    const std::string leaf =
        esptool::text::ToUtf8(entry.path().filename().native());
    const std::string full = esptool::text::ToUtf8(entry.path().native());
    INFO(leaf);

    const ParseOutcome outcome = ParseRuleFile(full);
    if (parse_fail_fixtures.contains(leaf)) {
      CHECK_FALSE(outcome.ok);
      continue;
    }

    INFO(outcome.error);
    REQUIRE(outcome.ok);
    CHECK_FALSE(outcome.document.rules.empty());

    const auto plan = esptool::esp::BuildRulePlan(outcome.document);
    INFO(plan.error);
    if (semantic_neg_fixtures.contains(leaf)) {
      CHECK_FALSE(plan.ok);
      continue;
    }
    CHECK(plan.ok);
    CHECK(plan.rules.size() == outcome.document.rules.size());

    ++tier1_count;
    for (const auto& rule : outcome.document.rules) {
      CHECK(rule.eventType != 0u);
      CHECK(esptool::esp::FindEventSchema(rule.eventType) != nullptr);
      covered_events.insert(rule.eventType);

      const std::uint32_t fallback =
          rule.action != 0 ? static_cast<std::uint32_t>(rule.action)
                           : esptool::esp::kActionNotify;
      const std::uint32_t sel = rule.selector_override.value_or(
          esptool::esp::ActionSelectorForName(rule.actionName, fallback));
      covered_actions.insert(sel);
      if (sel == esptool::esp::kActionBlock) {
        CHECK(esptool::esp::SupportsEnforcePayload(rule.eventType));
        covered_block_events.insert(rule.eventType);
      }
      for (const auto& mod : rule.modifications) {
        covered_modifies.insert(mod.type);
      }
    }
  }

  CHECK(tier1_count >= 146);
  CHECK(covered_events.size() == 46);
  CHECK(covered_block_events.size() == 33);
  for (std::uint32_t act = 1; act <= 9; ++act) {
    INFO(act);
    CHECK(covered_actions.contains(act));
  }
  for (std::uint32_t mod = 1; mod <= 4; ++mod) {
    INFO(mod);
    CHECK(covered_modifies.contains(mod));
  }
}

TEST_CASE("Rule XML supports parent chains, object flags, context transforms, ECP values, length keys and collections") {
  // <context-write op="modify" transform="div|mod"> must succeed.
  const auto div_mod = MustOk(Doc(
      R"(<rule name="cw-div-mod" event="ProcessCreate" action="no-notify">)"
      R"(<context-write target="client" key="1" op="modify" transform="div" value="2"/>)"
      R"(<context-write target="client" key="2" op="modify" transform="mod" value="5"/>)"
      R"(</rule>)"));
  REQUIRE(div_mod.document.rules[0].contextWrites.size() == 2);
  CHECK(div_mod.document.rules[0].contextWrites[0].transform ==
        esptool::esp::kEspTransformDivide);
  CHECK(div_mod.document.rules[0].contextWrites[1].transform ==
        esptool::esp::kEspTransformModulo);

  // standalone lengthKey on ByteRange <bind-property>.
  const auto br_bind = MustOk(Doc(
      R"(<rule name="br-len" event="FoRead" action="no-notify">)"
      R"(<bind-property field="ReadRange" lengthKey="42"/>)"
      R"(</rule>)"));
  REQUIRE(br_bind.document.rules[0].bindings.size() == 1);
  CHECK(br_bind.document.rules[0].bindings[0].bindingKey == 0u);
  CHECK(br_bind.document.rules[0].bindings[0].lengthBindingKey == 42u);

  // <include-value field="EcpList" ecpGuid="..." includeEcpContext="true"/>.
  const auto ecp_inc = MustOk(Doc(
      R"(<rule name="ecp-inc" event="FoCreate" action="notify">)"
      R"(<include-value field="EcpList" ecpGuid="{11111111-2222-3333-4444-555555555555}" includeEcpContext="true"/>)"
      R"(</rule>)"));
  REQUIRE(ecp_inc.document.rules[0].valueIncludes.size() == 1);
  CHECK(ecp_inc.document.rules[0].valueIncludes[0].ecpGuid ==
        "{11111111-2222-3333-4444-555555555555}");
  CHECK(ecp_inc.document.rules[0].valueIncludes[0].includeEcpContext);

  // supportPatternMatch="false", removeAllExisting="true", <entry op="add|remove">
  // including inside open="true" collections.
  const auto col_doc = MustOk(Doc(
      R"(<collections>)"
      R"(<collection name="lit" type="string" caseSensitive="true" supportPatternMatch="false" removeAllExisting="true">)"
      R"(<entry op="add">foo*bar</entry>)"
      R"(<entry op="remove">baz</entry>)"
      R"(</collection>)"
      R"(<collection name="opened" type="integer" open="true" guid="{11111111-2222-3333-4444-555555555555}">)"
      R"(<entry op="add">-42</entry>)"
      R"(<entry op="remove" value="7"/>)"
      R"(</collection>)"
      R"(</collections>)"
      R"(<rule name="r" event="ProcessCreate" action="no-notify"/>)"));
  REQUIRE(col_doc.document.collections.size() == 2);
  CHECK(col_doc.document.collections[0].stringFlags == 1u);
  CHECK_FALSE(col_doc.document.collections[0].supportPatternMatch);
  CHECK(col_doc.document.collections[0].removeAllExisting);
  REQUIRE(col_doc.document.collections[0].entryUpdates.size() == 2);
  CHECK(col_doc.document.collections[0].entryUpdates[0].op == 1u);
  CHECK(col_doc.document.collections[0].entryUpdates[0].value == "foo*bar");
  CHECK(col_doc.document.collections[0].entryUpdates[1].op == 2u);
  CHECK(col_doc.document.collections[0].entryUpdates[1].value == "baz");
  REQUIRE(col_doc.document.collections[0].entries.size() == 1);
  REQUIRE(col_doc.document.collections[1].entryUpdates.size() == 2);
  CHECK(col_doc.document.collections[1].entryUpdates[0].value == "-42");
  CHECK(col_doc.document.collections[1].entryUpdates[1].op == 2u);
  CHECK(col_doc.document.collections[1].entryUpdates[1].value == "7");

  // combinator parentFlags/parentDepth, skipIfAbsent, and fail-closed flag checks.
  const auto comb = MustOk(Doc(
      R"(<rule name="pc" event="ProcessCreate" action="notify">)"
      R"(<and scope="ancestors" parentFlags="0x11" parentDepth="2" skipIfAbsent="true">)"
      R"(<filter type="process" property="20" op="contains" value="cmd.exe"/>)"
      R"(<filter type="process" property="1" op="gt" value="4"/>)"
      R"(</and>)"
      R"(</rule>)"));
  CHECK(comb.document.rules[0].filter.parentFlags == 0x11u);
  CHECK(comb.document.rules[0].filter.parentDepth == 2u);
  CHECK(comb.document.rules[0].filter.objectFlags == 0x01u);

  const auto sym_any = MustOk(Doc(
      R"(<rule name="sym-any" event="ProcessCreate" action="notify">)"
      R"(<filter type="process" scope="ancestors" parentFlags="match_any_parent" property="6" op="gt" value="4"/>)"
      R"(</rule>)"));
  CHECK(sym_any.document.rules[0].filter.parentFlags ==
        esptool::esp::kProcessFlagFilterMatchAnyParent);
  CHECK(sym_any.document.rules[0].filter.parentFlags == 0x08u);

  const auto sym_all = MustOk(Doc(
      R"(<rule name="sym-all" event="ProcessCreate" action="notify">)"
      R"(<filter type="process" scope="ancestors" parentFlags="match_all_parents" property="6" op="gt" value="4"/>)"
      R"(</rule>)"));
  CHECK(sym_all.document.rules[0].filter.parentFlags ==
        esptool::esp::kProcessFlagFilterMatchAllParents);
  CHECK(sym_all.document.rules[0].filter.parentFlags == 0x10u);

  MustFail(Doc(R"(<rule name="bad-pf1" event="ProcessCreate" action="notify">)"
               R"(<filter type="process" scope="parent" parentFlags="0x20" property="1" op="eq" value="4"/>)"
               R"(</rule>)"),
           "parentFlags");
  MustFail(Doc(R"(<rule name="bad-pf2" event="ProcessCreate" action="notify">)"
               R"(<filter type="process" scope="parent" parentFlags="0x18" property="1" op="eq" value="4"/>)"
               R"(</rule>)"),
           "parentFlags");
}

TEST_CASE("Rule XML validates attributes, nesting, entries, property IDs, GUIDs, object flags and lifetime aliases") {
  // unknown attribute and unknown element fail closed.
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate" bogusAttr="1"/>)"),
           "unknown attribute 'bogusattr'");
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filter type="process" property="6" opName="eq" value="4"/></rule>)"),
           "unknown attribute 'opname'");
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filters/></rule>)"),
           "unknown XML element <filters>");

  // nested <collection>, children inside leaf <filter>, and <entry value="a">b</entry>.
  MustFail(Doc(R"(<collections><collection name="a"><collection name="b"/></collection></collections>)"),
           "<collection> cannot be nested");
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filter type="process" property="6" op="eq" value="4"><query kind="process" properties="6"/></filter></rule>)"),
           "<filter> cannot contain child element <query>");
  MustFail(Doc(R"(<collections><collection name="c"><entry value="foo">bar</entry></collection></collections>)"),
           "cannot specify both value attribute and element text");

  // negative property="-1", invalid ecpGuid, invalid objectFlags, invalid open="bogus".
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filter type="process" property="-1" op="eq" value="4"/></rule>)"),
           "filter property is not a number");
  MustFail(Doc(R"(<rule name="r" event="FoCreate"><filter type="0" field="EcpList" ecpGuid="not-a-guid"/></rule>)"),
           "ecpGuid is not a valid GUID");
  MustFail(Doc(R"(<rule name="r" event="FoCreate"><include-value field="EcpList" ecpGuid="bad-guid"/></rule>)"),
           "ecpGuid is not a valid GUID");
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filter type="process" objectFlags="0x20" property="6" op="eq" value="4"/></rule>)"),
           "objectFlags");
  MustFail(Doc(R"(<rule name="r" event="ProcessCreate"><filter type="process" objectFlags="0x18" property="6" op="eq" value="4"/></rule>)"),
           "objectFlags");
  MustFail(Doc(R"(<collections><collection name="c" open="bogus"/></collections>)"),
           "collection open must be true or false");

  // client_session / boot_session accepted consistently across <context-write> and <collection>.
  const auto lt_ok = MustOk(Doc(
      R"(<collections><collection name="c1" lifetime="client_session"/><collection name="c2" lifetime="boot_session"/></collections>)"
      R"(<rule name="r" event="ProcessCreate" action="no-notify">)"
      R"(<context-write target="client" key="1" lifetime="client_session" value="1"/>)"
      R"(<context-write target="client" key="2" lifetime="boot_session" value="2"/>)"
      R"(</rule>)"));
  REQUIRE(lt_ok.document.collections.size() == 2);
  CHECK(lt_ok.document.collections[0].lifetime == 1u);
  CHECK(lt_ok.document.collections[1].lifetime == 2u);
  REQUIRE(lt_ok.document.rules[0].contextWrites.size() == 2);
  CHECK(lt_ok.document.rules[0].contextWrites[0].lifetime == 1u);
  CHECK(lt_ok.document.rules[0].contextWrites[1].lifetime == 2u);

  // Id / ProcessId -> Process:6, Id / ThreadId -> Thread:1.
  CHECK(esptool::esp::ResolvePropertyByName(esptool::esp::kFilterCtorProcess, "Id") == 6u);
  CHECK(esptool::esp::ResolvePropertyByName(esptool::esp::kFilterCtorProcess, "ProcessId") == 6u);
  CHECK(esptool::esp::ResolvePropertyByName(esptool::esp::kFilterCtorThread, "Id") == 1u);
  CHECK(esptool::esp::ResolvePropertyByName(esptool::esp::kFilterCtorThread, "ThreadId") == 1u);
  const auto id_alias = MustOk(Doc(
      R"(<rule name="r" event="ProcessCreate" action="notify">)"
      R"(<query kind="process" properties="Id,ImageFileNtPath"/>)"
      R"(<query kind="thread" properties="Id,ThreadId"/>)"
      R"(</rule>)"));
  CHECK(id_alias.document.rules[0].queries[0].properties[0] == 6u);
  CHECK(id_alias.document.rules[0].queries[1].properties[0] == 1u);
  CHECK(id_alias.document.rules[0].queries[1].properties[1] == 1u);

  // malformed XML includes line number; <bind-property> rejects field+property and misplaced lengthKey.
  MustFail("<esptool>\n<rule", "(line ");
  MustFail(Doc(R"(<rule name="r" event="FoRead"><bind-property target="process" field="ReadRange" property="6" key="1"/></rule>)"),
           "cannot specify both field and property");
  MustFail(Doc(R"(<rule name="r" event="FoRead"><bind-property target="process" property="6" key="1" lengthKey="2"/></rule>)"),
           "lengthKey requires field");
}

TEST_CASE("XML validation distinguishes absent conditions and invalid inputs") {
  using esptool::esp::BuildRulePlan;
  for (const auto* input : {
      R"(<rule event="ProcessCreate" action="4294967297"/>)",
      R"(<rule event="ProcessCreate" action="10"/>)",
      R"(<rule event="ProcessCreate"><filter type="10" operand="4294967302" value="7" op="eq"/></rule>)",
      R"(<rule event="ProcessCreate"><filter/></rule>)",
      R"(<rule event="ProcessCreate"><filter scope="target"/></rule>)",
      R"(<rule event="ProcessCreate"><filter property="6"/></rule>)",
      R"(<rule event="ProcessCreate">bad text</rule>)",
      R"(<collection name="x"><entry value="a"><![CDATA[b]]></entry></collection>)"}) {
    INFO(input);
    CHECK_FALSE(ParseRuleText(Doc(input)).ok);
  }
  auto good = ParseRuleText(Doc(
      R"(<collection name="x"><entry>a<![CDATA[b&c]]>d</entry></collection>)"
      R"(<rule event="ProcessCreate" action="0"/>)"));
  REQUIRE(good.ok);
  REQUIRE(good.document.collections.size() == 1);
  REQUIRE(good.document.collections[0].entries.size() == 1);
  CHECK(good.document.collections[0].entries[0] == "ab&cd");
  const auto plan = BuildRulePlan(good.document);
  REQUIRE(plan.ok);
  CHECK(plan.rules.at(0).action == 1);
  CHECK(plan.queue_lifetime == 1);
  good.document.rules[0].action = 4294967297ULL;
  CHECK_FALSE(BuildRulePlan(good.document).ok);
}

TEST_CASE("The offline rule plan resolves inherited targets and rejects ambiguities") {
  using esptool::esp::BuildRulePlan;
  auto doc = ParseRuleText(Doc(
      R"(<rule event="FoWrite"><and field="IoFlags">)"
      R"(<filter type="0" comparisonType="3" op="gt" value="2"/>)"
      R"(<filter type="0" comparisonType="3" op="lt" value="7"/>)"
      R"(</and></rule>)"));
  REQUIRE(doc.ok);
  const auto plan = BuildRulePlan(doc.document);
  INFO(plan.error);
  REQUIRE(plan.ok);
  CHECK(Has(plan.Describe(), "IoFlags event+0"));
  CHECK_FALSE(Has(plan.Describe(), "WriteBufferSize"));
  esptool::JsonWriter writer;
  writer.BeginObject();
  plan.WriteJson(writer);
  writer.EndObject();
  CHECK(Has(writer.Str(), "IoFlags"));
  for (const auto* bad : {
      R"(<rule event="FoWrite"><filter comparisonType="3" value="1"/></rule>)",
      R"(<rule name="x" event="FoRead"/><rule name="x" event="FoRead"/>)",
      R"(<rule event="FoRead" subrule="true"/><rule event="FoRead"/>)",
      R"(<rule event="FoRead" action="match-subrules"/>)",
      R"(<rule event="FoRead"/><rule event="FoWrite" action="match-subrules"/>)",
      R"(<rule event="FoRead"/><rule event="FoRead" lifetime="persisted" action="match-subrules"/>)",
      R"(<rule event="FoRead" action="notify"><subrule ref="unknown"/></rule>)"}) {
    INFO(bad);
    const auto negative = ParseRuleText(Doc(bad));
    REQUIRE(negative.ok);
    CHECK_FALSE(BuildRulePlan(negative.document).ok);
  }
}

TEST_CASE("Offline collection conversion and union slots match the rule builder") {
  using esptool::esp::BuildRulePlan;
  for (const auto* input : {
      R"(<rule event="ProcessCreate"><filter type="10" operand="6" value="7" op="eq"/></rule>)",
      R"(<rule event="ObCreateHandle"><bind-property target="process" scope="target" key="1" property="6"/><bind-property target="process" scope="target" key="2" property="13"/></rule>)",
      R"(<rule event="ObCreateHandle"><context-write target="process" scope="target" key="1" value="1"/><context-write target="process" scope="target" key="2" value="2"/></rule>)",
      R"(<rule event="FoCreate"><filter type="0" field="RemoteClient.IpAddress" comparisonType="15" op="in" value="127.0.0.1"/></rule>)"}) {
    INFO(input);
    const auto parsed = ParseRuleText(Doc(input));
    REQUIRE(parsed.ok);
    CHECK(BuildRulePlan(parsed.document).ok);
  }
  for (const auto* input : {
      R"(<rule event="FoCreate"><filter type="0" field="RemoteClient.IpAddress" comparisonType="15" op="in" value="abcd"/></rule>)",
      R"(<rule event="ObCreateHandle"><bind-property target="process" scope="target" key="1" property="6"/><bind-property target="thread" scope="target" key="2" property="1"/></rule>)",
      R"(<rule event="ObCreateHandle"><context-write target="process" scope="target" key="1" value="1"/><context-write target="thread" scope="target" key="2" value="2"/></rule>)"}) {
    INFO(input);
    const auto parsed = ParseRuleText(Doc(input));
    REQUIRE(parsed.ok);
    CHECK_FALSE(BuildRulePlan(parsed.document).ok);
  }
}
