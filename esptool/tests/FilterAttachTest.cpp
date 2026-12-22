#include <doctest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "TestSupport.h"
#include "esp/EspComparandEncode.h"
#include "esp/EspEventIds.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspFilterAttach.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspStatus.h"
#include "model/RuleDocument.h"
#include "model/RuleParser.h"
#include "util/StrHelpers.h"

namespace {

esptool::model::FilterNode MakeLeaf(std::int32_t ctor,
                                    std::string scope = {}) {
  esptool::model::FilterNode node;
  node.kind = esptool::model::FilterKind::Leaf;
  node.type = ctor;
  node.scope = std::move(scope);
  node.propertyId = 1;
  node.value = "1";
  return node;
}

esptool::model::FilterNode MakeCombo(
    esptool::model::FilterKind kind,
    std::vector<esptool::model::FilterNode> children) {
  esptool::model::FilterNode node;
  node.kind = kind;
  node.children = std::move(children);
  return node;
}

}  // namespace

TEST_CASE("Has*Leaf walks nested combinator trees") {
  using namespace esptool::esp;
  using esptool::model::FilterKind;

  const auto tree = MakeCombo(
      FilterKind::And,
      {MakeCombo(FilterKind::Or,
                 {MakeCombo(FilterKind::Not, {MakeLeaf(kFilterCtorProcess)}),
                  MakeLeaf(kFilterCtorEvent)}),
       MakeCombo(FilterKind::Or, {MakeLeaf(kFilterCtorFileObject)})});
  CHECK(HasProcessLeaf(tree));
  CHECK(HasFileObjectLeaf(tree));
  CHECK(HasCtorLeaf(tree, kFilterCtorEvent));
  CHECK_FALSE(HasCtorLeaf(tree, kFilterCtorRegistryKey));
}

TEST_CASE("FilterDescriptorOffsetForCtor maps all 5 top-level RuleDescriptor slots") {
  using namespace esptool::esp;

  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorEvent) == 40);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorClient) == 104);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorThread) == 168);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorProcess) == 688);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorToken) == 752);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorFileObject) == 0);
  CHECK(FilterDescriptorOffsetForCtor(kFilterCtorRegistryKey) == 0);
  CHECK(FilterDescriptorOffsetForCtor(0) == 0);
}

TEST_CASE("ValidateHomogeneousFilterCtor accepts homogeneous trees and rejects cross-family or malformed combinators") {
  using namespace esptool::esp;
  using esptool::model::FilterKind;

  const auto homo_not =
      MakeCombo(FilterKind::Not, {MakeLeaf(kFilterCtorProcess)});
  const auto ok_not = ValidateHomogeneousFilterCtor(homo_not);
  REQUIRE(ok_not.has_value());
  CHECK(ok_not->ctor == kFilterCtorProcess);
  CHECK(FilterRuleOffset(homo_not) == kRuleProcessFilterOffset);

  const auto homo_and = MakeCombo(
      FilterKind::And,
      {MakeLeaf(kFilterCtorProcess), MakeLeaf(kFilterCtorProcess),
       MakeCombo(FilterKind::Not, {MakeLeaf(kFilterCtorProcess)})});
  const auto ok_and = ValidateHomogeneousFilterCtor(homo_and);
  REQUIRE(ok_and.has_value());
  CHECK(ok_and->ctor == kFilterCtorProcess);

  // Cross-family combinator is rejected fail-closed.
  const auto mixed = MakeCombo(
      FilterKind::Or, {MakeLeaf(kFilterCtorProcess), MakeLeaf(kFilterCtorEvent)});
  CHECK_FALSE(ValidateHomogeneousFilterCtor(mixed).has_value());
  CHECK(FilterRuleOffset(mixed) == 0);

  // Empty combinator is rejected fail-closed.
  CHECK_FALSE(
      ValidateHomogeneousFilterCtor(MakeCombo(FilterKind::And, {})).has_value());

  // CA-H16: Child 0 omits scope/field/untyped_cmp, child 1 supplies them -> adopted.
  {
    const auto adopt_scope = MakeCombo(
        FilterKind::And,
        {MakeLeaf(kFilterCtorProcess), MakeLeaf(kFilterCtorProcess, "actor")});
    const auto res = ValidateHomogeneousFilterCtor(adopt_scope);
    REQUIRE(res.has_value());
    CHECK(res->scope == "actor");

    // Child 0 omits scope, child 1 and child 2 conflict -> rejected fail-closed.
    const auto conflict_scope = MakeCombo(
        FilterKind::And,
        {MakeLeaf(kFilterCtorProcess), MakeLeaf(kFilterCtorProcess, "source"),
         MakeLeaf(kFilterCtorProcess, "target-process")});
    CHECK_FALSE(ValidateHomogeneousFilterCtor(conflict_scope).has_value());

    // Untyped field/comparand adoption & conflict check.
    auto u0 = MakeLeaf(kFilterCtorUntyped);
    u0.comparandType = static_cast<std::uint32_t>(EspComparisonType::Integer);
    auto u1 = MakeLeaf(kFilterCtorUntyped);
    u1.field = "DesiredAccess";
    auto u2 = MakeLeaf(kFilterCtorUntyped);
    u2.field = "CreateOptions";
    const auto adopt_u = MakeCombo(FilterKind::And, {u0, u1});
    const auto res_u = ValidateHomogeneousFilterCtor(adopt_u);
    REQUIRE(res_u.has_value());
    CHECK(res_u->field == "DesiredAccess");
    CHECK(res_u->untyped_cmp == EspComparisonType::Integer);

    const auto conflict_u = MakeCombo(FilterKind::And, {u0, u1, u2});
    CHECK_FALSE(ValidateHomogeneousFilterCtor(conflict_u).has_value());
  }

  // CA-L04: ResolveEventObjectSlotByKind supports kind="token" thread-token aliases.
  {
    const ObjectSlotSpec* req_tt =
        ResolveEventObjectSlotByKind(kEventFoCreate, "token", "requestor-thread");
    REQUIRE(req_tt != nullptr);
    CHECK(req_tt->kind == "thread-token");
    CHECK(req_tt->mode_flags_offset == 80u);

    const ObjectSlotSpec* tgt_tt =
        ResolveEventObjectSlotByKind(kEventObCreateHandle, "token", "target-thread");
    REQUIRE(tgt_tt != nullptr);
    CHECK(tgt_tt->kind == "thread-token");
    CHECK(tgt_tt->mode_flags_offset == 72u);
  }

  // CA-M21: CollectTreeConfigAttrs rejects conflicting child flags/depths.
  {
    auto c0 = MakeLeaf(kFilterCtorProcess, "parent");
    c0.parentFlags = 0x08u;
    auto c1 = MakeLeaf(kFilterCtorProcess, "parent");
    c1.parentFlags = 0x10u;
    const auto conflict_tree = MakeCombo(FilterKind::And, {c0, c1});
    std::optional<std::uint32_t> of, pf, pd;
    CHECK_FALSE(CollectTreeConfigAttrs(conflict_tree, of, pf, pd));
  }
}

TEST_CASE("ResolveEventFilterSlot routes 7000/7001 vs 7002..7014, 8000/8001 TargetObjectTag, 5000/6000, and fails closed on invalid pairs") {
  using namespace esptool::esp;

  // 7000/7001: RegistryKey (ctor 8) at +8; 7003..7014: RegistryKeyObject (9) at +8 and RegistryKey (8) at +72.
  const auto r7000 = ResolveEventFilterSlot(kEventRegCreateKey, kFilterCtorRegistryKey);
  REQUIRE(r7000.has_value());
  CHECK(r7000->filter_offset == 8);

  const auto r7003_key = ResolveEventFilterSlot(kEventRegSetValueKey, kFilterCtorRegistryKey);
  REQUIRE(r7003_key.has_value());
  CHECK(r7003_key->filter_offset == 72);

  const auto r7003_obj = ResolveEventFilterSlot(kEventRegSetValueKey, kFilterCtorRegistryKeyObject);
  REQUIRE(r7003_obj.has_value());
  CHECK(r7003_obj->filter_offset == 8);

  // 8000: Desktop (2) sets TargetObjectTag = 10 at +0, ModeFlags at +8, Filter at +16.
  const auto ob_desk = ResolveEventFilterSlot(kEventObCreateHandle, kFilterCtorDesktop);
  REQUIRE(ob_desk.has_value());
  CHECK(ob_desk->union_tag_offset == 0);
  CHECK(ob_desk->union_tag_value == 10u);
  CHECK(ob_desk->mode_flags_offset == 8);
  CHECK(ob_desk->filter_offset == 16);

  // 2000: File (5) sets TargetUnionTag = 1 at +1056, ModeFlags at +1128, Filter at +1136.
  const auto fo_file = ResolveEventFilterSlot(kEventFoCreate, kFilterCtorFile);
  REQUIRE(fo_file.has_value());
  CHECK(fo_file->union_tag_offset == 1056);
  CHECK(fo_file->union_tag_value == 1u);
  CHECK(fo_file->mode_flags_offset == 1128);
  CHECK(fo_file->filter_offset == 1136);

  // PipeFilter (14) on 7000 RegCreateKey has no valid slot -> std::nullopt.
  CHECK_FALSE(ResolveEventFilterSlot(kEventRegCreateKey, kFilterCtorPipe).has_value());
  // DesktopFilter (2) on 1000 ProcessCreate has no valid slot -> std::nullopt.
  CHECK_FALSE(ResolveEventFilterSlot(kEventProcessCreate, kFilterCtorDesktop).has_value());
}

namespace {

void WalkAndVerifyFilterLeaves(
    const esptool::model::FilterNode& node,
    esptool::esp::ComparandArena& arena,
    std::set<std::int32_t>& covered_ctors,
    std::set<std::uint32_t>& covered_comparands) {
  if (node.kind == esptool::model::FilterKind::Leaf) {
    std::uint64_t dummy_collection = 0xC011EC7ULL;
    esptool::esp::EncodedComparand enc{};
    const esptool::esp::EspResult res = esptool::esp::EncodeFilterComparand(
        node, arena, enc,
        [&](const esptool::model::FilterNode&, std::uint32_t,
            void*& out_col) -> bool {
          out_col = &dummy_collection;
          return true;
        });
    CHECK(res == esptool::esp::kOk);
    CHECK(enc.payload != nullptr);
    CHECK(enc.payload_size > 0);
    covered_ctors.insert(node.type);
    covered_comparands.insert(static_cast<std::uint32_t>(enc.comparison_type));
    return;
  }
  for (const auto& child : node.children) {
    WalkAndVerifyFilterLeaves(child, arena, covered_ctors, covered_comparands);
  }
}

}  // namespace

TEST_CASE("CorpusXmlValidation routes and encodes 100 percent of tier1 XML filter roots and queries") {
  using namespace esptool::esp;
  const std::filesystem::path rules_dir = esptool::test::RulesDirPath();
  const std::set<std::string> skip_negative = {
      "deny_registry_object.xml",
      "fixture_collection_open_missing_guid.xml",
      "fixture_combinator_invalid_eventtype.xml",
      "fixture_process_create_process_bad_eventtype.xml",
      "fixture_skip_if_absent_pipe_rejected.xml",
  };

  std::set<std::int32_t> covered_ctors;
  std::set<std::uint32_t> covered_comparands;
  ComparandArena arena;

  for (const auto& entry : std::filesystem::directory_iterator(rules_dir)) {
    if (!entry.is_regular_file() || entry.path().extension() != L".xml") {
      continue;
    }
    const std::string leaf =
        esptool::text::ToUtf8(entry.path().filename().native());
    if (skip_negative.contains(leaf)) {
      continue;
    }
    INFO(leaf);
    const auto parsed = esptool::model::ParseRuleFile(
        esptool::text::ToUtf8(entry.path().native()));
    REQUIRE(parsed.ok);

    for (const auto& rule : parsed.document.rules) {
      INFO(rule.name);
      const std::uint32_t fallback =
          rule.action != 0 ? static_cast<std::uint32_t>(rule.action)
                           : kActionNotify;
      const std::uint32_t sel = rule.selector_override.value_or(
          ActionSelectorForName(rule.actionName, fallback));
      const bool allow_completion =
          (sel == kActionNotifyOnCompletion) ||
          ((rule.flags & kRuleFlagNotifyOnCompletion) != 0);

      for (const auto& root : rule.filters) {
        const auto target = ValidateHomogeneousFilterCtor(root);
        REQUIRE(target.has_value());
        const auto slot = ResolveEventFilterSlot(
            rule.eventType, target->ctor, target->scope, target->field,
            target->untyped_cmp, allow_completion);
        REQUIRE(slot.has_value());
        WalkAndVerifyFilterLeaves(root, arena, covered_ctors,
                                  covered_comparands);
      }

      for (const auto& q : rule.queries) {
        const ObjectSlotSpec* qslot = ResolveEventObjectSlotByKind(
            rule.eventType, q.kind, q.scope, allow_completion);
        const bool parent_q =
            qslot == nullptr &&
            ResolveParentChainObjectTarget(rule.eventType, q.kind, q.scope,
                                           allow_completion)
                .has_value();
        CHECK((qslot != nullptr || parent_q));
      }
    }
  }

  for (std::int32_t ctor = 0; ctor <= kFilterCtorMax; ++ctor) {
    INFO(ctor);
    CHECK(covered_ctors.contains(ctor));
  }
  for (std::uint32_t cmp = 1; cmp <= 18; ++cmp) {
    INFO(cmp);
    CHECK(covered_comparands.contains(cmp));
  }

  // Negative fixtures fail closed on filter homogeneity / event capability.
  const auto bad_combo = esptool::model::ParseRuleFile(
      esptool::test::RulesFile("fixture_combinator_invalid_eventtype.xml"));
  REQUIRE(bad_combo.ok);
  REQUIRE_FALSE(bad_combo.document.rules.empty());
  CHECK(FindEventSchema(bad_combo.document.rules[0].eventType) == nullptr);
  CHECK_FALSE(
      ValidateHomogeneousFilterCtor(bad_combo.document.rules[0].filter)
          .has_value());

  const auto bad_deny = esptool::model::ParseRuleFile(
      esptool::test::RulesFile("deny_registry_object.xml"));
  REQUIRE(bad_deny.ok);
  REQUIRE(bad_deny.document.rules.size() == 1);
  CHECK_FALSE(SupportsEnforcePayload(bad_deny.document.rules[0].eventType));
}
