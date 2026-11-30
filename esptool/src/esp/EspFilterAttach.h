#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include "esp/EspEventIds.h"
#include "esp/EspEventSchema.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspFilterSchema.h"
#include "model/RuleDocument.h"

namespace esptool::esp {

[[nodiscard]] inline bool HasCtorLeaf(const model::FilterNode& node,
                                      std::int32_t ctor) noexcept {
  if (node.kind == model::FilterKind::Leaf) {
    return node.type == ctor;
  }
  for (const model::FilterNode& child : node.children) {
    if (HasCtorLeaf(child, ctor)) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] inline bool HasFileObjectLeaf(
    const model::FilterNode& node) noexcept {
  return HasCtorLeaf(node, kFilterCtorFileObject);
}

[[nodiscard]] inline bool HasProcessLeaf(
    const model::FilterNode& node) noexcept {
  return HasCtorLeaf(node, kFilterCtorProcess);
}

// Maps top-level RuleDescriptor header/actor constructors to their exact
// Filter pointer offsets; returns 0 for event-specific constructors (which
// must bind via ResolveEventFilterSlot on EventSchema).
[[nodiscard]] constexpr std::size_t FilterDescriptorOffsetForCtor(
    std::int32_t ctor) noexcept {
  switch (ctor) {
    case kFilterCtorEvent:
      return kRuleEventFilterOffset;
    case kFilterCtorClient:
      return kRuleClientFilterOffset;
    case kFilterCtorThread:
      return kRuleThreadFilterOffset;
    case kFilterCtorProcess:
      return kRuleProcessFilterOffset;
    case kFilterCtorToken:
      return kRuleProcessTokenFilterOffset;
    default:
      return 0;
  }
}

struct HomogeneousFilterTarget {
  std::int32_t ctor = -1;
  std::string_view field;
  std::string_view scope;
  EspComparisonType untyped_cmp = EspComparisonType::None;
};

// Validates that every leaf inside a filter AST targets a single homogeneous
// constructor (and identical field/comparison_type when ctor == 0 FFI 3, and
// compatible scope). Returns std::nullopt on empty combinators or cross-family
// combinator children (which espclient.dll Filter::new_composite id=308 rejects).
[[nodiscard]] inline std::optional<HomogeneousFilterTarget>
ValidateHomogeneousFilterCtor(const model::FilterNode& node,
                              std::string_view inherited_scope = {}) noexcept {
  const std::string_view effective_scope =
      !node.scope.empty() ? std::string_view(node.scope) : inherited_scope;
  if (node.kind == model::FilterKind::Leaf) {
    if (node.type < kFilterCtorUntyped || node.type > kFilterCtorMax) {
      return std::nullopt;
    }
    if (node.type == kFilterCtorUntyped) {
      const auto cmp = static_cast<EspComparisonType>(node.comparandType);
      if (node.field.empty() && cmp == EspComparisonType::None &&
          !node.hasComparand) {
        return std::nullopt;
      }
      const EspComparisonType resolved_cmp =
          cmp != EspComparisonType::None
              ? cmp
              : (node.comparand >= 1 && node.comparand <= 18
                     ? static_cast<EspComparisonType>(node.comparand)
                     : EspComparisonType::None);
      return HomogeneousFilterTarget{kFilterCtorUntyped, node.field,
                                     effective_scope, resolved_cmp};
    }
    return HomogeneousFilterTarget{node.type, {}, effective_scope,
                                   EspComparisonType::None};
  }
  if (node.kind == model::FilterKind::Not) {
    if (node.children.size() != 1) {
      return std::nullopt;
    }
    return ValidateHomogeneousFilterCtor(node.children[0], effective_scope);
  }
  if (node.children.size() < 2) {
    return std::nullopt;
  }
  const auto first =
      ValidateHomogeneousFilterCtor(node.children[0], effective_scope);
  if (!first) {
    return std::nullopt;
  }
  for (std::size_t i = 1; i < node.children.size(); ++i) {
    const auto next =
        ValidateHomogeneousFilterCtor(node.children[i], effective_scope);
    if (!next || next->ctor != first->ctor) {
      return std::nullopt;
    }
    if (!first->scope.empty() && !next->scope.empty() &&
        !EqualsIdentifierNormalized(first->scope, next->scope)) {
      return std::nullopt;
    }
    if (first->ctor == kFilterCtorUntyped) {
      if (!first->field.empty() && !next->field.empty() &&
          !EqualsIdentifierNormalized(first->field, next->field)) {
        return std::nullopt;
      }
      if (first->untyped_cmp != EspComparisonType::None &&
          next->untyped_cmp != EspComparisonType::None &&
          first->untyped_cmp != next->untyped_cmp) {
        return std::nullopt;
      }
    }
  }
  return HomogeneousFilterTarget{
      first->ctor,
      !first->field.empty() ? first->field : std::string_view{},
      !first->scope.empty() ? first->scope : effective_scope,
      first->untyped_cmp};
}

[[nodiscard]] inline std::size_t FilterRuleOffset(
    const model::FilterNode& node) noexcept {
  const auto target = ValidateHomogeneousFilterCtor(node);
  if (!target || target->ctor <= 0) {
    return 0;
  }
  return FilterDescriptorOffsetForCtor(target->ctor);
}

struct ResolvedFilterSlot {
  SlotTarget target = SlotTarget::EventBlob;
  std::int32_t ctor = 0;
  std::size_t mode_flags_offset = kNoSlotOffset;
  std::size_t filter_offset = kNoSlotOffset;
  std::size_t union_tag_offset = kNoSlotOffset;
  std::uint32_t union_tag_value = 0;
  std::size_t parent_include_offset = kNoSlotOffset;
  EspComparisonType expected_value_cmp = EspComparisonType::None;
  bool completion_only = false;
};

[[nodiscard]] constexpr bool IsActorScope(std::string_view scope) noexcept {
  return EqualsIdentifierNormalized(scope, "actor") ||
         EqualsIdentifierNormalized(scope, "current") ||
         EqualsIdentifierNormalized(scope, "acting");
}

[[nodiscard]] constexpr bool IsActorThreadScope(
    std::string_view scope) noexcept {
  return EqualsIdentifierNormalized(scope, "actorthread") ||
         EqualsIdentifierNormalized(scope, "currentthread") ||
         EqualsIdentifierNormalized(scope, "threadtoken");
}

// Resolves (event_type, ctor, scope, field) to its exact EventConfig or
// RuleDescriptor slot. Fails closed (returns std::nullopt) when unroutable.
[[nodiscard]] constexpr std::optional<ResolvedFilterSlot> ResolveEventFilterSlot(
    std::uint32_t event_type, std::int32_t ctor,
    std::string_view scope = {}, std::string_view field = {},
    EspComparisonType untyped_cmp = EspComparisonType::None,
    bool allow_completion_only = false) noexcept {
  const EventSchemaEntry* schema = FindEventSchema(event_type);
  if (schema == nullptr || event_type == kEventNone) {
    return std::nullopt;
  }

  // Standalone FFI 3 value slot (EspCreateFilter, ctor == 0).
  if (ctor == kFilterCtorUntyped) {
    const ValueSlotSpec* vslot =
        ResolveEventValueSlot(event_type, field, untyped_cmp);
    if (vslot == nullptr) {
      return std::nullopt;
    }
    if (vslot->completion_only && !allow_completion_only) {
      return std::nullopt;
    }
    return ResolvedFilterSlot{
        SlotTarget::EventBlob,
        kFilterCtorUntyped,
        kNoSlotOffset,
        vslot->filter_offset,
        kNoSlotOffset,
        0,
        vslot->parent_include_offset,
        vslot->comparison_type,
        vslot->completion_only,
    };
  }

  if (ctor < kFilterCtorClient || ctor > kFilterCtorMax) {
    return std::nullopt;
  }

  // Explicit actor-thread token routing.
  if (ctor == kFilterCtorToken && IsActorThreadScope(scope)) {
    const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[3];
    return ResolvedFilterSlot{slot.target, slot.ctor, slot.mode_flags_offset,
                              slot.filter_offset};
  }

  // Event-specific slots first unless caller explicitly requested scope="actor".
  if (!IsActorScope(scope)) {
    for (const ObjectSlotSpec& slot : schema->object_slots) {
      if (slot.ctor != ctor) {
        continue;
      }
      if (slot.completion_only && !allow_completion_only &&
          !EqualsIdentifierNormalized(scope, "result")) {
        continue;
      }
      if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target") &&
          !EqualsIdentifierNormalized(scope, slot.scope)) {
        continue;
      }
      return ResolvedFilterSlot{
          slot.target,          slot.ctor,         slot.mode_flags_offset,
          slot.filter_offset,   slot.union_tag_offset,
          slot.union_tag_value, kNoSlotOffset,     EspComparisonType::None,
          slot.completion_only,
      };
    }
    // If an explicit event-specific scope ("parent", "source", "creator", etc.)
    // was requested and did not match, fail closed rather than silently binding
    // to an actor fallback slot.
    if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target")) {
      return std::nullopt;
    }
  }

  // Fallback to top-level RuleDescriptor slots (Event, Client, CurrentThread,
  // CurrentProcess, CurrentProcess.Token).
  for (const ObjectSlotSpec& slot : kRuleDescriptorFallbackSlots) {
    if (slot.ctor == ctor && slot.kind != "thread-token") {
      return ResolvedFilterSlot{slot.target, slot.ctor, slot.mode_flags_offset,
                                slot.filter_offset};
    }
  }
  return std::nullopt;
}

// Canonicalizes query/binding/context kind aliases to schema slot kind names.
[[nodiscard]] constexpr std::string_view NormalizeSlotKindName(
    std::string_view kind) noexcept {
  if (EqualsIdentifierNormalized(kind, "event")) {
    return "event";
  }
  if (EqualsIdentifierNormalized(kind, "client")) {
    return "client";
  }
  if (EqualsIdentifierNormalized(kind, "thread")) {
    return "thread";
  }
  if (EqualsIdentifierNormalized(kind, "threadtoken")) {
    return "thread-token";
  }
  if (EqualsIdentifierNormalized(kind, "process")) {
    return "process";
  }
  if (EqualsIdentifierNormalized(kind, "token") ||
      EqualsIdentifierNormalized(kind, "processtoken")) {
    return "token";
  }
  if (EqualsIdentifierNormalized(kind, "file")) {
    return "file";
  }
  if (EqualsIdentifierNormalized(kind, "fileobject") ||
      EqualsIdentifierNormalized(kind, "fo")) {
    return "fileobject";
  }
  if (EqualsIdentifierNormalized(kind, "filestream") ||
      EqualsIdentifierNormalized(kind, "stream")) {
    return "filestream";
  }
  if (EqualsIdentifierNormalized(kind, "volume")) {
    return "volume";
  }
  if (EqualsIdentifierNormalized(kind, "disk")) {
    return "disk";
  }
  if (EqualsIdentifierNormalized(kind, "registry") ||
      EqualsIdentifierNormalized(kind, "registrykey")) {
    return "registry";
  }
  if (EqualsIdentifierNormalized(kind, "registrykeyobject") ||
      EqualsIdentifierNormalized(kind, "regkeyobject")) {
    return "registry-key-object";
  }
  if (EqualsIdentifierNormalized(kind, "desktop")) {
    return "desktop";
  }
  if (EqualsIdentifierNormalized(kind, "ktm") ||
      EqualsIdentifierNormalized(kind, "ktmtransaction") ||
      EqualsIdentifierNormalized(kind, "transaction")) {
    return "ktm";
  }
  if (EqualsIdentifierNormalized(kind, "pipe")) {
    return "pipe";
  }
  if (EqualsIdentifierNormalized(kind, "mailslot")) {
    return "mailslot";
  }
  return {};
}

// Resolves <query kind="..." .../>, <bind-property target="..."/>, and
// <context-write target="..."/> to the exact ObjectSlotSpec on EventSchema or
// RuleDescriptor. Fails closed (nullptr) when unroutable.
[[nodiscard]] constexpr const ObjectSlotSpec* ResolveEventObjectSlotByKind(
    std::uint32_t event_type, std::string_view raw_kind,
    std::string_view scope = {}, bool allow_completion_only = false) noexcept {
  const std::string_view kind = NormalizeSlotKindName(raw_kind);
  if (kind.empty()) {
    return nullptr;
  }
  const EventSchemaEntry* schema = FindEventSchema(event_type);
  if (schema == nullptr || event_type == kEventNone) {
    return nullptr;
  }

  if (kind == "thread-token" && IsActorScope(scope)) {
    return &kRuleDescriptorFallbackSlots[3];
  }

  if (!IsActorScope(scope)) {
    for (const ObjectSlotSpec& slot : schema->object_slots) {
      if (slot.kind != kind) {
        continue;
      }
      if (slot.completion_only && !allow_completion_only &&
          !EqualsIdentifierNormalized(scope, "result")) {
        continue;
      }
      if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target") &&
          !EqualsIdentifierNormalized(scope, slot.scope)) {
        continue;
      }
      return &slot;
    }
    if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target")) {
      return nullptr;
    }
  }

  for (const ObjectSlotSpec& slot : kRuleDescriptorFallbackSlots) {
    if (slot.kind == kind) {
      return &slot;
    }
  }
  return nullptr;
}

}  // namespace esptool::esp
