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
// combinator children, which the client rejects.
[[nodiscard]] inline std::optional<HomogeneousFilterTarget>
ValidateHomogeneousFilterCtor(const model::FilterNode& node,
                              std::string_view inherited_scope = {},
                              std::string_view inherited_field = {}) noexcept {
  if (!inherited_field.empty() && !node.field.empty() &&
      !EqualsIdentifierNormalized(inherited_field, node.field)) {
    return std::nullopt;
  }
  const auto effective_field = node.field.empty()
      ? inherited_field : std::string_view(node.field);
  const std::string_view effective_scope =
      !node.scope.empty() ? std::string_view(node.scope) : inherited_scope;
  if (node.kind == model::FilterKind::Leaf) {
    if (node.type < kFilterCtorUntyped || node.type > kFilterCtorMax) {
      return std::nullopt;
    }
    if (node.type == kFilterCtorUntyped) {
      const auto cmp = static_cast<EspComparisonType>(node.comparandType);
      if (effective_field.empty() && cmp == EspComparisonType::None &&
          !node.hasComparand) {
        return std::nullopt;
      }
      const EspComparisonType resolved_cmp =
          cmp != EspComparisonType::None || !effective_field.empty()
              ? cmp
              : (node.comparand >= 1 && node.comparand <= 18
                     ? static_cast<EspComparisonType>(node.comparand)
                     : EspComparisonType::None);
      return HomogeneousFilterTarget{kFilterCtorUntyped, effective_field,
                                     effective_scope, resolved_cmp};
    }
    if (!inherited_field.empty()) return std::nullopt;
    return HomogeneousFilterTarget{node.type, {}, effective_scope,
                                   EspComparisonType::None};
  }
  if (node.kind == model::FilterKind::Not) {
    if (node.children.size() != 1) {
      return std::nullopt;
    }
    return ValidateHomogeneousFilterCtor(node.children[0], effective_scope, effective_field);
  }
  if (node.children.size() < 2) {
    return std::nullopt;
  }
  const auto first =
      ValidateHomogeneousFilterCtor(node.children[0], effective_scope, effective_field);
  if (!first) {
    return std::nullopt;
  }
  std::string_view resolved_scope = first->scope;
  std::string_view resolved_field = first->field;
  EspComparisonType resolved_cmp = first->untyped_cmp;
  for (std::size_t i = 1; i < node.children.size(); ++i) {
    const auto next =
        ValidateHomogeneousFilterCtor(node.children[i], effective_scope, effective_field);
    if (!next || next->ctor != first->ctor) {
      return std::nullopt;
    }
    if (!next->scope.empty()) {
      if (resolved_scope.empty()) {
        resolved_scope = next->scope;
      } else if (!EqualsIdentifierNormalized(resolved_scope, next->scope)) {
        return std::nullopt;
      }
    }
    if (first->ctor == kFilterCtorUntyped) {
      if (!next->field.empty()) {
        if (resolved_field.empty()) {
          resolved_field = next->field;
        } else if (!EqualsIdentifierNormalized(resolved_field, next->field)) {
          return std::nullopt;
        }
      }
      if (next->untyped_cmp != EspComparisonType::None) {
        if (resolved_cmp == EspComparisonType::None) {
          resolved_cmp = next->untyped_cmp;
        } else if (resolved_cmp != next->untyped_cmp) {
          return std::nullopt;
        }
      }
    }
  }
  return HomogeneousFilterTarget{
      first->ctor,
      resolved_field,
      !resolved_scope.empty() ? resolved_scope : effective_scope,
      resolved_cmp};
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
  // A parent-chain process predicate attaches to a nested
  // ESP_PROCESS_CONFIG (or its nested Token/ImageFile sub-object at
  // `parent_subobject_rel_offset`) reached through the child process config's
  // +384 parent_process_config pointer. Supports BOTH EventBlob and
  // RuleDescriptor (CurrentProcessConfig +680 / CurrentThread.OwningProcess +288)
  // targets and preserves union_tag_offset/union_tag_value (e.g. 8000/8001).
  bool parent_chain_scope = false;
  bool parent_chain_ancestors = false;
  std::size_t process_config_base = kNoSlotOffset;
  std::size_t parent_subobject_rel_offset = 0;
};

struct ParentChainScopeSpec {
  std::string_view base_process_scope;  // "" = event-first then Descriptor +680
  bool force_descriptor_actor = false;
  bool force_descriptor_actor_thread = false;
  bool ancestors = false;
};

[[nodiscard]] constexpr bool IsActorScope(std::string_view scope) noexcept {
  return EqualsIdentifierNormalized(scope, "actor") ||
         EqualsIdentifierNormalized(scope, "current") ||
         EqualsIdentifierNormalized(scope, "acting");
}

// Parses parent-chain ancestry scopes, both unqualified
// ("parent", "parent-chain", "ancestors") and qualified ("actor-parent",
// "actor-ancestors", "actor-thread-parent", "requestor-parent",
// "source-parent", "target-process-parent", "lock-owner-parent",
// "creator-parent", "target-parent", "target-thread-parent", etc.).
[[nodiscard]] constexpr std::optional<ParentChainScopeSpec>
ParseParentChainScope(std::string_view scope) noexcept {
  if (EqualsIdentifierNormalized(scope, "parent") ||
      EqualsIdentifierNormalized(scope, "parentchain")) {
    return ParentChainScopeSpec{{}, false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "ancestors")) {
    return ParentChainScopeSpec{{}, false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "actorparent") ||
      EqualsIdentifierNormalized(scope, "currentparent")) {
    return ParentChainScopeSpec{"actor", true, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "actorancestors") ||
      EqualsIdentifierNormalized(scope, "currentancestors")) {
    return ParentChainScopeSpec{"actor", true, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "actorthreadparent") ||
      EqualsIdentifierNormalized(scope, "currentthreadparent")) {
    return ParentChainScopeSpec{"actor-thread-process", false, true, false};
  }
  if (EqualsIdentifierNormalized(scope, "actorthreadancestors") ||
      EqualsIdentifierNormalized(scope, "currentthreadancestors")) {
    return ParentChainScopeSpec{"actor-thread-process", false, true, true};
  }
  if (EqualsIdentifierNormalized(scope, "requestorparent")) {
    return ParentChainScopeSpec{"requestor", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "requestorancestors")) {
    return ParentChainScopeSpec{"requestor", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "requestorthreadparent")) {
    return ParentChainScopeSpec{"requestor-thread-process", false, false,
                                false};
  }
  if (EqualsIdentifierNormalized(scope, "requestorthreadancestors")) {
    return ParentChainScopeSpec{"requestor-thread-process", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "sourceparent")) {
    return ParentChainScopeSpec{"source", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "sourceancestors")) {
    return ParentChainScopeSpec{"source", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "targetprocessparent")) {
    return ParentChainScopeSpec{"target-process", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "targetprocessancestors")) {
    return ParentChainScopeSpec{"target-process", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "lockownerparent")) {
    return ParentChainScopeSpec{"lock-owner", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "lockownerancestors")) {
    return ParentChainScopeSpec{"lock-owner", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "creatorparent")) {
    return ParentChainScopeSpec{"creator", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "creatorancestors")) {
    return ParentChainScopeSpec{"creator", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "targetparent")) {
    return ParentChainScopeSpec{"target", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "targetancestors")) {
    return ParentChainScopeSpec{"target", false, false, true};
  }
  if (EqualsIdentifierNormalized(scope, "targetthreadparent")) {
    return ParentChainScopeSpec{"target-thread-process", false, false, false};
  }
  if (EqualsIdentifierNormalized(scope, "targetthreadancestors")) {
    return ParentChainScopeSpec{"target-thread-process", false, false, true};
  }
  return std::nullopt;
}

[[nodiscard]] constexpr bool IsParentChainScope(
    std::string_view scope) noexcept {
  return ParseParentChainScope(scope).has_value();
}

// Relative offset of a nested domain object inside EspProcessConfigRaw (392B).
// Returns kNoSlotOffset for object kinds that cannot live inside ProcessConfig.
[[nodiscard]] constexpr std::size_t ProcessNestedSubObjectRelOffset(
    std::int32_t ctor) noexcept {
  switch (ctor) {
    case kFilterCtorProcess:
      return 0;
    case kFilterCtorToken:
      return 64;
    case kFilterCtorFileStream:
      return 128;
    case kFilterCtorFile:
      return 192;
    case kFilterCtorVolume:
      return 256;
    case kFilterCtorDisk:
      return 320;
    default:
      return kNoSlotOffset;
  }
}

[[nodiscard]] constexpr std::optional<ResolvedFilterSlot>
ResolveParentChainSlotForCtor(const EventSchemaEntry& schema, std::int32_t ctor,
                              const ParentChainScopeSpec& pspec,
                              bool allow_completion_only) noexcept {
  const std::size_t sub_rel = ProcessNestedSubObjectRelOffset(ctor);
  if (sub_rel == kNoSlotOffset) {
    return std::nullopt;
  }

  auto make_resolved = [&](const ObjectSlotSpec& base_proc) noexcept {
    return ResolvedFilterSlot{
        base_proc.target,
        ctor,
        base_proc.mode_flags_offset,
        base_proc.filter_offset,
        base_proc.union_tag_offset,
        base_proc.union_tag_value,
        kNoSlotOffset,
        EspComparisonType::None,
        base_proc.completion_only,
        /*parent_chain_scope=*/true,
        /*parent_chain_ancestors=*/pspec.ancestors,
        /*process_config_base=*/base_proc.mode_flags_offset,
        /*parent_subobject_rel_offset=*/sub_rel,
    };
  };

  if (pspec.force_descriptor_actor) {
    return make_resolved(kRuleDescriptorFallbackSlots[4]);
  }
  if (pspec.force_descriptor_actor_thread) {
    return make_resolved(kRuleDescriptorFallbackSlots[10]);
  }

  for (const ObjectSlotSpec& slot : schema.object_slots) {
    if (slot.ctor != kFilterCtorProcess ||
        slot.mode_flags_offset == kNoSlotOffset) {
      continue;
    }
    if (slot.completion_only && !allow_completion_only) {
      continue;
    }
    if (!pspec.base_process_scope.empty() &&
        !EqualsIdentifierNormalized(pspec.base_process_scope, slot.scope)) {
      continue;
    }
    return make_resolved(slot);
  }

  // Unqualified parent/ancestors on events with no event-blob process slot
  // (e.g. Registry 7000..7014, KTM 3010..3011, VolumeDismount 4001,
  // BootLoadDriver 9000) uses the current process configuration at descriptor offset +680.
  if (pspec.base_process_scope.empty()) {
    return make_resolved(kRuleDescriptorFallbackSlots[4]);
  }
  return std::nullopt;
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

  // Process leaves can target a nested parent chain in the matched
  // ESP_PROCESS_CONFIG or in the rule descriptor's current process (+680)
  // or current thread's owning process (+288).
  const auto parent_spec = ParseParentChainScope(scope);
  if (ctor == kFilterCtorProcess && parent_spec.has_value()) {
    return ResolveParentChainSlotForCtor(*schema, ctor, *parent_spec,
                                         allow_completion_only);
  }

  // Explicit actor-thread token routing.
  if (ctor == kFilterCtorToken && IsActorThreadScope(scope)) {
    const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[3];
    return ResolvedFilterSlot{slot.target, slot.ctor, slot.mode_flags_offset,
                              slot.filter_offset};
  }

  // Explicit RuleDescriptor nested actor slots (actor-image, actor-thread-process,
  // actor-thread-image).
  if (!scope.empty() && !IsActorScope(scope) &&
      !EqualsIdentifierNormalized(scope, "target")) {
    for (std::size_t i = 6; i < kRuleDescriptorFallbackSlots.size(); ++i) {
      const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
      if (slot.ctor == ctor && EqualsIdentifierNormalized(scope, slot.scope)) {
        return ResolvedFilterSlot{slot.target, slot.ctor,
                                  slot.mode_flags_offset, slot.filter_offset};
      }
    }
  }

  // Event-specific slots first unless caller explicitly requested scope="actor".
  if (!IsActorScope(scope)) {
    const bool wants_requestor_thread_token =
        ctor == kFilterCtorToken &&
        (EqualsIdentifierNormalized(scope, "requestorthreadtoken") ||
         EqualsIdentifierNormalized(scope, "requestorthread"));
    for (const ObjectSlotSpec& slot : schema->object_slots) {
      if (slot.ctor != ctor) {
        continue;
      }
      if (slot.completion_only && !allow_completion_only &&
          !EqualsIdentifierNormalized(scope, "result")) {
        continue;
      }
      if (wants_requestor_thread_token) {
        if (slot.kind != "thread-token" ||
            !EqualsIdentifierNormalized(slot.scope, "requestor")) {
          continue;
        }
      } else {
        if (slot.kind == "thread-token" &&
            !EqualsIdentifierNormalized(scope, "targetthread")) {
          continue;
        }
        if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target") &&
            !EqualsIdentifierNormalized(scope, slot.scope)) {
          continue;
        }
      }
      return ResolvedFilterSlot{
          slot.target,          slot.ctor,         slot.mode_flags_offset,
          slot.filter_offset,   slot.union_tag_offset,
          slot.union_tag_value, kNoSlotOffset,     EspComparisonType::None,
          slot.completion_only,
      };
    }
    // Nested objects inside a parent-chain process node (e.g. parent's Token
    // or ImageFile FileStream/File/Volume/Disk) when no event slot matched
    // (preserves FsSetFileInformation 3002 ParentOfTarget scope="parent").
    if (parent_spec.has_value()) {
      return ResolveParentChainSlotForCtor(*schema, ctor, *parent_spec,
                                           allow_completion_only);
    }
    // If an explicit event-specific scope ("source", "creator", etc.) was
    // requested and did not match, fail closed rather than silently binding to
    // an actor fallback slot.
    if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target")) {
      return std::nullopt;
    }
  }

  // Fallback to top-level RuleDescriptor actor slots (Event, Client,
  // CurrentThread, CurrentProcess, CurrentProcess.Token, and CurrentProcess.ImageFile
  // when scope="actor" is explicitly requested).
  for (std::size_t i = 0; i < 6; ++i) {
    const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
    if (slot.ctor == ctor && slot.kind != "thread-token") {
      return ResolvedFilterSlot{slot.target, slot.ctor, slot.mode_flags_offset,
                                slot.filter_offset};
    }
  }
  if (IsActorScope(scope)) {
    for (std::size_t i = 6; i < 10; ++i) {
      const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
      if (slot.ctor == ctor) {
        return ResolvedFilterSlot{slot.target, slot.ctor,
                                  slot.mode_flags_offset, slot.filter_offset};
      }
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

[[nodiscard]] constexpr std::int32_t CtorForNormalizedKind(
    std::string_view kind) noexcept {
  if (kind == "event") return kFilterCtorEvent;
  if (kind == "client") return kFilterCtorClient;
  if (kind == "thread") return kFilterCtorThread;
  if (kind == "process") return kFilterCtorProcess;
  if (kind == "token" || kind == "thread-token") return kFilterCtorToken;
  if (kind == "file") return kFilterCtorFile;
  if (kind == "filestream") return kFilterCtorFileStream;
  if (kind == "fileobject") return kFilterCtorFileObject;
  if (kind == "volume") return kFilterCtorVolume;
  if (kind == "disk") return kFilterCtorDisk;
  if (kind == "registry") return kFilterCtorRegistryKey;
  if (kind == "desktop") return kFilterCtorDesktop;
  if (kind == "ktm") return kFilterCtorKtm;
  if (kind == "pipe") return kFilterCtorPipe;
  if (kind == "mailslot") return kFilterCtorMailslot;
  if (kind == "registry-key-object") return kFilterCtorRegistryKeyObject;
  return -1;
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

  if (kind == "thread-token" &&
      (IsActorScope(scope) || IsActorThreadScope(scope))) {
    return &kRuleDescriptorFallbackSlots[3];
  }
  if (kind == "token" && IsActorThreadScope(scope)) {
    return &kRuleDescriptorFallbackSlots[3];
  }

  if (!scope.empty() && !IsActorScope(scope) &&
      !EqualsIdentifierNormalized(scope, "target")) {
    for (std::size_t i = 6; i < kRuleDescriptorFallbackSlots.size(); ++i) {
      const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
      if (slot.kind == kind && EqualsIdentifierNormalized(scope, slot.scope)) {
        return &slot;
      }
    }
  }

  if (!IsActorScope(scope)) {
    const bool wants_requestor_thread_token =
        kind == "token" &&
        (EqualsIdentifierNormalized(scope, "requestorthreadtoken") ||
         EqualsIdentifierNormalized(scope, "requestorthread"));
    const bool wants_target_thread_token =
        kind == "token" && EqualsIdentifierNormalized(scope, "targetthread");
    for (const ObjectSlotSpec& slot : schema->object_slots) {
      if (wants_requestor_thread_token) {
        if (slot.kind != "thread-token" ||
            !EqualsIdentifierNormalized(slot.scope, "requestor")) {
          continue;
        }
      } else if (wants_target_thread_token) {
        if (slot.kind != "thread-token" ||
            !EqualsIdentifierNormalized(slot.scope, "target-thread")) {
          continue;
        }
      } else {
        if (slot.kind != kind) {
          continue;
        }
        if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target") &&
            !EqualsIdentifierNormalized(scope, slot.scope)) {
          continue;
        }
      }
      if (slot.completion_only && !allow_completion_only &&
          !EqualsIdentifierNormalized(scope, "result")) {
        continue;
      }
      return &slot;
    }
    if (!scope.empty() && !EqualsIdentifierNormalized(scope, "target")) {
      return nullptr;
    }
  }

  for (std::size_t i = 0; i < 6; ++i) {
    const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
    if (slot.kind == kind) {
      return &slot;
    }
  }
  if (IsActorScope(scope)) {
    for (std::size_t i = 6; i < 10; ++i) {
      const ObjectSlotSpec& slot = kRuleDescriptorFallbackSlots[i];
      if (slot.kind == kind) {
        return &slot;
      }
    }
  }
  return nullptr;
}

// Resolves parent-chain <query>/<bind-property>/<context-write> targeting a
// nested parent ESP_PROCESS_CONFIG (or its nested Token/ImageFile sub-object).
[[nodiscard]] constexpr std::optional<ResolvedFilterSlot>
ResolveParentChainObjectTarget(std::uint32_t event_type,
                               std::string_view raw_kind,
                               std::string_view scope,
                               bool allow_completion_only = false) noexcept {
  const auto pspec = ParseParentChainScope(scope);
  if (!pspec.has_value()) {
    return std::nullopt;
  }
  const std::string_view kind = NormalizeSlotKindName(raw_kind);
  const std::int32_t ctor = CtorForNormalizedKind(kind);
  if (ctor < 0) {
    return std::nullopt;
  }
  const EventSchemaEntry* schema = FindEventSchema(event_type);
  if (schema == nullptr || event_type == kEventNone) {
    return std::nullopt;
  }
  return ResolveParentChainSlotForCtor(*schema, ctor, *pspec,
                                       allow_completion_only);
}

// Extracts effective parent-chain attributes (parentFlags, parentDepth),
// objectFlags, and optional processFlags from a filter tree, descending into
// combinator children when the root omits the attributes. Returns false
// if any two nodes in the tree specify conflicting values.
[[nodiscard]] inline bool CollectTreeConfigAttrs(
    const model::FilterNode& node, std::optional<std::uint32_t>& out_obj_flags,
    std::optional<std::uint32_t>& out_parent_flags,
    std::optional<std::uint32_t>& out_parent_depth,
    std::optional<std::uint32_t>* out_proc_flags = nullptr) noexcept {
  if (node.objectFlags.has_value()) {
    if (!out_obj_flags.has_value()) {
      out_obj_flags = node.objectFlags;
    } else if (*out_obj_flags != *node.objectFlags) {
      return false;
    }
  }
  if (out_proc_flags != nullptr && node.processFlags.has_value()) {
    if (!out_proc_flags->has_value()) {
      *out_proc_flags = node.processFlags;
    } else if (**out_proc_flags != *node.processFlags) {
      return false;
    }
  }
  if (node.parentFlags.has_value()) {
    if (!out_parent_flags.has_value()) {
      out_parent_flags = node.parentFlags;
    } else if (*out_parent_flags != *node.parentFlags) {
      return false;
    }
  }
  if (node.parentDepth.has_value()) {
    if (!out_parent_depth.has_value()) {
      out_parent_depth = node.parentDepth;
    } else if (*out_parent_depth != *node.parentDepth) {
      return false;
    }
  }
  for (const model::FilterNode& child : node.children) {
    if (!CollectTreeConfigAttrs(child, out_obj_flags, out_parent_flags,
                                out_parent_depth, out_proc_flags)) {
      return false;
    }
  }
  return true;
}

}  // namespace esptool::esp
