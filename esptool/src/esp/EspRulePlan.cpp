#include "esp/EspRulePlan.h"

#include <algorithm>
#include <array>
#include <bit>
#include <format>
#include <map>
#include <optional>
#include <utility>

#include "esp/EspCatalog.h"
#include "esp/EspSession.h"
#include "util/StrHelpers.h"

namespace esptool::esp {

namespace {

// Only filter composition requires opaque handles while constructing a
// descriptor. Tokens carry no data. No SDK, client or queue is opened.
EspResult __fastcall MakeFilter(int, const void*, void** out) {
  static unsigned char token{};
  *out = &token;
  return kOk;
}
EspResult __fastcall MakeTypedFilter(int, int, const void*, void** out) {
  return MakeFilter(0, nullptr, out);
}
EspResult __fastcall Combine(void**, void**, void** out) {
  return MakeFilter(0, nullptr, out);
}
EspResult __fastcall Negate(void**, void** out) {
  return MakeFilter(0, nullptr, out);
}
EspResult __fastcall ReleaseFilter(void**) { return kOk; }

void BindPlanFilters(EspApi& api) {
  api.BindExport(kUntypedFilterExport, reinterpret_cast<FARPROC>(MakeFilter));
  for (std::size_t i = 1; i < kTypedFilterExports.size(); ++i) {
    api.BindExport(kTypedFilterExports[i], reinterpret_cast<FARPROC>(MakeTypedFilter));
  }
  for (const char* name : {"EspCreateAndFilter", "EspCreateOrFilter", "EspCreateXorFilter"}) {
    api.BindExport(name, reinterpret_cast<FARPROC>(Combine));
  }
  api.BindExport("EspCreateNotFilter", reinterpret_cast<FARPROC>(Negate));
  api.BindExport("EspCloseFilter", reinterpret_cast<FARPROC>(ReleaseFilter));
}

std::string GuidText(const Guid& id) {
  return text::FormatGuid(std::bit_cast<std::array<std::uint8_t, 16>>(id));
}

std::string RefKey(std::string_view ref) {
  std::array<std::uint8_t, 16> bytes{};
  return text::ParseGuid(ref, bytes) ? text::FormatGuid(bytes) : std::string(ref);
}

void DescribeProperties(const model::FilterNode& node, std::string& subject) {
  if (node.kind == model::FilterKind::Leaf) {
    const auto id = node.propertyId != 0 ? node.propertyId : node.operand;
    if (const auto* property = FindPropertySchema(node.type, id)) {
      subject += std::format(" {}({})", property->alias, id);
    } else {
      subject += std::format(" property={}", id);
    }
    if (!node.collectionName.empty()) subject += " collection=" + node.collectionName;
    return;
  }
  for (const auto& child : node.children) DescribeProperties(child, subject);
}

bool DescribeTarget(const model::FilterNode& root, PlannedRule& row,
                    bool completion) {
  const auto target = ValidateHomogeneousFilterCtor(root);
  if (!target) return false;
  const auto slot = ResolveEventFilterSlot(row.event_type, target->ctor,
      target->scope, target->field, target->untyped_cmp, completion);
  if (!slot) return false;
  const auto origin = slot->target == SlotTarget::Descriptor ? "rule" : "event";
  auto subject = std::string(target->field);
  if (target->ctor == kFilterCtorUntyped) {
    const auto* field = ResolveEventValueSlot(row.event_type, target->field,
                                              target->untyped_cmp);
    if (!field || (target->untyped_cmp != EspComparisonType::None &&
                   field->comparison_type != target->untyped_cmp)) return false;
    subject = field->name;
  } else {
    auto scope = target->scope;
    if (scope.empty()) {
      const auto& event = *FindEventSchema(row.event_type);
      const auto match = [&](const ObjectSlotSpec& item) {
        return item.ctor == slot->ctor && item.filter_offset == slot->filter_offset &&
               item.target == slot->target;
      };
      for (const auto& item : event.object_slots) {
        if (match(item)) { scope = item.scope; break; }
      }
      for (const auto& item : kRuleDescriptorFallbackSlots) {
        if (match(item)) { scope = item.scope; break; }
      }
    }
    subject = std::format("{} scope={}",
        FilterCreateExportForSelector(static_cast<std::size_t>(target->ctor)),
        scope.empty() ? "default" : scope);
    DescribeProperties(root, subject);
  }
  if (slot->parent_chain_scope) {
    std::optional<std::uint32_t> flags, parent_flags, depth, process_flags;
    if (!CollectTreeConfigAttrs(root, flags, parent_flags, depth, &process_flags)) {
      return false;
    }
    row.targets.push_back(std::format("filter {} base={}+{} depth={}",
        subject, origin, slot->process_config_base, depth.value_or(1)));
  } else {
    row.targets.push_back(std::format("filter {} {}+{}", subject, origin,
                                      slot->filter_offset));
  }
  return true;
}

}  // namespace

RulePlan BuildRulePlan(const model::RuleDocument& document) {
  RulePlan plan;
  auto reject = [&](std::string message) {
    plan.error = std::move(message);
    return std::move(plan);
  };
  if (document.rules.empty()) return reject("at least one rule is required");
  const auto& client = document.client;
  const auto name = text::ToUtf16(client.name);
  if (name.empty() || name.size() > 256) {
    return reject("client name must be 1..256 UTF-16 code units");
  }
  const auto raw_altitude = text::Trim(client.altitude);
  if (!raw_altitude.empty()) {
    const auto altitude = text::ToUtf16(raw_altitude);
    if (altitude.empty() || altitude.size() > 256) {
      return reject("client altitude must be 1..256 UTF-16 code units");
    }
  }
  if (client.hasGuid && IsNull(client.guid)) return reject("client GUID must be nonzero");
  std::map<std::string, std::size_t> aliases;
  for (const auto& c : document.collections) {
    if (c.name.empty() || std::ranges::find(plan.collections, c.name) !=
                          plan.collections.end()) {
      return reject("empty or duplicate collection name: " + c.name);
    }
    if (c.open && (!c.hasGuid || IsNull(c.guid))) {
      return reject("open collection requires a GUID: " + c.name);
    }
    if (!c.open) {
      // An opened collection's type is established by the connected client.
      if (!c.entryUpdates.empty()) {
        for (const auto& item : c.entryUpdates) {
          if (!ValidateCollectionEntry(c.type, item.value)) {
            return reject("invalid collection entry: " + c.name);
          }
        }
      } else {
        for (const auto& value : c.entries) {
          if (!ValidateCollectionEntry(c.type, value)) {
            return reject("invalid collection entry: " + c.name);
          }
        }
      }
    }
    plan.collections.push_back(c.name);
  }
  EspApi offline;
  BindPlanFilters(offline);
  EspSession builder(offline);
  builder.planning_document_ = &document;
  plan.rules.reserve(document.rules.size());
  for (std::size_t i = 0; i < document.rules.size(); ++i) {
    const auto& spec = document.rules[i];
    PlannedRule& row = plan.rules.emplace_back();
    row.name = spec.name.empty() ? spec.eventName : spec.name;
    if (row.name.empty()) row.name = std::to_string(spec.eventType);
    const auto prefix = std::format("rule {} ({}): ", i + 1, row.name);
    row.id = spec.hasId ? spec.id : Guid{};
    row.event_type = spec.eventType;
    row.order = spec.hasOrderGroup ? spec.orderGroup : kRuleOrderKey;
    row.lifetime = spec.modifier_override.value_or(
        static_cast<std::uint32_t>(spec.lifetime));
    if (row.event_type == 0 || !FindEventSchema(row.event_type)) {
      return reject(prefix + "invalid event type");
    }
    const auto& schema = *FindEventSchema(row.event_type);
    if (row.lifetime < kRuleLifetimeClientSession ||
        row.lifetime > kRuleLifetimePersistedEarlyBoot ||
        (row.lifetime == kRuleLifetimePersistedEarlyBoot && !schema.boot_support) ||
        (row.event_type == kEventBootLoadDriver &&
         row.lifetime != kRuleLifetimePersistedEarlyBoot)) {
      return reject(prefix + "incompatible event and lifetime");
    }
    if (spec.action > kActionMax) return reject(prefix + "invalid action");
    const auto named = ParseActionName(spec.actionName);
    if (!spec.actionName.empty() &&
        (!named || (spec.selector_override && *named != *spec.selector_override))) {
      return reject(prefix + "invalid action name or conflicting selector");
    }
    row.action = spec.selector_override.value_or(named.value_or(
        spec.action ? static_cast<std::uint32_t>(spec.action) : kActionNotify));
    if (!row.action || row.action > kActionMax) {
      return reject(prefix + "invalid action selector");
    }
    if (row.action == kActionBlock) {
      const bool boot = row.event_type == kEventBootLoadDriver;
      const auto reason = spec.block_reason_override.value_or(
          boot ? kBlockReasonBadImage : kBlockReasonNotFound);
      if (!SupportsEnforcePayload(row.event_type) ||
          (boot ? (reason < kBlockReasonBadImage || reason > kBlockReasonBadImageBootCritical)
                : (reason < kBlockReasonVirusInfected || reason > kBlockReasonNotFound))) {
        return reject(prefix + "incompatible block action or reason");
      }
    }
    const bool completion = row.action == kActionNotifyOnCompletion ||
                            (spec.flags & kRuleFlagNotifyOnCompletion) != 0;
    if (completion && (schema.caps_mask & kEventCapNotifyOnCompletion) == 0) {
      return reject(prefix + "event does not support completion");
    }
    row.needs_queue = ResolvedActionNeedsQueue(spec.action, spec.actionName,
                                               spec.selector_override, spec.notify);
    if (row.needs_queue) {
      plan.queue_lifetime = std::max(plan.queue_lifetime,
          std::min(row.lifetime, kEventQueueLifetimePersisted));
    }
    if (row.action == kActionMatchSubrules) {
      if (spec.subruleRefs.empty()) {
        if (i == 0) return reject(prefix + "missing child rule");
        row.children.push_back(i - 1);
      }
      for (const auto& ref : spec.subruleRefs) {
        const auto found = aliases.find(RefKey(ref));
        if (found == aliases.end()) return reject(prefix + "unknown or forward subrule: " + ref);
        if (std::ranges::find(row.children, found->second) != row.children.end()) {
          return reject(prefix + "duplicate subrule: " + ref);
        }
        row.children.push_back(found->second);
      }
      for (const auto index : row.children) {
        auto& child = plan.rules[index];
        if (child.event_type != row.event_type || child.lifetime != row.lifetime ||
            child.action == kActionNotifyOnCompletion) {
          return reject(prefix + "incompatible subrule: " + child.name);
        }
        child.subrule = true;
      }
    } else if (!spec.subruleRefs.empty()) {
      return reject(prefix + "subrule references require match-subrules");
    }
    if (!spec.name.empty() && !aliases.emplace(RefKey(spec.name), i).second) {
      return reject(prefix + "duplicate rule name or GUID alias");
    }
    if (!IsNull(row.id)) {
      const auto [it, added] = aliases.emplace(GuidText(row.id), i);
      if (!added && it->second != i) return reject(prefix + "duplicate rule GUID or alias");
    }
    const auto describe = [&](const model::FilterNode& node) {
      return !EspSession::IsEmptyFilter(node) && DescribeTarget(node, row, completion);
    };
    if (spec.filters.empty()) {
      if (!EspSession::IsEmptyFilter(spec.filter) && !describe(spec.filter)) {
        return reject(prefix + "unresolved filter target");
      }
    } else {
      for (const auto& node : spec.filters) {
        if (!describe(node)) return reject(prefix + "unresolved filter target");
      }
    }
    for (const auto& q : spec.queries) {
      auto query = std::format("query {} scope={}", q.kind, q.scope.empty() ? "default" : q.scope);
      for (auto prop : q.properties) query += " " + std::to_string(prop);
      row.targets.push_back(std::move(query));
    }
    for (const auto& v : spec.valueIncludes) {
      row.targets.push_back(std::string(v.include ? "include " : "exclude ") + v.field);
    }
    for (const auto& b : spec.bindings) {
      const auto source = b.field.empty()
          ? std::format("{} property={} scope={}", b.target, b.propertyId,
                        b.scope.empty() ? "default" : b.scope)
          : b.field;
      row.targets.push_back(std::format("bind {} key={} length_key={}", source,
                                       b.bindingKey, b.lengthBindingKey));
    }
    for (const auto& write : spec.contextWrites) {
      row.targets.push_back(std::format("context {} key={} operation={} lifetime={}",
          write.target, write.keyId, write.operation, write.lifetime));
    }
    for (const auto& mod : spec.modifications) {
      row.targets.push_back(std::format("modify type={}", mod.type));
    }
    RuleDescriptor descriptor{};
    descriptor.event_type = row.event_type;
    descriptor.action_selector = row.action;
    descriptor.lifetime = row.lifetime;
    descriptor.flags = spec.flags;
    if (Failed(builder.EncodeRuleEventModify(descriptor, spec))) {
      return reject(prefix + "invalid event modification");
    }
    if (Failed(builder.BuildAndAttachRuleConfig(descriptor, spec))) {
      return reject(prefix + "invalid filter, query, binding or context configuration");
    }
  }
  for (std::size_t i = 0; i < plan.rules.size(); ++i) {
    const auto& row = plan.rules[i];
    if (!row.subrule && (document.rules[i].subrule ||
                         row.action == kActionContinueMatchingNextSubrule)) {
      return reject("unreferenced child rule: " + row.name);
    }
  }
  plan.ok = true;
  return plan;
}

void RulePlan::WriteJson(JsonWriter& jw) const {
  if (!ok) jw.Key("error").String(error);
  jw.Key("queue_required").Bool(queue_lifetime != 0);
  jw.Key("queue_lifetime").Uint64(queue_lifetime);
  jw.Key("collections").BeginArray();
  for (const auto& name : collections) jw.String(name);
  jw.EndArray();
  jw.Key("rules").BeginArray();
  for (const auto& row : rules) {
    jw.BeginObject();
    jw.Key("name").String(row.name);
    jw.Key("id").String(IsNull(row.id) ? "generated" : GuidText(row.id));
    jw.Key("event_type").Uint64(row.event_type);
    jw.Key("action").Uint64(row.action);
    jw.Key("lifetime").Uint64(row.lifetime);
    jw.Key("order_group").Uint64(row.order);
    jw.Key("queue_required").Bool(row.needs_queue);
    jw.Key("subrule").Bool(row.subrule);
    jw.Key("children").BeginArray();
    for (const auto index : row.children) jw.String(rules[index].name);
    jw.EndArray();
    jw.Key("targets").BeginArray();
    for (const auto& target : row.targets) jw.String(target);
    jw.EndArray();
    jw.EndObject();
  }
  jw.EndArray();
  jw.Key("requires_live_checks").String("authorization, existing objects and driver acceptance");
}

std::string RulePlan::Describe() const {
  if (!ok) return error;
  auto text = std::format("{} rules, queue lifetime {} (0 = no queue)\n",
                          rules.size(), queue_lifetime);
  for (const auto& name : collections) text += "collection " + name + "\n";
  for (const auto& row : rules) {
    text += std::format("{} {} id={} event={} action={} lifetime={} order={} queue={}\n",
        row.subrule ? "child" : "rule", row.name,
        IsNull(row.id) ? "generated" : GuidText(row.id), row.event_type,
        row.action, row.lifetime, row.order, row.needs_queue);
    for (const auto index : row.children) text += "  child " + rules[index].name + "\n";
    for (const auto& target : row.targets) text += "  " + target + "\n";
  }
  return text + "Authorization, existing objects and driver acceptance require a live check.";
}

}  // namespace esptool::esp
