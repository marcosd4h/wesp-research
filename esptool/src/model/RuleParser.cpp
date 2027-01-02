// XmlLite rule parser with fail-closed validation across all 46 active WESP
// events, 143 object properties, 18 comparison types, 9 rule actions, and
// 4 event-modification types.

#include "model/RuleParser.h"

#include <Windows.h>
#include <shlwapi.h>
#include <wrl/client.h>
#include <xmllite.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <format>
#include <limits>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "esp/EspComparandEncode.h"
#include "esp/EspEventSchema.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspTypes.h"
#include "util/StrHelpers.h"
#include "util/UniqueWin.h"

#pragma comment(lib, "xmllite.lib")
#pragma comment(lib, "shlwapi.lib")

namespace esptool::model {
namespace {

using Microsoft::WRL::ComPtr;

constexpr std::size_t kMaxDepth = 16;
constexpr std::uint64_t kMaxRuleFileBytes = 64 * 1024 * 1024;
constexpr std::string_view kDocumentRoot = "esptool";

[[nodiscard]] HRESULT MakeXmlReader(ComPtr<IXmlReader>& reader) noexcept {
  return CreateXmlReader(__uuidof(IXmlReader),
                         reinterpret_cast<void**>(reader.GetAddressOf()),
                         nullptr);
}

[[nodiscard]] ComPtr<IStream> MemoryStream(std::string_view text) {
  ComPtr<IStream> stream;
  stream.Attach(SHCreateMemStream(reinterpret_cast<const BYTE*>(text.data()),
                                  static_cast<UINT>(text.size())));
  return stream;
}

[[nodiscard]] std::string MakeError(std::string_view message,
                                    std::uint32_t line) {
  if (line == 0) {
    return std::string(message);
  }
  return std::format("{} (line {})", message, line);
}

class AttributeReader {
 public:
  explicit AttributeReader(IXmlReader& reader) : reader_(reader) {}

  void Collect() {
    items_.clear();
    used_.clear();
    if (reader_.MoveToFirstAttribute() != S_OK) {
      return;
    }
    do {
      const wchar_t* name = nullptr;
      const wchar_t* value = nullptr;
      if (reader_.GetLocalName(&name, nullptr) == S_OK &&
          reader_.GetValue(&value, nullptr) == S_OK && name != nullptr &&
          value != nullptr) {
        items_.emplace_back(text::ToLowerAscii(text::ToUtf8(name)),
                            text::ToUtf8(value));
        used_.push_back(false);
      }
    } while (reader_.MoveToNextAttribute() == S_OK);
    reader_.MoveToElement();
  }

  [[nodiscard]] const std::string* Find(std::string_view name) const noexcept {
    for (std::size_t i = 0; i < items_.size(); ++i) {
      if (items_[i].first == name) {
        used_[i] = true;
        return &items_[i].second;
      }
    }
    return nullptr;
  }

  [[nodiscard]] std::string Get(std::string_view name,
                                std::string_view fallback = {}) const {
    const std::string* value = Find(name);
    return value != nullptr ? *value : std::string(fallback);
  }

  [[nodiscard]] bool VerifyAllKnown(std::string_view element_name,
                                    std::string& error,
                                    std::uint32_t line) const {
    for (std::size_t i = 0; i < items_.size(); ++i) {
      if (!used_[i]) {
        error = MakeError(
            std::format("unknown attribute '{}' on <{}>", items_[i].first,
                        element_name),
            line);
        return false;
      }
    }
    return true;
  }

 private:
  IXmlReader& reader_;
  std::vector<std::pair<std::string, std::string>> items_;
  mutable std::vector<bool> used_;
};

[[nodiscard]] bool ParseSigned32(std::string_view raw,
                                 std::int32_t& out) noexcept {
  std::uint64_t parsed = 0;
  if (raw.empty()) {
    return false;
  }
  const bool negative = raw.front() == '-';
  const std::string_view body = negative ? raw.substr(1) : raw;
  if (!text::ParseUnsigned(body, parsed)) {
    return false;
  }
  if (negative ? parsed > (1ull << 31)
               : parsed > static_cast<std::uint64_t>(
                              std::numeric_limits<std::int32_t>::max())) {
    return false;
  }
  out = negative
            ? static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(parsed))
            : static_cast<std::int32_t>(parsed);
  return true;
}

[[nodiscard]] bool ParseUnsigned32(std::string_view raw,
                                   std::uint32_t& out) noexcept {
  std::uint64_t parsed = 0;
  if (!text::ParseUnsigned(raw, parsed) ||
      parsed > std::numeric_limits<std::uint32_t>::max()) {
    return false;
  }
  out = static_cast<std::uint32_t>(parsed);
  return true;
}

[[nodiscard]] bool ParseUnsigned64(std::string_view raw,
                                   std::uint64_t& out) noexcept {
  return text::ParseUnsigned(raw, out);
}

[[nodiscard]] bool ParseBoolAttr(std::string_view raw, bool& out) noexcept {
  const std::string_view t = text::Trim(raw);
  if (t == "1" || text::EqualsIgnoreCase(t, "true")) {
    out = true;
    return true;
  }
  if (t == "0" || text::EqualsIgnoreCase(t, "false")) {
    out = false;
    return true;
  }
  return false;
}

[[nodiscard]] bool ParsePropertyToken(std::int32_t ctor, std::string_view raw,
                                      std::uint32_t& out_id) noexcept {
  const std::string_view t = text::Trim(raw);
  if (t.empty()) {
    return false;
  }
  if (t.size() > 8 && text::EqualsIgnoreCase(t.substr(0, 8), "context:")) {
    std::uint32_t key = 0;
    if (!ParseUnsigned32(t.substr(8), key) ||
        key > esp::kContextKeyMaxUserId) {
      return false;
    }
    out_id = esp::MakeContextKeyPropertyId(key);
    return true;
  }
  if (ParseUnsigned32(t, out_id)) {
    return true;
  }
  if (ctor > 0) {
    if (const auto resolved = esp::ResolvePropertyByName(ctor, t)) {
      out_id = *resolved;
      return true;
    }
  }
  return false;
}

[[nodiscard]] std::int32_t CtorForQueryKind(std::string_view kind) noexcept {
  if (const auto c = esp::ResolveFilterConstructorByName(kind);
      c.has_value() && *c > 0) {
    return *c;
  }
  if (text::EqualsIgnoreCase(kind, "registry")) {
    return esp::kFilterCtorRegistryKey;
  }
  return 0;
}

[[nodiscard]] std::optional<std::string> LocalNameLower(IXmlReader& reader) {
  const wchar_t* raw_name = nullptr;
  if (reader.GetLocalName(&raw_name, nullptr) != S_OK || raw_name == nullptr) {
    return std::nullopt;
  }
  return text::ToLowerAscii(text::ToUtf8(raw_name));
}

[[nodiscard]] std::optional<FilterKind> FilterKindFromTag(
    std::string_view name) noexcept {
  if (name == "and") {
    return FilterKind::And;
  }
  if (name == "or") {
    return FilterKind::Or;
  }
  if (name == "xor") {
    return FilterKind::Xor;
  }
  if (name == "not") {
    return FilterKind::Not;
  }
  return std::nullopt;
}

[[nodiscard]] bool ParseRuleLifetimeText(std::string_view raw,
                                         RuleLifetime& out) noexcept {
  const std::string_view t = text::Trim(raw);
  if (t == "1" || text::EqualsIgnoreCase(t, "transient") ||
      text::EqualsIgnoreCase(t, "client-session") ||
      text::EqualsIgnoreCase(t, "client_session") ||
      text::EqualsIgnoreCase(t, "connection")) {
    out = RuleLifetime::ClientSession;
    return true;
  }
  if (t == "2" || text::EqualsIgnoreCase(t, "boot-session") ||
      text::EqualsIgnoreCase(t, "boot_session")) {
    out = RuleLifetime::BootSession;
    return true;
  }
  if (t == "3" || text::EqualsIgnoreCase(t, "persistent") ||
      text::EqualsIgnoreCase(t, "persisted")) {
    out = RuleLifetime::Persisted;
    return true;
  }
  if (t == "4" || text::EqualsIgnoreCase(t, "persisted-early-boot") ||
      text::EqualsIgnoreCase(t, "persisted_early_boot") ||
      text::EqualsIgnoreCase(t, "early-boot") ||
      text::EqualsIgnoreCase(t, "early_boot") ||
      text::EqualsIgnoreCase(t, "boot")) {
    out = RuleLifetime::PersistedEarlyBoot;
    return true;
  }
  return false;
}

[[nodiscard]] bool ParseModifyType(std::string_view raw,
                                   std::uint32_t& out) noexcept {
  const std::string_view t = text::Trim(raw);
  if (t == "1" || text::EqualsIgnoreCase(t, "ob-create") ||
      text::EqualsIgnoreCase(t, "ob_create") ||
      text::EqualsIgnoreCase(t, "ob-create-handle") ||
      text::EqualsIgnoreCase(t, "ob_create_handle")) {
    out = esp::kEventModifyTypeObCreateHandle;
    return true;
  }
  if (t == "2" || text::EqualsIgnoreCase(t, "ob-duplicate") ||
      text::EqualsIgnoreCase(t, "ob_duplicate") ||
      text::EqualsIgnoreCase(t, "ob-duplicate-handle") ||
      text::EqualsIgnoreCase(t, "ob_duplicate_handle")) {
    out = esp::kEventModifyTypeObDuplicateHandle;
    return true;
  }
  if (t == "3" || text::EqualsIgnoreCase(t, "fo-create") ||
      text::EqualsIgnoreCase(t, "fo_create")) {
    out = esp::kEventModifyTypeFoCreate;
    return true;
  }
  if (t == "4" || text::EqualsIgnoreCase(t, "fs-query-open") ||
      text::EqualsIgnoreCase(t, "fs_query_open") ||
      text::EqualsIgnoreCase(t, "fs-query-open-file") ||
      text::EqualsIgnoreCase(t, "fs_query_open_file")) {
    out = esp::kEventModifyTypeFsQueryOpenFile;
    return true;
  }
  return false;
}

[[nodiscard]] std::optional<std::size_t> ResolveMbiSlotIndex(
    std::string_view name) noexcept {
  const std::string_view t = text::Trim(name);
  if (text::EqualsIgnoreCase(t, "baseaddress") ||
      text::EqualsIgnoreCase(t, "base_address") ||
      text::EqualsIgnoreCase(t, "base-address")) {
    return 0;
  }
  if (text::EqualsIgnoreCase(t, "allocationbase") ||
      text::EqualsIgnoreCase(t, "allocation_base") ||
      text::EqualsIgnoreCase(t, "allocation-base")) {
    return 1;
  }
  if (text::EqualsIgnoreCase(t, "allocationprotect") ||
      text::EqualsIgnoreCase(t, "allocation_protect") ||
      text::EqualsIgnoreCase(t, "allocation-protect")) {
    return 2;
  }
  if (text::EqualsIgnoreCase(t, "partitionid") ||
      text::EqualsIgnoreCase(t, "partition_id") ||
      text::EqualsIgnoreCase(t, "partition-id")) {
    return 3;
  }
  if (text::EqualsIgnoreCase(t, "regionsize") ||
      text::EqualsIgnoreCase(t, "region_size") ||
      text::EqualsIgnoreCase(t, "region-size")) {
    return 4;
  }
  if (text::EqualsIgnoreCase(t, "state")) {
    return 5;
  }
  if (text::EqualsIgnoreCase(t, "protect")) {
    return 6;
  }
  if (text::EqualsIgnoreCase(t, "type") ||
      text::EqualsIgnoreCase(t, "memtype") ||
      text::EqualsIgnoreCase(t, "mem_type")) {
    return 7;
  }
  return std::nullopt;
}

class DocumentParser {
 public:
  explicit DocumentParser(std::string text) : text_(std::move(text)) {}

  [[nodiscard]] ParseOutcome Run() {
    UniqueComApartment apartment;
    if (!apartment.usable()) {
      ParseOutcome outcome;
      outcome.error = "COM initialization failed";
      return outcome;
    }
    return Parse();
  }

 private:
  [[nodiscard]] ParseOutcome Parse() {
    ParseOutcome outcome;

    ComPtr<IStream> stream = MemoryStream(text_);
    if (!stream) {
      outcome.error = "could not create an input stream for the rule document";
      return outcome;
    }

    ComPtr<IXmlReader> reader;
    if (FAILED(MakeXmlReader(reader))) {
      outcome.error = "could not create the XML reader";
      return outcome;
    }
    if (FAILED(reader->SetInput(stream.Get()))) {
      outcome.error = "could not bind the rule document to the XML reader";
      return outcome;
    }

    std::vector<FilterNode> stack;
    std::vector<FilterNode> roots;
    RuleSpec* current_rule = nullptr;
    CollectionSpec* current_collection = nullptr;
    bool in_rules_wrapper = false;
    bool in_collections_wrapper = false;
    std::string active_leaf_tag;
    bool in_entry = false;
    bool entry_has_value_attr = false;
    std::string entry_attr_value;
    std::string entry_inner_text;
    std::uint32_t entry_op = esp::kCollectionUpdateAdd;
    bool saw_root = false;
    bool root_closed = false;

    XmlNodeType node_type = XmlNodeType_None;
    HRESULT read_result = S_OK;
    while ((read_result = reader->Read(&node_type)) == S_OK) {
      if (node_type == XmlNodeType_Element) {
        const std::optional<std::string> decoded =
            LocalNameLower(*reader.Get());
        if (!decoded) {
          continue;
        }
        const std::string& name = *decoded;
        AttributeReader attributes(*reader.Get());
        attributes.Collect();
        std::uint32_t line = 0;
        reader->GetLineNumber(&line);
        const bool is_empty_element = reader->IsEmptyElement() == TRUE;

        if (!saw_root) {
          if (name != kDocumentRoot) {
            outcome.error = MakeError("root element must be <esptool>", line);
            return outcome;
          }
          if (!attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          saw_root = true;
          continue;
        }

        if (root_closed) {
          outcome.error = MakeError(
              std::format("unexpected element <{}> after </esptool>", name),
              line);
          return outcome;
        }

        if (!active_leaf_tag.empty()) {
          outcome.error = MakeError(
              std::format("<{}> cannot contain child element <{}>",
                          active_leaf_tag, name),
              line);
          return outcome;
        }

        if (in_entry) {
          outcome.error = MakeError(
              std::format("<entry> cannot contain child element <{}>", name),
              line);
          return outcome;
        }

        if (name == "client") {
          if (current_rule != nullptr || current_collection != nullptr ||
              in_rules_wrapper || in_collections_wrapper) {
            outcome.error = MakeError(
                "<client> must be a direct child of <esptool>", line);
            return outcome;
          }
          if (!ParseClient(attributes, outcome.document.client, outcome.error,
                           line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "rules") {
          if (current_rule != nullptr || current_collection != nullptr ||
              in_rules_wrapper || in_collections_wrapper) {
            outcome.error = MakeError(
                "<rules> must be a direct child of <esptool>", line);
            return outcome;
          }
          if (!attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          if (!is_empty_element) {
            in_rules_wrapper = true;
          }
        } else if (name == "rule") {
          if (current_rule != nullptr) {
            outcome.error = MakeError("<rule> cannot be nested", line);
            return outcome;
          }
          if (current_collection != nullptr || in_collections_wrapper) {
            outcome.error = MakeError(
                "<rule> cannot appear inside <collections> or <collection>",
                line);
            return outcome;
          }
          outcome.document.rules.emplace_back();
          current_rule = &outcome.document.rules.back();
          if (!ParseRuleAttributes(attributes, *current_rule, outcome.error,
                                   line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          stack.clear();
          roots.clear();
          if (is_empty_element) {
            FinalizeRule(*current_rule, roots);
            current_rule = nullptr;
          }
        } else if (name == "collections") {
          if (current_rule != nullptr) {
            outcome.error =
                MakeError("<collections> cannot appear inside <rule>", line);
            return outcome;
          }
          if (current_collection != nullptr || in_collections_wrapper ||
              in_rules_wrapper) {
            outcome.error = MakeError(
                "<collections> must be a direct child of <esptool>", line);
            return outcome;
          }
          if (!attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          if (!is_empty_element) {
            in_collections_wrapper = true;
          }
        } else if (name == "collection") {
          if (current_rule != nullptr) {
            outcome.error =
                MakeError("<collection> cannot appear inside <rule>", line);
            return outcome;
          }
          if (current_collection != nullptr) {
            outcome.error = MakeError("<collection> cannot be nested", line);
            return outcome;
          }
          if (in_rules_wrapper) {
            outcome.error = MakeError(
                "<collection> cannot appear inside <rules>", line);
            return outcome;
          }
          outcome.document.collections.emplace_back();
          current_collection = &outcome.document.collections.back();
          if (!ParseCollectionAttributes(attributes, *current_collection,
                                         outcome.error, line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          if (is_empty_element) {
            current_collection = nullptr;
          }
        } else if (name == "entry") {
          if (current_collection == nullptr) {
            outcome.error =
                MakeError("<entry> must appear inside <collection>", line);
            return outcome;
          }
          entry_op = esp::kCollectionUpdateAdd;
          if (const std::string* op_attr = attributes.Find("op");
              op_attr != nullptr) {
            if (*op_attr == "1" || text::EqualsIgnoreCase(*op_attr, "add")) {
              entry_op = esp::kCollectionUpdateAdd;
            } else if (*op_attr == "2" ||
                       text::EqualsIgnoreCase(*op_attr, "remove") ||
                       text::EqualsIgnoreCase(*op_attr, "delete")) {
              entry_op = esp::kCollectionUpdateRemove;
            } else {
              outcome.error =
                  MakeError("<entry> op must be add (1) or remove (2)", line);
              return outcome;
            }
          }
          const std::string* val_attr = attributes.Find("value");
          if (!attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          in_entry = true;
          entry_has_value_attr = (val_attr != nullptr);
          entry_attr_value = val_attr != nullptr ? *val_attr : std::string{};
          entry_inner_text.clear();
          if (is_empty_element) {
            current_collection->entryUpdates.push_back(
                CollectionEntrySpec{entry_attr_value, entry_op});
            if (entry_op == esp::kCollectionUpdateAdd) {
              current_collection->entries.push_back(entry_attr_value);
            }
            in_entry = false;
            entry_has_value_attr = false;
            entry_attr_value.clear();
            entry_inner_text.clear();
          }
        } else if (name == "query") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<query> must appear inside <rule>", line);
            return outcome;
          }
          QueryRecipe recipe;
          if (!ParseQueryAttributes(attributes, recipe, outcome.error, line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->queries.push_back(std::move(recipe));
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "subrule") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<subrule> must appear inside <rule>", line);
            return outcome;
          }
          const std::string ref =
              std::string(text::Trim(attributes.Get("ref")));
          if (ref.empty()) {
            outcome.error = MakeError("<subrule> requires ref", line);
            return outcome;
          }
          if (!attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->subruleRefs.push_back(ref);
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "modify") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<modify> must appear inside <rule>", line);
            return outcome;
          }
          EventModifySpec mod;
          if (!ParseModifyAttributes(attributes, mod, outcome.error, line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->modifications.push_back(mod);
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "bind-property") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<bind-property> must appear inside <rule>", line);
            return outcome;
          }
          PropertyBindingSpec bind;
          if (!ParseBindPropertyAttributes(attributes, bind, outcome.error,
                                           line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->bindings.push_back(std::move(bind));
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "context-write") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<context-write> must appear inside <rule>", line);
            return outcome;
          }
          ContextWriteSpec cw;
          if (!ParseContextWriteAttributes(attributes, cw, outcome.error,
                                           line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->contextWrites.push_back(std::move(cw));
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "include-value") {
          if (current_rule == nullptr || !stack.empty()) {
            outcome.error =
                MakeError("<include-value> must appear inside <rule>", line);
            return outcome;
          }
          ValueIncludeSpec vi;
          if (!ParseValueIncludeAttributes(attributes, vi, outcome.error,
                                           line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          current_rule->valueIncludes.push_back(std::move(vi));
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (name == "filter") {
          if (current_rule == nullptr) {
            outcome.error =
                MakeError("<filter> must appear inside <rule>", line);
            return outcome;
          }
          FilterNode leaf;
          leaf.kind = FilterKind::Leaf;
          if (!ParseLeafAttributes(attributes, leaf, outcome.error, line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          if (leaf.field.empty() && !stack.empty()) {
            leaf.field = stack.back().field;
          }
          if (leaf.type == 0 && leaf.field.empty() && !leaf.comparandType &&
              !leaf.hasComparand) {
            outcome.error = MakeError(
                "filter requires an object type, field or comparison type", line);
            return outcome;
          }
          Append(stack, roots, std::move(leaf));
          if (!is_empty_element) {
            active_leaf_tag = name;
          }
        } else if (const std::optional<FilterKind> kind =
                       FilterKindFromTag(name)) {
          if (current_rule == nullptr) {
            outcome.error = MakeError(
                std::format("<{}> must appear inside <rule>", name), line);
            return outcome;
          }
          if (stack.size() >= kMaxDepth) {
            outcome.error = MakeError("filter nesting is too deep", line);
            return outcome;
          }
          FilterNode node;
          node.kind = *kind;
          node.scope = attributes.Get("scope");
          node.field = attributes.Get("field");
          if (node.field.empty() && !stack.empty()) {
            node.field = stack.back().field;
          }
          if (!ParseObjectAndParentFlagAttrs(attributes, node.objectFlags,
                                             &node.processFlags,
                                             node.parentFlags, node.parentDepth,
                                             outcome.error, line) ||
              !attributes.VerifyAllKnown(name, outcome.error, line)) {
            return outcome;
          }
          stack.push_back(std::move(node));
          if (is_empty_element) {
            FilterNode empty = std::move(stack.back());
            stack.pop_back();
            Append(stack, roots, std::move(empty));
          }
        } else {
          outcome.error =
              MakeError(std::format("unknown XML element <{}>", name), line);
          return outcome;
        }
      } else if (node_type == XmlNodeType_EndElement) {
        const std::optional<std::string> decoded =
            LocalNameLower(*reader.Get());
        if (!decoded) {
          continue;
        }
        const std::string& name = *decoded;
        if (!active_leaf_tag.empty() && name == active_leaf_tag) {
          active_leaf_tag.clear();
          continue;
        }
        if (FilterKindFromTag(name)) {
          if (stack.empty()) {
            std::uint32_t line = 0;
            reader->GetLineNumber(&line);
            outcome.error = MakeError("mismatched </" + name + ">", line);
            return outcome;
          }
          FilterNode node = std::move(stack.back());
          stack.pop_back();
          Append(stack, roots, std::move(node));
        } else if (name == "rule") {
          if (current_rule != nullptr) {
            FinalizeRule(*current_rule, roots);
            roots.clear();
            current_rule = nullptr;
          }
        } else if (name == "rules") {
          in_rules_wrapper = false;
        } else if (name == "collections") {
          in_collections_wrapper = false;
        } else if (name == "entry") {
          if (current_collection != nullptr && in_entry) {
            if (entry_has_value_attr && !text::Trim(entry_inner_text).empty()) {
              std::uint32_t line = 0;
              reader->GetLineNumber(&line);
              outcome.error = MakeError(
                  "<entry> cannot specify both value attribute and element "
                  "text",
                  line);
              return outcome;
            }
            std::string final_val = entry_has_value_attr
                                        ? std::move(entry_attr_value)
                                        : std::move(entry_inner_text);
            current_collection->entryUpdates.push_back(
                CollectionEntrySpec{final_val, entry_op});
            if (entry_op == esp::kCollectionUpdateAdd) {
              current_collection->entries.push_back(std::move(final_val));
            }
          }
          in_entry = false;
          entry_has_value_attr = false;
          entry_attr_value.clear();
          entry_inner_text.clear();
          entry_op = esp::kCollectionUpdateAdd;
        } else if (name == "collection") {
          current_collection = nullptr;
        } else if (name == kDocumentRoot) {
          root_closed = true;
        }
      } else if (node_type == XmlNodeType_Text ||
                 node_type == XmlNodeType_Whitespace ||
                 node_type == XmlNodeType_CDATA) {
        const wchar_t* value = nullptr;
        if (reader->GetValue(&value, nullptr) == S_OK && value != nullptr) {
          const auto content = text::ToUtf8(value);
          if (in_entry) {
            entry_inner_text.append(content);
          } else if (!text::Trim(content).empty()) {
            std::uint32_t line = 0;
            reader->GetLineNumber(&line);
            outcome.error = MakeError("unexpected text outside <entry>", line);
            return outcome;
          }
        }
      }
    }

    if (!saw_root) {
      outcome.error = "the rule document is empty";
      return outcome;
    }
    if (read_result != S_FALSE) {
      std::uint32_t err_line = 0;
      reader->GetLineNumber(&err_line);
      outcome.error = MakeError("the XML document is not well formed", err_line);
      return outcome;
    }
    if (!root_closed) {
      outcome.error = "the <esptool> root element is not closed";
      return outcome;
    }
    if (current_rule != nullptr) {
      outcome.error = "unterminated <rule> element";
      return outcome;
    }
    outcome.ok = true;
    return outcome;
  }

  static void Append(std::vector<FilterNode>& stack,
                     std::vector<FilterNode>& roots, FilterNode node) {
    if (stack.empty()) {
      roots.push_back(std::move(node));
    } else {
      stack.back().children.push_back(std::move(node));
    }
  }

  // Preserves top-level <filter> / combinator siblings in `rule.filters` so
  // multi-slot siblings route to distinct EventConfig / RuleDescriptor slots
  // and same-slot siblings fold via EspCreateAndFilter during rule install.
  static void FinalizeRule(RuleSpec& rule, std::vector<FilterNode>& roots) {
    rule.filters = std::move(roots);
    if (rule.filters.size() == 1) {
      rule.filter = rule.filters.front();
    } else {
      rule.filter = FilterNode{};
    }
  }

  static bool ParseClient(const AttributeReader& attributes, ClientSpec& client,
                          std::string& error, std::uint32_t line) {
    client.name = attributes.Get("name", client.name);
    client.altitude = attributes.Get("altitude", client.altitude);
    if (const auto* guid = attributes.Find("guid")) {
      std::array<std::uint8_t, text::kGuidOctets> bytes{};
      if (!text::ParseGuid(*guid, bytes)) {
        error = MakeError("client guid is not a valid GUID", line);
        return false;
      }
      client.guid = std::bit_cast<esp::Guid>(bytes);
      if (esp::IsNull(client.guid)) {
        error = MakeError("client guid must be nonzero", line);
        return false;
      }
      client.hasGuid = true;
    }
    return true;
  }

  static bool ParseRuleAttributes(const AttributeReader& attributes,
                                  RuleSpec& rule, std::string& error,
                                  std::uint32_t line) {
    rule.name = attributes.Get("name");
    if (const std::string* id_attr = attributes.Find("id");
        id_attr != nullptr) {
      std::array<std::uint8_t, text::kGuidOctets> bytes{};
      if (!text::ParseGuid(*id_attr, bytes)) {
        error = MakeError("rule id is not a valid GUID", line);
        return false;
      }
      rule.id = std::bit_cast<esp::Guid>(bytes);
      rule.hasId = true;
    }
    if (const std::string* og = attributes.Find("ordergroup"); og != nullptr) {
      if (!ParseUnsigned64(*og, rule.orderGroup)) {
        error = MakeError("rule orderGroup is not a number", line);
        return false;
      }
      rule.hasOrderGroup = true;
    }

    rule.eventName = attributes.Get("event");
    if (const std::string* value = attributes.Find("eventtype");
        value != nullptr) {
      if (!ParseUnsigned32(*value, rule.eventType)) {
        error = MakeError("rule eventType is not a number", line);
        return false;
      }
    } else if (!rule.eventName.empty()) {
      const auto resolved = esp::ResolveEventTypeByName(rule.eventName);
      if (!resolved.has_value()) {
        error = MakeError(
            std::format("unknown rule event name: {}", rule.eventName), line);
        return false;
      }
      rule.eventType = *resolved;
    }

    const std::string lifetime = attributes.Get("lifetime");
    if (!lifetime.empty()) {
      if (!ParseRuleLifetimeText(lifetime, rule.lifetime)) {
        error = MakeError(
            "rule lifetime must be client-session (transient), boot-session, "
            "persisted (persistent), or persisted-early-boot",
            line);
        return false;
      }
    }

    if (const std::string* value = attributes.Find("flags"); value != nullptr) {
      if (!ParseUnsigned32(*value, rule.flags)) {
        error = MakeError("rule flags is not a number", line);
        return false;
      }
    }
    if (const std::string* dis = attributes.Find("disabled"); dis != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*dis, b)) {
        error = MakeError("rule disabled must be true or false", line);
        return false;
      }
      if (b) {
        rule.flags |= esp::kRuleFlagDisabled;
      } else {
        rule.flags &= ~esp::kRuleFlagDisabled;
      }
    }
    if (const std::string* noc = attributes.Find("notifyoncompletion");
        noc != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*noc, b)) {
        error =
            MakeError("rule notifyOnCompletion must be true or false", line);
        return false;
      }
      if (b) {
        rule.flags |= esp::kRuleFlagNotifyOnCompletion;
      } else {
        rule.flags &= ~esp::kRuleFlagNotifyOnCompletion;
      }
    }
    if (const std::string* ntf = attributes.Find("notify"); ntf != nullptr) {
      if (!ParseBoolAttr(*ntf, rule.notify)) {
        error = MakeError("rule notify must be true or false", line);
        return false;
      }
    }
    if (const std::string* sub = attributes.Find("subrule"); sub != nullptr) {
      if (!ParseBoolAttr(*sub, rule.subrule)) {
        error = MakeError("rule subrule must be true or false", line);
        return false;
      }
    }

    if (const std::string* value = attributes.Find("action");
        value != nullptr) {
      rule.action = 0;
      if (ParseUnsigned64(*value, rule.action)) {
        if (rule.action > esp::kActionMax) {
          error = MakeError("rule action must be 0 through 9", line);
          return false;
        }
      } else {
        if (esp::ParseActionName(*value).has_value()) {
          rule.actionName = text::ToLowerAscii(text::Trim(*value));
        } else {
          error = MakeError(
              "rule action is not a number or a known action name", line);
          return false;
        }
      }
    }

    if (const std::string* value = attributes.Find("selector");
        value != nullptr) {
      std::uint32_t selector = 0;
      if (!ParseUnsigned32(*value, selector)) {
        error = MakeError("rule selector is not a number", line);
        return false;
      }
      rule.selector_override = selector;
    }
    if (const std::string* value = attributes.Find("modifier");
        value != nullptr) {
      std::uint32_t modifier = 0;
      if (!ParseUnsigned32(*value, modifier)) {
        error = MakeError("rule modifier is not a number", line);
        return false;
      }
      rule.modifier_override = modifier;
    }
    if (const std::string* value = attributes.Find("modifykind");
        value != nullptr) {
      std::uint32_t kind = 0;
      if (!ParseUnsigned32(*value, kind)) {
        error = MakeError("rule modifyKind is not a number", line);
        return false;
      }
      rule.modify_kind_override = kind;
    }

    const std::string* disp_attr = attributes.Find("blockreason");
    if (disp_attr == nullptr) {
      disp_attr = attributes.Find("disposition");
    }
    if (disp_attr == nullptr) {
      disp_attr = attributes.Find("reason");
    }
    if (disp_attr != nullptr) {
      if (text::EqualsIgnoreCase(*disp_attr, "access_denied") ||
          text::EqualsIgnoreCase(*disp_attr, "access-denied") ||
          text::EqualsIgnoreCase(*disp_attr, "denied") ||
          text::EqualsIgnoreCase(*disp_attr, "accessdenied")) {
        rule.block_reason_override = esp::kBlockReasonAccessDenied;
      } else if (text::EqualsIgnoreCase(*disp_attr, "not_found") ||
                 text::EqualsIgnoreCase(*disp_attr, "not-found") ||
                 text::EqualsIgnoreCase(*disp_attr, "notfound")) {
        rule.block_reason_override = esp::kBlockReasonNotFound;
      } else if (text::EqualsIgnoreCase(*disp_attr, "virus") ||
                 text::EqualsIgnoreCase(*disp_attr, "virus_infected") ||
                 text::EqualsIgnoreCase(*disp_attr, "virus-infected")) {
        rule.block_reason_override = esp::kBlockReasonVirusInfected;
      } else if (text::EqualsIgnoreCase(*disp_attr, "bad_image") ||
                 text::EqualsIgnoreCase(*disp_attr, "bad-image") ||
                 text::EqualsIgnoreCase(*disp_attr, "badimage")) {
        rule.block_reason_override = esp::kBlockReasonBadImage;
      } else if (text::EqualsIgnoreCase(*disp_attr,
                                        "bad_image_boot_critical") ||
                 text::EqualsIgnoreCase(*disp_attr,
                                        "bad-image-boot-critical") ||
                 text::EqualsIgnoreCase(*disp_attr, "badimagebootcritical")) {
        rule.block_reason_override = esp::kBlockReasonBadImageBootCritical;
      } else {
        std::uint32_t disp = 0;
        if (!ParseUnsigned32(*disp_attr, disp) || disp < 1 || disp > 5) {
          error = MakeError(
              "rule disposition must be access_denied, not_found, virus, "
              "bad_image, bad_image_boot_critical, or a number 1..5",
              line);
          return false;
        }
        rule.block_reason_override = disp;
      }
    }
    return true;
  }

  static bool ParseFlagMaskText(std::string_view raw, std::uint32_t& out) {
    out = 0;
    const std::string_view trimmed = text::Trim(raw);
    if (trimmed.empty()) {
      return false;
    }
    if (ParseUnsigned32(trimmed, out)) {
      return true;
    }
    std::string normalized(trimmed);
    for (char& ch : normalized) {
      if (ch == '|') {
        ch = ',';
      }
    }
    bool any = false;
    for (const std::string& part : text::Split(normalized, ',')) {
      const std::string_view tok = text::Trim(part);
      if (tok.empty()) {
        continue;
      }
      any = true;
      std::uint32_t num = 0;
      if (ParseUnsigned32(tok, num)) {
        out |= num;
      } else if (esp::EqualsIdentifierNormalized(tok, "none")) {
        // 0
      } else if (esp::EqualsIdentifierNormalized(tok, "skipifabsent") ||
                 esp::EqualsIdentifierNormalized(tok, "skipifobjectabsent")) {
        out |= esp::kObjFlagSkipIfObjectAbsent;
      } else if (esp::EqualsIdentifierNormalized(tok, "includeparentchain") ||
                 esp::EqualsIdentifierNormalized(
                     tok, "includeeventobjectparentchain")) {
        out |= esp::kProcessFlagIncludeParentChain;
      } else if (esp::EqualsIdentifierNormalized(tok,
                                                 "querypropertiesparentchain")) {
        out |= esp::kProcessFlagQueryPropertiesParentChain;
      } else if (esp::EqualsIdentifierNormalized(tok, "any") ||
                 esp::EqualsIdentifierNormalized(tok, "matchanyparent") ||
                 esp::EqualsIdentifierNormalized(tok, "filtermatchanyparent")) {
        out |= esp::kProcessFlagFilterMatchAnyParent;
      } else if (esp::EqualsIdentifierNormalized(tok, "all") ||
                 esp::EqualsIdentifierNormalized(tok, "matchallparents") ||
                 esp::EqualsIdentifierNormalized(tok,
                                                 "filtermatchallparents")) {
        out |= esp::kProcessFlagFilterMatchAllParents;
      } else {
        return false;
      }
    }
    return any;
  }

  static bool ParseObjectAndParentFlagAttrs(
      const AttributeReader& attributes,
      std::optional<std::uint32_t>& object_flags,
      std::optional<std::uint32_t>* process_flags,
      std::optional<std::uint32_t>& parent_flags,
      std::optional<std::uint32_t>& parent_depth, std::string& error,
      std::uint32_t line) {
    if (const std::string* v = attributes.Find("objectflags"); v != nullptr) {
      std::uint32_t flags = 0;
      if (!ParseFlagMaskText(*v, flags)) {
        error = MakeError("objectFlags is not a valid flag mask", line);
        return false;
      }
      if (!esp::IsValidDomainObjectFlags(esp::kFilterCtorProcess, flags)) {
        error = MakeError(
            "objectFlags must be < 0x20 and cannot set both 0x08 and 0x10",
            line);
        return false;
      }
      object_flags = flags;
    }
    if (const std::string* v = attributes.Find("processflags"); v != nullptr) {
      std::uint32_t flags = 0;
      if (!ParseFlagMaskText(*v, flags)) {
        error = MakeError("processFlags is not a valid flag mask", line);
        return false;
      }
      if (!esp::IsValidDomainObjectFlags(esp::kFilterCtorProcess, flags)) {
        error = MakeError(
            "processFlags must be < 0x20 and cannot set both 0x08 and 0x10",
            line);
        return false;
      }
      if (process_flags != nullptr) {
        *process_flags = flags;
      } else {
        const std::uint32_t merged = object_flags.value_or(0u) | flags;
        if (!esp::IsValidDomainObjectFlags(esp::kFilterCtorProcess, merged)) {
          error = MakeError(
              "processFlags combined with objectFlags cannot set both 0x08 "
              "and 0x10",
              line);
          return false;
        }
        object_flags = merged;
      }
    }
    if (const std::string* v = attributes.Find("skipifabsent"); v != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*v, b)) {
        error = MakeError("skipIfAbsent must be true or false", line);
        return false;
      }
      const std::uint32_t cur = object_flags.value_or(0u);
      object_flags = b ? (cur | esp::kObjFlagSkipIfObjectAbsent)
                       : (cur & ~esp::kObjFlagSkipIfObjectAbsent);
    }
    if (const std::string* v = attributes.Find("parentflags"); v != nullptr) {
      std::uint32_t flags = 0;
      if (!ParseFlagMaskText(*v, flags)) {
        error = MakeError("filter parentFlags is not a number", line);
        return false;
      }
      if (!esp::IsValidDomainObjectFlags(esp::kFilterCtorProcess, flags)) {
        error = MakeError(
            "filter parentFlags must be < 0x20 and cannot set both 0x08 and "
            "0x10",
            line);
        return false;
      }
      parent_flags = flags;
    }
    if (const std::string* v = attributes.Find("parentdepth"); v != nullptr) {
      std::uint32_t depth = 0;
      if (!ParseUnsigned32(*v, depth) || depth < 1 || depth > 8) {
        error = MakeError("filter parentDepth must be 1..8", line);
        return false;
      }
      parent_depth = depth;
    }
    return true;
  }

  static bool ParseSubPredicateAttrs(const AttributeReader& attributes,
                                     std::string_view prefix,
                                     SubPredicateOpts& opts,
                                     std::string& error, std::uint32_t line) {
    const std::string p(prefix);
    if (const std::string* v = attributes.Find(p + "op"); v != nullptr) {
      opts.opName = *v;
    }
    if (const std::string* v = attributes.Find(p + "collection");
        v != nullptr) {
      opts.collectionName = *v;
    }
    if (const std::string* v = attributes.Find(p + "casesensitive");
        v != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*v, b)) {
        error = MakeError(p + "CaseSensitive must be true or false", line);
        return false;
      }
      opts.caseSensitive = b;
    }
    if (const std::string* v = attributes.Find(p + "caseinsensitive");
        v != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*v, b)) {
        error = MakeError(p + "CaseInsensitive must be true or false", line);
        return false;
      }
      opts.caseSensitive = !b;
    }
    if (const std::string* v = attributes.Find(p + "bindingkey");
        v != nullptr) {
      if (!ParseUnsigned64(*v, opts.bindingKey)) {
        error = MakeError(p + "BindingKey is not a number", line);
        return false;
      }
      opts.hasBindingKey = true;
    }
    const std::string* ltf = attributes.Find(p + "lhstransforms");
    if (ltf == nullptr) {
      ltf = attributes.Find(p + "lhstransform");
    }
    if (ltf != nullptr &&
        !esp::ParseNumericalTransformSpecs(*ltf, opts.lhsTransforms)) {
      error = MakeError(p + "LhsTransforms is invalid", line);
      return false;
    }
    const std::string* rtf = attributes.Find(p + "rhstransforms");
    if (rtf == nullptr) {
      rtf = attributes.Find(p + "rhstransform");
    }
    if (rtf != nullptr &&
        !esp::ParseNumericalTransformSpecs(*rtf, opts.rhsTransforms)) {
      error = MakeError(p + "RhsTransforms is invalid", line);
      return false;
    }
    if (const std::string* v = attributes.Find(p + "lhsoffset");
        v != nullptr && !ParseUnsigned32(*v, opts.lhsOffset)) {
      error = MakeError(p + "LhsOffset is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find(p + "lhslength");
        v != nullptr && !ParseUnsigned32(*v, opts.lhsLength)) {
      error = MakeError(p + "LhsLength is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find(p + "rhsoffset");
        v != nullptr && !ParseUnsigned32(*v, opts.rhsOffset)) {
      error = MakeError(p + "RhsOffset is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find(p + "rhslength");
        v != nullptr && !ParseUnsigned32(*v, opts.rhsLength)) {
      error = MakeError(p + "RhsLength is not a number", line);
      return false;
    }
    return true;
  }

  static bool ParseNumericalTransformOpOnly(std::string_view raw,
                                            std::uint32_t& out_op) noexcept {
    return esp::ParseNumericalTransformOpName(raw, out_op);
  }

  static bool ParseLeafAttributes(const AttributeReader& attributes,
                                  FilterNode& leaf, std::string& error,
                                  std::uint32_t line) {
    leaf.scope = attributes.Get("scope");
    leaf.field = attributes.Get("field");

    if (const std::string* value = attributes.Find("type"); value != nullptr) {
      if (!ParseSigned32(*value, leaf.type)) {
        if (const auto named_ctor =
                esp::ResolveFilterConstructorByName(*value)) {
          leaf.type = *named_ctor;
        } else {
          error = MakeError("filter type is not a number", line);
          return false;
        }
      }
    }

    if (const std::string* value = attributes.Find("comparand");
        value != nullptr) {
      if (ParseSigned32(*value, leaf.comparand)) {
        if (leaf.comparand == 0) {
          error = MakeError("filter comparand 0 (NONE) is not valid", line);
          return false;
        }
        leaf.hasComparand = true;
      } else if (const auto named_cmp =
                     esp::ResolveComparisonTypeByName(*value);
                 named_cmp.has_value() &&
                 *named_cmp != esp::EspComparisonType::None) {
        leaf.comparandType = static_cast<std::uint32_t>(*named_cmp);
      } else {
        error = MakeError("filter comparand is not a number", line);
        return false;
      }
    }

    if (const std::string* value = attributes.Find("comparisontype");
        value != nullptr) {
      std::uint32_t ctype = 0;
      if (ParseUnsigned32(*value, ctype)) {
        if (ctype == 0 || ctype > 18) {
          error = MakeError("filter comparisonType must be 1..18", line);
          return false;
        }
        leaf.comparandType = ctype;
      } else if (const auto named_cmp =
                     esp::ResolveComparisonTypeByName(*value);
                 named_cmp.has_value() &&
                 *named_cmp != esp::EspComparisonType::None) {
        leaf.comparandType = static_cast<std::uint32_t>(*named_cmp);
      } else {
        error = MakeError("filter comparisonType is not recognized", line);
        return false;
      }
    }

    if (const std::string* value = attributes.Find("operand");
        value != nullptr) {
      if (!ParseUnsigned32(*value, leaf.operand)) {
        error = MakeError("filter operand is not a number", line);
        return false;
      }
    }

    if (const std::string* value = attributes.Find("property");
        value != nullptr) {
      if (!ParsePropertyToken(leaf.type, *value, leaf.propertyId)) {
        error = MakeError("filter property is not a number", line);
        return false;
      }
      leaf.hasProperty = true;
    }

    leaf.propertyName = attributes.Get("propertyname");
    leaf.opName = attributes.Get("op");
    if (const std::string* val_attr = attributes.Find("value");
        val_attr != nullptr) {
      leaf.value = *val_attr;
      leaf.hasValue = true;
    }
    leaf.collectionName = attributes.Get("collection");
    if (!leaf.collectionName.empty() && leaf.comparand == 0 &&
        !leaf.hasComparand && leaf.comparandType == 0) {
      leaf.comparand =
          static_cast<std::int32_t>(esp::kStringComparandCollection);
    }

    if (const std::string* cs = attributes.Find("casesensitive");
        cs != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*cs, b)) {
        error = MakeError("filter caseSensitive must be true or false", line);
        return false;
      }
      leaf.caseSensitive = b;
    }
    if (const std::string* ci = attributes.Find("caseinsensitive");
        ci != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*ci, b)) {
        error = MakeError("filter caseInsensitive must be true or false", line);
        return false;
      }
      leaf.caseSensitive = !b;
    }

    if (const std::string* bk = attributes.Find("bindingkey"); bk != nullptr) {
      if (!ParseUnsigned64(*bk, leaf.bindingKey)) {
        error = MakeError("filter bindingKey is not a number", line);
        return false;
      }
      leaf.hasBindingKey = true;
    }

    const std::string* lhs_tf = attributes.Find("lhstransforms");
    if (lhs_tf == nullptr) {
      lhs_tf = attributes.Find("lhstransform");
    }
    if (lhs_tf != nullptr &&
        !esp::ParseNumericalTransformSpecs(*lhs_tf, leaf.lhsTransforms)) {
      error = MakeError("filter lhsTransforms is invalid", line);
      return false;
    }

    const std::string* rhs_tf = attributes.Find("rhstransforms");
    if (rhs_tf == nullptr) {
      rhs_tf = attributes.Find("rhstransform");
    }
    if (rhs_tf != nullptr &&
        !esp::ParseNumericalTransformSpecs(*rhs_tf, leaf.rhsTransforms)) {
      error = MakeError("filter rhsTransforms is invalid", line);
      return false;
    }

    if (const std::string* v = attributes.Find("lhsoffset");
        v != nullptr && !ParseUnsigned32(*v, leaf.lhsOffset)) {
      error = MakeError("filter lhsOffset is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find("lhslength");
        v != nullptr && !ParseUnsigned32(*v, leaf.lhsLength)) {
      error = MakeError("filter lhsLength is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find("rhsoffset");
        v != nullptr && !ParseUnsigned32(*v, leaf.rhsOffset)) {
      error = MakeError("filter rhsOffset is not a number", line);
      return false;
    }
    if (const std::string* v = attributes.Find("rhslength");
        v != nullptr && !ParseUnsigned32(*v, leaf.rhsLength)) {
      error = MakeError("filter rhsLength is not a number", line);
      return false;
    }

    if (!ParseObjectAndParentFlagAttrs(attributes, leaf.objectFlags,
                                       &leaf.processFlags, leaf.parentFlags,
                                       leaf.parentDepth, error, line)) {
      return false;
    }

    if (const std::string* lo = attributes.Find("listop"); lo != nullptr) {
      if (*lo == "1" || text::EqualsIgnoreCase(*lo, "contains")) {
        leaf.listOp = esp::kEspListContains;
      } else if (*lo == "2" ||
                 text::EqualsIgnoreCase(*lo, "does_not_contain") ||
                 text::EqualsIgnoreCase(*lo, "does-not-contain")) {
        leaf.listOp = esp::kEspListDoesNotContain;
      } else {
        error =
            MakeError("filter listOp must be contains or does_not_contain", line);
        return false;
      }
    }

    if (const std::string* co = attributes.Find("contextop"); co != nullptr) {
      if (*co == "1" || text::EqualsIgnoreCase(*co, "exists")) {
        leaf.contextOp = 1;
      } else if (*co == "2" || text::EqualsIgnoreCase(*co, "not_found") ||
                 text::EqualsIgnoreCase(*co, "not-found")) {
        leaf.contextOp = 2;
      } else if (*co == "3" || text::EqualsIgnoreCase(*co, "integer")) {
        leaf.contextOp = 3;
      } else if (*co == "4" || text::EqualsIgnoreCase(*co, "string")) {
        leaf.contextOp = 4;
      } else if (*co == "5" || text::EqualsIgnoreCase(*co, "binary")) {
        leaf.contextOp = 5;
      } else {
        error = MakeError("filter contextOp is invalid", line);
        return false;
      }
    }

    if (const std::string* rdt = attributes.Find("regdatatype");
        rdt != nullptr) {
      if (*rdt == "1" || text::EqualsIgnoreCase(*rdt, "integer")) {
        leaf.regDataType = 1;
      } else if (*rdt == "2" || text::EqualsIgnoreCase(*rdt, "string")) {
        leaf.regDataType = 2;
      } else if (*rdt == "3" || text::EqualsIgnoreCase(*rdt, "binary")) {
        leaf.regDataType = 3;
      } else {
        error = MakeError(
            "filter regDataType must be integer, string, or binary", line);
        return false;
      }
    }

    leaf.eaName = attributes.Get("eaname");
    leaf.eaValue = attributes.Get("eavalue");
    leaf.ecpGuid = attributes.Get("ecpguid");
    leaf.ecpContents = attributes.Get("ecpcontents");
    if (const std::string* um = attributes.Find("ecpisfromusermode");
        um != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*um, b)) {
        error =
            MakeError("filter ecpIsFromUserMode must be true or false", line);
        return false;
      }
      leaf.ecpIsFromUserMode = b;
    }

    const std::string* roff = attributes.Find("rangeoffset");
    if (roff == nullptr) {
      roff = attributes.Find("offset");
    }
    const std::string* rlen = attributes.Find("rangelength");
    if (rlen == nullptr) {
      rlen = attributes.Find("length");
    }
    if (roff != nullptr || rlen != nullptr) {
      if ((roff != nullptr && !ParseUnsigned64(*roff, leaf.rangeOffset)) ||
          (rlen != nullptr && !ParseUnsigned64(*rlen, leaf.rangeLength))) {
        error = MakeError("filter byte range offset/length must be numbers",
                          line);
        return false;
      }
      leaf.hasByteRange = true;
    }

    if (const std::string* sf = attributes.Find("sidformat"); sf != nullptr) {
      if (*sf == "1" || text::EqualsIgnoreCase(*sf, "binding-key") ||
          text::EqualsIgnoreCase(*sf, "binding_key")) {
        leaf.sidFormat = 1;
      } else if (*sf == "2" || text::EqualsIgnoreCase(*sf, "raw")) {
        leaf.sidFormat = 2;
      } else if (*sf == "3" || text::EqualsIgnoreCase(*sf, "sddl")) {
        leaf.sidFormat = 3;
      } else {
        error = MakeError("filter sidFormat must be binding-key, raw, or sddl",
                          line);
        return false;
      }
    }

    leaf.tokenAttributes = attributes.Get("tokenattributes",
                                          attributes.Get("attributes"));
    leaf.sdOwner = attributes.Get("sdowner", attributes.Get("ownersid"));
    leaf.sdGroup = attributes.Get("sdgroup", attributes.Get("groupsid"));
    leaf.sdRaw = attributes.Get("sdraw");

    if (const std::string* fmt = attributes.Find("format"); fmt != nullptr) {
      if (*fmt == "1" || text::EqualsIgnoreCase(*fmt, "dos")) {
        leaf.pathFormat = 1;
      } else if (*fmt == "2" || text::EqualsIgnoreCase(*fmt, "nt")) {
        leaf.pathFormat = 2;
      } else {
        error = MakeError("filter format must be dos (1) or nt (2)", line);
        return false;
      }
    }

    leaf.ipEnd = attributes.Get("ipend", attributes.Get("endvalue"));
    if (const std::string* pfx = attributes.Find("prefixlength");
        pfx != nullptr) {
      std::uint32_t plen = 0;
      if (!ParseUnsigned32(*pfx, plen) || plen > 128u) {
        error = MakeError("filter prefixLength must be 0..128", line);
        return false;
      }
      leaf.prefixLength = static_cast<std::uint8_t>(plen);
      leaf.hasPrefixLength = true;
    }

    const std::string* ps = attributes.Find("portstart");
    const std::string* pe = attributes.Find("portend");
    if (ps != nullptr || pe != nullptr) {
      std::uint32_t s = 0;
      std::uint32_t e = 0;
      if (ps == nullptr || pe == nullptr || !ParseUnsigned32(*ps, s) ||
          !ParseUnsigned32(*pe, e) || s > 65535u || e > 65535u) {
        error = MakeError("filter portStart/portEnd must be 0..65535", line);
        return false;
      }
      leaf.portStart = static_cast<std::uint16_t>(s);
      leaf.portEnd = static_cast<std::uint16_t>(e);
      leaf.hasPortRange = true;
    }

    constexpr std::array<std::string_view, 8> kMbiAttrNames = {
        "baseaddress", "allocationbase", "allocationprotect", "partitionid",
        "regionsize",  "state",          "protect",           "memtype",
    };
    for (std::size_t i = 0; i < kMbiAttrNames.size(); ++i) {
      if (const std::string* mv = attributes.Find(kMbiAttrNames[i]);
          mv != nullptr) {
        leaf.mbiFields[i] = *mv;
      } else {
        const std::string prefixed = "mbi" + std::string(kMbiAttrNames[i]);
        if (const std::string* pmv = attributes.Find(prefixed);
            pmv != nullptr) {
          leaf.mbiFields[i] = *pmv;
        }
      }
    }
    if (const std::string* mf = attributes.Find("mbifield"); mf != nullptr) {
      const auto slot = ResolveMbiSlotIndex(*mf);
      if (!slot.has_value()) {
        error = MakeError("filter mbiField is not recognized", line);
        return false;
      }
      leaf.mbiFields[*slot] = leaf.opName.empty()
                                  ? leaf.value
                                  : (leaf.opName + ":" + leaf.value);
      if (!leaf.collectionName.empty()) {
        leaf.mbiFieldOpts[*slot].collectionName = leaf.collectionName;
      }
      if (leaf.hasBindingKey) {
        leaf.mbiFieldOpts[*slot].hasBindingKey = true;
        leaf.mbiFieldOpts[*slot].bindingKey = leaf.bindingKey;
      }
      if (!leaf.lhsTransforms.empty()) {
        leaf.mbiFieldOpts[*slot].lhsTransforms = leaf.lhsTransforms;
      }
      if (!leaf.rhsTransforms.empty()) {
        leaf.mbiFieldOpts[*slot].rhsTransforms = leaf.rhsTransforms;
      }
    }

    // Optional composite sub-predicate overrides.
    if (!ParseSubPredicateAttrs(attributes, "eaname", leaf.eaNameOpts, error,
                                line) ||
        !ParseSubPredicateAttrs(attributes, "eavalue", leaf.eaValueOpts, error,
                                line) ||
        !ParseSubPredicateAttrs(attributes, "ecpguid", leaf.ecpGuidOpts, error,
                                line) ||
        !ParseSubPredicateAttrs(attributes, "ecpisfromusermode",
                                leaf.ecpUserModeOpts, error, line) ||
        !ParseSubPredicateAttrs(attributes, "ecpcontents", leaf.ecpContentsOpts,
                                error, line) ||
        !ParseSubPredicateAttrs(attributes, "tokensid", leaf.tokenSidOrLuidOpts,
                                error, line) ||
        !ParseSubPredicateAttrs(attributes, "tokenluid",
                                leaf.tokenSidOrLuidOpts, error, line) ||
        !ParseSubPredicateAttrs(attributes, "tokenattributes",
                                leaf.tokenAttrOpts, error, line) ||
        !ParseSubPredicateAttrs(attributes, "sdowner", leaf.sdOwnerOpts, error,
                                line) ||
        !ParseSubPredicateAttrs(attributes, "sdgroup", leaf.sdGroupOpts, error,
                                line) ||
        !ParseSubPredicateAttrs(attributes, "sdraw", leaf.sdRawOpts, error,
                                line)) {
      return false;
    }
    for (std::size_t i = 0; i < kMbiAttrNames.size(); ++i) {
      if (!ParseSubPredicateAttrs(attributes, kMbiAttrNames[i],
                                  leaf.mbiFieldOpts[i], error, line) ||
          !ParseSubPredicateAttrs(attributes,
                                  "mbi" + std::string(kMbiAttrNames[i]),
                                  leaf.mbiFieldOpts[i], error, line)) {
        return false;
      }
    }

    if (!leaf.ecpGuid.empty() && leaf.ecpGuidOpts.collectionName.empty() &&
        !leaf.ecpGuidOpts.hasBindingKey) {
      std::uint32_t ecp_op = 1;
      bool wrap = false;
      const bool is_collection_op =
          !leaf.ecpGuidOpts.opName.empty() &&
          esp::ResolveComparandOperator(esp::EspComparisonType::Binary,
                                        leaf.ecpGuidOpts.opName, ecp_op,
                                        wrap) &&
          ecp_op == 3u;
      if (!is_collection_op) {
        std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
        if (!text::ParseGuid(leaf.ecpGuid, guid_bytes)) {
          error = MakeError("filter ecpGuid is not a valid GUID", line);
          return false;
        }
      }
    }

    return true;
  }

  static bool ParseQueryPropertiesCsv(std::int32_t ctor, std::string_view raw,
                                      std::vector<unsigned>& out,
                                      std::string& error, std::uint32_t line) {
    out.clear();
    for (const std::string& part : text::Split(raw, ',')) {
      std::uint32_t prop_id = 0;
      if (!ParsePropertyToken(ctor, part, prop_id) || prop_id == 0) {
        error = MakeError("query properties must be unsigned integers", line);
        return false;
      }
      out.push_back(static_cast<unsigned>(prop_id));
    }
    return true;
  }

  static bool ParseQueryAttributes(const AttributeReader& attributes,
                                   QueryRecipe& recipe, std::string& error,
                                   std::uint32_t line) {
    recipe.kind = text::ToLowerAscii(attributes.Get("kind"));
    recipe.scope = attributes.Get("scope");
    if (recipe.kind.empty()) {
      error = MakeError("query kind is required", line);
      return false;
    }
    if (SupportExportForKindMissing(recipe.kind)) {
      error = MakeError("query kind is not recognized", line);
      return false;
    }
    const std::string properties = attributes.Get("properties");
    if (!properties.empty() &&
        !ParseQueryPropertiesCsv(CtorForQueryKind(recipe.kind), properties,
                                 recipe.properties, error, line)) {
      return false;
    }
    const std::string context = text::ToLowerAscii(attributes.Get("context"));
    for (const std::string& part : text::Split(context, ',')) {
      const std::string token = std::string(text::Trim(part));
      if (token == "set") {
        recipe.context_set = true;
      } else if (token == "enum") {
        recipe.context_enum = true;
      } else if (!token.empty()) {
        error = MakeError("query context must be set, enum, or both", line);
        return false;
      }
    }
    if (!ParseObjectAndParentFlagAttrs(attributes, recipe.objectFlags, nullptr,
                                       recipe.parentFlags, recipe.parentDepth,
                                       error, line)) {
      return false;
    }
    return true;
  }

  static bool ParseModifyAttributes(const AttributeReader& attributes,
                                    EventModifySpec& mod, std::string& error,
                                    std::uint32_t line) {
    if (!ParseModifyType(attributes.Get("type"), mod.type)) {
      error = MakeError(
          "modify type must be ob-create, ob-duplicate, fo-create, or "
          "fs-query-open",
          line);
      return false;
    }
    if (mod.type == esp::kEventModifyTypeFsQueryOpenFile) {
      mod.shouldVetoBinding = true;
      if (const std::string* v = attributes.Find("shouldvetobinding");
          v != nullptr && !ParseBoolAttr(*v, mod.shouldVetoBinding)) {
        error = MakeError("modify shouldVetoBinding must be true or false",
                          line);
        return false;
      }
      return true;
    }
    if (const std::string* s = attributes.Find("accesstoset");
        s != nullptr && !ParseUnsigned32(*s, mod.accessToSet)) {
      error = MakeError("modify accessToSet is not a number", line);
      return false;
    }
    if (const std::string* c = attributes.Find("accesstoclear");
        c != nullptr && !ParseUnsigned32(*c, mod.accessToClear)) {
      error = MakeError("modify accessToClear is not a number", line);
      return false;
    }
    if ((mod.accessToSet & mod.accessToClear) != 0) {
      error = MakeError(
          "modify accessToSet and accessToClear bits must be disjoint", line);
      return false;
    }
    return true;
  }

  static bool ParseBindPropertyAttributes(const AttributeReader& attributes,
                                          PropertyBindingSpec& bind,
                                          std::string& error,
                                          std::uint32_t line) {
    bind.target = attributes.Get("target", attributes.Get("kind"));
    bind.scope = attributes.Get("scope");
    bind.field = attributes.Get("field");
    const std::string* key_attr = attributes.Find("key");
    if (key_attr == nullptr) {
      key_attr = attributes.Find("bindingkey");
    }
    if (key_attr != nullptr && !ParseUnsigned64(*key_attr, bind.bindingKey)) {
      error = MakeError("bind-property requires a numeric key", line);
      return false;
    }
    if (const std::string* lk = attributes.Find("lengthkey");
        lk != nullptr && !ParseUnsigned64(*lk, bind.lengthBindingKey)) {
      error = MakeError("bind-property lengthKey is not a number", line);
      return false;
    }
    if (bind.bindingKey == 0 && bind.lengthBindingKey == 0) {
      error = MakeError("bind-property requires a numeric key", line);
      return false;
    }
    if (bind.bindingKey == 0 && bind.field.empty()) {
      error = MakeError("bind-property requires a numeric key", line);
      return false;
    }
    if (bind.lengthBindingKey != 0 && bind.field.empty()) {
      error = MakeError("bind-property lengthKey requires field", line);
      return false;
    }
    if (!ParseObjectAndParentFlagAttrs(attributes, bind.objectFlags, nullptr,
                                       bind.parentFlags, bind.parentDepth,
                                       error, line)) {
      return false;
    }
    if (const std::string* dt = attributes.Find("datatype"); dt != nullptr) {
      if (*dt == "1" || text::EqualsIgnoreCase(*dt, "integer")) {
        bind.dataType = 1;
      } else if (*dt == "2" || text::EqualsIgnoreCase(*dt, "string")) {
        bind.dataType = 2;
      } else if (*dt == "3" || text::EqualsIgnoreCase(*dt, "binary")) {
        bind.dataType = 3;
      } else {
        error = MakeError(
            "bind-property dataType must be integer, string, or binary", line);
        return false;
      }
    }
    if (const std::string* prop = attributes.Find("property");
        prop != nullptr) {
      if (!bind.field.empty()) {
        error = MakeError(
            "bind-property cannot specify both field and property", line);
        return false;
      }
      const std::int32_t ctor = CtorForQueryKind(bind.target);
      if (!ParsePropertyToken(ctor, *prop, bind.propertyId) ||
          bind.propertyId == 0) {
        error = MakeError("bind-property property is invalid", line);
        return false;
      }
    } else if (bind.field.empty()) {
      error =
          MakeError("bind-property requires property or field", line);
      return false;
    }
    return true;
  }

  static bool ParseContextWriteAttributes(const AttributeReader& attributes,
                                          ContextWriteSpec& cw,
                                          std::string& error,
                                          std::uint32_t line) {
    cw.target = attributes.Get("target", attributes.Get("kind", "client"));
    cw.scope = attributes.Get("scope");
    const std::string* key_attr = attributes.Find("key");
    if (key_attr == nullptr || !ParseUnsigned32(*key_attr, cw.keyId) ||
        cw.keyId > esp::kContextKeyMaxUserId) {
      error = MakeError("context-write requires key in 0..0x7FFFFFFF", line);
      return false;
    }
    if (const std::string* lt = attributes.Find("lifetime"); lt != nullptr) {
      RuleLifetime parsed_lt = RuleLifetime::ClientSession;
      if (!ParseRuleLifetimeText(*lt, parsed_lt) ||
          (parsed_lt != RuleLifetime::ClientSession &&
           parsed_lt != RuleLifetime::BootSession)) {
        error = MakeError(
            "context-write lifetime must be client-session (1) or "
            "boot-session (2)",
            line);
        return false;
      }
      cw.lifetime = static_cast<std::uint32_t>(parsed_lt);
    }
    if (const std::string* op = attributes.Find("op"); op != nullptr) {
      if (*op == "1" || text::EqualsIgnoreCase(*op, "create")) {
        cw.operation = 1;
      } else if (*op == "2" ||
                 text::EqualsIgnoreCase(*op, "create-or-replace") ||
                 text::EqualsIgnoreCase(*op, "create_or_replace")) {
        cw.operation = 2;
      } else if (*op == "3" ||
                 text::EqualsIgnoreCase(*op, "create-if-not-found") ||
                 text::EqualsIgnoreCase(*op, "create_if_not_found")) {
        cw.operation = 3;
      } else if (*op == "4" || text::EqualsIgnoreCase(*op, "remove")) {
        cw.operation = 4;
      } else if (*op == "5" || text::EqualsIgnoreCase(*op, "modify")) {
        cw.operation = 5;
      } else {
        error = MakeError("context-write op is not recognized", line);
        return false;
      }
    }
    if (const std::string* tf = attributes.Find("transform"); tf != nullptr) {
      if (!ParseNumericalTransformOpOnly(*tf, cw.transform)) {
        error = MakeError("context-write transform is invalid", line);
        return false;
      }
    }
    if (const std::string* vt = attributes.Find("valuetype"); vt != nullptr) {
      if (*vt == "1" || text::EqualsIgnoreCase(*vt, "integer")) {
        cw.valueType = 1;
      } else if (*vt == "2" || text::EqualsIgnoreCase(*vt, "string")) {
        cw.valueType = 2;
      } else if (*vt == "3" || text::EqualsIgnoreCase(*vt, "binary")) {
        cw.valueType = 3;
      } else if (*vt == "4" || text::EqualsIgnoreCase(*vt, "binding-key") ||
                 text::EqualsIgnoreCase(*vt, "binding_key")) {
        cw.valueType = 4;
      } else {
        error = MakeError("context-write valueType is not recognized", line);
        return false;
      }
    }
    cw.value = attributes.Get("value");
    if (!ParseObjectAndParentFlagAttrs(attributes, cw.objectFlags, nullptr,
                                       cw.parentFlags, cw.parentDepth, error,
                                       line)) {
      return false;
    }
    return true;
  }

  static bool ParseValueIncludeAttributes(const AttributeReader& attributes,
                                          ValueIncludeSpec& vi,
                                          std::string& error,
                                          std::uint32_t line) {
    vi.field = attributes.Get("field");
    if (vi.field.empty()) {
      error = MakeError("include-value requires field", line);
      return false;
    }
    if (const std::string* inc = attributes.Find("include");
        inc != nullptr && !ParseBoolAttr(*inc, vi.include)) {
      error = MakeError("include-value include must be true or false", line);
      return false;
    }
    if (const std::string* fmt = attributes.Find("format"); fmt != nullptr) {
      if (*fmt == "1" || text::EqualsIgnoreCase(*fmt, "dos")) {
        vi.pathFormat = 1;
      } else if (*fmt == "2" || text::EqualsIgnoreCase(*fmt, "nt")) {
        vi.pathFormat = 2;
      } else {
        error =
            MakeError("include-value format must be dos (1) or nt (2)", line);
        return false;
      }
    }
    if (const std::string* eb = attributes.Find("includeeabuffers");
        eb != nullptr && !ParseBoolAttr(*eb, vi.includeEaBuffers)) {
      error = MakeError("include-value includeEaBuffers must be true or false",
                        line);
      return false;
    }
    vi.ecpGuid = attributes.Get("ecpguid", attributes.Get("ecp"));
    if (!vi.ecpGuid.empty()) {
      std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
      if (!text::ParseGuid(vi.ecpGuid, guid_bytes)) {
        error = MakeError("include-value ecpGuid is not a valid GUID", line);
        return false;
      }
    }
    if (const std::string* ec = attributes.Find("includeecpcontext");
        ec != nullptr && !ParseBoolAttr(*ec, vi.includeEcpContext)) {
      error = MakeError("include-value includeEcpContext must be true or false",
                        line);
      return false;
    }
    return true;
  }

  static bool SupportExportForKindMissing(std::string_view kind) noexcept {
    return esp::SupportExportForKind(kind) == nullptr;
  }

  static bool ParseCollectionType(std::string_view raw, std::uint32_t& out,
                                  std::string& error, std::uint32_t line) {
    if (raw.empty() || text::EqualsIgnoreCase(raw, "string") || raw == "2") {
      out = 2;
      return true;
    }
    if (text::EqualsIgnoreCase(raw, "integer") || raw == "1") {
      out = 1;
      return true;
    }
    if (text::EqualsIgnoreCase(raw, "binary") || raw == "3") {
      out = 3;
      return true;
    }
    error =
        MakeError("collection type must be integer, string, or binary", line);
    return false;
  }

  static bool ParseCollectionAttributes(const AttributeReader& attributes,
                                        CollectionSpec& spec,
                                        std::string& error,
                                        std::uint32_t line) {
    spec.name = attributes.Get("name");
    if (!ParseCollectionType(attributes.Get("type"), spec.type, error, line)) {
      return false;
    }
    if (const std::string* lt = attributes.Find("lifetime"); lt != nullptr) {
      RuleLifetime parsed_lt = RuleLifetime::ClientSession;
      if (!ParseRuleLifetimeText(*lt, parsed_lt) ||
          parsed_lt == RuleLifetime::PersistedEarlyBoot) {
        error = MakeError("collection lifetime must be 1..3", line);
        return false;
      }
      spec.lifetime = static_cast<std::uint32_t>(parsed_lt);
    }
    if (const std::string* cs = attributes.Find("casesensitive");
        cs != nullptr) {
      bool b = false;
      if (!ParseBoolAttr(*cs, b)) {
        error =
            MakeError("collection caseSensitive must be true or false", line);
        return false;
      }
      if (b) {
        spec.stringFlags |= esp::kCollectionStringFlagCaseSensitive;
      } else {
        spec.stringFlags &= ~esp::kCollectionStringFlagCaseSensitive;
      }
      spec.hasStringFlags = true;
    }
    if (const std::string* pm = attributes.Find("supportpatternmatch");
        pm != nullptr) {
      bool b = true;
      if (!ParseBoolAttr(*pm, b)) {
        error = MakeError(
            "collection supportPatternMatch must be true or false", line);
        return false;
      }
      spec.supportPatternMatch = b;
      if (b) {
        spec.stringFlags |= esp::kCollectionStringFlagSupportPatternMatch;
      } else {
        spec.stringFlags &= ~esp::kCollectionStringFlagSupportPatternMatch;
      }
      spec.hasStringFlags = true;
    }
    if (const std::string* sf = attributes.Find("stringflags"); sf != nullptr) {
      std::uint32_t raw_flags = 0;
      if (!ParseUnsigned32(*sf, raw_flags) || raw_flags > 3u) {
        error = MakeError("collection stringFlags must be 0..3", line);
        return false;
      }
      spec.stringFlags = raw_flags;
      spec.supportPatternMatch =
          (raw_flags & esp::kCollectionStringFlagSupportPatternMatch) != 0u;
      spec.hasStringFlags = true;
    }
    if (const std::string* ra = attributes.Find("removeallexisting");
        ra != nullptr) {
      if (!ParseBoolAttr(*ra, spec.removeAllExisting)) {
        error = MakeError("collection removeAllExisting must be true or false",
                          line);
        return false;
      }
    }
    if (const std::string* open_attr = attributes.Find("open");
        open_attr != nullptr) {
      if (!ParseBoolAttr(*open_attr, spec.open)) {
        error = MakeError("collection open must be true or false", line);
        return false;
      }
    }
    const std::string guid = attributes.Get("guid");
    if (!guid.empty()) {
      std::array<std::uint8_t, text::kGuidOctets> bytes{};
      if (!text::ParseGuid(guid, bytes)) {
        error = MakeError("collection guid is not a valid GUID", line);
        return false;
      }
      spec.guid = std::bit_cast<esp::Guid>(bytes);
      spec.hasGuid = true;
    }
    if (spec.open && !spec.hasGuid) {
      error = MakeError("open=\"true\" requires guid", line);
      return false;
    }
    return true;
  }

  std::string text_;
};

}  // namespace

ParseOutcome ParseRuleText(std::string utf8Text) {
  DocumentParser parser{std::move(utf8Text)};
  return parser.Run();
}

ParseOutcome ParseRuleFile(std::string_view utf8Path) {
  ParseOutcome outcome;
  outcome.document.sourcePath = std::string(utf8Path);
  if (utf8Path.empty()) {
    outcome.error = "rule file path is empty";
    return outcome;
  }

  const std::wstring wide_path = text::ToUtf16(utf8Path);
  UniqueHandle file(CreateFileW(wide_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                nullptr));
  if (!file) {
    outcome.error =
        std::format("could not open the rule file: {}", GetLastError());
    return outcome;
  }

  LARGE_INTEGER size{};
  if (!GetFileSizeEx(file.get(), &size) || size.QuadPart < 0 ||
      static_cast<std::uint64_t>(size.QuadPart) > kMaxRuleFileBytes) {
    outcome.error = "rule file size is out of bounds";
    return outcome;
  }

  std::string buffer(static_cast<std::size_t>(size.QuadPart), '\0');
  std::size_t total = 0;
  while (total < buffer.size()) {
    DWORD chunk = 0;
    const DWORD want = static_cast<DWORD>(
        std::min<std::size_t>(buffer.size() - total, 64 * 1024));
    if (!ReadFile(file.get(), buffer.data() + total, want, &chunk, nullptr)) {
      outcome.error =
          std::format("could not read the rule file: {}", GetLastError());
      return outcome;
    }
    if (chunk == 0) {
      break;
    }
    total += chunk;
  }
  buffer.resize(total);
  ParseOutcome parsed = ParseRuleText(std::move(buffer));
  parsed.document.sourcePath = std::string(utf8Path);
  return parsed;
}

}  // namespace esptool::model
