#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "esp/EspTypes.h"

namespace esptool::model {

// Official ESP_RULE_LIFETIME values written at RuleDescriptor + 24 (1..4).
enum class RuleLifetime : std::int32_t {
  ClientSession = 1,
  BootSession = 2,
  Persisted = 3,
  PersistedEarlyBoot = 4,
  // Backward-compatible aliases.
  Transient = ClientSession,
  Persistent = Persisted,
};

// Node kind of a predicate tree.
enum class FilterKind {
  Leaf,
  And,
  Or,
  Xor,
  Not,
};

// One numerical transformation step (ESP_NUMERICAL_TRANSFORM, Type 1..9).
struct NumericTransformSpec {
  std::uint32_t op = 0;  // 1..9
  std::uint64_t value = 0;
};

// Optional per-sub-predicate overrides for composite comparands (G-10):
// EaList, EcpList, TokenGroups, TokenPrivileges, MemoryAddressBasic,
// SecurityDescriptor. Empty/default values preserve historical EQUALS/raw
// behavior for all existing XML documents.
struct SubPredicateOpts {
  std::string opName;
  std::string collectionName;
  std::optional<bool> caseSensitive;
  bool hasBindingKey = false;
  std::uint64_t bindingKey = 0;
  std::vector<NumericTransformSpec> lhsTransforms;
  std::vector<NumericTransformSpec> rhsTransforms;
  std::uint32_t lhsOffset = 0;
  std::uint32_t lhsLength = 0;
  std::uint32_t rhsOffset = 0;
  std::uint32_t rhsLength = 0;
};

// A single predicate tree node.
struct FilterNode {
  FilterKind kind = FilterKind::Leaf;

  // Routing scope ("", "target", "actor", "requestor", "creator", "parent",
  // "lock-owner", "source", "target-process", "result") and FFI 3 value field.
  std::string scope;
  std::string field;

  // Leaf fields.
  std::int32_t type = 0;
  std::int32_t comparand = 0;
  bool hasComparand = false;
  // Explicit ESP_COMPARISON_TYPE override (1..18) when specified via named
  // comparand="..." or comparisonType="..." attribute.
  std::uint32_t comparandType = 0;
  std::uint64_t operand = 0;
  std::uint32_t propertyId = 0;
  bool hasProperty = false;
  std::string propertyName;
  std::string opName;
  std::string value;
  bool hasValue = false;
  std::string collectionName;

  // Extended comparand attributes across ESP_COMPARISON_TYPE 1..18.
  std::optional<bool> caseSensitive;
  bool hasBindingKey = false;
  std::uint64_t bindingKey = 0;
  std::vector<NumericTransformSpec> lhsTransforms;
  std::vector<NumericTransformSpec> rhsTransforms;
  std::uint32_t lhsOffset = 0;
  std::uint32_t lhsLength = 0;
  std::uint32_t rhsOffset = 0;
  std::uint32_t rhsLength = 0;

  // Parent-chain process predicate attributes (VG-19 / G-01) and domain object
  // config Flags (G-06). scope="parent" | "ancestors" (or qualified
  // "requestor-parent", "actor-parent", "source-parent", "target-process-parent",
  // "lock-owner-parent", "creator-parent", etc.) routes a process-kind leaf to
  // the nested ESP_PROCESS_CONFIG.parent_process_config chain instead of the
  // process object's own Filter slot.
  // - objectFlags: Flags written at +0 of the target domain object config
  //   (0x00..0x01 on the 6 single-flag SKIP_IF_OBJECT_ABSENT configs: Thread,
  //   Token, FileObject, FileStream, Disk, KtmTransaction; 0x00..0x1F with
  //   0x08 and 0x10 mutually exclusive on ESP_PROCESS_CONFIG; 0 only on the
  //   remaining 7 domain object configs).
  // - parentFlags: Flags written at +0 of the target nested parent
  //   ESP_PROCESS_CONFIG node (valid mask 0x1F; 0x08 and 0x10 mutually
  //   exclusive).
  // - parentDepth: 1-based depth (1..8) where the filter attaches along the
  //   parent_process_config chain.
  std::optional<std::uint32_t> objectFlags;
  std::optional<std::uint32_t> processFlags;
  std::optional<std::uint32_t> parentFlags;
  std::optional<std::uint32_t> parentDepth;

  // List outer operator (1=CONTAINS, 2=DOES_NOT_CONTAIN) and inner variants.
  std::uint32_t listOp = 0;
  std::uint32_t contextOp = 0;    // 1=EXISTS, 2=NOT_FOUND, 3=INT, 4=STR, 5=BIN
  std::uint32_t regDataType = 0;  // 1=INTEGER, 2=STRING, 3=BINARY

  // EA_LIST (7) & ECP_LIST (8) sub-predicates.
  std::string eaName;
  std::string eaValue;
  std::string ecpGuid;
  std::optional<bool> ecpIsFromUserMode;
  std::string ecpContents;

  // BYTE_RANGE (9).
  bool hasByteRange = false;
  std::uint64_t rangeOffset = 0;
  std::uint64_t rangeLength = 0;

  // SID (11), TOKEN_GROUPS (12), TOKEN_PRIVILEGES (13), SECURITY_DESCRIPTOR (18).
  std::uint32_t sidFormat = 0;  // 0=auto, 1=binding-key, 2=raw, 3=sddl
  std::string tokenAttributes;
  std::string sdOwner;
  std::string sdGroup;
  std::string sdRaw;

  // PATH (14): 0=auto, 1=DOS, 2=NT.
  std::uint32_t pathFormat = 0;

  // NETWORK_IP_ADDRESS (15) & NETWORK_PORT (16).
  std::string ipEnd;
  bool hasPrefixLength = false;
  std::uint8_t prefixLength = 0;
  bool hasPortRange = false;
  std::uint16_t portStart = 0;
  std::uint16_t portEnd = 0;

  // MEMORY_ADDRESS_BASIC (17): 8 slots matching official esptypes.h order:
  // [0]=BaseAddress, [1]=AllocationBase, [2]=AllocationProtect,
  // [3]=PartitionId (+168), [4]=RegionSize, [5]=State, [6]=Protect, [7]=Type.
  std::array<std::string, 8> mbiFields{};

  // Optional composite sub-predicate overrides (G-10).
  SubPredicateOpts eaNameOpts;
  SubPredicateOpts eaValueOpts;
  SubPredicateOpts ecpGuidOpts;
  SubPredicateOpts ecpUserModeOpts;
  SubPredicateOpts ecpContentsOpts;
  SubPredicateOpts tokenSidOrLuidOpts;
  SubPredicateOpts tokenAttrOpts;
  SubPredicateOpts sdOwnerOpts;
  SubPredicateOpts sdGroupOpts;
  SubPredicateOpts sdRawOpts;
  std::array<SubPredicateOpts, 8> mbiFieldOpts{};

  std::vector<FilterNode> children;
};

struct QueryRecipe {
  std::string kind;
  std::string scope;
  std::vector<unsigned> properties;
  bool context_set = false;
  bool context_enum = false;
  std::optional<std::uint32_t> objectFlags;
  std::optional<std::uint32_t> processFlags;
  std::optional<std::uint32_t> parentFlags;
  std::optional<std::uint32_t> parentDepth;
};

// Rule-time event modification (<modify .../> -> ESP_EVENT_MODIFY 1..4).
struct EventModifySpec {
  std::uint32_t type = 0;  // 1=ob-create, 2=ob-duplicate, 3=fo-create, 4=fs-query-open
  std::uint32_t accessToSet = 0;
  std::uint32_t accessToClear = 0;
  bool shouldVetoBinding = false;
};

// Rule-time property binding (<bind-property .../> -> ESP_PROPERTY_BINDING / value BindingKey).
struct PropertyBindingSpec {
  std::string target;
  std::string scope;
  std::string field;
  std::uint32_t propertyId = 0;
  std::uint64_t bindingKey = 0;
  std::uint64_t lengthBindingKey = 0;
  std::uint32_t dataType = 0;  // For ESP_REG_DATA_CONFIG: 1=integer, 2=string, 3=binary
  std::optional<std::uint32_t> objectFlags;
  std::optional<std::uint32_t> processFlags;
  std::optional<std::uint32_t> parentFlags;
  std::optional<std::uint32_t> parentDepth;
};

// Rule-time context key mutation (<context-write .../> -> 40B ESP_CONTEXT_KEY_UPDATE).
struct ContextWriteSpec {
  std::string target;
  std::string scope;
  std::uint32_t keyId = 0;
  std::uint32_t lifetime = 1;     // 1=client-session, 2=boot-session
  std::uint32_t operation = 2;    // 1..5 (default 2 = create-or-replace)
  std::uint32_t transform = 0;    // 1..9 when operation == 5
  std::uint32_t valueType = 1;    // 1=integer, 2=string, 3=binary, 4=binding-key
  std::string value;
  std::optional<std::uint32_t> objectFlags;
  std::optional<std::uint32_t> processFlags;
  std::optional<std::uint32_t> parentFlags;
  std::optional<std::uint32_t> parentDepth;
};

// Optional notification inclusion for standalone ESP_*_CONFIG value fields.
struct ValueIncludeSpec {
  std::string field;
  bool include = true;
  std::uint32_t pathFormat = 0;  // 1=DOS, 2=NT for ESP_PATH_CONFIG
  bool includeEaBuffers = false;
  std::string ecpGuid;           // For ESP_ECP_LIST_CONFIG.Descriptors[]
  bool includeEcpContext = false;
};

// One <entry op="add|remove"> child inside <collection> (G-11).
struct CollectionEntrySpec {
  std::string value;
  // 1 = ESP_COLLECTION_UPDATE_TYPE_ADD, 2 = ESP_COLLECTION_UPDATE_TYPE_REMOVE
  std::uint32_t op = 1;
};

struct CollectionSpec {
  std::string name;
  std::uint32_t type = 2;
  std::uint32_t lifetime = 1;
  std::uint32_t stringFlags = 0x2;  // SUPPORT_PATTERN_MATCH default
  bool hasStringFlags = false;
  bool supportPatternMatch = true;  // G-11: toggleable pattern match (0x2)
  bool removeAllExisting = false;   // G-11: ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING (0x1)
  bool open = false;
  esp::Guid guid{};
  bool hasGuid = false;
  std::vector<std::string> entries;
  std::vector<CollectionEntrySpec> entryUpdates;
};

struct RuleSpec {
  std::string name;
  esp::Guid id{};
  bool hasId = false;
  std::uint64_t orderGroup = 100;
  bool hasOrderGroup = false;
  std::uint32_t eventType = 0;
  std::string eventName;
  RuleLifetime lifetime = RuleLifetime::ClientSession;
  std::uint32_t flags = 0;
  std::uint64_t action = 0;
  std::string actionName;
  bool notify = false;
  bool subrule = false;
  std::vector<std::string> subruleRefs;
  std::optional<std::uint32_t> selector_override;
  std::optional<std::uint32_t> modifier_override;
  std::optional<std::uint32_t> modify_kind_override;
  std::optional<std::uint32_t> block_reason_override;
  // Top-level <filter> / combinator siblings preserved without cross-family And
  // wrapping. When filters.size() == 1, filter mirrors filters[0] for callers
  // inspecting single-root rules.
  std::vector<FilterNode> filters;
  FilterNode filter;
  std::vector<QueryRecipe> queries;
  std::vector<EventModifySpec> modifications;
  std::vector<PropertyBindingSpec> bindings;
  std::vector<ContextWriteSpec> contextWrites;
  std::vector<ValueIncludeSpec> valueIncludes;
};

struct ClientSpec {
  std::string name = esp::kDefaultClientName;
  std::string altitude = esp::kDefaultClientAltitude;
  esp::Guid guid{};
  bool hasGuid = false;
};

struct RuleDocument {
  ClientSpec client;
  std::vector<RuleSpec> rules;
  std::vector<CollectionSpec> collections;
  std::string sourcePath;
};

}  // namespace esptool::model
