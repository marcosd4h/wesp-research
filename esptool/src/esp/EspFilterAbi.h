#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>

#include "esp/EspFilterSchema.h"

namespace esptool::esp {

constexpr std::size_t kRuleEventFilterOffset = 40;
constexpr std::size_t kRuleClientFilterOffset = 104;
constexpr std::size_t kRuleThreadFilterOffset = 168;
constexpr std::size_t kRuleThreadTokenFilterOffset = 232;
constexpr std::size_t kRuleProcessFilterOffset = 688;
constexpr std::size_t kRuleProcessTokenFilterOffset = 752;
constexpr std::size_t kEventObjectConfigFilterOffset = 8;

constexpr std::uint32_t kFileObjectStringPropertyMin = 1;
constexpr std::uint32_t kFileObjectStringPropertyMax = 10;

constexpr std::int32_t kContextKeyPayloadSizeClass =
    static_cast<std::int32_t>(EspComparisonType::ContextKey);
constexpr std::int32_t kBoolPayloadSizeClass =
    static_cast<std::int32_t>(EspComparisonType::Bool);
constexpr std::int32_t kNumericPayloadSizeClass =
    static_cast<std::int32_t>(EspComparisonType::Integer);
constexpr std::int32_t kStringPayloadSizeClass =
    static_cast<std::int32_t>(EspComparisonType::String);
constexpr std::int32_t kStringListPayloadSizeClass =
    static_cast<std::int32_t>(EspComparisonType::StringList);
static_assert(kStringPayloadSizeClass == 4, "string comparison type is 4 (32B)");
static_assert(kStringListPayloadSizeClass == 5,
              "string-list comparison type is 5 (40B)");

constexpr std::uint32_t kStringComparandMin = 1;
constexpr std::uint32_t kStringComparandMax = 3;
constexpr std::uint32_t kStringComparandCollection = 4;
constexpr std::uint32_t kCollectionTypeString = 2;
constexpr std::uint32_t kCollectionStringSubtype = 1;
constexpr std::uint32_t kCollectionUpdateAdd = 1;
constexpr std::uint32_t kCollectionUpdateRemove = 2;
constexpr std::uint32_t kBoolComparandEquals = 1;
constexpr std::uint32_t kBoolComparandNotEquals = 2;
constexpr std::uint32_t kBoolRhsKindImmediate = 1;
constexpr std::uint32_t kBoolRhsKindBindingKey = 2;
constexpr std::uint32_t kStringKindInlineUtf16 = 1;
constexpr std::uint32_t kStringKindBindingKey = 2;
constexpr std::uint64_t kMaxUtf16Bytes =
    std::numeric_limits<std::uint16_t>::max();

// Official ESP_STRING_COMPARISON (32B, esptypes.h):
// +0 ComparisonType (1=EQUALS, 2=NOT_EQUALS, 3=PATTERN_MATCH, 4=IS_IN_COLLECTION),
// +8 SourceType (1=RAW ESP_UNICODE_STRING, 2=BINDING_KEY UINT64) or Collection,
// +12 BOOL CaseSensitive (1 = case-sensitive, 0 = case-insensitive),
// +16 ESP_UNICODE_STRING Raw (+16 Length, +24 Buffer) or UINT64 BindingKey.
struct alignas(8) StringComparandRaw {
  std::uint32_t comparison = 0;
  std::uint32_t reserved0 = 0;
  std::uint32_t string_kind = 0;
  std::uint32_t case_sensitive_bool = 0;
  std::uint64_t utf16_bytes = 0;
  const wchar_t* text = nullptr;
};
static_assert(sizeof(StringComparandRaw) == 32, "ESP_STRING_COMPARISON is 32B");
static_assert(offsetof(StringComparandRaw, case_sensitive_bool) == 12,
              "ESP_STRING_COMPARISON CaseSensitive BOOL at +12");
static_assert(alignof(StringComparandRaw) >= 8, "StringComparison raw align");

constexpr std::uint32_t kFileObjectNumericProperty18 = 18;
constexpr std::uint32_t kFileObjectNumericProperty28 = 28;
constexpr std::uint32_t kNumericOperatorMin = 1;
constexpr std::uint32_t kNumericOperatorMax = 11;
constexpr std::uint32_t kNumericRhsKindImmediate = 1;
constexpr std::uint32_t kNumericRhsKindBindingKey = 2;
constexpr std::uint64_t kFoNumericPipeTarget = 3;

struct alignas(8) NumericComparandRaw {
  std::uint32_t comparison = 0;
  std::uint32_t reserved0 = 0;
  std::uint32_t lhs_xform_count = 0;
  std::uint32_t reserved1 = 0;
  std::uint64_t lhs_xform_ptr = 0;
  std::uint32_t rhs_kind = kNumericRhsKindImmediate;
  std::uint32_t reserved2 = 0;
  std::uint32_t rhs_xform_count = 0;
  std::uint32_t reserved3 = 0;
  std::uint64_t rhs_xform_ptr = 0;
  std::uint64_t value = 0;
};
static_assert(sizeof(NumericComparandRaw) == 56,
              "ESP_INTEGER_COMPARISON is 56B");
static_assert(offsetof(NumericComparandRaw, rhs_kind) == 24, "numeric +24");
static_assert(offsetof(NumericComparandRaw, value) == 48, "numeric +48");
static_assert(alignof(NumericComparandRaw) >= 8, "NumericComparison raw align");

struct alignas(8) BoolComparandRaw {
  std::uint32_t comparison = kBoolComparandEquals;
  std::uint32_t rhs_kind = kBoolRhsKindImmediate;
  std::uint64_t value = 0;
};
static_assert(sizeof(BoolComparandRaw) == 16, "ESP_BOOL_COMPARISON is 16B");
static_assert(offsetof(BoolComparandRaw, value) == 8, "bool value/key at +8");
static_assert(alignof(BoolComparandRaw) >= 8, "BoolComparison raw align");

constexpr std::uint32_t kListComparisonContains = 1;
constexpr std::uint32_t kListComparisonDoesNotContain = 2;

// Official ESP_STRING_LIST_COMPARISON (40B, Comparand 5):
// +0 list_op (1=CONTAINS, 2=DOES_NOT_CONTAIN), +8 ESP_STRING_COMPARISON.
struct alignas(8) EspStringListComparisonRaw {
  std::uint32_t list_op = kListComparisonContains;
  std::uint32_t reserved = 0;
  StringComparandRaw string{};
};
static_assert(sizeof(EspStringListComparisonRaw) == 40,
              "ESP_STRING_LIST_COMPARISON is 40B");
static_assert(offsetof(EspStringListComparisonRaw, list_op) == 0);
static_assert(offsetof(EspStringListComparisonRaw, string) == 8,
              "ESP_STRING_COMPARISON at +8");

struct alignas(8) CollectionComparandRaw {
  std::uint32_t comparison = kStringComparandCollection;
  std::uint32_t reserved = 0;
  void* collection = nullptr;
  std::uint64_t pad16 = 0;
  std::uint64_t pad24 = 0;
};
static_assert(sizeof(CollectionComparandRaw) == 32, "collection comparand 32");
static_assert(offsetof(CollectionComparandRaw, collection) == 8,
              "collection handle at +8");

struct alignas(8) CollectionUpdateEntry {
  std::uint32_t operation = kCollectionUpdateAdd;
  std::uint32_t pad0 = 0;
  std::uint16_t utf16_bytes = 0;
  std::uint16_t pad1 = 0;
  std::uint32_t pad2 = 0;
  const wchar_t* text = nullptr;
};
static_assert(sizeof(CollectionUpdateEntry) == 24, "update entry stride 24");
static_assert(offsetof(CollectionUpdateEntry, utf16_bytes) == 8,
              "string length at +8");
static_assert(offsetof(CollectionUpdateEntry, text) == 16, "string ptr at +16");

struct alignas(8) CollectionIntegerUpdateEntry {
  std::uint32_t operation = kCollectionUpdateAdd;
  std::uint32_t pad0 = 0;
  std::int64_t value = 0;
  std::uint64_t pad16 = 0;
};
static_assert(sizeof(CollectionIntegerUpdateEntry) == 24,
              "integer update entry 24");
static_assert(offsetof(CollectionIntegerUpdateEntry, value) == 8,
              "integer payload at +8");

struct alignas(8) CollectionBinaryUpdateEntry {
  std::uint32_t operation = kCollectionUpdateAdd;
  std::uint32_t pad0 = 0;
  std::uint32_t byte_count = 0;
  std::uint32_t pad1 = 0;
  const void* data = nullptr;
};
static_assert(sizeof(CollectionBinaryUpdateEntry) == 24,
              "binary update entry 24");
static_assert(offsetof(CollectionBinaryUpdateEntry, byte_count) == 8,
              "binary length at +8");
static_assert(offsetof(CollectionBinaryUpdateEntry, data) == 16,
              "binary ptr at +16");

enum class LeafPayloadKind {
  None = 0,
  ContextKey = 1,
  Bool = 2,
  Numeric = 3,
  String = 4,
  StringList = 5,
  Binary = 6,
  EaList = 7,
  EcpList = 8,
  ByteRange = 9,
  RegData = 10,
  Sid = 11,
  TokenGroups = 12,
  TokenPrivileges = 13,
  Path = 14,
  NetworkIpAddress = 15,
  NetworkPort = 16,
  MemoryAddressBasic = 17,
  SecurityDescriptor = 18,
};

[[nodiscard]] constexpr std::uint32_t PropertyCeiling(
    std::int32_t constructor) noexcept {
  switch (constructor) {
    case kFilterCtorClient:
    case kFilterCtorDesktop:
      return 1;
    case kFilterCtorRegistryKeyObject:
    case kFilterCtorPipe:
    case kFilterCtorMailslot:
      return 2;
    case kFilterCtorEvent:
    case kFilterCtorKtm:
      return 3;
    case kFilterCtorFileStream:
    case kFilterCtorRegistryKey:
      return 4;
    case kFilterCtorThread:
      return 11;
    case kFilterCtorToken:
      return 12;
    case kFilterCtorDisk:
      return 13;
    case kFilterCtorVolume:
      return 16;
    case kFilterCtorFile:
      return 18;
    case kFilterCtorProcess:
      return 23;
    case kFilterCtorFileObject:
      return 28;
    default:
      return 0;
  }
}

[[nodiscard]] constexpr LeafPayloadKind LeafPayloadFromComparison(
    EspComparisonType cmp) noexcept {
  return static_cast<LeafPayloadKind>(static_cast<std::uint32_t>(cmp));
}

// Declarative lookup over the 143-property PropertySchema plus 0x80000000
// CONTEXT_KEY macros across all 16 typed constructors. Token:1 returns None
// (filter_supported == false -> E_NOTIMPL in filter compiler).
[[nodiscard]] constexpr LeafPayloadKind LeafPayload(
    std::int32_t constructor, std::uint32_t property) noexcept {
  if (constructor < kFilterCtorClient || constructor > kFilterCtorMax) {
    return LeafPayloadKind::None;
  }
  if (IsContextKeyPropertyId(property)) {
    return LeafPayloadKind::ContextKey;
  }
  const PropertySchemaEntry* entry = FindPropertySchema(constructor, property);
  if (entry == nullptr || !entry->filter_supported) {
    return LeafPayloadKind::None;
  }
  return LeafPayloadFromComparison(entry->comparand);
}

[[nodiscard]] constexpr bool IsObservedStringProperty(
    std::int32_t constructor, std::uint32_t property) noexcept {
  const LeafPayloadKind kind = LeafPayload(constructor, property);
  return kind == LeafPayloadKind::String || kind == LeafPayloadKind::StringList;
}

[[nodiscard]] constexpr bool IsObservedNumericProperty(
    std::int32_t constructor, std::uint32_t property) noexcept {
  return LeafPayload(constructor, property) == LeafPayloadKind::Numeric;
}

[[nodiscard]] constexpr bool IsObservedBoolProperty(
    std::int32_t constructor, std::uint32_t property) noexcept {
  return LeafPayload(constructor, property) == LeafPayloadKind::Bool;
}

}  // namespace esptool::esp
