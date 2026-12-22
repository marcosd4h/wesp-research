#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "esp/EspFilterSchema.h"
#include "esp/EspRefAbi.h"
#include "esp/EspStatus.h"
#include "model/RuleDocument.h"

namespace esptool::esp {

// ESP_VALUE_SOURCE_TYPE (wesp-filter-comparison-types.md).
inline constexpr std::uint32_t kEspValueSourceNone = 0;
inline constexpr std::uint32_t kEspValueSourceRaw = 1;
inline constexpr std::uint32_t kEspValueSourceBindingKey = 2;

// ESP_NUMERICAL_TRANSFORM_TYPE (wesp-filter-comparison-types.md).
inline constexpr std::uint32_t kEspTransformNone = 0;
inline constexpr std::uint32_t kEspTransformAdd = 1;
inline constexpr std::uint32_t kEspTransformSubtract = 2;
inline constexpr std::uint32_t kEspTransformMultiply = 3;
inline constexpr std::uint32_t kEspTransformDivide = 4;
inline constexpr std::uint32_t kEspTransformModulo = 5;
inline constexpr std::uint32_t kEspTransformBitwiseAnd = 6;
inline constexpr std::uint32_t kEspTransformBitwiseOr = 7;
inline constexpr std::uint32_t kEspTransformBitwiseXor = 8;
inline constexpr std::uint32_t kEspTransformBitwiseNot = 9;

// List comparison operators (STRING_LIST, EA_LIST, ECP_LIST, TOKEN_GROUPS,
// TOKEN_PRIVILEGES): 1 = CONTAINS, 2 = DOES_NOT_CONTAIN.
inline constexpr std::uint32_t kEspListContains = 1;
inline constexpr std::uint32_t kEspListDoesNotContain = 2;

// ESP_NUMERICAL_TRANSFORM (16B).
struct alignas(8) EspNumericalTransformRaw {
  std::uint32_t type = kEspTransformNone;
  std::uint32_t pad = 0;
  std::uint64_t value = 0;
};

static_assert(std::is_standard_layout_v<EspNumericalTransformRaw>);
static_assert(sizeof(EspNumericalTransformRaw) == 16);
static_assert(offsetof(EspNumericalTransformRaw, value) == 8);

// ESP_NUMERICAL_TRANSFORM_LIST (16B).
struct alignas(8) EspNumericalTransformListRaw {
  std::uint32_t transforms_count = 0;
  std::uint32_t pad = 0;
  const EspNumericalTransformRaw* transforms = nullptr;
};

static_assert(std::is_standard_layout_v<EspNumericalTransformListRaw>);
static_assert(sizeof(EspNumericalTransformListRaw) == 16);
static_assert(offsetof(EspNumericalTransformListRaw, transforms) == 8);

// Comparand 2: ESP_BOOL_COMPARISON (16B).
struct alignas(8) EspBoolComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=EQUALS, 2=NOT_EQUALS
  std::uint32_t source_type = 0;      // 1=RAW (BOOL), 2=BINDING_KEY (UINT64)
  std::uint64_t raw_or_binding_key = 0;
};

static_assert(std::is_standard_layout_v<EspBoolComparisonRaw>);
static_assert(sizeof(EspBoolComparisonRaw) == 16);
static_assert(offsetof(EspBoolComparisonRaw, source_type) == 4);
static_assert(offsetof(EspBoolComparisonRaw, raw_or_binding_key) == 8);

// ESP_INTEGER_VALUE_SOURCE (32B).
struct alignas(8) EspIntegerValueSourceRaw {
  std::uint32_t source_type = 0;  // 1=RAW, 2=BINDING_KEY
  std::uint32_t pad = 0;
  EspNumericalTransformListRaw transform_list{};
  std::uint64_t raw_or_binding_key = 0;
};

static_assert(std::is_standard_layout_v<EspIntegerValueSourceRaw>);
static_assert(sizeof(EspIntegerValueSourceRaw) == 32);
static_assert(offsetof(EspIntegerValueSourceRaw, transform_list) == 8);
static_assert(offsetof(EspIntegerValueSourceRaw, raw_or_binding_key) == 24);

// Comparand 3: ESP_INTEGER_COMPARISON (56B).
struct alignas(8) EspIntegerComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1..11 (11 = IS_IN_COLLECTION)
  std::uint32_t pad = 0;
  EspNumericalTransformListRaw lhs_transform_list{};
  union {
    EspIntegerValueSourceRaw value;
    void* collection;
  } u{};
};

static_assert(std::is_standard_layout_v<EspIntegerComparisonRaw>);
static_assert(sizeof(EspIntegerComparisonRaw) == 56);
static_assert(offsetof(EspIntegerComparisonRaw, lhs_transform_list) == 8);
static_assert(offsetof(EspIntegerComparisonRaw, u) == 24);

// ESP_STRING_VALUE_SOURCE (24B): +4 is BOOL CaseSensitive (1 = sensitive,
// 0 = insensitive).
struct alignas(8) EspStringValueSourceRaw {
  std::uint32_t source_type = 0;     // 1=RAW, 2=BINDING_KEY
  std::uint32_t case_sensitive = 0;  // +4 (+12 in ESP_STRING_COMPARISON)
  union {
    EspUnicodeStringRaw raw;
    std::uint64_t binding_key;
  } u{};
};

static_assert(std::is_standard_layout_v<EspStringValueSourceRaw>);
static_assert(sizeof(EspStringValueSourceRaw) == 24);
static_assert(offsetof(EspStringValueSourceRaw, case_sensitive) == 4);
static_assert(offsetof(EspStringValueSourceRaw, u) == 8);

// Comparand 4: ESP_STRING_COMPARISON (32B).
struct alignas(8) EspStringComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=EQUALS, 2=NOT_EQUALS, 3=PATTERN_MATCH, 4=IS_IN_COLLECTION
  std::uint32_t pad = 0;
  union {
    EspStringValueSourceRaw value;
    void* collection;
  } u{};
};

static_assert(std::is_standard_layout_v<EspStringComparisonRaw>);
static_assert(sizeof(EspStringComparisonRaw) == 32);
static_assert(offsetof(EspStringComparisonRaw, u) == 8);

// Comparand 5: ESP_STRING_LIST_COMPARISON (40B).
struct alignas(8) EspStringListComparisonShape {
  std::uint32_t comparison_type = 0;  // 1=CONTAINS, 2=DOES_NOT_CONTAIN
  std::uint32_t pad = 0;
  EspStringComparisonRaw string{};
};

static_assert(std::is_standard_layout_v<EspStringListComparisonShape>);
static_assert(sizeof(EspStringListComparisonShape) == 40);
static_assert(offsetof(EspStringListComparisonShape, string) == 8);

// ESP_BINARY_VALUE_SOURCE (32B).
struct alignas(8) EspBinaryValueSourceRaw {
  std::uint32_t source_type = 0;  // 1=RAW, 2=BINDING_KEY
  std::uint32_t offset = 0;
  std::uint32_t length = 0;
  std::uint32_t pad = 0;
  union {
    EspBufferRaw raw;
    std::uint64_t binding_key;
  } u{};
};

static_assert(std::is_standard_layout_v<EspBinaryValueSourceRaw>);
static_assert(sizeof(EspBinaryValueSourceRaw) == 32);
static_assert(offsetof(EspBinaryValueSourceRaw, u) == 16);

// Comparand 6: ESP_BINARY_COMPARISON (48B).
struct alignas(8) EspBinaryComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=EQUALS, 2=NOT_EQUALS, 3=IS_IN_COLLECTION
  std::uint32_t lhs_offset = 0;
  std::uint32_t lhs_length = 0;
  std::uint32_t pad = 0;
  union {
    EspBinaryValueSourceRaw value;
    void* collection;
  } u{};
};

static_assert(std::is_standard_layout_v<EspBinaryComparisonRaw>);
static_assert(sizeof(EspBinaryComparisonRaw) == 48);
static_assert(offsetof(EspBinaryComparisonRaw, u) == 16);

// Comparand 1: ESP_CONTEXT_KEY_COMPARISON (64B).
struct alignas(8) EspContextKeyComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=KEY_EXISTS, 2=KEY_NOT_FOUND, 3=INTEGER, 4=STRING, 5=BINARY
  std::uint32_t pad = 0;
  union {
    EspIntegerComparisonRaw integer;
    EspStringComparisonRaw string;
    EspBinaryComparisonRaw binary;
  } comparison{};
};

static_assert(std::is_standard_layout_v<EspContextKeyComparisonRaw>);
static_assert(sizeof(EspContextKeyComparisonRaw) == 64);
static_assert(offsetof(EspContextKeyComparisonRaw, comparison) == 8);

// Comparand 7: ESP_EA_LIST_COMPARISON (104B).
struct alignas(8) EspEaListComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=CONTAINS, 2=DOES_NOT_CONTAIN
  std::uint32_t pad = 0;
  EspBinaryComparisonRaw ea_name{};
  EspBinaryComparisonRaw ea_value{};
};

static_assert(std::is_standard_layout_v<EspEaListComparisonRaw>);
static_assert(sizeof(EspEaListComparisonRaw) == 104);
static_assert(offsetof(EspEaListComparisonRaw, ea_name) == 8);
static_assert(offsetof(EspEaListComparisonRaw, ea_value) == 56);

// Comparand 8: ESP_ECP_LIST_COMPARISON (120B).
struct alignas(8) EspEcpListComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=CONTAINS, 2=DOES_NOT_CONTAIN
  std::uint32_t pad = 0;
  EspBinaryComparisonRaw ecp{};
  EspBoolComparisonRaw is_from_user_mode{};
  EspBinaryComparisonRaw contents{};
};

static_assert(std::is_standard_layout_v<EspEcpListComparisonRaw>);
static_assert(sizeof(EspEcpListComparisonRaw) == 120);
static_assert(offsetof(EspEcpListComparisonRaw, ecp) == 8);
static_assert(offsetof(EspEcpListComparisonRaw, is_from_user_mode) == 56);
static_assert(offsetof(EspEcpListComparisonRaw, contents) == 72);

// Comparand 9: ESP_BYTE_RANGE_COMPARISON (24B).
struct alignas(8) EspByteRangeComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=SUBSET, 2=INTERSECTING, 3=DISJOINT
  std::uint32_t pad = 0;
  std::uint64_t offset = 0;
  std::uint64_t length = 0;
};

static_assert(std::is_standard_layout_v<EspByteRangeComparisonRaw>);
static_assert(sizeof(EspByteRangeComparisonRaw) == 24);
static_assert(offsetof(EspByteRangeComparisonRaw, offset) == 8);
static_assert(offsetof(EspByteRangeComparisonRaw, length) == 16);

// Comparand 10: ESP_REG_DATA_COMPARISON (64B).
struct alignas(8) EspRegDataComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=INTEGER, 2=STRING, 3=BINARY
  std::uint32_t pad = 0;
  union {
    EspIntegerComparisonRaw integer;
    EspStringComparisonRaw string;
    EspBinaryComparisonRaw binary;
  } comparison{};
};

static_assert(std::is_standard_layout_v<EspRegDataComparisonRaw>);
static_assert(sizeof(EspRegDataComparisonRaw) == 64);
static_assert(offsetof(EspRegDataComparisonRaw, comparison) == 8);

// Comparand 11: ESP_SID_COMPARISON (16B).
struct alignas(8) EspSidComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=EQUALS, 2=NOT_EQUALS
  std::uint32_t format = 0;           // 1=BINDING_KEY, 2=RAW (PSID), 3=SDDL (PCWSTR)
  union {
    std::uint64_t binding_key;
    const void* raw;
    const wchar_t* sddl;
  } sid{};
};

static_assert(std::is_standard_layout_v<EspSidComparisonRaw>);
static_assert(sizeof(EspSidComparisonRaw) == 16);
static_assert(offsetof(EspSidComparisonRaw, format) == 4);
static_assert(offsetof(EspSidComparisonRaw, sid) == 8);

// Comparand 12: ESP_TOKEN_GROUPS_COMPARISON (80B).
struct alignas(8) EspTokenGroupsComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=CONTAINS, 2=DOES_NOT_CONTAIN
  std::uint32_t pad = 0;
  EspSidComparisonRaw sid_comparison{};
  EspIntegerComparisonRaw attributes_comparison{};
};

static_assert(std::is_standard_layout_v<EspTokenGroupsComparisonRaw>);
static_assert(sizeof(EspTokenGroupsComparisonRaw) == 80);
static_assert(offsetof(EspTokenGroupsComparisonRaw, sid_comparison) == 8);
static_assert(offsetof(EspTokenGroupsComparisonRaw, attributes_comparison) == 24);

// Comparand 13: ESP_TOKEN_PRIVILEGES_COMPARISON (112B).
struct alignas(8) EspTokenPrivilegesComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=CONTAINS, 2=DOES_NOT_CONTAIN
  std::uint32_t pad = 0;
  EspBinaryComparisonRaw luid_comparison{};
  EspIntegerComparisonRaw attributes_comparison{};
};

static_assert(std::is_standard_layout_v<EspTokenPrivilegesComparisonRaw>);
static_assert(sizeof(EspTokenPrivilegesComparisonRaw) == 112);
static_assert(offsetof(EspTokenPrivilegesComparisonRaw, luid_comparison) == 8);
static_assert(offsetof(EspTokenPrivilegesComparisonRaw, attributes_comparison) ==
              56);

// Comparand 14: ESP_PATH_COMPARISON (40B, FFI 3 EspCreateFilter only).
struct alignas(8) EspPathComparisonRaw {
  std::uint32_t format = 0;  // 1=ESP_PATH_FORMAT_DOS, 2=ESP_PATH_FORMAT_NT
  std::uint32_t pad = 0;
  EspStringComparisonRaw comparison{};
};

static_assert(std::is_standard_layout_v<EspPathComparisonRaw>);
static_assert(sizeof(EspPathComparisonRaw) == 40);
static_assert(offsetof(EspPathComparisonRaw, comparison) == 8);

// ESP_NETWORK_IP_ADDRESS (20B, 4B aligned).
struct EspNetworkIpAddressRaw {
  std::uint32_t address_family = 0;  // 1=IPV4, 2=IPV6
  union {
    std::uint32_t v4;
    std::uint8_t v6[16];
  } address{};
};

static_assert(std::is_standard_layout_v<EspNetworkIpAddressRaw>);
static_assert(sizeof(EspNetworkIpAddressRaw) == 20);
static_assert(alignof(EspNetworkIpAddressRaw) == 4);
static_assert(offsetof(EspNetworkIpAddressRaw, address) == 4);

// ESP_NETWORK_IP_ADDRESS_RANGE (44B, 4B aligned).
struct EspNetworkIpAddressRangeRaw {
  std::uint32_t range_type = 0;  // 1=SPAN, 2=SUBNET
  union {
    struct {
      EspNetworkIpAddressRaw start_address;
      EspNetworkIpAddressRaw end_address;
    } span;
    struct {
      EspNetworkIpAddressRaw address;
      std::uint8_t prefix_length;
      std::uint8_t pad[3];
    } subnet;
  } range{};
};

static_assert(std::is_standard_layout_v<EspNetworkIpAddressRangeRaw>);
static_assert(sizeof(EspNetworkIpAddressRangeRaw) == 44);
static_assert(alignof(EspNetworkIpAddressRangeRaw) == 4);
static_assert(offsetof(EspNetworkIpAddressRangeRaw, range) == 4);

// Comparand 15: ESP_NETWORK_IP_ADDRESS_COMPARISON (56B).
struct alignas(8) EspNetworkIpAddressComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=INCLUDES, 2=RANGE, 3=IS_IN_COLLECTION (BINARY)
  std::uint32_t pad = 0;
  union {
    EspNetworkIpAddressRaw includes;
    EspNetworkIpAddressRangeRaw range;
    void* collection;
    std::uint8_t raw_pad[48];
  } u{};
};

static_assert(std::is_standard_layout_v<EspNetworkIpAddressComparisonRaw>);
static_assert(sizeof(EspNetworkIpAddressComparisonRaw) == 56);
static_assert(offsetof(EspNetworkIpAddressComparisonRaw, u) == 8);

// Comparand 16: ESP_NETWORK_PORT_COMPARISON (16B).
struct alignas(8) EspNetworkPortComparisonRaw {
  std::uint32_t comparison_type = 0;  // 1=EQUALS, 2=NOT_EQUALS, 3=RANGE, 4=IS_IN_COLLECTION (INTEGER)
  std::uint32_t pad = 0;
  union {
    struct {
      std::uint16_t port;
      std::uint16_t pad[3];
    } single;
    struct {
      std::uint16_t start_port;
      std::uint16_t end_port;
      std::uint16_t pad[2];
    } range;
    void* collection;
  } u{};
};

static_assert(std::is_standard_layout_v<EspNetworkPortComparisonRaw>);
static_assert(sizeof(EspNetworkPortComparisonRaw) == 16);
static_assert(offsetof(EspNetworkPortComparisonRaw, u) == 8);

// Comparand 17: ESP_MEMORY_ADDRESS_BASIC_COMPARISON (448B, PartitionId at +168).
struct alignas(8) EspMemoryAddressBasicComparisonRaw {
  EspIntegerComparisonRaw base_address{};
  EspIntegerComparisonRaw allocation_base{};
  EspIntegerComparisonRaw allocation_protect{};
  EspIntegerComparisonRaw partition_id{};
  EspIntegerComparisonRaw region_size{};
  EspIntegerComparisonRaw state{};
  EspIntegerComparisonRaw protect{};
  EspIntegerComparisonRaw type{};
};

static_assert(std::is_standard_layout_v<EspMemoryAddressBasicComparisonRaw>);
static_assert(sizeof(EspMemoryAddressBasicComparisonRaw) == 448);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, base_address) == 0);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, allocation_base) ==
              56);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw,
                       allocation_protect) == 112);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, partition_id) ==
              168);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, region_size) == 224);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, state) == 280);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, protect) == 336);
static_assert(offsetof(EspMemoryAddressBasicComparisonRaw, type) == 392);

// Comparand 18: ESP_SECURITY_DESCRIPTOR_COMPARISON (80B).
struct alignas(8) EspSecurityDescriptorComparisonRaw {
  EspSidComparisonRaw owner{};
  EspSidComparisonRaw primary_group{};
  EspBinaryComparisonRaw raw{};
};

static_assert(std::is_standard_layout_v<EspSecurityDescriptorComparisonRaw>);
static_assert(sizeof(EspSecurityDescriptorComparisonRaw) == 80);
static_assert(offsetof(EspSecurityDescriptorComparisonRaw, owner) == 0);
static_assert(offsetof(EspSecurityDescriptorComparisonRaw, primary_group) == 16);
static_assert(offsetof(EspSecurityDescriptorComparisonRaw, raw) == 32);

inline constexpr std::size_t kMaxComparandStructSize =
    sizeof(EspMemoryAddressBasicComparisonRaw);

struct alignas(8) AlignedComparandSlot {
  std::array<std::uint8_t, kMaxComparandStructSize> bytes{};
};

// Arena owning backing strings, binary buffers, numerical transforms, and
// 8-byte-aligned comparand blobs with stable addresses across insertions.
struct ComparandArena {
  std::deque<std::wstring> strings;
  std::deque<std::vector<std::uint8_t>> buffers;
  std::deque<std::vector<EspNumericalTransformRaw>> transforms;
  std::deque<AlignedComparandSlot> slots;

  static inline constexpr wchar_t kEmptyWideLiteral[] = L"";

  const wchar_t* StoreString(std::wstring text) {
    strings.push_back(std::move(text));
    return strings.back().c_str();
  }

  [[nodiscard]] bool TryStoreUnicodeString(std::wstring text,
                                           bool non_null_empty,
                                           EspUnicodeStringRaw& out) {
    out = {};
    if (text.size() > 0x7FFFu) {
      return false;
    }
    if (text.empty()) {
      out.buffer = non_null_empty ? kEmptyWideLiteral : nullptr;
      return true;
    }
    const std::size_t bytes = text.size() * sizeof(wchar_t);
    strings.push_back(std::move(text));
    out.byte_length = static_cast<std::uint16_t>(bytes);
    out.buffer = strings.back().c_str();
    return true;
  }

  EspUnicodeStringRaw StoreUnicodeString(std::wstring text) {
    EspUnicodeStringRaw out{};
    if (!TryStoreUnicodeString(std::move(text), false, out)) {
      return {};
    }
    return out;
  }

  const std::uint8_t* StoreBytes(std::vector<std::uint8_t> data) {
    buffers.push_back(std::move(data));
    return buffers.back().empty() ? nullptr : buffers.back().data();
  }

  template <class T>
  T& EmplaceComparand(const T& value) {
    static_assert(sizeof(T) <= kMaxComparandStructSize);
    static_assert(alignof(T) <= alignof(AlignedComparandSlot));
    slots.emplace_back();
    std::memcpy(slots.back().bytes.data(), &value, sizeof(T));
    return *reinterpret_cast<T*>(slots.back().bytes.data());
  }
};

struct EncodedComparand {
  EspComparisonType comparison_type = EspComparisonType::None;
  const void* payload = nullptr;
  std::size_t payload_size = 0;
};

// Callback resolving a named or inline collection into a live ESP_COLLECTION
// ABI pointer while enforcing expected ESP_COLLECTION_TYPE (1=INT, 2=STR, 3=BIN).
using CollectionResolverFn = std::function<bool(
    const model::FilterNode& node, std::uint32_t expected_collection_type,
    void*& out_collection_abi)>;

// Escapes WESP wildcard metacharacters ('|' -> "||", '*' -> "|*", '?' -> "|?")
// so a literal substring can be safely wrapped in "*<escaped>*".
[[nodiscard]] std::wstring EscapeWespPatternLiteral(std::wstring_view literal);

// Resolves symbolic operator names (eq, ne, lt, le, gt, ge, all_bits_set,
// no_bits_set, any_bit_set, not_all_bits_set, in_collection, match, contains,
// does_not_contain, in_range, subset/contained_in, intersecting/overlaps,
// disjoint, exists, not_found) for a specific ESP_COMPARISON_TYPE.
// Sets `out_wrap_substring = true` when `op == "contains"` targets `STRING` (4).
[[nodiscard]] bool ResolveComparandOperator(EspComparisonType comparand_type,
                                            std::string_view op_name,
                                            std::uint32_t& out_operator,
                                            bool& out_wrap_substring) noexcept;

// Parses a single numerical transform operator name (numeric 1..9, symbolic
// name with underscore or hyphen, or operator symbol +, -, *, /, %, &, |, ^, ~).
[[nodiscard]] bool ParseNumericalTransformOpName(
    std::string_view name, std::uint32_t& out_type) noexcept;

// Parses a numerical transform specification list ("add:4,bitand:0xff,bitnot").
[[nodiscard]] bool ParseNumericalTransformSpecs(
    std::string_view spec_csv,
    std::vector<model::NumericTransformSpec>& out) noexcept;

// Parses a signed 64-bit integer in decimal or 0x-hex (supporting negative
// decimal values for signed INT64 collections and integer comparands).
[[nodiscard]] bool ParseComparandSignedInt64(std::string_view raw,
                                             std::int64_t& out) noexcept;

// Parses hex ("0x01020304", "01-02-03-04", "01 02"), GUID ("{...}"), or
// explicit "ascii:..." literals into raw bytes.
[[nodiscard]] bool ParseBinaryFilterBytes(std::string_view raw,
                                          bool allow_ascii_raw,
                                          std::vector<std::uint8_t>& out);

// Validates and encodes a FilterNode into its exact official ESP_*_COMPARISON
// struct in `arena`. Fails closed (kInvalidArg / kNotImplemented).
[[nodiscard]] EspResult EncodeFilterComparand(
    const model::FilterNode& node, ComparandArena& arena, EncodedComparand& out,
    const CollectionResolverFn& resolve_collection = {});

}  // namespace esptool::esp
