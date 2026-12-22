#include "esp/EspComparandEncode.h"

#include <Windows.h>
#include <winternl.h>
#include <in6addr.h>
#include <inaddr.h>
#include <ip2string.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspEventSchema.h"
#include "esp/EspNtPath.h"
#include "esp/EspRuleAbi.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

[[nodiscard]] bool EqI(std::string_view a, std::string_view b) noexcept {
  return text::EqualsIgnoreCase(a, b);
}

[[nodiscard]] std::uint32_t LeafPropertyId(
    const model::FilterNode& node) noexcept {
  return node.propertyId != 0 ? node.propertyId
                              : static_cast<std::uint32_t>(node.operand);
}

[[nodiscard]] bool ParseBoolText(std::string_view raw,
                                 std::uint64_t& out) noexcept {
  const std::string_view trimmed = text::Trim(raw);
  if (trimmed == "1" || EqI(trimmed, "true")) {
    out = 1;
    return true;
  }
  if (trimmed == "0" || EqI(trimmed, "false")) {
    out = 0;
    return true;
  }
  return false;
}

[[nodiscard]] bool ParseInt64Flexible(std::string_view raw,
                                      std::uint64_t& out) noexcept {
  std::string_view trimmed = text::Trim(raw);
  if (trimmed.empty()) {
    return false;
  }
  if (trimmed.front() == '-') {
    std::uint64_t mag = 0;
    if (!text::ParseUnsigned(trimmed.substr(1), mag) ||
        mag > (std::uint64_t{1} << 63)) {
      return false;
    }
    out = std::uint64_t{0} - mag;
    return true;
  }
  if (trimmed.front() == '+') {
    trimmed.remove_prefix(1);
  }
  return text::ParseUnsigned(trimmed, out);
}

[[nodiscard]] bool ParseTransformName(std::string_view name,
                                      std::uint32_t& out_type) noexcept {
  return ParseNumericalTransformOpName(name, out_type);
}

[[nodiscard]] bool BuildTransformList(
    const std::vector<model::NumericTransformSpec>& specs,
    ComparandArena& arena, EspNumericalTransformListRaw& out) {
  out = {};
  if (specs.empty()) {
    return true;
  }
  std::vector<EspNumericalTransformRaw> built;
  built.reserve(specs.size());
  for (const model::NumericTransformSpec& spec : specs) {
    if (spec.op < kEspTransformAdd || spec.op > kEspTransformBitwiseNot) {
      return false;
    }
    if ((spec.op == kEspTransformDivide || spec.op == kEspTransformModulo) &&
        spec.value == 0) {
      return false;
    }
    EspNumericalTransformRaw raw{};
    raw.type = spec.op;
    raw.value = (spec.op == kEspTransformBitwiseNot) ? 0u : spec.value;
    built.push_back(raw);
  }
  arena.transforms.push_back(std::move(built));
  out.transforms_count =
      static_cast<std::uint32_t>(arena.transforms.back().size());
  out.transforms = arena.transforms.back().data();
  return true;
}

[[nodiscard]] int HexDigitValue(char ch) noexcept {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return 10 + (ch - 'a');
  }
  if (ch >= 'A' && ch <= 'F') {
    return 10 + (ch - 'A');
  }
  return -1;
}

[[nodiscard]] bool LooksLikeCanonicalGuid(std::string_view text) noexcept {
  if (text.size() == 38 && text.front() == '{' && text.back() == '}') {
    text = text.substr(1, 36);
  }
  return text.size() == 36 && text[8] == '-' && text[13] == '-' &&
         text[18] == '-' && text[23] == '-';
}

[[nodiscard]] bool ParseBinaryText(std::string_view raw, bool allow_ascii_raw,
                                   std::vector<std::uint8_t>& out) {
  out.clear();
  const std::string_view trimmed = text::Trim(raw);
  if (trimmed.empty()) {
    return false;
  }
  if (trimmed.size() > 6 && EqI(trimmed.substr(0, 6), "ascii:")) {
    const std::string_view ascii = trimmed.substr(6);
    if (ascii.empty()) {
      return false;
    }
    out.assign(reinterpret_cast<const std::uint8_t*>(ascii.data()),
               reinterpret_cast<const std::uint8_t*>(ascii.data()) +
                   ascii.size());
    return true;
  }
  if (trimmed.size() > 5 && EqI(trimmed.substr(0, 5), "guid:")) {
    std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
    if (!text::ParseGuid(trimmed.substr(5), guid_bytes)) {
      return false;
    }
    out.assign(guid_bytes.begin(), guid_bytes.end());
    return true;
  }
  std::string_view hex = trimmed;
  const bool explicit_hex =
      hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X');
  if (explicit_hex) {
    hex.remove_prefix(2);
  } else if (LooksLikeCanonicalGuid(trimmed)) {
    std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
    if (text::ParseGuid(trimmed, guid_bytes)) {
      out.assign(guid_bytes.begin(), guid_bytes.end());
      return true;
    }
  }
  std::string compact;
  compact.reserve(hex.size());
  bool all_hex = !hex.empty();
  for (const char ch : hex) {
    if (ch == '-' || ch == ' ' || ch == ':') {
      continue;
    }
    if (HexDigitValue(ch) < 0) {
      all_hex = false;
      break;
    }
    compact.push_back(ch);
  }
  if (all_hex && !compact.empty() && (compact.size() % 2u) == 0u &&
      (explicit_hex || !allow_ascii_raw)) {
    out.reserve(compact.size() / 2u);
    for (std::size_t i = 0; i < compact.size(); i += 2u) {
      const int hi = HexDigitValue(compact[i]);
      const int lo = HexDigitValue(compact[i + 1]);
      out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return !out.empty();
  }
  if (allow_ascii_raw) {
    out.assign(reinterpret_cast<const std::uint8_t*>(trimmed.data()),
               reinterpret_cast<const std::uint8_t*>(trimmed.data()) +
                   trimmed.size());
    return !out.empty();
  }
  return false;
}

[[nodiscard]] bool ParseLuidBytes(std::string_view raw,
                                  std::vector<std::uint8_t>& out) {
  const std::string_view trimmed = text::Trim(raw);
  if (trimmed.empty()) {
    return false;
  }
  LUID luid{};
  const std::wstring wide = text::ToUtf16(trimmed);
  if (!wide.empty() && LookupPrivilegeValueW(nullptr, wide.c_str(), &luid)) {
    out.resize(sizeof(LUID));
    std::memcpy(out.data(), &luid, sizeof(LUID));
    return true;
  }
  std::uint64_t packed = 0;
  if (text::ParseUnsigned(trimmed, packed)) {
    out.resize(sizeof(std::uint64_t));
    std::memcpy(out.data(), &packed, sizeof(std::uint64_t));
    return true;
  }
  return ParseBinaryText(trimmed, false, out) && out.size() == sizeof(LUID);
}

[[nodiscard]] bool ParseIpAddressText(std::string_view raw,
                                      EspNetworkIpAddressRaw& out) {
  out = {};
  const std::string_view trimmed = text::Trim(raw);
  if (trimmed.empty()) {
    return false;
  }
  const std::wstring wide = text::ToUtf16(trimmed);
  if (wide.empty()) {
    return false;
  }
  IN_ADDR v4{};
  USHORT port = 0;
  if (RtlIpv4StringToAddressExW(wide.c_str(), TRUE, &v4, &port) == 0 &&
      port == 0) {
    out.address_family = 1;
    out.address.v4 = v4.S_un.S_addr;
    return true;
  }
  IN6_ADDR v6{};
  ULONG scope = 0;
  port = 0;
  if (RtlIpv6StringToAddressExW(wide.c_str(), &v6, &scope, &port) == 0 &&
      scope == 0 && port == 0) {
    out.address_family = 2;
    std::memcpy(out.address.v6, v6.u.Byte, 16);
    return true;
  }
  return false;
}

[[nodiscard]] EspComparisonType InferUntypedFieldComparand(
    std::string_view field) noexcept {
  for (const EventSchemaEntry& ev : kEventSchemas) {
    for (const ValueSlotSpec& slot : ev.value_slots) {
      if (EqualsIdentifierNormalized(field, slot.name)) {
        return slot.comparison_type;
      }
    }
  }
  if (EqI(field, "path")) {
    return EspComparisonType::Path;
  }
  if (EqI(field, "string")) {
    return EspComparisonType::String;
  }
  if (EqI(field, "integer") || EqI(field, "numeric")) {
    return EspComparisonType::Integer;
  }
  if (EqI(field, "bool") || EqI(field, "boolean")) {
    return EspComparisonType::Bool;
  }
  if (EqI(field, "binary")) {
    return EspComparisonType::Binary;
  }
  if (EqI(field, "reg_data") || EqI(field, "reg-data")) {
    return EspComparisonType::RegData;
  }
  if (EqI(field, "ea_list") || EqI(field, "ea-list")) {
    return EspComparisonType::EaList;
  }
  if (EqI(field, "ecp_list") || EqI(field, "ecp-list")) {
    return EspComparisonType::EcpList;
  }
  if (EqI(field, "byte_range") || EqI(field, "byte-range")) {
    return EspComparisonType::ByteRange;
  }
  if (EqI(field, "sid")) {
    return EspComparisonType::Sid;
  }
  if (EqI(field, "ip") || EqI(field, "ip_address") ||
      EqI(field, "ip-address")) {
    return EspComparisonType::NetworkIpAddress;
  }
  if (EqI(field, "port") || EqI(field, "network_port") ||
      EqI(field, "network-port")) {
    return EspComparisonType::NetworkPort;
  }
  if (EqI(field, "memory_basic") || EqI(field, "memory-basic")) {
    return EspComparisonType::MemoryAddressBasic;
  }
  if (EqI(field, "security_descriptor") ||
      EqI(field, "security-descriptor")) {
    return EspComparisonType::SecurityDescriptor;
  }
  return EspComparisonType::None;
}

[[nodiscard]] bool EncodeBoolSub(const model::FilterNode& node,
                                 EspBoolComparisonRaw& out) noexcept {
  out = {};
  std::uint32_t op = 1;
  bool wrap = false;
  if (!node.opName.empty()) {
    if (!ResolveComparandOperator(EspComparisonType::Bool, node.opName, op,
                                  wrap)) {
      return false;
    }
  } else if (node.hasComparand) {
    if (node.comparand < 1 || node.comparand > 2) {
      return false;
    }
    op = static_cast<std::uint32_t>(node.comparand);
  }
  out.comparison_type = op;
  if (node.hasBindingKey) {
    out.source_type = kEspValueSourceBindingKey;
    out.raw_or_binding_key = node.bindingKey;
    return true;
  }
  std::uint64_t val = 0;
  if (!ParseBoolText(node.value, val)) {
    return false;
  }
  out.source_type = kEspValueSourceRaw;
  out.raw_or_binding_key = val;
  return true;
}

[[nodiscard]] bool EncodeIntegerSub(
    const model::FilterNode& node, ComparandArena& arena,
    const CollectionResolverFn& resolve_collection,
    EspIntegerComparisonRaw& out) {
  out = {};
  std::uint32_t op = 1;
  bool wrap = false;
  if (!node.opName.empty()) {
    if (!ResolveComparandOperator(EspComparisonType::Integer, node.opName, op,
                                  wrap)) {
      return false;
    }
  } else if (!node.collectionName.empty() && !node.hasComparand) {
    op = 11;
  } else if (node.hasComparand) {
    if (node.comparand < 1 || node.comparand > 11) {
      return false;
    }
    op = static_cast<std::uint32_t>(node.comparand);
  }
  if (!BuildTransformList(node.lhsTransforms, arena, out.lhs_transform_list)) {
    return false;
  }
  out.comparison_type = op;
  if (op == 11) {
    if (!resolve_collection) {
      return false;
    }
    void* col = nullptr;
    if (!resolve_collection(node, kCollectionTypeInteger, col) ||
        col == nullptr) {
      return false;
    }
    out.u.collection = col;
    return true;
  }
  if (!BuildTransformList(node.rhsTransforms, arena,
                          out.u.value.transform_list)) {
    return false;
  }
  if (node.hasBindingKey) {
    out.u.value.source_type = kEspValueSourceBindingKey;
    out.u.value.raw_or_binding_key = node.bindingKey;
    return true;
  }
  // wesp.sys evaluate_numeric_op (fid=2705) evaluates all ordered comparisons
  // (lt=3, le=4, gt=5, ge=6) as unsigned u64; reject negative literals on
  // ordered ops so `-1` does not silently wrap to UINT64_MAX.
  const std::string_view trimmed_val = text::Trim(node.value);
  if (op >= 3u && op <= 6u && !trimmed_val.empty() &&
      trimmed_val.front() == '-') {
    return false;
  }
  std::uint64_t parsed = 0;
  if (!ParseInt64Flexible(node.value, parsed)) {
    return false;
  }
  out.u.value.source_type = kEspValueSourceRaw;
  out.u.value.raw_or_binding_key = parsed;
  return true;
}

[[nodiscard]] bool EncodeStringSub(
    const model::FilterNode& node, bool is_registry_nt_path,
    ComparandArena& arena, const CollectionResolverFn& resolve_collection,
    EspStringComparisonRaw& out) {
  out = {};
  std::uint32_t op = 1;
  bool wrap_substring = false;
  if (!node.opName.empty()) {
    if (!ResolveComparandOperator(EspComparisonType::String, node.opName, op,
                                  wrap_substring)) {
      return false;
    }
  } else if (!node.collectionName.empty() && !node.hasComparand) {
    op = 4;
  } else if (node.hasComparand) {
    if (node.comparand < 1 || node.comparand > 4) {
      return false;
    }
    op = static_cast<std::uint32_t>(node.comparand);
  }
  out.comparison_type = op;
  if (op == 4) {
    if (!resolve_collection) {
      return false;
    }
    void* col = nullptr;
    if (!resolve_collection(node, kCollectionTypeString, col) ||
        col == nullptr) {
      return false;
    }
    out.u.collection = col;
    return true;
  }
  out.u.value.case_sensitive = node.caseSensitive.value_or(false) ? 1u : 0u;
  if (node.hasBindingKey) {
    out.u.value.source_type = kEspValueSourceBindingKey;
    out.u.value.u.binding_key = node.bindingKey;
    return true;
  }
  if (!node.hasValue && node.value.empty()) {
    return false;
  }
  std::wstring expanded = ExpandFilterValue(node.value, is_registry_nt_path);
  if (wrap_substring) {
    std::wstring wrapped = L"*";
    wrapped.append(EscapeWespPatternLiteral(expanded));
    wrapped.push_back(L'*');
    expanded = std::move(wrapped);
  }
  EspUnicodeStringRaw stored{};
  // espclient.dll StringComparison::try_from_raw (FID 126) requires a non-null
  // 2-byte-aligned wchar_t* even when Length == 0 ({0, L""}).
  if (!arena.TryStoreUnicodeString(std::move(expanded), /*non_null_empty=*/true,
                                   stored)) {
    return false;
  }
  out.u.value.source_type = kEspValueSourceRaw;
  out.u.value.u.raw = stored;
  return true;
}

[[nodiscard]] bool EncodeBinaryRawValue(
    std::uint32_t op, std::uint32_t lhs_offset, std::uint32_t lhs_length,
    std::uint32_t rhs_offset, std::uint32_t rhs_length, bool has_binding_key,
    std::uint64_t binding_key, std::string_view text_val, bool allow_ascii_raw,
    ComparandArena& arena, EspBinaryComparisonRaw& out) {
  out = {};
  if (op < 1 || op > 2) {
    return false;
  }
  out.comparison_type = op;
  out.lhs_offset = lhs_offset;
  out.lhs_length = lhs_length;
  out.u.value.offset = rhs_offset;
  out.u.value.length = rhs_length;
  if (has_binding_key) {
    out.u.value.source_type = kEspValueSourceBindingKey;
    out.u.value.u.binding_key = binding_key;
    return true;
  }
  std::vector<std::uint8_t> bytes;
  if (!ParseBinaryText(text_val, allow_ascii_raw, bytes) || bytes.empty() ||
      bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
    return false;
  }
  const auto data_size = static_cast<std::uint32_t>(bytes.size());
  const std::uint8_t* ptr = arena.StoreBytes(std::move(bytes));
  out.u.value.source_type = kEspValueSourceRaw;
  out.u.value.u.raw.byte_length = data_size;
  out.u.value.u.raw.buffer = ptr;
  return true;
}

[[nodiscard]] bool EncodeBinarySub(
    const model::FilterNode& node, bool allow_ascii_raw, ComparandArena& arena,
    const CollectionResolverFn& resolve_collection,
    EspBinaryComparisonRaw& out) {
  out = {};
  std::uint32_t op = 1;
  bool wrap = false;
  if (!node.opName.empty()) {
    if (!ResolveComparandOperator(EspComparisonType::Binary, node.opName, op,
                                  wrap)) {
      return false;
    }
  } else if (!node.collectionName.empty() && !node.hasComparand) {
    op = 3;
  } else if (node.hasComparand) {
    if (node.comparand < 1 || node.comparand > 3) {
      return false;
    }
    op = static_cast<std::uint32_t>(node.comparand);
  }
  if (op == 3) {
    if (!resolve_collection) {
      return false;
    }
    void* col = nullptr;
    if (!resolve_collection(node, kCollectionTypeBinary, col) ||
        col == nullptr) {
      return false;
    }
    out.comparison_type = 3;
    out.lhs_offset = node.lhsOffset;
    out.lhs_length = node.lhsLength;
    out.u.collection = col;
    return true;
  }
  return EncodeBinaryRawValue(op, node.lhsOffset, node.lhsLength,
                              node.rhsOffset, node.rhsLength,
                              node.hasBindingKey, node.bindingKey, node.value,
                              allow_ascii_raw, arena, out);
}

[[nodiscard]] bool EncodeSidString(std::uint32_t op, std::uint32_t format_hint,
                                   bool has_binding_key,
                                   std::uint64_t binding_key,
                                   std::string_view sid_text,
                                   ComparandArena& arena,
                                   EspSidComparisonRaw& out) {
  out = {};
  if (op < 1 || op > 2) {
    return false;
  }
  out.comparison_type = op;
  if (has_binding_key || format_hint == 1) {
    if (!has_binding_key) {
      return false;
    }
    out.format = 1;
    out.sid.binding_key = binding_key;
    return true;
  }
  const std::string_view trimmed = text::Trim(sid_text);
  if (trimmed.empty()) {
    return false;
  }
  const std::wstring wide = text::ToUtf16(trimmed);
  PSID raw_sid = nullptr;
  if (!ConvertStringSidToSidW(wide.c_str(), &raw_sid) || raw_sid == nullptr) {
    return false;
  }
  const DWORD sid_len = GetLengthSid(raw_sid);
  std::vector<std::uint8_t> sid_bytes(sid_len);
  std::memcpy(sid_bytes.data(), raw_sid, sid_len);
  LocalFree(raw_sid);

  const std::uint32_t fmt = (format_hint == 2) ? 2u : 3u;
  out.format = fmt;
  if (fmt == 2u) {
    out.sid.raw = arena.StoreBytes(std::move(sid_bytes));
  } else {
    out.sid.sddl = arena.StoreString(wide);
  }
  return true;
}

[[nodiscard]] bool ResolveListOuterOp(const model::FilterNode& node,
                                      std::uint32_t& out_list_op) noexcept {
  out_list_op = kEspListContains;
  if (node.listOp != 0) {
    if (node.listOp != kEspListContains &&
        node.listOp != kEspListDoesNotContain) {
      return false;
    }
    out_list_op = node.listOp;
    return true;
  }
  if (!node.opName.empty()) {
    bool wrap = false;
    return ResolveComparandOperator(EspComparisonType::EaList, node.opName,
                                    out_list_op, wrap);
  }
  if (node.hasComparand && node.comparandType != 0) {
    if (node.comparand < 1 || node.comparand > 2) {
      return false;
    }
    out_list_op = static_cast<std::uint32_t>(node.comparand);
  }
  return true;
}

[[nodiscard]] bool HasSubPredicateContent(
    std::string_view val, const model::SubPredicateOpts& opts) noexcept {
  return !text::Trim(val).empty() || !opts.collectionName.empty() ||
         opts.hasBindingKey;
}

[[nodiscard]] model::FilterNode MakeSubFilterNode(
    std::string_view val, const model::SubPredicateOpts& opts,
    const model::FilterNode* parent_for_offsets = nullptr) {
  model::FilterNode sub{};
  sub.kind = model::FilterKind::Leaf;
  sub.value = std::string(val);
  sub.hasValue = !val.empty();
  sub.opName = opts.opName;
  sub.collectionName = opts.collectionName;
  sub.caseSensitive = opts.caseSensitive;
  sub.hasBindingKey = opts.hasBindingKey;
  sub.bindingKey = opts.bindingKey;
  sub.lhsTransforms = opts.lhsTransforms;
  sub.rhsTransforms = opts.rhsTransforms;
  sub.lhsOffset = opts.lhsOffset;
  sub.lhsLength = opts.lhsLength;
  sub.rhsOffset = opts.rhsOffset;
  sub.rhsLength = opts.rhsLength;
  if (parent_for_offsets != nullptr) {
    if (sub.lhsOffset == 0) sub.lhsOffset = parent_for_offsets->lhsOffset;
    if (sub.lhsLength == 0) sub.lhsLength = parent_for_offsets->lhsLength;
    if (sub.rhsOffset == 0) sub.rhsOffset = parent_for_offsets->rhsOffset;
    if (sub.rhsLength == 0) sub.rhsLength = parent_for_offsets->rhsLength;
  }
  return sub;
}

[[nodiscard]] bool EncodeSubIntegerSlot(
    std::string_view spec_text, const model::SubPredicateOpts& opts,
    ComparandArena& arena, const CollectionResolverFn& resolve_collection,
    EspIntegerComparisonRaw& out) {
  out = {};
  const std::string_view trimmed = text::Trim(spec_text);
  if (trimmed.empty() && opts.collectionName.empty() && !opts.hasBindingKey) {
    return true;
  }
  std::string op_name = opts.opName;
  std::string_view val_part = trimmed;
  if (op_name.empty() && !trimmed.empty()) {
    if (const std::size_t colon = trimmed.find(':');
        colon != std::string_view::npos &&
        !(colon == 1 && trimmed[0] == '0')) {
      op_name = std::string(trimmed.substr(0, colon));
      val_part = trimmed.substr(colon + 1);
    }
  }
  model::FilterNode sub = MakeSubFilterNode(val_part, opts);
  sub.opName = std::move(op_name);
  return EncodeIntegerSub(sub, arena, resolve_collection, out);
}

[[nodiscard]] bool EncodeSubBinarySlot(
    std::string_view val, bool allow_ascii_raw,
    const model::SubPredicateOpts& opts, const model::FilterNode& parent,
    bool inherit_parent_offsets, ComparandArena& arena,
    const CollectionResolverFn& resolve_collection,
    EspBinaryComparisonRaw& out) {
  model::FilterNode sub = MakeSubFilterNode(
      val, opts, inherit_parent_offsets ? &parent : nullptr);
  return EncodeBinarySub(sub, allow_ascii_raw, arena, resolve_collection, out);
}

[[nodiscard]] bool EncodeSubSidSlot(std::string_view val,
                                    std::uint32_t format_hint,
                                    const model::SubPredicateOpts& opts,
                                    bool fallback_has_binding_key,
                                    std::uint64_t fallback_binding_key,
                                    ComparandArena& arena,
                                    EspSidComparisonRaw& out) {
  std::uint32_t op = 1;
  bool wrap = false;
  if (!opts.opName.empty()) {
    if (!ResolveComparandOperator(EspComparisonType::Sid, opts.opName, op,
                                  wrap)) {
      return false;
    }
  }
  const bool has_bk = opts.hasBindingKey || fallback_has_binding_key;
  const std::uint64_t bk =
      opts.hasBindingKey ? opts.bindingKey : fallback_binding_key;
  return EncodeSidString(op, format_hint, has_bk, bk, val, arena, out);
}

[[nodiscard]] bool IsIntegerOnlyOperator(std::string_view op_name) noexcept {
  if (op_name.empty()) {
    return false;
  }
  std::uint32_t op = 0;
  bool wrap = false;
  if (!ResolveComparandOperator(EspComparisonType::Integer, op_name, op,
                                wrap)) {
    return false;
  }
  return op >= 3u && op <= 10u;
}

// Infers (Integer=1, String=2, Binary=3) when contextOp / regDataType is
// omitted, inspecting named collections and type-specific modifiers before
// falling back to value/string inference (G-19).
[[nodiscard]] std::uint32_t InferPolymorphicDataKind(
    const model::FilterNode& node,
    const CollectionResolverFn& resolve_collection) {
  if (!node.collectionName.empty() && resolve_collection) {
    void* col = nullptr;
    if (resolve_collection(node, kCollectionTypeInteger, col) &&
        col != nullptr) {
      return 1u;
    }
    col = nullptr;
    if (resolve_collection(node, kCollectionTypeString, col) &&
        col != nullptr) {
      return 2u;
    }
    col = nullptr;
    if (resolve_collection(node, kCollectionTypeBinary, col) &&
        col != nullptr) {
      return 3u;
    }
  }
  if (!node.lhsTransforms.empty() || !node.rhsTransforms.empty() ||
      IsIntegerOnlyOperator(node.opName)) {
    return 1u;
  }
  if (node.lhsOffset != 0 || node.lhsLength != 0 || node.rhsOffset != 0 ||
      node.rhsLength != 0) {
    return 3u;
  }
  if (node.caseSensitive.has_value() || EqI(node.opName, "contains") ||
      EqI(node.opName, "match") || EqI(node.opName, "pattern_match") ||
      EqI(node.opName, "pattern-match")) {
    return 2u;
  }
  std::uint64_t dummy = 0;
  if (ParseInt64Flexible(node.value, dummy)) {
    return 1u;
  }
  return 2u;
}

}  // namespace

bool ParseComparandSignedInt64(std::string_view raw,
                               std::int64_t& out) noexcept {
  std::uint64_t bits = 0;
  if (!ParseInt64Flexible(raw, bits)) {
    return false;
  }
  out = static_cast<std::int64_t>(bits);
  return true;
}

bool ParseBinaryFilterBytes(std::string_view raw, bool allow_ascii_raw,
                            std::vector<std::uint8_t>& out) {
  return ParseBinaryText(raw, allow_ascii_raw, out);
}

std::wstring EscapeWespPatternLiteral(std::wstring_view literal) {
  std::wstring escaped;
  escaped.reserve(literal.size() + 4);
  for (const wchar_t ch : literal) {
    if (ch == L'|' || ch == L'*' || ch == L'?') {
      escaped.push_back(L'|');
    }
    escaped.push_back(ch);
  }
  return escaped;
}

bool ResolveComparandOperator(EspComparisonType comparand_type,
                              std::string_view op_name,
                              std::uint32_t& out_operator,
                              bool& out_wrap_substring) noexcept {
  out_wrap_substring = false;
  const std::string_view op = text::Trim(op_name);
  if (op.empty()) {
    return false;
  }
  switch (comparand_type) {
    case EspComparisonType::None:
      return false;
    case EspComparisonType::ContextKey:
      if (EqI(op, "exists") || EqI(op, "key_exists") || EqI(op, "key-exists")) {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "not_found") || EqI(op, "not-found") ||
          EqI(op, "key_not_found") || EqI(op, "missing")) {
        out_operator = 2;
        return true;
      }
      return false;
    case EspComparisonType::Bool:
    case EspComparisonType::Sid:
      if (EqI(op, "eq") || EqI(op, "equals") || op == "==") {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "ne") || EqI(op, "not_equals") || EqI(op, "not-equals") ||
          op == "!=") {
        out_operator = 2;
        return true;
      }
      return false;
    case EspComparisonType::Integer:
      if (EqI(op, "eq") || EqI(op, "equals") || op == "==") {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "ne") || EqI(op, "not_equals") || EqI(op, "not-equals") ||
          op == "!=") {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "lt") || EqI(op, "less_than") || op == "<") {
        out_operator = 3;
        return true;
      }
      if (EqI(op, "le") || EqI(op, "lte") || EqI(op, "less_than_or_equals") ||
          op == "<=") {
        out_operator = 4;
        return true;
      }
      if (EqI(op, "gt") || EqI(op, "greater_than") || op == ">") {
        out_operator = 5;
        return true;
      }
      if (EqI(op, "ge") || EqI(op, "gte") ||
          EqI(op, "greater_than_or_equals") || op == ">=") {
        out_operator = 6;
        return true;
      }
      if (EqI(op, "all_bits_set") || EqI(op, "has_all_bits") ||
          EqI(op, "are_all_flags_set")) {
        out_operator = 7;
        return true;
      }
      if (EqI(op, "no_bits_set") || EqI(op, "lacks_any_bit") ||
          EqI(op, "are_all_flags_clear")) {
        out_operator = 8;
        return true;
      }
      if (EqI(op, "any_bit_set") || EqI(op, "has_any_bit") ||
          EqI(op, "is_any_flag_set")) {
        out_operator = 9;
        return true;
      }
      if (EqI(op, "not_all_bits_set") || EqI(op, "lacks_all_bits") ||
          EqI(op, "is_any_flag_clear")) {
        out_operator = 10;
        return true;
      }
      if (EqI(op, "in_collection") || EqI(op, "is_in_collection") ||
          EqI(op, "in")) {
        out_operator = 11;
        return true;
      }
      return false;
    case EspComparisonType::String:
    case EspComparisonType::Path:
      if (EqI(op, "eq") || EqI(op, "equals") || op == "==") {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "ne") || EqI(op, "not_equals") || EqI(op, "not-equals") ||
          op == "!=") {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "match") || EqI(op, "pattern") || EqI(op, "pattern_match") ||
          EqI(op, "wildcard")) {
        out_operator = 3;
        return true;
      }
      if (EqI(op, "contains")) {
        out_operator = 3;
        out_wrap_substring = true;
        return true;
      }
      if (EqI(op, "in_collection") || EqI(op, "is_in_collection") ||
          EqI(op, "in")) {
        out_operator = 4;
        return true;
      }
      return false;
    case EspComparisonType::StringList:
    case EspComparisonType::EaList:
    case EspComparisonType::EcpList:
    case EspComparisonType::TokenGroups:
    case EspComparisonType::TokenPrivileges:
      if (EqI(op, "contains") || EqI(op, "any")) {
        out_operator = kEspListContains;
        return true;
      }
      if (EqI(op, "does_not_contain") || EqI(op, "does-not-contain") ||
          EqI(op, "not_contains") || EqI(op, "none")) {
        out_operator = kEspListDoesNotContain;
        return true;
      }
      return false;
    case EspComparisonType::Binary:
      if (EqI(op, "eq") || EqI(op, "equals") || op == "==") {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "ne") || EqI(op, "not_equals") || EqI(op, "not-equals") ||
          op == "!=") {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "in_collection") || EqI(op, "is_in_collection") ||
          EqI(op, "in")) {
        out_operator = 3;
        return true;
      }
      return false;
    case EspComparisonType::ByteRange:
      if (EqI(op, "subset") || EqI(op, "contained_in") ||
          EqI(op, "contained-in")) {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "intersecting") || EqI(op, "overlaps") ||
          EqI(op, "intersects")) {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "disjoint")) {
        out_operator = 3;
        return true;
      }
      return false;
    case EspComparisonType::RegData:
    case EspComparisonType::MemoryAddressBasic:
    case EspComparisonType::SecurityDescriptor:
      return false;
    case EspComparisonType::NetworkIpAddress:
      if (EqI(op, "includes") || EqI(op, "eq") || EqI(op, "equals")) {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "range") || EqI(op, "in_range") || EqI(op, "in-range") ||
          EqI(op, "subnet")) {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "in_collection") || EqI(op, "is_in_collection") ||
          EqI(op, "in")) {
        out_operator = 3;
        return true;
      }
      return false;
    case EspComparisonType::NetworkPort:
      if (EqI(op, "eq") || EqI(op, "equals") || op == "==") {
        out_operator = 1;
        return true;
      }
      if (EqI(op, "ne") || EqI(op, "not_equals") || EqI(op, "not-equals") ||
          op == "!=") {
        out_operator = 2;
        return true;
      }
      if (EqI(op, "range") || EqI(op, "in_range") || EqI(op, "in-range")) {
        out_operator = 3;
        return true;
      }
      if (EqI(op, "in_collection") || EqI(op, "is_in_collection") ||
          EqI(op, "in")) {
        out_operator = 4;
        return true;
      }
      return false;
  }
  return false;
}

bool ParseNumericalTransformOpName(std::string_view name,
                                   std::uint32_t& out_type) noexcept {
  const std::string_view t = text::Trim(name);
  std::uint64_t numeric = 0;
  if (text::ParseUnsigned(t, numeric)) {
    if (numeric >= kEspTransformAdd && numeric <= kEspTransformBitwiseNot) {
      out_type = static_cast<std::uint32_t>(numeric);
      return true;
    }
    return false;
  }
  if (EqI(t, "add") || t == "+") {
    out_type = kEspTransformAdd;
    return true;
  }
  if (EqI(t, "sub") || EqI(t, "subtract") || t == "-") {
    out_type = kEspTransformSubtract;
    return true;
  }
  if (EqI(t, "mul") || EqI(t, "multiply") || t == "*") {
    out_type = kEspTransformMultiply;
    return true;
  }
  if (EqI(t, "div") || EqI(t, "divide") || t == "/") {
    out_type = kEspTransformDivide;
    return true;
  }
  if (EqI(t, "mod") || EqI(t, "modulo") || t == "%") {
    out_type = kEspTransformModulo;
    return true;
  }
  if (EqI(t, "bitand") || EqI(t, "bitwise_and") || EqI(t, "bitwise-and") ||
      EqI(t, "and") || t == "&") {
    out_type = kEspTransformBitwiseAnd;
    return true;
  }
  if (EqI(t, "bitor") || EqI(t, "bitwise_or") || EqI(t, "bitwise-or") ||
      EqI(t, "or") || t == "|") {
    out_type = kEspTransformBitwiseOr;
    return true;
  }
  if (EqI(t, "bitxor") || EqI(t, "bitwise_xor") || EqI(t, "bitwise-xor") ||
      EqI(t, "xor") || t == "^") {
    out_type = kEspTransformBitwiseXor;
    return true;
  }
  if (EqI(t, "bitnot") || EqI(t, "bitwise_not") || EqI(t, "bitwise-not") ||
      EqI(t, "not") || t == "~") {
    out_type = kEspTransformBitwiseNot;
    return true;
  }
  return false;
}

bool ParseNumericalTransformSpecs(
    std::string_view spec_csv,
    std::vector<model::NumericTransformSpec>& out) noexcept {
  out.clear();
  if (text::Trim(spec_csv).empty()) {
    return true;
  }
  for (const std::string& token : text::Split(spec_csv, ',')) {
    const std::string_view item = text::Trim(token);
    if (item.empty()) {
      return false;
    }
    model::NumericTransformSpec spec{};
    const std::size_t colon = item.find(':');
    const std::string_view op_part =
        (colon == std::string_view::npos) ? item : item.substr(0, colon);
    if (!ParseTransformName(op_part, spec.op)) {
      return false;
    }
    if (spec.op == kEspTransformBitwiseNot) {
      if (colon != std::string_view::npos) {
        if (!ParseInt64Flexible(item.substr(colon + 1), spec.value)) {
          return false;
        }
      }
      spec.value = 0;
    } else {
      if (colon == std::string_view::npos) {
        return false;
      }
      const std::string_view val_part = text::Trim(item.substr(colon + 1));
      if ((spec.op == kEspTransformDivide || spec.op == kEspTransformModulo) &&
          !val_part.empty() && val_part.front() == '-') {
        return false;
      }
      if (!ParseInt64Flexible(val_part, spec.value)) {
        return false;
      }
      if ((spec.op == kEspTransformDivide || spec.op == kEspTransformModulo) &&
          spec.value == 0) {
        return false;
      }
    }
    out.push_back(spec);
  }
  return true;
}

EspResult EncodeFilterComparand(
    const model::FilterNode& node, ComparandArena& arena, EncodedComparand& out,
    const CollectionResolverFn& resolve_collection) {
  out = {};
  if (node.kind != model::FilterKind::Leaf || node.type < 0 || node.type > 16) {
    return kInvalidArg;
  }
  if (node.hasComparand && node.comparand == 0 && node.comparandType == 0) {
    return kInvalidArg;
  }

  const std::uint32_t property = LeafPropertyId(node);
  EspComparisonType ctype = EspComparisonType::None;
  bool is_registry_nt_path = false;

  if (node.type == 0) {
    if (property != 0) {
      return kInvalidArg;
    }
    if (node.comparandType != 0) {
      if (node.comparandType >
          static_cast<std::uint32_t>(EspComparisonType::SecurityDescriptor)) {
        return kInvalidArg;
      }
      ctype = static_cast<EspComparisonType>(node.comparandType);
    } else if (!node.field.empty()) {
      ctype = InferUntypedFieldComparand(node.field);
    }
    if (ctype == EspComparisonType::ContextKey) {
      return kNotImplemented;
    }
    if (ctype == EspComparisonType::None) {
      return kInvalidArg;
    }
    is_registry_nt_path =
        EqualsIdentifierNormalized(node.field, "registry_path") ||
        EqualsIdentifierNormalized(node.field, "target_key");
  } else {
    if (property == 0) {
      return kInvalidArg;
    }
    if (node.comparandType ==
        static_cast<std::uint32_t>(EspComparisonType::Path)) {
      return kInvalidArg;
    }
    if (IsContextKeyPropertyId(property)) {
      if (node.comparandType != 0 &&
          node.comparandType !=
              static_cast<std::uint32_t>(EspComparisonType::ContextKey)) {
        return kInvalidArg;
      }
      ctype = EspComparisonType::ContextKey;
    } else {
      const PropertySchema* schema = FindPropertySchema(node.type, property);
      if (schema == nullptr) {
        return kInvalidArg;
      }
      if (!schema->filter_supported) {
        return kNotImplemented;
      }
      if (node.comparandType != 0 &&
          node.comparandType !=
              static_cast<std::uint32_t>(schema->comparand)) {
        return kInvalidArg;
      }
      ctype = schema->comparand;
      is_registry_nt_path =
          (node.type == kFilterCtorRegistryKey && property == 1);
    }
  }

  auto finish = [&](const auto& blob) -> EspResult {
    auto& stored = arena.EmplaceComparand(blob);
    out.comparison_type = ctype;
    out.payload = &stored;
    out.payload_size = sizeof(blob);
    return kOk;
  };

  switch (ctype) {
    case EspComparisonType::None:
      return kInvalidArg;

    case EspComparisonType::ContextKey: {
      EspContextKeyComparisonRaw raw{};
      std::uint32_t sub = node.contextOp;
      bool wrap = false;
      if (sub == 0 && ResolveComparandOperator(EspComparisonType::ContextKey,
                                               node.opName, sub, wrap)) {
        raw.comparison_type = sub;
        return finish(raw);
      }
      if (sub == 1 || sub == 2) {
        raw.comparison_type = sub;
        return finish(raw);
      }
      if (sub == 0) {
        if (node.opName.empty() && node.value.empty() && !node.hasBindingKey &&
            node.collectionName.empty()) {
          return kInvalidArg;
        }
        const std::uint32_t inferred =
            InferPolymorphicDataKind(node, resolve_collection);
        sub = inferred == 1u ? 3u : (inferred == 3u ? 5u : 4u);
      }
      raw.comparison_type = sub;
      if (sub == 3) {
        if (!EncodeIntegerSub(node, arena, resolve_collection,
                              raw.comparison.integer)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      if (sub == 4) {
        if (!EncodeStringSub(node, false, arena, resolve_collection,
                             raw.comparison.string)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      if (sub == 5) {
        if (!EncodeBinarySub(node, false, arena, resolve_collection,
                             raw.comparison.binary)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      return kInvalidArg;
    }

    case EspComparisonType::Bool: {
      EspBoolComparisonRaw raw{};
      if (!EncodeBoolSub(node, raw)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::Integer: {
      EspIntegerComparisonRaw raw{};
      if (!EncodeIntegerSub(node, arena, resolve_collection, raw)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::String: {
      EspStringComparisonRaw raw{};
      if (!EncodeStringSub(node, is_registry_nt_path, arena, resolve_collection,
                           raw)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::StringList: {
      EspStringListComparisonShape raw{};
      std::uint32_t outer_op = kEspListContains;
      model::FilterNode inner = node;
      if (node.listOp != 0) {
        if (node.listOp != kEspListContains &&
            node.listOp != kEspListDoesNotContain) {
          return kInvalidArg;
        }
        outer_op = node.listOp;
      } else if (!node.opName.empty()) {
        std::uint32_t list_candidate = 0;
        bool wrap = false;
        if (ResolveComparandOperator(EspComparisonType::StringList, node.opName,
                                     list_candidate, wrap)) {
          outer_op = list_candidate;
          inner.opName.clear();
          if (!inner.hasComparand && inner.collectionName.empty() &&
              !inner.hasBindingKey) {
            inner.hasComparand = true;
            inner.comparand =
                (inner.value.find('*') != std::string::npos ||
                 inner.value.find('?') != std::string::npos)
                    ? 3
                    : 1;
          }
        }
      }
      raw.comparison_type = outer_op;
      if (!EncodeStringSub(inner, false, arena, resolve_collection,
                           raw.string)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::Binary: {
      EspBinaryComparisonRaw raw{};
      if (!EncodeBinarySub(node, false, arena, resolve_collection, raw)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::EaList: {
      EspEaListComparisonRaw raw{};
      if (!ResolveListOuterOp(node, raw.comparison_type)) {
        return kInvalidArg;
      }
      const std::string_view ea_name =
          !node.eaName.empty() ? std::string_view(node.eaName)
                               : std::string_view(node.value);
      bool any = false;
      if (HasSubPredicateContent(ea_name, node.eaNameOpts)) {
        if (!EncodeSubBinarySlot(ea_name, true, node.eaNameOpts, node, false,
                                 arena, resolve_collection, raw.ea_name)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (HasSubPredicateContent(node.eaValue, node.eaValueOpts)) {
        if (!EncodeSubBinarySlot(node.eaValue, true, node.eaValueOpts, node,
                                 false, arena, resolve_collection,
                                 raw.ea_value)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::EcpList: {
      EspEcpListComparisonRaw raw{};
      if (!ResolveListOuterOp(node, raw.comparison_type)) {
        return kInvalidArg;
      }
      const std::string_view guid_str =
          !node.ecpGuid.empty() ? std::string_view(node.ecpGuid)
                                : std::string_view(node.value);
      bool any = false;
      if (HasSubPredicateContent(guid_str, node.ecpGuidOpts)) {
        if (!node.ecpGuidOpts.collectionName.empty() ||
            node.ecpGuidOpts.hasBindingKey) {
          if (!EncodeSubBinarySlot(guid_str, false, node.ecpGuidOpts, node,
                                   false, arena, resolve_collection, raw.ecp)) {
            return kInvalidArg;
          }
        } else {
          std::uint32_t ecp_op = 1;
          bool wrap = false;
          if (!node.ecpGuidOpts.opName.empty() &&
              !ResolveComparandOperator(EspComparisonType::Binary,
                                        node.ecpGuidOpts.opName, ecp_op,
                                        wrap)) {
            return kInvalidArg;
          }
          if (ecp_op == 3u) {
            if (!EncodeSubBinarySlot(guid_str, false, node.ecpGuidOpts, node,
                                     false, arena, resolve_collection,
                                     raw.ecp)) {
              return kInvalidArg;
            }
          } else {
            std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
            if (!text::ParseGuid(guid_str, guid_bytes)) {
              return kInvalidArg;
            }
            std::vector<std::uint8_t> vec(guid_bytes.begin(), guid_bytes.end());
            raw.ecp.comparison_type = ecp_op;
            raw.ecp.lhs_offset = node.ecpGuidOpts.lhsOffset;
            raw.ecp.lhs_length = node.ecpGuidOpts.lhsLength;
            raw.ecp.u.value.source_type = kEspValueSourceRaw;
            raw.ecp.u.value.offset = node.ecpGuidOpts.rhsOffset;
            raw.ecp.u.value.length = node.ecpGuidOpts.rhsLength;
            raw.ecp.u.value.u.raw.byte_length =
                static_cast<std::uint32_t>(vec.size());
            raw.ecp.u.value.u.raw.buffer = arena.StoreBytes(std::move(vec));
          }
        }
        any = true;
      }
      if (node.ecpIsFromUserMode.has_value() ||
          node.ecpUserModeOpts.hasBindingKey) {
        std::uint32_t um_op = 1;
        bool wrap = false;
        if (!node.ecpUserModeOpts.opName.empty() &&
            !ResolveComparandOperator(EspComparisonType::Bool,
                                      node.ecpUserModeOpts.opName, um_op,
                                      wrap)) {
          return kInvalidArg;
        }
        raw.is_from_user_mode.comparison_type = um_op;
        if (node.ecpUserModeOpts.hasBindingKey) {
          raw.is_from_user_mode.source_type = kEspValueSourceBindingKey;
          raw.is_from_user_mode.raw_or_binding_key =
              node.ecpUserModeOpts.bindingKey;
        } else {
          raw.is_from_user_mode.source_type = kEspValueSourceRaw;
          raw.is_from_user_mode.raw_or_binding_key =
              *node.ecpIsFromUserMode ? 1u : 0u;
        }
        any = true;
      }
      if (HasSubPredicateContent(node.ecpContents, node.ecpContentsOpts)) {
        if (!EncodeSubBinarySlot(node.ecpContents, false, node.ecpContentsOpts,
                                 node, /*inherit_parent_offsets=*/true, arena,
                                 resolve_collection, raw.contents)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::ByteRange: {
      EspByteRangeComparisonRaw raw{};
      std::uint32_t op = 2;  // default INTERSECTING when omitted
      bool wrap = false;
      if (!node.opName.empty()) {
        if (!ResolveComparandOperator(EspComparisonType::ByteRange, node.opName,
                                      op, wrap)) {
          return kInvalidArg;
        }
      } else if (node.hasComparand && node.comparandType == 0) {
        if (node.comparand < 1 || node.comparand > 3) {
          return kInvalidArg;
        }
        op = static_cast<std::uint32_t>(node.comparand);
      }
      std::uint64_t offset = node.rangeOffset;
      std::uint64_t length = node.rangeLength;
      if (!node.hasByteRange && !node.value.empty()) {
        const std::size_t sep = node.value.find_first_of(":+");
        if (sep == std::string::npos ||
            !text::ParseUnsigned(node.value.substr(0, sep), offset) ||
            !text::ParseUnsigned(node.value.substr(sep + 1), length)) {
          return kInvalidArg;
        }
      }
      if (length == 0 ||
          offset > std::numeric_limits<std::uint64_t>::max() - length) {
        return kInvalidArg;
      }
      raw.comparison_type = op;
      raw.offset = offset;
      raw.length = length;
      return finish(raw);
    }

    case EspComparisonType::RegData: {
      EspRegDataComparisonRaw raw{};
      std::uint32_t kind = node.regDataType;
      if (kind == 0) {
        kind = InferPolymorphicDataKind(node, resolve_collection);
      }
      raw.comparison_type = kind;
      if (kind == 1) {
        if (!EncodeIntegerSub(node, arena, resolve_collection,
                              raw.comparison.integer)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      if (kind == 2) {
        if (!EncodeStringSub(node, false, arena, resolve_collection,
                             raw.comparison.string)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      if (kind == 3) {
        if (!EncodeBinarySub(node, false, arena, resolve_collection,
                             raw.comparison.binary)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      return kInvalidArg;
    }

    case EspComparisonType::Sid: {
      EspSidComparisonRaw raw{};
      std::uint32_t op = 1;
      bool wrap = false;
      if (!node.opName.empty()) {
        if (!ResolveComparandOperator(EspComparisonType::Sid, node.opName, op,
                                      wrap)) {
          return kInvalidArg;
        }
      } else if (node.hasComparand && node.comparandType == 0) {
        if (node.comparand < 1 || node.comparand > 2) {
          return kInvalidArg;
        }
        op = static_cast<std::uint32_t>(node.comparand);
      }
      if (!EncodeSidString(op, node.sidFormat, node.hasBindingKey,
                           node.bindingKey, node.value, arena, raw)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::TokenGroups: {
      EspTokenGroupsComparisonRaw raw{};
      if (!ResolveListOuterOp(node, raw.comparison_type)) {
        return kInvalidArg;
      }
      bool any = false;
      if (!node.value.empty() || node.hasBindingKey ||
          node.tokenSidOrLuidOpts.hasBindingKey) {
        if (!EncodeSubSidSlot(node.value, node.sidFormat,
                              node.tokenSidOrLuidOpts, node.hasBindingKey,
                              node.bindingKey, arena, raw.sid_comparison)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (HasSubPredicateContent(node.tokenAttributes, node.tokenAttrOpts)) {
        if (!EncodeSubIntegerSlot(node.tokenAttributes, node.tokenAttrOpts,
                                  arena, resolve_collection,
                                  raw.attributes_comparison)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::TokenPrivileges: {
      EspTokenPrivilegesComparisonRaw raw{};
      if (!ResolveListOuterOp(node, raw.comparison_type)) {
        return kInvalidArg;
      }
      bool any = false;
      if (HasSubPredicateContent(node.value, node.tokenSidOrLuidOpts)) {
        if (!node.tokenSidOrLuidOpts.collectionName.empty() ||
            node.tokenSidOrLuidOpts.hasBindingKey) {
          if (!EncodeSubBinarySlot(node.value, false, node.tokenSidOrLuidOpts,
                                   node, false, arena, resolve_collection,
                                   raw.luid_comparison)) {
            return kInvalidArg;
          }
        } else {
          std::uint32_t luid_op = 1;
          bool wrap = false;
          if (!node.tokenSidOrLuidOpts.opName.empty() &&
              !ResolveComparandOperator(EspComparisonType::Binary,
                                        node.tokenSidOrLuidOpts.opName, luid_op,
                                        wrap)) {
            return kInvalidArg;
          }
          if (luid_op == 3u) {
            if (!EncodeSubBinarySlot(node.value, false, node.tokenSidOrLuidOpts,
                                     node, false, arena, resolve_collection,
                                     raw.luid_comparison)) {
              return kInvalidArg;
            }
          } else {
            std::vector<std::uint8_t> luid_bytes;
            if (!ParseLuidBytes(node.value, luid_bytes)) {
              return kInvalidArg;
            }
            raw.luid_comparison.comparison_type = luid_op;
            raw.luid_comparison.lhs_offset = node.tokenSidOrLuidOpts.lhsOffset;
            raw.luid_comparison.lhs_length = node.tokenSidOrLuidOpts.lhsLength;
            raw.luid_comparison.u.value.source_type = kEspValueSourceRaw;
            raw.luid_comparison.u.value.offset =
                node.tokenSidOrLuidOpts.rhsOffset;
            raw.luid_comparison.u.value.length =
                node.tokenSidOrLuidOpts.rhsLength;
            raw.luid_comparison.u.value.u.raw.byte_length =
                static_cast<std::uint32_t>(luid_bytes.size());
            raw.luid_comparison.u.value.u.raw.buffer =
                arena.StoreBytes(std::move(luid_bytes));
          }
        }
        any = true;
      }
      if (HasSubPredicateContent(node.tokenAttributes, node.tokenAttrOpts)) {
        if (!EncodeSubIntegerSlot(node.tokenAttributes, node.tokenAttrOpts,
                                  arena, resolve_collection,
                                  raw.attributes_comparison)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::Path: {
      EspPathComparisonRaw raw{};
      std::uint32_t fmt = node.pathFormat;
      if (fmt == 0) {
        if (LooksLikeNtPathPrefix(node.value) ||
            LooksLikeRegPathPrefix(node.value) ||
            LooksLikeNtDevicePath(node.value) ||
            LooksLikeRegistryHivePrefix(node.value)) {
          fmt = 2;
        } else {
          fmt = 1;
        }
      }
      if (fmt != 1 && fmt != 2) {
        return kInvalidArg;
      }
      raw.format = fmt;
      if (!EncodeStringSub(node, is_registry_nt_path, arena, resolve_collection,
                           raw.comparison)) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::NetworkIpAddress: {
      EspNetworkIpAddressComparisonRaw raw{};
      std::uint32_t op = 1;
      bool wrap = false;
      if (!node.opName.empty()) {
        if (!ResolveComparandOperator(EspComparisonType::NetworkIpAddress,
                                      node.opName, op, wrap)) {
          return kInvalidArg;
        }
      } else if (!node.collectionName.empty()) {
        op = 3;
      } else if (!node.ipEnd.empty() || node.hasPrefixLength ||
                 node.value.find('/') != std::string::npos ||
                 node.value.find('-') != std::string::npos) {
        op = 2;
      }
      raw.comparison_type = op;
      if (op == 3) {
        if (!resolve_collection) {
          return kInvalidArg;
        }
        void* col = nullptr;
        if (!resolve_collection(node, kCollectionTypeBinary, col) ||
            col == nullptr) {
          return kInvalidArg;
        }
        raw.u.collection = col;
        return finish(raw);
      }
      if (op == 1) {
        if (!ParseIpAddressText(node.value, raw.u.includes)) {
          return kInvalidArg;
        }
        return finish(raw);
      }
      if (op == 2) {
        if (node.hasPrefixLength ||
            node.value.find('/') != std::string::npos) {
          std::string_view addr_part = node.value;
          std::uint64_t prefix = node.prefixLength;
          if (const std::size_t slash = addr_part.find('/');
              slash != std::string_view::npos) {
            if (!text::ParseUnsigned(addr_part.substr(slash + 1), prefix)) {
              return kInvalidArg;
            }
            addr_part = addr_part.substr(0, slash);
          }
          EspNetworkIpAddressRaw addr{};
          if (!ParseIpAddressText(addr_part, addr)) {
            return kInvalidArg;
          }
          const std::uint64_t max_prefix =
              (addr.address_family == 1) ? 32u : 128u;
          if (prefix > max_prefix) {
            return kInvalidArg;
          }
          raw.u.range.range_type = 2;
          raw.u.range.range.subnet.address = addr;
          raw.u.range.range.subnet.prefix_length =
              static_cast<std::uint8_t>(prefix);
          return finish(raw);
        }
        std::string_view start_part = node.value;
        std::string_view end_part = node.ipEnd;
        if (end_part.empty()) {
          const std::size_t dash = start_part.find('-');
          if (dash == std::string_view::npos) {
            return kInvalidArg;
          }
          end_part = start_part.substr(dash + 1);
          start_part = start_part.substr(0, dash);
        }
        EspNetworkIpAddressRaw start_ip{};
        EspNetworkIpAddressRaw end_ip{};
        if (!ParseIpAddressText(start_part, start_ip) ||
            !ParseIpAddressText(end_part, end_ip) ||
            start_ip.address_family != end_ip.address_family) {
          return kInvalidArg;
        }
        if (start_ip.address_family == 1) {
          if (_byteswap_ulong(start_ip.address.v4) >
              _byteswap_ulong(end_ip.address.v4)) {
            return kInvalidArg;
          }
        } else if (std::memcmp(start_ip.address.v6, end_ip.address.v6, 16) > 0) {
          return kInvalidArg;
        }
        raw.u.range.range_type = 1;
        raw.u.range.range.span.start_address = start_ip;
        raw.u.range.range.span.end_address = end_ip;
        return finish(raw);
      }
      return kInvalidArg;
    }

    case EspComparisonType::NetworkPort: {
      EspNetworkPortComparisonRaw raw{};
      std::uint32_t op = 1;
      bool wrap = false;
      if (!node.opName.empty()) {
        if (!ResolveComparandOperator(EspComparisonType::NetworkPort,
                                      node.opName, op, wrap)) {
          return kInvalidArg;
        }
      } else if (!node.collectionName.empty()) {
        op = 4;
      } else if (node.hasPortRange ||
                 node.value.find('-') != std::string::npos) {
        op = 3;
      } else if (node.hasComparand && node.comparandType == 0) {
        if (node.comparand < 1 || node.comparand > 4) {
          return kInvalidArg;
        }
        op = static_cast<std::uint32_t>(node.comparand);
      }
      raw.comparison_type = op;
      if (op == 4) {
        if (!resolve_collection) {
          return kInvalidArg;
        }
        void* col = nullptr;
        if (!resolve_collection(node, kCollectionTypeInteger, col) ||
            col == nullptr) {
          return kInvalidArg;
        }
        raw.u.collection = col;
        return finish(raw);
      }
      if (op == 3) {
        std::uint64_t start_p = node.portStart;
        std::uint64_t end_p = node.portEnd;
        if (!node.hasPortRange) {
          const std::size_t dash = node.value.find('-');
          if (dash == std::string::npos ||
              !text::ParseUnsigned(node.value.substr(0, dash), start_p) ||
              !text::ParseUnsigned(node.value.substr(dash + 1), end_p)) {
            return kInvalidArg;
          }
        }
        if (start_p > 65535u || end_p > 65535u || start_p > end_p) {
          return kInvalidArg;
        }
        raw.u.range.start_port = static_cast<std::uint16_t>(start_p);
        raw.u.range.end_port = static_cast<std::uint16_t>(end_p);
        return finish(raw);
      }
      std::uint64_t port = 0;
      if (!text::ParseUnsigned(node.value, port) || port > 65535u) {
        return kInvalidArg;
      }
      raw.u.single.port = static_cast<std::uint16_t>(port);
      return finish(raw);
    }

    case EspComparisonType::MemoryAddressBasic: {
      EspMemoryAddressBasicComparisonRaw raw{};
      EspIntegerComparisonRaw* const slots[8] = {
          &raw.base_address,       &raw.allocation_base,
          &raw.allocation_protect, &raw.partition_id,
          &raw.region_size,        &raw.state,
          &raw.protect,            &raw.type,
      };
      bool any = false;
      for (std::size_t i = 0; i < 8; ++i) {
        if (HasSubPredicateContent(node.mbiFields[i], node.mbiFieldOpts[i])) {
          if (!EncodeSubIntegerSlot(node.mbiFields[i], node.mbiFieldOpts[i],
                                    arena, resolve_collection, *slots[i])) {
            return kInvalidArg;
          }
          any = true;
        }
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }

    case EspComparisonType::SecurityDescriptor: {
      EspSecurityDescriptorComparisonRaw raw{};
      bool any = false;
      if (!node.sdOwner.empty() || node.sdOwnerOpts.hasBindingKey) {
        if (!EncodeSubSidSlot(node.sdOwner, node.sidFormat, node.sdOwnerOpts,
                              false, 0, arena, raw.owner)) {
          return kInvalidArg;
        }
        any = true;
      }
      if (!node.sdGroup.empty() || node.sdGroupOpts.hasBindingKey) {
        if (!EncodeSubSidSlot(node.sdGroup, node.sidFormat, node.sdGroupOpts,
                              false, 0, arena, raw.primary_group)) {
          return kInvalidArg;
        }
        any = true;
      }
      const std::string_view sd_raw =
          !node.sdRaw.empty() ? std::string_view(node.sdRaw)
                              : std::string_view(node.value);
      if (HasSubPredicateContent(sd_raw, node.sdRawOpts)) {
        if (!node.sdRawOpts.collectionName.empty() ||
            node.sdRawOpts.hasBindingKey) {
          if (!EncodeSubBinarySlot(sd_raw, false, node.sdRawOpts, node,
                                   /*inherit_parent_offsets=*/true, arena,
                                   resolve_collection, raw.raw)) {
            return kInvalidArg;
          }
        } else {
          std::uint32_t sd_op = 1;
          bool wrap = false;
          if (!node.sdRawOpts.opName.empty() &&
              !ResolveComparandOperator(EspComparisonType::Binary,
                                        node.sdRawOpts.opName, sd_op, wrap)) {
            return kInvalidArg;
          }
          if (sd_op == 3u) {
            if (!EncodeSubBinarySlot(sd_raw, false, node.sdRawOpts, node, true,
                                     arena, resolve_collection, raw.raw)) {
              return kInvalidArg;
            }
          } else {
            std::vector<std::uint8_t> sd_bytes;
            if (!ParseBinaryText(sd_raw, false, sd_bytes)) {
              const std::wstring sddl = text::ToUtf16(sd_raw);
              PSECURITY_DESCRIPTOR psd = nullptr;
              ULONG psd_len = 0;
              if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                      sddl.c_str(), SDDL_REVISION_1, &psd, &psd_len) ||
                  psd == nullptr || psd_len == 0) {
                return kInvalidArg;
              }
              sd_bytes.resize(psd_len);
              std::memcpy(sd_bytes.data(), psd, psd_len);
              LocalFree(psd);
            }
            raw.raw.comparison_type = sd_op;
            raw.raw.lhs_offset = node.sdRawOpts.lhsOffset != 0
                                     ? node.sdRawOpts.lhsOffset
                                     : node.lhsOffset;
            raw.raw.lhs_length = node.sdRawOpts.lhsLength != 0
                                     ? node.sdRawOpts.lhsLength
                                     : node.lhsLength;
            raw.raw.u.value.source_type = kEspValueSourceRaw;
            raw.raw.u.value.offset = node.sdRawOpts.rhsOffset != 0
                                         ? node.sdRawOpts.rhsOffset
                                         : node.rhsOffset;
            raw.raw.u.value.length = node.sdRawOpts.rhsLength != 0
                                         ? node.sdRawOpts.rhsLength
                                         : node.rhsLength;
            raw.raw.u.value.u.raw.byte_length =
                static_cast<std::uint32_t>(sd_bytes.size());
            raw.raw.u.value.u.raw.buffer =
                arena.StoreBytes(std::move(sd_bytes));
          }
        }
        any = true;
      }
      if (!any) {
        return kInvalidArg;
      }
      return finish(raw);
    }
  }
  return kInvalidArg;
}

}  // namespace esptool::esp
