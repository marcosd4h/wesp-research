#include <Windows.h>
#include <winternl.h>
#include <in6addr.h>
#include <inaddr.h>
#include <ip2string.h>

#include <bit>
#include <cstring>
#include <utility>
#include <vector>

#include "esp/EspCatalog.h"
#include "esp/EspComparandEncode.h"
#include "esp/EspNtPath.h"
#include "esp/EspRuleAbi.h"
#include "esp/EspRulePlan.h"
#include "esp/EspSession.h"
#include "esp/EspStatus.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

class UniqueFilterHandle {
 public:
  UniqueFilterHandle() = default;
  UniqueFilterHandle(Filter handle, CloseFilterFn closer) noexcept
      : handle_(handle), closer_(closer) {}
  ~UniqueFilterHandle() { Reset(); }

  UniqueFilterHandle(const UniqueFilterHandle&) = delete;
  UniqueFilterHandle& operator=(const UniqueFilterHandle&) = delete;

  UniqueFilterHandle(UniqueFilterHandle&& other) noexcept
      : handle_(other.Release()), closer_(other.closer_) {}
  UniqueFilterHandle& operator=(UniqueFilterHandle&& other) noexcept {
    if (this != &other) {
      Reset();
      closer_ = other.closer_;
      handle_ = other.Release();
    }
    return *this;
  }

  void Reset(Filter next = {}) noexcept {
    if (handle_ && closer_ != nullptr) {
      closer_(AsSharedWrapper(handle_));
    }
    handle_ = next;
  }

  [[nodiscard]] Filter Get() const noexcept { return handle_; }
  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(handle_);
  }
  [[nodiscard]] Filter Release() noexcept {
    Filter out = handle_;
    handle_.reset();
    return out;
  }

 private:
  Filter handle_{};
  CloseFilterFn closer_ = nullptr;
};

[[nodiscard]] std::uint32_t LeafProperty(
    const model::FilterNode& node) noexcept {
  return node.propertyId != 0 ? node.propertyId : node.operand;
}

[[nodiscard]] const char* BinaryFilterExport(model::FilterKind kind) noexcept {
  if (kind == model::FilterKind::And) {
    return "EspCreateAndFilter";
  }
  if (kind == model::FilterKind::Or) {
    return "EspCreateOrFilter";
  }
  return "EspCreateXorFilter";
}

[[nodiscard]] bool TryEncodeIpBytes(std::string_view text_val,
                                    std::vector<std::uint8_t>& out) {
  const std::wstring wide = text::ToUtf16(text::Trim(text_val));
  if (wide.empty()) {
    return false;
  }
  IN_ADDR v4{};
  USHORT port = 0;
  if (RtlIpv4StringToAddressExW(wide.c_str(), TRUE, &v4, &port) == 0 &&
      port == 0) {
    out.resize(sizeof(IN_ADDR));
    std::memcpy(out.data(), &v4, sizeof(IN_ADDR));
    return true;
  }
  IN6_ADDR v6{};
  ULONG scope = 0;
  port = 0;
  if (RtlIpv6StringToAddressExW(wide.c_str(), &v6, &scope, &port) == 0 &&
      scope == 0 && port == 0) {
    out.resize(sizeof(IN6_ADDR));
    std::memcpy(out.data(), &v6, sizeof(IN6_ADDR));
    return true;
  }
  return false;
}

}  // namespace

bool EspSession::ResolveFilterCollection(
    const model::FilterNode& node, std::uint32_t expected_collection_type,
    void*& out_collection_abi) {
  out_collection_abi = nullptr;
  Collection collection;
  // Offline plans encode the same comparison payload without opening a
  // collection. Its existence and actual type still require a live session.
  if (planning_document_ != nullptr && !node.collectionName.empty()) {
    for (const auto& item : planning_document_->collections) {
      if (item.name == node.collectionName) {
        if (!item.open && item.type != expected_collection_type) return false;
        out_collection_abi = this;
        return true;
      }
    }
    std::array<std::uint8_t, text::kGuidOctets> bytes{};
    if (!text::ParseGuid(node.collectionName, bytes) ||
        IsNull(std::bit_cast<Guid>(bytes))) return false;
    out_collection_abi = this;
    return true;
  }
  if (!node.collectionName.empty()) {
    collection = FindNamedCollection(node.collectionName);
    if (collection) {
      for (const auto& [name, recorded_type] : named_collection_types_) {
        if (name == node.collectionName &&
            recorded_type != expected_collection_type) {
          return false;
        }
      }
    } else {
      std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
      if (!text::ParseGuid(node.collectionName, guid_bytes)) {
        return false;
      }
      const Guid id = std::bit_cast<Guid>(guid_bytes);
      if (!OpenNamedCollection(id, collection) || !collection) {
        return false;
      }
    }
    if (const auto type_fn =
            RequireTyped<GetCollectionTypeFn>("EspGetCollectionType")) {
      int actual_type = 0;
      const EspResult res = type_fn(AsSharedWrapper(collection), &actual_type);
      if (Failed(res) ||
          static_cast<std::uint32_t>(actual_type) != expected_collection_type) {
        return false;
      }
    }
    out_collection_abi = collection.abi();
    return out_collection_abi != nullptr;
  }

  if (node.value.empty()) {
    return false;
  }
  // Validate inline entries with the live converter. Only handle creation
  // depends on the session after the value has been encoded.
  auto use_preview_handle = [&]() {
    if (planning_document_ == nullptr) return false;
    out_collection_abi = this;
    return true;
  };
  if (expected_collection_type == kCollectionTypeString) {
    const bool is_reg =
        (node.type == kFilterCtorRegistryKey && LeafProperty(node) == 1) ||
        (node.type == 0 &&
         (EqualsIdentifierNormalized(node.field, "registry_path") ||
          EqualsIdentifierNormalized(node.field, "target_key")));
    const std::uint32_t sflags =
        kCollectionStringFlagSupportPatternMatch |
        (node.caseSensitive.value_or(false) ? kCollectionStringFlagCaseSensitive
                                            : 0u);
    const auto value = ExpandFilterValue(node.value, is_reg);
    if (value.empty() || value.size() > kMaxUtf16Bytes / sizeof(wchar_t)) return false;
    if (use_preview_handle()) return true;
    if (!CreateStringCollection(value, collection, sflags) || !collection) {
      return false;
    }
    out_collection_abi = collection.abi();
    return out_collection_abi != nullptr;
  }
  if (expected_collection_type == kCollectionTypeInteger) {
    std::int64_t parsed = 0;
    if (!ParseComparandSignedInt64(text::Trim(node.value), parsed)) return false;
    if (use_preview_handle()) return true;
    if (!CreateIntegerCollection(parsed, collection) || !collection) {
      return false;
    }
    out_collection_abi = collection.abi();
    return out_collection_abi != nullptr;
  }
  if (expected_collection_type == kCollectionTypeBinary) {
    std::vector<std::uint8_t> bytes;
    const bool is_ip =
        node.comparandType ==
            static_cast<std::uint32_t>(EspComparisonType::NetworkIpAddress) ||
        EqualsIdentifierNormalized(node.field, "RemoteClient.IpAddress") ||
        EqualsIdentifierNormalized(node.field, "IpAddress");
    const bool decoded =
        is_ip ? TryEncodeIpBytes(node.value, bytes)
              : (ParseBinaryFilterBytes(node.value, false, bytes) ||
                 TryEncodeIpBytes(node.value, bytes));
    if (!decoded || bytes.empty()) return false;
    if (use_preview_handle()) return true;
    if (!CreateBinaryCollection(bytes, collection) || !collection) {
      return false;
    }
    out_collection_abi = collection.abi();
    return out_collection_abi != nullptr;
  }
  return false;
}

EspResult EspSession::CreateLeafFilter(const model::FilterNode& node,
                                       Filter& out_filter) {
  out_filter.reset();
  if (node.type < 0) {
    return kInvalidArg;
  }
  const char* export_name =
      FilterCreateExportForSelector(static_cast<std::size_t>(node.type));
  if (export_name == nullptr || export_name[0] == '\0') {
    return kInvalidArg;
  }

  // Validate export availability before encoding so unloaded catalogs fail
  // closed predictably while still returning kNotImplemented for unsupported
  // schema pairs (Token:1 and FFI 3 Comparand 1) first.
  const std::uint32_t property = LeafProperty(node);
  if (node.type > 0 && property != 0 && !IsContextKeyPropertyId(property)) {
    if (const PropertySchema* schema = FindPropertySchema(node.type, property);
        schema != nullptr && !schema->filter_supported) {
      return kNotImplemented;
    }
  }
  if (node.type == 0 &&
      (node.comparandType ==
           static_cast<std::uint32_t>(EspComparisonType::ContextKey) ||
       (node.comparandType == 0u &&
        node.comparand ==
            static_cast<std::int32_t>(EspComparisonType::ContextKey)))) {
    return kNotImplemented;
  }

  EncodedComparand encoded{};
  const EspResult enc_res = EncodeFilterComparand(
      node, comparand_arena_, encoded,
      [this](const model::FilterNode& n, std::uint32_t expected_type,
             void*& out_col) {
        return ResolveFilterCollection(n, expected_type, out_col);
      });
  if (Failed(enc_res)) {
    return enc_res;
  }

  const int cmp_discriminant = static_cast<int>(encoded.comparison_type);
  if (node.type == 0) {
    const auto fn = RequireTyped<CreateFilterFn>(export_name);
    if (fn == nullptr) {
      return kInvalidArg;
    }
    void* raw = nullptr;
    const EspResult result = fn(cmp_discriminant, encoded.payload, &raw);
    if (Succeeded(result) && raw != nullptr) {
      out_filter = Filter{raw};
    }
    return result;
  }

  const auto fn = RequireTyped<CreateTypedFilterFn>(export_name);
  if (fn == nullptr) {
    return kInvalidArg;
  }
  void* raw = nullptr;
  const EspResult result =
      fn(static_cast<int>(property), cmp_discriminant, encoded.payload, &raw);
  if (Succeeded(result) && raw != nullptr) {
    out_filter = Filter{raw};
  }
  return result;
}

EspResult EspSession::CreateBinaryFilter(model::FilterKind kind, Filter left,
                                         Filter right, Filter& out_filter) {
  out_filter.reset();
  const auto fn = RequireTyped<CreateBinaryFilterFn>(BinaryFilterExport(kind));
  if (fn == nullptr || !left || !right) {
    return kInvalidArg;
  }
  void* raw = nullptr;
  const EspResult result =
      fn(AsSharedWrapper(left), AsSharedWrapper(right), &raw);
  if (Succeeded(result) && raw != nullptr) {
    out_filter = Filter{raw};
  }
  return result;
}

EspResult EspSession::CreateNotFilter(Filter child, Filter& out_filter) {
  out_filter.reset();
  const auto fn = RequireTyped<CreateNotFilterFn>("EspCreateNotFilter");
  if (fn == nullptr || !child) {
    return kInvalidArg;
  }
  void* raw = nullptr;
  const EspResult result = fn(AsSharedWrapper(child), &raw);
  if (Succeeded(result) && raw != nullptr) {
    out_filter = Filter{raw};
  }
  return result;
}

EspResult EspSession::CreateFilterTree(const model::FilterNode& node,
                                       Filter& out_filter) {
  out_filter.reset();
  const auto close_fn = RequireTyped<CloseFilterFn>("EspCloseFilter");
  switch (node.kind) {
    case model::FilterKind::Leaf:
      return CreateLeafFilter(node, out_filter);

    case model::FilterKind::And:
    case model::FilterKind::Or:
    case model::FilterKind::Xor: {
      if (node.children.size() < 2) {
        return kInvalidArg;
      }
      Filter first_raw;
      EspResult result = CreateFilterTree(node.children[0], first_raw);
      if (Failed(result) || !first_raw) {
        return Failed(result) ? result : kInvalidArg;
      }
      UniqueFilterHandle acc(first_raw, close_fn);

      for (std::size_t i = 1; i < node.children.size(); ++i) {
        Filter next_raw;
        result = CreateFilterTree(node.children[i], next_raw);
        if (Failed(result) || !next_raw) {
          return Failed(result) ? result : kInvalidArg;
        }
        UniqueFilterHandle rhs(next_raw, close_fn);

        Filter combined_raw;
        result =
            CreateBinaryFilter(node.kind, acc.Get(), rhs.Get(), combined_raw);
        if (Failed(result) || !combined_raw) {
          return Failed(result) ? result : kInvalidArg;
        }
        acc.Reset(combined_raw);
      }
      out_filter = acc.Release();
      return kOk;
    }

    case model::FilterKind::Not: {
      if (node.children.size() != 1) {
        return kInvalidArg;
      }
      Filter child_raw;
      const EspResult result = CreateFilterTree(node.children[0], child_raw);
      if (Failed(result) || !child_raw) {
        return Failed(result) ? result : kInvalidArg;
      }
      UniqueFilterHandle child(child_raw, close_fn);
      return CreateNotFilter(child.Get(), out_filter);
    }
  }
  return kInvalidArg;
}

}  // namespace esptool::esp
