#pragma once

#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspMemoryView.h"
#include "esp/EspNotifyAbi.h"
#include "esp/EspRefAbi.h"
#include "esp/EspStatus.h"

namespace esptool::esp {

constexpr EspResult kPointerNull = static_cast<EspResult>(0x80004003u);  // E_POINTER

struct EspFileId128Raw {
  std::uint8_t identifier[16] = {};
};
static_assert(sizeof(EspFileId128Raw) == 16, "FILE_ID_128 must be 16 bytes");

namespace detail {

[[nodiscard]] inline EspResult CheckScalarProperty(
    const EspPropertyRaw* prop, void* out_ptr,
    EspVariantType expected) noexcept {
  if (prop == nullptr || out_ptr == nullptr) {
    return kPointerNull;
  }
  if (prop->type == static_cast<std::uint32_t>(EspVariantType::Error) &&
      expected != EspVariantType::Error) {
    const auto err = static_cast<EspResult>(prop->raw_value & 0xFFFFFFFFu);
    return Failed(err) ? err : kFail;
  }
  if (prop->type != static_cast<std::uint32_t>(expected)) {
    return kInvalidArg;
  }
  return kOk;
}

template <typename T>
[[nodiscard]] inline EspResult CopyShallowPointerProperty(
    const EspPropertyRaw* prop, T* out, EspVariantType expected,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  const EspResult status = CheckScalarProperty(prop, out, expected);
  if (Failed(status)) {
    return status;
  }
  const auto* ptr = reinterpret_cast<const std::byte*>(
      static_cast<std::uintptr_t>(prop->raw_value));
  if (ptr == nullptr || readable == nullptr || !readable(ptr, sizeof(T))) {
    return kPointerNull;
  }
  std::memcpy(out, ptr, sizeof(T));
  return kOk;
}

template <typename T>
[[nodiscard]] inline EspResult ReadDoublePointerProperty(
    const EspPropertyRaw* prop, const T** out, EspVariantType expected,
    bool allow_null_payload,
    NotifyReadableFn readable = NotifyAlwaysReadable,
    std::size_t min_bytes = 1) noexcept {
  const EspResult status = CheckScalarProperty(prop, out, expected);
  if (Failed(status)) {
    return status;
  }
  const auto* ptr = reinterpret_cast<const std::byte*>(
      static_cast<std::uintptr_t>(prop->raw_value));
  if (ptr == nullptr) {
    if (allow_null_payload) {
      *out = nullptr;
      return kOk;
    }
    return kPointerNull;
  }
  if (readable == nullptr || !readable(ptr, min_bytes)) {
    return kPointerNull;
  }
  *out = reinterpret_cast<const T*>(ptr);
  return kOk;
}

}  // namespace detail

// ============================================================================
// All 33 Official Inline EspGetProperty* Accessors (0..32)
// ============================================================================

// 0 = ESP_VARIANT_TYPE_ERROR (inline 4B HRESULT)
[[nodiscard]] inline EspResult EspGetPropertyError(
    const EspPropertyRaw* prop, EspResult* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Error);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<EspResult>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 1 = ESP_VARIANT_TYPE_CONTEXT_KEY_INFO (T* -> 32B ESP_CONTEXT_KEY_INFO)
[[nodiscard]] inline EspResult EspGetPropertyContextKeyInfo(
    const EspPropertyRaw* prop, EspContextKeyInfoRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::ContextKeyInfo, readable);
}

// 2 = ESP_VARIANT_TYPE_BOOL (inline 4B BOOL at +8..+11, NOT 1B!)
[[nodiscard]] inline EspResult EspGetPropertyBool(
    const EspPropertyRaw* prop, BOOL* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Bool);
  if (Failed(status)) {
    return status;
  }
  const auto raw_bool = static_cast<std::int32_t>(prop->raw_value & 0xFFFFFFFFu);
  *value = (raw_bool != 0) ? TRUE : FALSE;
  return kOk;
}

// 3 = ESP_VARIANT_TYPE_UINT8 (inline 1B UINT8)
[[nodiscard]] inline EspResult EspGetPropertyUint8(
    const EspPropertyRaw* prop, std::uint8_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Uint8);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint8_t>(prop->raw_value & 0xFFu);
  return kOk;
}

// 4 = ESP_VARIANT_TYPE_UINT16 (inline 2B UINT16)
[[nodiscard]] inline EspResult EspGetPropertyUint16(
    const EspPropertyRaw* prop, std::uint16_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Uint16);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint16_t>(prop->raw_value & 0xFFFFu);
  return kOk;
}

// 5 = ESP_VARIANT_TYPE_UINT32 (inline 4B UINT32)
[[nodiscard]] inline EspResult EspGetPropertyUint32(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Uint32);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 6 = ESP_VARIANT_TYPE_UINT64 (inline 8B UINT64)
[[nodiscard]] inline EspResult EspGetPropertyUint64(
    const EspPropertyRaw* prop, std::uint64_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Uint64);
  if (Failed(status)) {
    return status;
  }
  *value = prop->raw_value;
  return kOk;
}

// 7 = ESP_VARIANT_TYPE_INT32 (inline 4B INT32)
[[nodiscard]] inline EspResult EspGetPropertyInt32(
    const EspPropertyRaw* prop, std::int32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Int32);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::int32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 8 = ESP_VARIANT_TYPE_UNICODE_STRING (T* -> 16B ESP_UNICODE_STRING)
[[nodiscard]] inline EspResult EspGetPropertyUnicodeString(
    const EspPropertyRaw* prop, EspUnicodeStringRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::UnicodeString, readable);
}

// 9 = ESP_VARIANT_TYPE_NTSTATUS (inline 4B NTSTATUS)
[[nodiscard]] inline EspResult EspGetPropertyNtStatus(
    const EspPropertyRaw* prop, std::int32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::NtStatus);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::int32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 10 = ESP_VARIANT_TYPE_FILETIME (inline 8B FILETIME)
[[nodiscard]] inline EspResult EspGetPropertyFileTime(
    const EspPropertyRaw* prop, FILETIME* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::FileTime);
  if (Failed(status)) {
    return status;
  }
  value->dwLowDateTime = static_cast<DWORD>(prop->raw_value & 0xFFFFFFFFu);
  value->dwHighDateTime =
      static_cast<DWORD>((prop->raw_value >> 32u) & 0xFFFFFFFFu);
  return kOk;
}

// 11 = ESP_VARIANT_TYPE_MEMORY_ADDRESS_BASIC (T* -> 48B)
[[nodiscard]] inline EspResult EspGetPropertyMemoryAddressBasic(
    const EspPropertyRaw* prop, EspMemoryAddressBasicRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::MemoryAddressBasic, readable);
}

// 12 = ESP_VARIANT_TYPE_FILE_ID_128 (T* -> 16B)
[[nodiscard]] inline EspResult EspGetPropertyFileId128(
    const EspPropertyRaw* prop, EspFileId128Raw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::FileId128, readable);
}

// 13 = ESP_VARIANT_TYPE_USN (inline 8B INT64)
[[nodiscard]] inline EspResult EspGetPropertyUsn(
    const EspPropertyRaw* prop, std::int64_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::Usn);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::int64_t>(prop->raw_value);
  return kOk;
}

// 14 = ESP_VARIANT_TYPE_SIGNING_LEVEL (inline 1B SE_SIGNING_LEVEL)
[[nodiscard]] inline EspResult EspGetPropertySigningLevel(
    const EspPropertyRaw* prop, std::uint8_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::SigningLevel);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint8_t>(prop->raw_value & 0xFFu);
  return kOk;
}

// 15 = ESP_VARIANT_TYPE_EA_LIST (T* -> 16B ESP_EA_LIST)
[[nodiscard]] inline EspResult EspGetPropertyEaList(
    const EspPropertyRaw* prop, EspEaListRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::EaList, readable);
}

// 16 = ESP_VARIANT_TYPE_SECURITY_DESCRIPTOR (T** -> SECURITY_DESCRIPTOR*)
[[nodiscard]] inline EspResult EspGetPropertySecurityDescriptor(
    const EspPropertyRaw* prop, const SECURITY_DESCRIPTOR** value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::ReadDoublePointerProperty(
      prop, value, EspVariantType::SecurityDescriptor, false, readable, 20);
}

// 17 = ESP_VARIANT_TYPE_BUFFER (T* -> 16B ESP_BUFFER)
[[nodiscard]] inline EspResult EspGetPropertyBuffer(
    const EspPropertyRaw* prop, EspBufferRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::Buffer, readable);
}

// 18 = ESP_VARIANT_TYPE_STRING_LIST (T* -> 16B ESP_STRING_LIST)
[[nodiscard]] inline EspResult EspGetPropertyStringList(
    const EspPropertyRaw* prop, EspStringListRaw* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::StringList, readable);
}

// 19 = ESP_VARIANT_TYPE_GUID (T* -> 16B GUID)
[[nodiscard]] inline EspResult EspGetPropertyGuid(
    const EspPropertyRaw* prop, Guid* value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::CopyShallowPointerProperty(
      prop, value, EspVariantType::Guid, readable);
}

// 20 = ESP_VARIANT_TYPE_ACL (T** -> ACL*; nullptr valid on Token:1 null DACL)
[[nodiscard]] inline EspResult EspGetPropertyAcl(
    const EspPropertyRaw* prop, const ACL** value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::ReadDoublePointerProperty(prop, value, EspVariantType::Acl,
                                           true, readable, sizeof(ACL));
}

// 21 = ESP_VARIANT_TYPE_SID (T** -> SID*)
[[nodiscard]] inline EspResult EspGetPropertySid(
    const EspPropertyRaw* prop, const SID** value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::ReadDoublePointerProperty(prop, value, EspVariantType::Sid,
                                           false, readable, 8);
}

// 22 = ESP_VARIANT_TYPE_IMPERSONATION_LEVEL (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyImpersonationLevel(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::ImpersonationLevel);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 23 = ESP_VARIANT_TYPE_TOKEN_PRIVILEGES (T** -> TOKEN_PRIVILEGES*)
[[nodiscard]] inline EspResult EspGetPropertyTokenPrivileges(
    const EspPropertyRaw* prop, const TOKEN_PRIVILEGES** value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::ReadDoublePointerProperty(
      prop, value, EspVariantType::TokenPrivileges, false, readable,
      sizeof(DWORD));
}

// 24 = ESP_VARIANT_TYPE_TOKEN_GROUPS (T** -> TOKEN_GROUPS*)
[[nodiscard]] inline EspResult EspGetPropertyTokenGroups(
    const EspPropertyRaw* prop, const TOKEN_GROUPS** value,
    NotifyReadableFn readable = NotifyAlwaysReadable) noexcept {
  return detail::ReadDoublePointerProperty(
      prop, value, EspVariantType::TokenGroups, false, readable, sizeof(DWORD));
}

// 25 = ESP_VARIANT_TYPE_TOKEN_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyTokenType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::TokenType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 26 = ESP_VARIANT_TYPE_TOKEN_ELEVATION_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyTokenElevationType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::TokenElevationType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 27 = ESP_VARIANT_TYPE_TRANSACTION_OUTCOME (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyTransactionOutcome(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::TransactionOutcome);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 28 = ESP_VARIANT_TYPE_TRANSACTION_STATE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyTransactionState(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::TransactionState);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 29 = ESP_VARIANT_TYPE_STORAGE_BUS_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyStorageBusType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::StorageBusType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 30 = ESP_VARIANT_TYPE_DEVICE_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyDeviceType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status =
      detail::CheckScalarProperty(prop, value, EspVariantType::DeviceType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 31 = ESP_VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertySubsystemInformationType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::SubsystemInformationType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// 32 = ESP_VARIANT_TYPE_FO_TARGET_OBJECT_TYPE (inline 4B)
[[nodiscard]] inline EspResult EspGetPropertyFoTargetObjectType(
    const EspPropertyRaw* prop, std::uint32_t* value) noexcept {
  const EspResult status = detail::CheckScalarProperty(
      prop, value, EspVariantType::FoTargetObjectType);
  if (Failed(status)) {
    return status;
  }
  *value = static_cast<std::uint32_t>(prop->raw_value & 0xFFFFFFFFu);
  return kOk;
}

// ============================================================================
// High-Level Decoded Property, Collection Entry, Context Key, & Client Structs
// ============================================================================

struct DecodedEspProperty {
  std::string family;
  std::uint32_t property_id = 0;
  std::uint32_t type = 0;
  std::string type_name;
  std::string property_name;
  std::uint64_t raw_value = 0;
  EspResult status = kOk;
  bool ok = false;
  bool is_string = false;
  bool is_null = false;
  bool bool_value = false;
  std::uint64_t u64_value = 0;
  std::int64_t i64_value = 0;
  std::string string_value;
  std::vector<std::string> string_list;
  std::string formatted_value;
  std::string json_value;
};

struct DecodedCollectionEntry {
  std::uint32_t collection_type = 0;  // 1=INTEGER, 2=STRING, 3=BINARY
  std::uint64_t integer_value = 0;
  std::int64_t signed_integer_value = 0;
  std::string string_value;
  std::vector<std::uint8_t> binary_value;
  std::uint32_t total_byte_length = 0;
  std::string formatted_value;
  std::string json_value;
};

struct DecodedContextKeyEntry {
  std::int32_t key_id = 0;
  std::uint32_t lifetime = 0;
  std::uint32_t value_type = 0;
  std::uint64_t u64_value = 0;
  std::string string_value;
  std::vector<std::uint8_t> binary_value;
  std::uint32_t total_byte_length = 0;
  std::string formatted_value;
  std::string json_value;
};

struct DecodedClientDescriptor {
  Guid client_id{};
  std::string client_id_text;
  std::string client_name;
  std::string altitude;
  std::string formatted_value;
  std::string json_value;
};

[[nodiscard]] std::string_view VariantTypeName(std::uint32_t type) noexcept;

[[nodiscard]] bool DecodeCountedUnicodeString(
    const EspUnicodeStringRaw& us, std::string& out_utf8,
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] DecodedEspProperty DecodeEspProperty(
    const EspPropertyRaw& raw, std::string_view family = {},
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] std::vector<DecodedEspProperty> DecodeEspPropertyArray(
    const EspPropertyRaw* properties, std::uint32_t count,
    std::string_view family = {},
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] DecodedContextKeyEntry DecodeContextKeyInfo(
    const EspContextKeyInfoRaw& raw,
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] std::vector<DecodedCollectionEntry> DecodeCollectionEntries(
    const void* raw_entries, std::uint32_t count, std::uint32_t collection_type,
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] bool DecodeClientDescriptorRaw(
    const ClientRegisterDescriptor* raw_desc, DecodedClientDescriptor& out,
    NotifyReadableFn readable = NotifyAlwaysReadable);

[[nodiscard]] std::string EscapeJsonString(std::string_view input);

[[nodiscard]] std::string_view StorageBusTypeName(std::uint32_t val) noexcept;
[[nodiscard]] std::string_view DeviceTypeName(std::uint32_t val) noexcept;

[[nodiscard]] std::string FormatMemoryAddressBasicText(
    const EspMemoryAddressBasicRaw& mbi);
[[nodiscard]] std::string FormatSecurityDescriptorParam(
    const void* sd_ptr, NotifyReadableFn readable = NotifyAlwaysReadable);
[[nodiscard]] std::string FormatSidParam(
    const void* sid_ptr, NotifyReadableFn readable = NotifyAlwaysReadable);
[[nodiscard]] std::string FormatBoundedBufferParam(
    const void* data, std::uint32_t size,
    NotifyReadableFn readable = NotifyAlwaysReadable);
[[nodiscard]] std::string FormatRemoteIpAddressParam(
    const EspRemoteIpAddressRaw& ip);
[[nodiscard]] std::string FormatEaDescriptorParam(
    const EspEaDescriptorRaw& desc,
    NotifyReadableFn readable = NotifyAlwaysReadable);
[[nodiscard]] std::string FormatEcpDescriptorParam(
    const EspEcpDescriptorRaw& desc,
    NotifyReadableFn readable = NotifyAlwaysReadable);

}  // namespace esptool::esp
