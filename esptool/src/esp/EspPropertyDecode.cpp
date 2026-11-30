#include "esp/EspPropertyDecode.h"

#include <Windows.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspFilterSchema.h"
#include "esp/EspNotifyFormat.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

constexpr std::size_t kMaxStringListEntries = 4096;
constexpr std::size_t kMaxEaEntries = 1024;
constexpr std::size_t kMaxTokenEntries = 4096;
constexpr std::size_t kMaxBinaryFormatBytes = 256;
constexpr std::size_t kMaxEaNameChars = 512;
constexpr std::size_t kMaxClientStringChars = 1024;

[[nodiscard]] std::string FormatHexBytes(const std::uint8_t* data,
                                         std::size_t length) {
  if (length == 0 || data == nullptr) {
    return "";
  }
  const std::size_t limit = std::min(length, kMaxBinaryFormatBytes);
  std::string out;
  out.reserve(limit * 2 + 16);
  for (std::size_t i = 0; i < limit; ++i) {
    out += std::format("{:02x}", data[i]);
  }
  if (length > limit) {
    out += std::format("...({}B)", length);
  }
  return out;
}

[[nodiscard]] std::string FormatGuidValue(const Guid& guid) {
  const auto bytes = std::bit_cast<std::array<std::uint8_t, 16>>(guid);
  return text::FormatGuid(bytes);
}

[[nodiscard]] std::string FormatFileTimeUtc(const FILETIME& ft,
                                            std::uint64_t raw_ticks) {
  if (raw_ticks == 0) {
    return "0 (0x0)";
  }
  SYSTEMTIME st{};
  if (FileTimeToSystemTime(&ft, &st) != FALSE) {
    const std::uint32_t subsec_100ns =
        static_cast<std::uint32_t>(raw_ticks % 10000000ULL);
    return std::format(
        "{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}.{:07d}Z ({})", st.wYear,
        st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, subsec_100ns,
        raw_ticks);
  }
  return std::format("{} (0x{:X})", raw_ticks, raw_ticks);
}

[[nodiscard]] std::string FormatSidSafe(const void* sid_raw,
                                        NotifyReadableFn readable) {
  if (sid_raw == nullptr || readable == nullptr) {
    return "<null-sid>";
  }
  const auto* bytes = static_cast<const std::byte*>(sid_raw);
  if (!readable(bytes, 8)) {
    return "<unreadable-sid>";
  }
  const std::uint8_t sub_count = static_cast<std::uint8_t>(bytes[1]);
  if (sub_count > 15u) {
    return "<invalid-sid>";
  }
  const std::size_t total_len =
      8u + static_cast<std::size_t>(sub_count) * sizeof(std::uint32_t);
  if (!readable(bytes, total_len)) {
    return "<unreadable-sid>";
  }
  auto* mutable_sid = const_cast<SID*>(static_cast<const SID*>(sid_raw));
  if (!IsValidSid(mutable_sid)) {
    return "<invalid-sid>";
  }
  LPWSTR wide_sid = nullptr;
  if (!ConvertSidToStringSidW(mutable_sid, &wide_sid) || wide_sid == nullptr) {
    return "<unconvertible-sid>";
  }
  std::string utf8 = text::ToUtf8(wide_sid);
  LocalFree(wide_sid);
  return utf8;
}

[[nodiscard]] std::string FormatSecurityDescriptorSafe(
    const SECURITY_DESCRIPTOR* sd, NotifyReadableFn readable) {
  if (sd == nullptr || readable == nullptr) {
    return "<null-sd>";
  }
  const auto* bytes = reinterpret_cast<const std::byte*>(sd);
  if (!readable(bytes, 20)) {
    return "<unreadable-sd>";
  }
  auto* mutable_sd = const_cast<SECURITY_DESCRIPTOR*>(sd);
  if (!IsValidSecurityDescriptor(mutable_sd)) {
    return "<invalid-sd>";
  }
  const DWORD sd_len = GetSecurityDescriptorLength(mutable_sd);
  if (sd_len == 0 || !readable(bytes, sd_len)) {
    return "<unreadable-sd>";
  }
  LPWSTR sddl = nullptr;
  const SECURITY_INFORMATION info = OWNER_SECURITY_INFORMATION |
                                    GROUP_SECURITY_INFORMATION |
                                    DACL_SECURITY_INFORMATION |
                                    SACL_SECURITY_INFORMATION |
                                    LABEL_SECURITY_INFORMATION;
  if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
          mutable_sd, SDDL_REVISION_1, info, &sddl, nullptr) ||
      sddl == nullptr) {
    return std::format("<sd:{}B>", sd_len);
  }
  std::string utf8 = text::ToUtf8(sddl);
  LocalFree(sddl);
  return utf8;
}

[[nodiscard]] std::string FormatAclSafe(const ACL* acl,
                                        NotifyReadableFn readable) {
  if (acl == nullptr) {
    return "null (unrestricted)";
  }
  if (readable == nullptr) {
    return "<unreadable-acl>";
  }
  const auto* bytes = reinterpret_cast<const std::byte*>(acl);
  if (!readable(bytes, sizeof(ACL))) {
    return "<unreadable-acl>";
  }
  ACL header{};
  std::memcpy(&header, bytes, sizeof(ACL));
  if (header.AclSize < sizeof(ACL) || !readable(bytes, header.AclSize)) {
    return "<unreadable-acl>";
  }
  auto* mutable_acl = const_cast<ACL*>(acl);
  if (!IsValidAcl(mutable_acl)) {
    return "<invalid-acl>";
  }
  std::string summary =
      std::format("AceCount={} AclSize={}", header.AceCount, header.AclSize);
  for (DWORD idx = 0; idx < std::min<DWORD>(header.AceCount, 8u); ++idx) {
    void* ace_ptr = nullptr;
    if (!GetAce(mutable_acl, idx, &ace_ptr) || ace_ptr == nullptr) {
      break;
    }
    const auto* ace_hdr = static_cast<const ACE_HEADER*>(ace_ptr);
    summary += std::format(" [ace{}:type={},flags=0x{:02X},size={}]", idx,
                           ace_hdr->AceType, ace_hdr->AceFlags,
                           ace_hdr->AceSize);
  }
  return summary;
}

[[nodiscard]] std::string_view SigningLevelLabel(std::uint8_t level) noexcept {
  switch (level) {
    case 0:
      return "UNCHECKED";
    case 1:
      return "UNSIGNED";
    case 2:
      return "ENTERPRISE";
    case 3:
      return "DEVELOPER";
    case 4:
      return "AUTHENTICODE";
    case 5:
      return "CUSTOM_2";
    case 6:
      return "STORE";
    case 7:
      return "ANTIMALWARE";
    case 8:
      return "MICROSOFT";
    case 9:
      return "CUSTOM_4";
    case 10:
      return "CUSTOM_5";
    case 11:
      return "DYNAMIC_CODEGEN";
    case 12:
      return "WINDOWS";
    case 13:
      return "CUSTOM_7";
    case 14:
      return "WINDOWS_TCB";
    case 15:
      return "CUSTOM_6";
    default:
      return "UNKNOWN";
  }
}

[[nodiscard]] std::string_view ImpersonationLevelLabel(
    std::uint32_t val) noexcept {
  switch (val) {
    case 0:
      return "SecurityAnonymous";
    case 1:
      return "SecurityIdentification";
    case 2:
      return "SecurityImpersonation";
    case 3:
      return "SecurityDelegation";
    default:
      return "Unknown";
  }
}

[[nodiscard]] std::string_view TokenTypeLabel(std::uint32_t val) noexcept {
  switch (val) {
    case 1:
      return "TokenPrimary";
    case 2:
      return "TokenImpersonation";
    default:
      return "Unknown";
  }
}

[[nodiscard]] std::string_view ElevationTypeLabel(std::uint32_t val) noexcept {
  switch (val) {
    case 1:
      return "TokenElevationTypeDefault";
    case 2:
      return "TokenElevationTypeFull";
    case 3:
      return "TokenElevationTypeLimited";
    default:
      return "Unknown";
  }
}

[[nodiscard]] std::string_view TransactionOutcomeLabel(
    std::uint32_t val) noexcept {
  switch (val) {
    case 1:
      return "TransactionOutcomeUndetermined";
    case 2:
      return "TransactionOutcomeCommitted";
    case 3:
      return "TransactionOutcomeAborted";
    default:
      return "Unknown";
  }
}

[[nodiscard]] std::string_view TransactionStateLabel(
    std::uint32_t val) noexcept {
  switch (val) {
    case 1:
      return "TransactionStateNormal";
    case 2:
      return "TransactionStateIndoubt";
    case 3:
      return "TransactionStateCommittedNotify";
    default:
      return "Unknown";
  }
}

[[nodiscard]] std::string_view SubsystemTypeLabel(std::uint32_t val) noexcept {
  switch (val) {
    case 0:
      return "NONE";
    case 1:
      return "WIN32";
    case 2:
      return "WSL";
    default:
      return "UNKNOWN";
  }
}

[[nodiscard]] std::string_view FoTargetTypeLabel(std::uint32_t val) noexcept {
  switch (val) {
    case 0:
      return "NONE";
    case 1:
      return "FILE_STREAM";
    case 2:
      return "VOLUME";
    case 3:
      return "PIPE";
    case 4:
      return "MAILSLOT";
    default:
      return "UNKNOWN";
  }
}

[[nodiscard]] std::string ReadBoundedCString(const char* ptr,
                                             NotifyReadableFn readable) {
  if (ptr == nullptr || readable == nullptr) {
    return "";
  }
  const auto* bytes = reinterpret_cast<const std::byte*>(ptr);
  std::string out;
  for (std::size_t i = 0; i < kMaxEaNameChars; ++i) {
    if (!readable(bytes + i, 1)) {
      break;
    }
    const char ch = static_cast<char>(bytes[i]);
    if (ch == '\0') {
      break;
    }
    out.push_back(ch);
  }
  return out;
}

[[nodiscard]] bool ReadBoundedWideZString(const wchar_t* ptr, std::string& out,
                                          NotifyReadableFn readable) {
  out.clear();
  if (ptr == nullptr || readable == nullptr) {
    return false;
  }
  const auto* bytes = reinterpret_cast<const std::byte*>(ptr);
  std::wstring wide;
  for (std::size_t i = 0; i < kMaxClientStringChars; ++i) {
    if (!readable(bytes + i * sizeof(wchar_t), sizeof(wchar_t))) {
      return false;
    }
    wchar_t ch = L'\0';
    std::memcpy(&ch, bytes + i * sizeof(wchar_t), sizeof(wchar_t));
    if (ch == L'\0') {
      out = text::ToUtf8(wide);
      return true;
    }
    wide.push_back(ch);
  }
  out = text::ToUtf8(wide);
  return true;
}

}  // namespace

std::string EscapeJsonString(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 4);
  for (const unsigned char ch : input) {
    switch (ch) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (ch < 0x20u) {
          out += std::format("\\u{:04x}", static_cast<unsigned>(ch));
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  return out;
}

std::string_view VariantTypeName(std::uint32_t type) noexcept {
  switch (static_cast<EspVariantType>(type)) {
    case EspVariantType::Error:
      return "ERROR";
    case EspVariantType::ContextKeyInfo:
      return "CONTEXT_KEY_INFO";
    case EspVariantType::Bool:
      return "BOOL";
    case EspVariantType::Uint8:
      return "UINT8";
    case EspVariantType::Uint16:
      return "UINT16";
    case EspVariantType::Uint32:
      return "UINT32";
    case EspVariantType::Uint64:
      return "UINT64";
    case EspVariantType::Int32:
      return "INT32";
    case EspVariantType::UnicodeString:
      return "UNICODE_STRING";
    case EspVariantType::NtStatus:
      return "NTSTATUS";
    case EspVariantType::FileTime:
      return "FILETIME";
    case EspVariantType::MemoryAddressBasic:
      return "MEMORY_ADDRESS_BASIC";
    case EspVariantType::FileId128:
      return "FILE_ID_128";
    case EspVariantType::Usn:
      return "USN";
    case EspVariantType::SigningLevel:
      return "SIGNING_LEVEL";
    case EspVariantType::EaList:
      return "EA_LIST";
    case EspVariantType::SecurityDescriptor:
      return "SECURITY_DESCRIPTOR";
    case EspVariantType::Buffer:
      return "BUFFER";
    case EspVariantType::StringList:
      return "STRING_LIST";
    case EspVariantType::Guid:
      return "GUID";
    case EspVariantType::Acl:
      return "ACL";
    case EspVariantType::Sid:
      return "SID";
    case EspVariantType::ImpersonationLevel:
      return "IMPERSONATION_LEVEL";
    case EspVariantType::TokenPrivileges:
      return "TOKEN_PRIVILEGES";
    case EspVariantType::TokenGroups:
      return "TOKEN_GROUPS";
    case EspVariantType::TokenType:
      return "TOKEN_TYPE";
    case EspVariantType::TokenElevationType:
      return "TOKEN_ELEVATION_TYPE";
    case EspVariantType::TransactionOutcome:
      return "TRANSACTION_OUTCOME";
    case EspVariantType::TransactionState:
      return "TRANSACTION_STATE";
    case EspVariantType::StorageBusType:
      return "STORAGE_BUS_TYPE";
    case EspVariantType::DeviceType:
      return "DEVICE_TYPE";
    case EspVariantType::SubsystemInformationType:
      return "SUBSYSTEM_INFORMATION_TYPE";
    case EspVariantType::FoTargetObjectType:
      return "FO_TARGET_OBJECT_TYPE";
    default:
      return "UNKNOWN";
  }
}

bool DecodeCountedUnicodeString(const EspUnicodeStringRaw& us,
                                std::string& out_utf8,
                                NotifyReadableFn readable) {
  out_utf8.clear();
  if (us.byte_length == 0) {
    return true;
  }
  if ((us.byte_length & 1u) != 0 || us.buffer == nullptr ||
      readable == nullptr) {
    return false;
  }
  const auto* raw_bytes = reinterpret_cast<const std::byte*>(us.buffer);
  if (!readable(raw_bytes, us.byte_length)) {
    return false;
  }
  const std::size_t char_count = us.byte_length / sizeof(wchar_t);
  std::wstring wide(char_count, L'\0');
  std::memcpy(wide.data(), raw_bytes, us.byte_length);
  out_utf8 = text::ToUtf8(std::wstring_view(wide.data(), char_count));
  return true;
}

DecodedContextKeyEntry DecodeContextKeyInfo(const EspContextKeyInfoRaw& raw,
                                            NotifyReadableFn readable) {
  DecodedContextKeyEntry entry{};
  entry.key_id = raw.key_id;
  entry.lifetime = raw.lifetime;
  entry.value_type = raw.value_type;
  if (raw.value_type == kContextKeyValueUint64) {
    entry.u64_value = raw.value.u64_val;
    entry.formatted_value =
        std::format("key={} lifetime={} type=uint64 value={} (0x{:X})",
                    raw.key_id, raw.lifetime, entry.u64_value, entry.u64_value);
    entry.json_value = std::format(
        "{{\"key\":{},\"lifetime\":{},\"type\":\"uint64\",\"value\":{}}}",
        raw.key_id, raw.lifetime, entry.u64_value);
  } else if (raw.value_type == kContextKeyValueUnicodeString) {
    (void)DecodeCountedUnicodeString(raw.value.unicode_string,
                                     entry.string_value, readable);
    entry.formatted_value = std::format(
        "key={} lifetime={} type=string value=\"{}\"", raw.key_id, raw.lifetime,
        entry.string_value);
    entry.json_value = std::format(
        "{{\"key\":{},\"lifetime\":{},\"type\":\"string\",\"value\":\"{}\"}}",
        raw.key_id, raw.lifetime, EscapeJsonString(entry.string_value));
  } else if (raw.value_type == kContextKeyValueBinary) {
    const std::uint32_t len = raw.value.binary.byte_length;
    const auto* ptr = static_cast<const std::byte*>(raw.value.binary.buffer);
    if (len > 0 && ptr != nullptr && readable != nullptr && readable(ptr, len)) {
      const auto* u8 = reinterpret_cast<const std::uint8_t*>(ptr);
      entry.binary_value.assign(u8, u8 + len);
    }
    const std::string hex =
        FormatHexBytes(entry.binary_value.data(), entry.binary_value.size());
    entry.formatted_value =
        std::format("key={} lifetime={} type=binary size={} hex={}", raw.key_id,
                    raw.lifetime, len, hex);
    entry.json_value = std::format(
        "{{\"key\":{},\"lifetime\":{},\"type\":\"binary\",\"size\":{},\"hex\":\"{}\"}}",
        raw.key_id, raw.lifetime, len, hex);
  } else {
    entry.formatted_value =
        std::format("key={} lifetime={} type={}", raw.key_id, raw.lifetime,
                    raw.value_type);
    entry.json_value =
        std::format("{{\"key\":{},\"lifetime\":{},\"type\":{}}}", raw.key_id,
                    raw.lifetime, raw.value_type);
  }
  return entry;
}

DecodedEspProperty DecodeEspProperty(const EspPropertyRaw& raw,
                                     std::string_view family,
                                     NotifyReadableFn readable) {
  DecodedEspProperty out{};
  out.family = std::string(family);
  out.property_id = raw.property_id;
  out.type = raw.type;
  out.type_name = std::string(VariantTypeName(raw.type));
  out.property_name = LookupPropertyName(family, raw.property_id);
  out.raw_value = raw.raw_value;

  switch (static_cast<EspVariantType>(raw.type)) {
    case EspVariantType::Error: {
      EspResult err = kOk;
      const EspResult get_hr = EspGetPropertyError(&raw, &err);
      out.status = Failed(get_hr) ? get_hr : (Failed(err) ? err : kFail);
      out.ok = false;
      out.i64_value = err;
      out.u64_value = static_cast<std::uint32_t>(err);
      out.formatted_value =
          std::format("error {} ({})", HexResult(err), DescribeResult(err));
      out.json_value = std::format("\"{}\"", EscapeJsonString(HexResult(err)));
      return out;
    }
    case EspVariantType::ContextKeyInfo: {
      EspContextKeyInfoRaw info{};
      out.status = EspGetPropertyContextKeyInfo(&raw, &info, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      const DecodedContextKeyEntry decoded =
          DecodeContextKeyInfo(info, readable);
      out.formatted_value = decoded.formatted_value;
      out.json_value = decoded.json_value;
      return out;
    }
    case EspVariantType::Bool: {
      BOOL val = FALSE;
      out.status = EspGetPropertyBool(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.bool_value = (val != FALSE);
      out.u64_value = out.bool_value ? 1u : 0u;
      out.formatted_value = out.bool_value ? "true" : "false";
      out.json_value = out.formatted_value;
      return out;
    }
    case EspVariantType::Uint8: {
      std::uint8_t val = 0;
      out.status = EspGetPropertyUint8(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:02X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::Uint16: {
      std::uint16_t val = 0;
      out.status = EspGetPropertyUint16(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:04X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::Uint32: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyUint32(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::Uint64: {
      std::uint64_t val = 0;
      out.status = EspGetPropertyUint64(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::Int32: {
      std::int32_t val = 0;
      out.status = EspGetPropertyInt32(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.i64_value = val;
      out.u64_value = static_cast<std::uint32_t>(val);
      out.formatted_value =
          std::format("{} (0x{:X})", val, static_cast<std::uint32_t>(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::UnicodeString: {
      EspUnicodeStringRaw us{};
      out.status = EspGetPropertyUnicodeString(&raw, &us, readable);
      if (Failed(out.status)) {
        break;
      }
      std::string str;
      if (!DecodeCountedUnicodeString(us, str, readable)) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.is_string = true;
      out.string_value = std::move(str);
      out.formatted_value = out.string_value;
      out.json_value = std::format("\"{}\"", EscapeJsonString(out.string_value));
      return out;
    }
    case EspVariantType::NtStatus: {
      std::int32_t val = 0;
      out.status = EspGetPropertyNtStatus(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.i64_value = val;
      out.u64_value = static_cast<std::uint32_t>(val);
      out.formatted_value =
          std::format("0x{:08X} ({})", static_cast<std::uint32_t>(val), val);
      out.json_value =
          std::format("\"0x{:08X}\"", static_cast<std::uint32_t>(val));
      return out;
    }
    case EspVariantType::FileTime: {
      FILETIME ft{};
      out.status = EspGetPropertyFileTime(&raw, &ft);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = raw.raw_value;
      out.formatted_value = FormatFileTimeUtc(ft, raw.raw_value);
      out.json_value =
          std::format("\"{}\"", EscapeJsonString(out.formatted_value));
      return out;
    }
    case EspVariantType::MemoryAddressBasic: {
      EspMemoryAddressBasicRaw mbi{};
      out.status = EspGetPropertyMemoryAddressBasic(&raw, &mbi, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = mbi.base_address;
      out.formatted_value = std::format(
          "base=0x{:X} alloc=0x{:X} size=0x{:X} state=0x{:X} protect=0x{:X} "
          "type=0x{:X}",
          mbi.base_address, mbi.allocation_base, mbi.region_size, mbi.state,
          mbi.protect, mbi.type);
      out.json_value = std::format(
          "{{\"base\":{},\"alloc\":{},\"size\":{},\"state\":{},\"protect\":{},"
          "\"type\":{}}}",
          mbi.base_address, mbi.allocation_base, mbi.region_size, mbi.state,
          mbi.protect, mbi.type);
      return out;
    }
    case EspVariantType::FileId128: {
      EspFileId128Raw fid{};
      out.status = EspGetPropertyFileId128(&raw, &fid, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.string_value = FormatHexBytes(fid.identifier, sizeof(fid.identifier));
      out.formatted_value = out.string_value;
      out.json_value = std::format("\"{}\"", out.string_value);
      return out;
    }
    case EspVariantType::Usn: {
      std::int64_t val = 0;
      out.status = EspGetPropertyUsn(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.i64_value = val;
      out.u64_value = static_cast<std::uint64_t>(val);
      out.formatted_value =
          std::format("{} (0x{:X})", val, static_cast<std::uint64_t>(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::SigningLevel: {
      std::uint8_t val = 0;
      out.status = EspGetPropertySigningLevel(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value =
          std::format("{} ({})", val, SigningLevelLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::EaList: {
      EspEaListRaw list{};
      out.status = EspGetPropertyEaList(&raw, &list, readable);
      if (Failed(out.status)) {
        break;
      }
      if (list.descriptors_count > 0 &&
          (list.descriptors == nullptr || readable == nullptr ||
           !readable(reinterpret_cast<const std::byte*>(list.descriptors),
                     std::min<std::size_t>(list.descriptors_count,
                                           kMaxEaEntries) *
                         sizeof(EspEaDescriptorRaw)))) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      const std::size_t count =
          std::min<std::size_t>(list.descriptors_count, kMaxEaEntries);
      std::string text = std::format("count={}", list.descriptors_count);
      std::string json = "[";
      for (std::size_t i = 0; i < count; ++i) {
        EspEaDescriptorRaw desc{};
        std::memcpy(&desc, list.descriptors + i, sizeof(desc));
        const std::string ea_name = ReadBoundedCString(desc.ea_name, readable);
        std::string hex;
        if (desc.ea_value_size > 0 && desc.ea_value != nullptr &&
            readable(static_cast<const std::byte*>(desc.ea_value),
                     desc.ea_value_size)) {
          hex = FormatHexBytes(static_cast<const std::uint8_t*>(desc.ea_value),
                               desc.ea_value_size);
        }
        text += std::format(" [name=\"{}\" flags=0x{:02X} size={} val={}]",
                            ea_name, desc.flags, desc.ea_value_size, hex);
        if (i > 0) {
          json += ",";
        }
        json += std::format(
            "{{\"name\":\"{}\",\"flags\":{},\"size\":{},\"hex\":\"{}\"}}",
            EscapeJsonString(ea_name), desc.flags, desc.ea_value_size, hex);
      }
      json += "]";
      out.formatted_value = std::move(text);
      out.json_value = std::move(json);
      return out;
    }
    case EspVariantType::SecurityDescriptor: {
      const SECURITY_DESCRIPTOR* sd = nullptr;
      out.status = EspGetPropertySecurityDescriptor(&raw, &sd, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.string_value = FormatSecurityDescriptorSafe(sd, readable);
      out.formatted_value = out.string_value;
      out.json_value = std::format("\"{}\"", EscapeJsonString(out.string_value));
      return out;
    }
    case EspVariantType::Buffer: {
      EspBufferRaw buf{};
      out.status = EspGetPropertyBuffer(&raw, &buf, readable);
      if (Failed(out.status)) {
        break;
      }
      if (buf.byte_length > 0 &&
          (buf.buffer == nullptr || readable == nullptr ||
           !readable(static_cast<const std::byte*>(buf.buffer),
                     buf.byte_length))) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.u64_value = buf.byte_length;
      const std::string hex =
          buf.byte_length > 0
              ? FormatHexBytes(static_cast<const std::uint8_t*>(buf.buffer),
                               buf.byte_length)
              : "";
      out.string_value = hex;
      out.formatted_value =
          std::format("size={} hex={}", buf.byte_length, hex.empty() ? "-" : hex);
      out.json_value =
          std::format("{{\"size\":{},\"hex\":\"{}\"}}", buf.byte_length, hex);
      return out;
    }
    case EspVariantType::StringList: {
      EspStringListRaw list{};
      out.status = EspGetPropertyStringList(&raw, &list, readable);
      if (Failed(out.status)) {
        break;
      }
      const std::size_t count =
          std::min<std::size_t>(list.strings_count, kMaxStringListEntries);
      if (count > 0 &&
          (list.strings == nullptr || readable == nullptr ||
           !readable(reinterpret_cast<const std::byte*>(list.strings),
                     count * sizeof(EspUnicodeStringRaw)))) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      std::string formatted = "[";
      std::string json = "[";
      for (std::size_t i = 0; i < count; ++i) {
        EspUnicodeStringRaw elem{};
        std::memcpy(&elem, list.strings + i, sizeof(elem));
        std::string item;
        (void)DecodeCountedUnicodeString(elem, item, readable);
        out.string_list.push_back(item);
        if (i > 0) {
          formatted += ", ";
          json += ",";
        }
        formatted += std::format("\"{}\"", item);
        json += std::format("\"{}\"", EscapeJsonString(item));
      }
      formatted += "]";
      json += "]";
      out.formatted_value = std::move(formatted);
      out.json_value = std::move(json);
      return out;
    }
    case EspVariantType::Guid: {
      Guid guid{};
      out.status = EspGetPropertyGuid(&raw, &guid, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.is_string = true;
      out.string_value = FormatGuidValue(guid);
      out.formatted_value = out.string_value;
      out.json_value = std::format("\"{}\"", EscapeJsonString(out.string_value));
      return out;
    }
    case EspVariantType::Acl: {
      const ACL* acl = nullptr;
      out.status = EspGetPropertyAcl(&raw, &acl, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.is_null = (acl == nullptr);
      out.formatted_value = FormatAclSafe(acl, readable);
      out.json_value = acl == nullptr
                           ? "null"
                           : std::format("\"{}\"", EscapeJsonString(out.formatted_value));
      return out;
    }
    case EspVariantType::Sid: {
      const SID* sid = nullptr;
      out.status = EspGetPropertySid(&raw, &sid, readable);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.is_string = true;
      out.string_value = FormatSidSafe(sid, readable);
      out.formatted_value = out.string_value;
      out.json_value = std::format("\"{}\"", EscapeJsonString(out.string_value));
      return out;
    }
    case EspVariantType::ImpersonationLevel: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyImpersonationLevel(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value =
          std::format("{} ({})", val, ImpersonationLevelLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::TokenPrivileges: {
      const TOKEN_PRIVILEGES* tp = nullptr;
      out.status = EspGetPropertyTokenPrivileges(&raw, &tp, readable);
      if (Failed(out.status)) {
        break;
      }
      const auto* bytes = reinterpret_cast<const std::byte*>(tp);
      DWORD count = 0;
      std::memcpy(&count, bytes, sizeof(count));
      const std::size_t bounded =
          std::min<std::size_t>(count, kMaxTokenEntries);
      const std::size_t needed =
          offsetof(TOKEN_PRIVILEGES, Privileges) +
          bounded * sizeof(LUID_AND_ATTRIBUTES);
      if (!readable(bytes, needed)) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.u64_value = count;
      std::string summary = std::format("count={}", count);
      std::string json = "[";
      const std::size_t show = std::min<std::size_t>(bounded, 16u);
      for (std::size_t i = 0; i < show; ++i) {
        LUID_AND_ATTRIBUTES la{};
        std::memcpy(&la,
                    bytes + offsetof(TOKEN_PRIVILEGES, Privileges) +
                        i * sizeof(la),
                    sizeof(la));
        const std::uint64_t luid64 =
            (static_cast<std::uint64_t>(
                 static_cast<std::uint32_t>(la.Luid.HighPart))
             << 32u) |
            la.Luid.LowPart;
        summary += std::format(" [luid=0x{:X} attr=0x{:X}]", luid64,
                               la.Attributes);
        if (i > 0) {
          json += ",";
        }
        json += std::format("{{\"luid\":{},\"attr\":{}}}", luid64,
                            la.Attributes);
      }
      json += "]";
      out.formatted_value = std::move(summary);
      out.json_value = std::move(json);
      return out;
    }
    case EspVariantType::TokenGroups: {
      const TOKEN_GROUPS* tg = nullptr;
      out.status = EspGetPropertyTokenGroups(&raw, &tg, readable);
      if (Failed(out.status)) {
        break;
      }
      const auto* bytes = reinterpret_cast<const std::byte*>(tg);
      DWORD count = 0;
      std::memcpy(&count, bytes, sizeof(count));
      const std::size_t bounded =
          std::min<std::size_t>(count, kMaxTokenEntries);
      const std::size_t needed =
          offsetof(TOKEN_GROUPS, Groups) + bounded * sizeof(SID_AND_ATTRIBUTES);
      if (!readable(bytes, needed)) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.u64_value = count;
      std::string summary = std::format("count={}", count);
      std::string json = "[";
      const std::size_t show = std::min<std::size_t>(bounded, 16u);
      for (std::size_t i = 0; i < show; ++i) {
        SID_AND_ATTRIBUTES sa{};
        std::memcpy(&sa,
                    bytes + offsetof(TOKEN_GROUPS, Groups) + i * sizeof(sa),
                    sizeof(sa));
        const std::string sid_str = FormatSidSafe(sa.Sid, readable);
        summary += std::format(" [sid={} attr=0x{:X}]", sid_str, sa.Attributes);
        if (i > 0) {
          json += ",";
        }
        json += std::format("{{\"sid\":\"{}\",\"attr\":{}}}",
                            EscapeJsonString(sid_str), sa.Attributes);
      }
      json += "]";
      out.formatted_value = std::move(summary);
      out.json_value = std::move(json);
      return out;
    }
    case EspVariantType::TokenType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyTokenType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} ({})", val, TokenTypeLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::TokenElevationType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyTokenElevationType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} ({})", val, ElevationTypeLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::TransactionOutcome: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyTransactionOutcome(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value =
          std::format("{} ({})", val, TransactionOutcomeLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::TransactionState: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyTransactionState(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value =
          std::format("{} ({})", val, TransactionStateLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::StorageBusType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyStorageBusType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::DeviceType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyDeviceType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} (0x{:X})", val, val);
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::SubsystemInformationType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertySubsystemInformationType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value =
          std::format("{} ({})", val, SubsystemTypeLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    case EspVariantType::FoTargetObjectType: {
      std::uint32_t val = 0;
      out.status = EspGetPropertyFoTargetObjectType(&raw, &val);
      if (Failed(out.status)) {
        break;
      }
      out.ok = true;
      out.u64_value = val;
      out.formatted_value = std::format("{} ({})", val, FoTargetTypeLabel(val));
      out.json_value = std::format("{}", val);
      return out;
    }
    default:
      out.status = kInvalidArg;
      break;
  }

  out.ok = false;
  out.formatted_value =
      std::format("<decode-error {} raw=0x{:X}>", HexResult(out.status),
                  raw.raw_value);
  out.json_value = "null";
  return out;
}

std::vector<DecodedEspProperty> DecodeEspPropertyArray(
    const EspPropertyRaw* properties, std::uint32_t count,
    std::string_view family, NotifyReadableFn readable) {
  std::vector<DecodedEspProperty> out;
  if (properties == nullptr || count == 0 || readable == nullptr) {
    return out;
  }
  constexpr std::uint32_t kMaxProps = 4096;
  const std::uint32_t bounded = std::min(count, kMaxProps);
  const auto* base = reinterpret_cast<const std::byte*>(properties);
  if (!readable(base, bounded * sizeof(EspPropertyRaw))) {
    return out;
  }
  out.reserve(bounded);
  for (std::uint32_t i = 0; i < bounded; ++i) {
    EspPropertyRaw item{};
    std::memcpy(&item, base + i * sizeof(EspPropertyRaw), sizeof(item));
    out.push_back(DecodeEspProperty(item, family, readable));
  }
  return out;
}

std::vector<DecodedCollectionEntry> DecodeCollectionEntries(
    const void* raw_entries, std::uint32_t count, std::uint32_t collection_type,
    NotifyReadableFn readable) {
  std::vector<DecodedCollectionEntry> out;
  if (raw_entries == nullptr || count == 0 || readable == nullptr) {
    return out;
  }
  constexpr std::uint32_t kMaxCollectionDecode = 4096;
  const std::uint32_t bounded = std::min(count, kMaxCollectionDecode);
  const auto* base = static_cast<const std::byte*>(raw_entries);
  if (!readable(base, bounded * sizeof(EspCollectionEntryRaw))) {
    return out;
  }
  out.reserve(bounded);
  for (std::uint32_t i = 0; i < bounded; ++i) {
    EspCollectionEntryRaw raw{};
    std::memcpy(&raw, base + i * sizeof(EspCollectionEntryRaw), sizeof(raw));
    DecodedCollectionEntry entry{};
    entry.collection_type = collection_type;
    if (collection_type == kCollectionTypeInteger) {
      entry.integer_value = raw.integer;
      entry.formatted_value =
          std::format("{} (0x{:X})", raw.integer, raw.integer);
      entry.json_value = std::format("{}", raw.integer);
    } else if (collection_type == 2) {  // ESP_COLLECTION_TYPE_STRING
      (void)DecodeCountedUnicodeString(raw.string, entry.string_value, readable);
      entry.formatted_value = entry.string_value;
      entry.json_value =
          std::format("\"{}\"", EscapeJsonString(entry.string_value));
    } else if (collection_type == kCollectionTypeBinary) {
      const std::uint32_t len = raw.binary.byte_length;
      const auto* ptr = static_cast<const std::byte*>(raw.binary.buffer);
      if (len > 0 && ptr != nullptr && readable(ptr, len)) {
        const auto* u8 = reinterpret_cast<const std::uint8_t*>(ptr);
        entry.binary_value.assign(u8, u8 + len);
      }
      const std::string hex =
          FormatHexBytes(entry.binary_value.data(), entry.binary_value.size());
      entry.formatted_value = std::format("size={} hex={}", len, hex);
      entry.json_value =
          std::format("{{\"size\":{},\"hex\":\"{}\"}}", len, hex);
    }
    out.push_back(std::move(entry));
  }
  return out;
}

bool DecodeClientDescriptorRaw(const ClientRegisterDescriptor* raw_desc,
                               DecodedClientDescriptor& out,
                               NotifyReadableFn readable) {
  out = DecodedClientDescriptor{};
  if (raw_desc == nullptr || readable == nullptr) {
    return false;
  }
  const auto* base = reinterpret_cast<const std::byte*>(raw_desc);
  if (!readable(base, sizeof(ClientRegisterDescriptor))) {
    return false;
  }
  ClientRegisterDescriptor copy{};
  std::memcpy(&copy, base, sizeof(copy));
  out.client_id = copy.id;
  out.client_id_text = FormatGuidValue(copy.id);
  if (copy.name != nullptr) {
    (void)ReadBoundedWideZString(copy.name, out.client_name, readable);
  }
  if (copy.altitude != nullptr) {
    (void)ReadBoundedWideZString(copy.altitude, out.altitude, readable);
  }
  out.formatted_value = std::format("id={} name=\"{}\" altitude=\"{}\"",
                                    out.client_id_text, out.client_name,
                                    out.altitude);
  out.json_value = std::format(
      "{{\"client_id\":\"{}\",\"name\":\"{}\",\"altitude\":\"{}\"}}",
      EscapeJsonString(out.client_id_text), EscapeJsonString(out.client_name),
      EscapeJsonString(out.altitude));
  return true;
}

}  // namespace esptool::esp
