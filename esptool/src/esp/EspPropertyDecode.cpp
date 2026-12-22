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
constexpr std::size_t kMaxTokenDisplayEntries = 256;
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
  std::array<std::byte, 68> local_sid{};
  std::memcpy(local_sid.data(), bytes, total_len);
  auto* mutable_sid = reinterpret_cast<SID*>(local_sid.data());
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
  constexpr std::size_t kMaxSdBytes = 64u * 1024u;
  const auto* bytes = reinterpret_cast<const std::byte*>(sd);
  SECURITY_DESCRIPTOR_RELATIVE hdr{};
  if (!ReadPod(bytes, 0, &hdr, readable)) {
    return "<unreadable-sd>";
  }
  if (hdr.Revision != SECURITY_DESCRIPTOR_REVISION ||
      (hdr.Control & SE_SELF_RELATIVE) == 0) {
    return "<invalid-sd>";
  }

  std::size_t max_end = sizeof(SECURITY_DESCRIPTOR_RELATIVE);
  auto check_sid_offset = [&](DWORD off) noexcept -> int {
    // Returns 0 = ok, 1 = invalid, 2 = unreadable
    if (off == 0) {
      return 0;
    }
    const std::size_t offset = static_cast<std::size_t>(off);
    if (offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) ||
        offset > kMaxSdBytes - 8u) {
      return 1;
    }
    if (!readable(bytes, offset + 8u)) {
      return 2;
    }
    const std::uint8_t sub_count = static_cast<std::uint8_t>(bytes[offset + 1]);
    if (sub_count > 15u) {
      return 1;
    }
    const std::size_t sid_len =
        8u + static_cast<std::size_t>(sub_count) * sizeof(std::uint32_t);
    if (sid_len > kMaxSdBytes - offset) {
      return 1;
    }
    if (!readable(bytes, offset + sid_len)) {
      return 2;
    }
    max_end = std::max(max_end, offset + sid_len);
    return 0;
  };
  auto check_acl_offset = [&](DWORD off) noexcept -> int {
    if (off == 0) {
      return 0;
    }
    const std::size_t offset = static_cast<std::size_t>(off);
    if (offset < sizeof(SECURITY_DESCRIPTOR_RELATIVE) ||
        offset > kMaxSdBytes - sizeof(ACL)) {
      return 1;
    }
    if (!readable(bytes, offset + sizeof(ACL))) {
      return 2;
    }
    ACL acl_hdr{};
    std::memcpy(&acl_hdr, bytes + offset, sizeof(ACL));
    if (acl_hdr.AclSize < sizeof(ACL) ||
        acl_hdr.AclSize > kMaxSdBytes - offset) {
      return 1;
    }
    if (!readable(bytes, offset + acl_hdr.AclSize)) {
      return 2;
    }
    max_end = std::max(max_end, offset + acl_hdr.AclSize);
    return 0;
  };

  for (const int st :
       {check_sid_offset(hdr.Owner), check_sid_offset(hdr.Group),
        check_acl_offset(hdr.Sacl), check_acl_offset(hdr.Dacl)}) {
    if (st == 1) {
      return "<invalid-sd>";
    }
    if (st == 2) {
      return "<unreadable-sd>";
    }
  }
  if (!readable(bytes, max_end)) {
    return "<unreadable-sd>";
  }

  std::vector<std::byte> local_sd(max_end);
  std::memcpy(local_sd.data(), bytes, max_end);
  auto* mutable_sd = reinterpret_cast<SECURITY_DESCRIPTOR*>(local_sd.data());
  if (!IsValidSecurityDescriptor(mutable_sd)) {
    return "<invalid-sd>";
  }
  const DWORD sd_len = GetSecurityDescriptorLength(mutable_sd);
  if (sd_len == 0 || sd_len > max_end) {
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
  constexpr std::size_t kMaxAclBytes = 64u * 1024u;
  if (header.AclSize < sizeof(ACL) || header.AclSize > kMaxAclBytes ||
      !readable(bytes, header.AclSize)) {
    return "<unreadable-acl>";
  }
  std::vector<std::byte> local_acl(header.AclSize);
  std::memcpy(local_acl.data(), bytes, header.AclSize);
  auto* mutable_acl = reinterpret_cast<ACL*>(local_acl.data());
  if (!IsValidAcl(mutable_acl)) {
    return "<invalid-acl>";
  }
  std::string summary =
      std::format("AceCount={} AclSize={}", header.AceCount, header.AclSize);
  const DWORD shown = std::min<DWORD>(header.AceCount, 8u);
  for (DWORD idx = 0; idx < shown; ++idx) {
    void* ace_ptr = nullptr;
    if (!GetAce(mutable_acl, idx, &ace_ptr) || ace_ptr == nullptr) {
      break;
    }
    const auto* ace_hdr = static_cast<const ACE_HEADER*>(ace_ptr);
    summary += std::format(" [ace{}:type={},flags=0x{:02X},size={}]", idx,
                           ace_hdr->AceType, ace_hdr->AceFlags,
                           ace_hdr->AceSize);
  }
  if (header.AceCount > shown) {
    summary += std::format(" ... (+{} more)", header.AceCount - shown);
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
    entry.total_byte_length = len;
    const auto* ptr = static_cast<const std::byte*>(raw.value.binary.buffer);
    const std::size_t preview_len =
        std::min<std::size_t>(len, kMaxBinaryFormatBytes);
    if (preview_len > 0 && ptr != nullptr && readable != nullptr &&
        readable(ptr, preview_len)) {
      const auto* u8 = reinterpret_cast<const std::uint8_t*>(ptr);
      entry.binary_value.assign(u8, u8 + preview_len);
    }
    std::string hex =
        FormatHexBytes(entry.binary_value.data(), entry.binary_value.size());
    if (len > entry.binary_value.size() && !entry.binary_value.empty()) {
      hex += std::format("...({}B)", len);
    }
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
      out.formatted_value = FormatMemoryAddressBasicText(mbi);
      out.json_value = std::format(
          "{{\"base\":{},\"alloc\":{},\"allocation_protect\":{},"
          "\"partition_id\":{},\"size\":{},\"state\":{},\"protect\":{},"
          "\"type\":{}}}",
          mbi.base_address, mbi.allocation_base, mbi.allocation_protect,
          mbi.partition_id, mbi.region_size, mbi.state, mbi.protect, mbi.type);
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
      const bool truncated = list.descriptors_count > count;
      std::string text = std::format("count={}", list.descriptors_count);
      std::string entries_json = "[";
      for (std::size_t i = 0; i < count; ++i) {
        EspEaDescriptorRaw desc{};
        std::memcpy(&desc, list.descriptors + i, sizeof(desc));
        const std::string ea_name = ReadBoundedCString(desc.ea_name, readable);
        std::string hex;
        if (desc.ea_value_size > 0 && desc.ea_value != nullptr) {
          const std::size_t preview_len = std::min<std::size_t>(
              desc.ea_value_size, kMaxBinaryFormatBytes);
          if (readable(static_cast<const std::byte*>(desc.ea_value),
                       preview_len)) {
            hex = FormatHexBytes(
                static_cast<const std::uint8_t*>(desc.ea_value), preview_len);
            if (desc.ea_value_size > preview_len) {
              hex += std::format("...({}B)", desc.ea_value_size);
            }
          }
        }
        text += std::format(" [name=\"{}\" flags=0x{:02X} size={} val={}]",
                            ea_name, desc.flags, desc.ea_value_size, hex);
        if (i > 0) {
          entries_json += ",";
        }
        entries_json += std::format(
            "{{\"name\":\"{}\",\"flags\":{},\"size\":{},\"hex\":\"{}\"}}",
            EscapeJsonString(ea_name), desc.flags, desc.ea_value_size, hex);
      }
      entries_json += "]";
      if (truncated) {
        text +=
            std::format(" ... (+{} more)", list.descriptors_count - count);
        out.json_value = std::format(
            "{{\"truncated\":true,\"total_count\":{},\"shown\":{},\"entries\":{}}}",
            list.descriptors_count, count, entries_json);
      } else {
        out.json_value = std::move(entries_json);
      }
      out.formatted_value = std::move(text);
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
      const bool truncated = list.strings_count > count;
      std::string formatted = "[";
      std::string entries_json = "[";
      for (std::size_t i = 0; i < count; ++i) {
        EspUnicodeStringRaw elem{};
        std::memcpy(&elem, list.strings + i, sizeof(elem));
        std::string item;
        (void)DecodeCountedUnicodeString(elem, item, readable);
        out.string_list.push_back(item);
        if (i > 0) {
          formatted += ", ";
          entries_json += ",";
        }
        formatted += std::format("\"{}\"", item);
        entries_json += std::format("\"{}\"", EscapeJsonString(item));
      }
      if (truncated) {
        formatted +=
            std::format(", ... (+{} more)", list.strings_count - count);
      }
      formatted += "]";
      entries_json += "]";
      out.formatted_value = std::move(formatted);
      if (truncated) {
        out.json_value = std::format(
            "{{\"truncated\":true,\"total_count\":{},\"shown\":{},\"entries\":{}}}",
            list.strings_count, count, entries_json);
      } else {
        out.json_value = std::move(entries_json);
      }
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
      const std::size_t show =
          std::min<std::size_t>(count, kMaxTokenDisplayEntries);
      const std::size_t needed =
          offsetof(TOKEN_PRIVILEGES, Privileges) +
          show * sizeof(LUID_AND_ATTRIBUTES);
      if (!readable(bytes, needed)) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.u64_value = count;
      const bool truncated = count > show;
      std::string summary = std::format("count={}", count);
      if (truncated) {
        summary += std::format(" shown={} truncated=true", show);
      }
      std::string json = std::format(
          "{{\"total_count\":{},\"shown\":{},\"truncated\":{},\"entries\":[",
          count, show, truncated ? "true" : "false");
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
      json += "]}";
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
      const std::size_t show =
          std::min<std::size_t>(count, kMaxTokenDisplayEntries);
      const std::size_t needed =
          offsetof(TOKEN_GROUPS, Groups) + show * sizeof(SID_AND_ATTRIBUTES);
      if (!readable(bytes, needed)) {
        out.status = kPointerNull;
        break;
      }
      out.ok = true;
      out.u64_value = count;
      const bool truncated = count > show;
      std::string summary = std::format("count={}", count);
      if (truncated) {
        summary += std::format(" shown={} truncated=true", show);
      }
      std::string json = std::format(
          "{{\"total_count\":{},\"shown\":{},\"truncated\":{},\"entries\":[",
          count, show, truncated ? "true" : "false");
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
      json += "]}";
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
      out.formatted_value =
          std::format("{} (0x{:X}, {})", val, val, StorageBusTypeName(val));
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
      out.formatted_value =
          std::format("{} (0x{:X}, {})", val, val, DeviceTypeName(val));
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
      const auto signed_val = static_cast<std::int64_t>(raw.integer);
      entry.integer_value = raw.integer;
      entry.signed_integer_value = signed_val;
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
      entry.total_byte_length = len;
      const auto* ptr = static_cast<const std::byte*>(raw.binary.buffer);
      const std::size_t preview_len =
          std::min<std::size_t>(len, kMaxBinaryFormatBytes);
      if (preview_len > 0 && ptr != nullptr && readable(ptr, preview_len)) {
        const auto* u8 = reinterpret_cast<const std::uint8_t*>(ptr);
        entry.binary_value.assign(u8, u8 + preview_len);
      }
      std::string hex =
          FormatHexBytes(entry.binary_value.data(), entry.binary_value.size());
      if (len > entry.binary_value.size() && !entry.binary_value.empty()) {
        hex += std::format("...({}B)", len);
      }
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

std::string_view StorageBusTypeName(std::uint32_t val) noexcept {
  switch (val) {
    case 0:
      return "BusTypeUnknown";
    case 1:
      return "BusTypeScsi";
    case 2:
      return "BusTypeAtapi";
    case 3:
      return "BusTypeAta";
    case 4:
      return "BusType1394";
    case 5:
      return "BusTypeSsa";
    case 6:
      return "BusTypeFibre";
    case 7:
      return "BusTypeUsb";
    case 8:
      return "BusTypeRAID";
    case 9:
      return "BusTypeiScsi";
    case 10:
      return "BusTypeSas";
    case 11:
      return "BusTypeSata";
    case 12:
      return "BusTypeSd";
    case 13:
      return "BusTypeMmc";
    case 14:
      return "BusTypeVirtual";
    case 15:
      return "BusTypeFileBackedVirtual";
    case 16:
      return "BusTypeSpaces";
    case 17:
      return "BusTypeNvme";
    case 18:
      return "BusTypeSCM";
    case 19:
      return "BusTypeUfs";
    case 20:
      return "BusTypeNvmeof";
    default:
      return "BusTypeUnknown";
  }
}

std::string_view DeviceTypeName(std::uint32_t val) noexcept {
  switch (val) {
    case 0x00000001u:
      return "FILE_DEVICE_BEEP";
    case 0x00000002u:
      return "FILE_DEVICE_CD_ROM";
    case 0x00000003u:
      return "FILE_DEVICE_CD_ROM_FILE_SYSTEM";
    case 0x00000004u:
      return "FILE_DEVICE_CONTROLLER";
    case 0x00000005u:
      return "FILE_DEVICE_DATALINK";
    case 0x00000006u:
      return "FILE_DEVICE_DFS";
    case 0x00000007u:
      return "FILE_DEVICE_DISK";
    case 0x00000008u:
      return "FILE_DEVICE_DISK_FILE_SYSTEM";
    case 0x00000009u:
      return "FILE_DEVICE_FILE_SYSTEM";
    case 0x0000000Au:
      return "FILE_DEVICE_INPORT_PORT";
    case 0x0000000Bu:
      return "FILE_DEVICE_KEYBOARD";
    case 0x0000000Cu:
      return "FILE_DEVICE_MAILSLOT";
    case 0x0000000Du:
      return "FILE_DEVICE_MIDI_IN";
    case 0x0000000Eu:
      return "FILE_DEVICE_MIDI_OUT";
    case 0x0000000Fu:
      return "FILE_DEVICE_MOUSE";
    case 0x00000010u:
      return "FILE_DEVICE_MULTI_UNC_PROVIDER";
    case 0x00000011u:
      return "FILE_DEVICE_NAMED_PIPE";
    case 0x00000012u:
      return "FILE_DEVICE_NETWORK";
    case 0x00000013u:
      return "FILE_DEVICE_NETWORK_BROWSER";
    case 0x00000014u:
      return "FILE_DEVICE_NETWORK_FILE_SYSTEM";
    case 0x00000015u:
      return "FILE_DEVICE_NULL";
    case 0x00000016u:
      return "FILE_DEVICE_PARALLEL_PORT";
    case 0x00000017u:
      return "FILE_DEVICE_PHYSICAL_NETCARD";
    case 0x00000018u:
      return "FILE_DEVICE_PRINTER";
    case 0x00000019u:
      return "FILE_DEVICE_SCANNER";
    case 0x0000001Au:
      return "FILE_DEVICE_SERIAL_MOUSE_PORT";
    case 0x0000001Bu:
      return "FILE_DEVICE_SERIAL_PORT";
    case 0x0000001Cu:
      return "FILE_DEVICE_SCREEN";
    case 0x0000001Du:
      return "FILE_DEVICE_SOUND";
    case 0x0000001Eu:
      return "FILE_DEVICE_STREAMS";
    case 0x0000001Fu:
      return "FILE_DEVICE_TAPE";
    case 0x00000020u:
      return "FILE_DEVICE_TAPE_FILE_SYSTEM";
    case 0x00000021u:
      return "FILE_DEVICE_TRANSPORT";
    case 0x00000022u:
      return "FILE_DEVICE_UNKNOWN";
    case 0x00000023u:
      return "FILE_DEVICE_VIDEO";
    case 0x00000024u:
      return "FILE_DEVICE_VIRTUAL_DISK";
    case 0x00000025u:
      return "FILE_DEVICE_WAVE_IN";
    case 0x00000026u:
      return "FILE_DEVICE_WAVE_OUT";
    case 0x00000027u:
      return "FILE_DEVICE_8042_PORT";
    case 0x00000028u:
      return "FILE_DEVICE_NETWORK_REDIRECTOR";
    case 0x00000029u:
      return "FILE_DEVICE_BATTERY";
    case 0x0000002Au:
      return "FILE_DEVICE_BUS_EXTENDER";
    case 0x0000002Bu:
      return "FILE_DEVICE_MODEM";
    case 0x0000002Cu:
      return "FILE_DEVICE_VDM";
    case 0x0000002Du:
      return "FILE_DEVICE_MASS_STORAGE";
    case 0x0000002Eu:
      return "FILE_DEVICE_SMB";
    case 0x0000002Fu:
      return "FILE_DEVICE_KS";
    case 0x00000030u:
      return "FILE_DEVICE_CHANGER";
    case 0x00000031u:
      return "FILE_DEVICE_SMARTCARD";
    case 0x00000032u:
      return "FILE_DEVICE_ACPI";
    case 0x00000033u:
      return "FILE_DEVICE_DVD";
    case 0x00000034u:
      return "FILE_DEVICE_FULLSCREEN_VIDEO";
    case 0x00000035u:
      return "FILE_DEVICE_DFS_FILE_SYSTEM";
    case 0x00000036u:
      return "FILE_DEVICE_DFS_VOLUME";
    case 0x00000037u:
      return "FILE_DEVICE_SERENUM";
    case 0x00000038u:
      return "FILE_DEVICE_TERMSRV";
    case 0x00000039u:
      return "FILE_DEVICE_KSEC";
    case 0x0000003Au:
      return "FILE_DEVICE_FIPS";
    case 0x0000003Bu:
      return "FILE_DEVICE_INFINIBAND";
    case 0x0000003Eu:
      return "FILE_DEVICE_VMBUS";
    case 0x0000003Fu:
      return "FILE_DEVICE_CRYPT_PROVIDER";
    case 0x00000040u:
      return "FILE_DEVICE_WPD";
    case 0x00000041u:
      return "FILE_DEVICE_BLUETOOTH";
    case 0x00000042u:
      return "FILE_DEVICE_MT_COMPOSITE";
    case 0x00000043u:
      return "FILE_DEVICE_MT_TRANSPORT";
    case 0x00000044u:
      return "FILE_DEVICE_BIOMETRIC";
    case 0x00000045u:
      return "FILE_DEVICE_PMI";
    case 0x00000046u:
      return "FILE_DEVICE_EHSTOR";
    case 0x00000047u:
      return "FILE_DEVICE_DEVAPI";
    case 0x00000048u:
      return "FILE_DEVICE_GPIO";
    case 0x00000049u:
      return "FILE_DEVICE_USBEX";
    case 0x00000050u:
      return "FILE_DEVICE_CONSOLE";
    case 0x00000051u:
      return "FILE_DEVICE_NFP";
    case 0x00000052u:
      return "FILE_DEVICE_SYSENV";
    case 0x00000053u:
      return "FILE_DEVICE_VIRTUAL_BLOCK";
    case 0x00000054u:
      return "FILE_DEVICE_POINT_OF_SERVICE";
    case 0x00000055u:
      return "FILE_DEVICE_STORAGE_REPLICATION";
    case 0x00000056u:
      return "FILE_DEVICE_TRUST_ENV";
    case 0x00000057u:
      return "FILE_DEVICE_UCM";
    case 0x00000058u:
      return "FILE_DEVICE_UCMTCPCI";
    case 0x00000059u:
      return "FILE_DEVICE_PERSISTENT_MEMORY";
    case 0x0000005Au:
      return "FILE_DEVICE_NVDIMM";
    case 0x0000005Bu:
      return "FILE_DEVICE_HOLOGRAPHIC";
    case 0x0000005Cu:
      return "FILE_DEVICE_SDFXHCI";
    case 0x0000005Du:
      return "FILE_DEVICE_UCMUCSI";
    case 0x0000005Eu:
      return "FILE_DEVICE_PRM";
    case 0x0000005Fu:
      return "FILE_DEVICE_EVENT_COLLECTOR";
    case 0x00000060u:
      return "FILE_DEVICE_USB4";
    case 0x00000061u:
      return "FILE_DEVICE_SOUNDWIRE";
    default:
      return "FILE_DEVICE_UNKNOWN";
  }
}

std::string FormatMemoryAddressBasicText(const EspMemoryAddressBasicRaw& mbi) {
  return std::format(
      "base=0x{:X} alloc=0x{:X} alloc_protect=0x{:X} partition={} "
      "size=0x{:X} state=0x{:X} protect=0x{:X} type=0x{:X}",
      mbi.base_address, mbi.allocation_base, mbi.allocation_protect,
      mbi.partition_id, mbi.region_size, mbi.state, mbi.protect, mbi.type);
}

std::string FormatSecurityDescriptorParam(const void* sd_ptr,
                                          NotifyReadableFn readable) {
  return FormatSecurityDescriptorSafe(
      static_cast<const SECURITY_DESCRIPTOR*>(sd_ptr), readable);
}

std::string FormatSidParam(const void* sid_ptr, NotifyReadableFn readable) {
  return FormatSidSafe(sid_ptr, readable);
}

std::string FormatBoundedBufferParam(const void* data, std::uint32_t size,
                                     NotifyReadableFn readable) {
  if (size == 0) {
    return "size=0 hex=-";
  }
  if (data == nullptr || readable == nullptr) {
    return std::format("size={} hex=<null>", size);
  }
  const std::size_t preview_len =
      std::min<std::size_t>(size, kMaxBinaryFormatBytes);
  const auto* bytes = static_cast<const std::byte*>(data);
  if (!readable(bytes, preview_len)) {
    return std::format("size={} hex=<unreadable>", size);
  }
  std::array<std::uint8_t, kMaxBinaryFormatBytes> local{};
  std::memcpy(local.data(), bytes, preview_len);
  std::string hex = FormatHexBytes(local.data(), preview_len);
  if (size > preview_len) {
    hex += std::format("...({}B)", size);
  }
  return std::format("size={} hex={}", size, hex);
}

std::string FormatRemoteIpAddressParam(const EspRemoteIpAddressRaw& ip) {
  if (ip.address_family == 1u) {  // WESP ESP_NETWORK_ADDRESS_FAMILY_IPV4
    return std::format("{}.{}.{}.{}", ip.address[0], ip.address[1],
                       ip.address[2], ip.address[3]);
  }
  if (ip.address_family == 2u) {  // WESP ESP_NETWORK_ADDRESS_FAMILY_IPV6
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < 8; ++i) {
      groups[i] = static_cast<std::uint16_t>(
          (static_cast<std::uint16_t>(ip.address[i * 2]) << 8u) |
          static_cast<std::uint16_t>(ip.address[i * 2 + 1]));
    }
    // RFC 5952 longest zero-run compression (>= 2 consecutive zero groups).
    std::size_t best_start = 8;
    std::size_t best_len = 0;
    for (std::size_t i = 0; i < 8;) {
      if (groups[i] != 0) {
        ++i;
        continue;
      }
      std::size_t j = i;
      while (j < 8 && groups[j] == 0) {
        ++j;
      }
      const std::size_t len = j - i;
      if (len >= 2 && len > best_len) {
        best_start = i;
        best_len = len;
      }
      i = j;
    }
    std::string out;
    for (std::size_t i = 0; i < 8;) {
      if (best_len >= 2 && i == best_start) {
        out += "::";
        i += best_len;
        continue;
      }
      if (!out.empty() && out.back() != ':') {
        out.push_back(':');
      }
      out += std::format("{:x}", groups[i]);
      ++i;
    }
    return out;
  }
  return std::format("family={} hex={}", ip.address_family,
                     FormatHexBytes(ip.address, sizeof(ip.address)));
}

std::string FormatEaDescriptorParam(const EspEaDescriptorRaw& desc,
                                    NotifyReadableFn readable) {
  const std::string ea_name = ReadBoundedCString(desc.ea_name, readable);
  const std::string val =
      FormatBoundedBufferParam(desc.ea_value, desc.ea_value_size, readable);
  return std::format("name=\"{}\" flags=0x{:02X} {}", ea_name, desc.flags, val);
}

std::string FormatEcpDescriptorParam(const EspEcpDescriptorRaw& desc,
                                     NotifyReadableFn readable) {
  const std::string guid_str = FormatGuidValue(desc.ecp);
  const std::string ctx = FormatBoundedBufferParam(
      desc.ecp_context, desc.ecp_context_size, readable);
  return std::format("ecp={} user_mode={} {}", guid_str,
                     desc.is_from_user_mode != 0 ? "true" : "false", ctx);
}

}  // namespace esptool::esp
