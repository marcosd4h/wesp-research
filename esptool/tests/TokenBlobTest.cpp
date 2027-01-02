#include <doctest.h>

#include "esp/PhntUser.h"
#include "ppl/TokenAttribute.h"

#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using esptool::ppl::DecodeWespPermissionBlob;
using esptool::ppl::EnablePrivilege;
using esptool::ppl::IsSystemAccount;
using esptool::ppl::IsValidWespPermissionValue;
using esptool::ppl::PrivilegeState;
using esptool::ppl::QueryPrivilege;
using esptool::ppl::QueryWespPermission;
using esptool::ppl::RequireSystemWithTcb;
using esptool::ppl::SetWespPermission;
using esptool::ppl::TokenAttributeState;
using esptool::ppl::WespClaimsV1;
using esptool::ppl::kMviClientGuidData1;
using esptool::ppl::kWespClaimFlagsDefault;
using esptool::ppl::kWespClaimsVersion1;
using esptool::ppl::kWespPermissionAttributeName;
using esptool::ppl::kWespPermissionFull;
using esptool::ppl::kWespPermissionRestricted;

namespace {

[[nodiscard]] bool Contains(std::string_view text, std::string_view needle) {
  return text.find(needle) != std::string_view::npos;
}

// RAII VirtualAlloc block preferring a 64-bit address whose upper uint32_t == 1
// (`0x00000001'xxxxxxxx`) so every embedded pointer contains `{0x01, 0x00, 0x00, 0x00}`.
class ScopedHighOnePage {
 public:
  ScopedHighOnePage() noexcept {
    // Prefer exact 0x00000001'40000000 first, then sweep the full 0x1'xxxxxxxx
    // 4-GiB window so embedded pointers deterministically carry upper dword 1.
    ptr_ = static_cast<std::byte*>(
        VirtualAlloc(reinterpret_cast<void*>(0x0000000140000000ULL), 4096,
                     MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (ptr_ == nullptr) {
      for (std::uint64_t candidate = 0x0000000100000000ULL;
           candidate < 0x00000001FF000000ULL; candidate += 0x01000000ULL) {
        ptr_ = static_cast<std::byte*>(
            VirtualAlloc(reinterpret_cast<void*>(candidate), 4096,
                         MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (ptr_ != nullptr) {
          break;
        }
      }
    }
    if (ptr_ == nullptr) {
      ptr_ = static_cast<std::byte*>(
          VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    }
  }
  ~ScopedHighOnePage() {
    if (ptr_ != nullptr) {
      VirtualFree(ptr_, 0, MEM_RELEASE);
    }
  }
  ScopedHighOnePage(const ScopedHighOnePage&) = delete;
  ScopedHighOnePage& operator=(const ScopedHighOnePage&) = delete;

  [[nodiscard]] std::byte* data() const noexcept { return ptr_; }
  [[nodiscard]] bool is_upper_dword_one() const noexcept {
    return ptr_ != nullptr &&
           ((reinterpret_cast<std::uintptr_t>(ptr_) >> 32u) == 1u);
  }

 private:
  std::byte* ptr_ = nullptr;
};

struct SyntheticAttrSpec {
  std::wstring name;
  USHORT value_type = TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING;
  ULONG flags = kWespClaimFlagsDefault;
  std::vector<std::byte> octet_bytes;
};

// Writes a self-contained TOKEN_SECURITY_ATTRIBUTES_INFORMATION layout at `base`
// with real in-buffer pointers (matching NtQueryInformationToken).
std::size_t WriteTokenAttributesBuffer(
    std::byte* base, std::span<const SyntheticAttrSpec> specs,
    USHORT version = TOKEN_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1) {
  std::memset(base, 0, 2048);
  std::size_t cursor = 0;

  auto align8 = [&](std::size_t v) noexcept { return (v + 7u) & ~std::size_t{7u}; };

  auto* header =
      reinterpret_cast<TOKEN_SECURITY_ATTRIBUTES_INFORMATION*>(base + cursor);
  cursor += sizeof(TOKEN_SECURITY_ATTRIBUTES_INFORMATION);
  cursor = align8(cursor);

  header->Version = version;
  header->AttributeCount = static_cast<ULONG>(specs.size());
  if (specs.empty()) {
    header->AttributeV1 = nullptr;
    return cursor;
  }

  auto* attrs = reinterpret_cast<TOKEN_SECURITY_ATTRIBUTE_V1*>(base + cursor);
  header->AttributeV1 = attrs;
  cursor += specs.size() * sizeof(TOKEN_SECURITY_ATTRIBUTE_V1);
  cursor = align8(cursor);

  for (std::size_t i = 0; i < specs.size(); ++i) {
    const SyntheticAttrSpec& spec = specs[i];
    TOKEN_SECURITY_ATTRIBUTE_V1& dst = attrs[i];

    const std::size_t name_bytes = spec.name.size() * sizeof(wchar_t);
    auto* name_dst = reinterpret_cast<wchar_t*>(base + cursor);
    if (name_bytes > 0) {
      std::memcpy(name_dst, spec.name.data(), name_bytes);
    }
    cursor += name_bytes + sizeof(wchar_t);
    cursor = align8(cursor);

    dst.Name.Length = static_cast<USHORT>(name_bytes);
    dst.Name.MaximumLength = static_cast<USHORT>(name_bytes + sizeof(wchar_t));
    dst.Name.Buffer = name_dst;
    dst.ValueType = spec.value_type;
    dst.Flags = spec.flags;
    dst.ValueCount = 1;

    auto* oct = reinterpret_cast<TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE*>(
        base + cursor);
    cursor += sizeof(TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE);
    cursor = align8(cursor);

    std::byte* payload_dst = base + cursor;
    if (!spec.octet_bytes.empty()) {
      std::memcpy(payload_dst, spec.octet_bytes.data(), spec.octet_bytes.size());
    }
    cursor += spec.octet_bytes.size();
    cursor = align8(cursor);

    oct->Value = payload_dst;
    oct->ValueLength = static_cast<ULONG>(spec.octet_bytes.size());
    dst.Values.OctetString = oct;
  }
  return cursor;
}

[[nodiscard]] std::vector<std::byte> MakeClaimsBytes(
    std::uint32_t permissions, std::uint32_t debug_attrs = 0,
    std::uint32_t version = kWespClaimsVersion1, std::uint32_t reserved = 0) {
  WespClaimsV1 claims{version, permissions, debug_attrs, reserved};
  std::vector<std::byte> out(sizeof(claims));
  std::memcpy(out.data(), &claims, sizeof(claims));
  return out;
}

}  // namespace

TEST_CASE("DecodeWespPermissionBlob empty span and zero-attribute header are absent") {
  TokenAttributeState out;
  REQUIRE(DecodeWespPermissionBlob({}, out));
  CHECK_FALSE(out.present);
  CHECK(out.permission == 0);

  ScopedHighOnePage page;
  REQUIRE(page.data() != nullptr);
  const std::size_t used = WriteTokenAttributesBuffer(page.data(), {});
  TokenAttributeState out_zero;
  REQUIRE(DecodeWespPermissionBlob(std::span<const std::byte>(page.data(), used),
                                   out_zero));
  CHECK_FALSE(out_zero.present);
  CHECK(out_zero.permission == 0);
}

TEST_CASE("DecodeWespPermissionBlob ignores 0x00000001'xxxxxxxx pointers on unrelated attributes") {
  ScopedHighOnePage page;
  REQUIRE(page.data() != nullptr);
  REQUIRE(page.is_upper_dword_one());

  // Unrelated attribute whose Name.Buffer, Values.OctetString, and Value
  // pointers all have upper uint32_t == 0x00000001 (bytes 01 00 00 00) AND
  // whose payload also contains {1, 2, 0, 0}.
  SyntheticAttrSpec unrelated;
  unrelated.name = L"TSA://ProcUnique";
  unrelated.flags = 0x20;
  unrelated.octet_bytes = MakeClaimsBytes(kWespPermissionFull, 1);

  const SyntheticAttrSpec specs[] = {unrelated};
  const std::size_t used = WriteTokenAttributesBuffer(page.data(), specs);

  const auto* hdr = reinterpret_cast<const TOKEN_SECURITY_ATTRIBUTES_INFORMATION*>(
      page.data());
  REQUIRE(hdr->AttributeV1 != nullptr);
  CHECK((reinterpret_cast<std::uintptr_t>(hdr->AttributeV1) >> 32u) == 1u);
  CHECK((reinterpret_cast<std::uintptr_t>(hdr->AttributeV1[0].Name.Buffer) >>
         32u) == 1u);
  CHECK((reinterpret_cast<std::uintptr_t>(
             hdr->AttributeV1[0].Values.OctetString) >>
         32u) == 1u);

  TokenAttributeState out;
  REQUIRE(DecodeWespPermissionBlob(std::span<const std::byte>(page.data(), used),
                                   out));
  CHECK_FALSE(out.present);
  CHECK(out.permission == 0);
}

TEST_CASE("DecodeWespPermissionBlob decodes WESP_CLAIMS_V1 fields and Flags 0x41 by struct offsets") {
  ScopedHighOnePage page;
  REQUIRE(page.data() != nullptr);

  SyntheticAttrSpec first_unrelated;
  first_unrelated.name = L"WIN://SYSAPPID";
  first_unrelated.octet_bytes = MakeClaimsBytes(99, 0);

  SyntheticAttrSpec wesp_claim;
  wesp_claim.name = L"wesp://permission";  // Case-insensitive ordinal match
  wesp_claim.flags = kWespClaimFlagsDefault;
  wesp_claim.octet_bytes = MakeClaimsBytes(kWespPermissionFull, 1, 1, 0);

  const SyntheticAttrSpec specs[] = {first_unrelated, wesp_claim};
  const std::size_t used = WriteTokenAttributesBuffer(page.data(), specs);

  TokenAttributeState out;
  REQUIRE(DecodeWespPermissionBlob(std::span<const std::byte>(page.data(), used),
                                   out));
  CHECK(out.present);
  CHECK(out.version == 1u);
  CHECK(out.permission == kWespPermissionFull);
  CHECK(out.debug_attributes == 1u);
  CHECK(out.flags == 0x41u);
  CHECK(Contains(out.Describe(), "flags=0x41"));
  CHECK(Contains(out.Describe(), "debug=1"));
}

TEST_CASE("DecodeWespPermissionBlob rejects truncated headers, wrong Version, out-of-bounds pointers, and non-16B claims") {
  // 1. Truncated header (< 16 bytes)
  std::vector<std::byte> tiny(8, std::byte{1});
  TokenAttributeState out;
  CHECK_FALSE(DecodeWespPermissionBlob(tiny, out));

  ScopedHighOnePage page;
  REQUIRE(page.data() != nullptr);

  // 2. Wrong header Version (2 != 1)
  {
    const std::size_t used = WriteTokenAttributesBuffer(page.data(), {}, 2);
    CHECK_FALSE(DecodeWespPermissionBlob(
        std::span<const std::byte>(page.data(), used), out));
  }

  // 3. Out-of-bounds AttributeV1 pointer
  {
    const std::size_t used = WriteTokenAttributesBuffer(page.data(), {});
    auto* hdr =
        reinterpret_cast<TOKEN_SECURITY_ATTRIBUTES_INFORMATION*>(page.data());
    hdr->AttributeCount = 1;
    hdr->AttributeV1 =
        reinterpret_cast<PTOKEN_SECURITY_ATTRIBUTE_V1>(page.data() + 4096);
    CHECK_FALSE(DecodeWespPermissionBlob(
        std::span<const std::byte>(page.data(), used), out));
  }

  // 4. ValueLength != 16 on WESP://Permission
  {
    SyntheticAttrSpec bad_len;
    bad_len.name = kWespPermissionAttributeName;
    bad_len.octet_bytes.assign(12, std::byte{1});
    const SyntheticAttrSpec specs[] = {bad_len};
    const std::size_t used = WriteTokenAttributesBuffer(page.data(), specs);
    CHECK_FALSE(DecodeWespPermissionBlob(
        std::span<const std::byte>(page.data(), used), out));
  }

  // 5. Wrong WespClaimsV1.version (2 != 1)
  {
    SyntheticAttrSpec bad_ver;
    bad_ver.name = kWespPermissionAttributeName;
    bad_ver.octet_bytes = MakeClaimsBytes(kWespPermissionRestricted, 0, 2);
    const SyntheticAttrSpec specs[] = {bad_ver};
    const std::size_t used = WriteTokenAttributesBuffer(page.data(), specs);
    CHECK_FALSE(DecodeWespPermissionBlob(
        std::span<const std::byte>(page.data(), used), out));
  }
}

TEST_CASE("SetWespPermission rejects 0x4D564900 (MVI ClientGuid.Data1) and out-of-range claim values fail-closed") {
  CHECK(IsValidWespPermissionValue(kWespPermissionRestricted));
  CHECK(IsValidWespPermissionValue(kWespPermissionFull));
  CHECK_FALSE(IsValidWespPermissionValue(0u));
  CHECK_FALSE(IsValidWespPermissionValue(3u));
  CHECK_FALSE(IsValidWespPermissionValue(kMviClientGuidData1));

  std::string error;
  CHECK_FALSE(SetWespPermission(kMviClientGuidData1, error));
  CHECK(Contains(error, "only 1=restricted or 2=full is valid"));
  CHECK_FALSE(SetWespPermission(0u, error));
  CHECK_FALSE(SetWespPermission(99u, error));
}

TEST_CASE("QueryPrivilege SE_CHANGE_NOTIFY_NAME matches the current token") {
  const PrivilegeState state = QueryPrivilege(SE_CHANGE_NOTIFY_NAME);

  HANDLE raw = nullptr;
  REQUIRE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw));
  const esptool::UniqueHandle token(raw);

  LUID luid{};
  const BOOL looked_up =
      LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &luid);

  bool found_in_token = false;
  DWORD attrs = 0;
  if (looked_up != FALSE) {
    DWORD needed = 0;
    GetTokenInformation(token.get(), TokenPrivileges, nullptr, 0, &needed);
    REQUIRE(needed > 0);
    std::vector<std::byte> buffer(needed);
    REQUIRE(GetTokenInformation(token.get(), TokenPrivileges, buffer.data(),
                                needed, &needed) != FALSE);
    const auto* privileges =
        reinterpret_cast<const TOKEN_PRIVILEGES*>(buffer.data());
    for (DWORD index = 0; index < privileges->PrivilegeCount; ++index) {
      const LUID_AND_ATTRIBUTES& entry = privileges->Privileges[index];
      if (entry.Luid.LowPart == luid.LowPart &&
          entry.Luid.HighPart == luid.HighPart) {
        found_in_token = true;
        attrs = entry.Attributes;
        break;
      }
    }
  }

  CHECK(state.present == found_in_token);
  if (found_in_token) {
    const bool enabled_in_token = (attrs & SE_PRIVILEGE_ENABLED) != 0;
    CHECK(state.enabled == enabled_in_token);
  }
}

TEST_CASE("QueryWespPermission sets queried or a nonempty error") {
  TokenAttributeState state;
  std::string error;
  const bool ok = QueryWespPermission(state, error);
  if (ok) {
    CHECK(state.queried);
    CHECK(error.empty());
  } else {
    CHECK_FALSE(error.empty());
  }
}

TEST_CASE("RequireSystemWithTcb fails without SYSTEM and checks TCB when SYSTEM") {
  std::string error;
  if (!IsSystemAccount()) {
    CHECK_FALSE(RequireSystemWithTcb(error));
    CHECK(Contains(error, "SYSTEM"));
    CHECK(error ==
          "this command requires a process launched as NT AUTHORITY\\SYSTEM");
  } else {
    const PrivilegeState tcb = QueryPrivilege(SE_TCB_NAME);
    const bool ok = RequireSystemWithTcb(error);
    if (tcb.present) {
      if (!ok) {
        CHECK(Contains(error, "SeTcbPrivilege"));
      } else {
        CHECK(error.empty());
      }
    } else {
      CHECK_FALSE(ok);
      CHECK(Contains(error, "SeTcbPrivilege"));
    }
  }
}

TEST_CASE("EnablePrivilege rejects a nonsense privilege name") {
  std::string error;
  CHECK_FALSE(EnablePrivilege(L"SeNotARealPrivilegeNameForEsptool", error));
  CHECK(error.find("LookupPrivilegeValue failed") == 0);
}

TEST_CASE("Permission decoding accepts version 1 claims of at least 16 bytes and rejects shorter inputs") {
  ScopedHighOnePage page;
  REQUIRE(page.data() != nullptr);

  // Extended 24-byte v1 claim payload (16B WespClaimsV1 + 8B trailing extension)
  // must decode cleanly.
  SyntheticAttrSpec ext_claim;
  ext_claim.name = kWespPermissionAttributeName;
  ext_claim.flags = kWespClaimFlagsDefault;
  ext_claim.octet_bytes = MakeClaimsBytes(kWespPermissionRestricted, 1, 1, 0);
  ext_claim.octet_bytes.resize(24, std::byte{0xAA});

  const SyntheticAttrSpec specs[] = {ext_claim};
  const std::size_t used = WriteTokenAttributesBuffer(page.data(), specs);
  TokenAttributeState out;
  REQUIRE(DecodeWespPermissionBlob(std::span<const std::byte>(page.data(), used),
                                   out));
  CHECK(out.present);
  CHECK(out.version == 1u);
  CHECK(out.permission == kWespPermissionRestricted);
  CHECK(out.debug_attributes == 1u);

  // Truncated 15-byte claim payload is still rejected.
  SyntheticAttrSpec short_claim;
  short_claim.name = kWespPermissionAttributeName;
  short_claim.octet_bytes.assign(15, std::byte{1});
  const SyntheticAttrSpec short_specs[] = {short_claim};
  const std::size_t short_used =
      WriteTokenAttributesBuffer(page.data(), short_specs);
  CHECK_FALSE(DecodeWespPermissionBlob(
      std::span<const std::byte>(page.data(), short_used), out));
}
