#include <Windows.h>
#include <sddl.h>
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "esp/EspNotifyAbi.h"
#include "esp/EspPropertyDecode.h"
#include "esp/EspRefAbi.h"
#include "esp/EspRuleAbi.h"

namespace {

struct BoundedRegion {
  const std::byte* begin = nullptr;
  const std::byte* end = nullptr;
};

BoundedRegion g_region{};

[[nodiscard]] bool BoundedReadable(const std::byte* ptr,
                                   std::size_t size) noexcept {
  if (ptr == nullptr || size == 0 || g_region.begin == nullptr) {
    return false;
  }
  const auto* last = ptr + size;
  return ptr >= g_region.begin && last <= g_region.end && last >= ptr;
}

}  // namespace

TEST_CASE("All 33 ESP_VARIANT_TYPE inline accessors and DecodeEspProperty enforce exact ABI widths") {
  using namespace esptool::esp;

  // 0 = ERROR (inline 4B HRESULT) + propagation through non-Error accessors
  {
    EspPropertyRaw raw{6, static_cast<std::uint32_t>(EspVariantType::Error),
                       0xFFFFFFFF80070005ULL};
    EspResult err = kOk;
    CHECK(EspGetPropertyError(&raw, &err) == kOk);
    CHECK(err == kAccessDenied);

    std::uint32_t dummy_u32 = 0;
    CHECK(EspGetPropertyUint32(&raw, &dummy_u32) == kAccessDenied);

    const DecodedEspProperty dec = DecodeEspProperty(raw, "Process");
    CHECK_FALSE(dec.ok);
    CHECK(dec.status == kAccessDenied);
    CHECK(dec.type_name == "ERROR");
    CHECK(dec.formatted_value.find("0x80070005") != std::string::npos);
  }

  // 2 = BOOL: MUST read full 4-byte BOOL at +8..+11 (NOT 1 byte!)
  {
    // Byte +8 is 0x00, byte +9 is 0x01 -> 4-byte BOOL is 0x00000100 (TRUE!)
    EspPropertyRaw b_true{3, static_cast<std::uint32_t>(EspVariantType::Bool),
                          0x0000000000000100ULL};
    BOOL out_b = FALSE;
    REQUIRE(EspGetPropertyBool(&b_true, &out_b) == kOk);
    CHECK(out_b == TRUE);

    const DecodedEspProperty dec_true = DecodeEspProperty(b_true, "Thread");
    REQUIRE(dec_true.ok);
    CHECK(dec_true.bool_value);
    CHECK(dec_true.formatted_value == "true");
    CHECK(dec_true.json_value == "true");

    // Upper 32 bits dirty, low 32 bits zero -> 4-byte BOOL is 0 (FALSE!)
    EspPropertyRaw b_false{3, static_cast<std::uint32_t>(EspVariantType::Bool),
                           0xDEADBEEF00000000ULL};
    REQUIRE(EspGetPropertyBool(&b_false, &out_b) == kOk);
    CHECK(out_b == FALSE);
    const DecodedEspProperty dec_false = DecodeEspProperty(b_false, "Thread");
    REQUIRE(dec_false.ok);
    CHECK_FALSE(dec_false.bool_value);
    CHECK(dec_false.formatted_value == "false");
  }

  // 3 = UINT8 & 14 = SIGNING_LEVEL: exact 1-byte at +8, ignoring +9..+15
  {
    EspPropertyRaw u8_prop{1, static_cast<std::uint32_t>(EspVariantType::Uint8),
                           0xFFFFFFFFFFFFFFABULL};
    std::uint8_t u8 = 0;
    REQUIRE(EspGetPropertyUint8(&u8_prop, &u8) == kOk);
    CHECK(u8 == 0xABu);
    CHECK(DecodeEspProperty(u8_prop).u64_value == 0xABu);

    EspPropertyRaw sl_prop{
        15, static_cast<std::uint32_t>(EspVariantType::SigningLevel),
        0xCAFEBABEFFFFFF0CULL};
    std::uint8_t sl = 0;
    REQUIRE(EspGetPropertySigningLevel(&sl_prop, &sl) == kOk);
    CHECK(sl == 0x0Cu);
    const DecodedEspProperty dec_sl = DecodeEspProperty(sl_prop, "Process");
    REQUIRE(dec_sl.ok);
    CHECK(dec_sl.u64_value == 0x0Cu);
  }

  // Remaining inline scalar variant types: 4,5,6,7,9,10,13,22,25,26,27,28,29,30,31,32
  {
    EspPropertyRaw p_u16{1, static_cast<std::uint32_t>(EspVariantType::Uint16),
                         0xFFFF1234ULL};
    std::uint16_t v_u16 = 0;
    REQUIRE(EspGetPropertyUint16(&p_u16, &v_u16) == kOk);
    CHECK(v_u16 == 0x1234u);
    CHECK(DecodeEspProperty(p_u16).u64_value == 0x1234u);

    EspPropertyRaw p_u32{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                         0xAAAA00001388ULL};
    std::uint32_t v_u32 = 0;
    REQUIRE(EspGetPropertyUint32(&p_u32, &v_u32) == kOk);
    CHECK(v_u32 == 5000u);
    CHECK(DecodeEspProperty(p_u32, "Process").u64_value == 5000u);

    EspPropertyRaw p_u64{1, static_cast<std::uint32_t>(EspVariantType::Uint64),
                         0x0123456789ABCDEFULL};
    std::uint64_t v_u64 = 0;
    REQUIRE(EspGetPropertyUint64(&p_u64, &v_u64) == kOk);
    CHECK(v_u64 == 0x0123456789ABCDEFULL);
    CHECK(DecodeEspProperty(p_u64).u64_value == 0x0123456789ABCDEFULL);

    EspPropertyRaw p_i32{1, static_cast<std::uint32_t>(EspVariantType::Int32),
                         static_cast<std::uint32_t>(-42)};
    std::int32_t v_i32 = 0;
    REQUIRE(EspGetPropertyInt32(&p_i32, &v_i32) == kOk);
    CHECK(v_i32 == -42);
    CHECK(DecodeEspProperty(p_i32).i64_value == -42);

    EspPropertyRaw p_nt{4, static_cast<std::uint32_t>(EspVariantType::NtStatus),
                        0xC0000022ULL};
    std::int32_t v_nt = 0;
    REQUIRE(EspGetPropertyNtStatus(&p_nt, &v_nt) == kOk);
    CHECK(static_cast<std::uint32_t>(v_nt) == 0xC0000022u);
    CHECK(DecodeEspProperty(p_nt, "Process")
              .formatted_value.starts_with("0xC0000022"));

    FILETIME ft_in{0x80000000u, 0x01DB0000u};
    std::uint64_t ft_raw =
        (static_cast<std::uint64_t>(ft_in.dwHighDateTime) << 32) |
        ft_in.dwLowDateTime;
    EspPropertyRaw p_ft{
        2, static_cast<std::uint32_t>(EspVariantType::FileTime), ft_raw};
    FILETIME ft_out{};
    REQUIRE(EspGetPropertyFileTime(&p_ft, &ft_out) == kOk);
    CHECK(ft_out.dwLowDateTime == ft_in.dwLowDateTime);
    CHECK(ft_out.dwHighDateTime == ft_in.dwHighDateTime);
    CHECK(DecodeEspProperty(p_ft, "Process").ok);

    EspPropertyRaw p_usn{8, static_cast<std::uint32_t>(EspVariantType::Usn),
                         987654321ULL};
    std::int64_t v_usn = 0;
    REQUIRE(EspGetPropertyUsn(&p_usn, &v_usn) == kOk);
    CHECK(v_usn == 987654321LL);
    CHECK(DecodeEspProperty(p_usn, "File").i64_value == 987654321LL);

    // Explicitly exercise all 9 typed enum T* inline accessors (22, 25..32)
    // with dirty upper 32 bits to verify exact 4-byte extraction.
    constexpr std::uint64_t kDirtyHi = 0xCAFEBABE00000000ULL;
    std::uint32_t out_enum = 0;

    EspPropertyRaw p_imp{3,
                         static_cast<std::uint32_t>(
                             EspVariantType::ImpersonationLevel),
                         kDirtyHi | 2u};
    REQUIRE(EspGetPropertyImpersonationLevel(&p_imp, &out_enum) == kOk);
    CHECK(out_enum == 2u);
    CHECK(DecodeEspProperty(p_imp, "Token").u64_value == 2u);

    EspPropertyRaw p_tt{2,
                        static_cast<std::uint32_t>(EspVariantType::TokenType),
                        kDirtyHi | 1u};
    REQUIRE(EspGetPropertyTokenType(&p_tt, &out_enum) == kOk);
    CHECK(out_enum == 1u);
    CHECK(DecodeEspProperty(p_tt, "Token").u64_value == 1u);

    EspPropertyRaw p_tet{
        10, static_cast<std::uint32_t>(EspVariantType::TokenElevationType),
        kDirtyHi | 2u};
    REQUIRE(EspGetPropertyTokenElevationType(&p_tet, &out_enum) == kOk);
    CHECK(out_enum == 2u);
    CHECK(DecodeEspProperty(p_tet, "Token").u64_value == 2u);

    EspPropertyRaw p_txo{
        3, static_cast<std::uint32_t>(EspVariantType::TransactionOutcome),
        kDirtyHi | 1u};
    REQUIRE(EspGetPropertyTransactionOutcome(&p_txo, &out_enum) == kOk);
    CHECK(out_enum == 1u);
    CHECK(DecodeEspProperty(p_txo, "Ktm").u64_value == 1u);

    EspPropertyRaw p_txs{
        2, static_cast<std::uint32_t>(EspVariantType::TransactionState),
        kDirtyHi | 1u};
    REQUIRE(EspGetPropertyTransactionState(&p_txs, &out_enum) == kOk);
    CHECK(out_enum == 1u);
    CHECK(DecodeEspProperty(p_txs, "Ktm").u64_value == 1u);

    EspPropertyRaw p_bus{
        7, static_cast<std::uint32_t>(EspVariantType::StorageBusType),
        kDirtyHi | 11u};
    REQUIRE(EspGetPropertyStorageBusType(&p_bus, &out_enum) == kOk);
    CHECK(out_enum == 11u);
    CHECK(DecodeEspProperty(p_bus, "Disk").u64_value == 11u);

    EspPropertyRaw p_dev{
        2, static_cast<std::uint32_t>(EspVariantType::DeviceType),
        kDirtyHi | 7u};
    REQUIRE(EspGetPropertyDeviceType(&p_dev, &out_enum) == kOk);
    CHECK(out_enum == 7u);
    CHECK(DecodeEspProperty(p_dev, "Volume").u64_value == 7u);

    EspPropertyRaw p_sub{
        19,
        static_cast<std::uint32_t>(EspVariantType::SubsystemInformationType),
        kDirtyHi | 1u};
    REQUIRE(EspGetPropertySubsystemInformationType(&p_sub, &out_enum) == kOk);
    CHECK(out_enum == 1u);
    CHECK(DecodeEspProperty(p_sub, "Process").u64_value == 1u);

    EspPropertyRaw p_fot{
        28, static_cast<std::uint32_t>(EspVariantType::FoTargetObjectType),
        kDirtyHi | 1u};
    REQUIRE(EspGetPropertyFoTargetObjectType(&p_fot, &out_enum) == kOk);
    CHECK(out_enum == 1u);
    CHECK(DecodeEspProperty(p_fot, "FileObject").u64_value == 1u);

    // Out-of-range variant tag (33) fails closed.
    EspPropertyRaw p_invalid{1, 33u, 0ULL};
    CHECK(EspGetPropertyUint32(&p_invalid, &out_enum) == kInvalidArg);
    CHECK_FALSE(DecodeEspProperty(p_invalid).ok);

    // DecodeEspPropertyArray decodes multi-element arenas cleanly.
    const std::array<EspPropertyRaw, 2> batch = {{p_imp, p_fot}};
    const auto batch_dec = DecodeEspPropertyArray(batch.data(), 2, "FileObject");
    REQUIRE(batch_dec.size() == 2);
    CHECK(batch_dec[0].ok);
    CHECK(batch_dec[1].ok);
  }
}

TEST_CASE("All 8 shallow pointer (T*) and 5 double-pointer (T**) security accessors decode cleanly") {
  using namespace esptool::esp;

  // 1 = CONTEXT_KEY_INFO (32B)
  {
    const wchar_t kVal[] = L"ctx_val";
    EspContextKeyInfoRaw cki{};
    cki.key_id = 5;
    cki.lifetime = 1;
    cki.value_type = kContextKeyValueUnicodeString;
    cki.value.unicode_string.byte_length = 7 * sizeof(wchar_t);
    cki.value.unicode_string.buffer = kVal;
    EspPropertyRaw prop{MakeContextKeyPropertyId(5),
                        static_cast<std::uint32_t>(EspVariantType::ContextKeyInfo),
                        reinterpret_cast<std::uintptr_t>(&cki)};
    EspContextKeyInfoRaw out{};
    REQUIRE(EspGetPropertyContextKeyInfo(&prop, &out) == kOk);
    CHECK(out.key_id == 5);
    const DecodedEspProperty dec = DecodeEspProperty(prop, "Process");
    REQUIRE(dec.ok);
    CHECK(dec.formatted_value.find("ctx_val") != std::string::npos);
  }

  // 8 = UNICODE_STRING (16B): exact byte_length slicing without NUL terminator + > MAX_PATH non-ASCII
  {
    // Non-NUL-terminated 5-wchar buffer followed immediately by unmapped/unreadable boundary
    const std::array<wchar_t, 6> raw_chars = {L'A', L'B', L'C', L'D', L'E', L'X'};
    g_region.begin = reinterpret_cast<const std::byte*>(raw_chars.data());
    g_region.end = g_region.begin + 10;  // Strictly 10 bytes (5 wchars); 6th wchar is out of bounds!

    EspUnicodeStringRaw us{};
    us.byte_length = 10;
    us.buffer = raw_chars.data();

    std::vector<std::byte> us_arena(sizeof(EspUnicodeStringRaw));
    std::memcpy(us_arena.data(), &us, sizeof(us));
    // Expand region to cover a contiguous arena holding [10B chars | pad | 16B EspUnicodeStringRaw]
    std::vector<std::byte> arena(64, std::byte{0xCC});
    std::memcpy(arena.data(), raw_chars.data(), 10);
    auto* arena_us = reinterpret_cast<EspUnicodeStringRaw*>(arena.data() + 16);
    arena_us->byte_length = 10;
    arena_us->pad0 = 0;
    arena_us->pad1 = 0;
    arena_us->buffer = reinterpret_cast<const wchar_t*>(arena.data());

    // Restrict readable strictly to [0..10) U [16..32) so reading byte 10 fails!
    auto strict_readable = [](const std::byte* p, std::size_t sz) noexcept -> bool {
      const auto* b = g_region.begin;
      const bool in_chars = (p >= b && (p + sz) <= (b + 10));
      const bool in_hdr = (p >= (b + 16) && (p + sz) <= (b + 32));
      return in_chars || in_hdr;
    };
    g_region.begin = arena.data();

    EspPropertyRaw prop{20,
                        static_cast<std::uint32_t>(EspVariantType::UnicodeString),
                        reinterpret_cast<std::uintptr_t>(arena_us)};
    EspUnicodeStringRaw out_us{};
    REQUIRE(EspGetPropertyUnicodeString(&prop, &out_us, strict_readable) == kOk);
    CHECK(out_us.byte_length == 10);
    const DecodedEspProperty dec =
        DecodeEspProperty(prop, "Process", strict_readable);
    REQUIRE(dec.ok);
    CHECK(dec.is_string);
    CHECK(dec.string_value == "ABCDE");

    // 0-length string with non-null, unreadable buffer decodes cleanly to ""
    // without touching `buffer` at all.
    std::vector<std::byte> zero_arena(32, std::byte{0xCC});
    auto* zero_hdr = reinterpret_cast<EspUnicodeStringRaw*>(zero_arena.data());
    zero_hdr->byte_length = 0;
    zero_hdr->pad0 = 0;
    zero_hdr->pad1 = 0;
    zero_hdr->buffer =
        reinterpret_cast<const wchar_t*>(zero_arena.data() + 16);
    g_region.begin = zero_arena.data();
    auto header_only_readable = [](const std::byte* p,
                                   std::size_t sz) noexcept -> bool {
      const auto* b = g_region.begin;
      return p >= b && (p + sz) <= (b + sizeof(EspUnicodeStringRaw));
    };
    EspPropertyRaw zero_prop{
        20, static_cast<std::uint32_t>(EspVariantType::UnicodeString),
        reinterpret_cast<std::uintptr_t>(zero_hdr)};
    const DecodedEspProperty dec_zero =
        DecodeEspProperty(zero_prop, "Process", header_only_readable);
    REQUIRE(dec_zero.ok);
    CHECK(dec_zero.is_string);
    CHECK(dec_zero.string_value.empty());

    // > MAX_PATH (1024 wchars = 2048 bytes) non-NUL-terminated non-ASCII UTF-16
    // (\u00E9\u4E2D\u6587) followed immediately by non-NUL sentinel outside
    // the readable boundary so reading 1 byte past byte_length fails!
    std::wstring long_nt = L"\\Device\\HarddiskVolume4\\";
    while (long_nt.size() < 1016) {
      long_nt += L"dir_\u00E9\u4E2D\u6587\\";
    }
    long_nt.resize(1024, L'z');
    constexpr std::size_t kLongBytes = 1024 * sizeof(wchar_t);
    std::vector<std::byte> long_arena(kLongBytes + 32, std::byte{0x58});
    std::memcpy(long_arena.data(), long_nt.data(), kLongBytes);
    // Explicitly stamp non-zero sentinel wchar immediately at +2048 (no NUL!).
    const wchar_t sentinel = L'X';
    std::memcpy(long_arena.data() + kLongBytes, &sentinel, sizeof(sentinel));
    auto* long_us =
        reinterpret_cast<EspUnicodeStringRaw*>(long_arena.data() + kLongBytes + 16);
    long_us->byte_length = static_cast<std::uint16_t>(kLongBytes);
    long_us->pad0 = 0;
    long_us->pad1 = 0;
    long_us->buffer = reinterpret_cast<const wchar_t*>(long_arena.data());

    g_region.begin = long_arena.data();
    auto long_strict_readable = [](const std::byte* p,
                                   std::size_t sz) noexcept -> bool {
      const auto* b = g_region.begin;
      const bool in_chars = (p >= b && (p + sz) <= (b + 2048));
      const bool in_hdr = (p >= (b + 2064) && (p + sz) <= (b + 2080));
      return in_chars || in_hdr;
    };
    EspPropertyRaw long_prop{
        1, static_cast<std::uint32_t>(EspVariantType::UnicodeString),
        reinterpret_cast<std::uintptr_t>(long_us)};
    const DecodedEspProperty dec_long =
        DecodeEspProperty(long_prop, "FileObject", long_strict_readable);
    REQUIRE(dec_long.ok);
    CHECK(dec_long.string_value.size() > 1024);
    CHECK(dec_long.string_value.back() == 'z');
    CHECK(dec_long.string_value.find("\xC3\xA9\xE4\xB8\xAD\xE6\x96\x87") !=
          std::string::npos);
  }

  // 11 = MEMORY_ADDRESS_BASIC (48B), 12 = FILE_ID_128 (16B), 15 = EA_LIST (16B),
  // 17 = BUFFER (16B), 18 = STRING_LIST (16B), 19 = GUID (16B)
  {
    EspMemoryAddressBasicRaw mem{};
    mem.base_address = 0x7FF600000000ULL;
    mem.allocation_base = 0x7FF600000000ULL;
    mem.region_size = 0x4000;
    mem.state = 0x1000;
    mem.protect = 0x20;
    mem.type = 0x1000000;
    EspPropertyRaw p_mem{
        5, static_cast<std::uint32_t>(EspVariantType::MemoryAddressBasic),
        reinterpret_cast<std::uintptr_t>(&mem)};
    EspMemoryAddressBasicRaw out_mem{};
    REQUIRE(EspGetPropertyMemoryAddressBasic(&p_mem, &out_mem) == kOk);
    CHECK(out_mem.region_size == 0x4000);
    CHECK(DecodeEspProperty(p_mem, "Thread").ok);

    EspFileId128Raw fid{};
    fid.identifier[0] = 0xAA;
    fid.identifier[15] = 0x55;
    EspPropertyRaw p_fid{3, static_cast<std::uint32_t>(EspVariantType::FileId128),
                         reinterpret_cast<std::uintptr_t>(&fid)};
    EspFileId128Raw out_fid{};
    REQUIRE(EspGetPropertyFileId128(&p_fid, &out_fid) == kOk);
    CHECK(out_fid.identifier[0] == 0xAA);
    CHECK(DecodeEspProperty(p_fid, "File").formatted_value.starts_with("aa"));

    const char ea_name[] = "$Kernel.Purge";
    const std::uint8_t ea_val[] = {1, 2, 3, 4};
    EspEaDescriptorRaw ea_desc{};
    ea_desc.flags = 0x80;
    ea_desc.ea_name = ea_name;
    ea_desc.ea_value_size = sizeof(ea_val);
    ea_desc.ea_value = ea_val;
    EspEaListRaw ea_list{1, 0, &ea_desc};
    EspPropertyRaw p_ea{7, static_cast<std::uint32_t>(EspVariantType::EaList),
                        reinterpret_cast<std::uintptr_t>(&ea_list)};
    EspEaListRaw out_ea{};
    REQUIRE(EspGetPropertyEaList(&p_ea, &out_ea) == kOk);
    CHECK(out_ea.descriptors_count == 1);
    CHECK(DecodeEspProperty(p_ea, "File").formatted_value.find("$Kernel.Purge") !=
          std::string::npos);

    const std::array<std::uint8_t, 4> buf_bytes = {0xDE, 0xAD, 0xBE, 0xEF};
    EspBufferRaw buf{4, 0, buf_bytes.data()};
    EspPropertyRaw p_buf{16, static_cast<std::uint32_t>(EspVariantType::Buffer),
                         reinterpret_cast<std::uintptr_t>(&buf)};
    EspBufferRaw out_buf{};
    REQUIRE(EspGetPropertyBuffer(&p_buf, &out_buf) == kOk);
    CHECK(DecodeEspProperty(p_buf, "Process").formatted_value.find("deadbeef") !=
          std::string::npos);

    const wchar_t s0[] = L"alpha";
    const wchar_t s1[] = L"beta";
    const std::array<EspUnicodeStringRaw, 2> strs = {{
        {10, 0, 0, s0},
        {8, 0, 0, s1},
    }};
    EspStringListRaw sl{2, 0, strs.data()};
    EspPropertyRaw p_sl{5, static_cast<std::uint32_t>(EspVariantType::StringList),
                        reinterpret_cast<std::uintptr_t>(&sl)};
    EspStringListRaw out_sl{};
    REQUIRE(EspGetPropertyStringList(&p_sl, &out_sl) == kOk);
    const DecodedEspProperty dec_sl = DecodeEspProperty(p_sl, "RegistryKey");
    REQUIRE(dec_sl.ok);
    REQUIRE(dec_sl.string_list.size() == 2);
    CHECK(dec_sl.string_list[0] == "alpha");
    CHECK(dec_sl.string_list[1] == "beta");

    Guid g{0x11223344u, 0x5566u, 0x7788u, {1, 2, 3, 4, 5, 6, 7, 8}};
    EspPropertyRaw p_guid{4, static_cast<std::uint32_t>(EspVariantType::Guid),
                          reinterpret_cast<std::uintptr_t>(&g)};
    Guid out_g{};
    REQUIRE(EspGetPropertyGuid(&p_guid, &out_g) == kOk);
    CHECK(out_g == g);
    CHECK(DecodeEspProperty(p_guid, "Volume").formatted_value.find("11223344") !=
          std::string::npos);
  }

  // 5 Security T** pointers: 16=SD**, 20=ACL** (null + valid), 21=SID**, 23=PRIVS**, 24=GROUPS**
  {
    // 16 = SECURITY_DESCRIPTOR**
    PSECURITY_DESCRIPTOR raw_sd = nullptr;
    ULONG sd_size = 0;
    REQUIRE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;GA;;;SY)", SDDL_REVISION_1, &raw_sd, &sd_size));
    EspPropertyRaw p_sd{
        3, static_cast<std::uint32_t>(EspVariantType::SecurityDescriptor),
        reinterpret_cast<std::uintptr_t>(raw_sd)};
    const SECURITY_DESCRIPTOR* out_sd = nullptr;
    REQUIRE(EspGetPropertySecurityDescriptor(&p_sd, &out_sd) == kOk);
    CHECK(out_sd == raw_sd);
    const DecodedEspProperty dec_sd = DecodeEspProperty(p_sd, "File");
    CHECK(dec_sd.ok);
    CHECK(dec_sd.formatted_value.find("SY") != std::string::npos);

    // 20 = ACL**: BOTH nullptr (Token:1 null DACL -> S_OK, is_null=true) AND valid ACL
    EspPropertyRaw p_null_acl{
        1, static_cast<std::uint32_t>(EspVariantType::Acl), 0};
    const ACL* out_acl = reinterpret_cast<const ACL*>(0x1);
    REQUIRE(EspGetPropertyAcl(&p_null_acl, &out_acl) == kOk);
    CHECK(out_acl == nullptr);
    const DecodedEspProperty dec_null_acl = DecodeEspProperty(p_null_acl, "Token");
    CHECK(dec_null_acl.ok);
    CHECK(dec_null_acl.is_null);
    CHECK(dec_null_acl.json_value == "null");

    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL valid_dacl = nullptr;
    REQUIRE(GetSecurityDescriptorDacl(raw_sd, &dacl_present, &valid_dacl,
                                      &dacl_defaulted));
    REQUIRE(valid_dacl != nullptr);
    EspPropertyRaw p_acl{1, static_cast<std::uint32_t>(EspVariantType::Acl),
                         reinterpret_cast<std::uintptr_t>(valid_dacl)};
    REQUIRE(EspGetPropertyAcl(&p_acl, &out_acl) == kOk);
    CHECK(out_acl == valid_dacl);
    CHECK(DecodeEspProperty(p_acl, "Token").ok);

    // 21 = SID**
    PSID owner_sid = nullptr;
    BOOL owner_defaulted = FALSE;
    REQUIRE(GetSecurityDescriptorOwner(raw_sd, &owner_sid, &owner_defaulted));
    REQUIRE(owner_sid != nullptr);
    EspPropertyRaw p_sid{12, static_cast<std::uint32_t>(EspVariantType::Sid),
                         reinterpret_cast<std::uintptr_t>(owner_sid)};
    const SID* out_sid = nullptr;
    REQUIRE(EspGetPropertySid(&p_sid, &out_sid) == kOk);
    CHECK(out_sid == static_cast<const SID*>(owner_sid));
    const DecodedEspProperty dec_sid = DecodeEspProperty(p_sid, "Token");
    CHECK(dec_sid.ok);
    CHECK(dec_sid.formatted_value == "S-1-5-18");

    // 23 = TOKEN_PRIVILEGES**
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = 20;  // SeDebugPrivilege
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    EspPropertyRaw p_tp{
        9, static_cast<std::uint32_t>(EspVariantType::TokenPrivileges),
        reinterpret_cast<std::uintptr_t>(&tp)};
    const TOKEN_PRIVILEGES* out_tp = nullptr;
    REQUIRE(EspGetPropertyTokenPrivileges(&p_tp, &out_tp) == kOk);
    CHECK(out_tp == &tp);
    CHECK(DecodeEspProperty(p_tp, "Token").formatted_value.find("count=1") !=
          std::string::npos);

    // 24 = TOKEN_GROUPS**
    TOKEN_GROUPS tg{};
    tg.GroupCount = 1;
    tg.Groups[0].Sid = owner_sid;
    tg.Groups[0].Attributes = SE_GROUP_ENABLED;
    EspPropertyRaw p_tg{4,
                        static_cast<std::uint32_t>(EspVariantType::TokenGroups),
                        reinterpret_cast<std::uintptr_t>(&tg)};
    const TOKEN_GROUPS* out_tg = nullptr;
    REQUIRE(EspGetPropertyTokenGroups(&p_tg, &out_tg) == kOk);
    CHECK(out_tg == &tg);
    CHECK(DecodeEspProperty(p_tg, "Token").formatted_value.find("S-1-5-18") !=
          std::string::npos);

    LocalFree(raw_sd);
  }
}

TEST_CASE("DecodeCollectionEntries and DecodeClientDescriptorRaw decode all variants") {
  using namespace esptool::esp;

  // Integer collection (type 1)
  {
    EspCollectionEntryRaw e{};
    e.integer = 0x12345678ULL;
    const auto entries = DecodeCollectionEntries(&e, 1, 1);
    REQUIRE(entries.size() == 1);
    CHECK(entries[0].integer_value == 0x12345678ULL);
  }

  // String collection (type 2)
  {
    const wchar_t txt[] = L"hello_wesp";
    EspCollectionEntryRaw e{};
    e.string = EspUnicodeStringRaw{20, 0, 0, txt};
    const auto entries = DecodeCollectionEntries(&e, 1, 2);
    REQUIRE(entries.size() == 1);
    CHECK(entries[0].string_value == "hello_wesp");
  }

  // Binary collection (type 3)
  {
    const std::array<std::uint8_t, 3> b = {0x01, 0x02, 0xFF};
    EspCollectionEntryRaw e{};
    e.binary = EspBufferRaw{3, 0, b.data()};
    const auto entries = DecodeCollectionEntries(&e, 1, 3);
    REQUIRE(entries.size() == 1);
    CHECK(entries[0].formatted_value.find("0102ff") != std::string::npos);
  }

  // ClientRegisterDescriptor (32B) and DecodeContextKeyInfo (u64, string, binary)
  {
    ClientRegisterDescriptor raw{};
    raw.id.data1 = 0xCAFEBABEu;
    raw.name = L"unit-client";
    raw.altitude = L"412345";
    DecodedClientDescriptor out{};
    REQUIRE(DecodeClientDescriptorRaw(&raw, out));
    CHECK(out.client_name == "unit-client");
    CHECK(out.altitude == "412345");
    CHECK(out.client_id_text.find("cafebabe") != std::string::npos);

    EspContextKeyInfoRaw ck_u64{};
    ck_u64.key_id = 3;
    ck_u64.lifetime = 1;
    ck_u64.value_type = kContextKeyValueUint64;
    ck_u64.value.u64_val = 0x57455350ULL;
    const DecodedContextKeyEntry d_u64 = DecodeContextKeyInfo(ck_u64);
    CHECK(d_u64.key_id == 3);
    CHECK(d_u64.u64_value == 0x57455350ULL);

    const std::array<wchar_t, 5> ck_chars = {L'w', L'e', L's', L'p', L'!'};
    EspContextKeyInfoRaw ck_str{};
    ck_str.key_id = 4;
    ck_str.lifetime = 2;
    ck_str.value_type = kContextKeyValueUnicodeString;
    ck_str.value.unicode_string = {8, 0, 0, ck_chars.data()};
    const DecodedContextKeyEntry d_str = DecodeContextKeyInfo(ck_str);
    CHECK(d_str.string_value == "wesp");

    const std::array<std::uint8_t, 3> ck_bytes = {0xAA, 0xBB, 0xCC};
    EspContextKeyInfoRaw ck_bin{};
    ck_bin.key_id = 5;
    ck_bin.lifetime = 1;
    ck_bin.value_type = kContextKeyValueBinary;
    ck_bin.value.binary = {3, 0, ck_bytes.data()};
    const DecodedContextKeyEntry d_bin = DecodeContextKeyInfo(ck_bin);
    REQUIRE(d_bin.binary_value.size() == 3);
    CHECK(d_bin.formatted_value.find("aabbcc") != std::string::npos);
  }
}

TEST_CASE("G-05/G-14/G-15/G-22: signed INT64 collections, MemoryAddressBasic 8 fields, full TokenPrivileges/Groups with truncation metadata, and StorageBusType/DeviceType names") {
  using namespace esptool::esp;

  // G-05 / BUG-06: INTEGER collection entries store signed two's-complement in
  // signed_integer_value while serializing unsigned UINT64 in formatted_value
  // and json_value (matching wesp.sys unsigned u64 and context --json).
  {
    const std::array<std::int64_t, 4> vals = {
        -42LL, -1LL, 0LL, std::numeric_limits<std::int64_t>::min()};
    std::array<EspCollectionEntryRaw, 4> raw{};
    for (std::size_t i = 0; i < vals.size(); ++i) {
      raw[i].integer = static_cast<std::uint64_t>(vals[i]);
    }
    const auto decoded = DecodeCollectionEntries(raw.data(), 4, 1);
    REQUIRE(decoded.size() == 4);
    CHECK(decoded[0].signed_integer_value == -42LL);
    CHECK(decoded[0].integer_value == static_cast<std::uint64_t>(-42LL));
    CHECK(decoded[0].formatted_value.starts_with("18446744073709551574 "));
    CHECK(decoded[0].json_value == "18446744073709551574");
    CHECK(decoded[1].signed_integer_value == -1LL);
    CHECK(decoded[1].integer_value == 0xFFFFFFFFFFFFFFFFULL);
    CHECK(decoded[1].json_value == "18446744073709551615");
    CHECK(decoded[2].signed_integer_value == 0LL);
    CHECK(decoded[2].json_value == "0");
    CHECK(decoded[3].signed_integer_value ==
          std::numeric_limits<std::int64_t>::min());
    CHECK(decoded[3].json_value == "9223372036854775808");
  }

  // CA-H18: oversized binary byte_length in context keys and collection entries
  // caps preview allocation to 256 bytes and records total_byte_length.
  {
    std::array<std::uint8_t, 300> backing{};
    backing.fill(0xABu);
    EspContextKeyInfoRaw ck{};
    ck.key_id = 7;
    ck.lifetime = 1;
    ck.value_type = kContextKeyValueBinary;
    ck.value.binary = {0x80000000u, 0u, backing.data()};
    const DecodedContextKeyEntry dck = DecodeContextKeyInfo(ck);
    CHECK(dck.total_byte_length == 0x80000000u);
    CHECK(dck.binary_value.size() == 256u);
    CHECK(dck.formatted_value.find("size=2147483648") != std::string::npos);

    EspCollectionEntryRaw ce{};
    ce.binary = {0x80000000u, 0u, backing.data()};
    const auto dce = DecodeCollectionEntries(&ce, 1, kCollectionTypeBinary);
    REQUIRE(dce.size() == 1);
    CHECK(dce[0].total_byte_length == 0x80000000u);
    CHECK(dce[0].binary_value.size() == 256u);
  }

  // CA-M24 / CA-L08: corrupt SID/ACL fail safely, and StringList/EaList emit
  // truncation metadata when exceeding display caps.
  {
    std::array<std::uint8_t, 8> bad_sid = {0xFF, 0x00, 0, 0, 0, 0, 0, 0};
    CHECK(FormatSidParam(bad_sid.data()) == "<invalid-sid>");

    EspUnicodeStringRaw item{4, 0, 0, L"ab"};
    std::vector<EspUnicodeStringRaw> many_strings(4100, item);
    EspStringListRaw sl{4100u, 0u, many_strings.data()};
    EspPropertyRaw p_sl{
        1, static_cast<std::uint32_t>(EspVariantType::StringList),
        reinterpret_cast<std::uintptr_t>(&sl)};
    const DecodedEspProperty d_sl = DecodeEspProperty(p_sl, "File");
    REQUIRE(d_sl.ok);
    CHECK(d_sl.formatted_value.find("(+4 more)") != std::string::npos);
    CHECK(d_sl.json_value.find("\"truncated\":true") != std::string::npos);
    CHECK(d_sl.json_value.find("\"total_count\":4100") != std::string::npos);
  }

  // G-14: MemoryAddressBasic includes AllocationProtect and PartitionId in text & JSON
  {
    EspMemoryAddressBasicRaw mem{};
    mem.base_address = 0x7FF600000000ULL;
    mem.allocation_base = 0x7FF600000000ULL;
    mem.allocation_protect = 0x80u;  // PAGE_EXECUTE_WRITECOPY
    mem.partition_id = 3u;
    mem.region_size = 0x4000u;
    mem.state = 0x1000u;
    mem.protect = 0x20u;
    mem.type = 0x1000000u;
    EspPropertyRaw p_mem{
        5, static_cast<std::uint32_t>(EspVariantType::MemoryAddressBasic),
        reinterpret_cast<std::uintptr_t>(&mem)};
    const DecodedEspProperty dec = DecodeEspProperty(p_mem, "Thread");
    REQUIRE(dec.ok);
    CHECK(dec.formatted_value.find("alloc_protect=0x80") != std::string::npos);
    CHECK(dec.formatted_value.find("partition=3") != std::string::npos);
    CHECK(dec.json_value.find("\"allocation_protect\":128") !=
          std::string::npos);
    CHECK(dec.json_value.find("\"partition_id\":3") != std::string::npos);
  }

  // G-15: TokenPrivileges & TokenGroups decode >16 entries without silent truncation,
  // and emit explicit truncated/total_count metadata when >256 entries.
  {
    constexpr std::size_t kCount32 = 32;
    std::vector<std::byte> tp_buf(
        offsetof(TOKEN_PRIVILEGES, Privileges) +
        kCount32 * sizeof(LUID_AND_ATTRIBUTES));
    auto* tp = reinterpret_cast<TOKEN_PRIVILEGES*>(tp_buf.data());
    tp->PrivilegeCount = static_cast<DWORD>(kCount32);
    for (std::size_t i = 0; i < kCount32; ++i) {
      tp->Privileges[i].Luid.LowPart = static_cast<DWORD>(100 + i);
      tp->Privileges[i].Luid.HighPart = 0;
      tp->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;
    }
    EspPropertyRaw p_tp{
        9, static_cast<std::uint32_t>(EspVariantType::TokenPrivileges),
        reinterpret_cast<std::uintptr_t>(tp)};
    const DecodedEspProperty dec32 = DecodeEspProperty(p_tp, "Token");
    REQUIRE(dec32.ok);
    CHECK(dec32.u64_value == 32u);
    CHECK(dec32.formatted_value.find("luid=0x83") != std::string::npos);  // 100+31=131=0x83
    CHECK(dec32.formatted_value.find("truncated=true") == std::string::npos);
    CHECK(dec32.json_value.find("\"total_count\":32") != std::string::npos);
    CHECK(dec32.json_value.find("\"shown\":32") != std::string::npos);
    CHECK(dec32.json_value.find("\"truncated\":false") != std::string::npos);
    CHECK(dec32.json_value.find("\"luid\":131") != std::string::npos);

    // >256 entries triggers explicit truncation metadata
    constexpr std::size_t kCount270 = 270;
    std::vector<std::byte> tp_big_buf(
        offsetof(TOKEN_PRIVILEGES, Privileges) +
        kCount270 * sizeof(LUID_AND_ATTRIBUTES));
    auto* tp_big = reinterpret_cast<TOKEN_PRIVILEGES*>(tp_big_buf.data());
    tp_big->PrivilegeCount = static_cast<DWORD>(kCount270);
    for (std::size_t i = 0; i < kCount270; ++i) {
      tp_big->Privileges[i].Luid.LowPart = static_cast<DWORD>(i + 1);
      tp_big->Privileges[i].Attributes = 0;
    }
    EspPropertyRaw p_tp_big{
        9, static_cast<std::uint32_t>(EspVariantType::TokenPrivileges),
        reinterpret_cast<std::uintptr_t>(tp_big)};
    const DecodedEspProperty dec270 = DecodeEspProperty(p_tp_big, "Token");
    REQUIRE(dec270.ok);
    CHECK(dec270.formatted_value.find("count=270 shown=256 truncated=true") !=
          std::string::npos);
    CHECK(dec270.json_value.find("\"total_count\":270") != std::string::npos);
    CHECK(dec270.json_value.find("\"shown\":256") != std::string::npos);
    CHECK(dec270.json_value.find("\"truncated\":true") != std::string::npos);

    // TokenGroups with 24 entries (>16) decodes all 24 without truncation
    PSID sid = nullptr;
    REQUIRE(ConvertStringSidToSidW(L"S-1-5-32-544", &sid));
    constexpr std::size_t kGrp24 = 24;
    std::vector<std::byte> tg_buf(offsetof(TOKEN_GROUPS, Groups) +
                                  kGrp24 * sizeof(SID_AND_ATTRIBUTES));
    auto* tg = reinterpret_cast<TOKEN_GROUPS*>(tg_buf.data());
    tg->GroupCount = static_cast<DWORD>(kGrp24);
    for (std::size_t i = 0; i < kGrp24; ++i) {
      tg->Groups[i].Sid = sid;
      tg->Groups[i].Attributes = static_cast<DWORD>(0x1000u + i);
    }
    EspPropertyRaw p_tg{
        4, static_cast<std::uint32_t>(EspVariantType::TokenGroups),
        reinterpret_cast<std::uintptr_t>(tg)};
    const DecodedEspProperty dec_tg = DecodeEspProperty(p_tg, "Token");
    REQUIRE(dec_tg.ok);
    CHECK(dec_tg.formatted_value.find("attr=0x1017") != std::string::npos);  // 0x1000+23
    CHECK(dec_tg.json_value.find("\"total_count\":24") != std::string::npos);
    CHECK(dec_tg.json_value.find("\"truncated\":false") != std::string::npos);
    LocalFree(sid);
  }

  // G-22: StorageBusType and DeviceType include human-readable enum names + numeric values
  {
    EspPropertyRaw p_nvme{
        7, static_cast<std::uint32_t>(EspVariantType::StorageBusType), 17u};
    const DecodedEspProperty dec_nvme = DecodeEspProperty(p_nvme, "Disk");
    REQUIRE(dec_nvme.ok);
    CHECK(dec_nvme.formatted_value == "17 (0x11, BusTypeNvme)");
    CHECK(dec_nvme.json_value == "17");

    EspPropertyRaw p_sata{
        7, static_cast<std::uint32_t>(EspVariantType::StorageBusType), 11u};
    CHECK(DecodeEspProperty(p_sata, "Disk").formatted_value ==
          "11 (0xB, BusTypeSata)");

    EspPropertyRaw p_disk{
        2, static_cast<std::uint32_t>(EspVariantType::DeviceType), 0x07u};
    const DecodedEspProperty dec_disk = DecodeEspProperty(p_disk, "Volume");
    REQUIRE(dec_disk.ok);
    CHECK(dec_disk.formatted_value == "7 (0x7, FILE_DEVICE_DISK)");
    CHECK(dec_disk.json_value == "7");

    EspPropertyRaw p_pipe{
        2, static_cast<std::uint32_t>(EspVariantType::DeviceType), 0x11u};
    CHECK(DecodeEspProperty(p_pipe, "Volume").formatted_value ==
          "17 (0x11, FILE_DEVICE_NAMED_PIPE)");
  }

  // SecurityDescriptor bounds safety: truncated self-relative SD and absolute SD
  // must fail closed without OOB reads before IsValidSecurityDescriptor runs.
  {
    PSECURITY_DESCRIPTOR raw_sd = nullptr;
    ULONG sd_size = 0;
    REQUIRE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;GA;;;SY)", SDDL_REVISION_1, &raw_sd, &sd_size));
    REQUIRE(sd_size > sizeof(SECURITY_DESCRIPTOR_RELATIVE));

    // 1. Exact full bounded length decodes cleanly
    g_region.begin = reinterpret_cast<const std::byte*>(raw_sd);
    g_region.end = g_region.begin + sd_size;
    const std::string full_sddl =
        FormatSecurityDescriptorParam(raw_sd, BoundedReadable);
    CHECK(full_sddl.find("O:SY") != std::string::npos);

    // 2. Truncated to 24 bytes (header readable, DACL/Owner/Group OOB) -> "<unreadable-sd>"
    g_region.end = g_region.begin + 24;
    CHECK(FormatSecurityDescriptorParam(raw_sd, BoundedReadable) ==
          "<unreadable-sd>");

    // 3. Truncated 1 byte short of full sd_size -> "<unreadable-sd>"
    g_region.end = g_region.begin + (sd_size - 1);
    CHECK(FormatSecurityDescriptorParam(raw_sd, BoundedReadable) ==
          "<unreadable-sd>");

    // 4. Non-self-relative (absolute) SD header -> "<invalid-sd>" without pointer deref
    SECURITY_DESCRIPTOR_RELATIVE abs_hdr{};
    abs_hdr.Revision = SECURITY_DESCRIPTOR_REVISION;
    abs_hdr.Control = SE_DACL_PRESENT;  // SE_SELF_RELATIVE intentionally cleared!
    abs_hdr.Dacl = 0xDEADBEEFu;
    g_region.begin = reinterpret_cast<const std::byte*>(&abs_hdr);
    g_region.end = g_region.begin + sizeof(abs_hdr);
    CHECK(FormatSecurityDescriptorParam(&abs_hdr, BoundedReadable) ==
          "<invalid-sd>");

    LocalFree(raw_sd);
  }
}
