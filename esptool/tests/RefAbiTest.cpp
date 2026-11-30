#include <doctest.h>

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "esp/EspRefAbi.h"

TEST_CASE("FileIdDescriptorRaw enforces 24B layout and kind == 2") {
  using esptool::esp::FileIdDescriptorRaw;
  using esptool::esp::kFileIdDescriptorKind;
  using esptool::esp::kFileIdDescriptorSize;

  const FileIdDescriptorRaw desc{};
  CHECK(sizeof(FileIdDescriptorRaw) == 24);
  CHECK(desc.dw_size == kFileIdDescriptorSize);
  CHECK(desc.dw_size == 24);
  CHECK(desc.kind == kFileIdDescriptorKind);
  CHECK(desc.kind == 2);
  CHECK(offsetof(FileIdDescriptorRaw, dw_size) == 0);
  CHECK(offsetof(FileIdDescriptorRaw, kind) == 4);
  CHECK(offsetof(FileIdDescriptorRaw, file_id) == 8);
}

TEST_CASE("EspContextKeyUpdateRaw 40B alignas(8) layout and validation") {
  using namespace esptool::esp;

  CHECK(sizeof(EspContextKeyUpdateRaw) == 40);
  CHECK(alignof(EspContextKeyUpdateRaw) == 8);
  CHECK(offsetof(EspContextKeyUpdateRaw, key_id) == 0);
  CHECK(offsetof(EspContextKeyUpdateRaw, lifetime) == 4);
  CHECK(offsetof(EspContextKeyUpdateRaw, operation) == 8);
  CHECK(offsetof(EspContextKeyUpdateRaw, flags) == 12);
  CHECK(offsetof(EspContextKeyUpdateRaw, numeric_modify_op) == 16);
  CHECK(offsetof(EspContextKeyUpdateRaw, value_kind) == 20);
  CHECK(offsetof(EspContextKeyUpdateRaw, value) == 24);

  const auto upsert = EspContextKeyUpdateRaw::MakeUint64(
      7, 0x57455350ULL, kContextKeyLifetimeClientSession,
      kContextKeyOpCreateOrReplace);
  CHECK(upsert.key_id == 7);
  CHECK(upsert.lifetime == 1);
  CHECK(upsert.operation == 2);
  CHECK(upsert.value_kind == 1);
  CHECK(upsert.value.u64_val == 0x57455350ULL);
  CHECK(ValidateContextKeyUpdate(upsert, false));

  // Empty string and binary normalize buffer to nullptr (guarding id=393).
  const std::wstring empty_str = L"";
  const auto empty_s = EspContextKeyUpdateRaw::MakeString(1, empty_str);
  CHECK(empty_s.value.unicode_string.byte_length == 0);
  CHECK(empty_s.value.unicode_string.buffer == nullptr);
  CHECK(ValidateContextKeyUpdate(empty_s, false));

  EspContextKeyUpdateRaw bad_empty_s = empty_s;
  bad_empty_s.value.unicode_string.buffer = L"";
  CHECK_FALSE(ValidateContextKeyUpdate(bad_empty_s, false));

  const std::uint8_t dummy_byte = 0xAA;
  const auto empty_b = EspContextKeyUpdateRaw::MakeBinary(1, &dummy_byte, 0);
  CHECK(empty_b.value.binary.byte_length == 0);
  CHECK(empty_b.value.binary.buffer == nullptr);
  CHECK(ValidateContextKeyUpdate(empty_b, false));

  EspContextKeyUpdateRaw bad_empty_b = empty_b;
  bad_empty_b.value.binary.buffer = &dummy_byte;
  CHECK_FALSE(ValidateContextKeyUpdate(bad_empty_b, false));

  // ModifyKey (operation == 5) supports ops 1..9 and rejects Div/Mod by 0.
  for (std::uint32_t op = kContextKeyModifyAdd; op <= kContextKeyModifyBitNot;
       ++op) {
    const auto mod = EspContextKeyUpdateRaw::MakeModify(2, op, 3);
    CHECK(ValidateContextKeyUpdate(mod, false));
  }
  CHECK_FALSE(ValidateContextKeyUpdate(
      EspContextKeyUpdateRaw::MakeModify(2, kContextKeyModifyDiv, 0), false));
  CHECK_FALSE(ValidateContextKeyUpdate(
      EspContextKeyUpdateRaw::MakeModify(2, kContextKeyModifyMod, 0), false));
  CHECK(ValidateContextKeyUpdate(
      EspContextKeyUpdateRaw::MakeModify(2, kContextKeyModifyBitNot, 0),
      false));

  // BindingKey (value_kind == 4) rejected on direct set, allowed in rule config.
  const auto bind = EspContextKeyUpdateRaw::MakeBindingKey(3, 42);
  CHECK(bind.value.binding_key == 42);
  CHECK_FALSE(ValidateContextKeyUpdate(bind, false));
  CHECK(ValidateContextKeyUpdate(bind, true));

  // Negative key_id and out-of-range lifetime (3 = PERSISTED) rejected.
  EspContextKeyUpdateRaw neg = upsert;
  neg.key_id = -1;
  CHECK_FALSE(ValidateContextKeyUpdate(neg, false));

  EspContextKeyUpdateRaw bad_life = upsert;
  bad_life.lifetime = 3;
  CHECK_FALSE(ValidateContextKeyUpdate(bad_life, false));

  // Strings up to 0x7FFF wchars (0xFFFE bytes) succeed; >= 0x8000 wchars fail
  // closed instead of wrapping modulo 65536.
  const std::wstring max_valid_str(0x7FFFu, L'A');
  const auto ok_max_str = EspContextKeyUpdateRaw::MakeString(1, max_valid_str);
  CHECK(ok_max_str.value.unicode_string.byte_length == 0xFFFEu);
  CHECK(ValidateContextKeyUpdate(ok_max_str, false));

  const std::wstring wrap_boundary_str(0x8000u, L'A');
  CHECK_FALSE(ValidateContextKeyUpdate(
      EspContextKeyUpdateRaw::MakeString(1, wrap_boundary_str), false));

  const std::wstring oversized_str(0x8001u, L'A');
  CHECK_FALSE(ValidateContextKeyUpdate(
      EspContextKeyUpdateRaw::MakeString(1, oversized_str), false));
}

TEST_CASE("EspContextKeyInfoRaw 32B and EspCollectionDescriptorRaw 28B layouts") {
  using namespace esptool::esp;

  CHECK(sizeof(EspContextKeyInfoRaw) == 32);
  CHECK(alignof(EspContextKeyInfoRaw) == 8);
  CHECK(offsetof(EspContextKeyInfoRaw, key_id) == 0);
  CHECK(offsetof(EspContextKeyInfoRaw, lifetime) == 4);
  CHECK(offsetof(EspContextKeyInfoRaw, value_type) == 8);
  CHECK(offsetof(EspContextKeyInfoRaw, reserved) == 12);
  CHECK(offsetof(EspContextKeyInfoRaw, value) == 16);

  EspCollectionDescriptorRaw col{};
  CHECK(sizeof(EspCollectionDescriptorRaw) == 28);
  CHECK(alignof(EspCollectionDescriptorRaw) == 4);
  CHECK(offsetof(EspCollectionDescriptorRaw, id) == 0);
  CHECK(offsetof(EspCollectionDescriptorRaw, collection_type) == 16);
  CHECK(offsetof(EspCollectionDescriptorRaw, lifetime) == 20);
  CHECK(offsetof(EspCollectionDescriptorRaw, string_flags) == 24);
  CHECK(kCollectionStringFlagCaseSensitive == 0x1u);
  CHECK(kCollectionStringFlagSupportPatternMatch == 0x2u);
  col.string_flags =
      kCollectionStringFlagCaseSensitive | kCollectionStringFlagSupportPatternMatch;
  CHECK(col.string_flags == 0x3u);
}

TEST_CASE("CanonicalQueryKind maps documented aliases and unknown") {
  using esptool::esp::CanonicalQueryKind;

  CHECK(CanonicalQueryKind("process-token") == "token");
  CHECK(CanonicalQueryKind("thread-token") == "token");
  CHECK(CanonicalQueryKind("stream") == "filestream");
  CHECK(CanonicalQueryKind("unknown") == "unknown");
}

TEST_CASE("DetectEspPathFormat and MakePathDescriptor distinguish DOS=1 vs NT=2 and guard overflow") {
  using namespace esptool::esp;

  // NT prefixes auto-detect as ESP_PATH_FORMAT_NT == 2 (case-insensitive)
  CHECK(DetectEspPathFormat(L"\\Device\\HarddiskVolume4\\Windows\\cmd.exe") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\device\\NamedPipe\\foo") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\REGISTRY\\Machine\\SOFTWARE") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\Registry\\User\\.DEFAULT") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\SystemRoot\\System32\\ntdll.dll") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\??\\C:\\Windows\\notepad.exe") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\DosDevices\\C:\\Windows\\notepad.exe") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\dosdevices\\pipe\\foo") ==
        kPathDescriptorKindNt);
  CHECK(DetectEspPathFormat(L"\\GLOBAL??\\C:") == kPathDescriptorKindNt);

  // DOS / Win32 / HKLM prefixes auto-detect as ESP_PATH_FORMAT_DOS == 1
  CHECK(DetectEspPathFormat(L"C:\\Windows\\System32\\cmd.exe") ==
        kPathDescriptorKindDos);
  CHECK(DetectEspPathFormat(L"C:") == kPathDescriptorKindDos);
  CHECK(DetectEspPathFormat(L"HKLM\\SOFTWARE\\Microsoft") ==
        kPathDescriptorKindDos);
  CHECK(DetectEspPathFormat(L"\\\\.\\pipe\\testpipe") == kPathDescriptorKindDos);

  const std::wstring nt_reg = L"\\REGISTRY\\Machine\\SOFTWARE";
  const PathDescriptorRaw d_nt = MakePathDescriptor(nt_reg);
  CHECK(d_nt.kind == kPathDescriptorKindNt);
  CHECK(d_nt.byte_length == nt_reg.size() * sizeof(wchar_t));
  CHECK(d_nt.buffer == nt_reg.c_str());

  const std::wstring dos_disk = L"C:";
  const PathDescriptorRaw d_dos = MakePathDescriptor(dos_disk);
  CHECK(d_dos.kind == kPathDescriptorKindDos);
  CHECK(d_dos.byte_length == 4);
  CHECK(d_dos.buffer == dos_disk.c_str());

  // Empty string normalizes to {DOS=1, 0, nullptr}
  const std::wstring empty_path;
  const PathDescriptorRaw d_empty = MakePathDescriptor(empty_path);
  CHECK(d_empty.kind == kPathDescriptorKindDos);
  CHECK(d_empty.byte_length == 0);
  CHECK(d_empty.buffer == nullptr);

  // > 0x7FFF wchars (> 0xFFFE bytes) fails closed with kind == 0
  const std::wstring oversized(0x8000u, L'x');
  const PathDescriptorRaw d_over = MakePathDescriptor(oversized);
  CHECK(d_over.kind == 0);
  CHECK(d_over.byte_length == 0);
  CHECK(d_over.buffer == nullptr);
}

TEST_CASE("KindHasReferenceCreate rejects notification-only and non-object kinds") {
  using esptool::esp::KindHasReferenceCreate;

  CHECK_FALSE(KindHasReferenceCreate("client"));
  CHECK_FALSE(KindHasReferenceCreate("event"));
  CHECK_FALSE(KindHasReferenceCreate("fileobject"));
  CHECK_FALSE(KindHasReferenceCreate("ktm"));
  CHECK_FALSE(KindHasReferenceCreate("registry-key-object"));
  CHECK_FALSE(KindHasReferenceCreate("unknown"));
  CHECK_FALSE(KindHasReferenceCreate(""));

  CHECK(KindHasReferenceCreate("process"));
  CHECK(KindHasReferenceCreate("thread"));
  CHECK(KindHasReferenceCreate("file"));
  CHECK(KindHasReferenceCreate("filestream"));
  CHECK(KindHasReferenceCreate("volume"));
  CHECK(KindHasReferenceCreate("disk"));
  CHECK(KindHasReferenceCreate("registry"));
  CHECK(KindHasReferenceCreate("desktop"));
  CHECK(KindHasReferenceCreate("pipe"));
  CHECK(KindHasReferenceCreate("mailslot"));
  CHECK(KindHasReferenceCreate("token"));
}

TEST_CASE("QueryExportForKind maps aliases and null kinds") {
  using esptool::esp::QueryExportForKind;

  CHECK(std::string_view{QueryExportForKind("process-token")} ==
        "EspQueryTokenProperties");
  CHECK(std::string_view{QueryExportForKind("thread-token")} ==
        "EspQueryTokenProperties");
  CHECK(std::string_view{QueryExportForKind("stream")} ==
        "EspQueryFileStreamProperties");

  CHECK(QueryExportForKind("event") == nullptr);
  CHECK(QueryExportForKind("unknown") == nullptr);
  CHECK(QueryExportForKind("") == nullptr);
}

TEST_CASE("SupportExportForKind maps aliases and null kinds") {
  using esptool::esp::SupportExportForKind;

  CHECK(std::string_view{SupportExportForKind("process-token")} ==
        "EspIsTokenPropertySupported");
  CHECK(std::string_view{SupportExportForKind("thread-token")} ==
        "EspIsTokenPropertySupported");
  CHECK(std::string_view{SupportExportForKind("stream")} ==
        "EspIsFileStreamPropertySupported");

  CHECK(SupportExportForKind("unknown") == nullptr);
  CHECK(SupportExportForKind("") == nullptr);
}
