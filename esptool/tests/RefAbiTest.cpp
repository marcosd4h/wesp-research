#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspApi.h"
#include "esp/EspFilterAbi.h"
#include "esp/EspRefAbi.h"
#include "esp/EspSession.h"
#include "model/RuleDocument.h"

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

namespace {

struct RefColMockState {
  int next_handle = 0x5000;
  esptool::esp::Guid last_volume_guid{};
  std::wstring last_desktop_name;
  esptool::esp::EspCollectionDescriptorRaw last_col_desc{};
  std::uint32_t last_update_flags = 0;
  std::uint32_t last_update_count = 0;
  std::vector<esptool::esp::CollectionIntegerUpdateEntry> int_updates;
  std::vector<esptool::esp::CollectionUpdateEntry> str_updates;
  std::vector<std::wstring> str_update_texts;
  int current_col_type = 2;
  int enum_calls = 0;
};

RefColMockState* g_ref_mock = nullptr;

void* NextRefMockHandle() noexcept {
  return reinterpret_cast<void*>(
      static_cast<std::uintptr_t>(++g_ref_mock->next_handle));
}

void __fastcall RefMockFreeMemory(void* p) { std::free(p); }
esptool::esp::EspResult __fastcall RefMockRegClient(
    esptool::esp::ClientRegisterDescriptor*) {
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockConnectClient(esptool::esp::Guid*,
                                                        void** out) {
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockClose(void**) {
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockUnreg(esptool::esp::Guid*) {
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockCreateVolume(
    void**, const esptool::esp::Guid* vol, void** out) {
  if (vol == nullptr || out == nullptr) {
    return esptool::esp::kInvalidArg;
  }
  g_ref_mock->last_volume_guid = *vol;
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockCreateDesktop(
    void**, const wchar_t* name, void** out) {
  if (name == nullptr || out == nullptr) {
    return esptool::esp::kInvalidArg;
  }
  g_ref_mock->last_desktop_name = name;
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockUnwrap(void**, void** out) {
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockCreateCol(
    void**, const esptool::esp::EspCollectionDescriptorRaw* desc, void** out) {
  g_ref_mock->last_col_desc = *desc;
  g_ref_mock->current_col_type = static_cast<int>(desc->collection_type);
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockOpenCol(void**,
                                                  const esptool::esp::Guid*,
                                                  void** out) {
  *out = NextRefMockHandle();
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockGetColType(void**, int* type) {
  *type = g_ref_mock->current_col_type;
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockGetColId(void**,
                                                   esptool::esp::Guid* out) {
  out->data1 = 0xCAFEBABEu;
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockUpdateCol(void**, std::uint32_t flags,
                                                    std::uint32_t count,
                                                    const void* raw) {
  g_ref_mock->last_update_flags = flags;
  g_ref_mock->last_update_count = count;
  if (g_ref_mock->current_col_type == 1) {
    const auto* arr =
        static_cast<const esptool::esp::CollectionIntegerUpdateEntry*>(raw);
    g_ref_mock->int_updates.assign(arr, arr + count);
  } else if (g_ref_mock->current_col_type == 2) {
    const auto* arr =
        static_cast<const esptool::esp::CollectionUpdateEntry*>(raw);
    g_ref_mock->str_updates.assign(arr, arr + count);
    g_ref_mock->str_update_texts.clear();
    for (std::uint32_t i = 0; i < count; ++i) {
      if (arr[i].text != nullptr && arr[i].utf16_bytes > 0) {
        g_ref_mock->str_update_texts.emplace_back(
            arr[i].text, arr[i].utf16_bytes / sizeof(wchar_t));
      }
    }
  }
  return esptool::esp::kOk;
}
esptool::esp::EspResult __fastcall RefMockEnumColEntries(void**, int* count,
                                                         void** out) {
  if ((g_ref_mock->enum_calls++ % 2) == 0 && g_ref_mock->current_col_type == 1) {
    *count = 1;
    auto* e = static_cast<esptool::esp::EspCollectionEntryRaw*>(
        std::calloc(1, sizeof(esptool::esp::EspCollectionEntryRaw)));
    e->integer = static_cast<std::uint64_t>(-42LL);
    *out = e;
  } else {
    *count = 0;
    *out = nullptr;
  }
  return esptool::esp::kOk;
}

}  // namespace

TEST_CASE("EspSession Volume/Desktop references and G-05/G-11/G-17 collection operations") {
  using namespace esptool::esp;
  using namespace esptool::model;

  RefColMockState mock{};
  g_ref_mock = &mock;

  EspApi api;
  (void)api.BindExport("EspFreeMemory",
                       reinterpret_cast<FARPROC>(&RefMockFreeMemory));
  (void)api.BindExport("EspRegisterClient",
                       reinterpret_cast<FARPROC>(&RefMockRegClient));
  (void)api.BindExport("EspConnectClient",
                       reinterpret_cast<FARPROC>(&RefMockConnectClient));
  (void)api.BindExport("EspDisconnectClient",
                       reinterpret_cast<FARPROC>(&RefMockClose));
  (void)api.BindExport("EspUnregisterClient",
                       reinterpret_cast<FARPROC>(&RefMockUnreg));
  (void)api.BindExport("EspCreateVolumeReference",
                       reinterpret_cast<FARPROC>(&RefMockCreateVolume));
  (void)api.BindExport("EspCreateDesktopReference",
                       reinterpret_cast<FARPROC>(&RefMockCreateDesktop));
  (void)api.BindExport("EspGetEventObjectFromReference",
                       reinterpret_cast<FARPROC>(&RefMockUnwrap));
  (void)api.BindExport("EspCloseEventObjectReference",
                       reinterpret_cast<FARPROC>(&RefMockClose));
  (void)api.BindExport("EspCreateCollection",
                       reinterpret_cast<FARPROC>(&RefMockCreateCol));
  (void)api.BindExport("EspOpenCollection",
                       reinterpret_cast<FARPROC>(&RefMockOpenCol));
  (void)api.BindExport("EspCloseCollection",
                       reinterpret_cast<FARPROC>(&RefMockClose));
  (void)api.BindExport("EspUpdateCollection",
                       reinterpret_cast<FARPROC>(&RefMockUpdateCol));
  (void)api.BindExport("EspGetCollectionType",
                       reinterpret_cast<FARPROC>(&RefMockGetColType));
  (void)api.BindExport("EspGetCollectionId",
                       reinterpret_cast<FARPROC>(&RefMockGetColId));
  (void)api.BindExport("EspEnumerateCollectionEntries",
                       reinterpret_cast<FARPROC>(&RefMockEnumColEntries));

  EspSession session(api);
  session.SetQuietOutput(true);
  ClientSpec client{};
  REQUIRE(session.Connect(client));

  // Volume reference: fails closed on null GUID, passes exact GUID otherwise
  ObjectReference vol_ref;
  CHECK_FALSE(session.CreateVolumeReference(Guid{}, vol_ref));
  Guid vol_guid{0x12345678u, 0xABCDu, 0xEF01u, {1, 2, 3, 4, 5, 6, 7, 8}};
  REQUIRE(session.CreateVolumeReference(vol_guid, vol_ref));
  CHECK(mock.last_volume_guid == vol_guid);
  EventObject vol_view;
  REQUIRE(session.UnwrapReference(vol_ref, vol_view));
  session.CloseReference(vol_ref);

  // Desktop reference: fails closed on empty name, passes wide string otherwise
  ObjectReference desk_ref;
  CHECK_FALSE(session.CreateDesktopReference(L"", desk_ref));
  REQUIRE(session.CreateDesktopReference(L"WinSta0\\Default", desk_ref));
  CHECK(mock.last_desktop_name == L"WinSta0\\Default");
  session.CloseReference(desk_ref);

  // G-05 & G-11: Signed INT64 collection entries + removeAllExisting + REMOVE op
  {
    RuleDocument doc;
    CollectionSpec int_spec{};
    int_spec.name = "signed_ints";
    int_spec.type = kCollectionTypeInteger;
    int_spec.lifetime = kCollectionLifetimeBootSession;
    int_spec.removeAllExisting = true;
    int_spec.entryUpdates = {
        {"-42", kCollectionUpdateAdd},
        {"-9223372036854775808", kCollectionUpdateAdd},
        {"100", kCollectionUpdateRemove},
    };
    doc.collections.push_back(int_spec);
    REQUIRE(session.InstallDocumentCollections(doc));
    CHECK(mock.last_col_desc.collection_type == kCollectionTypeInteger);
    CHECK(mock.last_col_desc.lifetime == kCollectionLifetimeBootSession);
    CHECK(mock.last_update_flags == kCollectionUpdateFlagRemoveAllExisting);
    REQUIRE(mock.int_updates.size() == 3);
    CHECK(mock.int_updates[0].operation == kCollectionUpdateAdd);
    CHECK(mock.int_updates[0].value == -42LL);
    CHECK(mock.int_updates[1].operation == kCollectionUpdateAdd);
    CHECK(mock.int_updates[1].value == std::numeric_limits<std::int64_t>::min());
    CHECK(mock.int_updates[2].operation == kCollectionUpdateRemove);
    CHECK(mock.int_updates[2].value == 100LL);

    const Collection c = session.FindNamedCollection("signed_ints");
    REQUIRE(c);
    Guid cid{};
    REQUIRE(session.GetCollectionId(c, cid));
    CHECK(cid.data1 == 0xCAFEBABEu);
    REQUIRE(session.EnumerateCollectionEntries(c, kCollectionTypeInteger));
    REQUIRE(session.CollectionEntries().size() == 1);
    CHECK(session.CollectionEntries()[0].signed_integer_value == -42LL);
  }

  // G-11: supportPatternMatch=false clears 0x2, and open=true applies entryUpdates
  {
    RuleDocument doc;
    CollectionSpec str_lit{};
    str_lit.name = "lit";
    str_lit.type = kCollectionTypeString;
    str_lit.supportPatternMatch = false;
    str_lit.stringFlags = kCollectionStringFlagCaseSensitive;
    str_lit.hasStringFlags = false;
    str_lit.entryUpdates = {{"exact.exe", kCollectionUpdateAdd}};
    doc.collections.push_back(str_lit);
    REQUIRE(session.InstallDocumentCollections(doc));
    CHECK(mock.last_col_desc.string_flags == kCollectionStringFlagCaseSensitive);

    RuleDocument open_doc;
    CollectionSpec open_col{};
    open_col.name = "opened";
    open_col.type = kCollectionTypeString;
    open_col.open = true;
    open_col.hasGuid = true;
    open_col.guid.data1 = 0x99887766u;
    open_col.removeAllExisting = true;
    open_col.entryUpdates = {
        {"stale.exe", kCollectionUpdateRemove},
        {"fresh.exe", kCollectionUpdateAdd},
    };
    open_doc.collections.push_back(open_col);
    mock.current_col_type = kCollectionTypeString;
    REQUIRE(session.InstallDocumentCollections(open_doc));
    CHECK(mock.last_update_flags == kCollectionUpdateFlagRemoveAllExisting);
    REQUIRE(mock.str_updates.size() == 2);
    CHECK(mock.str_updates[0].operation == kCollectionUpdateRemove);
    CHECK(mock.str_updates[1].operation == kCollectionUpdateAdd);
    REQUIRE(mock.str_update_texts.size() == 2);
    CHECK(mock.str_update_texts[0] == L"stale.exe");
    CHECK(mock.str_update_texts[1] == L"fresh.exe");
  }

  // G-17: ExerciseCollectionsExtended honors requested lifetime on creation
  {
    mock.enum_calls = 1;  // return 0 entries on clear check
    REQUIRE(session.ExerciseCollectionsExtended(
        kCollectionLifetimeBootSession, false, false, nullptr,
        kCollectionTypeString));
    CHECK(mock.last_col_desc.lifetime == kCollectionLifetimeBootSession);
  }

  session.Disconnect();
  g_ref_mock = nullptr;
}
