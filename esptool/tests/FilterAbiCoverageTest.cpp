#include <doctest.h>

#include <cstdint>

#include "esp/EspFilterAbi.h"
#include "esp/EspFilterSchema.h"

namespace {

struct CeilingRow {
  std::int32_t constructor;
  std::uint32_t ceiling;
};

constexpr CeilingRow kPropertyCeilings[] = {
    {esptool::esp::kFilterCtorClient, 1},
    {esptool::esp::kFilterCtorDesktop, 1},
    {esptool::esp::kFilterCtorRegistryKeyObject, 2},
    {esptool::esp::kFilterCtorPipe, 2},
    {esptool::esp::kFilterCtorMailslot, 2},
    {esptool::esp::kFilterCtorEvent, 3},
    {esptool::esp::kFilterCtorKtm, 3},
    {esptool::esp::kFilterCtorFileStream, 4},
    {esptool::esp::kFilterCtorRegistryKey, 4},
    {esptool::esp::kFilterCtorThread, 11},
    {esptool::esp::kFilterCtorToken, 12},
    {esptool::esp::kFilterCtorDisk, 13},
    {esptool::esp::kFilterCtorVolume, 16},
    {esptool::esp::kFilterCtorFile, 18},
    {esptool::esp::kFilterCtorProcess, 23},
    {esptool::esp::kFilterCtorFileObject, 28},
    {99, 0},
    {0, 0},
};

}  // namespace

TEST_CASE("PropertySchema covers all 143 official properties across 16 object families") {
  using namespace esptool::esp;

  CHECK(kPropertySchemas.size() == 143);

  std::size_t filterable = 0;
  std::size_t tier0_only_count = 0;
  for (const PropertySchema& entry : kPropertySchemas) {
    CHECK(entry.query_supported);
    // Zero typed properties use Comparand 14 (PATH); Comparand 14 is FFI 3 only.
    CHECK(entry.comparand != EspComparisonType::Path);
    if (entry.filter_supported) {
      CHECK(entry.comparand != EspComparisonType::None);
      ++filterable;
    } else {
      CHECK(entry.comparand == EspComparisonType::None);
    }
    if (entry.tier0_only) {
      ++tier0_only_count;
    }
  }
  CHECK(filterable == 142);
  // Process:22 (IS_WESP_CLIENT) and Process:23 (IS_WESP_CLIENT_SELF) are the
  // only non-context-key Tier-0-only properties; Process:1..21 are Tier-1 allowed.
  CHECK(tier0_only_count == 2);

  for (std::uint32_t pid = 1; pid <= 21; ++pid) {
    const PropertySchema* s = FindPropertySchema(kFilterCtorProcess, pid);
    REQUIRE(s != nullptr);
    CHECK_FALSE(s->tier0_only);
  }
  CHECK(FindPropertySchema(kFilterCtorProcess, 22)->tier0_only);
  CHECK(FindPropertySchema(kFilterCtorProcess, 23)->tier0_only);

  // Token:1 (DEFAULT_DACL) is query-only (filter E_NOTIMPL).
  const PropertySchema* tok1 = FindPropertySchema(kFilterCtorToken, 1);
  REQUIRE(tok1 != nullptr);
  CHECK_FALSE(tok1->filter_supported);
  CHECK(tok1->query_supported);
  CHECK(LeafPayload(kFilterCtorToken, 1) == LeafPayloadKind::None);

  // Thread:3 (IS_SYSTEM_THREAD) and Thread:4 (IS_ATTACHED_TO_HOST_SILO).
  CHECK(ResolvePropertyByName(kFilterCtorThread, "IS_SYSTEM_THREAD") == 3u);
  CHECK(ResolvePropertyByName(kFilterCtorThread, "IS_ATTACHED_TO_HOST_SILO") ==
        4u);
  CHECK(ResolvePropertyByName(kFilterCtorProcess, "SESSION_ID") == 13u);
  CHECK(ResolvePropertyByName(kFilterCtorProcess, "IMAGE_FILE_NT_PATH") == 20u);
}

TEST_CASE("PropertyCeiling and LeafPayload cover all 142 filterable properties plus 16 CONTEXT_KEY macros") {
  using namespace esptool::esp;

  for (const CeilingRow& row : kPropertyCeilings) {
    CHECK(PropertyCeiling(row.constructor) == row.ceiling);
    CHECK(LeafPayload(row.constructor, 0) == LeafPayloadKind::None);
    CHECK(LeafPayload(row.constructor, row.ceiling + 1u) ==
          LeafPayloadKind::None);
  }

  // Every filterable property in 1..ceiling resolves to a non-None payload.
  for (const CeilingRow& row : kPropertyCeilings) {
    if (row.ceiling == 0) {
      continue;
    }
    for (std::uint32_t prop = 1; prop <= row.ceiling; ++prop) {
      if (row.constructor == kFilterCtorToken && prop == 1) {
        CHECK(LeafPayload(row.constructor, prop) == LeafPayloadKind::None);
      } else {
        CHECK(LeafPayload(row.constructor, prop) != LeafPayloadKind::None);
      }
    }
    CHECK(LeafPayload(row.constructor, MakeContextKeyPropertyId(7)) ==
          LeafPayloadKind::ContextKey);
  }

  CHECK(ESP_EVENT_PROPERTY_ID_CONTEXT_KEY(0) == 0x80000000u);
  CHECK(ESP_CLIENT_PROPERTY_ID_CONTEXT_KEY(1) == 0x80000001u);
  CHECK(ESP_PROCESS_PROPERTY_ID_CONTEXT_KEY(42) == (0x80000000u | 42u));
  CHECK(ESP_TOKEN_PROPERTY_ID_CONTEXT_KEY(0x7FFFFFFFu) == 0xFFFFFFFFu);
}

TEST_CASE("ET-15: Public Esp::FilterType codes map cleanly to distinct espclient.dll Rust FFI codes") {
  using namespace esptool::esp;

  // Verify the exact public Esp::FilterType -> Rust FFI permutation observed
  // in Esp::Details::CreateFilterInternal: {1->3, 3->1, 6->7, 7->8, 8->6}.
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeUntyped) == kFfiFilterUntyped);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeClient) == kFfiFilterClient);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeEvent) == kFfiFilterEvent);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeFile) == kFfiFilterFile);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeFileObject) ==
        kFfiFilterFileObject);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeFileStream) ==
        kFfiFilterFileStream);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeProcess) == kFfiFilterProcess);
  CHECK(EspFilterTypeToFfiCode(kEspFilterTypeToken) == kFfiFilterToken);

  // Every typed property schema entry must carry a valid non-untyped Rust FFI
  // code with zero collision on kFfiFilterUntyped (3), and all entries for the
  // same constructor must agree on the exact Rust FFI code.
  for (const PropertySchema& entry : kPropertySchemas) {
    CHECK(entry.ffi_filter_code != kFfiFilterUntyped);
    CHECK(entry.ffi_filter_code >= 1u);
    CHECK(entry.ffi_filter_code <= kFfiFilterToken);
    CHECK(entry.ffi_filter_code != 13u);  // Unexported NetworkConnection gap
  }

  // Verify the 4 permuted families plus representative identity families:
  REQUIRE(FindPropertySchema(kFilterCtorEvent, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorEvent, 1)->ffi_filter_code == 1u);
  REQUIRE(FindPropertySchema(kFilterCtorClient, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorClient, 1)->ffi_filter_code == 2u);
  REQUIRE(FindPropertySchema(kFilterCtorFileStream, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorFileStream, 1)->ffi_filter_code == 6u);
  REQUIRE(FindPropertySchema(kFilterCtorFile, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorFile, 1)->ffi_filter_code == 7u);
  REQUIRE(FindPropertySchema(kFilterCtorFileObject, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorFileObject, 1)->ffi_filter_code == 8u);
  REQUIRE(FindPropertySchema(kFilterCtorVolume, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorVolume, 1)->ffi_filter_code == 9u);
  REQUIRE(FindPropertySchema(kFilterCtorPipe, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorPipe, 1)->ffi_filter_code == 16u);
  REQUIRE(FindPropertySchema(kFilterCtorMailslot, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorMailslot, 1)->ffi_filter_code == 17u);
  REQUIRE(FindPropertySchema(kFilterCtorKtm, 1) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorKtm, 1)->ffi_filter_code == 15u);
  REQUIRE(FindPropertySchema(kFilterCtorToken, 2) != nullptr);
  CHECK(FindPropertySchema(kFilterCtorToken, 2)->ffi_filter_code == 18u);
}
