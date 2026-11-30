#include <doctest.h>

#include <string_view>

#include "esp/EspApi.h"
#include "esp/EspCatalog.h"

TEST_CASE("kTypedFilterExports slot 0 is empty and slot 10 is process") {
  using esptool::esp::FilterCreateExportForSelector;
  using esptool::esp::kTypedFilterExports;
  using esptool::esp::kUntypedFilterExport;

  CHECK(kTypedFilterExports.size() == 17);
  CHECK(std::string_view{kTypedFilterExports[0]}.empty());
  CHECK(std::string_view{kTypedFilterExports[10]} == "EspCreateProcessFilter");
  CHECK(std::string_view{kUntypedFilterExport} == "EspCreateFilter");
  CHECK(std::string_view{FilterCreateExportForSelector(0)} ==
        "EspCreateFilter");
  CHECK(std::string_view{FilterCreateExportForSelector(10)} ==
        "EspCreateProcessFilter");
  CHECK(FilterCreateExportForSelector(17) == nullptr);
}

TEST_CASE("EspCatalog filter and property query names match EspExports.inc") {
  const esptool::esp::EspApi api;

  const auto* untyped = api.Find(esptool::esp::kUntypedFilterExport);
  REQUIRE(untyped != nullptr);
  CHECK(untyped->arity == 3);
  CHECK(untyped->is_pe_export);

  for (std::size_t idx = 1; idx < esptool::esp::kTypedFilterExports.size();
       ++idx) {
    const auto* desc = api.Find(esptool::esp::kTypedFilterExports[idx]);
    REQUIRE(desc != nullptr);
    CHECK(desc->arity == 4);
    CHECK(desc->is_pe_export);
  }

  CHECK(esptool::esp::kPropertyQueryExports.size() == 15);
  for (const char* query_export : esptool::esp::kPropertyQueryExports) {
    const auto* desc = api.Find(query_export);
    REQUIRE(desc != nullptr);
    CHECK(desc->arity == 4);
    CHECK(desc->is_pe_export);
  }
}
