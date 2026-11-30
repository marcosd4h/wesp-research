#include <doctest.h>

#include <array>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>

#include "esp/EspApi.h"

namespace {

std::array<std::uintptr_t, 5> g_captured_args{};

std::int64_t __fastcall CaptureFiveArgsStub(std::uintptr_t a0,
                                            std::uintptr_t a1,
                                            std::uintptr_t a2,
                                            std::uintptr_t a3,
                                            std::uintptr_t a4) {
  g_captured_args = {a0, a1, a2, a3, a4};
  return static_cast<std::int64_t>(a4 + 100);
}

}  // namespace

TEST_CASE("Default EspApi has 121 catalog rows and 120 PE exports") {
  const esptool::esp::EspApi api;

  CHECK(api.ExportCount() == 121);
  CHECK(api.PeExportCount() == 120);
  CHECK(api.ResolvedCount() == 0);
  CHECK(api.Missing().size() == 120);
  CHECK_FALSE(api.IsLoaded());
  CHECK(api.LoadedPath().empty());

  const esptool::esp::ExportDescriptor* crt = api.Find("_DllMainCRTStartup");
  REQUIRE(crt != nullptr);
  CHECK_FALSE(crt->is_pe_export);
}

TEST_CASE("Find returns unresolved EspCreateRule and rejects unknown names") {
  const esptool::esp::EspApi api;

  const esptool::esp::ExportDescriptor* rule = api.Find("EspCreateRule");
  REQUIRE(rule != nullptr);
  CHECK(rule->name == "EspCreateRule");
  CHECK(rule->arity == 2);
  CHECK(rule->is_pe_export);
  CHECK_FALSE(rule->signature.empty());
  CHECK(rule->address == nullptr);

  const esptool::esp::ExportDescriptor* unknown = api.Find("no-such-export");
  CHECK(unknown == nullptr);
}

TEST_CASE("Resolve returns nullptr for catalog and unknown names") {
  const esptool::esp::EspApi api;

  CHECK(api.Resolve("EspCreateRule") == nullptr);
  CHECK(api.Resolve("no-such-export") == nullptr);
}

TEST_CASE("Invoke on unresolved returns 0, kMaxArity is 5, and 5th arg reaches [rsp+28h]") {
  using esptool::esp::EspApi;

  EspApi api;
  const esptool::esp::ExportDescriptor* rule = api.Find("EspCreateRule");
  REQUIRE(rule != nullptr);
  CHECK(rule->address == nullptr);

  const std::array<std::uintptr_t, EspApi::kMaxArity> none{};
  CHECK(api.Invoke(*rule, none) == 0);
  CHECK(EspApi::kMaxArity == 5);

  REQUIRE(api.BindExport("EspSetEventQueueStateChangeCallback",
                         reinterpret_cast<FARPROC>(&CaptureFiveArgsStub)));
  const esptool::esp::ExportDescriptor* state_cb =
      api.Find("EspSetEventQueueStateChangeCallback");
  REQUIRE(state_cb != nullptr);
  CHECK(state_cb->arity == 5);

  g_captured_args.fill(0xDEADBEEF);
  const std::array<std::uintptr_t, EspApi::kMaxArity> args5 = {
      0x11, 0x22, 0x33, 80, 50};
  CHECK(api.Invoke(*state_cb, args5) == 150);
  CHECK(g_captured_args[0] == 0x11);
  CHECK(g_captured_args[1] == 0x22);
  CHECK(g_captured_args[2] == 0x33);
  CHECK(g_captured_args[3] == 80);
  CHECK(g_captured_args[4] == 50);

  // Unused 5th argument slot is deterministically zero-initialized.
  const std::array<std::uintptr_t, EspApi::kMaxArity> args4 = {1, 2, 3, 4};
  CHECK(api.Invoke(*state_cb, args4) == 100);
  CHECK(g_captured_args[4] == 0);
}

TEST_CASE("Export names are unique nonempty and arity is at most kMaxArity") {
  using esptool::esp::EspApi;

  const EspApi api;
  std::set<std::string_view> names;
  std::size_t pe_count = 0;

  for (const esptool::esp::ExportDescriptor& descriptor : api.Exports()) {
    CHECK_FALSE(descriptor.name.empty());
    CHECK(descriptor.arity <= EspApi::kMaxArity);
    if (descriptor.is_pe_export) {
      ++pe_count;
    }
    const bool unique = names.insert(descriptor.name).second;
    CHECK(unique);
  }

  CHECK(pe_count == 120);
  CHECK(names.size() == api.ExportCount());
  CHECK(names.size() == 121);
}

TEST_CASE("Load of a nonexistent explicit path fails without loading") {
  esptool::esp::EspApi api;
  const bool loaded = api.Load(
      L"C:\\this\\path\\does\\not\\exist\\esptool-ut\\espclient.dll");
  CHECK_FALSE(loaded);

  const bool mentions_could_not_load =
      api.LastErrorMessage().find("could not load") != std::string::npos;
  CHECK(mentions_could_not_load);
  CHECK_FALSE(api.IsLoaded());
  CHECK(api.LoadedPath().empty());
  CHECK(api.ResolvedCount() == 0);
  CHECK(api.ExportCount() == 121);
  CHECK(api.PeExportCount() == 120);

  const std::string load_error = api.LastErrorMessage();
  api.Unload();
  CHECK(api.LastErrorMessage() == load_error);
  CHECK_FALSE(api.IsLoaded());
  CHECK(api.ResolvedCount() == 0);
}

TEST_CASE("Known export arities match EspExports.inc including 5-arg exports") {
  const esptool::esp::EspApi api;

  const esptool::esp::ExportDescriptor* allocate =
      api.Find("EspAllocateEventNotification");
  REQUIRE(allocate != nullptr);
  CHECK(allocate->arity == 0);

  const esptool::esp::ExportDescriptor* connect =
      api.Find("EspConnectEventQueueWithCallback");
  REQUIRE(connect != nullptr);
  CHECK(connect->arity == 4);

  const esptool::esp::ExportDescriptor* iocp =
      api.Find("EspConnectEventQueueWithIocp");
  REQUIRE(iocp != nullptr);
  CHECK(iocp->arity == 3);

  const esptool::esp::ExportDescriptor* stream_by_id =
      api.Find("EspCreateFileStreamReferenceById");
  REQUIRE(stream_by_id != nullptr);
  CHECK(stream_by_id->arity == 5);

  const esptool::esp::ExportDescriptor* state_cb =
      api.Find("EspSetEventQueueStateChangeCallback");
  REQUIRE(state_cb != nullptr);
  CHECK(state_cb->arity == 5);

  const esptool::esp::ExportDescriptor* filter =
      api.Find("EspCreateClientFilter");
  REQUIRE(filter != nullptr);
  CHECK(filter->arity == 4);
}
