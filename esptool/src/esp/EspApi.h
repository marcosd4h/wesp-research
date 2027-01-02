#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspTypes.h"
#include "util/UniqueHandle.h"

namespace esptool::esp {

// One resolved (or unresolved) catalog entry of espclient.dll.
// is_pe_export is true for all 120 PE exports and false only for the
// non-exported PE entry point.
struct ExportDescriptor {
  std::string name;
  std::uint8_t arity = 0;
  std::string signature;
  FARPROC address = nullptr;
  bool is_pe_export = true;
};

// Runtime linker for espclient.dll.
//
// The library is loaded with LoadLibraryExW and every export is resolved with
// GetProcAddress. No import library is used, so the tool runs against any
// compatible espclient.dll found at run time.
class EspApi {
 public:
  // Maximum verified export arity across all 120 espclient.dll PE exports.
  // Five pointer-sized Win64 slots (rcx, rdx, r8, r9, [rsp+28h]) cover every
  // export, zero-initializing [rsp+28h] when arity < 5.
  static constexpr std::size_t kMaxArity = 5;

  EspApi() = default;
  ~EspApi();

  EspApi(const EspApi&) = delete;
  EspApi& operator=(const EspApi&) = delete;
  EspApi(EspApi&&) = delete;
  EspApi& operator=(EspApi&&) = delete;

  // Loads the library. When explicit_path is empty, the executable directory
  // and the default search order are tried. Returns false on failure; use
  // LastErrorMessage for the reason.
  [[nodiscard]] bool Load(const std::wstring& explicit_path = {});
  void Unload();

  // Binds or clears an in-memory stub address for a catalog entry without
  // loading espclient.dll. Used by host unit tests.
  bool BindExport(std::string_view name, FARPROC address) noexcept;

  [[nodiscard]] bool IsLoaded() const noexcept {
    return static_cast<bool>(module_);
  }
  [[nodiscard]] const std::wstring& LoadedPath() const noexcept {
    return loaded_path_;
  }
  [[nodiscard]] const std::string& LastErrorMessage() const noexcept {
    return last_error_;
  }

  [[nodiscard]] const std::vector<ExportDescriptor>& Exports() const noexcept {
    return exports_;
  }
  [[nodiscard]] std::size_t ExportCount() const noexcept {
    return exports_.size();
  }
  [[nodiscard]] std::size_t PeExportCount() const noexcept;
  [[nodiscard]] std::size_t ResolvedCount() const noexcept;
  [[nodiscard]] std::vector<std::string> Missing() const;
  [[nodiscard]] const ExportDescriptor* Find(
      std::string_view name) const noexcept;

  [[nodiscard]] FARPROC Resolve(std::string_view name) const noexcept;

  // Resolves an export to a typed function pointer.
  template <typename Function>
  [[nodiscard]] Function Typed(std::string_view name) const noexcept {
    return reinterpret_cast<Function>(Resolve(name));
  }

  // Invokes a resolved export through the 5-argument Win64 raw signature.
  [[nodiscard]] std::int64_t Invoke(
      const ExportDescriptor& descriptor,
      const std::array<std::uintptr_t, kMaxArity>& arguments,
      bool* caught = nullptr) const noexcept;

 private:
  esptool::UniqueModule module_;
  std::wstring loaded_path_;
  std::string last_error_;
  std::vector<ExportDescriptor> exports_ = BuildCatalog();

  static std::vector<ExportDescriptor> BuildCatalog();
};

static_assert(EspApi::kMaxArity == 5, "EspApi::kMaxArity must be 5");

}  // namespace esptool::esp
