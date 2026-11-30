#pragma once

#include <Windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "util/StrHelpers.h"

#ifndef ESPTOOL_RULES_DIR
#define ESPTOOL_RULES_DIR "."
#endif

namespace esptool::test {

// RAII temporary file guard ensuring zero %TEMP% leaks even on assertion throw.
class ScopedTempFile {
 public:
  explicit ScopedTempFile(std::filesystem::path target)
      : path_(std::move(target)) {}

  ScopedTempFile(std::filesystem::path target, std::string_view contents)
      : path_(std::move(target)) {
    FILE* file = nullptr;
    if (_wfopen_s(&file, path_.c_str(), L"wb") == 0 && file != nullptr) {
      if (!contents.empty()) {
        (void)std::fwrite(contents.data(), 1, contents.size(), file);
      }
      std::fclose(file);
    }
  }

  ~ScopedTempFile() {
    if (!path_.empty()) {
      DeleteFileW(path_.c_str());
    }
  }

  ScopedTempFile(const ScopedTempFile&) = delete;
  ScopedTempFile& operator=(const ScopedTempFile&) = delete;

  ScopedTempFile(ScopedTempFile&& other) noexcept
      : path_(std::move(other.path_)) {
    other.path_.clear();
  }

  ScopedTempFile& operator=(ScopedTempFile&& other) noexcept {
    if (this != &other) {
      if (!path_.empty()) {
        DeleteFileW(path_.c_str());
      }
      path_ = std::move(other.path_);
      other.path_.clear();
    }
    return *this;
  }

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }
  [[nodiscard]] const wchar_t* c_str() const noexcept { return path_.c_str(); }
  [[nodiscard]] std::string utf8() const { return text::ToUtf8(path_.native()); }

 private:
  std::filesystem::path path_;
};

[[nodiscard]] inline std::filesystem::path UniqueTempPath(
    std::wstring_view prefix, std::wstring_view ext = L".tmp") {
  static std::atomic<unsigned> seq{0};
  const auto ticks =
      std::chrono::high_resolution_clock::now().time_since_epoch().count();
  std::wstring leaf(prefix);
  leaf += L"_";
  leaf += std::to_wstring(GetCurrentProcessId());
  leaf += L"_";
  leaf += std::to_wstring(++seq);
  leaf += L"_";
  leaf += std::to_wstring(ticks);
  leaf += ext;
  return std::filesystem::temp_directory_path() / leaf;
}

// Keeps wide-string storage alive for ParseOptions.
class WideArgv {
 public:
  explicit WideArgv(std::initializer_list<std::wstring_view> args) {
    store_.emplace_back(L"esptool");
    for (const std::wstring_view arg : args) {
      store_.emplace_back(arg);
    }
    ptrs_.reserve(store_.size());
    for (std::wstring& token : store_) {
      ptrs_.push_back(token.data());
    }
  }

  [[nodiscard]] int argc() const noexcept {
    return static_cast<int>(ptrs_.size());
  }

  [[nodiscard]] wchar_t** argv() noexcept { return ptrs_.data(); }

 private:
  std::vector<std::wstring> store_;
  std::vector<wchar_t*> ptrs_;
};

[[nodiscard]] inline std::filesystem::path RulesDirPath() {
  const DWORD needed = GetEnvironmentVariableW(L"ESPTOOL_RULES_DIR", nullptr, 0);
  if (needed > 1) {
    std::wstring wide(static_cast<std::size_t>(needed) - 1, L'\0');
    const DWORD copied =
        GetEnvironmentVariableW(L"ESPTOOL_RULES_DIR", wide.data(), needed);
    if (copied > 0) {
      return std::filesystem::path(std::wstring_view{wide.data(), copied});
    }
  }
  const std::filesystem::path compiled =
      std::filesystem::path(text::ToUtf16(ESPTOOL_RULES_DIR));
  std::error_code ec;
  if (std::filesystem::is_directory(compiled, ec)) {
    return compiled;
  }
  wchar_t mod_buf[MAX_PATH * 4]{};
  const DWORD mod_len = GetModuleFileNameW(nullptr, mod_buf, MAX_PATH * 4);
  if (mod_len > 0 && mod_len < MAX_PATH * 4) {
    const std::filesystem::path exe_dir =
        std::filesystem::path(std::wstring_view{mod_buf, mod_len}).parent_path();
    for (const std::filesystem::path& cand :
         {exe_dir / L"rules", exe_dir.parent_path() / L"rules",
          std::filesystem::current_path(ec) / L"rules"}) {
      if (std::filesystem::is_directory(cand, ec)) {
        return cand;
      }
    }
  }
  return compiled;
}

[[nodiscard]] inline std::filesystem::path SmokeDirPath() {
  const std::filesystem::path rules_dir = RulesDirPath();
  std::error_code ec;
  const std::filesystem::path normalized =
      std::filesystem::weakly_canonical(rules_dir, ec);
  const std::filesystem::path base = ec ? rules_dir : normalized;
  return base.parent_path() / L"smoke";
}

[[nodiscard]] inline std::string RulesFile(std::string_view leaf) {
  const std::filesystem::path full =
      RulesDirPath() / std::filesystem::path(text::ToUtf16(leaf));
  return text::ToUtf8(full.native());
}

}  // namespace esptool::test
