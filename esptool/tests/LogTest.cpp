#include <doctest.h>

#include "util/Log.h"
#include "util/StrHelpers.h"

#include <Windows.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace {

struct LevelGuard {
  ~LevelGuard() {
    esptool::Log::SetLevel(esptool::LogLevel::Info);
    esptool::Log::DetachFile();
  }
};

struct ScopedTempFile {
  std::filesystem::path path;

  explicit ScopedTempFile(std::filesystem::path target)
      : path(std::move(target)) {}

  ~ScopedTempFile() {
    esptool::Log::DetachFile();
    if (!path.empty()) {
      DeleteFileW(path.c_str());
    }
  }

  ScopedTempFile(const ScopedTempFile&) = delete;
  ScopedTempFile& operator=(const ScopedTempFile&) = delete;
};

struct ScopedTempDir {
  std::filesystem::path path;

  explicit ScopedTempDir(std::filesystem::path target)
      : path(std::move(target)) {
    CreateDirectoryW(path.c_str(), nullptr);
  }

  ~ScopedTempDir() {
    esptool::Log::DetachFile();
    if (!path.empty()) {
      RemoveDirectoryW(path.c_str());
    }
  }

  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};

void RestoreInfoLevel() { esptool::Log::SetLevel(esptool::LogLevel::Info); }

std::wstring UniqueStampWide() {
  return std::to_wstring(
             std::chrono::high_resolution_clock::now().time_since_epoch().count()) +
         L"_" + std::to_wstring(GetCurrentProcessId());
}

std::filesystem::path UniqueTempLogPath() {
  return std::filesystem::temp_directory_path() /
         (L"esptool_logtest_" + UniqueStampWide() + L".log");
}

}  // namespace

TEST_CASE("ParseLevel accepts canonical levels case-insensitively and rejects unknown") {
  using esptool::LogLevel;
  using esptool::ParseLevel;

  LogLevel out = LogLevel::Info;
  CHECK(ParseLevel("trace", out));
  CHECK(out == LogLevel::Trace);
  CHECK(ParseLevel("DEBUG", out));
  CHECK(out == LogLevel::Debug);
  CHECK(ParseLevel("Info", out));
  CHECK(out == LogLevel::Info);
  CHECK(ParseLevel("wArN", out));
  CHECK(out == LogLevel::Warn);
  CHECK(ParseLevel("ERROR", out));
  CHECK(out == LogLevel::Error);

  out = LogLevel::Warn;
  CHECK_FALSE(ParseLevel("", out));
  CHECK(out == LogLevel::Warn);
  CHECK_FALSE(ParseLevel("bogus", out));
  CHECK(out == LogLevel::Warn);
  CHECK_FALSE(ParseLevel("abcd", out));
  CHECK(out == LogLevel::Warn);
  CHECK_FALSE(ParseLevel("verbose", out));
  CHECK(out == LogLevel::Warn);
  CHECK_FALSE(ParseLevel("2", out));
  CHECK(out == LogLevel::Warn);
}

TEST_CASE("Log WouldLog follows SetLevel") {
  using esptool::Log;
  using esptool::LogLevel;

  LevelGuard guard;
  constexpr LogLevel kAll[] = {LogLevel::Trace, LogLevel::Debug, LogLevel::Info,
                               LogLevel::Warn, LogLevel::Error};
  for (LogLevel set : kAll) {
    Log::SetLevel(set);
    CHECK(Log::Level() == set);
    for (LogLevel query : kAll) {
      const bool expected =
          static_cast<int>(query) >= static_cast<int>(set);
      CHECK(Log::WouldLog(query) == expected);
    }
  }
}

TEST_CASE("Log AttachFile appends an INFO line then ScopedTempFile cleans up") {
  using esptool::Log;
  using esptool::LogLevel;

  LevelGuard guard;
  RestoreInfoLevel();

  std::filesystem::path raw_path = UniqueTempLogPath();
  {
    ScopedTempFile temp(raw_path);
    const std::string utf8_path = esptool::text::ToUtf8(temp.path.native());
    REQUIRE(Log::AttachFile(utf8_path));
    Log::Write(LogLevel::Info, "esptool-log-file-smoke");
    Log::DetachFile();

    std::string contents;
    {
      std::ifstream in(temp.path, std::ios::binary);
      REQUIRE(in);
      contents.assign(std::istreambuf_iterator<char>(in),
                      std::istreambuf_iterator<char>());
    }
    CHECK(contents.find("[INFO ]") != std::string::npos);
    CHECK(contents.find("esptool-log-file-smoke") != std::string::npos);
  }
  CHECK_FALSE(std::filesystem::exists(raw_path));
}

TEST_CASE("Log AttachFile opens UTF-16 non-ASCII path with spaces via _wfsopen") {
  using esptool::Log;
  using esptool::LogLevel;

  LevelGuard guard;
  RestoreInfoLevel();

  const std::filesystem::path dir_path =
      std::filesystem::temp_directory_path() /
      (L"esptool dir with spaces_" + UniqueStampWide());
  std::filesystem::path file_path;
  {
    ScopedTempDir temp_dir(dir_path);
    file_path = temp_dir.path / L"esptool_log_\u03B1\u03B2_\u4E2D\u6587.log";
    ScopedTempFile temp_file(file_path);

    const std::string utf8_path = esptool::text::ToUtf8(temp_file.path.native());
    REQUIRE(Log::AttachFile(utf8_path));
    Log::Write(LogLevel::Info, "utf16-non-ascii-path-ok");
    Log::DetachFile();

    std::string contents;
    {
      std::ifstream in(temp_file.path, std::ios::binary);
      REQUIRE(in);
      contents.assign(std::istreambuf_iterator<char>(in),
                      std::istreambuf_iterator<char>());
    }
    CHECK(contents.find("utf16-non-ascii-path-ok") != std::string::npos);
  }
  CHECK_FALSE(std::filesystem::exists(file_path));
  CHECK_FALSE(std::filesystem::exists(dir_path));
}

TEST_CASE("Log AttachFile rejects empty and illegal paths without leaking temp files") {
  using esptool::Log;
  using esptool::LogLevel;

  LevelGuard guard;
  RestoreInfoLevel();

  CHECK_FALSE(Log::AttachFile({}));
  CHECK_FALSE(Log::AttachFile(std::string("esptool_nul\0hidden.log", 22)));

  std::filesystem::path raw_path = UniqueTempLogPath();
  {
    ScopedTempFile temp(raw_path);
    const std::string utf8_path = esptool::text::ToUtf8(temp.path.native());
    REQUIRE(Log::AttachFile(utf8_path));
    CHECK_FALSE(Log::AttachFile("?:\\esptool_illegal_log_path\\x.log"));

    const std::string after_failed = "esptool-log-after-failed-attach";
    Log::Write(LogLevel::Info, after_failed);
    Log::DetachFile();

    std::string contents;
    {
      std::ifstream in(temp.path, std::ios::binary);
      REQUIRE(in);
      contents.assign(std::istreambuf_iterator<char>(in),
                      std::istreambuf_iterator<char>());
    }
    CHECK(contents.find(after_failed) == std::string::npos);
  }
  CHECK_FALSE(std::filesystem::exists(raw_path));
}
