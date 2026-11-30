// Thin wmain entry point: parses CLI options, configures logging, enters a COM
// apartment for XmlLite, and delegates to DispatchCommand.

#include <cstdio>
#include <string>

#include "cli/Commands.h"
#include "cli/Options.h"
#include "util/Log.h"
#include "util/UniqueWin.h"

int wmain(int argc, wchar_t** argv) {
  esptool::cli::Options options;
  std::string error;
  if (!esptool::cli::ParseOptions(argc, argv, options, error)) {
    std::fprintf(stderr, "%s\n", error.c_str());
    return 2;
  }
  if (options.help || options.command.empty()) {
    std::printf("%s\n", esptool::cli::Usage().c_str());
    return options.help ? 0 : 2;
  }
  esptool::LogLevel level =
      options.verbose ? esptool::LogLevel::Debug : esptool::LogLevel::Info;
  if (!options.level.empty() && !esptool::ParseLevel(options.level, level)) {
    std::fprintf(stderr, "invalid value for --level: %s\n",
                 options.level.c_str());
    return 2;
  }
  esptool::Log::SetLevel(level);
  if ((options.log_set || !options.log_path.empty()) &&
      !esptool::Log::AttachFile(options.log_path)) {
    std::fprintf(stderr, "could not open the log file: %s\n",
                 options.log_path.c_str());
    return 2;
  }
  esptool::UniqueComApartment apartment;
  const int status = esptool::cli::DispatchCommand(options);
  esptool::Log::DetachFile();
  return status;
}
