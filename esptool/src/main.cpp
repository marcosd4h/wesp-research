// Thin wmain entry point: parses CLI options, configures logging, enters a COM
// apartment for XmlLite, and delegates to DispatchCommand.

#include <cstdio>
#include <string>
#include <string_view>

#include "cli/Commands.h"
#include "cli/Options.h"
#include "esp/EspStatus.h"
#include "util/JsonWriter.h"
#include "util/Log.h"
#include "util/StrHelpers.h"
#include "util/UniqueWin.h"

namespace {

[[nodiscard]] bool RawArgvWantsJson(int argc, wchar_t** argv) {
  bool wants_json = false;
  for (int i = 1; i < argc; ++i) {
    const std::string tok = esptool::text::ToUtf8(argv[i]);
    if (tok == "--") {
      break;
    }
    if (tok == "--json") {
      wants_json = true;
    } else if (tok.starts_with("--json=")) {
      const std::string_view val =
          esptool::text::Trim(std::string_view(tok).substr(7));
      if (esptool::text::EqualsIgnoreCase(val, "true") || val == "1") {
        wants_json = true;
      } else if (esptool::text::EqualsIgnoreCase(val, "false") || val == "0") {
        wants_json = false;
      }
    }
  }
  return wants_json;
}

void EmitMainJsonError(std::string_view command, esptool::esp::EspResult hr,
                       std::string_view message,
                       std::string_view usage_text = {}) {
  esptool::JsonWriter jw;
  jw.BeginEnvelope(false, command, hr);
  jw.Key("error").String(message);
  if (!usage_text.empty()) {
    jw.Key("usage").String(usage_text);
  }
  jw.EndEnvelope();
  std::printf("%s\n", jw.Str().c_str());
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  esptool::cli::Options options;
  std::string error;
  if (!esptool::cli::ParseOptions(argc, argv, options, error)) {
    std::fprintf(stderr, "%s\n", error.c_str());
    if (options.json || RawArgvWantsJson(argc, argv)) {
      EmitMainJsonError(options.command, esptool::esp::kInvalidArg, error);
    }
    return 2;
  }
  if (options.help || options.command.empty()) {
    if (options.json) {
      if (options.help) {
        esptool::JsonWriter jw;
        jw.BeginEnvelope(true, "help", esptool::esp::kOk);
        jw.Key("usage").String(esptool::cli::Usage());
        jw.EndEnvelope();
        std::printf("%s\n", jw.Str().c_str());
      } else {
        EmitMainJsonError("", esptool::esp::kInvalidArg,
                          "no command specified", esptool::cli::Usage());
      }
    } else {
      std::printf("%s\n", esptool::cli::Usage().c_str());
    }
    return options.help ? 0 : 2;
  }
  esptool::LogLevel level =
      options.verbose ? esptool::LogLevel::Debug : esptool::LogLevel::Info;
  if (!options.level.empty() && !esptool::ParseLevel(options.level, level)) {
    const std::string msg = "invalid value for --level: " + options.level;
    std::fprintf(stderr, "%s\n", msg.c_str());
    if (options.json) {
      EmitMainJsonError(options.command, esptool::esp::kInvalidArg, msg);
    }
    return 2;
  }
  esptool::Log::SetLevel(level);
  if ((options.log_set || !options.log_path.empty()) &&
      !esptool::Log::AttachFile(options.log_path)) {
    const std::string msg = "could not open the log file: " + options.log_path;
    std::fprintf(stderr, "%s\n", msg.c_str());
    if (options.json) {
      EmitMainJsonError(options.command, esptool::esp::kInvalidArg, msg);
    }
    return 2;
  }
  esptool::UniqueComApartment apartment;
  const int status = esptool::cli::DispatchCommand(options);
  esptool::Log::DetachFile();
  return status;
}
