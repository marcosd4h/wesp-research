#include "cli/Options.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>

#include "ppl/Protection.h"
#include "ppl/TokenAttribute.h"
#include "util/Log.h"
#include "util/StrHelpers.h"

namespace esptool::cli {
namespace {

// Matches an exact flag or a --flag=value form.
[[nodiscard]] bool IsFlag(std::string_view token,
                          std::string_view flag) noexcept {
  if (token == flag) {
    return true;
  }
  return token.starts_with(flag) && token.size() > flag.size() &&
         token[flag.size()] == '=';
}

// Reads a flag value from either the trailing =value or the next argument.
[[nodiscard]] bool TakeValue(int argc, wchar_t** argv, int& index,
                             std::string_view token, std::string_view flag,
                             std::string& value, std::string& error) {
  const std::size_t equals = token.find('=');
  if (equals != std::string_view::npos) {
    value.assign(token.substr(equals + 1));
    return true;
  }
  if (index + 1 >= argc) {
    error = std::format("missing value for {}", flag);
    return false;
  }
  ++index;
  value = text::ToUtf8(argv[index]);
  // Never consume a scope selector as another option's missing argument.
  // A literal selector can still be supplied with --option=--literal.
  constexpr std::string_view selectors[] = {
      "--rule-id", "--remove-rule", "--enable-rule", "--disable-rule",
      "--guid", "--rules", "--queue-guid", "--lifetime",
      "--collection-lifetime", "--all", "--all-client", "--clear-queue",
      "--add-or-replace", "--replace-all", "--fresh", "--mvi-guid"};
  if (std::ranges::any_of(selectors, [&](auto name) { return IsFlag(value, name); })) {
    error = std::format("missing value for {}", flag);
    return false;
  }
  return true;
}

struct StringFlag {
  const char* flag;
  std::string Options::* field;
};

constexpr std::array kStringFlags = std::to_array<StringFlag>({
    {"--dll", &Options::dll_path},
    {"--rules", &Options::rules_path},
    {"--log", &Options::log_path},
    {"--pipe", &Options::pipe_name},
    {"--service", &Options::service_name},
    {"--level", &Options::level},
    {"--permission", &Options::permission},
    {"--guid", &Options::guid},
    {"--collection-id", &Options::collection_id},
    {"--kind", &Options::kind},
    {"--pid", &Options::pid},
    {"--tid", &Options::tid},
    {"--path", &Options::path},
    {"--file-id", &Options::file_id},
    {"--volume", &Options::volume},
    {"--stream", &Options::stream},
    {"--name", &Options::object_name},
    {"--event-id", &Options::event_id},
    {"--properties", &Options::properties},
    {"--supported", &Options::supported},
    {"--client-name", &Options::client_name},
    {"--altitude", &Options::altitude},
    {"--ifeo-tag", &Options::ifeo_tag},
    {"--worker-stage", &Options::worker_stage},
    {"--state-callback", &Options::state_callback},
    {"--event", &Options::event_filter},
    {"--pattern", &Options::pattern},
    {"--input", &Options::pattern_input},
    {"--rule-id", &Options::rule_id},
    {"--remove-rule", &Options::remove_rule},
    {"--enable-rule", &Options::enable_rule},
    {"--disable-rule", &Options::disable_rule},
    {"--context-key", &Options::context_key},
    {"--context-value", &Options::context_value},
    {"--context-value-type", &Options::context_value_type},
    {"--context-op", &Options::context_op},
    {"--context-transform", &Options::context_transform},
    {"--context-lifetime", &Options::context_lifetime},
    {"--queue-guid", &Options::queue_guid},
});

struct BoolFlag {
  const char* flag;
  bool Options::* field;
};

constexpr std::array kBoolFlags = std::to_array<BoolFlag>({
    {"--help", &Options::help},
    {"-h", &Options::help},
    {"--verbose", &Options::verbose},
    {"-v", &Options::verbose},
    {"--no-provision", &Options::no_provision},
    {"--no-auto-provision", &Options::no_auto_provision},
    {"--force-provision", &Options::force_provision},
    {"--force-hop", &Options::force_hop},
    {"--no-hop", &Options::no_hop},
    {"--no-elevate", &Options::no_elevate},
    {"--clear-attribute", &Options::clear_attribute},
    {"--isolated", &Options::isolated},
    {"--json", &Options::json},
    {"--iocp", &Options::iocp},
    {"--enforce-compat", &Options::enforce_compat},
    {"--bypass-eventtype", &Options::bypass_eventtype},
    {"--add-or-replace", &Options::add_or_replace},
    {"--replace-all", &Options::replace_all},
    {"--fresh", &Options::fresh},
    {"--raw-exit", &Options::raw_exit},
    {"--all", &Options::all},
    {"--all-client", &Options::all_client},
    {"--connected", &Options::connected},
    {"--descriptor", &Options::descriptor},
    {"--clear-queue", &Options::clear_queue},
    {"--ignore-case", &Options::ignore_case},
    {"--from-notify", &Options::from_notify},
    {"--duplicate", &Options::duplicate},
    {"--context-set", &Options::context_set},
    {"--context-enum", &Options::context_enum},
    {"--context-remove", &Options::context_remove},
    {"--require-all-properties", &Options::require_all_properties},
    {"--expect-zero", &Options::expect_zero},
    {"--allow-zero", &Options::allow_zero},
    {"--enum-ids", &Options::enum_ids},
    {"--open", &Options::open_collection},
    {"--no-pattern-match", &Options::no_pattern_match},
    {"--case-sensitive", &Options::case_sensitive},
});

struct CountFlag {
  const char* flag;
  unsigned Options::* field;
};

constexpr std::array kCountFlags = std::to_array<CountFlag>({
    {"--duration", &Options::duration_ms},
    {"--max", &Options::max_notifications},
    {"--type", &Options::collection_type},
    {"--lifetime", &Options::collection_lifetime},
    {"--collection-lifetime", &Options::collection_lifetime},
    {"--collection-string-flags", &Options::collection_string_flags},
    {"--max-workers", &Options::max_workers},
    {"--queue-buffers", &Options::queue_buffers},
});

template <typename Flag, std::size_t N>
[[nodiscard]] const Flag* FindFlag(const std::array<Flag, N>& flags,
                                   std::string_view token) noexcept {
  const auto found = std::ranges::find_if(
      flags, [&](const Flag& entry) { return IsFlag(token, entry.flag); });
  return found != flags.end() ? &*found : nullptr;
}

[[nodiscard]] bool ParseBoolFlagValue(std::string_view raw,
                                      bool& out) noexcept {
  const std::string_view trimmed = text::Trim(raw);
  if (text::EqualsIgnoreCase(trimmed, "true") || trimmed == "1") {
    out = true;
    return true;
  }
  if (text::EqualsIgnoreCase(trimmed, "false") || trimmed == "0") {
    out = false;
    return true;
  }
  return false;
}

[[nodiscard]] bool ParseCount(std::string_view value, unsigned& out) noexcept {
  std::uint64_t parsed = 0;
  if (!text::ParseUnsigned(value, parsed) ||
      parsed > std::numeric_limits<unsigned>::max()) {
    return false;
  }
  out = static_cast<unsigned>(parsed);
  return true;
}

[[nodiscard]] bool ParseMviGuidValue(std::string_view raw,
                                     bool& out_requested,
                                     std::string& out_guid,
                                     std::string& error) {
  const std::string_view trimmed = text::Trim(raw);
  if (trimmed.empty() || text::EqualsIgnoreCase(trimmed, "true") ||
      trimmed == "1") {
    out_requested = true;
    out_guid.clear();
    return true;
  }
  if (text::EqualsIgnoreCase(trimmed, "false") || trimmed == "0") {
    out_requested = false;
    out_guid.clear();
    return true;
  }
  std::array<std::uint8_t, text::kGuidOctets> bytes{};
  if (!text::ParseGuid(trimmed, bytes)) {
    error = std::format("invalid value for --mvi-guid: {}", raw);
    return false;
  }
  const esp::Guid parsed = std::bit_cast<esp::Guid>(bytes);
  if (parsed.data1 != ppl::kMviClientGuidData1) {
    error = std::format(
        "--mvi-guid requires ClientGuid.Data1 == 0x4D564900 (got 0x{:08X})",
        parsed.data1);
    return false;
  }
  out_requested = true;
  out_guid.assign(trimmed);
  return true;
}

}  // namespace

// Recover output mode after a syntax error using the parser's argument arity.
bool WantsJson(int argc, wchar_t** argv) {
  bool enabled = false;
  for (int i = 1; i < argc; ++i) {
    const std::string token = text::ToUtf8(argv[i]);
    if (token == "--") break;
    if (IsFlag(token, "--json")) {
      if (token == "--json") {
        enabled = true;
      } else {
        bool value = false;
        if (ParseBoolFlagValue(std::string_view(token).substr(7), value)) {
          enabled = value;
        }
      }
    } else if (token.find('=') == std::string::npos &&
               (FindFlag(kStringFlags, token) || FindFlag(kCountFlags, token) ||
                token == "--collection-add" || token == "--collection-remove")) {
      ++i;
    }
  }
  return enabled;
}

bool ParseOptions(int argc, wchar_t** argv, Options& out, std::string& error) {
  out = Options{};
  error.clear();
  if (argc > 1) {
    out.tokens.reserve(static_cast<std::size_t>(argc - 1));
    for (int index = 1; index < argc; ++index) {
      out.tokens.emplace_back(argv[index]);
    }
  }
  bool positional_only = false;
  for (int index = 1; index < argc; ++index) {
    const std::string token = text::ToUtf8(argv[index]);
    if (positional_only) {
      out.positional.push_back(token);
      continue;
    }
    if (token == "--") {
      positional_only = true;
      continue;
    }
    const bool looks_like_flag =
        !token.empty() && token[0] == '-' && token != "-";
    if (!looks_like_flag) {
      if (out.command.empty()) {
        out.command = token;
      } else {
        out.positional.push_back(token);
      }
      continue;
    }

    if (IsFlag(token, "--mvi-guid")) {
      const std::size_t equals = token.find('=');
      if (equals != std::string_view::npos) {
        if (!ParseMviGuidValue(std::string_view(token).substr(equals + 1),
                               out.mvi_guid_requested, out.mvi_guid, error)) {
          return false;
        }
      } else {
        out.mvi_guid_requested = true;
        if (index + 1 < argc) {
          const std::string next = text::ToUtf8(argv[index + 1]);
          std::array<std::uint8_t, text::kGuidOctets> bytes{};
          if (!next.empty() && next[0] != '-' && text::ParseGuid(next, bytes)) {
            ++index;
            if (!ParseMviGuidValue(next, out.mvi_guid_requested, out.mvi_guid,
                                   error)) {
              return false;
            }
          }
        }
      }
      continue;
    }

    if (IsFlag(token, "--collection-add")) {
      std::string entry_val;
      if (!TakeValue(argc, argv, index, token, "--collection-add", entry_val,
                     error)) {
        return false;
      }
      out.collection_add.push_back(std::move(entry_val));
      continue;
    }
    if (IsFlag(token, "--collection-remove")) {
      std::string entry_val;
      if (!TakeValue(argc, argv, index, token, "--collection-remove", entry_val,
                     error)) {
        return false;
      }
      out.collection_remove.push_back(std::move(entry_val));
      continue;
    }

    std::string value;
    if (const StringFlag* entry = FindFlag(kStringFlags, token)) {
      if (!TakeValue(argc, argv, index, token, entry->flag, value, error)) {
        return false;
      }
      // Never collapse an explicit, empty selection into a bulk operation.
      if (entry->field == &Options::rule_id || entry->field == &Options::remove_rule ||
          entry->field == &Options::enable_rule || entry->field == &Options::disable_rule ||
          entry->field == &Options::guid || entry->field == &Options::queue_guid ||
          entry->field == &Options::collection_id || entry->field == &Options::context_key ||
          entry->field == &Options::properties || entry->field == &Options::supported ||
          entry->field == &Options::kind || entry->field == &Options::rules_path) {
        if (text::Trim(value).empty() || !(out.*(entry->field)).empty()) {
          error = std::format("{} requires one nonempty value", entry->flag);
          return false;
        }
      }
      out.*(entry->field) = value;
      if (std::string_view(entry->flag) == "--log") {
        out.log_set = true;
      } else if (std::string_view(entry->flag) == "--client-name") {
        out.client_name_set = true;
      } else if (std::string_view(entry->flag) == "--pattern") {
        out.pattern_set = true;
      } else if (std::string_view(entry->flag) == "--input") {
        out.input_set = true;
      } else if (std::string_view(entry->flag) == "--worker-stage") {
        if (text::Trim(value).empty()) {
          error = "invalid value for --worker-stage: ";
          return false;
        }
        out.worker = true;
      }
      continue;
    }
    if (const BoolFlag* entry = FindFlag(kBoolFlags, token)) {
      const std::size_t equals = token.find('=');
      if (equals != std::string_view::npos) {
        const std::string_view raw_bool =
            std::string_view(token).substr(equals + 1);
        bool parsed_bool = false;
        if (!ParseBoolFlagValue(raw_bool, parsed_bool)) {
          error = std::format("invalid value for {}: {}", entry->flag, raw_bool);
          return false;
        }
        out.*(entry->field) = parsed_bool;
      } else {
        out.*(entry->field) = true;
      }
      continue;
    }
    if (IsFlag(token, "--worker")) {
      const std::size_t equals = token.find('=');
      bool parsed_worker = true;
      if (equals != std::string_view::npos) {
        const std::string_view raw_bool =
            std::string_view(token).substr(equals + 1);
        if (!ParseBoolFlagValue(raw_bool, parsed_worker)) {
          error = std::format("invalid value for --worker: {}", raw_bool);
          return false;
        }
      }
      out.worker = parsed_worker;
      if (parsed_worker && out.worker_stage.empty()) {
        out.worker_stage = "worker";
      }
      continue;
    }
    if (const CountFlag* entry = FindFlag(kCountFlags, token)) {
      if (!TakeValue(argc, argv, index, token, entry->flag, value, error)) {
        return false;
      }
      if (!ParseCount(value, out.*(entry->field))) {
        error = std::format("invalid value for {}: {}", entry->flag, value);
        return false;
      }
      if (std::string_view(entry->flag) == "--duration") {
        out.duration_set = true;
      } else if (std::string_view(entry->flag) == "--max") {
        out.max_notifications_set = true;
      } else if (std::string_view(entry->flag) == "--type") {
        out.collection_type_set = true;
      } else if (std::string_view(entry->flag) == "--lifetime") {
        out.lifetime_set = true;
        out.collection_lifetime_set = true;
      } else if (std::string_view(entry->flag) == "--collection-lifetime") {
        out.collection_lifetime_set = true;
        out.lifetime_set = true;
      } else if (std::string_view(entry->flag) == "--collection-string-flags") {
        out.collection_string_flags_set = true;
      } else if (std::string_view(entry->flag) == "--max-workers") {
        out.max_workers_set = true;
      } else if (std::string_view(entry->flag) == "--queue-buffers") {
        out.queue_buffers_set = true;
      }
      continue;
    }
    error = std::format("unknown option: {}", token);
    return false;
  }

  if (out.command.empty() && !out.ifeo_tag.empty()) {
    out.command = "ifeo-tag";
  }

  if (out.no_provision && out.force_provision) {
    error = "cannot specify both --no-provision and --force-provision";
    return false;
  }
  if (out.no_provision && !out.permission.empty()) {
    error = "cannot specify both --no-provision and --permission";
    return false;
  }
  if (out.no_hop && out.force_hop) {
    error = "cannot specify both --no-hop and --force-hop";
    return false;
  }
  if (out.expect_zero && out.allow_zero) {
    error = "cannot specify both --expect-zero and --allow-zero";
    return false;
  }
  if (out.context_set && out.context_remove) {
    error = "cannot specify both --context-set and --context-remove";
    return false;
  }
  if (!out.context_key.empty()) {
    std::uint64_t parsed_key = 0;
    if (!text::ParseUnsigned(text::Trim(out.context_key), parsed_key) ||
        parsed_key > 0x7FFFFFFFu) {
      error = std::format("invalid value for --context-key: {}", out.context_key);
      return false;
    }
  }
  if (!out.context_value_type.empty()) {
    const std::string_view vt = text::Trim(out.context_value_type);
    const bool valid =
        vt == "1" || vt == "2" || vt == "3" ||
        text::EqualsIgnoreCase(vt, "int") ||
        text::EqualsIgnoreCase(vt, "integer") ||
        text::EqualsIgnoreCase(vt, "uint64") ||
        text::EqualsIgnoreCase(vt, "string") ||
        text::EqualsIgnoreCase(vt, "str") ||
        text::EqualsIgnoreCase(vt, "unicode") ||
        text::EqualsIgnoreCase(vt, "binary") ||
        text::EqualsIgnoreCase(vt, "bin") ||
        text::EqualsIgnoreCase(vt, "hex");
    if (!valid) {
      error = std::format("invalid value for --context-value-type: {}",
                          out.context_value_type);
      return false;
    }
  }
  if (!out.context_op.empty()) {
    const std::string_view op = text::Trim(out.context_op);
    const bool valid =
        op == "1" || op == "2" || op == "3" || op == "4" || op == "5" ||
        text::EqualsIgnoreCase(op, "create") ||
        text::EqualsIgnoreCase(op, "create-or-replace") ||
        text::EqualsIgnoreCase(op, "create-if-not-found") ||
        text::EqualsIgnoreCase(op, "remove") ||
        text::EqualsIgnoreCase(op, "delete") ||
        text::EqualsIgnoreCase(op, "modify");
    if (!valid) {
      error = std::format("invalid value for --context-op: {}", out.context_op);
      return false;
    }
  }
  if (!out.context_transform.empty()) {
    const std::string_view tf = text::Trim(out.context_transform);
    const bool valid =
        (tf.size() == 1 && tf[0] >= '1' && tf[0] <= '9') ||
        text::EqualsIgnoreCase(tf, "add") ||
        text::EqualsIgnoreCase(tf, "sub") ||
        text::EqualsIgnoreCase(tf, "subtract") ||
        text::EqualsIgnoreCase(tf, "mul") ||
        text::EqualsIgnoreCase(tf, "multiply") ||
        text::EqualsIgnoreCase(tf, "div") ||
        text::EqualsIgnoreCase(tf, "divide") ||
        text::EqualsIgnoreCase(tf, "mod") ||
        text::EqualsIgnoreCase(tf, "modulo") ||
        text::EqualsIgnoreCase(tf, "bitand") ||
        text::EqualsIgnoreCase(tf, "and") ||
        text::EqualsIgnoreCase(tf, "bitor") ||
        text::EqualsIgnoreCase(tf, "or") ||
        text::EqualsIgnoreCase(tf, "bitxor") ||
        text::EqualsIgnoreCase(tf, "xor") ||
        text::EqualsIgnoreCase(tf, "bitnot") ||
        text::EqualsIgnoreCase(tf, "not");
    if (!valid) {
      error = std::format("invalid value for --context-transform: {}",
                          out.context_transform);
      return false;
    }
  }
  if (!out.context_value.empty()) {
    const std::string_view vt = text::Trim(out.context_value_type);
    const bool is_string_type =
        vt == "2" || text::EqualsIgnoreCase(vt, "string") ||
        text::EqualsIgnoreCase(vt, "str") ||
        text::EqualsIgnoreCase(vt, "unicode");
    const bool is_binary_type =
        vt == "3" || text::EqualsIgnoreCase(vt, "binary") ||
        text::EqualsIgnoreCase(vt, "bin") || text::EqualsIgnoreCase(vt, "hex");
    if (is_binary_type) {
      std::string hex;
      for (const char ch : out.context_value) {
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') {
          continue;
        }
        hex.push_back(ch);
      }
      bool ok_hex = (hex.size() % 2u) == 0u;
      for (std::size_t i = 0; ok_hex && i < hex.size(); i += 2u) {
        std::string tok = "0x";
        tok.push_back(hex[i]);
        tok.push_back(hex[i + 1]);
        std::uint64_t b = 0;
        if (!text::ParseUnsigned(tok, b) || b > 255u) {
          ok_hex = false;
        }
      }
      if (!ok_hex) {
        error = std::format("invalid value for --context-value: {}",
                            out.context_value);
        return false;
      }
    } else if (!is_string_type) {
      std::uint64_t parsed_val = 0;
      if (!text::ParseUnsigned(text::Trim(out.context_value), parsed_val)) {
        error = std::format("invalid value for --context-value: {}",
                            out.context_value);
        return false;
      }
    }
  }
  if (out.collection_string_flags_set && out.collection_string_flags > 3u) {
    error = std::format("invalid value for --collection-string-flags: {}",
                        out.collection_string_flags);
    return false;
  }
  if (out.queue_buffers_set &&
      (out.queue_buffers == 0u || out.queue_buffers > 1024u)) {
    error = std::format("invalid value for --queue-buffers: {}",
                        out.queue_buffers);
    return false;
  }
  if (!out.context_lifetime.empty()) {
    const std::string_view life = text::Trim(out.context_lifetime);
    const bool valid = life == "1" || life == "2" ||
                       text::EqualsIgnoreCase(life, "client-session") ||
                       text::EqualsIgnoreCase(life, "boot-session");
    if (!valid) {
      error = std::format("invalid value for --context-lifetime: {}",
                          out.context_lifetime);
      return false;
    }
  }
  if (!out.level.empty()) {
    LogLevel parsed_level = LogLevel::Info;
    if (!ParseLevel(out.level, parsed_level)) {
      error = std::format("invalid value for --level: {}", out.level);
      return false;
    }
  }
  if (!out.permission.empty()) {
    if (text::EqualsIgnoreCase(out.permission, "none")) {
      out.permission_none = true;
    } else if (!ParsePermission(out.permission).has_value()) {
      error =
          std::format("invalid value for --permission: {}", out.permission);
      return false;
    }
  }
  if (out.force_provision && out.permission_none) {
    error = "cannot specify both --force-provision and --permission none";
    return false;
  }
  if (!out.ifeo_tag.empty()) {
    ppl::ParsedIfeoTagSpec parsed_ifeo;
    if (!ppl::ParseIfeoTagSpec(out.ifeo_tag, parsed_ifeo, error)) {
      return false;
    }
  }
  return true;
}

std::string Usage() {
  return std::format(
      "esptool - runtime linker, rule compiler, and exerciser for espclient.dll\n"
      "\n"
      "usage: esptool <command> [options] [arguments]\n"
      "\n"
      "commands:\n"
      "  exports                    list PE exports and resolution state\n"
      "  status                     show library, protection, claims, and IFEO state\n"
      "  connect                    connect a client, create a queue, arm notification\n"
      "  validate                   check an esptool XML file offline (--rules)\n"
      "  plan                       preview rules, queue and cleanup offline (--rules)\n"
      "  rules                      install --rules one rule at a time or update selected IDs\n"
      "  persist-rules              use lifetime 3 and preserve lifetime 4\n"
      "  enum-rules                 enumerate rule IDs (--guid to reattach)\n"
      "  remove-rules               remove rules (--guid, --lifetime 1..4, --rule-id)\n"
      "  enable-rule                enable rule(s) via UpdateType=4 (--guid --rule-id)\n"
      "  disable-rule               disable rule(s) via UpdateType=5 (--guid --rule-id)\n"
      "  delete-rule                delete rule(s) via UpdateType=3 (--guid --rule-id)\n"
      "  monitor                    install --rules and pump notifications\n"
      "  clients                    enumerate registered or --connected WESP clients\n"
      "  queues                     enumerate WESP event queue IDs (--guid, --clear-queue)\n"
      "  open-queue                 open an event queue by ID (--guid to reattach)\n"
      "  capabilities               query EspGetEventCapabilities across 46 events\n"
      "  match-pattern              evaluate EspStringMatchesPattern offline\n"
      "  unregister                 EspUnregisterClient (--guid or --all)\n"
      "  trust                      inspect trust/IFEO state and verify client session\n"
      "  query                      property query (--kind, --properties, --supported)\n"
      "  refs <kind>                create object reference and optional query/context\n"
      "  collections                create/enumerate/open collections (--guid to reattach)\n"
      "  context                    exercise/enumerate client context keys (--guid)\n"
      "  exercise                   sweep all 120 PE exports (--isolated per-process)\n"
      "  call-one <name>            invoke one PE export with classified arguments\n"
      "  ppl status                 show current process PS_PROTECTION state\n"
      "  token status|set|clear     inspect/stamp/clear WESP://Permission (1|2)\n"
      "  provision                  stamp WESP://Permission and verify SYSTEM state\n"
      "  ifeo-tag <exe>:<1|2|clear> configure .9818+ IFEO WespPermissions debug tag\n"
      "  service install|uninstall|run|foreground\n"
      "                             manage or run the ProtectedService IPC host\n"
      "  ipc <subcmd> [path]        execute ping|status|exports|connect|rules|\n"
      "                             persist-rules|enum-rules|remove-rules|\n"
      "                             enable-rule|disable-rule|delete-rule|\n"
      "                             monitor|clients|queues|open-queue|\n"
      "                             unregister|refs|query|collections|context|\n"
      "                             capabilities|trust|exercise|call-one|\n"
      "                             match-pattern over the named pipe\n"
      "\n"
      "options:\n"
      "  --dll <path>               espclient.dll path (default: search order)\n"
      "  --rules <path>             XML for validate, plan, rules, monitor, persist-rules,\n"
      "                             notification queries and client reattachment\n"
      "  --log <path>               append diagnostics to a UTF-8 log file\n"
      "  --pipe <name>              named pipe for ipc and service (default esptool)\n"
      "  --service <name>           Windows SCM service name (default esptool)\n"
      "  --level <level>            trace|debug|info|warn|error (default info)\n"
      "  --duration <ms>            notification pump/hold duration (default {})\n"
      "  --max <count>              maximum notifications to pump (default {})\n"
      "  --isolated                 run export sweep in one child process per export\n"
      "  --json                     emit RFC 8259 structured JSON envelope to stdout\n"
      "  --permission <p>           full|restricted|monitoring|1|2|none\n"
      "  --mvi-guid [=<guid>]       use MVI ClientGuid (Data1 == 0x4D564900)\n"
      "  --ifeo-tag <exe>:<1|2|clear> inspect/set/clear IFEO WespPermissions\n"
      "  --no-provision             skip stamping and automatic attribute removal\n"
      "  --no-auto-provision        disable automatic test-signing detection\n"
      "  --force-provision          force stamping WESP://Permission\n"
      "  --no-elevate               run in current process without elevation/worker hop\n"
      "  --no-hop                   execute in current process without child hopping\n"
      "  --force-hop                force spawning a child worker process\n"
      "  --worker-stage <stage>     internal worker stage marker\n"
      "  --clear-attribute          remove pre-existing WESP://Permission attribute\n"
      "  --iocp                     pump via EspConnectEventQueueWithIocp\n"
      "  --enforce-compat           deprecated no-op (native Action=5 BLOCK active)\n"
      "  --add-or-replace           submit rules with UpdateType=2 (ADD_OR_REPLACE)\n"
      "  --replace-all              pass ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING (0x1)\n"
      "  --rule-id <guid>           target rule GUID(s) for remove/enable/disable\n"
      "  --remove-rule <guid>       remove rule ID via UpdateType=3 (REMOVE)\n"
      "  --enable-rule <guid>       enable rule ID via UpdateType=4 (ENABLE)\n"
      "  --disable-rule <guid>      disable rule ID via UpdateType=5 (DISABLE)\n"
      "  --state-callback <m[:r]>   queue state-change memory/recovery % thresholds\n"
      "  --queue-guid <guid>        explicit event queue GUID for creation/open\n"
      "  --max-workers <n>          MaxWorkerThreadCount for queue callback/IOCP\n"
      "  --queue-buffers <n>        concurrent armed notification buffers (1..1024)\n"
      "  --clear-queue              clear queued events via EspClearEventQueue\n"
      "  --client-name <name>       override client name (1..256 chars)\n"
      "  --altitude <altitude>      override client decimal altitude\n"
      "  --guid <guid>              client GUID (reattaches via ConnectExisting)\n"
      "  --collection-id <guid>     explicit collection GUID for --open\n"
      "  --kind <name>              query/refs object family\n"
      "  --pid <pid|self>           target process ID\n"
      "  --tid <tid|self>           target thread ID\n"
      "  --path <path>              DOS or NT object path\n"
      "  --file-id <hex32>          128-bit FILE_ID_128 for ById references\n"
      "  --volume <guid>            volume GUID for ById or volume references\n"
      "  --stream <name>            NTFS alternate data stream name\n"
      "  --name <desktop>           desktop name for refs desktop\n"
      "  --event-id <id>            event-object ID for refs event\n"
      "  --event <id|name>          filter capabilities to a single event\n"
      "  --properties <list>        comma-separated property IDs/names/context:<k>\n"
      "  --supported <all|list>     probe EspIs*PropertySupported\n"
      "  --pattern <glob>           WESP wildcard pattern for match-pattern\n"
      "  --input <text>             input string for match-pattern\n"
      "  --ignore-case              case-insensitive match-pattern evaluation\n"
      "  --from-notify              execute query/refs from live notification\n"
      "  --duplicate                duplicate created object reference\n"
      "  --context-set/--context-enum exercise/enumerate context keys\n"
      "  --context-remove           delete --context-key on refs/context target\n"
      "  --context-key <id>         context key ID (0..0x7FFFFFFF)\n"
      "  --context-value <val>      context key value (int, string, or hex binary)\n"
      "  --context-value-type <t>   context value type: int|string|binary\n"
      "  --context-op <op>          create|create-or-replace|create-if-not-found|remove|modify\n"
      "  --context-transform <tf>   add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot\n"
      "  --context-lifetime <1|2>   context key lifetime (client-session|boot-session)\n"
      "  --require-all-properties   fail on individual property errors (query or refs)\n"
      "  --expect-zero              require an armed monitor to time out with zero deliveries\n"
      "  --allow-zero               succeed on 0 or more notifications in monitor\n"
      "  --type <1|2|3>             collection value type (1=int, 2=string, 3=binary)\n"
      "  --collection-lifetime <1..3> collection lifetime (1=client, 2=boot, 3=persisted)\n"
      "  --collection-string-flags <0..3> string collection flags (1=case, 2=pattern)\n"
      "  --no-pattern-match         clear SUPPORT_PATTERN_MATCH (0x2) on string collection\n"
      "  --case-sensitive           set CASE_SENSITIVE (0x1) on string collection\n"
      "  --collection-add <val>     add entry to collection (repeatable; signed INT64/str/hex)\n"
      "  --collection-remove <val>  remove entry from collection (repeatable)\n"
      "  --lifetime <1..4>          rules 1..4, queues and collections 1..3\n"
      "  --enum-ids                 enumerate collection IDs\n"
      "  --open                     open collection in session\n"
      "  --connected                enumerate connected clients only\n"
      "  --descriptor               query EspQueryClientDescriptor details\n"
      "  --all                      unregister every disconnected client\n"
      "  --all-client               target all lifetimes for client\n"
      "  --fresh                    try to unregister all clients first, including persisted registrations\n"
      "  --raw-exit                 exit with raw HRESULT on call-one (no stdout)\n"
      "  --verbose, -v              enable debug diagnostics\n"
      "  --help, -h                 show this usage text\n",
      kDefaultDurationMs, kDefaultMaxNotifications);
}

std::optional<unsigned> ParsePermission(std::string_view value) {
  const std::string_view trimmed = text::Trim(value);
  if (trimmed.empty()) {
    return std::nullopt;
  }
  if (text::EqualsIgnoreCase(trimmed, "full") || trimmed == "2") {
    return ppl::kWespPermissionFull;
  }
  if (text::EqualsIgnoreCase(trimmed, "restricted") ||
      text::EqualsIgnoreCase(trimmed, "monitoring") || trimmed == "1") {
    return ppl::kWespPermissionRestricted;
  }
  return std::nullopt;
}

[[nodiscard]] unsigned ResolvePermission(const Options& options,
                                         const ProvisioningContext* ctx) {
  if (const std::optional<unsigned> parsed =
          ParsePermission(options.permission)) {
    return *parsed;
  }
  const bool is_ppl = ctx != nullptr
                          ? ctx->is_ppl
                          : ppl::QueryCurrentProcess().IsAntimalwareLight();
  return is_ppl ? ppl::kWespPermissionFull : ppl::kWespPermissionRestricted;
}

unsigned ResolvePermission(const Options& options) {
  return ResolvePermission(options, nullptr);
}

bool CommandNeedsWorker(const Options& options) {
  constexpr std::string_view kWorkerCommands[] = {
      "connect",       "rules",        "monitor",      "query",
      "refs",          "collections",  "context",      "exercise",
      "call-one",      "provision",    "clients",      "queues",
      "capabilities",  "unregister",   "enum-rules",   "remove-rules",
      "persist-rules", "open-queue",   "enable-rule",  "disable-rule",
      "delete-rule",   "trust",
  };
  return std::ranges::find(kWorkerCommands, options.command) !=
         std::end(kWorkerCommands);
}

bool CommandConnectsClient(const Options& options) noexcept {
  constexpr std::string_view kClientCommands[] = {
      "connect",      "rules",         "monitor",      "query",
      "refs",         "collections",   "context",      "exercise",
      "call-one",     "queues",        "capabilities", "enum-rules",
      "remove-rules", "persist-rules", "open-queue",   "enable-rule",
      "disable-rule", "delete-rule",   "trust",
  };
  return std::ranges::find(kClientCommands, options.command) !=
         std::end(kClientCommands);
}

bool EvaluateTrustPlan(const Options& options, const ProvisioningContext& ctx,
                       TrustPlan& plan, std::string& error) {
  error.clear();
  plan = TrustPlan{};

  const bool explicit_none =
      options.permission_none ||
      text::EqualsIgnoreCase(text::Trim(options.permission), "none");

  // 1. Determine effective no_provision
  if (options.no_provision) {
    plan.effective_no_provision = true;
    plan.reason = "explicit --no-provision";
  } else if (explicit_none) {
    plan.effective_no_provision = true;
    plan.reason = "explicit --permission none";
  } else if (options.force_provision || !options.permission.empty()) {
    plan.effective_no_provision = false;
    plan.target_permission = ResolvePermission(options, &ctx);
    plan.reason = "explicit permission requested";
  } else if (options.no_auto_provision) {
    plan.effective_no_provision = false;
    plan.target_permission = ResolvePermission(options, &ctx);
    plan.reason = "auto-provision disabled via --no-auto-provision";
  } else {
    if (ctx.test_signing && !ctx.is_ppl && options.command != "provision") {
      plan.effective_no_provision = true;
      plan.auto_no_provision_applied = true;
      plan.reason =
          "test-signing active on non-PPL process (automatic --no-provision)";
    } else {
      plan.effective_no_provision = false;
      plan.target_permission = ResolvePermission(options, &ctx);
      plan.reason = "production trust required (PPL or test-signing inactive)";
    }
  }

  // 2. Evaluate token state and whether stamping or cleanup is needed
  if (plan.effective_no_provision) {
    plan.stamp_needed = false;
    if (!options.no_provision && !explicit_none && ctx.attribute_present &&
        ctx.test_signing && !ctx.is_ppl &&
        !options.no_elevate) {
      plan.clean_needed = true;
    }
  } else if (CommandNeedsWorker(options)) {
    const bool already_has_exact_perm =
        ctx.attribute_present && !options.clear_attribute &&
        (ctx.attribute_permission == plan.target_permission);
    plan.stamp_needed = !already_has_exact_perm;
  }

  // 3. Precedence table for child worker hop
  if (options.worker) {
    plan.child_required = false;
  } else if (options.no_hop) {
    plan.child_required = false;
  } else if (options.force_hop) {
    plan.child_required = CommandNeedsWorker(options);
  } else if (options.no_elevate) {
    plan.child_required = false;
  } else if (!CommandNeedsWorker(options)) {
    plan.child_required = false;
  } else if (plan.stamp_needed || plan.clean_needed ||
             options.clear_attribute) {
    plan.child_required = true;
  } else {
    plan.child_required = false;
  }

  return true;
}

bool ValidateRetailMviGate(const Options& options,
                           const ProvisioningContext& ctx,
                           const TrustPlan& plan, std::string& error,
                           const esp::Guid* xml_client_guid) {
  error.clear();
  if (ctx.test_signing || !CommandConnectsClient(options)) {
    return true;
  }

  // Determine whether the effective ClientId has Data1 == 0x4D564900 across
  // `--guid`, `--mvi-guid`, `<client guid="..."/>` in `--rules`, and default
  // random client GUID generation.
  bool effective_guid_is_mvi = false;
  if (!options.guid.empty()) {
    std::array<std::uint8_t, text::kGuidOctets> bytes{};
    if (text::ParseGuid(options.guid, bytes)) {
      const esp::Guid parsed = std::bit_cast<esp::Guid>(bytes);
      effective_guid_is_mvi = (parsed.data1 == ppl::kMviClientGuidData1);
    }
  } else if (options.mvi_guid_requested || !options.mvi_guid.empty()) {
    effective_guid_is_mvi = true;
  } else if (xml_client_guid != nullptr) {
    effective_guid_is_mvi =
        (xml_client_guid->data1 == ppl::kMviClientGuidData1);
  }

  unsigned effective_perm = 0;
  if (!options.permission.empty() && !options.permission_none) {
    if (const auto p = ParsePermission(options.permission)) {
      effective_perm = *p;
    }
  } else if (options.permission_none || plan.effective_no_provision) {
    const bool cleared = options.clear_attribute || plan.clean_needed;
    effective_perm =
        (ctx.attribute_present && !cleared) ? ctx.attribute_permission : 0u;
  } else {
    effective_perm = plan.target_permission;
  }

  if (effective_guid_is_mvi && effective_perm != ppl::kWespPermissionFull) {
    error =
        "With test signing off, WESP requires "
        "Permissions == 2 (full) when MVI ClientGuid (Data1 == 0x4D564900) "
        "is used; pairing MVI ClientGuid with restricted/monitoring or "
        "unattributed permission is rejected";
    return false;
  }
  if (!effective_guid_is_mvi && effective_perm == ppl::kWespPermissionFull) {
    error =
        "With test signing off, WESP requires "
        "--mvi-guid or <client guid=\"{4D564900-...}\"/> (ClientId.Data1 == "
        "0x4D564900) whenever effective Permissions == 2 (full / AM-PPL)";
    return false;
  }
  return true;
}

bool HasEffectiveTier0Capability(const Options& options,
                                 const ProvisioningContext& ctx,
                                 const TrustPlan& plan) noexcept {
  if (!options.permission.empty()) {
    if (options.permission_none ||
        text::EqualsIgnoreCase(text::Trim(options.permission), "none")) {
      return ctx.test_signing && (!ctx.attribute_present || plan.clean_needed);
    }
    const std::optional<unsigned> perm = ParsePermission(options.permission);
    return perm.has_value() && *perm == ppl::kWespPermissionFull;
  }
  if (plan.effective_no_provision) {
    if (ctx.test_signing && (!ctx.attribute_present || plan.clean_needed)) {
      return true;
    }
    return ctx.attribute_present &&
           ctx.attribute_permission == ppl::kWespPermissionFull;
  }
  return plan.target_permission == ppl::kWespPermissionFull;
}

}  // namespace esptool::cli
