#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspCore.h"

namespace esptool::cli {

constexpr unsigned kDefaultDurationMs = 5000;
constexpr unsigned kDefaultMaxNotifications = 10;

// Parsed command line.
struct Options {
  std::string command;
  std::vector<std::string> positional;
  std::string dll_path;
  std::string rules_path;
  std::string log_path;
  std::string pipe_name = esp::kDefaultClientName;
  std::string service_name = esp::kDefaultClientName;
  std::string level;
  std::string permission;
  std::string guid;
  std::string collection_id;
  std::string kind;
  std::string pid;
  std::string tid;
  std::string path;
  std::string file_id;
  std::string volume;
  std::string stream;
  std::string object_name;
  std::string event_id;
  std::string properties;
  std::string supported;
  std::string client_name;
  std::string altitude;
  std::string mvi_guid;
  std::string ifeo_tag;
  std::string worker_stage;
  std::string state_callback;
  std::string event_filter;
  std::string pattern;
  std::string pattern_input;
  std::string rule_id;
  std::string remove_rule;
  std::string enable_rule;
  std::string disable_rule;
  std::string context_key;
  std::string context_value;
  std::string context_value_type;
  std::string context_op;
  std::string context_transform;
  std::string context_lifetime;
  std::string queue_guid;
  std::vector<std::string> collection_add;
  std::vector<std::string> collection_remove;
  unsigned duration_ms = kDefaultDurationMs;
  unsigned max_notifications = kDefaultMaxNotifications;
  unsigned collection_type = 2;
  unsigned collection_lifetime = 1;
  unsigned collection_string_flags = 2;
  unsigned max_workers = 0;
  unsigned queue_buffers = 1;
  bool duration_set = false;
  bool max_notifications_set = false;
  bool collection_type_set = false;
  bool lifetime_set = false;
  bool collection_lifetime_set = false;
  bool collection_string_flags_set = false;
  bool no_pattern_match = false;
  bool case_sensitive = false;
  bool max_workers_set = false;
  bool queue_buffers_set = false;
  bool log_set = false;
  bool client_name_set = false;
  bool pattern_set = false;
  bool input_set = false;
  bool mvi_guid_requested = false;
  bool permission_none = false;
  bool isolated = false;
  bool json = false;
  bool help = false;
  bool verbose = false;
  bool no_provision = false;
  bool no_auto_provision = false;
  bool force_provision = false;
  bool force_hop = false;
  bool no_hop = false;
  bool no_elevate = false;
  bool clear_attribute = false;
  bool iocp = false;
  bool enforce_compat = false;
  bool bypass_eventtype = false;
  bool add_or_replace = false;
  bool replace_all = false;
  bool fresh = false;
  bool worker = false;
  bool raw_exit = false;
  bool all = false;
  bool all_client = false;
  bool connected = false;
  bool descriptor = false;
  bool clear_queue = false;
  bool ignore_case = false;
  bool from_notify = false;
  bool duplicate = false;
  bool context_set = false;
  bool context_enum = false;
  bool context_remove = false;
  bool require_all_properties = false;
  bool expect_zero = false;
  bool allow_zero = false;
  bool enum_ids = false;
  bool open_collection = false;
  std::vector<std::wstring> tokens;
};

// Parses the wide command line. Returns false and fills error when an option is
// unknown or a value is missing or malformed.
[[nodiscard]] bool ParseOptions(int argc, wchar_t** argv, Options& out,
                                std::string& error);

// Multi-line usage text listing every command and option.
[[nodiscard]] std::string Usage();

struct ProvisioningContext {
  bool is_system = false;
  bool is_tcb = false;
  bool is_ppl = false;
  bool test_signing = false;
  bool attribute_present = false;
  unsigned attribute_permission = 0;
  bool probe_ok = false;
  std::string error;
};

struct TrustPlan {
  bool effective_no_provision = false;
  bool auto_no_provision_applied = false;
  bool stamp_needed = false;
  bool clean_needed = false;
  bool child_required = false;
  unsigned target_permission = 0;
  std::string reason;
};

[[nodiscard]] std::optional<unsigned> ParsePermission(std::string_view value);
[[nodiscard]] unsigned ResolvePermission(const Options& options);
[[nodiscard]] bool CommandNeedsWorker(const Options& options);
[[nodiscard]] bool CommandConnectsClient(const Options& options) noexcept;

[[nodiscard]] bool EvaluateTrustPlan(const Options& options,
                                     const ProvisioningContext& ctx,
                                     TrustPlan& plan, std::string& error);
[[nodiscard]] bool ValidateRetailMviGate(
    const Options& options, const ProvisioningContext& ctx,
    const TrustPlan& plan, std::string& error,
    const esp::Guid* xml_client_guid = nullptr);
[[nodiscard]] bool HasEffectiveTier0Capability(
    const Options& options, const ProvisioningContext& ctx,
    const TrustPlan& plan) noexcept;

[[nodiscard]] bool WantsJson(int argc, wchar_t** argv);
[[nodiscard]] bool ParseRuleIds(std::string_view raw, std::vector<esp::Guid>& out);
[[nodiscard]] bool ParsePropertyIds(std::string_view kind, std::string_view raw,
                                    std::vector<unsigned>& out);
[[nodiscard]] bool ValidateQuerySelection(
    std::string_view kind, bool refs, bool from_notify, bool duplicate,
    bool context, std::string_view properties, std::string_view supported,
    std::string& error);
[[nodiscard]] bool ParseSupportedProbeIds(std::string_view kind,
                                           std::string_view value,
                                           std::vector<unsigned>& out);

}  // namespace esptool::cli
