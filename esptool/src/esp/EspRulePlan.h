#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "model/RuleDocument.h"

namespace esptool {
class JsonWriter;
}

namespace esptool::esp {

[[nodiscard]] bool ValidateCollectionEntry(std::uint32_t type,
                                           std::string_view value);

struct PlannedRule {
  std::string name;
  Guid id{};
  std::uint32_t event_type{};
  std::uint32_t action{};
  std::uint32_t lifetime{};
  std::uint64_t order{};
  bool needs_queue{};
  bool subrule{};
  std::vector<std::size_t> children;
  std::vector<std::string> targets;
};

struct RulePlan {
  bool ok{};
  std::string error;
  std::uint32_t queue_lifetime{};
  std::vector<PlannedRule> rules;
  std::vector<std::string> collections;

  // Write fields into the caller's open object.
  void WriteJson(JsonWriter& jw) const;
  [[nodiscard]] std::string Describe() const;
};

// Build the same descriptors as installation, without a DLL or a connection.
// Live authorization, object availability and admission remain driver checks.
[[nodiscard]] RulePlan BuildRulePlan(const model::RuleDocument& document);

}  // namespace esptool::esp
