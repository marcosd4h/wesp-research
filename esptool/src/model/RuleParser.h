#pragma once

// XmlLite rule parser with fail-closed validation across all 46 active WESP
// events, 143 object properties, 18 comparison types, 9 rule actions, and
// 4 event-modification types.

#include <string>
#include <string_view>

#include "model/RuleDocument.h"

namespace esptool::model {

// Result of parsing a rule file. On failure, error holds a human-readable
// message that names the offending element or attribute and its line number.
struct ParseOutcome {
  bool ok = false;
  RuleDocument document;
  std::string error;
};

// Parses an XML rule document with fail-closed numeric and symbolic schema
// validation. On error, ParseOutcome::error reports the offending element or
// attribute and its line number.
[[nodiscard]] ParseOutcome ParseRuleFile(std::string_view utf8Path);
[[nodiscard]] ParseOutcome ParseRuleText(std::string utf8Text);

}  // namespace esptool::model
