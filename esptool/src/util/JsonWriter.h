#pragma once

// Deterministic, zero-dependency RFC 8259 JSON writer.
// Escapes quotes, backslashes, and all control characters (U+0000..U+001F), and
// validates UTF-8 code-point sequences (replacing ill-formed byte sequences
// with U+FFFD) so generated JSON always parses cleanly under strict RFC 8259
// decoders (Python `json.loads`, PowerShell `ConvertFrom-Json`, etc.).

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <format>
#include <string>
#include <string_view>
#include <vector>

namespace esptool {

class JsonWriter {
 public:
  JsonWriter() { out_.reserve(512); }

  static void AppendEscapedStringContent(std::string& dst,
                                         std::string_view input) {
    constexpr char kHex[] = "0123456789abcdef";
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(input.data());
    const std::size_t n = input.size();
    std::size_t i = 0;

    while (i < n) {
      const std::uint8_t b0 = bytes[i];
      if (b0 < 0x80u) {
        switch (b0) {
          case '"':
            dst += "\\\"";
            break;
          case '\\':
            dst += "\\\\";
            break;
          case '\b':
            dst += "\\b";
            break;
          case '\f':
            dst += "\\f";
            break;
          case '\n':
            dst += "\\n";
            break;
          case '\r':
            dst += "\\r";
            break;
          case '\t':
            dst += "\\t";
            break;
          default:
            if (b0 < 0x20u) {
              dst += "\\u00";
              dst.push_back(kHex[(b0 >> 4) & 0x0Fu]);
              dst.push_back(kHex[b0 & 0x0Fu]);
            } else {
              dst.push_back(static_cast<char>(b0));
            }
            break;
        }
        ++i;
        continue;
      }

      // Validate multi-byte UTF-8 sequence per RFC 3629 / Unicode Table 3-7.
      if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (i + 1 < n && IsContinuation(bytes[i + 1])) {
          dst.append(reinterpret_cast<const char*>(bytes + i), 2);
          i += 2;
          continue;
        }
      } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (i + 2 < n) {
          const std::uint8_t b1 = bytes[i + 1];
          const std::uint8_t b2 = bytes[i + 2];
          const bool valid_b1 =
              (b0 == 0xE0u)   ? (b1 >= 0xA0u && b1 <= 0xBFu)
              : (b0 == 0xEDu) ? (b1 >= 0x80u && b1 <= 0x9Fu)  // Reject UTF-16 surrogates
                              : IsContinuation(b1);
          if (valid_b1 && IsContinuation(b2)) {
            dst.append(reinterpret_cast<const char*>(bytes + i), 3);
            i += 3;
            continue;
          }
        }
      } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (i + 3 < n) {
          const std::uint8_t b1 = bytes[i + 1];
          const std::uint8_t b2 = bytes[i + 2];
          const std::uint8_t b3 = bytes[i + 3];
          const bool valid_b1 =
              (b0 == 0xF0u)   ? (b1 >= 0x90u && b1 <= 0xBFu)
              : (b0 == 0xF4u) ? (b1 >= 0x80u && b1 <= 0x8Fu)  // <= U+10FFFF
                              : IsContinuation(b1);
          if (valid_b1 && IsContinuation(b2) && IsContinuation(b3)) {
            dst.append(reinterpret_cast<const char*>(bytes + i), 4);
            i += 4;
            continue;
          }
        }
      }

      // Replace ill-formed byte with U+FFFD (`\uFFFD`).
      dst += "\\ufffd";
      ++i;
    }
  }

  [[nodiscard]] static std::string EscapeString(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    AppendEscapedStringContent(out, input);
    return out;
  }

  [[nodiscard]] static std::string QuoteString(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 10);
    out.push_back('"');
    AppendEscapedStringContent(out, input);
    out.push_back('"');
    return out;
  }

  [[nodiscard]] static std::string FormatHresult(std::int32_t hr) {
    return std::format("0x{:08X}", static_cast<std::uint32_t>(hr));
  }

  JsonWriter& BeginObject() {
    PrepareValue();
    out_.push_back('{');
    scopes_.push_back(Scope{ScopeKind::Object, false, false});
    return *this;
  }

  JsonWriter& EndObject() {
    if (!scopes_.empty() && scopes_.back().kind == ScopeKind::Object) {
      scopes_.pop_back();
    }
    out_.push_back('}');
    return *this;
  }

  JsonWriter& BeginArray() {
    PrepareValue();
    out_.push_back('[');
    scopes_.push_back(Scope{ScopeKind::Array, false, false});
    return *this;
  }

  JsonWriter& EndArray() {
    if (!scopes_.empty() && scopes_.back().kind == ScopeKind::Array) {
      scopes_.pop_back();
    }
    out_.push_back(']');
    return *this;
  }

  JsonWriter& Key(std::string_view key) {
    if (!scopes_.empty() && scopes_.back().kind == ScopeKind::Object) {
      if (scopes_.back().has_elements) {
        out_.push_back(',');
      }
      scopes_.back().has_elements = true;
      scopes_.back().expecting_value = true;
    }
    out_.push_back('"');
    AppendEscapedStringContent(out_, key);
    out_ += "\":";
    return *this;
  }

  JsonWriter& Null() {
    PrepareValue();
    out_ += "null";
    return *this;
  }

  JsonWriter& Bool(bool value) {
    PrepareValue();
    out_ += value ? "true" : "false";
    return *this;
  }

  JsonWriter& Int64(std::int64_t value) {
    PrepareValue();
    out_ += std::to_string(value);
    return *this;
  }

  JsonWriter& Uint64(std::uint64_t value) {
    PrepareValue();
    out_ += std::to_string(value);
    return *this;
  }

  JsonWriter& String(std::string_view value) {
    PrepareValue();
    out_.push_back('"');
    AppendEscapedStringContent(out_, value);
    out_.push_back('"');
    return *this;
  }

  JsonWriter& RawValue(std::string_view valid_json_fragment) {
    PrepareValue();
    if (valid_json_fragment.empty()) {
      out_ += "null";
    } else {
      out_ += valid_json_fragment;
    }
    return *this;
  }

  JsonWriter& BeginEnvelope(bool ok, std::string_view command,
                            std::int32_t hresult) {
    BeginObject();
    Key("ok").Bool(ok);
    Key("command").String(command);
    Key("hresult").String(FormatHresult(hresult));
    Key("data").BeginObject();
    return *this;
  }

  JsonWriter& EndEnvelope() {
    EndObject();  // data
    EndObject();  // root
    return *this;
  }

  [[nodiscard]] const std::string& Str() const noexcept { return out_; }

  std::string Take() noexcept { return std::move(out_); }

 private:
  enum class ScopeKind : std::uint8_t {
    Object,
    Array,
  };

  struct Scope {
    ScopeKind kind = ScopeKind::Object;
    bool has_elements = false;
    bool expecting_value = false;
  };

  [[nodiscard]] static constexpr bool IsContinuation(std::uint8_t b) noexcept {
    return (b & 0xC0u) == 0x80u;
  }

  void PrepareValue() {
    if (scopes_.empty()) {
      return;
    }
    Scope& top = scopes_.back();
    if (top.kind == ScopeKind::Object) {
      top.expecting_value = false;
    } else {
      if (top.has_elements) {
        out_.push_back(',');
      }
      top.has_elements = true;
    }
  }

  std::string out_;
  std::vector<Scope> scopes_;
};

}  // namespace esptool
