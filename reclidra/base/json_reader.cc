#include "reclidra/base/json_reader.h"

#include <charconv>
#include <cstdlib>

namespace reclidra::base {
namespace {

constexpr int kMaxJsonDepth = 128;

class Parser {
 public:
  explicit Parser(std::string_view src) : src_(src) {}

  [[nodiscard]] std::optional<JsonValue> ParseRoot(std::string* error_out) {
    SkipWs();
    auto val = ParseValue(0);
    if (!val.has_value()) {
      if (error_out != nullptr) {
        *error_out = error_;
      }
      return std::nullopt;
    }
    SkipWs();
    if (pos_ != src_.size()) {
      if (error_out != nullptr) {
        *error_out = "trailing characters after JSON root value";
      }
      return std::nullopt;
    }
    return val;
  }

 private:
  void SkipWs() noexcept {
    while (pos_ < src_.size()) {
      const char c = src_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  std::optional<JsonValue> Fail(std::string msg) {
    error_ = std::move(msg);
    return std::nullopt;
  }

  std::optional<JsonValue> ParseValue(int depth) {
    if (depth > kMaxJsonDepth) {
      return Fail("JSON nesting depth exceeded");
    }
    SkipWs();
    if (pos_ >= src_.size()) {
      return Fail("unexpected end of JSON input");
    }
    const char c = src_[pos_];
    if (c == '{') return ParseObject(depth + 1);
    if (c == '[') return ParseArray(depth + 1);
    if (c == '"') return ParseStringValue();
    if (c == 't') return ParseLiteral("true", true);
    if (c == 'f') return ParseLiteral("false", false);
    if (c == 'n') return ParseNull();
    if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
    return Fail(std::string("unexpected token '") + c + "'");
  }

  std::optional<JsonValue> ParseNull() {
    if (src_.substr(pos_, 4) != "null") {
      return Fail("expected 'null'");
    }
    pos_ += 4;
    return JsonValue{};
  }

  std::optional<JsonValue> ParseLiteral(std::string_view lit, bool val) {
    if (src_.substr(pos_, lit.size()) != lit) {
      return Fail("expected boolean literal");
    }
    pos_ += lit.size();
    JsonValue out;
    out.type = JsonType::kBool;
    out.bool_val = val;
    return out;
  }

  std::optional<JsonValue> ParseNumber() {
    const size_t start = pos_;
    if (src_[pos_] == '-') {
      ++pos_;
    }
    if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
      return Fail("invalid JSON number");
    }
    while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
      ++pos_;
    }
    bool is_float = false;
    if (pos_ < src_.size() && src_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
        return Fail("invalid fractional JSON number");
      }
      while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
        return Fail("invalid exponent in JSON number");
      }
      while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
        ++pos_;
      }
    }

    const std::string_view token = src_.substr(start, pos_ - start);
    JsonValue out;
    if (!is_float) {
      int64_t ival = 0;
      const auto res =
          std::from_chars(token.data(), token.data() + token.size(), ival);
      if (res.ec == std::errc{}) {
        out.type = JsonType::kInt;
        out.int_val = ival;
        out.double_val = static_cast<double>(ival);
        return out;
      }
    }
    std::string copy(token);
    char* end_ptr = nullptr;
    out.type = JsonType::kDouble;
    out.double_val = std::strtod(copy.c_str(), &end_ptr);
    return out;
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp <= 0x7F) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out->push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  std::optional<uint32_t> ParseHex4() {
    if (pos_ + 4 > src_.size()) {
      return std::nullopt;
    }
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = src_[pos_++];
      v <<= 4;
      if (c >= '0' && c <= '9') {
        v |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        v |= static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        v |= static_cast<uint32_t>(c - 'A' + 10);
      } else {
        return std::nullopt;
      }
    }
    return v;
  }

  std::optional<std::string> ParseRawString() {
    if (pos_ >= src_.size() || src_[pos_] != '"') {
      error_ = "expected '\"'";
      return std::nullopt;
    }
    ++pos_;
    std::string out;
    while (pos_ < src_.size()) {
      const char c = src_[pos_++];
      if (c == '"') {
        return out;
      }
      if (c == '\\') {
        if (pos_ >= src_.size()) {
          error_ = "unterminated escape sequence";
          return std::nullopt;
        }
        const char esc = src_[pos_++];
        switch (esc) {
          case '"':
            out.push_back('"');
            break;
          case '\\':
            out.push_back('\\');
            break;
          case '/':
            out.push_back('/');
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u': {
            const auto cp = ParseHex4();
            if (!cp.has_value()) {
              error_ = "invalid \\uXXXX escape";
              return std::nullopt;
            }
            AppendUtf8(*cp, &out);
            break;
          }
          default:
            error_ = "unknown JSON escape";
            return std::nullopt;
        }
      } else {
        out.push_back(c);
      }
    }
    error_ = "unterminated JSON string";
    return std::nullopt;
  }

  std::optional<JsonValue> ParseStringValue() {
    auto s = ParseRawString();
    if (!s.has_value()) {
      return std::nullopt;
    }
    JsonValue out;
    out.type = JsonType::kString;
    out.str_val = std::move(*s);
    return out;
  }

  std::optional<JsonValue> ParseArray(int depth) {
    ++pos_;  // '['
    JsonValue out;
    out.type = JsonType::kArray;
    SkipWs();
    if (pos_ < src_.size() && src_[pos_] == ']') {
      ++pos_;
      return out;
    }
    while (true) {
      auto elem = ParseValue(depth);
      if (!elem.has_value()) {
        return std::nullopt;
      }
      out.array_val.push_back(std::move(*elem));
      SkipWs();
      if (pos_ >= src_.size()) {
        return Fail("unterminated JSON array");
      }
      if (src_[pos_] == ']') {
        ++pos_;
        return out;
      }
      if (src_[pos_] != ',') {
        return Fail("expected ',' or ']' in JSON array");
      }
      ++pos_;
    }
  }

  std::optional<JsonValue> ParseObject(int depth) {
    ++pos_;  // '{'
    JsonValue out;
    out.type = JsonType::kObject;
    SkipWs();
    if (pos_ < src_.size() && src_[pos_] == '}') {
      ++pos_;
      return out;
    }
    while (true) {
      SkipWs();
      auto key = ParseRawString();
      if (!key.has_value()) {
        return std::nullopt;
      }
      SkipWs();
      if (pos_ >= src_.size() || src_[pos_] != ':') {
        return Fail("expected ':' after JSON object key");
      }
      ++pos_;
      auto val = ParseValue(depth);
      if (!val.has_value()) {
        return std::nullopt;
      }
      out.object_val.insert_or_assign(std::move(*key), std::move(*val));
      SkipWs();
      if (pos_ >= src_.size()) {
        return Fail("unterminated JSON object");
      }
      if (src_[pos_] == '}') {
        ++pos_;
        return out;
      }
      if (src_[pos_] != ',') {
        return Fail("expected ',' or '}' in JSON object");
      }
      ++pos_;
    }
  }

  std::string_view src_;
  size_t pos_ = 0;
  std::string error_;
};

}  // namespace

std::optional<JsonValue> ParseJson(std::string_view input,
                                   std::string* error_out) {
  Parser parser(input);
  return parser.ParseRoot(error_out);
}

}  // namespace reclidra::base
