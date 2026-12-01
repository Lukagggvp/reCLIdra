#include "reclidra/base/json_writer.h"

#include <cstdio>

#include "reclidra/base/hex.h"

namespace reclidra::base {

JsonWriter::JsonWriter(bool pretty) : pretty_(pretty) { out_.reserve(4096); }

void JsonWriter::BeginObject() {
  PrepareValue();
  out_.push_back('{');
  stack_.push_back(Frame{.is_object = true, .has_elements = false});
}

void JsonWriter::EndObject() {
  if (stack_.empty()) {
    return;
  }
  const Frame top = stack_.back();
  stack_.pop_back();
  if (pretty_ && top.has_elements) {
    out_.push_back('\n');
    WriteIndent();
  }
  out_.push_back('}');
}

void JsonWriter::BeginArray() {
  PrepareValue();
  out_.push_back('[');
  stack_.push_back(Frame{.is_object = false, .has_elements = false});
}

void JsonWriter::EndArray() {
  if (stack_.empty()) {
    return;
  }
  const Frame top = stack_.back();
  stack_.pop_back();
  if (pretty_ && top.has_elements) {
    out_.push_back('\n');
    WriteIndent();
  }
  out_.push_back(']');
}

void JsonWriter::Key(std::string_view key) {
  if (!stack_.empty() && stack_.back().is_object) {
    if (stack_.back().has_elements) {
      out_.push_back(',');
    }
    if (pretty_) {
      out_.push_back('\n');
      WriteIndent();
    }
    stack_.back().has_elements = true;
  }
  WriteEscapedString(key);
  out_.append(pretty_ ? ": " : ":");
  pending_key_ = true;
}

void JsonWriter::String(std::string_view value) {
  PrepareValue();
  WriteEscapedString(value);
}

void JsonWriter::Uint(uint64_t value) {
  PrepareValue();
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llu",
                static_cast<unsigned long long>(value));
  out_.append(buf);
}

void JsonWriter::Int(int64_t value) {
  PrepareValue();
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(value));
  out_.append(buf);
}

void JsonWriter::Bool(bool value) {
  PrepareValue();
  out_.append(value ? "true" : "false");
}

void JsonWriter::Null() {
  PrepareValue();
  out_.append("null");
}

void JsonWriter::Field(std::string_view key, std::string_view value) {
  Key(key);
  String(value);
}

void JsonWriter::FieldUint(std::string_view key, uint64_t value) {
  Key(key);
  Uint(value);
}

void JsonWriter::FieldInt(std::string_view key, int64_t value) {
  Key(key);
  Int(value);
}

void JsonWriter::FieldBool(std::string_view key, bool value) {
  Key(key);
  Bool(value);
}

void JsonWriter::FieldHex32(std::string_view key, uint32_t value) {
  Key(key);
  String(FormatRva(value));
}

void JsonWriter::FieldHex64(std::string_view key, uint64_t value) {
  Key(key);
  String(FormatVa(value));
}

std::string JsonWriter::TakeString() {
  if (pretty_ && !out_.empty() && out_.back() != '\n') {
    out_.push_back('\n');
  }
  return std::move(out_);
}

void JsonWriter::PrepareValue() {
  if (pending_key_) {
    pending_key_ = false;
    return;
  }
  if (!stack_.empty() && !stack_.back().is_object) {
    if (stack_.back().has_elements) {
      out_.push_back(',');
    }
    if (pretty_) {
      out_.push_back('\n');
      WriteIndent();
    }
    stack_.back().has_elements = true;
  }
}

void JsonWriter::WriteIndent() { out_.append(stack_.size() * 2, ' '); }

void JsonWriter::WriteEscapedString(std::string_view value) {
  out_.push_back('"');
  for (unsigned char ch : value) {
    switch (ch) {
      case '"':
        out_.append("\\\"");
        break;
      case '\\':
        out_.append("\\\\");
        break;
      case '\b':
        out_.append("\\b");
        break;
      case '\f':
        out_.append("\\f");
        break;
      case '\n':
        out_.append("\\n");
        break;
      case '\r':
        out_.append("\\r");
        break;
      case '\t':
        out_.append("\\t");
        break;
      default:
        if (ch < 0x20 || ch == 0x7F) {
          char esc[8];
          std::snprintf(esc, sizeof(esc), "\\u%04x",
                        static_cast<unsigned int>(ch));
          out_.append(esc);
        } else {
          out_.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  out_.push_back('"');
}

}  // namespace reclidra::base
