#ifndef RECLIDRA_BASE_JSON_READER_H_
#define RECLIDRA_BASE_JSON_READER_H_

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace reclidra::base {

enum class JsonType : uint8_t {
  kNull = 0,
  kBool = 1,
  kInt = 2,
  kDouble = 3,
  kString = 4,
  kArray = 5,
  kObject = 6,
};

struct JsonValue {
  JsonType type = JsonType::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  double double_val = 0.0;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::map<std::string, JsonValue, std::less<>> object_val;

  [[nodiscard]] bool IsNull() const noexcept {
    return type == JsonType::kNull;
  }
  [[nodiscard]] bool IsBool() const noexcept {
    return type == JsonType::kBool;
  }
  [[nodiscard]] bool IsInt() const noexcept { return type == JsonType::kInt; }
  [[nodiscard]] bool IsString() const noexcept {
    return type == JsonType::kString;
  }
  [[nodiscard]] bool IsArray() const noexcept {
    return type == JsonType::kArray;
  }
  [[nodiscard]] bool IsObject() const noexcept {
    return type == JsonType::kObject;
  }

  [[nodiscard]] const JsonValue* Find(std::string_view key) const noexcept {
    if (type != JsonType::kObject) {
      return nullptr;
    }
    const auto it = object_val.find(key);
    return (it != object_val.end()) ? &it->second : nullptr;
  }

  [[nodiscard]] std::optional<std::string_view> GetString(
      std::string_view key) const noexcept {
    const auto* v = Find(key);
    if (v != nullptr && v->IsString()) {
      return v->str_val;
    }
    return std::nullopt;
  }

  [[nodiscard]] std::optional<int64_t> GetInt(
      std::string_view key) const noexcept {
    const auto* v = Find(key);
    if (v != nullptr && v->IsInt()) {
      return v->int_val;
    }
    return std::nullopt;
  }

  [[nodiscard]] std::optional<bool> GetBool(
      std::string_view key) const noexcept {
    const auto* v = Find(key);
    if (v != nullptr && v->IsBool()) {
      return v->bool_val;
    }
    return std::nullopt;
  }
};

// Parses a UTF-8 JSON document without throwing C++ exceptions.
[[nodiscard]] std::optional<JsonValue> ParseJson(
    std::string_view input, std::string* error_out = nullptr);

}  // namespace reclidra::base

#endif  // RECLIDRA_BASE_JSON_READER_H_
