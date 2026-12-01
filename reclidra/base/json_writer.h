#ifndef RECLIDRA_BASE_JSON_WRITER_H_
#define RECLIDRA_BASE_JSON_WRITER_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace reclidra::base {

// Lightweight, non-throwing JSON serializer supporting pretty or compact
// output.
class JsonWriter {
 public:
  explicit JsonWriter(bool pretty = true);

  void BeginObject();
  void EndObject();
  void BeginArray();
  void EndArray();

  void Key(std::string_view key);
  void String(std::string_view value);
  void Uint(uint64_t value);
  void Int(int64_t value);
  void Bool(bool value);
  void Null();

  void Field(std::string_view key, std::string_view value);
  void FieldUint(std::string_view key, uint64_t value);
  void FieldInt(std::string_view key, int64_t value);
  void FieldBool(std::string_view key, bool value);
  void FieldHex32(std::string_view key, uint32_t value);
  void FieldHex64(std::string_view key, uint64_t value);

  [[nodiscard]] std::string TakeString();
  [[nodiscard]] std::string_view view() const noexcept { return out_; }

 private:
  struct Frame {
    bool is_object = false;
    bool has_elements = false;
  };

  void PrepareValue();
  void WriteIndent();
  void WriteEscapedString(std::string_view value);

  bool pretty_ = true;
  bool pending_key_ = false;
  std::vector<Frame> stack_;
  std::string out_;
};

}  // namespace reclidra::base

#endif  // RECLIDRA_BASE_JSON_WRITER_H_
