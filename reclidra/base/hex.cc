#include "reclidra/base/hex.h"

#include <cstdio>
#include <limits>
#include <string>

namespace reclidra::base {
namespace {

[[nodiscard]] int HexDigitValue(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

}  // namespace

std::optional<uint64_t> ParseHexU64(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  if (text.size() >= 2 && text[0] == '0' &&
      (text[1] == 'x' || text[1] == 'X')) {
    text.remove_prefix(2);
  }
  if (text.empty()) {
    return std::nullopt;
  }

  uint64_t value = 0;
  size_t digits = 0;
  for (char c : text) {
    if (c == '_') {
      continue;
    }
    const int d = HexDigitValue(c);
    if (d < 0) {
      return std::nullopt;
    }
    if (digits >= 16) {
      return std::nullopt;
    }
    value = (value << 4) | static_cast<uint64_t>(d);
    ++digits;
  }
  if (digits == 0) {
    return std::nullopt;
  }
  return value;
}

std::optional<uint64_t> ParseU64(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  if (text.empty()) {
    return std::nullopt;
  }
  if (text.size() >= 2 && text[0] == '0' &&
      (text[1] == 'x' || text[1] == 'X')) {
    return ParseHexU64(text);
  }

  uint64_t value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    const uint64_t digit = static_cast<uint64_t>(c - '0');
    if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
      return std::nullopt;
    }
    value = value * 10 + digit;
  }
  return value;
}

std::optional<uint32_t> ParseRva(std::string_view text, uint64_t image_base) {
  const auto parsed = ParseHexU64(text);
  if (!parsed.has_value()) {
    return std::nullopt;
  }
  uint64_t val = *parsed;
  if (image_base != 0 && val >= image_base) {
    val -= image_base;
  }
  if (val > std::numeric_limits<uint32_t>::max()) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(val);
}

std::string FormatRva(uint32_t rva) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "0x%08X", rva);
  return std::string(buf);
}

std::string FormatVa(uint64_t va) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "0x%llX",
                static_cast<unsigned long long>(va));
  return std::string(buf);
}

std::string FormatHexBytes(std::span<const uint8_t> bytes) {
  if (bytes.empty()) {
    return {};
  }
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(bytes.size() * 3 - 1);
  for (size_t i = 0; i < bytes.size(); ++i) {
    if (i > 0) {
      out.push_back(' ');
    }
    out.push_back(kHex[(bytes[i] >> 4) & 0x0F]);
    out.push_back(kHex[bytes[i] & 0x0F]);
  }
  return out;
}

std::string FormatHexDump(std::span<const uint8_t> bytes, uint32_t base_rva) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  for (size_t offset = 0; offset < bytes.size(); offset += 16) {
    char addr[16];
    std::snprintf(addr, sizeof(addr), "0x%08X  ",
                  base_rva + static_cast<uint32_t>(offset));
    out.append(addr);

    for (size_t i = 0; i < 16; ++i) {
      if (i == 8) {
        out.push_back(' ');
      }
      if (offset + i < bytes.size()) {
        const uint8_t b = bytes[offset + i];
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
        out.push_back(' ');
      } else {
        out.append("   ");
      }
    }

    out.append(" |");
    for (size_t i = 0; i < 16 && offset + i < bytes.size(); ++i) {
      const uint8_t b = bytes[offset + i];
      out.push_back((b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.');
    }
    out.append("|\n");
  }
  return out;
}

}  // namespace reclidra::base
