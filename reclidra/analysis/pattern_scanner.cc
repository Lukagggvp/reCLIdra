#include "reclidra/analysis/pattern_scanner.h"

#include <cstring>

namespace reclidra::analysis {
namespace {

[[nodiscard]] int HexNibble(char c) noexcept {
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

std::optional<BytePattern> ParseBytePattern(std::string_view text,
                                            std::string* error_out) {
  BytePattern pattern;
  size_t i = 0;
  while (i < text.size()) {
    while (i < text.size() &&
           (text[i] == ' ' || text[i] == '\t' || text[i] == ',')) {
      ++i;
    }
    if (i >= text.size()) {
      break;
    }
    size_t start = i;
    while (i < text.size() && text[i] != ' ' && text[i] != '\t' &&
           text[i] != ',') {
      ++i;
    }
    const std::string_view token = text.substr(start, i - start);
    if (token == "?" || token == "??" || token == "*") {
      pattern.bytes.push_back(0);
      pattern.mask.push_back(0x00);
      continue;
    }
    if (token.size() != 2) {
      if (error_out != nullptr) {
        *error_out = "Invalid byte token: '" + std::string(token) + "'";
      }
      return std::nullopt;
    }
    const int hi = HexNibble(token[0]);
    const int lo = HexNibble(token[1]);
    if (hi < 0 || lo < 0) {
      if (error_out != nullptr) {
        *error_out = "Invalid hex byte: '" + std::string(token) + "'";
      }
      return std::nullopt;
    }
    pattern.bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
    pattern.mask.push_back(0xFF);
  }

  if (pattern.bytes.empty()) {
    if (error_out != nullptr) {
      *error_out = "Byte pattern is empty.";
    }
    return std::nullopt;
  }
  return pattern;
}

std::vector<PatternMatch> ScanPattern(const pe::PeImage& image,
                                      const BytePattern& pattern,
                                      std::string_view section_filter,
                                      size_t max_results) {
  std::vector<PatternMatch> results;
  const size_t pat_len = pattern.bytes.size();
  if (pat_len == 0) {
    return results;
  }

  // Locate first non-wildcard anchor byte for fast memchr skipping.
  size_t anchor = pat_len;
  for (size_t i = 0; i < pat_len; ++i) {
    if (pattern.mask[i] != 0) {
      anchor = i;
      break;
    }
  }

  for (const auto& sec : image.sections()) {
    if (section_filter.empty()) {
      if (!sec.IsExecutable()) {
        continue;
      }
    } else if (section_filter != "*" && sec.name != section_filter) {
      continue;
    }

    const auto data = image.SectionBytes(sec);
    if (data.size() < pat_len) {
      continue;
    }
    const size_t scan_limit = data.size() - pat_len;

    if (anchor == pat_len) {
      // All wildcards.
      for (size_t pos = 0; pos <= scan_limit; ++pos) {
        results.push_back(PatternMatch{
            .rva = sec.virtual_address + static_cast<uint32_t>(pos),
            .section = sec.name,
        });
        if (max_results != 0 && results.size() >= max_results) {
          return results;
        }
      }
      continue;
    }

    const uint8_t anchor_byte = pattern.bytes[anchor];
    size_t pos = 0;
    while (pos <= scan_limit) {
      const size_t search_start = pos + anchor;
      const size_t search_len = (scan_limit - pos) + 1;
      const void* found =
          std::memchr(data.data() + search_start, anchor_byte, search_len);
      if (found == nullptr) {
        break;
      }
      const size_t candidate =
          static_cast<size_t>(static_cast<const uint8_t*>(found) -
                              data.data()) -
          anchor;

      bool match = true;
      for (size_t j = 0; j < pat_len; ++j) {
        if (pattern.mask[j] != 0 && data[candidate + j] != pattern.bytes[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        results.push_back(PatternMatch{
            .rva = sec.virtual_address + static_cast<uint32_t>(candidate),
            .section = sec.name,
        });
        if (max_results != 0 && results.size() >= max_results) {
          return results;
        }
      }
      pos = candidate + 1;
    }
  }

  return results;
}

}  // namespace reclidra::analysis
