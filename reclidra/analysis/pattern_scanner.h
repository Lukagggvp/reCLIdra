#ifndef RECLIDRA_ANALYSIS_PATTERN_SCANNER_H_
#define RECLIDRA_ANALYSIS_PATTERN_SCANNER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {

struct BytePattern {
  std::vector<uint8_t> bytes;
  std::vector<uint8_t> mask;  // 0xFF = exact match, 0x00 = wildcard
};

struct PatternMatch {
  uint32_t rva = 0;
  std::string section;
};

// Parses a hex pattern such as "48 89 5C 24 ?? 57" or "48 89 ? ?".
[[nodiscard]] std::optional<BytePattern> ParseBytePattern(
    std::string_view text, std::string* error_out = nullptr);

// Scans PE sections matching `section_filter` (empty = all executable
// sections, "*" = all sections). Returns up to `max_results` matches (0 =
// unlimited).
[[nodiscard]] std::vector<PatternMatch> ScanPattern(
    const pe::PeImage& image, const BytePattern& pattern,
    std::string_view section_filter = "", size_t max_results = 0);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_PATTERN_SCANNER_H_
