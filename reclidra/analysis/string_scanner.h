#ifndef RECLIDRA_ANALYSIS_STRING_SCANNER_H_
#define RECLIDRA_ANALYSIS_STRING_SCANNER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {

struct StringEntry {
  uint32_t rva = 0;
  bool is_utf16 = false;
  std::string text;
};

struct StringMatch {
  const StringEntry* entry = nullptr;
  uint32_t byte_offset = 0;
  std::string_view text;
};

// Scans readable data sections (.rdata, .data, etc.) for null-terminated ASCII
// and UTF-16LE strings. Output is sorted by `rva`.
[[nodiscard]] std::vector<StringEntry> ScanStrings(const pe::PeImage& image,
                                                   size_t min_length = 4,
                                                   size_t max_length = 512);

// Binary search in a sorted `strings` table for an exact RVA match.
[[nodiscard]] const StringEntry* FindStringByRva(
    const std::vector<StringEntry>& strings, uint32_t rva) noexcept;

// Binary search in a sorted `strings` table supporting MSVC `/GF` string
// pooling (returns exact match or suffix slice if `rva` falls inside a string).
[[nodiscard]] std::optional<StringMatch> FindStringContainingRva(
    const std::vector<StringEntry>& strings, uint32_t rva) noexcept;

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_STRING_SCANNER_H_
