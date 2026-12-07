#include "reclidra/analysis/string_scanner.h"

#include <algorithm>
#include <string_view>

namespace reclidra::analysis {
namespace {

[[nodiscard]] bool IsPrintableAscii(uint8_t b) noexcept {
  return (b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\r' || b == '\n';
}

[[nodiscard]] bool ShouldScanSection(const pe::SectionHeader& sec) noexcept {
  if (sec.IsExecutable() || !sec.IsReadable()) {
    return false;
  }
  const std::string_view name = sec.name;
  if (name == ".pdata" || name == ".reloc" || name == ".rsrc" ||
      name == ".idata") {
    return false;
  }
  return true;
}

}  // namespace

std::vector<StringEntry> ScanStrings(const pe::PeImage& image,
                                     size_t min_length, size_t max_length) {
  std::vector<StringEntry> out;
  out.reserve(65536);

  for (const auto& sec : image.sections()) {
    if (!ShouldScanSection(sec)) {
      continue;
    }
    const auto data = image.SectionBytes(sec);
    const size_t n = data.size();

    // Pass 1: null-terminated ASCII strings.
    size_t i = 0;
    while (i < n) {
      if (!IsPrintableAscii(data[i])) {
        ++i;
        continue;
      }
      const size_t start = i;
      size_t visible = 0;
      while (i < n && IsPrintableAscii(data[i])) {
        if (data[i] >= 0x21 && data[i] <= 0x7E) {
          ++visible;
        }
        ++i;
      }
      const size_t len = i - start;
      if (len >= min_length && visible >= 2 && i < n && data[i] == 0) {
        const size_t keep = std::min(len, max_length);
        out.push_back(StringEntry{
            .rva = sec.virtual_address + static_cast<uint32_t>(start),
            .is_utf16 = false,
            .text = std::string(
                reinterpret_cast<const char*>(data.data() + start), keep),
        });
      }
      ++i;
    }

    // Pass 2: 2-byte aligned null-terminated UTF-16LE printable ASCII strings.
    size_t j = 0;
    while (j + 1 < n) {
      if (!(IsPrintableAscii(data[j]) && data[j + 1] == 0)) {
        j += 2;
        continue;
      }
      const size_t start = j;
      size_t chars = 0;
      size_t visible = 0;
      while (j + 1 < n && IsPrintableAscii(data[j]) && data[j + 1] == 0) {
        if (data[j] >= 0x21 && data[j] <= 0x7E) {
          ++visible;
        }
        ++chars;
        j += 2;
      }
      if (chars >= min_length && visible >= 2 && j + 1 < n && data[j] == 0 &&
          data[j + 1] == 0) {
        const size_t keep = std::min(chars, max_length);
        std::string utf8;
        utf8.reserve(keep);
        for (size_t k = 0; k < keep; ++k) {
          utf8.push_back(static_cast<char>(data[start + k * 2]));
        }
        out.push_back(StringEntry{
            .rva = sec.virtual_address + static_cast<uint32_t>(start),
            .is_utf16 = true,
            .text = std::move(utf8),
        });
      }
      j += 2;
    }
  }

  std::sort(out.begin(), out.end(),
            [](const StringEntry& a, const StringEntry& b) {
              return a.rva < b.rva;
            });

  // Deduplicate identical RVAs (prefer ASCII if both match at same start).
  auto write_it = out.begin();
  for (auto it = out.begin(); it != out.end(); ++it) {
    if (write_it == out.begin() || (write_it - 1)->rva != it->rva) {
      if (write_it != it) {
        *write_it = std::move(*it);
      }
      ++write_it;
    }
  }
  out.erase(write_it, out.end());
  return out;
}

const StringEntry* FindStringByRva(const std::vector<StringEntry>& strings,
                                   uint32_t rva) noexcept {
  auto it = std::lower_bound(
      strings.begin(), strings.end(), rva,
      [](const StringEntry& entry, uint32_t addr) { return entry.rva < addr; });
  if (it != strings.end() && it->rva == rva) {
    return &(*it);
  }
  return nullptr;
}

std::optional<StringMatch> FindStringContainingRva(
    const std::vector<StringEntry>& strings, uint32_t rva) noexcept {
  if (strings.empty()) {
    return std::nullopt;
  }
  auto it = std::upper_bound(
      strings.begin(), strings.end(), rva,
      [](uint32_t addr, const StringEntry& entry) { return addr < entry.rva; });
  if (it == strings.begin()) {
    return std::nullopt;
  }
  --it;
  const uint32_t diff = rva - it->rva;
  if (diff == 0) {
    return StringMatch{
        .entry = &(*it),
        .byte_offset = 0,
        .text = it->text,
    };
  }
  if (!it->is_utf16) {
    if (diff < it->text.size()) {
      return StringMatch{
          .entry = &(*it),
          .byte_offset = diff,
          .text = std::string_view(it->text).substr(diff),
      };
    }
  } else {
    if ((diff & 1U) == 0 && (diff / 2U) < it->text.size()) {
      return StringMatch{
          .entry = &(*it),
          .byte_offset = diff,
          .text = std::string_view(it->text).substr(diff / 2U),
      };
    }
  }
  return std::nullopt;
}

}  // namespace reclidra::analysis
