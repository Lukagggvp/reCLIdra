#include "reclidra/pe/relocs.h"

#include <algorithm>
#include <cstring>

namespace reclidra::pe {
namespace {

constexpr uint16_t kRelBasedDir64 = 10;

}  // namespace

std::vector<RelocPointer> ParseDir64Relocs(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirBaseReloc);
  if (!dir.IsPresent()) {
    return {};
  }

  const auto bytes = image.SliceAtRva(dir.rva, dir.size);
  if (bytes.size() < 8) {
    return {};
  }

  std::vector<RelocPointer> out;
  out.reserve(bytes.size() / 4);

  size_t off = 0;
  while (off + 8 <= bytes.size()) {
    uint32_t page_rva = 0;
    uint32_t block_size = 0;
    std::memcpy(&page_rva, bytes.data() + off, 4);
    std::memcpy(&block_size, bytes.data() + off + 4, 4);
    if (block_size < 8 || off + block_size > bytes.size()) {
      break;
    }

    const size_t entry_count = (block_size - 8) / 2;
    for (size_t i = 0; i < entry_count; ++i) {
      uint16_t entry = 0;
      std::memcpy(&entry, bytes.data() + off + 8 + i * 2, 2);
      const uint16_t type = static_cast<uint16_t>(entry >> 12);
      if (type != kRelBasedDir64) {
        continue;
      }
      const uint32_t from_rva = page_rva + static_cast<uint32_t>(entry & 0xFFFU);
      const auto va = image.ReadU64(from_rva);
      if (!va.has_value()) {
        continue;
      }
      const auto target_rva = image.VaToRva(*va);
      if (!target_rva.has_value() || !image.IsValidRva(*target_rva)) {
        continue;
      }
      out.push_back(RelocPointer{
          .from_rva = from_rva,
          .target_rva = *target_rva,
      });
    }

    off += block_size;
  }

  std::sort(out.begin(), out.end(),
            [](const RelocPointer& a, const RelocPointer& b) {
              return a.from_rva < b.from_rva;
            });
  return out;
}

}  // namespace reclidra::pe
