#include "reclidra/pe/pdata.h"

#include <algorithm>
#include <cstring>

namespace reclidra::pe {

PdataTable PdataTable::Parse(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirException);
  if (!dir.IsPresent()) {
    return {};
  }

  const auto bytes = image.SliceAtRva(dir.rva, dir.size);
  const size_t count = bytes.size() / 12;
  std::vector<FunctionEntry> entries;
  entries.reserve(count);

  for (size_t i = 0; i < count; ++i) {
    uint32_t raw[3]{};
    std::memcpy(raw, bytes.data() + i * 12, 12);
    if (raw[0] == 0 || raw[1] <= raw[0]) {
      continue;
    }
    entries.push_back(FunctionEntry{
        .begin_rva = raw[0],
        .end_rva = raw[1],
        .unwind_rva = raw[2],
    });
  }

  return FromEntries(std::move(entries));
}

PdataTable PdataTable::FromEntries(std::vector<FunctionEntry> entries) {
  std::sort(entries.begin(), entries.end(),
            [](const FunctionEntry& a, const FunctionEntry& b) {
              if (a.begin_rva != b.begin_rva) {
                return a.begin_rva < b.begin_rva;
              }
              return a.end_rva > b.end_rva;
            });

  // Deduplicate entries with identical begin_rva (keep largest span).
  auto write_it = entries.begin();
  for (auto it = entries.begin(); it != entries.end(); ++it) {
    if (write_it == entries.begin() || (write_it - 1)->begin_rva != it->begin_rva) {
      if (write_it != it) {
        *write_it = *it;
      }
      ++write_it;
    }
  }
  entries.erase(write_it, entries.end());

  PdataTable table;
  table.functions_ = std::move(entries);
  return table;
}

std::optional<uint32_t> PdataTable::FindIndexContaining(
    uint32_t rva) const noexcept {
  if (functions_.empty()) {
    return std::nullopt;
  }
  auto it = std::upper_bound(
      functions_.begin(), functions_.end(), rva,
      [](uint32_t addr, const FunctionEntry& entry) {
        return addr < entry.begin_rva;
      });
  if (it == functions_.begin()) {
    return std::nullopt;
  }
  --it;
  if (it->Contains(rva)) {
    return static_cast<uint32_t>(it - functions_.begin());
  }
  return std::nullopt;
}

const FunctionEntry* PdataTable::FindContaining(uint32_t rva) const noexcept {
  const auto idx = FindIndexContaining(rva);
  if (!idx.has_value()) {
    return nullptr;
  }
  return &functions_[*idx];
}

const FunctionEntry* PdataTable::FindExact(uint32_t begin_rva) const noexcept {
  auto it = std::lower_bound(
      functions_.begin(), functions_.end(), begin_rva,
      [](const FunctionEntry& entry, uint32_t addr) {
        return entry.begin_rva < addr;
      });
  if (it != functions_.end() && it->begin_rva == begin_rva) {
    return &(*it);
  }
  return nullptr;
}

}  // namespace reclidra::pe
