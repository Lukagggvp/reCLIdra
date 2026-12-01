#include "reclidra/pe/imports.h"

#include <algorithm>
#include <string>

namespace reclidra::pe {
namespace {

constexpr uint64_t kOrdinalFlag64 = 0x8000000000000000ULL;

}  // namespace

ImportTable ImportTable::Parse(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirImport);
  if (!dir.IsPresent()) {
    return {};
  }

  std::vector<ImportEntry> entries;
  constexpr uint32_t kDescriptorSize = 20;
  const uint32_t max_descriptors = dir.size / kDescriptorSize + 1;

  for (uint32_t idx = 0; idx < max_descriptors; ++idx) {
    const uint32_t desc_rva = dir.rva + idx * kDescriptorSize;
    const auto orig_first_thunk = image.ReadU32(desc_rva + 0);
    const auto name_rva = image.ReadU32(desc_rva + 12);
    const auto first_thunk = image.ReadU32(desc_rva + 16);
    if (!orig_first_thunk || !name_rva || !first_thunk) {
      break;
    }
    if (*orig_first_thunk == 0 && *name_rva == 0 && *first_thunk == 0) {
      break;
    }

    const std::string dll_name =
        image.ReadCString(*name_rva, 260).value_or("unknown.dll");
    const uint32_t lookup_rva =
        (*orig_first_thunk != 0) ? *orig_first_thunk : *first_thunk;

    for (uint32_t slot = 0; slot < 65536; ++slot) {
      const auto thunk = image.ReadU64(lookup_rva + slot * 8);
      if (!thunk.has_value() || *thunk == 0) {
        break;
      }

      ImportEntry entry;
      entry.iat_rva = *first_thunk + slot * 8;
      entry.dll = dll_name;
      if ((*thunk & kOrdinalFlag64) != 0) {
        entry.name = "#" + std::to_string(*thunk & 0xFFFFULL);
      } else {
        const uint32_t hint_name_rva = static_cast<uint32_t>(*thunk);
        entry.name =
            image.ReadCString(hint_name_rva + 2, 260).value_or("unknown");
      }
      entries.push_back(std::move(entry));
    }
  }

  return FromEntries(std::move(entries));
}

ImportTable ImportTable::FromEntries(std::vector<ImportEntry> entries) {
  std::sort(entries.begin(), entries.end(),
            [](const ImportEntry& a, const ImportEntry& b) {
              return a.iat_rva < b.iat_rva;
            });
  ImportTable table;
  table.entries_ = std::move(entries);
  return table;
}

const ImportEntry* ImportTable::FindByIatRva(uint32_t iat_rva) const noexcept {
  auto it = std::lower_bound(
      entries_.begin(), entries_.end(), iat_rva,
      [](const ImportEntry& entry, uint32_t addr) {
        return entry.iat_rva < addr;
      });
  if (it != entries_.end() && it->iat_rva == iat_rva) {
    return &(*it);
  }
  return nullptr;
}

}  // namespace reclidra::pe
