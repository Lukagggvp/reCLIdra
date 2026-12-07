#include "reclidra/pe/exports.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace reclidra::pe {
namespace {

constexpr uint32_t kDebugTypeCodeView = 2;
constexpr uint32_t kRsdsSignature = 0x53445352U;  // "RSDS"

}  // namespace

std::vector<ExportEntry> ParseExports(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirExport);
  if (!dir.IsPresent()) {
    return {};
  }

  const auto ordinal_base = image.ReadU32(dir.rva + 16);
  const auto num_functions = image.ReadU32(dir.rva + 20);
  const auto num_names = image.ReadU32(dir.rva + 24);
  const auto funcs_rva = image.ReadU32(dir.rva + 28);
  const auto names_rva = image.ReadU32(dir.rva + 32);
  const auto ordinals_rva = image.ReadU32(dir.rva + 36);
  if (!ordinal_base || !num_functions || !num_names || !funcs_rva ||
      !names_rva || !ordinals_rva) {
    return {};
  }

  std::vector<ExportEntry> exports;
  const uint32_t capped_names = std::min<uint32_t>(*num_names, 131072U);
  exports.reserve(capped_names);

  for (uint32_t i = 0; i < capped_names; ++i) {
    const auto name_ptr = image.ReadU32(*names_rva + i * 4);
    const auto ord_idx = image.ReadU16(*ordinals_rva + i * 2);
    if (!name_ptr || !ord_idx || *ord_idx >= *num_functions) {
      continue;
    }
    const auto fn_rva = image.ReadU32(*funcs_rva + (*ord_idx) * 4);
    if (!fn_rva) {
      continue;
    }
    exports.push_back(ExportEntry{
        .rva = *fn_rva,
        .ordinal = *ordinal_base + *ord_idx,
        .name = image.ReadCString(*name_ptr, 260).value_or(""),
    });
  }

  std::sort(exports.begin(), exports.end(),
            [](const ExportEntry& a, const ExportEntry& b) {
              return a.rva < b.rva;
            });
  return exports;
}

const ExportEntry* FindExportByRva(const std::vector<ExportEntry>& exports,
                                   uint32_t rva) noexcept {
  auto it = std::lower_bound(
      exports.begin(), exports.end(), rva,
      [](const ExportEntry& entry, uint32_t addr) { return entry.rva < addr; });
  if (it != exports.end() && it->rva == rva) {
    return &(*it);
  }
  return nullptr;
}

std::optional<PdbInfo> ParsePdbInfo(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirDebug);
  if (!dir.IsPresent()) {
    return std::nullopt;
  }

  constexpr uint32_t kEntrySize = 28;
  const uint32_t count = dir.size / kEntrySize;
  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t entry_rva = dir.rva + i * kEntrySize;
    const auto type = image.ReadU32(entry_rva + 12);
    const auto size_of_data = image.ReadU32(entry_rva + 16);
    const auto addr_of_raw = image.ReadU32(entry_rva + 20);
    if (!type || !size_of_data || !addr_of_raw) {
      continue;
    }
    if (*type != kDebugTypeCodeView || *size_of_data < 25) {
      continue;
    }

    const auto cv = image.SliceAtRva(*addr_of_raw, *size_of_data);
    if (cv.size() < 25) {
      continue;
    }
    uint32_t sig = 0;
    std::memcpy(&sig, cv.data(), 4);
    if (sig != kRsdsSignature) {
      continue;
    }

    uint32_t d1 = 0;
    uint16_t d2 = 0;
    uint16_t d3 = 0;
    uint32_t age = 0;
    std::memcpy(&d1, cv.data() + 4, 4);
    std::memcpy(&d2, cv.data() + 8, 2);
    std::memcpy(&d3, cv.data() + 10, 2);
    std::memcpy(&age, cv.data() + 20, 4);

    char guid_buf[64];
    std::snprintf(guid_buf, sizeof(guid_buf),
                  "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", d1, d2,
                  d3, cv[12], cv[13], cv[14], cv[15], cv[16], cv[17], cv[18],
                  cv[19]);

    size_t path_len = 0;
    while (24 + path_len < cv.size() && cv[24 + path_len] != 0) {
      ++path_len;
    }
    PdbInfo info;
    info.guid = guid_buf;
    info.age = age;
    info.path.assign(reinterpret_cast<const char*>(cv.data() + 24), path_len);
    return info;
  }

  return std::nullopt;
}

}  // namespace reclidra::pe
