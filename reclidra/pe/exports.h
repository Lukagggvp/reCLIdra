#ifndef RECLIDRA_PE_EXPORTS_H_
#define RECLIDRA_PE_EXPORTS_H_

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::pe {

struct ExportEntry {
  uint32_t rva = 0;
  uint32_t ordinal = 0;
  std::string name;
};

struct PdbInfo {
  std::string path;
  std::string guid;
  uint32_t age = 0;
};

// Parses Export Directory entries sorted by `rva`.
[[nodiscard]] std::vector<ExportEntry> ParseExports(const PeImage& image);

// Parses CodeView RSDS PDB debug info from the PE Debug Directory, if present.
[[nodiscard]] std::optional<PdbInfo> ParsePdbInfo(const PeImage& image);

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_EXPORTS_H_
