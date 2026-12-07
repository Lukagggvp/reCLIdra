#ifndef RECLIDRA_PE_RELOCS_H_
#define RECLIDRA_PE_RELOCS_H_

#include <cstdint>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::pe {

struct RelocPointer {
  uint32_t from_rva = 0;
  uint32_t target_rva = 0;
};

// Parses the PE Base Relocation Directory (`.reloc`) and extracts all valid
// IMAGE_REL_BASED_DIR64 pointers whose resolved target RVA lies inside the
// image. Results are sorted by `from_rva`.
[[nodiscard]] std::vector<RelocPointer> ParseDir64Relocs(const PeImage& image);

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_RELOCS_H_
