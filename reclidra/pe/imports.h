#ifndef RECLIDRA_PE_IMPORTS_H_
#define RECLIDRA_PE_IMPORTS_H_

#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::pe {

struct ImportEntry {
  uint32_t iat_rva = 0;
  std::string dll;
  std::string name;

  [[nodiscard]] std::string FullName() const { return dll + "!" + name; }
};

// Parsed PE64 Import Table sorted by `iat_rva`.
class ImportTable {
 public:
  [[nodiscard]] static ImportTable Parse(const PeImage& image);
  [[nodiscard]] static ImportTable FromEntries(
      std::vector<ImportEntry> entries);

  [[nodiscard]] const std::vector<ImportEntry>& entries() const noexcept {
    return entries_;
  }

  [[nodiscard]] const ImportEntry* FindByIatRva(
      uint32_t iat_rva) const noexcept;

 private:
  std::vector<ImportEntry> entries_;
};

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_IMPORTS_H_
