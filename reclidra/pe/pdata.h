#ifndef RECLIDRA_PE_PDATA_H_
#define RECLIDRA_PE_PDATA_H_

#include <cstdint>
#include <optional>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::pe {

struct FunctionEntry {
  uint32_t begin_rva = 0;
  uint32_t end_rva = 0;
  uint32_t unwind_rva = 0;

  [[nodiscard]] constexpr uint32_t Size() const noexcept {
    return end_rva > begin_rva ? (end_rva - begin_rva) : 0;
  }

  [[nodiscard]] constexpr bool Contains(uint32_t rva) const noexcept {
    return rva >= begin_rva && rva < end_rva;
  }
};

// Sorted table of x64 RUNTIME_FUNCTION entries from the PE Exception Directory.
class PdataTable {
 public:
  [[nodiscard]] static PdataTable Parse(const PeImage& image);
  [[nodiscard]] static PdataTable FromEntries(
      std::vector<FunctionEntry> entries);

  [[nodiscard]] const std::vector<FunctionEntry>& functions() const noexcept {
    return functions_;
  }

  // Returns the index into `functions()` for the function containing `rva`.
  [[nodiscard]] std::optional<uint32_t> FindIndexContaining(
      uint32_t rva) const noexcept;

  // Returns the function containing `rva`, if any.
  [[nodiscard]] const FunctionEntry* FindContaining(
      uint32_t rva) const noexcept;

  // Returns the function starting exactly at `begin_rva`, if any.
  [[nodiscard]] const FunctionEntry* FindExact(
      uint32_t begin_rva) const noexcept;

 private:
  std::vector<FunctionEntry> functions_;
};

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_PDATA_H_
