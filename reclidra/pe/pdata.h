#ifndef RECLIDRA_PE_PDATA_H_
#define RECLIDRA_PE_PDATA_H_

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::pe {

struct FunctionEntry {
  uint32_t begin_rva = 0;
  uint32_t end_rva = 0;
  uint32_t unwind_rva = 0;
  // Root function begin_rva after resolving UNW_FLAG_CHAININFO. Equal to
  // `begin_rva` for root functions (or 0 if uninitialized before FromEntries).
  uint32_t root_rva = 0;

  [[nodiscard]] constexpr uint32_t Size() const noexcept {
    return end_rva > begin_rva ? (end_rva - begin_rva) : 0;
  }

  [[nodiscard]] constexpr bool Contains(uint32_t rva) const noexcept {
    return rva >= begin_rva && rva < end_rva;
  }

  [[nodiscard]] constexpr bool IsChainedChunk() const noexcept {
    return root_rva != 0 && root_rva != begin_rva;
  }
};

struct UnwindSummary {
  uint8_t version = 0;
  uint8_t flags = 0;
  uint8_t prolog_size = 0;
  uint32_t stack_frame_size = 0;
  uint32_t handler_rva = 0;
  uint32_t chained_parent_rva = 0;
  std::vector<std::string> saved_regs;
};

// Parses x64 .xdata UNWIND_INFO at `unwind_rva` (stack frame size, saved
// non-volatile registers, exception handler RVA, chained parent RVA).
[[nodiscard]] std::optional<UnwindSummary> ParseUnwindInfo(
    const PeImage& image, uint32_t unwind_rva);

// Sorted table of x64 RUNTIME_FUNCTION entries from the PE Exception Directory.
class PdataTable {
 public:
  [[nodiscard]] static PdataTable Parse(const PeImage& image);
  [[nodiscard]] static PdataTable FromEntries(
      std::vector<FunctionEntry> entries);

  [[nodiscard]] const std::vector<FunctionEntry>& functions() const noexcept {
    return functions_;
  }

  // Returns the index into `functions()` for the entry containing `rva`.
  [[nodiscard]] std::optional<uint32_t> FindIndexContaining(
      uint32_t rva) const noexcept;

  // Returns the entry containing `rva`, if any.
  [[nodiscard]] const FunctionEntry* FindContaining(
      uint32_t rva) const noexcept;

  // Returns the root function entry containing `rva` (following
  // UNW_FLAG_CHAININFO to the root chunk).
  [[nodiscard]] const FunctionEntry* FindRootContaining(
      uint32_t rva) const noexcept;

  // Returns all chunks belonging to the root function at `root_rva` (including
  // the root itself), sorted by `begin_rva`.
  [[nodiscard]] std::vector<FunctionEntry> FindChunksForRoot(
      uint32_t root_rva) const;

  // Returns the entry starting exactly at `begin_rva`, if any.
  [[nodiscard]] const FunctionEntry* FindExact(
      uint32_t begin_rva) const noexcept;

 private:
  std::vector<FunctionEntry> functions_;
};

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_PDATA_H_
