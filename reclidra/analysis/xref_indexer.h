#ifndef RECLIDRA_ANALYSIS_XREF_INDEXER_H_
#define RECLIDRA_ANALYSIS_XREF_INDEXER_H_

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {

inline constexpr uint32_t kNoFunction = 0xFFFFFFFFU;

enum class XrefType : uint8_t {
  kCall = 0,
  kJump = 1,
  kData = 2,
  kPointer = 3,
  kRead = 4,
  kWrite = 5,
  kLea = 6,
};

struct XrefRecord {
  uint32_t from_rva = 0;
  uint32_t to_rva = 0;
  uint32_t from_func_idx = kNoFunction;
  XrefType type = XrefType::kData;
  uint8_t padding[3] = {};
};

struct IndirectCallRef {
  uint32_t slot_rva = 0;
  std::string section;
  uint32_t initial_target_rva = 0;
  std::vector<uint32_t> writer_funcs;
  std::vector<uint32_t> writer_targets;
};

struct FunctionSummary {
  uint32_t begin_rva = 0;
  uint32_t end_rva = 0;
  uint32_t func_idx = kNoFunction;
  uint32_t chunk_count = 1;
  bool from_pdata = false;
  std::optional<pe::UnwindSummary> unwind;
  std::vector<XrefRecord> incoming;
  std::vector<uint32_t> callees;
  std::vector<IndirectCallRef> indirect_calls;
  std::vector<std::string> imports;
  std::vector<std::pair<uint32_t, std::string>> strings;
  std::vector<std::pair<uint32_t, std::string>> vtables;
  std::vector<uint32_t> data_refs;
};

[[nodiscard]] const char* XrefTypeName(XrefType type) noexcept;

// Performs a .pdata-guided Zydis scan over executable sections plus a `.reloc`
// DIR64 (or `.rdata` fallback) pointer scan over data sections. Returns XREFs
// sorted by `(to_rva, from_rva)`.
[[nodiscard]] std::vector<XrefRecord> BuildXrefIndex(
    const pe::PeImage& image, const pe::PdataTable& pdata);

// Binary search for all XREFs targeting `to_rva` in a sorted XREF table.
[[nodiscard]] std::span<const XrefRecord> FindXrefsTo(
    const std::vector<XrefRecord>& xrefs, uint32_t to_rva) noexcept;

// Computes a rich function summary (incoming callers, outgoing callees,
// imports, strings, RTTI vtables, data references, and .xdata unwind info)
// for the function containing `rva`.
[[nodiscard]] FunctionSummary AnalyzeFunction(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    uint32_t rva);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_XREF_INDEXER_H_
