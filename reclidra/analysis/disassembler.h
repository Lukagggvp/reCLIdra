#ifndef RECLIDRA_ANALYSIS_DISASSEMBLER_H_
#define RECLIDRA_ANALYSIS_DISASSEMBLER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/pe/exports.h"
#include "reclidra/pe/imports.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {

struct AnnotationContext {
  const pe::PeImage* image = nullptr;
  const pe::PdataTable* pdata = nullptr;
  const pe::ImportTable* imports = nullptr;
  const std::vector<pe::ExportEntry>* exports = nullptr;
  const std::vector<StringEntry>* strings = nullptr;
  const std::vector<RttiVtableEntry>* vtables = nullptr;
  const std::unordered_map<uint32_t, std::string>* user_symbols = nullptr;
};

struct DisasmInstruction {
  uint32_t rva = 0;
  uint8_t length = 0;
  bool is_branch_target = false;
  std::string bytes_hex;
  std::string text;
  std::optional<uint32_t> target_rva;
  std::string comment;
};

struct JumpTableInfo {
  uint32_t jmp_rva = 0;
  uint32_t table_rva = 0;
  std::vector<uint32_t> targets;
};

struct DisasmResult {
  uint32_t start_rva = 0;
  uint32_t end_rva = 0;
  bool used_pdata = false;
  bool truncated = false;
  uint32_t chunk_count = 1;
  std::vector<DisasmInstruction> instructions;
  std::vector<JumpTableInfo> jump_tables;
};

enum class VtableSlotKind : uint8_t {
  kFunction = 0,
  kStub = 1,
  kThunk = 2,
  kInvalid = 3,
};

struct VtableSlotInfo {
  uint32_t index = 0;
  uint32_t fn_rva = 0;
  uint32_t fn_size = 0;
  VtableSlotKind kind = VtableSlotKind::kFunction;
  uint32_t thunk_target_rva = 0;
  std::string summary;
};

// Checks if `rva` is a 1-hop IAT thunk (`jmp qword ptr [rip + iat_slot]`) and
// returns the resolved ImportEntry, or nullptr.
[[nodiscard]] const pe::ImportEntry* ResolveIatThunk(
    const AnnotationContext& ctx, uint32_t rva) noexcept;

// Builds a human-readable inline annotation for a referenced `target_rva`.
[[nodiscard]] std::string AnnotateTargetRva(const AnnotationContext& ctx,
                                            uint32_t target_rva);

// Estimates the end RVA of a leaf function (without .pdata) using basic-block
// termination (`ret`, unconditional tail `jmp`, or `0xCC` padding when no
// earlier local branch jumps past it).
[[nodiscard]] uint32_t EstimateLeafFunctionEnd(const pe::PeImage& image,
                                               uint32_t start_rva,
                                               size_t max_bytes = 256,
                                               size_t max_insns = 64);

// Disassembles an entire `.pdata` function containing `rva` (including chained
// UNW_FLAG_CHAININFO chunks), or a bounded leaf function starting at `rva`.
[[nodiscard]] DisasmResult DisassembleFunction(const AnnotationContext& ctx,
                                               uint32_t rva,
                                               size_t max_insns = 400);

// Disassembles up to `count` instructions starting at `start_rva`.
[[nodiscard]] DisasmResult DisassembleRange(const AnnotationContext& ctx,
                                            uint32_t start_rva, size_t count);

// Inspects `count` slots of the VTable at `vtable_rva` (if `count == 0`, uses
// RTTI slot count or walks valid executable slots up to 64).
[[nodiscard]] std::vector<VtableSlotInfo> AnalyzeVtableSlots(
    const AnnotationContext& ctx, uint32_t vtable_rva, uint32_t count = 0);

[[nodiscard]] const char* VtableSlotKindName(VtableSlotKind kind) noexcept;

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_DISASSEMBLER_H_
