#ifndef RECLIDRA_ANALYSIS_FUNCTION_SIGNATURE_H_
#define RECLIDRA_ANALYSIS_FUNCTION_SIGNATURE_H_

#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/xref_indexer.h"

namespace reclidra::analysis {

struct FunctionArgInfo {
  int slot_index = 0;         // 0..3 for reg args, 4+ for stack args
  std::string location;       // e.g. "rcx", "r8b", "xmm2", "[rsp+0x28]"
  std::string canonical_reg;  // "rcx", "rdx", "r8", "r9", "xmm0".."xmm3", "stack"
  uint32_t width_bits = 0;    // 8, 16, 32, 64, 128
  bool is_float = false;
  bool is_pointer = false;
  bool read_in_callee = false;
  uint32_t callsites_checked = 0;
  uint32_t callsites_populated = 0;
  std::vector<std::string> callsite_samples;
  std::string inferred_type;  // e.g. "void*", "uint8_t / bool", "float"
};

struct FunctionReturnInfo {
  std::string reg;            // "void", "al", "ax", "eax", "rax", "xmm0"
  uint32_t width_bits = 0;    // 0 for void, 8/16/32/64/128
  bool is_float = false;
  std::string inferred_type;  // "void", "bool / uint8_t", "uint32_t", ...
  std::string evidence;       // short explanation (e.g. "writes al before ret")
};

struct SafetyHookPrologueReport {
  bool has_pdata = false;
  uint32_t function_size = 0;
  uint32_t chunk_count = 1;
  uint32_t prologue_decoded_bytes = 0;
  bool safe_14b_inline = false;
  bool has_rip_relative_in_14b = false;
  bool is_thunk = false;
  uint32_t thunk_to = 0;
  std::vector<std::string> warnings;
};

struct FunctionSignature {
  uint32_t begin_rva = 0;
  uint32_t end_rva = 0;
  std::vector<FunctionArgInfo> args;
  FunctionReturnInfo ret;
  SafetyHookPrologueReport safetyhook;
  std::string formatted_signature;
};

// Recovers Microsoft x64 ABI input arguments, return value, and SafetyHook
// 14-byte inline hook prologue safety (including thunk wrapper detection) for
// the function containing `rva`.
[[nodiscard]] FunctionSignature AnalyzeFunctionSignature(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    uint32_t rva);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_FUNCTION_SIGNATURE_H_
