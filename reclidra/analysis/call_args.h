#ifndef RECLIDRA_ANALYSIS_CALL_ARGS_H_
#define RECLIDRA_ANALYSIS_CALL_ARGS_H_

#include <cstdint>
#include <string>

#include "reclidra/analysis/disassembler.h"

namespace reclidra::analysis {

struct CallArgsInfo {
  std::string rcx;
  std::string rdx;
  std::string r8;
  std::string r9;

  [[nodiscard]] bool Empty() const noexcept {
    return rcx.empty() && rdx.empty() && r8.empty() && r9.empty();
  }

  // Formats non-empty arguments as a compact string, e.g.
  // `rcx=[this], rdx="foo", r8=0x10`.
  [[nodiscard]] std::string FormatCompact() const;
};

// Performs a short intra-block backward slice (up to ~24 instructions before
// `call_rva`) to recover x64 fastcall register arguments (`rcx`, `rdx`, `r8`,
// `r9`).
[[nodiscard]] CallArgsInfo ExtractCallArgs(const AnnotationContext& ctx,
                                           uint32_t call_rva);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_CALL_ARGS_H_
