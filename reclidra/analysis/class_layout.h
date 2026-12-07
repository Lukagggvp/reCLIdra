#ifndef RECLIDRA_ANALYSIS_CLASS_LAYOUT_H_
#define RECLIDRA_ANALYSIS_CLASS_LAYOUT_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/xref_indexer.h"

namespace reclidra::analysis {

struct ClassFieldAccess {
  int32_t offset = 0;
  uint8_t size = 0;
  bool is_float = false;
  bool is_read = false;
  bool is_write = false;
  bool is_subobject = false;
  std::vector<uint32_t> methods;
};

struct ClassLayoutResult {
  std::string class_name;
  uint32_t vtable_rva = 0;
  uint32_t vtable_offset = 0;
  std::vector<RttiBaseClass> base_classes;
  std::vector<uint32_t> constructors;
  std::vector<uint32_t> analyzed_methods;
  std::vector<ClassFieldAccess> fields;
};

// Reconstructs an approximate C++ class field layout by tracking `this`
// (`rcx` and its saved register copies) across constructors (incoming `lea`
// XREFs to `vtable.vtable_rva`) and VTable slot methods.
[[nodiscard]] ClassLayoutResult AnalyzeClassLayout(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    const RttiVtableEntry& vtable, size_t max_methods = 64);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_CLASS_LAYOUT_H_
