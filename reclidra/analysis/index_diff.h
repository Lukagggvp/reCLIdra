#ifndef RECLIDRA_ANALYSIS_INDEX_DIFF_H_
#define RECLIDRA_ANALYSIS_INDEX_DIFF_H_

#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"

namespace reclidra::analysis {

struct VtableDiffEntry {
  std::string name;
  uint32_t vtable_offset = 0;
  uint32_t old_vtable_rva = 0;
  uint32_t new_vtable_rva = 0;
  uint32_t old_slot_count = 0;
  uint32_t new_slot_count = 0;
};

struct IndexDiffResult {
  size_t old_vtables_total = 0;
  size_t new_vtables_total = 0;
  size_t old_strings_total = 0;
  size_t new_strings_total = 0;

  std::vector<VtableDiffEntry> added_vtables;
  std::vector<VtableDiffEntry> removed_vtables;
  std::vector<VtableDiffEntry> changed_slot_vtables;

  std::vector<std::string> added_strings;
  std::vector<std::string> removed_strings;
};

// Compares RTTI VTables (by class name + vtable_offset) and unique strings
// between two binaries' indices.
[[nodiscard]] IndexDiffResult DiffIndices(
    const std::vector<RttiVtableEntry>& old_vtables,
    const std::vector<RttiVtableEntry>& new_vtables,
    const std::vector<StringEntry>& old_strings,
    const std::vector<StringEntry>& new_strings);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_INDEX_DIFF_H_
