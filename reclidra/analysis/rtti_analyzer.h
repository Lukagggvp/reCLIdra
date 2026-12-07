#ifndef RECLIDRA_ANALYSIS_RTTI_ANALYZER_H_
#define RECLIDRA_ANALYSIS_RTTI_ANALYZER_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {

struct RttiBaseClass {
  std::string name;
  int32_t mdisp = 0;
  int32_t pdisp = -1;
  int32_t vdisp = 0;
  uint32_t num_contained_bases = 0;
};

struct RttiVtableEntry {
  std::string name;
  std::string mangled_name;
  uint32_t td_rva = 0;
  uint32_t col_rva = 0;
  uint32_t vtable_rva = 0;
  uint32_t vtable_offset = 0;
  uint32_t slot_count = 0;
  std::vector<RttiBaseClass> base_classes;
};

// Converts an MSVC RTTI decorated name (e.g. ".?AVFoo@Bar@@") into a readable
// C++ name ("Bar::Foo").
[[nodiscard]] std::string DemangleMsvcRttiName(std::string_view mangled);

// Scans the entire PE64 image for MSVC x64 RTTI (TypeDescriptors,
// CompleteObjectLocators, ClassHierarchyDescriptors, and VTables).
// Returned vector is sorted by `vtable_rva`.
[[nodiscard]] std::vector<RttiVtableEntry> ScanMsvcRtti(
    const pe::PeImage& image);

// Binary search in a sorted `vtables` list for an exact `vtable_rva`.
[[nodiscard]] const RttiVtableEntry* FindVtableByRva(
    const std::vector<RttiVtableEntry>& vtables, uint32_t vtable_rva) noexcept;

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_RTTI_ANALYZER_H_
