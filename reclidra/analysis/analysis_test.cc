#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "reclidra/analysis/index_diff.h"
#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {
namespace {

TEST(RttiTest, DemanglesMsvcNames) {
  EXPECT_EQ(DemangleMsvcRttiName(".?AVCButtonStandard@@"), "CButtonStandard");
  EXPECT_EQ(DemangleMsvcRttiName(".?AVWidget@Gui@Clausewitz@@"),
            "Clausewitz::Gui::Widget");
  EXPECT_EQ(DemangleMsvcRttiName(".?AUSimpleStruct@@"), "SimpleStruct");
#ifdef _WIN32
  EXPECT_EQ(DemangleMsvcRttiName(".?AV?$CArray@H@@"), "CArray<int>");
#endif
}

TEST(StringScannerTest, FindsPooledSuffixStrings) {
  const std::vector<StringEntry> strings = {
      StringEntry{.rva = 0x4000, .is_utf16 = false, .text = "gui/button.dds"},
      StringEntry{.rva = 0x4100, .is_utf16 = true, .text = "wide/path.dds"},
  };

  const auto exact = FindStringContainingRva(strings, 0x4000);
  ASSERT_TRUE(exact.has_value());
  EXPECT_EQ(exact->byte_offset, 0U);
  EXPECT_EQ(exact->text, "gui/button.dds");

  const auto suffix = FindStringContainingRva(strings, 0x4004);
  ASSERT_TRUE(suffix.has_value());
  EXPECT_EQ(suffix->byte_offset, 4U);
  EXPECT_EQ(suffix->text, "button.dds");

  const auto utf16_suffix = FindStringContainingRva(strings, 0x410A);
  ASSERT_TRUE(utf16_suffix.has_value());
  EXPECT_EQ(utf16_suffix->byte_offset, 10U);
  EXPECT_EQ(utf16_suffix->text, "path.dds");

  EXPECT_FALSE(FindStringContainingRva(strings, 0x4020).has_value());
}

TEST(PdataTest, ResolvesChainedRootAndChunks) {
  auto table = pe::PdataTable::FromEntries({
      pe::FunctionEntry{.begin_rva = 0x1000,
                        .end_rva = 0x1080,
                        .unwind_rva = 0,
                        .root_rva = 0x1000},
      pe::FunctionEntry{.begin_rva = 0x5000,
                        .end_rva = 0x5030,
                        .unwind_rva = 0,
                        .root_rva = 0x1000},
  });
  const auto* root = table.FindRootContaining(0x5010);
  ASSERT_NE(root, nullptr);
  EXPECT_EQ(root->begin_rva, 0x1000U);
  const auto chunks = table.FindChunksForRoot(0x1000);
  ASSERT_EQ(chunks.size(), 2U);
  EXPECT_EQ(chunks[0].begin_rva, 0x1000U);
  EXPECT_EQ(chunks[1].begin_rva, 0x5000U);
}

TEST(IndexDiffTest, DetectsVtableAndStringChanges) {
  const std::vector<RttiVtableEntry> old_vt = {
      RttiVtableEntry{.name = "CFoo", .vtable_rva = 0x1000, .slot_count = 5},
      RttiVtableEntry{.name = "COld", .vtable_rva = 0x2000, .slot_count = 3},
  };
  const std::vector<RttiVtableEntry> new_vt = {
      RttiVtableEntry{.name = "CFoo", .vtable_rva = 0x1100, .slot_count = 7},
      RttiVtableEntry{.name = "CNew", .vtable_rva = 0x3000, .slot_count = 4},
  };
  const std::vector<StringEntry> old_str = {
      StringEntry{.rva = 0x100, .text = "shared"},
      StringEntry{.rva = 0x200, .text = "removed_str"},
  };
  const std::vector<StringEntry> new_str = {
      StringEntry{.rva = 0x100, .text = "shared"},
      StringEntry{.rva = 0x300, .text = "added_str"},
  };

  const auto diff = DiffIndices(old_vt, new_vt, old_str, new_str);
  ASSERT_EQ(diff.changed_slot_vtables.size(), 1U);
  EXPECT_EQ(diff.changed_slot_vtables[0].name, "CFoo");
  EXPECT_EQ(diff.changed_slot_vtables[0].old_slot_count, 5U);
  EXPECT_EQ(diff.changed_slot_vtables[0].new_slot_count, 7U);
  ASSERT_EQ(diff.added_vtables.size(), 1U);
  EXPECT_EQ(diff.added_vtables[0].name, "CNew");
  ASSERT_EQ(diff.removed_vtables.size(), 1U);
  EXPECT_EQ(diff.removed_vtables[0].name, "COld");
  ASSERT_EQ(diff.added_strings.size(), 1U);
  EXPECT_EQ(diff.added_strings[0], "added_str");
  ASSERT_EQ(diff.removed_strings.size(), 1U);
  EXPECT_EQ(diff.removed_strings[0], "removed_str");
}

TEST(PatternScannerTest, ParsesAndMatchesWildcardPatterns) {
  std::string err;
  const auto pat = ParseBytePattern("48 89 ?? 24 08", &err);
  ASSERT_TRUE(pat.has_value()) << err;
  ASSERT_EQ(pat->bytes.size(), 5U);
  EXPECT_EQ(pat->bytes[0], 0x48);
  EXPECT_EQ(pat->mask[2], 0x00);
  EXPECT_EQ(pat->bytes[4], 0x08);

  EXPECT_FALSE(ParseBytePattern("48 ZZ", &err).has_value());
}

TEST(PdataTest, BinarySearchContainingAndExact) {
  auto table = pe::PdataTable::FromEntries({
      pe::FunctionEntry{.begin_rva = 0x2000, .end_rva = 0x2050, .unwind_rva = 0},
      pe::FunctionEntry{.begin_rva = 0x1000, .end_rva = 0x1100, .unwind_rva = 0},
  });
  ASSERT_EQ(table.functions().size(), 2U);
  EXPECT_EQ(table.FindIndexContaining(0x1050), 0U);
  EXPECT_EQ(table.FindIndexContaining(0x2000), 1U);
  EXPECT_FALSE(table.FindIndexContaining(0x1500).has_value());
  ASSERT_NE(table.FindExact(0x2000), nullptr);
  EXPECT_EQ(table.FindExact(0x2000)->Size(), 0x50U);
}

}  // namespace
}  // namespace reclidra::analysis
