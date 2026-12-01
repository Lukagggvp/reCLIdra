#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {
namespace {

TEST(RttiTest, DemanglesMsvcNames) {
  EXPECT_EQ(DemangleMsvcRttiName(".?AVCButtonStandard@@"), "CButtonStandard");
  EXPECT_EQ(DemangleMsvcRttiName(".?AVWidget@Gui@Clausewitz@@"),
            "Clausewitz::Gui::Widget");
  EXPECT_EQ(DemangleMsvcRttiName(".?AUSimpleStruct@@"), "SimpleStruct");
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
