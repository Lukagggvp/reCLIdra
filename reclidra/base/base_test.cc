#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "reclidra/base/glob.h"
#include "reclidra/base/hex.h"
#include "reclidra/base/json_reader.h"
#include "reclidra/base/json_writer.h"
#include "reclidra/base/mapped_file.h"
#include "reclidra/cli/args.h"

namespace reclidra::base {
namespace {

TEST(HexTest, ParsesHexAndRva) {
  EXPECT_EQ(ParseHexU64("0x12AB"), 0x12ABULL);
  EXPECT_EQ(ParseHexU64("0X00ff_10"), 0xFF10ULL);
  EXPECT_EQ(ParseHexU64("deadbeef"), 0xDEADBEEFULL);
  EXPECT_FALSE(ParseHexU64("not_hex").has_value());

  constexpr uint64_t kBase = 0x140000000ULL;
  EXPECT_EQ(ParseRva("0x1234", kBase), 0x1234U);
  EXPECT_EQ(ParseRva("0x140001234", kBase), 0x1234U);
  EXPECT_EQ(FormatRva(0x12ABU), "0x000012AB");
  EXPECT_EQ(FormatVa(0x1400012ABULL), "0x1400012AB");
}

TEST(GlobTest, WildcardsAndCaseInsensitivity) {
  EXPECT_TRUE(GlobMatch("*Button*", "CButtonStandard", false));
  EXPECT_FALSE(GlobMatch("*button*", "CButtonStandard", false));
  EXPECT_TRUE(GlobMatch("*button*", "CButtonStandard", true));
  EXPECT_TRUE(GlobMatch("C?utton*", "CButtonStandard", false));
  EXPECT_FALSE(GlobMatch("CButton", "CButtonStandard", false));
  EXPECT_TRUE(ContainsSubstring("CButtonStandard", "button", true));
}

TEST(JsonWriterTest, ProducesValidEscapedJson) {
  JsonWriter jw(/*pretty=*/false);
  jw.BeginObject();
  jw.Field("name", "a\"b\\c\n");
  jw.FieldHex32("rva", 0x10U);
  jw.Key("items");
  jw.BeginArray();
  jw.Uint(1);
  jw.Bool(true);
  jw.Null();
  jw.EndArray();
  jw.EndObject();
  const std::string expected =
      "{\"name\":\"a\\\"b\\\\c\\n\",\"rva\":\"0x00000010\","
      "\"items\":[1,true,null]}";
  const std::string actual = jw.TakeString();
  EXPECT_EQ(actual, expected);

  std::string err;
  const auto parsed = ParseJson(actual, &err);
  ASSERT_TRUE(parsed.has_value()) << err;
  EXPECT_EQ(parsed->GetString("name"), "a\"b\\c\n");
  EXPECT_EQ(parsed->GetString("rva"), "0x00000010");
  const auto* items = parsed->Find("items");
  ASSERT_NE(items, nullptr);
  ASSERT_TRUE(items->IsArray());
  ASSERT_EQ(items->array_val.size(), 3U);
  EXPECT_EQ(items->array_val[0].int_val, 1);
  EXPECT_TRUE(items->array_val[1].bool_val);
  EXPECT_TRUE(items->array_val[2].IsNull());
}

TEST(ArgsTest, TokenizesQuotesAndParsesFlags) {
  const auto tokens = cli::TokenizeCommandLine(
      R"(str "gui/country politics" --icase --limit 25 -x)");
  ASSERT_EQ(tokens.size(), 6U);
  EXPECT_EQ(tokens[0], "str");
  EXPECT_EQ(tokens[1], "gui/country politics");

  std::string err;
  const auto parsed = cli::ParseShellTokens(tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(parsed.has_value()) << err;
  EXPECT_EQ(parsed->command, "str");
  EXPECT_EQ(parsed->target_exe, "C:\\hoi4.exe");
  ASSERT_EQ(parsed->positional.size(), 1U);
  EXPECT_EQ(parsed->positional[0], "gui/country politics");
  EXPECT_TRUE(parsed->icase);
  EXPECT_TRUE(parsed->show_xrefs);
  EXPECT_EQ(parsed->limit, 25U);
}

TEST(ArgsTest, ParsesRttiAndCallgraphFlags) {
  std::string err;
  const auto rtti_tokens = cli::TokenizeCommandLine(
      R"(rtti "*" --base CMapIcon --exclude "NDefines::*, std::*")");
  const auto rtti_args =
      cli::ParseShellTokens(rtti_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(rtti_args.has_value()) << err;
  EXPECT_EQ(rtti_args->base_filter, "CMapIcon");
  ASSERT_EQ(rtti_args->exclude_globs.size(), 2U);
  EXPECT_EQ(rtti_args->exclude_globs[0], "NDefines::*");
  EXPECT_EQ(rtti_args->exclude_globs[1], "std::*");

  const auto cg_tokens =
      cli::TokenizeCommandLine("callgraph 0x1000 --depth 3 --min-size 64");
  const auto cg_args = cli::ParseShellTokens(cg_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(cg_args.has_value()) << err;
  EXPECT_EQ(cg_args->command, "callgraph");
  EXPECT_EQ(cg_args->depth, 3U);
  EXPECT_EQ(cg_args->min_size, 64U);
}

TEST(MappedFileTest, SanitizesFileStem) {
  EXPECT_EQ(GetSanitizedFileStem(R"(D:\Steam\Hearts of Iron IV\hoi4.exe)"),
            "hoi4");
  EXPECT_EQ(GetSanitizedFileStem(R"(C:\dir\my game (v2).exe)"),
            "my_game__v2_");
}

}  // namespace
}  // namespace reclidra::base
