#ifndef RECLIDRA_CLI_ARGS_H_
#define RECLIDRA_CLI_ARGS_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace reclidra::cli {

struct ParsedArgs {
  std::string command;
  std::string target_exe;
  std::vector<std::string> positional;

  bool json = false;
  bool no_cache = false;
  bool rebuild = false;
  bool icase = false;
  bool show_xrefs = false;
  bool show_slots = false;
  bool show_args = false;
  bool primary_only = false;
  bool help = false;

  size_t limit = 50;
  size_t offset = 0;
  std::optional<size_t> count;
  size_t max_insns = 400;
  size_t max_xrefs = 25;
  size_t depth = 2;
  uint32_t min_size = 0;
  std::string xref_type = "all";
  std::string section_filter;
  std::string base_filter;
  std::vector<std::string> exclude_globs;
  std::string cache_dir;
  std::string symbols_path;
};

// Parses top-level argv: `reclidra <command> <target_exe> [args...] [flags]`.
[[nodiscard]] std::optional<ParsedArgs> ParseCliArgs(
    int argc, const char* const* argv, std::string* error_out = nullptr);

// Parses REPL command tokens: `<command> [args...] [flags]`.
[[nodiscard]] std::optional<ParsedArgs> ParseShellTokens(
    const std::vector<std::string>& tokens, std::string_view target_exe,
    std::string* error_out = nullptr);

// Splits a shell input line into tokens, honoring single and double quotes.
[[nodiscard]] std::vector<std::string> TokenizeCommandLine(
    std::string_view line);

// Returns full CLI usage text.
[[nodiscard]] std::string UsageText();

}  // namespace reclidra::cli

#endif  // RECLIDRA_CLI_ARGS_H_
