#include "reclidra/cli/args.h"

#include <algorithm>
#include <cstdint>

#include "reclidra/base/hex.h"

namespace reclidra::cli {
namespace {

[[nodiscard]] std::string ToLowerCopy(std::string_view sv) {
  std::string out(sv);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

[[nodiscard]] std::optional<ParsedArgs> ParseTokensInternal(
    const std::vector<std::string>& tokens, bool expect_target_exe,
    std::string_view fixed_target_exe, std::string* error_out) {
  auto fail = [&](std::string msg) -> std::optional<ParsedArgs> {
    if (error_out != nullptr) {
      *error_out = std::move(msg);
    }
    return std::nullopt;
  };

  ParsedArgs out;
  if (!fixed_target_exe.empty()) {
    out.target_exe = std::string(fixed_target_exe);
  }

  if (tokens.empty()) {
    out.help = true;
    return out;
  }

  const std::string first = ToLowerCopy(tokens[0]);
  if (first == "-h" || first == "--help" || first == "help") {
    out.command = "help";
    out.help = true;
    return out;
  }
  out.command = first;

  std::vector<std::string> positionals;
  for (size_t i = 1; i < tokens.size(); ++i) {
    const std::string& tok = tokens[i];
    if (tok == "--help" || tok == "-h") {
      out.help = true;
    } else if (tok == "--json") {
      out.json = true;
    } else if (tok == "--no-cache") {
      out.no_cache = true;
    } else if (tok == "--rebuild") {
      out.rebuild = true;
    } else if (tok == "--icase" || tok == "-i") {
      out.icase = true;
    } else if (tok == "--xrefs" || tok == "-x") {
      out.show_xrefs = true;
    } else if (tok == "--slots" || tok == "-s") {
      out.show_slots = true;
    } else if (tok == "--args" || tok == "-a") {
      out.show_args = true;
    } else if (tok == "--primary-only") {
      out.primary_only = true;
    } else if (tok == "--limit" || tok == "-n") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for " + tok);
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --limit: " + tokens[i]);
      }
      out.limit = static_cast<size_t>(*val);
    } else if (tok == "--offset") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --offset");
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --offset: " + tokens[i]);
      }
      out.offset = static_cast<size_t>(*val);
    } else if (tok == "--count" || tok == "-c") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for " + tok);
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --count: " + tokens[i]);
      }
      out.count = static_cast<size_t>(*val);
    } else if (tok == "--max-insns") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --max-insns");
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --max-insns: " + tokens[i]);
      }
      out.max_insns = static_cast<size_t>(*val);
    } else if (tok == "--max-xrefs") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --max-xrefs");
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --max-xrefs: " + tokens[i]);
      }
      out.max_xrefs = static_cast<size_t>(*val);
    } else if (tok == "--type" || tok == "-t") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for " + tok);
      }
      out.xref_type = ToLowerCopy(tokens[++i]);
    } else if (tok == "--section") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --section");
      }
      out.section_filter = tokens[++i];
    } else if (tok == "--base") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --base");
      }
      out.base_filter = tokens[++i];
    } else if (tok == "--exclude") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --exclude");
      }
      const std::string& raw = tokens[++i];
      size_t pos = 0;
      while (pos <= raw.size()) {
        const size_t comma = raw.find(',', pos);
        const size_t end = (comma == std::string::npos) ? raw.size() : comma;
        std::string_view part(raw.data() + pos, end - pos);
        while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
          part.remove_prefix(1);
        }
        while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
          part.remove_suffix(1);
        }
        if (!part.empty()) {
          out.exclude_globs.emplace_back(part);
        }
        if (comma == std::string::npos) {
          break;
        }
        pos = comma + 1;
      }
    } else if (tok == "--depth" || tok == "-d") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for " + tok);
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --depth: " + tokens[i]);
      }
      out.depth = static_cast<size_t>(*val);
    } else if (tok == "--min-size") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --min-size");
      }
      const auto val = base::ParseU64(tokens[++i]);
      if (!val.has_value()) {
        return fail("Invalid integer for --min-size: " + tokens[i]);
      }
      out.min_size = static_cast<uint32_t>(*val);
    } else if (tok == "--cache-dir") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --cache-dir");
      }
      out.cache_dir = tokens[++i];
    } else if (tok == "--symbols") {
      if (i + 1 >= tokens.size()) {
        return fail("Missing value for --symbols");
      }
      out.symbols_path = tokens[++i];
    } else if (!tok.empty() && tok[0] == '-' && tok.size() > 1) {
      return fail("Unknown option: " + tok);
    } else {
      positionals.push_back(tok);
    }
  }

  if (expect_target_exe && !out.help) {
    if (positionals.empty()) {
      return fail("Missing required <target_exe> full path for command '" +
                  out.command + "'.");
    }
    out.target_exe = positionals[0];
    out.positional.assign(positionals.begin() + 1, positionals.end());
  } else {
    out.positional = std::move(positionals);
  }

  return out;
}

}  // namespace

std::optional<ParsedArgs> ParseCliArgs(int argc, const char* const* argv,
                                       std::string* error_out) {
  std::vector<std::string> tokens;
  if (argc > 1) {
    tokens.reserve(static_cast<size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      tokens.emplace_back(argv[i]);
    }
  }
  return ParseTokensInternal(tokens, /*expect_target_exe=*/true, "", error_out);
}

std::optional<ParsedArgs> ParseShellTokens(
    const std::vector<std::string>& tokens, std::string_view target_exe,
    std::string* error_out) {
  return ParseTokensInternal(tokens, /*expect_target_exe=*/false, target_exe,
                             error_out);
}

std::vector<std::string> TokenizeCommandLine(std::string_view line) {
  std::vector<std::string> tokens;
  size_t i = 0;
  while (i < line.size()) {
    while (i < line.size() &&
           (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' ||
            line[i] == '\n')) {
      ++i;
    }
    if (i >= line.size()) {
      break;
    }

    std::string cur;
    char quote = '\0';
    while (i < line.size()) {
      const char c = line[i];
      if (quote != '\0') {
        if (c == quote) {
          quote = '\0';
          ++i;
        } else {
          cur.push_back(c);
          ++i;
        }
      } else if (c == '"' || c == '\'') {
        quote = c;
        ++i;
      } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        break;
      } else {
        cur.push_back(c);
        ++i;
      }
    }
    tokens.push_back(std::move(cur));
  }
  return tokens;
}

std::string UsageText() {
  return
      "reCLIdra - Offline x64 PE Reverse-Engineering CLI (C++20 + Zydis)\n"
      "\n"
      "Usage:\n"
      "  reclidra <command> <full_path_to_exe> [args...] [options...]\n"
      "\n"
      "Commands:\n"
      "  info   <exe>                     PE headers, sections, PDB, index stats\n"
      "  index  <exe> [--rebuild]         Build or rebuild .rcidx cache\n"
      "  str    <exe> <query>             Search ASCII/UTF-16 strings [-i] [-x]\n"
      "  rtti   <exe> <pattern>           Search MSVC RTTI classes/VTables [-i] [-s] [--base] [--exclude]\n"
      "  slots  <exe> <vtable_rva>        Inspect VTable slots [-c N]\n"
      "  xrefs  <exe> <rva>               Incoming XREFs [-t all|call|jmp|read|write|lea|data|ptr] [-a]\n"
      "  func   <exe> <rva>               Function summary (callers/callees/indirect/strings/unwind)\n"
      "  sig    <exe> <rva>               x64 ABI signature recovery & SafetyHook prologue check\n"
      "  callgraph <exe> <rva>            Recursive call tree [--depth N] [--min-size B]\n"
      "  disasm <exe> <rva>               Annotated disasm (whole .pdata func or -c N)\n"
      "  context <exe> <rva>              Unified function context bundle (disasm+xrefs+args+rtti)\n"
      "  layout <exe> <class_or_vtable>   Reconstruct C++ class fields from constructors & vtable\n"
      "  diff   <old_exe> <new_exe>       Compare RTTI VTables & strings between two binaries\n"
      "  find   <exe> <hex_pattern>       Scan hex pattern ('48 89 ?? 24') [--section]\n"
      "  bytes  <exe> <rva> [len]         Hex + ASCII dump (default len: 64)\n"
      "  sym    <exe> <list|set|del|clear> Manage user symbol overlay (symbols.json)\n"
      "  shell  <exe>                     Interactive REPL keeping index in RAM\n"
      "  mcp    <exe>                     Run stdio MCP server keeping index in RAM\n"
      "\n"
      "Global Options:\n"
      "  --json                           Emit machine-readable JSON\n"
      "  --limit, -n <N>                  Max list items (default: 50, 0 = all)\n"
      "  --offset <N>                     Skip first N list items\n"
      "  --count, -c <N>                  Instruction or slot count\n"
      "  --max-insns <N>                  Max instructions for full-func disasm (400)\n"
      "  --max-xrefs <N>                  Max incoming XREFs in context bundle (25)\n"
      "  --icase, -i                      Case-insensitive match (str, rtti, layout)\n"
      "  --xrefs, -x                      Include XREFs for matched strings (str)\n"
      "  --slots, -s                      Include VTable slots preview (rtti)\n"
      "  --args, -a                       Recover call arguments (rcx/rdx/r8/r9) in xrefs\n"
      "  --type, -t <kind>                XREF filter: all|call|jmp|read|write|lea|data|ptr\n"
      "  --base <ClassName>               Filter RTTI classes inheriting from base class (rtti)\n"
      "  --exclude <glob1,glob2>          Exclude RTTI classes matching comma-separated globs (rtti)\n"
      "  --primary-only                   Show only primary VTables (vtable_offset == 0) (rtti)\n"
      "  --depth, -d <N>                  Max recursion depth for callgraph (default: 2)\n"
      "  --min-size <B>                   Min function size in bytes for callgraph callees (default: 0)\n"
      "  --section <name>                 Section filter for find (default: exec, * = all)\n"
      "  --no-cache                       Do not read or write .rcidx cache\n"
      "  --rebuild                        Force rebuild of .rcidx cache\n"
      "  --cache-dir <dir>                Override cache root (<reclidra>/cache/)\n"
      "  --symbols <path>                 Override user symbols.json overlay path\n";
}

}  // namespace reclidra::cli
