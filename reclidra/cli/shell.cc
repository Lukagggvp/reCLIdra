#include "reclidra/cli/shell.h"

#include <cstdio>
#include <string>

#include "reclidra/base/hex.h"
#include "reclidra/cache/index_store.h"

namespace reclidra::cli {

int RunShell(Session& session, const ParsedArgs& initial_args, std::istream& in,
             std::ostream& out, std::ostream& err) {
  cache::IndexOptions idx_opts;
  idx_opts.use_cache = !initial_args.no_cache;
  idx_opts.force_rebuild = initial_args.rebuild;
  idx_opts.cache_dir_override = initial_args.cache_dir;

  std::string warning;
  session.EnsureIndex(idx_opts, &warning);
  if (!warning.empty()) {
    err << "[warn] " << warning << "\n";
  }

  const auto& idx = session.index();
  const auto& t = session.timings();
  char banner[256];
  std::snprintf(
      banner, sizeof(banner),
      "reCLIdra shell | %s | funcs=%zu strings=%zu rtti=%zu xrefs=%zu "
      "(%s %.1f ms)\n",
      session.target_path().c_str(), idx.pdata.functions().size(),
      idx.strings.size(), idx.vtables.size(), idx.xrefs.size(),
      t.loaded_from_cache ? "cache" : "indexed", t.total_ms);
  out << banner;
  out << "Type 'help' for commands, 'exit' or 'quit' to leave.\n";

  std::string line;
  for (;;) {
    out << "reclidra> " << std::flush;
    if (!std::getline(in, line)) {
      break;
    }
    const auto tokens = TokenizeCommandLine(line);
    if (tokens.empty()) {
      continue;
    }
    if (tokens[0] == "exit" || tokens[0] == "quit" || tokens[0] == "q") {
      break;
    }

    std::string parse_err;
    auto parsed = ParseShellTokens(tokens, session.target_path(), &parse_err);
    if (!parsed.has_value()) {
      err << "error: " << parse_err << "\n";
      continue;
    }
    if (parsed->command == "shell") {
      err << "Already inside shell.\n";
      continue;
    }
    if (parsed->cache_dir.empty()) {
      parsed->cache_dir = initial_args.cache_dir;
    }
    if (initial_args.no_cache) {
      parsed->no_cache = true;
    }

    (void)ExecuteCommand(session, *parsed, out, err);
  }
  return 0;
}

}  // namespace reclidra::cli
