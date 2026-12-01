#ifndef RECLIDRA_CLI_SHELL_H_
#define RECLIDRA_CLI_SHELL_H_

#include <iostream>

#include "reclidra/cli/args.h"
#include "reclidra/cli/commands.h"

namespace reclidra::cli {

// Runs the interactive REPL loop with `session`'s index pinned in RAM.
[[nodiscard]] int RunShell(Session& session, const ParsedArgs& initial_args,
                           std::istream& in, std::ostream& out,
                           std::ostream& err);

}  // namespace reclidra::cli

#endif  // RECLIDRA_CLI_SHELL_H_
