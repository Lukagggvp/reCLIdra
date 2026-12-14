#ifndef RECLIDRA_CLI_MCP_SERVER_H_
#define RECLIDRA_CLI_MCP_SERVER_H_

#include <iostream>

#include "reclidra/cli/args.h"
#include "reclidra/cli/commands.h"

namespace reclidra::cli {

// Runs a newline-delimited JSON-RPC 2.0 MCP server over `in` / `out`, keeping
// the PE image, `.rcidx` index, and `symbols.json` overlay resident in RAM.
// Diagnostic messages are written exclusively to `err`.
[[nodiscard]] int RunMcpServer(Session& session, const ParsedArgs& startup_args,
                               std::istream& in, std::ostream& out,
                               std::ostream& err);

}  // namespace reclidra::cli

#endif  // RECLIDRA_CLI_MCP_SERVER_H_
