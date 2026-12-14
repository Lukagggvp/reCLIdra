#include <iostream>
#include <string>

#include "reclidra/cli/args.h"
#include "reclidra/cli/commands.h"
#include "reclidra/cli/mcp_server.h"
#include "reclidra/cli/shell.h"

int main(int argc, char** argv) {
  std::string parse_err;
  auto parsed = reclidra::cli::ParseCliArgs(argc, argv, &parse_err);
  if (!parsed.has_value()) {
    std::cerr << "error: " << parse_err << "\n\n"
              << reclidra::cli::UsageText();
    return 1;
  }

  if (parsed->help || parsed->command == "help") {
    std::cout << reclidra::cli::UsageText();
    return 0;
  }

  std::string open_err;
  auto session = reclidra::cli::Session::Open(parsed->target_exe, &open_err);
  if (!session.has_value()) {
    std::cerr << "error: " << open_err << "\n";
    return 1;
  }

  if (parsed->command == "shell") {
    return reclidra::cli::RunShell(*session, *parsed, std::cin, std::cout,
                                   std::cerr);
  }
  if (parsed->command == "mcp") {
    return reclidra::cli::RunMcpServer(*session, *parsed, std::cin, std::cout,
                                       std::cerr);
  }

  return reclidra::cli::ExecuteCommand(*session, *parsed, std::cout, std::cerr);
}
