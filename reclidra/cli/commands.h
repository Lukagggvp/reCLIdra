#ifndef RECLIDRA_CLI_COMMANDS_H_
#define RECLIDRA_CLI_COMMANDS_H_

#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include "reclidra/base/mapped_file.h"
#include "reclidra/cache/index_model.h"
#include "reclidra/cache/index_store.h"
#include "reclidra/cli/args.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::cli {

// Holds an opened PE image and its lazily loaded/cached BinaryIndex.
class Session {
 public:
  [[nodiscard]] static std::optional<Session> Open(
      std::string_view target_exe_path, std::string* error_out = nullptr);

  [[nodiscard]] const std::string& target_path() const noexcept {
    return target_path_;
  }
  [[nodiscard]] const pe::PeImage& image() const noexcept { return image_; }
  [[nodiscard]] bool has_index() const noexcept { return index_.has_value(); }
  [[nodiscard]] const cache::BinaryIndex& index() const noexcept {
    return *index_;
  }
  [[nodiscard]] const cache::IndexTimings& timings() const noexcept {
    return timings_;
  }
  [[nodiscard]] const std::string& cache_path() const noexcept {
    return cache_path_;
  }

  // Ensures the BinaryIndex is loaded in RAM (or forces a rebuild).
  void EnsureIndex(const cache::IndexOptions& options,
                   std::string* warning_out = nullptr);

 private:
  std::string target_path_;
  base::MappedFile file_;
  pe::PeImage image_;
  std::optional<cache::BinaryIndex> index_;
  cache::IndexTimings timings_;
  std::string cache_path_;
};

// Executes a parsed CLI or REPL command against `session`. Returns exit code
// (0 on success, non-zero on error).
[[nodiscard]] int ExecuteCommand(Session& session, const ParsedArgs& args,
                                 std::ostream& out, std::ostream& err);

}  // namespace reclidra::cli

#endif  // RECLIDRA_CLI_COMMANDS_H_
