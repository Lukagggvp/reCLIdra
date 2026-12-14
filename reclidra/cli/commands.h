#ifndef RECLIDRA_CLI_COMMANDS_H_
#define RECLIDRA_CLI_COMMANDS_H_

#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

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
  [[nodiscard]] const std::unordered_map<uint32_t, std::string>& symbols()
      const noexcept {
    return symbols_;
  }
  [[nodiscard]] std::unordered_map<uint32_t, std::string>& mutable_symbols()
      noexcept {
    return symbols_;
  }
  [[nodiscard]] const std::string& symbols_path() const noexcept {
    return symbols_path_;
  }

  // Ensures the BinaryIndex is loaded in RAM (or forces a rebuild).
  void EnsureIndex(const cache::IndexOptions& options,
                   std::string* warning_out = nullptr);

  // Ensures user symbol overlay (`symbols.json`) is loaded into RAM.
  void EnsureSymbols(std::string_view cache_dir_override = "",
                     std::string_view symbols_path_override = "",
                     std::string* warning_out = nullptr);

  // Persists the current in-memory symbol overlay to `symbols_path_`.
  [[nodiscard]] bool SaveSymbols(std::string* error_out = nullptr) const;

 private:
  std::string target_path_;
  base::MappedFile file_;
  pe::PeImage image_;
  std::optional<cache::BinaryIndex> index_;
  cache::IndexTimings timings_;
  std::string cache_path_;
  std::unordered_map<uint32_t, std::string> symbols_;
  std::string symbols_path_;
  bool symbols_loaded_ = false;
};

// Executes a parsed CLI or REPL command against `session`. Returns exit code
// (0 on success, non-zero on error).
[[nodiscard]] int ExecuteCommand(Session& session, const ParsedArgs& args,
                                 std::ostream& out, std::ostream& err);

}  // namespace reclidra::cli

#endif  // RECLIDRA_CLI_COMMANDS_H_
