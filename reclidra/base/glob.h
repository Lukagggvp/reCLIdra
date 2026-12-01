#ifndef RECLIDRA_BASE_GLOB_H_
#define RECLIDRA_BASE_GLOB_H_

#include <string_view>

namespace reclidra::base {

// Matches `text` against a glob `pattern` supporting '*' and '?'.
[[nodiscard]] bool GlobMatch(std::string_view pattern, std::string_view text,
                             bool case_insensitive = false) noexcept;

// Checks whether `haystack` contains `needle`.
[[nodiscard]] bool ContainsSubstring(std::string_view haystack,
                                     std::string_view needle,
                                     bool case_insensitive = false) noexcept;

// Returns true if `pattern` contains '*' or '?'.
[[nodiscard]] bool HasGlobWildcards(std::string_view pattern) noexcept;

}  // namespace reclidra::base

#endif  // RECLIDRA_BASE_GLOB_H_
