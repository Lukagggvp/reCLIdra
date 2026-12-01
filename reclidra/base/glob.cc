#include "reclidra/base/glob.h"

#include <cstddef>

namespace reclidra::base {
namespace {

[[nodiscard]] char ToLowerAscii(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

[[nodiscard]] bool CharEquals(char a, char b, bool case_insensitive) noexcept {
  return case_insensitive ? (ToLowerAscii(a) == ToLowerAscii(b)) : (a == b);
}

}  // namespace

bool GlobMatch(std::string_view pattern, std::string_view text,
               bool case_insensitive) noexcept {
  size_t p = 0;
  size_t t = 0;
  size_t star_p = std::string_view::npos;
  size_t star_t = 0;

  while (t < text.size()) {
    if (p < pattern.size() &&
        (pattern[p] == '?' ||
         CharEquals(pattern[p], text[t], case_insensitive))) {
      ++p;
      ++t;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star_p = p++;
      star_t = t;
    } else if (star_p != std::string_view::npos) {
      p = star_p + 1;
      t = ++star_t;
    } else {
      return false;
    }
  }

  while (p < pattern.size() && pattern[p] == '*') {
    ++p;
  }
  return p == pattern.size();
}

bool ContainsSubstring(std::string_view haystack, std::string_view needle,
                       bool case_insensitive) noexcept {
  if (needle.empty()) {
    return true;
  }
  if (!case_insensitive) {
    return haystack.find(needle) != std::string_view::npos;
  }
  if (needle.size() > haystack.size()) {
    return false;
  }
  const size_t limit = haystack.size() - needle.size();
  for (size_t i = 0; i <= limit; ++i) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); ++j) {
      if (ToLowerAscii(haystack[i + j]) != ToLowerAscii(needle[j])) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

bool HasGlobWildcards(std::string_view pattern) noexcept {
  return pattern.find('*') != std::string_view::npos ||
         pattern.find('?') != std::string_view::npos;
}

}  // namespace reclidra::base
