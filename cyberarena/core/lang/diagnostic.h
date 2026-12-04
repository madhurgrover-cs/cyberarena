#pragma once

#include <optional>
#include <string>

namespace arena {

// A single problem found while turning source text into a checked AST.
// Every diagnostic points at a 1-based line and column so tools can underline
// the offending token. `hint` carries an optional "did you mean ..." style
// suggestion; the human-readable sentence in `message` is self-contained.
struct Diagnostic {
  int line = 0;
  int col = 0;
  std::string message;
  std::optional<std::string> hint;
};

} // namespace arena
