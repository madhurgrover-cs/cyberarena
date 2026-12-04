#pragma once

#include <memory>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/diagnostic.h"
#include "core/lang/token.h"

namespace arena {

// Recursive-descent parser for statements and blocks, Pratt/precedence-climbing
// for expressions. On a syntax error it records a Diagnostic, skips to the next
// statement or `end`, and keeps going so multiple errors surface at once.
// Always returns a Program (possibly partial after recovery).
std::unique_ptr<Program> parse(const std::vector<Token>& tokens,
                               std::vector<Diagnostic>& diags);

} // namespace arena
