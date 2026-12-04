#pragma once

#include <string>
#include <vector>

#include "core/lang/diagnostic.h"
#include "core/lang/token.h"

namespace arena {

// Hand-written lexer. Turns a source string into a token stream, always ending
// with a single Eof token. Lexical problems (e.g. an unterminated string) are
// appended to `diags` rather than thrown, and lexing continues.
std::vector<Token> lex(const std::string& src, std::vector<Diagnostic>& diags);

} // namespace arena
