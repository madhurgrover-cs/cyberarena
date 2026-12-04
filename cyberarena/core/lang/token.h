#pragma once

#include <string>

namespace arena {

enum class TokKind {
  // names and literals
  Ident,
  Int,
  String,

  // keywords
  KwIf,
  KwElif,
  KwElse,
  KwFor,
  KwWhile,
  KwFunc,
  KwReturn,
  KwOn,
  KwSetup,
  KwMain,
  KwAnd,
  KwOr,
  KwNot,
  KwTrue,
  KwFalse,
  KwIn,
  KwEnd,

  // symbols
  Colon,   // :
  LParen,  // (
  RParen,  // )
  Comma,   // ,
  Dot,     // .
  EqEq,    // ==
  BangEq,  // !=
  Lt,      // <
  Gt,      // >
  LtEq,    // <=
  GtEq,    // >=
  Eq,      // =
  Plus,    // +
  Minus,   // -

  // structural
  Newline,
  Eof,
};

const char* to_string(TokKind kind);

// Every token records its 1-based line and column. This is required for good
// error messages downstream; do not construct tokens without it.
struct Token {
  TokKind kind = TokKind::Eof;
  std::string lexeme;   // exact source spelling
  long long int_value = 0;   // valid when kind == Int
  std::string str_value;     // decoded contents when kind == String
  int line = 0;
  int col = 0;
};

} // namespace arena
