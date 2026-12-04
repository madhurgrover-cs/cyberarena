#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "core/lang/lexer.h"

using namespace arena;

namespace {
std::vector<Token> lex_ok(const std::string& src) {
  std::vector<Diagnostic> diags;
  auto toks = lex(src, diags);
  INFO("unexpected lexer diagnostics for: " << src);
  REQUIRE(diags.empty());
  return toks;
}
} // namespace

TEST_CASE("token stream always ends with Eof", "[lexer]") {
  auto toks = lex_ok("");
  REQUIRE(toks.size() == 1);
  REQUIRE(toks[0].kind == TokKind::Eof);
}

TEST_CASE("keywords are distinguished from identifiers", "[lexer]") {
  auto toks = lex_ok("if elif else for while func return on setup main "
                     "and or not true false in end done");
  std::vector<TokKind> kinds;
  for (const auto& t : toks) kinds.push_back(t.kind);
  REQUIRE(kinds == std::vector<TokKind>{
      TokKind::KwIf, TokKind::KwElif, TokKind::KwElse, TokKind::KwFor,
      TokKind::KwWhile, TokKind::KwFunc, TokKind::KwReturn, TokKind::KwOn,
      TokKind::KwSetup, TokKind::KwMain, TokKind::KwAnd, TokKind::KwOr,
      TokKind::KwNot, TokKind::KwTrue, TokKind::KwFalse, TokKind::KwIn,
      TokKind::KwEnd,
      TokKind::Ident, // "done" is not a keyword
      TokKind::Eof});
  REQUIRE(toks[17].lexeme == "done");
}

TEST_CASE("operators: single vs multi character", "[lexer]") {
  auto toks = lex_ok("= == != < <= > >= + - : ( ) , .");
  std::vector<TokKind> kinds;
  for (const auto& t : toks) {
    if (t.kind == TokKind::Eof) break;
    kinds.push_back(t.kind);
  }
  REQUIRE(kinds == std::vector<TokKind>{
      TokKind::Eq, TokKind::EqEq, TokKind::BangEq, TokKind::Lt, TokKind::LtEq,
      TokKind::Gt, TokKind::GtEq, TokKind::Plus, TokKind::Minus, TokKind::Colon,
      TokKind::LParen, TokKind::RParen, TokKind::Comma, TokKind::Dot});
}

TEST_CASE("integer literals carry their value", "[lexer]") {
  auto toks = lex_ok("0 7 80 12345");
  REQUIRE(toks[0].kind == TokKind::Int);
  REQUIRE(toks[0].int_value == 0);
  REQUIRE(toks[1].int_value == 7);
  REQUIRE(toks[2].int_value == 80);
  REQUIRE(toks[3].int_value == 12345);
}

TEST_CASE("string literals are decoded, with escapes", "[lexer]") {
  auto toks = lex_ok(R"("http" "a\"b" "tab\tend" "line\nline")");
  REQUIRE(toks[0].kind == TokKind::String);
  REQUIRE(toks[0].str_value == "http");
  REQUIRE(toks[1].str_value == "a\"b");
  REQUIRE(toks[2].str_value == "tab\tend");
  REQUIRE(toks[3].str_value == "line\nline");
}

TEST_CASE("line comments are skipped, newlines are significant", "[lexer]") {
  auto toks = lex_ok("main:  # open the block\n  scan(dmz) # go\nend\n");
  // main : NL scan ( dmz ) NL end NL Eof
  std::vector<TokKind> kinds;
  for (const auto& t : toks) kinds.push_back(t.kind);
  REQUIRE(kinds == std::vector<TokKind>{
      TokKind::KwMain, TokKind::Colon, TokKind::Newline,
      TokKind::Ident, TokKind::LParen, TokKind::Ident, TokKind::RParen,
      TokKind::Newline, TokKind::KwEnd, TokKind::Newline, TokKind::Eof});
}

TEST_CASE("every token records 1-based line and column", "[lexer]") {
  auto toks = lex_ok("main:\n  hosts = scan(dmz)\n");
  REQUIRE(toks[0].kind == TokKind::KwMain);
  REQUIRE(toks[0].line == 1);
  REQUIRE(toks[0].col == 1);
  REQUIRE(toks[1].kind == TokKind::Colon);
  REQUIRE(toks[1].col == 5);
  // second line
  REQUIRE(toks[3].kind == TokKind::Ident);
  REQUIRE(toks[3].lexeme == "hosts");
  REQUIRE(toks[3].line == 2);
  REQUIRE(toks[3].col == 3);
  REQUIRE(toks[4].kind == TokKind::Eq);
  REQUIRE(toks[4].col == 9);
  REQUIRE(toks[5].lexeme == "scan");
  REQUIRE(toks[5].col == 11);
}

TEST_CASE("unterminated string reports a diagnostic and keeps lexing", "[lexer]") {
  std::vector<Diagnostic> diags;
  auto toks = lex("x = \"oops\n y = 1\n", diags);
  REQUIRE(diags.size() == 1);
  REQUIRE(diags[0].line == 1);
  REQUIRE(diags[0].col == 5);
  REQUIRE(diags[0].message.find("unterminated string") != std::string::npos);
  // lexing continued onto the next line
  bool saw_y = false;
  for (const auto& t : toks)
    if (t.kind == TokKind::Ident && t.lexeme == "y") saw_y = true;
  REQUIRE(saw_y);
  REQUIRE(toks.back().kind == TokKind::Eof);
}

TEST_CASE("unexpected character is reported, not thrown", "[lexer]") {
  std::vector<Diagnostic> diags;
  auto toks = lex("a ? b", diags);
  REQUIRE(diags.size() == 1);
  REQUIRE(diags[0].message.find("unexpected character") != std::string::npos);
  REQUIRE(diags[0].col == 3);
  REQUIRE(toks.back().kind == TokKind::Eof);
}
