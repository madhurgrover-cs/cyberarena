#include "core/lang/lexer.h"

#include <cctype>
#include <unordered_map>

namespace arena {

const char* to_string(TokKind kind) {
  switch (kind) {
    case TokKind::Ident:   return "Ident";
    case TokKind::Int:     return "Int";
    case TokKind::String:  return "String";
    case TokKind::KwIf:    return "KwIf";
    case TokKind::KwElif:  return "KwElif";
    case TokKind::KwElse:  return "KwElse";
    case TokKind::KwFor:   return "KwFor";
    case TokKind::KwWhile: return "KwWhile";
    case TokKind::KwFunc:  return "KwFunc";
    case TokKind::KwReturn:return "KwReturn";
    case TokKind::KwOn:    return "KwOn";
    case TokKind::KwSetup: return "KwSetup";
    case TokKind::KwMain:  return "KwMain";
    case TokKind::KwAnd:   return "KwAnd";
    case TokKind::KwOr:    return "KwOr";
    case TokKind::KwNot:   return "KwNot";
    case TokKind::KwTrue:  return "KwTrue";
    case TokKind::KwFalse: return "KwFalse";
    case TokKind::KwIn:    return "KwIn";
    case TokKind::KwEnd:   return "KwEnd";
    case TokKind::Colon:   return "Colon";
    case TokKind::LParen:  return "LParen";
    case TokKind::RParen:  return "RParen";
    case TokKind::Comma:   return "Comma";
    case TokKind::Dot:     return "Dot";
    case TokKind::EqEq:    return "EqEq";
    case TokKind::BangEq:  return "BangEq";
    case TokKind::Lt:      return "Lt";
    case TokKind::Gt:      return "Gt";
    case TokKind::LtEq:    return "LtEq";
    case TokKind::GtEq:    return "GtEq";
    case TokKind::Eq:      return "Eq";
    case TokKind::Plus:    return "Plus";
    case TokKind::Minus:   return "Minus";
    case TokKind::Newline: return "Newline";
    case TokKind::Eof:     return "Eof";
  }
  return "?";
}

namespace {

const std::unordered_map<std::string, TokKind>& keywords() {
  static const std::unordered_map<std::string, TokKind> kw = {
    {"if", TokKind::KwIf},       {"elif", TokKind::KwElif},
    {"else", TokKind::KwElse},   {"for", TokKind::KwFor},
    {"while", TokKind::KwWhile}, {"func", TokKind::KwFunc},
    {"return", TokKind::KwReturn}, {"on", TokKind::KwOn},
    {"setup", TokKind::KwSetup}, {"main", TokKind::KwMain},
    {"and", TokKind::KwAnd},     {"or", TokKind::KwOr},
    {"not", TokKind::KwNot},     {"true", TokKind::KwTrue},
    {"false", TokKind::KwFalse}, {"in", TokKind::KwIn},
    {"end", TokKind::KwEnd},
  };
  return kw;
}

bool is_ident_start(char c) {
  return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}
bool is_ident_part(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

class Lexer {
 public:
  Lexer(const std::string& src, std::vector<Diagnostic>& diags)
      : src_(src), diags_(diags) {}

  std::vector<Token> run() {
    std::vector<Token> out;
    while (true) {
      skip_run();
      if (at_end()) break;

      char c = peek();
      int tl = line_, tc = col_;

      if (c == '\n') {
        advance();
        out.push_back(make(TokKind::Newline, "\\n", tl, tc));
        continue;
      }
      if (std::isdigit(static_cast<unsigned char>(c))) {
        out.push_back(lex_number(tl, tc));
        continue;
      }
      if (is_ident_start(c)) {
        out.push_back(lex_ident(tl, tc));
        continue;
      }
      if (c == '"') {
        out.push_back(lex_string(tl, tc));
        continue;
      }
      Token sym;
      if (lex_symbol(tl, tc, sym)) {
        out.push_back(sym);
        continue;
      }
      // Unknown character: report and skip it.
      diags_.push_back({tl, tc,
          std::string("unexpected character '") + c + "'", std::nullopt});
      advance();
    }
    out.push_back(make(TokKind::Eof, "", line_, col_));
    return out;
  }

 private:
  const std::string& src_;
  std::vector<Diagnostic>& diags_;
  size_t i_ = 0;
  int line_ = 1;
  int col_ = 1;

  bool at_end() const { return i_ >= src_.size(); }
  char peek() const { return at_end() ? '\0' : src_[i_]; }
  char peek2() const { return (i_ + 1 >= src_.size()) ? '\0' : src_[i_ + 1]; }

  char advance() {
    char c = src_[i_++];
    if (c == '\n') { line_++; col_ = 1; }
    else { col_++; }
    return c;
  }

  // Skip spaces, tabs, carriage returns and '#' line comments. Newlines are
  // significant and are NOT skipped here.
  void skip_run() {
    while (!at_end()) {
      char c = peek();
      if (c == ' ' || c == '\t' || c == '\r') {
        advance();
      } else if (c == '#') {
        while (!at_end() && peek() != '\n') advance();
      } else {
        break;
      }
    }
  }

  Token make(TokKind k, std::string lex, int l, int c) {
    Token t;
    t.kind = k;
    t.lexeme = std::move(lex);
    t.line = l;
    t.col = c;
    return t;
  }

  Token lex_number(int l, int c) {
    std::string s;
    while (!at_end() && std::isdigit(static_cast<unsigned char>(peek()))) {
      s += advance();
    }
    Token t = make(TokKind::Int, s, l, c);
    t.int_value = std::stoll(s);
    return t;
  }

  Token lex_ident(int l, int c) {
    std::string s;
    while (!at_end() && is_ident_part(peek())) s += advance();
    auto it = keywords().find(s);
    TokKind k = (it == keywords().end()) ? TokKind::Ident : it->second;
    return make(k, s, l, c);
  }

  Token lex_string(int l, int c) {
    advance(); // opening quote
    std::string raw = "\"";
    std::string val;
    bool closed = false;
    while (!at_end()) {
      char c2 = peek();
      if (c2 == '\n') break; // unterminated: stop at end of line
      advance();
      raw += c2;
      if (c2 == '"') { closed = true; break; }
      if (c2 == '\\' && !at_end() && peek() != '\n') {
        char e = advance();
        raw += e;
        switch (e) {
          case 'n': val += '\n'; break;
          case 't': val += '\t'; break;
          case '"': val += '"'; break;
          case '\\': val += '\\'; break;
          default: val += e; break;
        }
      } else {
        val += c2;
      }
    }
    if (!closed) {
      diags_.push_back({l, c, "unterminated string literal", std::nullopt});
    }
    Token t = make(TokKind::String, raw, l, c);
    t.str_value = val;
    return t;
  }

  bool lex_symbol(int l, int c, Token& out) {
    char c1 = peek();
    switch (c1) {
      case ':': advance(); out = make(TokKind::Colon, ":", l, c); return true;
      case '(': advance(); out = make(TokKind::LParen, "(", l, c); return true;
      case ')': advance(); out = make(TokKind::RParen, ")", l, c); return true;
      case ',': advance(); out = make(TokKind::Comma, ",", l, c); return true;
      case '.': advance(); out = make(TokKind::Dot, ".", l, c); return true;
      case '+': advance(); out = make(TokKind::Plus, "+", l, c); return true;
      case '-': advance(); out = make(TokKind::Minus, "-", l, c); return true;
      case '=':
        advance();
        if (peek() == '=') { advance(); out = make(TokKind::EqEq, "==", l, c); }
        else { out = make(TokKind::Eq, "=", l, c); }
        return true;
      case '!':
        if (peek2() == '=') {
          advance(); advance();
          out = make(TokKind::BangEq, "!=", l, c);
          return true;
        }
        return false; // lone '!' is not a token
      case '<':
        advance();
        if (peek() == '=') { advance(); out = make(TokKind::LtEq, "<=", l, c); }
        else { out = make(TokKind::Lt, "<", l, c); }
        return true;
      case '>':
        advance();
        if (peek() == '=') { advance(); out = make(TokKind::GtEq, ">=", l, c); }
        else { out = make(TokKind::Gt, ">", l, c); }
        return true;
      default:
        return false;
    }
  }
};

} // namespace

std::vector<Token> lex(const std::string& src, std::vector<Diagnostic>& diags) {
  Lexer lx(src, diags);
  return lx.run();
}

} // namespace arena
