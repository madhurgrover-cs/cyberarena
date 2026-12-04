#include "core/lang/parser.h"

#include <string>

namespace arena {

namespace {

std::string describe(const Token& t) {
  switch (t.kind) {
    case TokKind::Eof:     return "end of input";
    case TokKind::Newline: return "end of line";
    case TokKind::Int:     return "number '" + t.lexeme + "'";
    case TokKind::String:  return "string";
    case TokKind::Ident:   return "'" + t.lexeme + "'";
    default:               return "'" + t.lexeme + "'";
  }
}

class Parser {
 public:
  Parser(const std::vector<Token>& tokens, std::vector<Diagnostic>& diags)
      : toks_(tokens), diags_(diags) {}

  std::unique_ptr<Program> run() {
    auto prog = std::make_unique<Program>();
    skip_newlines();
    while (!check(TokKind::Eof)) {
      switch (peek().kind) {
        case TokKind::KwFunc:  prog->items.push_back(parse_func()); break;
        case TokKind::KwSetup: prog->items.push_back(parse_setup()); break;
        case TokKind::KwOn:    prog->items.push_back(parse_event()); break;
        case TokKind::KwMain:  prog->items.push_back(parse_main()); break;
        default:
          error("expected 'func', 'setup', 'on' or 'main' at top level, found " +
                describe(peek()));
          sync_top();
          break;
      }
      skip_newlines();
    }
    return prog;
  }

 private:
  const std::vector<Token>& toks_;
  std::vector<Diagnostic>& diags_;
  size_t pos_ = 0;

  const Token& peek() const { return toks_[pos_]; }
  const Token& peek2() const {
    return toks_[pos_ + 1 < toks_.size() ? pos_ + 1 : toks_.size() - 1];
  }
  bool check(TokKind k) const { return peek().kind == k; }
  const Token& advance() {
    if (pos_ + 1 < toks_.size()) return toks_[pos_++];
    return toks_[pos_];
  }
  bool match(TokKind k) {
    if (check(k)) { advance(); return true; }
    return false;
  }
  void skip_newlines() {
    while (check(TokKind::Newline)) advance();
  }

  void error(const std::string& msg) {
    diags_.push_back({peek().line, peek().col, msg, std::nullopt});
  }
  void error_hint(const std::string& msg, const std::string& hint) {
    diags_.push_back({peek().line, peek().col, msg, hint});
  }

  bool expect(TokKind k, const std::string& msg) {
    if (check(k)) { advance(); return true; }
    error(msg + ", found " + describe(peek()));
    return false;
  }

  // Recover to the next plausible statement boundary.
  void synchronize() {
    while (!check(TokKind::Eof) && !check(TokKind::Newline) &&
           !check(TokKind::KwEnd) && !check(TokKind::KwElif) &&
           !check(TokKind::KwElse)) {
      advance();
    }
  }
  // Recover to the next top-level item.
  void sync_top() {
    while (!check(TokKind::Eof) && !check(TokKind::KwFunc) &&
           !check(TokKind::KwSetup) && !check(TokKind::KwOn) &&
           !check(TokKind::KwMain)) {
      advance();
    }
  }

  bool at_block_end() const {
    return check(TokKind::KwEnd) || check(TokKind::KwElif) ||
           check(TokKind::KwElse) || check(TokKind::Eof);
  }

  // ---- top-level items -------------------------------------------------

  ItemPtr parse_func() {
    const Token kw = advance(); // func
    auto f = std::make_unique<FuncDef>();
    f->line = kw.line;
    f->col = kw.col;
    if (check(TokKind::Ident)) f->name = advance().lexeme;
    else error("expected a function name after 'func'");
    expect(TokKind::LParen, "expected '(' after function name");
    if (!check(TokKind::RParen)) {
      do {
        if (check(TokKind::Ident)) {
          f->params.push_back(advance().lexeme);
        } else {
          error("expected a parameter name");
          break;
        }
      } while (match(TokKind::Comma));
    }
    expect(TokKind::RParen, "expected ')' after parameter list");
    expect(TokKind::Colon, "expected ':' to open the function body");
    skip_newlines();
    f->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close 'func'");
    return f;
  }

  ItemPtr parse_setup() {
    const Token kw = advance(); // setup
    auto s = std::make_unique<SetupBlock>();
    s->line = kw.line;
    s->col = kw.col;
    expect(TokKind::Colon, "expected ':' after 'setup'");
    skip_newlines();
    s->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close 'setup'");
    return s;
  }

  ItemPtr parse_event() {
    const Token kw = advance(); // on
    auto e = std::make_unique<EventBlock>();
    e->line = kw.line;
    e->col = kw.col;
    if (check(TokKind::Ident)) e->event = advance().lexeme;
    else error("expected an event name after 'on'");
    expect(TokKind::LParen, "expected '(' after the event name");
    if (check(TokKind::Ident)) e->param = advance().lexeme;
    else error("expected an event parameter name");
    expect(TokKind::RParen, "expected ')' after the event parameter");
    expect(TokKind::Colon, "expected ':' to open the event body");
    skip_newlines();
    e->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close the 'on' block");
    return e;
  }

  ItemPtr parse_main() {
    const Token kw = advance(); // main
    auto m = std::make_unique<MainBlock>();
    m->line = kw.line;
    m->col = kw.col;
    expect(TokKind::Colon, "expected ':' after 'main'");
    skip_newlines();
    m->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close 'main'");
    return m;
  }

  // ---- statements / blocks ------------------------------------------

  Block parse_block() {
    Block b;
    skip_newlines();
    while (!at_block_end()) {
      const size_t before = pos_;
      StmtPtr s = parse_statement();
      if (s) b.push_back(std::move(s));
      if (!at_block_end() && !check(TokKind::Newline)) {
        error("unexpected " + describe(peek()) + " after statement");
        synchronize();
      }
      if (pos_ == before) advance(); // guarantee progress
      skip_newlines();
    }
    return b;
  }

  StmtPtr parse_statement() {
    switch (peek().kind) {
      case TokKind::KwIf:     return parse_if();
      case TokKind::KwFor:    return parse_for();
      case TokKind::KwWhile:  return parse_while();
      case TokKind::KwReturn: return parse_return();
      case TokKind::KwFunc:
        error("nested function definitions are not supported");
        synchronize();
        return nullptr;
      case TokKind::Ident:
        if (peek2().kind == TokKind::Eq) return parse_assign();
        return parse_expr_stmt();
      default:
        return parse_expr_stmt();
    }
  }

  StmtPtr parse_assign() {
    const Token name = advance(); // Ident
    advance();                    // '='
    auto a = std::make_unique<Assign>();
    a->line = name.line;
    a->col = name.col;
    a->name = name.lexeme;
    a->value = parse_expr(0);
    return a;
  }

  StmtPtr parse_return() {
    const Token kw = advance();
    auto r = std::make_unique<Return>();
    r->line = kw.line;
    r->col = kw.col;
    if (!check(TokKind::Newline) && !at_block_end()) {
      r->value = parse_expr(0);
    }
    return r;
  }

  StmtPtr parse_expr_stmt() {
    const Token t = peek();
    auto es = std::make_unique<ExprStmt>();
    es->line = t.line;
    es->col = t.col;
    es->expr = parse_expr(0);
    return es;
  }

  StmtPtr parse_if() {
    const Token kw = advance(); // if
    auto f = std::make_unique<If>();
    f->line = kw.line;
    f->col = kw.col;

    If::Branch first;
    first.cond = parse_expr(0);
    expect(TokKind::Colon, "expected ':' after the if condition");
    skip_newlines();
    first.body = parse_block();
    f->branches.push_back(std::move(first));

    while (check(TokKind::KwElif)) {
      advance();
      If::Branch br;
      br.cond = parse_expr(0);
      expect(TokKind::Colon, "expected ':' after the elif condition");
      skip_newlines();
      br.body = parse_block();
      f->branches.push_back(std::move(br));
    }
    if (check(TokKind::KwElse)) {
      advance();
      expect(TokKind::Colon, "expected ':' after 'else'");
      skip_newlines();
      f->else_body = parse_block();
    }
    expect(TokKind::KwEnd, "expected 'end' to close 'if'");
    return f;
  }

  StmtPtr parse_for() {
    const Token kw = advance(); // for
    auto fr = std::make_unique<For>();
    fr->line = kw.line;
    fr->col = kw.col;
    if (check(TokKind::Ident)) fr->var = advance().lexeme;
    else error("expected a loop variable after 'for'");
    expect(TokKind::KwIn, "expected 'in' after the loop variable");
    fr->iter = parse_expr(0);
    expect(TokKind::Colon, "expected ':' to open the for body");
    skip_newlines();
    fr->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close 'for'");
    return fr;
  }

  StmtPtr parse_while() {
    const Token kw = advance(); // while
    auto w = std::make_unique<While>();
    w->line = kw.line;
    w->col = kw.col;
    w->cond = parse_expr(0);
    expect(TokKind::Colon, "expected ':' to open the while body");
    skip_newlines();
    w->body = parse_block();
    expect(TokKind::KwEnd, "expected 'end' to close 'while'");
    return w;
  }

  // ---- expressions (Pratt / precedence climbing) ------------------

  static int left_bp(TokKind k) {
    switch (k) {
      case TokKind::KwOr:   return 1;
      case TokKind::KwAnd:  return 2;
      case TokKind::EqEq:
      case TokKind::BangEq:
      case TokKind::Lt:
      case TokKind::Gt:
      case TokKind::LtEq:
      case TokKind::GtEq:   return 3;
      case TokKind::Plus:
      case TokKind::Minus:  return 4;
      default:             return 0;
    }
  }

  static BinOp bin_of(TokKind k) {
    switch (k) {
      case TokKind::KwOr:  return BinOp::Or;
      case TokKind::KwAnd: return BinOp::And;
      case TokKind::EqEq:  return BinOp::Eq;
      case TokKind::BangEq:return BinOp::Ne;
      case TokKind::Lt:    return BinOp::Lt;
      case TokKind::Gt:    return BinOp::Gt;
      case TokKind::LtEq:  return BinOp::Le;
      case TokKind::GtEq:  return BinOp::Ge;
      case TokKind::Plus:  return BinOp::Add;
      case TokKind::Minus: return BinOp::Sub;
      default:            return BinOp::Add;
    }
  }

  ExprPtr parse_expr(int min_bp) {
    ExprPtr lhs = parse_unary();
    while (true) {
      const int bp = left_bp(peek().kind);
      if (bp == 0 || bp < min_bp) break;
      const Token op = advance();
      ExprPtr rhs = parse_expr(bp + 1); // left associative
      auto b = std::make_unique<Binary>();
      b->line = op.line;
      b->col = op.col;
      b->op = bin_of(op.kind);
      b->lhs = std::move(lhs);
      b->rhs = std::move(rhs);
      lhs = std::move(b);
    }
    return lhs;
  }

  ExprPtr parse_unary() {
    if (check(TokKind::KwNot) || check(TokKind::Minus)) {
      const Token op = advance();
      auto u = std::make_unique<Unary>();
      u->line = op.line;
      u->col = op.col;
      u->op = (op.kind == TokKind::KwNot) ? UnOp::Not : UnOp::Neg;
      u->operand = parse_unary();
      return u;
    }
    return parse_postfix();
  }

  ExprPtr parse_postfix() {
    ExprPtr e = parse_primary();
    while (true) {
      if (check(TokKind::LParen)) {
        const Token lp = advance();
        auto c = std::make_unique<Call>();
        c->line = e ? e->line : lp.line;
        c->col = e ? e->col : lp.col;
        c->callee = std::move(e);
        if (!check(TokKind::RParen)) {
          do {
            c->args.push_back(parse_expr(0));
          } while (match(TokKind::Comma));
        }
        expect(TokKind::RParen, "expected ')' to close the call");
        e = std::move(c);
      } else if (check(TokKind::Dot)) {
        advance();
        auto m = std::make_unique<Member>();
        m->object = std::move(e);
        if (check(TokKind::Ident)) {
          const Token n = advance();
          m->line = n.line;
          m->col = n.col;
          m->name = n.lexeme;
        } else {
          m->line = peek().line;
          m->col = peek().col;
          error("expected a member name after '.'");
        }
        e = std::move(m);
      } else {
        break;
      }
    }
    return e;
  }

  ExprPtr parse_primary() {
    const Token t = peek();
    switch (t.kind) {
      case TokKind::Int: {
        advance();
        auto n = std::make_unique<IntLit>();
        n->line = t.line;
        n->col = t.col;
        n->value = t.int_value;
        return n;
      }
      case TokKind::String: {
        advance();
        auto n = std::make_unique<StrLit>();
        n->line = t.line;
        n->col = t.col;
        n->value = t.str_value;
        return n;
      }
      case TokKind::KwTrue:
      case TokKind::KwFalse: {
        advance();
        auto n = std::make_unique<BoolLit>();
        n->line = t.line;
        n->col = t.col;
        n->value = (t.kind == TokKind::KwTrue);
        return n;
      }
      case TokKind::Ident: {
        advance();
        auto n = std::make_unique<Ident>();
        n->line = t.line;
        n->col = t.col;
        n->name = t.lexeme;
        return n;
      }
      case TokKind::LParen: {
        advance();
        ExprPtr e = parse_expr(0);
        expect(TokKind::RParen, "expected ')'");
        return e;
      }
      default: {
        error("expected an expression, found " + describe(t));
        auto n = std::make_unique<Ident>();
        n->line = t.line;
        n->col = t.col;
        n->name = "<error>";
        return n;
      }
    }
  }
};

} // namespace

std::unique_ptr<Program> parse(const std::vector<Token>& tokens,
                               std::vector<Diagnostic>& diags) {
  Parser p(tokens, diags);
  return p.run();
}

} // namespace arena
