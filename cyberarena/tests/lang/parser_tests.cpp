#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"

using namespace arena;

namespace {

struct Parsed {
  std::unique_ptr<Program> program;
  std::vector<Diagnostic> diags;
};

Parsed do_parse(const std::string& src) {
  Parsed p;
  auto toks = lex(src, p.diags);
  p.program = parse(toks, p.diags);
  return p;
}

Parsed parse_ok(const std::string& src) {
  Parsed p = do_parse(src);
  INFO("unexpected diagnostics for:\n" << src);
  if (!p.diags.empty()) INFO("first: line " << p.diags[0].line << ": " << p.diags[0].message);
  REQUIRE(p.diags.empty());
  return p;
}

std::string read_data(const std::string& name) {
  std::ifstream in(std::string(ARENA_TEST_DATA_DIR) + "/" + name, std::ios::binary);
  REQUIRE(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// First top-level item of a single-item program, as T*.
template <typename T>
const T* only_item(const Program& p) {
  REQUIRE(p.items.size() == 1);
  const T* it = as<T>(p.items[0].get());
  REQUIRE(it != nullptr);
  return it;
}

} // namespace

TEST_CASE("assignment binds a name to an expression", "[parser]") {
  auto p = parse_ok("main:\n  x = 1 + 2\nend\n");
  auto* m = only_item<MainBlock>(*p.program);
  REQUIRE(m->body.size() == 1);
  auto* a = as<Assign>(m->body[0].get());
  REQUIRE(a != nullptr);
  REQUIRE(a->name == "x");
  auto* b = as<Binary>(a->value.get());
  REQUIRE(b != nullptr);
  REQUIRE(b->op == BinOp::Add);
}

TEST_CASE("if / elif / else parses into branches plus an else body", "[parser]") {
  auto p = parse_ok(
      "main:\n"
      "  if a:\n"
      "    x = 1\n"
      "  elif b:\n"
      "    x = 2\n"
      "  else:\n"
      "    x = 3\n"
      "  end\n"
      "end\n");
  auto* m = only_item<MainBlock>(*p.program);
  auto* f = as<If>(m->body[0].get());
  REQUIRE(f != nullptr);
  REQUIRE(f->branches.size() == 2);        // if + elif
  REQUIRE(f->else_body.has_value());
  REQUIRE(f->branches[0].body.size() == 1);
  REQUIRE(f->else_body->size() == 1);
}

TEST_CASE("nested if requires its own end", "[parser]") {
  auto p = parse_ok(
      "main:\n"
      "  if a:\n"
      "    if b:\n"
      "      x = 1\n"
      "    end\n"
      "  end\n"
      "end\n");
  auto* m = only_item<MainBlock>(*p.program);
  auto* outer = as<If>(m->body[0].get());
  REQUIRE(outer != nullptr);
  REQUIRE(outer->branches[0].body.size() == 1);
  REQUIRE(as<If>(outer->branches[0].body[0].get()) != nullptr);
}

TEST_CASE("for-in and while parse with a body", "[parser]") {
  auto p = parse_ok(
      "main:\n"
      "  for h in hosts:\n"
      "    scan(h)\n"
      "  end\n"
      "  while true:\n"
      "    wait(1)\n"
      "  end\n"
      "end\n");
  auto* m = only_item<MainBlock>(*p.program);
  REQUIRE(m->body.size() == 2);
  auto* fr = as<For>(m->body[0].get());
  REQUIRE(fr != nullptr);
  REQUIRE(fr->var == "h");
  REQUIRE(as<Ident>(fr->iter.get()) != nullptr);
  auto* w = as<While>(m->body[1].get());
  REQUIRE(w != nullptr);
  auto* cond = as<BoolLit>(w->cond.get());
  REQUIRE(cond != nullptr);
  REQUIRE(cond->value == true);
}

TEST_CASE("function definition captures params and return", "[parser]") {
  auto p = parse_ok(
      "func add(a, b):\n"
      "  return a + b\n"
      "end\n");
  auto* f = only_item<FuncDef>(*p.program);
  REQUIRE(f->name == "add");
  REQUIRE(f->params == std::vector<std::string>{"a", "b"});
  REQUIRE(f->body.size() == 1);
  auto* r = as<Return>(f->body[0].get());
  REQUIRE(r != nullptr);
  REQUIRE(as<Binary>(r->value.get()) != nullptr);
}

TEST_CASE("calls and member access chain as postfix", "[parser]") {
  auto p = parse_ok("main:\n  if login(db, \"mysql\", creds).success:\n    x = 1\n  end\nend\n");
  auto* m = only_item<MainBlock>(*p.program);
  auto* f = as<If>(m->body[0].get());
  REQUIRE(f != nullptr);
  auto* mem = as<Member>(f->branches[0].cond.get());
  REQUIRE(mem != nullptr);
  REQUIRE(mem->name == "success");
  auto* call = as<Call>(mem->object.get());
  REQUIRE(call != nullptr);
  REQUIRE(call->args.size() == 3);
  REQUIRE(as<Ident>(call->callee.get())->name == "login");
}

TEST_CASE("setup and event blocks parse", "[parser]") {
  auto p = parse_ok(
      "setup:\n"
      "  deny(a, b, c)\n"
      "end\n"
      "on alert(e):\n"
      "  block(e.source)\n"
      "end\n");
  REQUIRE(p.program->items.size() == 2);
  REQUIRE(as<SetupBlock>(p.program->items[0].get()) != nullptr);
  auto* ev = as<EventBlock>(p.program->items[1].get());
  REQUIRE(ev != nullptr);
  REQUIRE(ev->event == "alert");
  REQUIRE(ev->param == "e");
}

TEST_CASE("expression precedence: postfix > unary > + - > compare > and > or",
          "[parser]") {
  // not a.b == c + d and e or f
  //  => (((not (a.b)) == (c + d)) and e) or f
  auto p = parse_ok("main:\n  x = not a.b == c + d and e or f\nend\n");
  auto* m = only_item<MainBlock>(*p.program);
  auto* root = as<Binary>(as<Assign>(m->body[0].get())->value.get());
  REQUIRE(root != nullptr);
  REQUIRE(root->op == BinOp::Or);
  REQUIRE(as<Ident>(root->rhs.get())->name == "f");
  auto* andn = as<Binary>(root->lhs.get());
  REQUIRE(andn->op == BinOp::And);
  REQUIRE(as<Ident>(andn->rhs.get())->name == "e");
  auto* eq = as<Binary>(andn->lhs.get());
  REQUIRE(eq->op == BinOp::Eq);
  auto* notn = as<Unary>(eq->lhs.get());
  REQUIRE(notn != nullptr);
  REQUIRE(notn->op == UnOp::Not);
  REQUIRE(as<Member>(notn->operand.get()) != nullptr);
  auto* add = as<Binary>(eq->rhs.get());
  REQUIRE(add->op == BinOp::Add);
}

TEST_CASE("binary operators are left associative", "[parser]") {
  auto p = parse_ok("main:\n  x = a - b - c\nend\n");
  auto* m = only_item<MainBlock>(*p.program);
  auto* root = as<Binary>(as<Assign>(m->body[0].get())->value.get());
  REQUIRE(root->op == BinOp::Sub);
  REQUIRE(as<Ident>(root->rhs.get())->name == "c");     // (a - b) - c
  REQUIRE(as<Binary>(root->lhs.get())->op == BinOp::Sub);
}

TEST_CASE("syntax error recovers and reports more than one problem", "[parser]") {
  // two separate broken statements in one block
  auto p = do_parse(
      "main:\n"
      "  x = \n"          // missing right-hand side
      "  y = 1 +\n"        // trailing operator
      "  z = 2\n"          // this one is fine and should still parse
      "end\n");
  REQUIRE(p.diags.size() >= 2);
  auto* m = as<MainBlock>(p.program->items[0].get());
  REQUIRE(m != nullptr);
  bool saw_z = false;
  for (const auto& s : m->body)
    if (auto* a = as<Assign>(s.get()); a && a->name == "z") saw_z = true;
  REQUIRE(saw_z);
}

TEST_CASE("missing 'end' is reported with a location", "[parser]") {
  auto p = do_parse("main:\n  x = 1\n");
  REQUIRE_FALSE(p.diags.empty());
  bool mentions_end = false;
  for (const auto& d : p.diags)
    if (d.message.find("end") != std::string::npos) mentions_end = true;
  REQUIRE(mentions_end);
}

TEST_CASE("top-level junk is reported and skipped", "[parser]") {
  auto p = do_parse("x = 1\nmain:\n  scan(dmz)\nend\n");
  REQUIRE_FALSE(p.diags.empty());
  REQUIRE(p.diags[0].message.find("top level") != std::string::npos);
  // recovery still finds the real block
  REQUIRE(only_item<MainBlock>(*p.program) != nullptr);
}

TEST_CASE("example programs match their golden AST dumps", "[parser][golden]") {
  {
    auto p = parse_ok(read_data("attacker_example.arena"));
    REQUIRE(dump(*p.program) == read_data("attacker_example.ast.txt"));
  }
  {
    auto p = parse_ok(read_data("defender_example.arena"));
    REQUIRE(dump(*p.program) == read_data("defender_example.ast.txt"));
  }
}
