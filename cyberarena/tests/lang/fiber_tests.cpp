// Phase 4a: proves Interpreter::Fiber - the externally-driven stepping API
// core/match/engine.cpp builds its tick scheduler on - is sound in isolation,
// the same way coro_tests.cpp proved Task<T> before interpreter.cpp built the
// tree-walker on top of it. No scheduler here, just one Fiber (or a few) at a
// time, driven directly by hand.

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/checker.h"
#include "core/lang/interpreter.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "tools/stub_host.h"

using namespace arena;

namespace {

struct Compiled {
  std::unique_ptr<Program> program;
  std::vector<Diagnostic> diags;
};

Compiled compile(const std::string& src, Role role) {
  Compiled c;
  auto toks = lex(src, c.diags);
  c.program = parse(toks, c.diags);
  auto checked = check(*c.program, role, default_symbols());
  c.diags.insert(c.diags.end(), checked.begin(), checked.end());
  return c;
}

} // namespace

TEST_CASE("a fresh Fiber is Running and does nothing until advance()", "[interp][fiber]") {
  auto c = compile("main:\n  log(\"hi\")\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  Interpreter::Fiber f = interp.make_main_fiber();
  REQUIRE(f.status() == FiberStatus::Running);
}

TEST_CASE("advance() runs up to the first action call, then reports AwaitingAction",
          "[interp][fiber]") {
  auto c = compile("main:\n  a = 1 + 1\n  r = probe(0, \"http\")\n  log(a)\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  Interpreter::Fiber f = interp.make_main_fiber();
  f.advance();
  REQUIRE(f.status() == FiberStatus::AwaitingAction);
  REQUIRE(f.pending_call().name == "probe");
}

TEST_CASE("deliver() hands back a value the program can use, and execution continues",
          "[interp][fiber]") {
  auto c = compile("main:\n  r = probe(0, \"http\")\n  log(r)\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  Interpreter::Fiber f = interp.make_main_fiber();
  f.advance();
  REQUIRE(f.status() == FiberStatus::AwaitingAction);
  f.deliver(Value::integer(42));
  REQUIRE(f.status() == FiberStatus::AwaitingAction); // the very next statement is another action: log
  REQUIRE(f.pending_call().name == "log");
  REQUIRE(f.pending_call().args[0] == Value::integer(42)); // proves the delivered value reached `r`
}

TEST_CASE("a Fiber reaches Finished with no diagnostics for a clean program", "[interp][fiber]") {
  auto c = compile("main:\n  r = probe(0, \"http\")\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  Interpreter::Fiber f = interp.make_main_fiber();
  f.advance();
  REQUIRE(f.status() == FiberStatus::AwaitingAction);
  f.deliver(Value::nil());
  REQUIRE(f.status() == FiberStatus::Finished);
  REQUIRE(f.diagnostics().empty());
}

TEST_CASE("a Fiber surfaces a runtime error as a diagnostic on Finished, same as run_main()",
          "[interp][fiber]") {
  auto c = compile("main:\n  x = 1 + \"a\"\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty()); // checker doesn't catch this - it's a runtime type error
  StubActionHost host;
  Interpreter interp(*c.program, host);
  Interpreter::Fiber f = interp.make_main_fiber();
  f.advance();
  REQUIRE(f.status() == FiberStatus::Finished);
  REQUIRE_FALSE(f.diagnostics().empty());
}

TEST_CASE("a Fiber for a block the program doesn't define is immediately Finished, no actions",
          "[interp][fiber]") {
  auto c = compile("main:\n  log(\"hi\")\nend\n", Role::Attacker); // no setup:, no `on alert`
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);

  Interpreter::Fiber setup_fiber = interp.make_setup_fiber();
  setup_fiber.advance();
  REQUIRE(setup_fiber.status() == FiberStatus::Finished);
  REQUIRE(setup_fiber.diagnostics().empty());

  Interpreter::Fiber event_fiber = interp.make_event_fiber("alert", Value::nil());
  event_fiber.advance();
  REQUIRE(event_fiber.status() == FiberStatus::Finished);
  REQUIRE(interp.actions().empty()); // neither no-op fiber ever called an action
}

TEST_CASE("independent Fibers over the same Interpreter interleave freely", "[interp][fiber]") {
  // Two separate `on` handlers "running" concurrently, driven by hand in an
  // interleaved order - exactly what core/match/engine.cpp does with many
  // fibers per tick, just without a scheduler around it here.
  auto c = compile(
      "on alert(e):\n"
      "  r = investigate(e)\n"
      "  log(r)\n"
      "end\n"
      "main:\n"
      "end\n",
      Role::Defender);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);

  Interpreter::Fiber a = interp.make_event_fiber("alert", Value::nil());
  Interpreter::Fiber b = interp.make_event_fiber("alert", Value::nil());

  a.advance();
  REQUIRE(a.status() == FiberStatus::AwaitingAction);
  REQUIRE(a.pending_call().name == "investigate");
  b.advance(); // b hasn't been touched by a's progress at all
  REQUIRE(b.status() == FiberStatus::AwaitingAction);
  REQUIRE(b.pending_call().name == "investigate");

  b.deliver(Value::nil()); // finish b first, out of order
  REQUIRE(b.status() == FiberStatus::AwaitingAction);
  REQUIRE(b.pending_call().name == "log");
  b.deliver(Value::nil());
  REQUIRE(b.status() == FiberStatus::Finished);

  REQUIRE(a.status() == FiberStatus::AwaitingAction); // untouched by b's progress
  a.deliver(Value::nil());
  REQUIRE(a.status() == FiberStatus::AwaitingAction);
  a.deliver(Value::nil());
  REQUIRE(a.status() == FiberStatus::Finished);

  REQUIRE(interp.actions().size() == 4); // both handlers' calls, in the order they actually ran
}
