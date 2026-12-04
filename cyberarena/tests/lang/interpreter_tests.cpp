#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <memory>
#include <sstream>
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

std::string read_data(const std::string& name) {
  std::ifstream in(std::string(ARENA_TEST_DATA_DIR) + "/" + name, std::ios::binary);
  REQUIRE(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::vector<std::string> call_names(const StubActionHost& host) {
  std::vector<std::string> names;
  for (const auto& call : host.calls()) names.push_back(call.name);
  return names;
}

} // namespace

// ---- pure logic, no actions ------------------------------------------

TEST_CASE("arithmetic, comparisons and string concatenation evaluate correctly",
          "[interp]") {
  auto c = compile(
      "main:\n"
      "  a = 2 + 3 - 1\n"
      "  b = a > 3\n"
      "  s = \"foo\" + \"bar\"\n"
      "  log(a)\n"
      "  log(b)\n"
      "  log(s)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls()[0].args[0] == Value::integer(4));
  REQUIRE(host.calls()[1].args[0] == Value::boolean(true));
  REQUIRE(host.calls()[2].args[0] == Value::str("foobar"));
}

TEST_CASE("operator precedence holds at runtime", "[interp]") {
  // (1 + 2) > 2  =>  true; true and true => true
  auto c = compile("main:\n  r = 1 + 2 > 2 and true\n  log(r)\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls()[0].args[0] == Value::boolean(true));
}

TEST_CASE("'and'/'or' short-circuit: the untaken side's action never runs",
          "[interp]") {
  auto c = compile(
      "main:\n"
      "  a = false and log(1)\n"
      "  b = true or log(2)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls().empty()); // neither log() ever ran
}

// ---- control flow -----------------------------------------------------

TEST_CASE("if/elif/else selects exactly one branch", "[interp]") {
  auto run_with = [](int x) {
    auto c = compile(
        "main:\n"
        "  x = " + std::to_string(x) + "\n" +
        "  if x > 10:\n"
        "    log(1)\n"
        "  elif x > 0:\n"
        "    log(2)\n"
        "  else:\n"
        "    log(3)\n"
        "  end\n"
        "end\n",
        Role::Attacker);
    REQUIRE(c.diags.empty());
    StubActionHost host;
    Interpreter interp(*c.program, host);
    REQUIRE(interp.run_main().empty());
    REQUIRE(host.calls().size() == 1);
    return host.calls()[0].args[0].as_int();
  };
  REQUIRE(run_with(20) == 1);
  REQUIRE(run_with(5) == 2);
  REQUIRE(run_with(-1) == 3);
}

TEST_CASE("'for' iterates a runtime list built from an action result", "[interp]") {
  auto c = compile("main:\n  hosts = scan(dmz)\n  for h in hosts:\n    log(h)\n  end\nend\n",
                   Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  host.queue("scan", Value::make_list({Value::integer(1), Value::integer(2), Value::integer(3)}));
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(call_names(host) == std::vector<std::string>{"scan", "log", "log", "log"});
  REQUIRE(host.calls()[1].args[0] == Value::integer(1));
  REQUIRE(host.calls()[2].args[0] == Value::integer(2));
  REQUIRE(host.calls()[3].args[0] == Value::integer(3));
}

TEST_CASE("'while' terminates normally and mutates an outer variable each iteration",
          "[interp]") {
  auto c = compile(
      "main:\n"
      "  i = 0\n"
      "  while i < 5:\n"
      "    log(i)\n"
      "    i = i + 1\n"
      "  end\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls().size() == 5);
  for (long long i = 0; i < 5; ++i) REQUIRE(host.calls()[i].args[0] == Value::integer(i));
}

// ---- functions ----------------------------------------------------

TEST_CASE("function calls: params, return value, and recursion", "[interp]") {
  auto c = compile(
      "func sum(n):\n"
      "  if n <= 0:\n"
      "    return 0\n"
      "  end\n"
      "  return n + sum(n - 1)\n"
      "end\n"
      "main:\n"
      "  r = sum(5)\n"
      "  log(r)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls().size() == 1);
  REQUIRE(host.calls()[0].args[0] == Value::integer(15)); // 5+4+3+2+1+0
}

TEST_CASE("recursion beyond the call-depth cap is a diagnostic, not a crash", "[interp]") {
  auto c = compile(
      "func loop(n):\n"
      "  return loop(n + 1)\n"
      "end\n"
      "main:\n"
      "  x = loop(0)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Limits limits;
  limits.max_call_depth = 10;
  Interpreter interp(*c.program, host, limits);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].message.find("call stack too deep") != std::string::npos);
}

// ---- suspend/resume -------------------------------------------------

TEST_CASE("successive action results carry state across suspensions", "[interp]") {
  auto c = compile(
      "main:\n"
      "  a = loot(1)\n"
      "  b = loot(a)\n"
      "  c = loot(b)\n"
      "  log(c)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  host.queue("loot", Value::integer(10));
  host.queue("loot", Value::integer(20));
  host.queue("loot", Value::integer(30));
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls().size() == 4);
  REQUIRE(host.calls()[0].args[0] == Value::integer(1));  // loot(1)
  REQUIRE(host.calls()[1].args[0] == Value::integer(10)); // loot(a=10)
  REQUIRE(host.calls()[2].args[0] == Value::integer(20)); // loot(b=20)
  REQUIRE(host.calls()[3].args[0] == Value::integer(30)); // log(c=30)
}

// ---- resource limits --------------------------------------------------

TEST_CASE("an infinite 'while true' hits the step budget and is reported, never hangs",
          "[interp]") {
  auto c = compile("main:\n  while true:\n  end\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Limits limits;
  limits.step_budget = 100;
  limits.max_slices = 5;
  Interpreter interp(*c.program, host, limits);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].message.find("did not finish within its total step budget") !=
          std::string::npos);
}

// Regression (found in Phase 4a): at the DEFAULT per-slice budget, a slice
// runs thousands of statements that complete without suspending; each used to
// nest one more C++ frame (no guaranteed tail call for symmetric transfer on
// GCC/MinGW -O0), overflowing the stack inside the very first slice.
TEST_CASE("a full default-size step-budget slice does not grow the C++ stack", "[interp]") {
  auto c = compile("main:\n  x = 0\n  while true:\n    x = x + 1\n  end\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Limits limits; // default step_budget
  limits.max_slices = 5;
  Interpreter interp(*c.program, host, limits);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].message.find("did not finish within its total step budget") != std::string::npos);
}

TEST_CASE("a default-size slice calling a non-pausing user func does not grow the C++ stack",
          "[interp]") {
  auto c = compile(
      "func inc(n):\n  return n + 1\nend\n\n"
      "main:\n  x = 0\n  while true:\n    x = inc(x)\n  end\nend\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Limits limits; // default step_budget
  limits.max_slices = 5;
  Interpreter interp(*c.program, host, limits);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].message.find("did not finish within its total step budget") != std::string::npos);
}

TEST_CASE("a bounded loop spanning multiple budget slices still completes", "[interp]") {
  auto c = compile(
      "main:\n"
      "  i = 0\n"
      "  while i < 250:\n"
      "    i = i + 1\n"
      "  end\n"
      "  log(i)\n"
      "end\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Limits limits;
  limits.step_budget = 50; // forces several slices to cover 250 iterations
  Interpreter interp(*c.program, host, limits);
  REQUIRE(interp.run_main().empty());
  REQUIRE(host.calls().size() == 1);
  REQUIRE(host.calls()[0].args[0] == Value::integer(250));
}

// ---- runtime errors --------------------------------------------------

TEST_CASE("a type mismatch is a runtime diagnostic with a line, not a crash", "[interp]") {
  auto c = compile("main:\n  x = 1 < \"a\"\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].line == 2);
  REQUIRE(errs[0].message.find("needs two ints") != std::string::npos);
}

TEST_CASE("reading an unknown field is a runtime diagnostic", "[interp]") {
  auto c = compile("main:\n  r = loot(1)\n  x = r.nope\nend\n", Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  host.queue("loot", Value::integer(5)); // an int has no fields at all
  Interpreter interp(*c.program, host);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].line == 3);
  REQUIRE(errs[0].message.find("has no field 'nope'") != std::string::npos);
}

TEST_CASE("an oversized list from an action is a runtime diagnostic", "[interp]") {
  auto c = compile(
      "main:\n  hosts = scan(dmz)\n  for h in hosts:\n    log(h)\n  end\nend\n",
      Role::Attacker);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  host.queue("scan", Value::make_list(std::vector<Value>(20, Value::integer(0))));
  Limits limits;
  limits.max_value_size = 10;
  Interpreter interp(*c.program, host, limits);
  auto errs = interp.run_main();
  REQUIRE(errs.size() == 1);
  REQUIRE(errs[0].message.find("exceeding the limit") != std::string::npos);
}

// ---- the two Phase 1 example programs, actually running -------------

TEST_CASE("the attacker example runs its intended exfil chain", "[interp]") {
  auto c = compile(read_data("attacker_example.arena"), Role::Attacker);
  REQUIRE(c.diags.empty());

  StubActionHost host;
  Result ok{.success = true, .detected = false, .reason = "", .fields = {}};
  host.queue("scan", Value::make_list({Value::make_handle("host", 1)}));
  host.queue("open", Value::make_result(ok));
  host.queue("exploit", Value::make_result(ok));
  host.queue("loot", Value::str("creds123"));
  host.queue("pivot", Value::make_result(ok));
  host.queue("scan", Value::make_list({Value::make_handle("host", 1), Value::make_handle("host", 2)}));
  host.queue("find", Value::make_handle("host", 2));
  host.queue("login", Value::make_result(ok));

  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_main().empty());
  // Phase 4b: the example pivots onto the host it exploited and rescans from there.
  REQUIRE(call_names(host) == std::vector<std::string>{
              "scan", "open", "exploit", "loot", "pivot", "scan", "find", "login", "exfil"});
}

TEST_CASE("the defender example investigates and patches on a malicious exploit event",
          "[interp]") {
  auto c = compile(read_data("defender_example.arena"), Role::Defender);
  REQUIRE(c.diags.empty());

  StubActionHost host;
  Result malicious{.success = true, .detected = false, .reason = "", .fields = {}};
  malicious.set("malicious", Value::boolean(true));
  host.queue("investigate", Value::make_result(malicious));

  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_setup().empty());

  Result e{.success = true, .detected = false, .reason = "", .fields = {}};
  e.set("kind", Value::symbol("exploit_attempt"));
  e.set("confidence", Value::integer(75));
  e.set("host", Value::make_handle("host", 1));
  e.set("service", Value::symbol("http"));
  REQUIRE(interp.run_event("alert", Value::make_result(e)).empty());

  REQUIRE(call_names(host) == std::vector<std::string>{
              "deny", "allow", "enable_logging", "plant_decoy", "backup",
              "investigate", "patch"});
}

TEST_CASE("the defender example blocks on a decoy_used event", "[interp]") {
  auto c = compile(read_data("defender_example.arena"), Role::Defender);
  REQUIRE(c.diags.empty());

  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_setup().empty());

  Result e{.success = true, .detected = false, .reason = "", .fields = {}};
  e.set("kind", Value::symbol("decoy_used"));
  e.set("source", Value::make_handle("host", 9));
  REQUIRE(interp.run_event("alert", Value::make_result(e)).empty());

  REQUIRE(host.calls().size() == 6); // setup's 5, plus exactly one more
  REQUIRE(host.calls().back().name == "block");
}

TEST_CASE("run_event is a no-op when the program has no matching handler", "[interp]") {
  auto c = compile("setup:\n  deny(internet, db, any)\nend\n", Role::Defender);
  REQUIRE(c.diags.empty());
  StubActionHost host;
  Interpreter interp(*c.program, host);
  REQUIRE(interp.run_event("nonexistent", Value::nil()).empty());
  REQUIRE(host.calls().empty());
}
