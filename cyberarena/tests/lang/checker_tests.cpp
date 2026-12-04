#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "core/api.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"

using namespace arena;

namespace {

bool has_message(const std::vector<Diagnostic>& diags, const std::string& needle) {
  for (const auto& d : diags)
    if (d.message.find(needle) != std::string::npos) return true;
  return false;
}

std::string read_data(const std::string& name) {
  std::ifstream in(std::string(ARENA_TEST_DATA_DIR) + "/" + name, std::ios::binary);
  REQUIRE(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

} // namespace

TEST_CASE("undefined variable use is reported", "[checker]") {
  auto bad = check_source("main:\n  y = x + 1\nend\n", Role::Attacker);
  REQUIRE(has_message(bad, "undefined variable 'x'"));

  auto good = check_source("main:\n  x = 1\n  y = x + 1\nend\n", Role::Attacker);
  REQUIRE(good.empty());
}

TEST_CASE("enum-like barewords are not treated as undefined variables",
          "[checker]") {
  // dmz / sqli are symbols in argument position; decoy_used in a comparison.
  auto d = check_source(
      "main:\n"
      "  hosts = scan(dmz)\n"
      "  h = find(hosts, \"x\")\n"
      "  if h.kind == decoy_used:\n"
      "    log(h.reason)\n"
      "  end\n"
      "end\n",
      Role::Attacker);
  REQUIRE(d.empty());
}

TEST_CASE("unknown action name is reported with a suggestion", "[checker]") {
  auto d = check_source("main:\n  scann(dmz)\nend\n", Role::Attacker);
  REQUIRE(has_message(d, "unknown action 'scann'"));
  REQUIRE(has_message(d, "did you mean 'scan'"));

  auto none = check_source("main:\n  scan(dmz)\nend\n", Role::Attacker);
  REQUIRE(none.empty());
}

TEST_CASE("unknown action with no near match omits the suggestion", "[checker]") {
  auto d = check_source("main:\n  frobnicate(1)\nend\n", Role::Attacker);
  REQUIRE(has_message(d, "unknown action 'frobnicate'"));
  REQUIRE_FALSE(has_message(d, "did you mean"));
}

TEST_CASE("action used by the wrong role is reported", "[checker]") {
  auto atk = check_source("main:\n  patch(a, b)\nend\n", Role::Attacker);
  REQUIRE(has_message(atk, "'patch' is a defender action"));
  REQUIRE(has_message(atk, "attacker programs can't use it"));

  auto def = check_source("main:\n  scan(dmz)\nend\n", Role::Defender);
  REQUIRE(has_message(def, "'scan' is an attacker action"));
}

TEST_CASE("wrong argument count for a known action is reported", "[checker]") {
  auto d = check_source("main:\n  scan(a, b)\nend\n", Role::Attacker);
  REQUIRE(has_message(d, "action 'scan' expects 1 argument but got 2"));

  // "h" is a declared variable here (not in the default symbol table), so it
  // must be assigned first; "sqli" is a default symbol and needs no declaration.
  auto ok = check_source("main:\n  h = 1\n  exploit(h, \"http\", sqli)\nend\n",
                         Role::Attacker);
  REQUIRE(ok.empty());
}

TEST_CASE("user functions are known, and their arity is checked", "[checker]") {
  const char* src =
      "func add(a, b):\n"
      "  return a + b\n"
      "end\n"
      "main:\n"
      "  x = add(1, 2)\n"
      "end\n";
  REQUIRE(check_source(src, Role::Attacker).empty());

  const char* bad =
      "func add(a, b):\n"
      "  return a + b\n"
      "end\n"
      "main:\n"
      "  x = add(1)\n"
      "end\n";
  REQUIRE(has_message(check_source(bad, Role::Attacker),
                      "function 'add' expects 2 arguments but got 1"));
}

TEST_CASE("return outside a function is reported", "[checker]") {
  auto d = check_source("main:\n  return 1\nend\n", Role::Attacker);
  REQUIRE(has_message(d, "'return' outside a function"));

  auto ok = check_source("func f():\n  return 1\nend\n", Role::Attacker);
  REQUIRE(ok.empty());
}

TEST_CASE("setup and on blocks are defender-only", "[checker]") {
  auto s = check_source("setup:\n  deny(a, b, c)\nend\n", Role::Attacker);
  REQUIRE(has_message(s, "'setup' blocks are only valid in defender programs"));

  auto e = check_source("on alert(e):\n  block(e.source)\nend\n", Role::Attacker);
  REQUIRE(has_message(e, "'on' event blocks are only valid in defender programs"));

  // "internet", "db", "any" are default symbols; "a, b, c" would not be.
  auto ok = check_source("setup:\n  deny(internet, db, any)\nend\n", Role::Defender);
  REQUIRE(ok.empty());
}

TEST_CASE("event parameter and loop variable are in scope", "[checker]") {
  auto d = check_source(
      "on alert(e):\n"
      "  v = investigate(e)\n"
      "  if v.malicious:\n"
      "    patch(e.host, e.service)\n"
      "  end\n"
      "end\n",
      Role::Defender);
  REQUIRE(d.empty());
}

TEST_CASE("the symbol table is a caller-supplied parameter, not a constant",
          "[checker]") {
  std::vector<Diagnostic> diags;
  auto toks = lex("main:\n  scan(zerg)\nend\n", diags);
  auto prog = parse(toks, diags);
  REQUIRE(diags.empty());

  // "zerg" is not a default symbol, so an empty table reports it undefined.
  auto without = check(*prog, Role::Attacker, SymbolTable{});
  REQUIRE(has_message(without, "undefined variable 'zerg'"));

  // The very same program checks clean once a caller supplies a table that
  // recognizes "zerg" — nothing about the vocabulary is hardcoded in core/lang.
  auto with = check(*prog, Role::Attacker, SymbolTable{"zerg"});
  REQUIRE(with.empty());
}

TEST_CASE("a declared variable shadows a same-named entry in the symbol table",
          "[checker]") {
  // "db" is a default symbol (a host segment) but is also assigned as a
  // variable here; the assignment must win, so later uses are a variable
  // reference, not a symbol literal, and need no declaration elsewhere.
  auto d = check_source(
      "main:\n"
      "  db = scan(dmz)\n"
      "  x = find(db, \"customers\")\n"
      "end\n",
      Role::Attacker);
  REQUIRE(d.empty());
}

TEST_CASE("a shared action checks clean for both roles; a role action still fails for the other",
          "[checker]") {
  // log/wait are shared - legal for either role.
  REQUIRE(check_source("main:\n  log(\"hi\")\nend\n", Role::Attacker).empty());
  REQUIRE(check_source("setup:\n  wait(5)\nend\n", Role::Defender).empty());

  // A role-specific action is still rejected for the wrong role even though
  // shared actions now exist alongside it.
  auto atk = check_source("main:\n  patch(a, b)\nend\n", Role::Attacker);
  REQUIRE(has_message(atk, "'patch' is a defender action"));
  auto def = check_source("main:\n  scan(dmz)\nend\n", Role::Defender);
  REQUIRE(has_message(def, "'scan' is an attacker action"));

  // Wrong arity for a shared action is still reported.
  auto bad = check_source("main:\n  log(\"a\", \"b\")\nend\n", Role::Attacker);
  REQUIRE(has_message(bad, "action 'log' expects 1 argument but got 2"));
}

TEST_CASE("the attacker example is clean as an attacker program", "[checker]") {
  auto d = check_source(read_data("attacker_example.arena"), Role::Attacker);
  INFO((d.empty() ? std::string("(clean)") : "first: " + d[0].message));
  REQUIRE(d.empty());
}

TEST_CASE("the defender example is clean as a defender program", "[checker]") {
  auto d = check_source(read_data("defender_example.arena"), Role::Defender);
  INFO((d.empty() ? std::string("(clean)") : "first: " + d[0].message));
  REQUIRE(d.empty());
}

TEST_CASE("the defender example is NOT clean when checked as attacker",
          "[checker]") {
  auto d = check_source(read_data("defender_example.arena"), Role::Attacker);
  REQUIRE_FALSE(d.empty());
}

TEST_CASE("pivot is an attacker action taking one host", "[checker]") {
  REQUIRE(check_source("main:\n  pivot(web)\nend\n", Role::Attacker).empty());
  REQUIRE_FALSE(check_source("main:\n  pivot(web)\nend\n", Role::Defender).empty());
  REQUIRE_FALSE(check_source("main:\n  pivot(web, db)\nend\n", Role::Attacker).empty());
}
