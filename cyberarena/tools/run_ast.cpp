// run_ast <file.arena> [attacker|defender] [sim]
//
// Compiles a .arena file and runs its setup:/main:. By default (no third
// arg) it runs against a StubActionHost, exactly as in Phase 2 - every
// action returns a canned "success" Value. Pass "sim" as a third argument to
// run against a real SimActionHost + build_front_door() world instead (Phase
// 3): each action's trace rows and any observable events are printed right
// after it, so a chain like "scan -> probe -> exploit(reachable Y, vuln Y,
// fw Y, detected N) -> login -> loot -> exfil" reads as a narrative. This is
// how we eyeball property A (the reason trace) by hand.
//
// Uses core/lang/interpreter.h's Interpreter directly, with a small step
// budget, rather than core/api.h's run_program/run_program_sim: a defender's
// `main:` is often an intentionally endless monitoring loop (see
// tests/data/defender_example.arena), and the production-sized default
// budget (5,000,000 total steps) would make a quick manual check grind for a
// long time before reporting the same "did not finish within its step
// budget" outcome that a small budget reports almost instantly.

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "core/lang/checker.h"
#include "core/lang/interpreter.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/lang/value.h"
#include "core/sim/sim_host.h"
#include "core/sim/symbols.h"
#include "core/sim/world.h"
#include "tools/stub_host.h"

namespace {

std::string read_file(const std::string& path, bool& ok) {
  std::ifstream in(path, std::ios::binary);
  if (!in) { ok = false; return {}; }
  std::ostringstream ss;
  ss << in.rdbuf();
  ok = true;
  return ss.str();
}

std::string format_value(const arena::Value& v) {
  using arena::ValueKind;
  switch (v.kind()) {
    case ValueKind::Nil:    return "nil";
    case ValueKind::Int:    return std::to_string(v.as_int());
    case ValueKind::Bool:   return v.as_bool() ? "true" : "false";
    case ValueKind::Str:    return "\"" + v.as_str() + "\"";
    case ValueKind::Symbol: return v.as_str();
    case ValueKind::Handle: return v.as_handle().type + "#" + std::to_string(v.as_handle().id);
    case ValueKind::Result: {
      const auto& r = v.as_result();
      return std::string("result{success=") + (r.success ? "true" : "false") +
             ", detected=" + (r.detected ? "true" : "false") + "}";
    }
    case ValueKind::List: {
      std::string s = "[";
      const auto& items = v.as_list();
      for (size_t i = 0; i < items.size(); ++i) {
        if (i) s += ", ";
        s += format_value(items[i]);
      }
      return s + "]";
    }
  }
  return "?";
}

void print_actions(const std::vector<arena::ActionCall>& actions) {
  std::cout << "== ACTIONS ==\n";
  if (actions.empty()) { std::cout << "  (none)\n"; return; }
  for (size_t i = 0; i < actions.size(); ++i) {
    const auto& a = actions[i];
    std::cout << "  " << (i + 1) << ". " << a.name << "(";
    for (size_t j = 0; j < a.args.size(); ++j) {
      if (j) std::cout << ", ";
      std::cout << format_value(a.args[j]);
    }
    std::cout << ")\n";
  }
}

void print_diags(const std::vector<arena::Diagnostic>& diags) {
  if (diags.empty()) return;
  std::cout << "== DIAGNOSTICS ==\n";
  for (const auto& d : diags) {
    std::cout << "  line " << d.line << ":" << d.col << ": " << d.message << "\n";
    if (d.hint) std::cout << "        hint: " << *d.hint << "\n";
  }
}

// Property A, on screen: prints each action alongside its ordered trace rows
// and any observable events, e.g.
//   3. exploit(host#0, "http", sqli)
//        reachable: YES  (web reachable from internet (path internet -> dmz))
//        vulnerable: YES  (vulnerable to 'sqli')
//        firewall: YES  (from internet: allowed by rule (internet -> web:80) at internet -> dmz)
//        detected: NO  (no log sink enabled for web/http -- undetected)
//      -> result{success=true, detected=false, reason="exploited http on web"}
void print_sim_narrative(const std::vector<arena::ActionCall>& actions,
                         const std::vector<arena::Resolution>& resolutions) {
  std::cout << "== ACTIONS (sim) ==\n";
  if (actions.empty()) { std::cout << "  (none)\n"; return; }
  for (size_t i = 0; i < actions.size(); ++i) {
    const auto& a = actions[i];
    std::cout << "  " << (i + 1) << ". " << a.name << "(";
    for (size_t j = 0; j < a.args.size(); ++j) {
      if (j) std::cout << ", ";
      std::cout << format_value(a.args[j]);
    }
    std::cout << ")\n";
    if (i < resolutions.size()) {
      const auto& r = resolutions[i];
      for (const auto& row : r.trace)
        std::cout << "       " << row.check << ": " << (row.passed ? "YES" : "NO") << "  (" << row.detail
                  << ")\n";
      for (const auto& e : r.events)
        std::cout << "       event: " << e.kind << " (confidence " << e.confidence
                  << ", observed " << (e.observed ? "YES" : "NO") << ")\n";
      std::cout << "     -> " << format_value(r.result) << "\n";
    }
  }
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2 || argc > 4) {
    std::cerr << "usage: run_ast <file.arena> [attacker|defender] [sim]\n";
    return 2;
  }
  const std::string path = argv[1];
  arena::Role role = arena::Role::Attacker;
  if (argc >= 3) {
    const std::string r = argv[2];
    if (r == "attacker") role = arena::Role::Attacker;
    else if (r == "defender") role = arena::Role::Defender;
    else { std::cerr << "role must be 'attacker' or 'defender'\n"; return 2; }
  }
  const bool sim_mode = argc == 4 && std::string(argv[3]) == "sim";
  if (argc == 4 && !sim_mode) {
    std::cerr << "the third argument, if given, must be 'sim'\n";
    return 2;
  }

  bool ok = false;
  const std::string src = read_file(path, ok);
  if (!ok) {
    std::cerr << "cannot read file: " << path << "\n";
    return 2;
  }

  std::vector<arena::Diagnostic> diags;
  const std::vector<arena::Token> tokens = arena::lex(src, diags);
  const std::unique_ptr<arena::Program> program = arena::parse(tokens, diags);
  const arena::SymbolTable& symbols = sim_mode ? arena::sim_symbols() : arena::default_symbols();
  const std::vector<arena::Diagnostic> checked = arena::check(*program, role, symbols);
  diags.insert(diags.end(), checked.begin(), checked.end());

  std::vector<arena::ActionCall> actions;
  std::vector<arena::Resolution> resolutions;
  bool ran_ok = diags.empty();
  if (diags.empty()) {
    arena::Limits limits;
    limits.step_budget = 100;
    limits.max_slices = 3; // 300 steps: generous for a normal finite program,
                           // small enough that an endless `main:` loop's
                           // budget-exhausted outcome stays readable
    if (sim_mode) {
      arena::World world = arena::build_front_door();
      arena::SimActionHost host(world, role, /*seed=*/1);
      arena::Interpreter interp(*program, host, limits);
      auto setup_errs = interp.run_setup();
      auto main_errs = interp.run_main();
      diags.insert(diags.end(), setup_errs.begin(), setup_errs.end());
      diags.insert(diags.end(), main_errs.begin(), main_errs.end());
      actions = interp.actions();
      resolutions = host.resolutions();
      ran_ok = setup_errs.empty() && main_errs.empty();
    } else {
      arena::StubActionHost host;
      arena::Interpreter interp(*program, host, limits);
      auto setup_errs = interp.run_setup();
      auto main_errs = interp.run_main();
      diags.insert(diags.end(), setup_errs.begin(), setup_errs.end());
      diags.insert(diags.end(), main_errs.begin(), main_errs.end());
      actions = interp.actions();
      ran_ok = setup_errs.empty() && main_errs.empty();
    }
  }

  if (sim_mode) print_sim_narrative(actions, resolutions);
  else print_actions(actions);
  std::cout << "\nrole: " << arena::to_string(role) << "\n\n";
  print_diags(diags);
  std::cout << (ran_ok ? "OK\n" : "FAILED\n");

  return ran_ok ? 0 : 1;
}
