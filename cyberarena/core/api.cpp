#include "core/api.h"

#include "core/lang/ast.h"
#include "core/lang/interpreter.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/lang/token.h"
#include "core/sim/sim_host.h"
#include "core/sim/symbols.h"

namespace arena {

std::vector<Diagnostic> check_source(const std::string& src, Role role) {
  std::vector<Diagnostic> diags;

  const std::vector<Token> tokens = lex(src, diags);
  const std::unique_ptr<Program> program = parse(tokens, diags);

  // The checker is best-effort: it still runs on a partial AST after recovery.
  // default_symbols() is the Phase 1/2 seed vocabulary; a later phase's
  // simulation/map supplies its own table through the same parameter.
  std::vector<Diagnostic> checked = check(*program, role, default_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());

  return diags;
}

RunResult run_program(const std::string& src, Role role, ActionHost& host) {
  std::vector<Diagnostic> diags;
  const std::vector<Token> tokens = lex(src, diags);
  const std::unique_ptr<Program> program = parse(tokens, diags);
  std::vector<Diagnostic> checked = check(*program, role, default_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());
  if (!diags.empty()) {
    // Compilation failed: never run a program the checker rejected.
    return RunResult{.ok = false, .errors = std::move(diags), .actions = {}};
  }

  Interpreter interp(*program, host);
  std::vector<Diagnostic> errors = interp.run_setup(); // no-op for attacker programs
  std::vector<Diagnostic> main_errors = interp.run_main();
  errors.insert(errors.end(), main_errors.begin(), main_errors.end());

  return RunResult{.ok = errors.empty(), .errors = std::move(errors), .actions = interp.actions()};
}

SimRunResult run_program_sim(const std::string& src, Role role, World& world, uint64_t seed) {
  std::vector<Diagnostic> diags;
  const std::vector<Token> tokens = lex(src, diags);
  const std::unique_ptr<Program> program = parse(tokens, diags);
  std::vector<Diagnostic> checked = check(*program, role, sim_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());
  if (!diags.empty()) {
    return SimRunResult{.ok = false, .errors = std::move(diags), .actions = {}, .resolutions = {}};
  }

  SimActionHost host(world, role, seed);
  Interpreter interp(*program, host);
  std::vector<Diagnostic> errors = interp.run_setup();
  std::vector<Diagnostic> main_errors = interp.run_main();
  errors.insert(errors.end(), main_errors.begin(), main_errors.end());

  return SimRunResult{.ok = errors.empty(),
                      .errors = std::move(errors),
                      .actions = interp.actions(),
                      .resolutions = host.resolutions()};
}

} // namespace arena
