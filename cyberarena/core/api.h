#pragma once

// Single entry point for everything outside core/. For Phase 0/1 this is the
// language front end (text -> checked AST). Phase 2 adds a single headless
// runner on top: compile, then interpret against a caller-supplied
// ActionHost. Nothing beyond that - event injection (for defender programs)
// and any control over resource limits use core/lang/interpreter.h's
// Interpreter directly; see reviews/phase2-review.md for why. Phase 4a adds
// run_match()/Match on top of that - a deterministic, tick-scheduled full
// match between an attacker and a defender program; see core/match/engine.h.

#include <cstdint>
#include <string>
#include <vector>

#include "core/lang/checker.h"    // Role
#include "core/lang/diagnostic.h" // Diagnostic
#include "core/lang/host.h"       // ActionHost, ActionCall
#include "core/match/engine.h"    // MatchConfig, MatchResult, Match, run_match (Phase 4a)
#include "core/sim/trace.h"       // Resolution
#include "core/sim/world.h"       // World

namespace arena {

// Run lexer -> parser -> checker over `src` for the given role and return every
// diagnostic produced, in source order per stage. An empty vector means the
// program is well-formed for this phase's checks.
std::vector<Diagnostic> check_source(const std::string& src, Role role);

// Result of running a whole program headlessly: `ok` is true iff it compiled
// clean and ran to completion with no runtime error; `errors` holds checker
// diagnostics (if compilation failed - in which case the program never runs
// at all) or runtime diagnostics (if it does); `actions` is every action call
// the program made, in order, whether or not it finished cleanly.
struct RunResult {
  bool ok = false;
  std::vector<Diagnostic> errors;
  std::vector<ActionCall> actions;
};

// Compiles `src` and, if the checker found no diagnostics, runs `setup:`
// (defender programs) followed by `main:` against `host` to completion (or a
// runtime error, or exceeding the total step budget). Does not inject any
// `on` event - see core/lang/interpreter.h's Interpreter::run_event for that.
RunResult run_program(const std::string& src, Role role, ActionHost& host);

// Phase 3: same shape as RunResult, plus the ordered Resolution (trace +
// events) for every action the program made - one entry per `actions` entry,
// same order. Checks `src` against core/sim::sim_symbols() (default_symbols()
// plus this phase's own vocabulary - see SPEC_SIM.md §6) rather than
// core/lang's Phase 1/2 seed table.
struct SimRunResult {
  bool ok = false;
  std::vector<Diagnostic> errors;
  std::vector<ActionCall> actions;
  std::vector<Resolution> resolutions;
};

// Compiles and runs `src` against a fresh SimActionHost wrapping `world`,
// seeded with `seed` (see core/sim/rng.h - the same seed always produces the
// same trace/event sequence). Runs `setup:` then `main:`, like run_program;
// does not inject any `on` event.
SimRunResult run_program_sim(const std::string& src, Role role, World& world,
                             uint64_t seed = 1);

} // namespace arena
