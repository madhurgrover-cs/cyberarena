#pragma once

#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/diagnostic.h"
#include "core/lang/host.h"
#include "core/lang/value.h"

namespace arena {

// Phase 4a: the outcome of one Interpreter::Fiber::advance()/deliver() call -
// see the Fiber doc comment below.
enum class FiberStatus {
  Running,        // ready for another advance() (e.g. next tick) - no action pending
  AwaitingAction, // suspended on a NEW action; pending_call() names it
  Finished,       // reached the end (or a runtime error); diagnostics() has the result
};

// Resource limits enforced by the interpreter - the sandbox. See
// reviews/phase2-review.md for the reasoning behind each default.
struct Limits {
  int step_budget = 5000;         // evaluation steps allowed per resume slice
  int max_slices = 1000;          // slices a single run_* call will pump
                                  // through before giving up as a runtime error
  int max_call_depth = 128;       // user-function call stack depth cap
  size_t max_value_size = 10000; // cap on a list's length or a string's
                                 // length (the "memory soft cap" - the only
                                 // way a value can grow in this phase is a
                                 // list returned by an action, or repeated
                                 // string concatenation)
};

// Runs one already-checked program (see check_source/check in
// core/api.h - the checker must have resolved Symbol/Ident and reported no
// diagnostics) against an ActionHost. `program` must outlive the Interpreter.
//
// Construct once per program run; call run_setup()/run_main()/run_event() as
// needed. Each call executes its block to completion (or a fatal runtime
// error, or exceeding the total step budget) before returning - there is no
// scheduler interleaving setup/main/handlers here, and none is built in this
// phase; see core/api.h's run_program() for the common single-shot case, and
// reviews/phase2-review.md for why event injection needs this richer object.
class Interpreter {
 public:
  Interpreter(const Program& program, ActionHost& host, Limits limits = {});

  // Runs `setup:` to completion. A no-op (returns {}) if the program has none.
  std::vector<Diagnostic> run_setup();

  // Runs `main:` to completion. A no-op (returns {}) if the program has none.
  std::vector<Diagnostic> run_main();

  // Runs the `on <event_name>(param):` handler, with `param` bound to
  // `event_value`, if the program defines one. A no-op (returns {}, no
  // action calls) otherwise - this is how a driver injects a defender event.
  std::vector<Diagnostic> run_event(const std::string& event_name, Value event_value);

  // Every action call performed so far, across every run_* call made on this
  // Interpreter, in the order the program made them.
  const std::vector<ActionCall>& actions() const { return actions_; }

  // ---------------------------------------------------------------------
  // Phase 4a: Fiber - an externally-driven handle for one setup/main/event
  // invocation, running the exact same tree-walking coroutines as
  // run_setup/run_main/run_event above, just resumed one slice at a time by
  // an outside caller (core/match/engine.cpp's tick loop) instead of this
  // file's own blocking pump() loop. This is purely a different DRIVER: no
  // eval_expr/exec_stmt/... logic changes, and run_setup/run_main/run_event
  // are untouched for Phase 2/3 callers (run_program, run_program_sim,
  // existing tests) - see reviews/phase4a-review.md.
  //
  // Usage: repeatedly call advance() (when status() != AwaitingAction) or
  // deliver(result) (when status() == AwaitingAction, to hand back the
  // externally-resolved action's Value and let the fiber continue) until
  // status() == Finished. Each call runs exactly one "slice": the same
  // step-budget-bounded chunk of work run_top's pump() used to run in a
  // tight internal loop, now surfaced as a single external step so a
  // scheduler can interleave many fibers across many ticks.
  // ---------------------------------------------------------------------
  class Fiber {
   public:
    Fiber(Fiber&&) noexcept;
    Fiber& operator=(Fiber&&) noexcept;
    ~Fiber();
    Fiber(const Fiber&) = delete;
    Fiber& operator=(const Fiber&) = delete;

    // Starts this fiber (first call) or continues it from wherever it last
    // suspended on nothing but budget exhaustion. No-op if status() is
    // already AwaitingAction (call deliver() first) or Finished.
    void advance();

    // Only meaningful when status() == AwaitingAction: supplies the
    // just-started action's result and runs the next slice immediately. A
    // no-op otherwise.
    void deliver(Value result);

    FiberStatus status() const { return status_; }
    // Valid iff status() == AwaitingAction.
    const ActionCall& pending_call() const;
    // Valid iff status() == Finished.
    const std::vector<Diagnostic>& diagnostics() const;

   private:
    friend class Interpreter;
    struct Impl;
    explicit Fiber(std::unique_ptr<Impl> impl);
    void sync_status();

    std::unique_ptr<Impl> impl_;
    FiberStatus status_ = FiberStatus::Running;
  };

  // Each factory starts a fresh, independent Fiber sharing this
  // Interpreter's function table, limits, and cumulative action() log (so
  // e.g. every handler spawned by run_event-via-Fiber still appends into the
  // same actions() log run_setup/run_main do). A Fiber for a block the
  // program doesn't define (no setup:, no main:, no matching `on`) is
  // immediately Finished with no diagnostics and no actions - mirroring
  // run_setup/run_main/run_event's existing no-op behavior.
  Fiber make_setup_fiber();
  Fiber make_main_fiber();
  Fiber make_event_fiber(const std::string& event_name, Value event_value);

 private:
  const Program& program_;
  ActionHost& host_;
  Limits limits_;
  std::vector<ActionCall> actions_;
  std::unordered_map<std::string, const FuncDef*> functions_;
  const SetupBlock* setup_ = nullptr;
  const MainBlock* main_ = nullptr;
  std::unordered_map<std::string, const EventBlock*> events_;

  std::vector<Diagnostic> run_top(const Block& body,
                                  const std::vector<std::pair<std::string, Value>>& bindings);
  Fiber make_fiber(const Block& body, std::vector<std::pair<std::string, Value>> bindings);
};

} // namespace arena
