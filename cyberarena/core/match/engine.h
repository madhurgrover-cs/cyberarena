#pragma once

// Phase 4a: the tick scheduler. Turns three independent coroutines (attacker
// main:, defender main:, and one fiber per fired defender `on` handler) into
// ONE deterministic shared timeline: actions take real ticks to resolve,
// events fire while an action is still in flight (not only on completion),
// and a bounded number of "analysts" (concurrency limit) can be mid-response
// at once. See reviews/phase4a-review.md for the full design writeup.
//
// core/match/ may depend on core/lang/ and core/sim/; neither of those may
// ever depend back on core/match/ (checked by grep in the review, same as
// every earlier phase's layering rule). No <iostream>/networking/GUI here -
// console/file I/O lives only in tools/ (tools/arena_cli.cpp).
//
// This is a fixed-order tick loop, not an event-driven async framework: no
// threads, no wall-clock, no real timers. "Time" is an integer tick counter
// the loop advances one step at a time. Determinism is match-wide: the same
// world + same two programs + same seed produce an identical tick-by-tick
// log and identical final World state on every run, every machine (the seed
// no longer affects anything as of Phase 4a - see SPEC_SIM.md §3 - but is
// kept in MatchConfig for contract fidelity / future phases).

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/checker.h"
#include "core/lang/diagnostic.h"
#include "core/lang/interpreter.h"
#include "core/sim/rng.h"
#include "core/sim/trace.h"
#include "core/sim/world.h"

namespace arena {

struct MatchConfig {
  World world;
  uint64_t seed = 1;                    // kept for contract fidelity; see SPEC_SIM.md §3
  const Program* attacker_program = nullptr; // must outlive the Match; required
  const Program* defender_program = nullptr; // must outlive the Match; nullopt = no defender at all
  int ticks_per_match = 200;
  int analyst_limit = 2;    // max concurrent "busy" defender fibers - see engine.cpp
  int event_queue_cap = 8;  // bounded FIFO of observed-but-not-yet-handled events
};

// A running program's independent thread of control within a match. Exactly
// three kinds exist: the two `main:` loops, and one per fired `on` handler.
enum class FiberRole { AttackerMain, DefenderMain, DefenderHandler, System }; // System: match_ended row

// Identifies one fiber for logging/ordering. `seq` is 0 for both "main"
// fibers and an increasing spawn index for handlers (spawn order is itself
// deterministic - see engine.cpp's fixed within-tick order).
struct FiberId {
  FiberRole role = FiberRole::AttackerMain;
  long long seq = 0;
};

// One line of a match's tick-by-tick log - see MatchResult below. Only the
// fields relevant to `kind` are populated; the rest are default/empty.
struct MatchEvent {
  int tick = 0; // -1 for a setup-phase row (untimed, runs before tick 0)
  std::string kind;
  // "setup_action" | "action_started" | "action_completed" |
  // "event_dropped" | "handler_spawned" | "fiber_finished" | "vantage_changed" | "match_ended"
  FiberId fiber;

  ActionCall call;         // setup_action, action_started, action_completed
  Resolution resolution;   // setup_action, action_started: the START phase (trace, events,
                           // provisional result); action_completed: only the trace rows added at
                           // completion (an "aborted at completion" row, if any) - see engine.cpp
  Value delivered_result;  // action_completed - the Value handed back to the program
  Event related_event;     // event_dropped (the evicted event) / handler_spawned (the triggering event)
  std::string detail;      // free-form note (queue/analyst state, retirement reason, summary, ...)
};

struct MatchResult {
  std::vector<MatchEvent> log;
  World final_world;
  bool attacker_objective_met = false; // a real (non-decoy) file was successfully exfiltrated
  int first_detection_tick = -1;       // -1 = an observed event never fired
  int ended_tick = 0;                  // the tick the match actually stopped at (<= ticks_per_match)
  size_t log_hash = 0;                 // FNV-1a over a canonical dump of `log` - determinism tests
};

// A full match, driven one tick at a time - the form a future server (Phase
// 5) will use to step a live match instead of running it all at once.
// run_match() below is the common single-shot convenience built on top.
class Match {
 public:
  explicit Match(MatchConfig config);

  // Advances exactly one tick and returns the MatchEvents produced during
  // it. Once done() is true (ticks_per_match reached, or every fiber has
  // finished and the event queue is empty), returns {} forever - "the loop
  // is abandoned when the match ends," per spec; an endless defender main:
  // simply never gets to run again after the match's own end, no hang.
  std::vector<MatchEvent> tick();

  bool done() const { return ended_; }
  int current_tick() const { return tick_; }
  const World& world() const { return world_; }

  // Pumps tick() until done(), then returns the accumulated MatchResult
  // (with log_hash computed). Safe to call at any point; repeated calls
  // after done() just return the same accumulated result again.
  MatchResult finish();

 private:
  struct RunningFiber {
    FiberId id;
    Role role;
    Interpreter::Fiber runner;
    ActionCall pending_call;      // the action currently in flight, if any
    Resolution pending;           // its START-phase resolution, completed at completion_tick
    bool has_pending_completion = false;
    int completion_tick = -1;
    bool retired = false;
  };

  bool all_quiesced() const;
  void start_actions(RunningFiber& f, int t, std::vector<MatchEvent>& out, std::vector<Event>& events);
  void deliver_completed(RunningFiber& f, int t, size_t start_rows, std::vector<MatchEvent>& out);
  void retire_if_finished(RunningFiber& f, int t, std::vector<MatchEvent>& out);
  void log_vantage_change(const Vantage& before, int t, std::vector<MatchEvent>& out) const;
  int free_analyst_slots() const;
  void run_setup_phase(Interpreter& interp, Role role);
  MatchEvent make_summary_event() const;

  MatchConfig config_;
  World world_;
  Rng rng_; // vestigial as of Phase 4a - see SPEC_SIM.md §3; kept for resolve()'s signature
  std::unique_ptr<Interpreter> attacker_interp_;
  std::unique_ptr<Interpreter> defender_interp_;
  std::vector<RunningFiber> fibers_; // insertion order IS the fixed iteration order - see engine.cpp
  std::deque<std::pair<int, Event>> event_queue_; // (tick observed, event)
  long long next_handler_seq_ = 1; // 0 is reserved for the two main fibers
  int tick_ = 0;
  bool ended_ = false;
  std::vector<MatchEvent> log_;
  bool attacker_objective_met_ = false;
  int first_detection_tick_ = -1;
  int last_activity_tick_ = 0; // last tick that produced a log row - where match_ended goes
};

// Runs a full match headlessly and deterministically to completion. Thin
// wrapper over Match - see Match::tick()'s doc for exactly when it stops.
MatchResult run_match(const MatchConfig& config);

} // namespace arena
