#pragma once

// Property A (the reason trace) and property B (the detection model)'s
// output shapes - see SPEC_SIM.md §2. core/lang never sees these types; they
// exist only between the resolver and whatever drives it (SimActionHost,
// tools, tests).

#include <string>
#include <vector>

#include "core/lang/value.h"

namespace arena {

// One named precondition (or the trailing "detected" property) checked
// during resolution, in the order it was checked. `passed` is that check's
// boolean outcome - see SPEC_SIM.md §2 for the dual reading (precondition
// pass/fail vs. detected/not).
struct TraceRow {
  std::string check;
  bool passed = false;
  std::string detail;
};

// What a defender may see as a result of one resolved action - see
// SPEC_SIM.md §3/§5. `observed` is property B's outcome for this specific
// event; only observed events are worth injecting into a defender's
// `on alert` handler.
struct Event {
  std::string kind;
  std::string host;
  std::string service;
  std::string source;
  int confidence = 0;
  bool observed = false;
};

// The result of resolving one ActionCall against a World.
struct Resolution {
  Value result;                  // what player code receives
  std::vector<TraceRow> trace;   // property A - ordered checks
  std::vector<Event> events;     // property B - what defenders may see (0 or 1 in Phase 3)
  int tick_cost = 0;             // consumed by core/match's scheduler (min 1 tick there)
  // Phase 4b (SPEC_SIM.md §2b): what the action depends on, re-checked at completion.
  std::string vantage;           // remote attacker actions: the host it acted from ("" = not remote)
  long long session = -1;        // the session it rides on: the vantage's, or the target's (loot/exfil/pivot)
};

} // namespace arena
