#pragma once

#include <string>
#include <vector>

#include "core/lang/value.h"

namespace arena {

// One call to a free action (`scan(dmz)`) or a method-style call on a
// receiver (`h.open(80)` -> ActionCall{"open", [h, 80]} - the receiver is
// args[0], per the language spec's method-call rule; see interpreter.cpp).
struct ActionCall {
  std::string name;
  std::vector<Value> args;
};

// Decouples the interpreter from whatever resolves an action's outcome.
//   Phase 2: a stub host (tools/tests, NOT core/) returns a canned Value
//            immediately - see tools/stub_host.h.
//   Phase 3: the simulation implements this and may take many ticks to
//            answer; the interpreter does not change when that happens - the
//            suspend/resume machinery in interpreter.cpp is exactly what
//            makes that possible.
//
// Returning a general Value rather than a Result specifically is deliberate:
// most actions (exploit, login, investigate, ...) naturally return a Result,
// but `scan` needs to return something a `for` loop can iterate, i.e. a
// Value::make_list(...). Value covers both without narrowing the seam.
class ActionHost {
 public:
  virtual ~ActionHost() = default;
  virtual Value perform(const ActionCall& call) = 0;
};

} // namespace arena
