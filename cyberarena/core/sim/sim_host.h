#pragma once

// SimActionHost - the real ActionHost (core/lang/host.h) that replaces
// Phase 2's StubActionHost. Zero changes to the interpreter: perform() still
// returns a Value synchronously, exactly like the stub did (see
// core/lang/interpreter.cpp's pump() loop, which calls host.perform(...)
// inline) - it just now comes from resolve() against a real World instead of
// a canned response. Phase 4 is what will make perform() span multiple
// ticks; nothing here assumes instant-ness in a way that would block that -
// see reviews/phase3-review.md.

#include <vector>

#include "core/lang/host.h"
#include "core/sim/resolver.h"
#include "core/sim/rng.h"
#include "core/sim/trace.h"
#include "core/sim/world.h"

namespace arena {

class SimActionHost : public ActionHost {
 public:
  SimActionHost(World& world, Role role, uint64_t seed)
      : world_(world), role_(role), rng_(seed) {}

  Value perform(const ActionCall& call) override {
    Resolution r = resolve(world_, role_, call, rng_);
    Value result = r.result;
    resolutions_.push_back(std::move(r));
    return result;
  }

  // Every Resolution produced so far, in call order - this is where a driver
  // (tools/run_ast, tests) reads the trace/events a plain ActionCall log
  // can't carry.
  const std::vector<Resolution>& resolutions() const { return resolutions_; }

 private:
  World& world_;
  Role role_;
  Rng rng_;
  std::vector<Resolution> resolutions_;
};

} // namespace arena
