#pragma once

// The heart of Phase 3: takes one already-checker-approved ActionCall and
// resolves it against a World, producing effects (applied to World&
// directly), a Value for player code, an ordered reason trace (property A),
// and whatever Events the attempt generated (property B). See SPEC_SIM.md
// for the exact per-action contract this implements.

#include "core/lang/checker.h" // Role
#include "core/lang/host.h"    // ActionCall
#include "core/sim/rng.h"
#include "core/sim/trace.h"
#include "core/sim/world.h"

namespace arena {

// Two-phase resolution (Phase 4a, SPEC_SIM.md §2a). start_action checks
// preconditions, emits events (detection) and the trace, and returns a
// provisional result, applying NO world effects (except the start-phase
// exceptions listed in SPEC_SIM.md §4). complete_action, called when the
// action's ticks have elapsed, re-runs the same checks against the current
// world: if one now fails the action aborts (no effects, a "completion" trace
// row, failed result); otherwise the effects apply and res.result is final.
// `tick` only labels the abort row (-1 = untimed).
Resolution start_action(World& world, Role role, const ActionCall& call, Rng& rng);
void complete_action(World& world, Role role, const ActionCall& call, Resolution& res, int tick);

// complete_action split in two, for simultaneous same-tick completions
// (SPEC_SIM.md §2a): recheck_action re-checks without applying anything
// (aborting res on failure) and returns whether the effects should apply;
// apply_action then applies them.
bool recheck_action(World& world, Role role, const ActionCall& call, Resolution& res, int tick);
void apply_action(World& world, Role role, const ActionCall& call);

// Both phases back to back - for untimed callers (setup:, SimActionHost).
// Never throws - an unknown or malformed call returns a Resolution carrying
// a single failed trace row, not a crash (see SPEC_SIM.md §2).
Resolution resolve(World& world, Role role, const ActionCall& call, Rng& rng);

} // namespace arena
