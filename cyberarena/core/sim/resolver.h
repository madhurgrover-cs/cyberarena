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

// Never throws - an unknown or malformed call returns a Resolution carrying
// a single failed trace row, not a crash (see SPEC_SIM.md §2).
Resolution resolve(World& world, Role role, const ActionCall& call, Rng& rng);

} // namespace arena
