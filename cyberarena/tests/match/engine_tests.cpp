// Phase 4a tick-scheduler tests (core/match/engine.h).
// shortcut: placeholder so the target builds (ROADMAP STEP 1); real engine
// tests land in STEP 3.
#include <catch2/catch_test_macros.hpp>

#include "core/match/engine.h"

TEST_CASE("engine header compiles and MatchConfig has sane defaults", "[match]") {
  arena::MatchConfig cfg;
  CHECK(cfg.ticks_per_match > 0);
  CHECK(cfg.analyst_limit > 0);
  CHECK(cfg.event_queue_cap > 0);
}
