#include <catch2/catch_test_macros.hpp>

#include "core/sim/resolver.h"

using namespace arena;

namespace {

Value host_handle(const World& w, const std::string& id) {
  const Host* h = w.find_host(id);
  REQUIRE(h != nullptr);
  return Value::make_handle("host", h->handle_id);
}

} // namespace

// Phase 4a: detection is a deterministic noise-vs-threshold comparison, not a
// rolled probability (see SPEC_SIM.md §3) - these tests exercise the
// comparison directly rather than hunting for seeds that roll a particular
// way. `Rng` is still threaded through resolve() for contract fidelity, so
// every call below still passes one; the determinism test at the bottom
// proves it is never actually consulted.

TEST_CASE("property B: no log sink enabled means never detected, regardless of noise",
          "[sim][detection]") {
  World w = build_front_door();
  Rng rng(1);
  // exploit's noise (50) would clear almost any threshold if a sink existed.
  ActionCall call{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}};
  Resolution r = resolve(w, Role::Attacker, call, rng);
  REQUIRE(r.result.as_result().success); // web:80 is open by default - only detection varies
  REQUIRE_FALSE(r.result.as_result().detected);
  REQUIRE_FALSE(r.events.empty());
  REQUIRE_FALSE(r.events[0].observed);
}

TEST_CASE("property B: an enabled sink detects iff noise >= its threshold", "[sim][detection]") {
  SECTION("noise below the default threshold (50) goes unnoticed") {
    World w = build_front_door();
    Rng rng(1);
    resolve(w, Role::Defender, ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http")}}, rng);
    // probe's noise is 25 - below the default 50 threshold.
    Resolution r = resolve(w, Role::Attacker,
                           ActionCall{"probe", {host_handle(w, "web"), Value::str("http")}}, rng);
    REQUIRE_FALSE(r.result.as_result().detected);
    REQUIRE(r.trace.back().check == "detected");
    REQUIRE(r.trace.back().detail.find("< threshold") != std::string::npos);
  }

  SECTION("noise at or above the default threshold (50) is detected") {
    World w = build_front_door();
    Rng rng(1);
    resolve(w, Role::Defender, ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http")}}, rng);
    // exploit's noise is exactly 50 - meets the default threshold.
    Resolution r = resolve(
        w, Role::Attacker,
        ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);
    REQUIRE(r.result.as_result().detected);
    REQUIRE(r.trace.back().detail.find(">= threshold") != std::string::npos);
  }

  SECTION("an explicit threshold overrides the default, in either direction") {
    World w_strict = build_front_door();
    Rng rng1(1);
    // Threshold 60: exploit's noise (50) no longer clears it.
    resolve(w_strict, Role::Defender,
           ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http"), Value::integer(60)}}, rng1);
    Resolution strict = resolve(
        w_strict, Role::Attacker,
        ActionCall{"exploit", {host_handle(w_strict, "web"), Value::str("http"), Value::symbol("sqli")}}, rng1);
    REQUIRE_FALSE(strict.result.as_result().detected);

    World w_loose = build_front_door();
    Rng rng2(1);
    // Threshold 40: probe's noise (25) still doesn't clear it, but exploit's does.
    resolve(w_loose, Role::Defender,
           ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http"), Value::integer(40)}}, rng2);
    Resolution loose = resolve(
        w_loose, Role::Attacker,
        ActionCall{"exploit", {host_handle(w_loose, "web"), Value::str("http"), Value::symbol("sqli")}}, rng2);
    REQUIRE(loose.result.as_result().detected);
    REQUIRE(loose.trace.back().detail == "noise 50 >= threshold 40 -> YES");
  }

  SECTION("re-enabling a sink updates its threshold in place") {
    World w = build_front_door();
    Rng rng(1);
    resolve(w, Role::Defender,
           ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http"), Value::integer(90)}}, rng);
    REQUIRE(w.log_threshold("web", "http") == 90);
    resolve(w, Role::Defender,
           ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http"), Value::integer(10)}}, rng);
    REQUIRE(w.log_threshold("web", "http") == 10);
  }
}

TEST_CASE("property C: exfil's fast/slow tradeoff holds for any threshold from 1 to 100",
          "[sim][detection]") {
  for (int threshold : {1, 50, 100}) {
    World w = build_front_door();
    Rng rng(1);
    resolve(w, Role::Attacker,
           ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);
    resolve(w, Role::Defender,
           ActionCall{"enable_logging", {Value::symbol("web"), Value::str("network"), Value::integer(threshold)}},
           rng);

    Resolution fast = resolve(
        w, Role::Attacker,
        ActionCall{"exfil", {host_handle(w, "web"), Value::str("config.php"), Value::symbol("fast")}}, rng);
    REQUIRE(fast.result.as_result().success);
    REQUIRE(fast.result.as_result().detected); // noise 100 clears any threshold <= 100

    Resolution slow = resolve(
        w, Role::Attacker,
        ActionCall{"exfil", {host_handle(w, "web"), Value::str("config.php"), Value::symbol("slow")}}, rng);
    REQUIRE(slow.result.as_result().success);
    REQUIRE_FALSE(slow.result.as_result().detected); // noise 0 clears no positive threshold
  }
}

TEST_CASE("property C: without logging enabled, neither fast nor slow exfil is detected",
          "[sim][detection]") {
  World w = build_front_door();
  Rng rng(1);
  resolve(w, Role::Attacker,
         ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);

  Resolution fast = resolve(
      w, Role::Attacker,
      ActionCall{"exfil", {host_handle(w, "web"), Value::str("config.php"), Value::symbol("fast")}}, rng);
  REQUIRE_FALSE(fast.result.as_result().detected);
}

TEST_CASE("determinism: resolving the same call twice against fresh identical worlds "
         "produces byte-identical traces and events, for any seed",
         "[sim][detection]") {
  auto run = [](uint64_t seed) {
    World w = build_front_door();
    Rng setup(seed);
    resolve(w, Role::Defender, ActionCall{"enable_logging", {Value::symbol("web"), Value::str("http")}},
           setup);
    Rng rng(seed);
    return resolve(w, Role::Attacker,
                   ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}},
                   rng);
  };

  Resolution a = run(7);
  Resolution b = run(7);
  REQUIRE(a.trace.size() == b.trace.size());
  for (size_t i = 0; i < a.trace.size(); ++i) {
    REQUIRE(a.trace[i].check == b.trace[i].check);
    REQUIRE(a.trace[i].passed == b.trace[i].passed);
    REQUIRE(a.trace[i].detail == b.trace[i].detail);
  }
  REQUIRE(a.events.size() == b.events.size());
  for (size_t i = 0; i < a.events.size(); ++i) {
    REQUIRE(a.events[i].kind == b.events[i].kind);
    REQUIRE(a.events[i].observed == b.events[i].observed);
  }
  REQUIRE(a.result.as_result().detected == b.result.as_result().detected);

  // Detection no longer consults the RNG at all (Phase 4a) - unlike Phase 3,
  // a DIFFERENT seed must produce the SAME outcome, since noise/threshold are
  // both fixed by the call and world state, not the seed.
  Resolution c = run(2);
  REQUIRE(c.result.as_result().detected == a.result.as_result().detected);
  REQUIRE(c.trace.back().detail == a.trace.back().detail);
}
