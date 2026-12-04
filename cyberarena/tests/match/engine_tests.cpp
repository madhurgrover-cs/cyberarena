// Phase 4a tick-scheduler tests (core/match/engine.h).
#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>

#include "core/lang/checker.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/match/engine.h"
#include "core/sim/symbols.h"
#include "core/sim/world.h"

using namespace arena;

namespace {

std::string read_data(const std::string& name) {
  std::ifstream in(std::string(ARENA_TEST_DATA_DIR) + "/" + name, std::ios::binary);
  REQUIRE(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::unique_ptr<Program> compile(const std::string& src, Role role) {
  std::vector<Diagnostic> diags;
  const std::vector<Token> tokens = lex(src, diags);
  std::unique_ptr<Program> program = parse(tokens, diags);
  std::vector<Diagnostic> checked = check(*program, role, sim_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());
  INFO((diags.empty() ? std::string("(no diagnostics)") : diags[0].message));
  REQUIRE(diags.empty());
  return program;
}

// The Front Door world with db's mysql opened to the internet, so the
// attacker example's full exploit -> loot -> login -> exfil chain can run.
World open_world() {
  World w = build_front_door();
  w.firewall_rules.push_back(FirewallRule{"internet", "db", 3306, true});
  return w;
}

// Tick of the `occurrence`-th log row with this kind (and call name, if given); -1 if absent.
int tick_of(const std::vector<MatchEvent>& log, const std::string& kind, const std::string& call = "",
            int occurrence = 0) {
  int seen = 0;
  for (const auto& e : log)
    if (e.kind == kind && (call.empty() || e.call.name == call) && seen++ == occurrence) return e.tick;
  return -1;
}

int count_kind(const std::vector<MatchEvent>& log, const std::string& kind) {
  int n = 0;
  for (const auto& e : log) n += e.kind == kind;
  return n;
}

} // namespace

// ---------------------------------------------------------------------------
// STEP 2 - the scheduler actually runs
// ---------------------------------------------------------------------------

TEST_CASE("the attacker example runs alone through the engine to completion", "[match]") {
  auto atk = compile(read_data("attacker_example.arena"), Role::Attacker);
  MatchConfig cfg;
  cfg.world = open_world();
  cfg.attacker_program = atk.get();
  MatchResult r = run_match(cfg);

  // Every program action shows up as a started/completed pair, in order.
  REQUIRE(count_kind(r.log, "action_started") == count_kind(r.log, "action_completed"));
  REQUIRE(count_kind(r.log, "action_started") >= 7); // scan open exploit loot find login exfil ...
  REQUIRE(tick_of(r.log, "fiber_finished") >= 0);
  REQUIRE(r.log.back().kind == "match_ended");
  REQUIRE(r.ended_tick < cfg.ticks_per_match); // ended because everything finished, not the cap
  REQUIRE(r.attacker_objective_met);

  // exploit costs 2 ticks (SPEC_SIM.md §4): result arrives at T + 2.
  const int start = tick_of(r.log, "action_started", "exploit");
  REQUIRE(start >= 0);
  REQUIRE(tick_of(r.log, "action_completed", "exploit") == start + 2);
}

TEST_CASE("wait(n) consumes n ticks in the engine", "[match]") {
  auto atk = compile("main:\n  log(\"a\")\n  wait(5)\n  log(\"b\")\nend\n", Role::Attacker);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  MatchResult r = run_match(cfg);

  const int wait_start = tick_of(r.log, "action_started", "wait");
  REQUIRE(wait_start >= 0);
  REQUIRE(tick_of(r.log, "action_completed", "wait") == wait_start + 5);
  REQUIRE(tick_of(r.log, "action_started", "log", 1) == wait_start + 5); // log("b") runs only after
}

// ---------------------------------------------------------------------------
// STEP 3 - engine behavior
// ---------------------------------------------------------------------------

TEST_CASE("action duration: the next line doesn't run before the result arrives", "[match]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\n  log(\"after\")\nend\n", Role::Attacker);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  MatchResult r = run_match(cfg);

  REQUIRE(tick_of(r.log, "action_started", "exploit") == 0);
  REQUIRE(tick_of(r.log, "action_completed", "exploit") == 2);
  REQUIRE(tick_of(r.log, "action_started", "log") == 2);
}

TEST_CASE("effects timing: events at START, world effects and the result at COMPLETION", "[match]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\nend\n", Role::Attacker);
  auto def = compile("setup:\n  enable_logging(web, \"http\")\nend\n\non alert(e):\n  log(\"seen\")\nend\n",
                     Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  Match m(cfg);

  std::vector<MatchEvent> t0 = m.tick(); // exploit starts (cost 2)
  bool started = false, completed = false, spawned = false;
  for (const auto& e : t0) {
    started |= e.kind == "action_started" && e.call.name == "exploit";
    completed |= e.kind == "action_completed" && e.call.name == "exploit";
    spawned |= e.kind == "handler_spawned";
  }
  REQUIRE(started);
  REQUIRE_FALSE(completed);
  REQUIRE(spawned);                              // noise (50 >= 50) observed DURING the action
  REQUIRE(m.world().sessions_on("web").empty()); // ...but no effect yet

  m.tick(); // tick 1: still in flight
  REQUIRE(m.world().sessions_on("web").empty());
  std::vector<MatchEvent> t2 = m.tick();
  bool completed_now = false;
  for (const auto& e : t2) completed_now |= e.kind == "action_completed" && e.call.name == "exploit";
  REQUIRE(completed_now);
  REQUIRE(m.world().sessions_on("web").size() == 1); // effect applied at completion
}

TEST_CASE("interleaving: defender main and an on-handler both progress, in fixed within-tick order",
          "[match]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\n  wait(10)\nend\n", Role::Attacker);
  auto def = compile(
      "setup:\n  enable_logging(web, \"http\")\nend\n\n"
      "on alert(e):\n  v = investigate(e)\n  wait(2)\n  log(\"done\")\nend\n\n"
      "main:\n  while true:\n    r = inspect(db)\n    wait(3)\n  end\nend\n",
      Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  cfg.ticks_per_match = 20;
  MatchResult r = run_match(cfg);

  int main_actions = 0, handler_actions = 0;
  for (const auto& e : r.log) {
    if (e.kind != "action_started") continue;
    main_actions += e.fiber.role == FiberRole::DefenderMain;
    handler_actions += e.fiber.role == FiberRole::DefenderHandler;
  }
  REQUIRE(main_actions >= 2);
  REQUIRE(handler_actions == 3); // investigate, wait, log

  // Within each tick: (1) completions of actions started in EARLIER ticks come
  // before any start; (2) handler_spawned/event_dropped come after every
  // start/completion/finish; (3) starts are in fiber order (a fiber may start
  // several, since zero-cost actions like log complete within the tick).
  std::map<std::pair<int, long long>, int> last_start;
  std::vector<bool> cross_tick_completion(r.log.size(), false);
  for (size_t i = 0; i < r.log.size(); ++i) {
    const MatchEvent& e = r.log[i];
    const auto key = std::make_pair(static_cast<int>(e.fiber.role), e.fiber.seq);
    if (e.kind == "action_started") last_start[key] = e.tick;
    if (e.kind == "action_completed") cross_tick_completion[i] = last_start[key] < e.tick;
  }
  for (size_t i = 0; i < r.log.size(); ++i) {
    const MatchEvent& e = r.log[i];
    if (e.tick < 0 || e.kind == "match_ended") continue;
    for (size_t j = i + 1; j < r.log.size() && r.log[j].tick == e.tick; ++j) {
      const MatchEvent& later = r.log[j];
      INFO("tick " << e.tick << ": " << e.kind << " then " << later.kind);
      if (later.kind == "match_ended") continue;
      if (e.kind == "action_started") REQUIRE_FALSE(cross_tick_completion[j]);
      if (e.kind == "handler_spawned" || e.kind == "event_dropped")
        REQUIRE((later.kind == "handler_spawned" || later.kind == "event_dropped"));
      if (e.kind == "action_started" && later.kind == "action_started") {
        const bool ordered = e.fiber.role < later.fiber.role ||
                             (e.fiber.role == later.fiber.role && e.fiber.seq <= later.fiber.seq);
        REQUIRE(ordered);
      }
    }
  }
}

TEST_CASE("analyst limit: with K=1 a second handler waits until the first finishes", "[match]") {
  auto atk = compile("main:\n  hs = scan(dmz)\n  hs = scan(dmz)\nend\n", Role::Attacker);
  auto def = compile("on alert(e):\n  wait(10)\nend\n", Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  cfg.analyst_limit = 1;
  MatchResult r = run_match(cfg);

  // scan is always observable: events at tick 0 and tick 1.
  REQUIRE(tick_of(r.log, "handler_spawned", "", 0) == 0);
  int first_handler_done = -1;
  for (const auto& e : r.log)
    if (e.kind == "fiber_finished" && e.fiber.role == FiberRole::DefenderHandler && e.fiber.seq == 1)
      first_handler_done = e.tick;
  // Spawned at the end of tick 0, its wait(10) starts at tick 1 and is delivered at tick 11.
  REQUIRE(first_handler_done == 11);
  REQUIRE(tick_of(r.log, "handler_spawned", "", 1) == first_handler_done);
  REQUIRE(count_kind(r.log, "event_dropped") == 0);
}

TEST_CASE("analyst limit: event-queue overflow drops the oldest event and logs it", "[match]") {
  auto atk = compile("main:\n  hs = scan(dmz)\n  hs = scan(dmz)\n  hs = scan(dmz)\n  hs = scan(dmz)\nend\n",
                     Role::Attacker);
  auto def = compile("on alert(e):\n  wait(10)\nend\n", Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  cfg.analyst_limit = 1;
  cfg.event_queue_cap = 1;
  MatchResult r = run_match(cfg);

  // Tick 0's event is handled at once; ticks 1-3 queue behind a busy analyst
  // with room for one, so the events from ticks 1 and 2 are evicted.
  REQUIRE(count_kind(r.log, "event_dropped") == 2);
  REQUIRE(tick_of(r.log, "event_dropped", "", 0) == 2);
  REQUIRE(tick_of(r.log, "event_dropped", "", 1) == 3);
  REQUIRE(count_kind(r.log, "handler_spawned") == 2);
}

TEST_CASE("an endless defender main coexists with a clean match end", "[match]") {
  auto atk = compile("main:\n  log(\"hi\")\nend\n", Role::Attacker);
  SECTION("pure-compute infinite loop (step budget slices it per tick)") {
    auto def = compile("main:\n  x = 0\n  while true:\n    x = x + 1\n  end\nend\n", Role::Defender);
    MatchConfig cfg;
    cfg.world = build_front_door();
    cfg.attacker_program = atk.get();
    cfg.defender_program = def.get();
    cfg.ticks_per_match = 30;
    MatchResult r = run_match(cfg);
    REQUIRE(r.ended_tick == 30);
    REQUIRE(r.log.back().kind == "match_ended");
  }
  SECTION("the defender example's inspect/wait loop") {
    auto def = compile(read_data("defender_example.arena"), Role::Defender);
    MatchConfig cfg;
    cfg.world = build_front_door();
    cfg.attacker_program = atk.get();
    cfg.defender_program = def.get();
    cfg.ticks_per_match = 100;
    MatchResult r = run_match(cfg);
    REQUIRE(r.ended_tick == 100);
    REQUIRE(r.log.back().kind == "match_ended");
  }
}

TEST_CASE("determinism: same config gives an identical log; the seed changes nothing", "[match]") {
  auto atk = compile(read_data("attacker_example.arena"), Role::Attacker);
  auto def = compile(read_data("defender_example.arena"), Role::Defender);
  MatchConfig cfg;
  cfg.world = open_world();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  cfg.ticks_per_match = 60;

  MatchResult a = run_match(cfg);
  MatchResult b = run_match(cfg);
  REQUIRE(a.log.size() == b.log.size());
  REQUIRE(a.log_hash == b.log_hash);

  cfg.seed = 987654321;
  MatchResult c = run_match(cfg);
  REQUIRE(c.log_hash == a.log_hash); // detection is deterministic: no RNG in resolution
  REQUIRE(c.attacker_objective_met == a.attacker_objective_met);
  REQUIRE(c.first_detection_tick == a.first_detection_tick);
}

// The attack chain the race tests share: foothold on web, reuse its
// credential on db, then exfil customers.db at the given rate.
std::string chain(const std::string& rate) {
  return "main:\n  r = exploit(web, \"http\", sqli)\n  c = loot(web)\n  l = login(db, \"mysql\", c)\n"
         "  x = exfil(db, \"customers.db\"" + rate + ")\nend\n";
}

const MatchEvent* row(const std::vector<MatchEvent>& log, const std::string& kind, const std::string& call) {
  for (const auto& e : log)
    if (e.kind == kind && e.call.name == call) return &e;
  return nullptr;
}

TEST_CASE("race (a): a quiet slow exfil is aborted by a defender hunting with inspect + kill_session",
          "[match][race]") {
  auto atk = compile(chain(", slow"), Role::Attacker);
  auto def = compile(
      "main:\n  while true:\n    r = inspect(db)\n    for s in r.sessions:\n      kill_session(s)\n    end\n"
      "    wait(1)\n  end\nend\n",
      Role::Defender);
  MatchConfig cfg;
  cfg.world = open_world();
  cfg.attacker_program = atk.get();
  cfg.ticks_per_match = 40;

  MatchResult alone = run_match(cfg);
  REQUIRE(alone.attacker_objective_met); // control: without the hunter, slow exfil works

  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);
  const MatchEvent* started = row(r.log, "action_started", "exfil");
  const MatchEvent* done = row(r.log, "action_completed", "exfil");
  const MatchEvent* killed = row(r.log, "action_completed", "kill_session");
  REQUIRE(started);
  REQUIRE(done);
  REQUIRE(killed);
  REQUIRE(r.first_detection_tick == -1); // slow exfil stays below every threshold
  REQUIRE(started->tick < killed->tick);
  REQUIRE(killed->tick < done->tick); // the kill landed mid-transfer
  REQUIRE_FALSE(done->delivered_result.as_result().success);
  REQUIRE(done->delivered_result.as_result().reason.find("aborted at completion") != std::string::npos);
  REQUIRE_FALSE(r.attacker_objective_met);
}

TEST_CASE("race (b): a fast exfil is detected but finishes before the isolate lands", "[match][race]") {
  auto atk = compile(chain(""), Role::Attacker);
  auto def = compile("setup:\n  enable_logging(db, \"network\")\nend\n\non alert(e):\n  isolate(db)\nend\n",
                     Role::Defender);
  MatchConfig cfg;
  cfg.world = open_world();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* started = row(r.log, "action_started", "exfil");
  const MatchEvent* done = row(r.log, "action_completed", "exfil");
  const MatchEvent* isolated = row(r.log, "action_completed", "isolate");
  REQUIRE(started);
  REQUIRE(done);
  REQUIRE(isolated);
  REQUIRE(r.first_detection_tick == started->tick); // large_transfer (100 >= 50) observed at start
  REQUIRE(done->tick < isolated->tick);
  REQUIRE(done->delivered_result.as_result().success);
  REQUIRE(r.attacker_objective_met);
}

TEST_CASE("race (c): an isolate that lands mid-flight aborts an exploit", "[match][race]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\nend\n", Role::Attacker);
  auto def = compile("main:\n  isolate(web)\nend\n", Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* started = row(r.log, "action_started", "exploit");
  const MatchEvent* done = row(r.log, "action_completed", "exploit");
  const MatchEvent* isolated = row(r.log, "action_completed", "isolate");
  REQUIRE(started);
  REQUIRE(done);
  REQUIRE(isolated);
  REQUIRE(started->resolution.trace.front().passed); // web was reachable when the exploit began
  REQUIRE(started->tick < isolated->tick);
  REQUIRE(isolated->tick < done->tick);
  REQUIRE_FALSE(done->delivered_result.as_result().success);
  REQUIRE(done->resolution.trace.size() == 1);
  REQUIRE(done->resolution.trace[0].check == "completion");
  REQUIRE(r.final_world.sessions_on("web").empty());
}

TEST_CASE("zero-cost actions finish within the tick: log lines don't shift the timeline", "[match]") {
  const std::string plain = "main:\n  hs = scan(dmz)\n  r = exploit(web, \"http\", sqli)\n  wait(3)\n  c = loot(web)\nend\n";
  const std::string chatty =
      "main:\n  log(\"go\")\n  hs = scan(dmz)\n  h = find(hs, \"web\")\n  log(\"found\")\n"
      "  r = exploit(web, \"http\", sqli)\n  wait(0)\n  log(\"waiting\")\n  wait(3)\n  log(\"loot\")\n"
      "  c = loot(web)\n  log(\"done\")\nend\n";
  auto timeline = [](const std::string& src, bool expect_zero_cost) {
    auto atk = compile(src, Role::Attacker);
    MatchConfig cfg;
    cfg.world = build_front_door();
    cfg.attacker_program = atk.get();
    MatchResult r = run_match(cfg);
    std::vector<std::string> rows;
    std::map<std::string, int> zero_cost_started;
    for (const auto& e : r.log) {
      if (e.kind != "action_started" && e.kind != "action_completed") continue;
      const bool zero = e.call.name == "log" || e.call.name == "find" ||
                        (e.call.name == "wait" && e.call.args[0].as_int() == 0);
      if (zero) {
        if (e.kind == "action_started") zero_cost_started[e.call.name] = e.tick;
        else REQUIRE(zero_cost_started[e.call.name] == e.tick); // completed in the same tick
        continue;
      }
      rows.push_back(std::to_string(e.tick) + " " + e.kind + " " + e.call.name);
    }
    REQUIRE(zero_cost_started.empty() != expect_zero_cost);
    return rows;
  };
  REQUIRE(timeline(chatty, true) == timeline(plain, false));
}

TEST_CASE("the defender example's block(e.source) now cuts the attacker off", "[match]") {
  auto atk = compile(
      "main:\n  r = exploit(web, \"http\", sqli)\n  c = loot(web)\n  wait(3)\n"
      "  r2 = exploit(web, \"http\", sqli)\nend\n",
      Role::Attacker);
  auto def = compile(read_data("defender_example.arena"), Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  cfg.ticks_per_match = 40;
  MatchResult r = run_match(cfg);

  // loot trips the decoy -> decoy_used -> handler blocks e.source ("internet").
  REQUIRE(row(r.log, "action_completed", "block") != nullptr);
  int exploits = 0;
  const MatchEvent* second = nullptr;
  for (const auto& e : r.log)
    if (e.kind == "action_started" && e.call.name == "exploit" && exploits++ == 1) second = &e;
  REQUIRE(second != nullptr);
  REQUIRE(second->tick > row(r.log, "action_completed", "block")->tick);
  bool firewall_denied = false;
  for (const auto& t : second->resolution.trace) firewall_denied |= t.check == "firewall" && !t.passed;
  REQUIRE(firewall_denied);
}

TEST_CASE("match_ended is a system row on the tick of the last activity", "[match]") {
  auto atk = compile("main:\n  log(\"hi\")\n  wait(3)\nend\n", Role::Attacker);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  MatchResult r = run_match(cfg);
  REQUIRE(r.log.back().kind == "match_ended");
  REQUIRE(r.log.back().fiber.role == FiberRole::System);
  REQUIRE(r.log.back().tick == 3); // wait(3) delivered and main finished at tick 3
  REQUIRE(r.log[r.log.size() - 2].tick == 3);
}

// Ruling #7: actions completing on the SAME tick complete simultaneously -
// all re-checked against one world, then all effects applied.
TEST_CASE("same tick: an exploit and an isolate completing together both take effect", "[match][simultaneous]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\nend\n", Role::Attacker);
  auto def = compile("main:\n  wait(1)\n  isolate(web)\nend\n", Role::Defender); // isolate: tick 1 -> 2
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* exploit = row(r.log, "action_completed", "exploit");
  const MatchEvent* isolate = row(r.log, "action_completed", "isolate");
  REQUIRE(exploit);
  REQUIRE(isolate);
  REQUIRE(exploit->tick == 2);
  REQUIRE(isolate->tick == 2);
  // Both were re-checked against the same pre-isolate world: web was still reachable.
  REQUIRE(exploit->delivered_result.as_result().success);
  REQUIRE(exploit->resolution.trace.empty()); // no "aborted at completion" row
  REQUIRE(r.final_world.sessions_on("web").size() == 1);
  // ...and the isolate also landed.
  REQUIRE_FALSE(r.final_world.reachable_from_internet("web"));
}

TEST_CASE("same tick: a defender read sees the world before that tick's effects", "[match][simultaneous]") {
  auto atk = compile("main:\n  r = exploit(web, \"http\", sqli)\nend\n", Role::Attacker);
  auto def = compile("main:\n  wait(1)\n  r = inspect(web)\n  log(r.sessions)\nend\n", Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* exploit = row(r.log, "action_completed", "exploit");
  const MatchEvent* inspect = row(r.log, "action_completed", "inspect");
  REQUIRE(exploit);
  REQUIRE(inspect);
  REQUIRE(exploit->tick == inspect->tick);
  REQUIRE(inspect->delivered_result.field("sessions")->as_list().empty()); // the new session isn't visible yet
  REQUIRE(r.final_world.sessions_on("web").size() == 1);
}

// content/samples/ are the review demos; keep them reproducing their races.
TEST_CASE("the content/samples race pairs reproduce races (a), (b) and (c)", "[match][samples]") {
  auto run_sample = [](const std::string& race, int ticks) {
    auto load = [](const std::string& name) {
      std::ifstream in(std::string(ARENA_SAMPLES_DIR) + "/" + name, std::ios::binary);
      REQUIRE(in.good());
      std::ostringstream ss;
      ss << in.rdbuf();
      return ss.str();
    };
    auto atk = compile(load("race_" + race + "_attacker.arena"), Role::Attacker);
    auto def = compile(load("race_" + race + "_defender.arena"), Role::Defender);
    MatchConfig cfg;
    cfg.world = build_front_door();
    cfg.attacker_program = atk.get();
    cfg.defender_program = def.get();
    cfg.ticks_per_match = ticks;
    return run_match(cfg);
  };
  auto aborted = [](const MatchResult& r, const std::string& action) {
    const MatchEvent* done = row(r.log, "action_completed", action);
    REQUIRE(done);
    return !done->resolution.trace.empty() && done->resolution.trace[0].check == "completion";
  };

  MatchResult a = run_sample("a", 12);
  REQUIRE(aborted(a, "exfil"));
  REQUIRE_FALSE(a.attacker_objective_met);
  REQUIRE(a.first_detection_tick == -1);

  MatchResult b = run_sample("b", 200);
  REQUIRE_FALSE(aborted(b, "exfil"));
  REQUIRE(b.attacker_objective_met);
  REQUIRE(b.first_detection_tick >= 0);

  MatchResult c = run_sample("c", 200);
  REQUIRE(aborted(c, "exploit"));
  REQUIRE(c.final_world.sessions_on("web").empty());
}

// ---------------------------------------------------------------------------
// Phase 4b - the vantage in a timed match
// ---------------------------------------------------------------------------

namespace {
const MatchEvent* nth_row(const std::vector<MatchEvent>& log, const std::string& kind, int n) {
  for (const auto& e : log)
    if (e.kind == kind && n-- == 0) return &e;
  return nullptr;
}
} // namespace

TEST_CASE("vantage loss: kill_session on web aborts an in-flight action from web and resets the vantage",
          "[match][pivot]") {
  auto atk = compile("main:\n  wait(1)\n  r = exploit(db, \"mysql\", sqli)\n  p = probe(web, \"http\")\nend\n",
                     Role::Attacker);
  auto def = compile("main:\n  r = inspect(web)\n  for s in r.sessions:\n    kill_session(s)\n  end\nend\n",
                     Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.world.find_service(*cfg.world.find_host("db"), "mysql")->vuln = "sqli";
  cfg.world.sessions.push_back(Session{0, "web", "www-data", "user", "exploit", true});
  cfg.world.vantage = Vantage{"web", 0, ""};
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* started = row(r.log, "action_started", "exploit");
  REQUIRE(started);
  REQUIRE(started->tick == 1);
  REQUIRE(started->resolution.vantage == "web"); // launched from web, completes at tick 3

  const MatchEvent* lost = nth_row(r.log, "vantage_changed", 0);
  REQUIRE(lost);
  REQUIRE(lost->tick == 2); // kill_session lands
  REQUIRE(lost->detail == "vantage on web lost (no session on web) - attacker acts from internet");

  const MatchEvent* done = row(r.log, "action_completed", "exploit");
  REQUIRE(done->tick == 3);
  REQUIRE(done->resolution.trace.size() == 1);
  REQUIRE(done->resolution.trace[0].check == "completion");
  REQUIRE(done->resolution.trace[0].detail == "aborted at completion (tick 3): vantage lost (no session on web)");
  REQUIRE(r.final_world.sessions_on("db").empty());
  REQUIRE(r.final_world.vantage.host == "internet");

  // The next STARTED trace says where the attacker now acts from, and why.
  const MatchEvent* probe = row(r.log, "action_started", "probe");
  REQUIRE(probe->resolution.vantage == "internet");
  REQUIRE(probe->resolution.trace[0].check == "vantage");
  REQUIRE(probe->resolution.trace[0].detail == "acting from internet (vantage on web lost)");
}

TEST_CASE("same tick: a pivot and a kill_session of its session completing together both take effect",
          "[match][pivot][simultaneous]") {
  auto atk = compile("main:\n  wait(1)\n  pivot(web)\n  p = probe(db, \"mysql\")\nend\n", Role::Attacker);
  auto def = compile("main:\n  r = inspect(web)\n  for s in r.sessions:\n    kill_session(s)\n  end\nend\n",
                     Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.world.sessions.push_back(Session{0, "web", "www-data", "user", "exploit", true});
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);

  const MatchEvent* pivot = row(r.log, "action_completed", "pivot");
  const MatchEvent* kill = row(r.log, "action_completed", "kill_session");
  REQUIRE(pivot->tick == 2);
  REQUIRE(kill->tick == 2);
  // Pass 1 checked both against the same world: the session was alive, so the pivot succeeds...
  REQUIRE(pivot->delivered_result.as_result().success);
  REQUIRE(pivot->resolution.trace.empty());
  // ...and pass 2 applied both, in fiber order: the vantage moved to web, then was lost.
  REQUIRE(nth_row(r.log, "vantage_changed", 0)->detail == "attacker now acts from web");
  REQUIRE(nth_row(r.log, "vantage_changed", 1)->detail ==
          "vantage on web lost (no session on web) - attacker acts from internet");
  REQUIRE(nth_row(r.log, "vantage_changed", 1)->tick == 2);
  REQUIRE(r.final_world.vantage.host == "internet");
  const MatchEvent* probe = row(r.log, "action_started", "probe");
  REQUIRE(probe->resolution.vantage == "internet");
  REQUIRE(probe->resolution.trace[0].detail == "acting from internet (vantage on web lost)");
}

TEST_CASE("isolating the vantage host also loses the vantage", "[match][pivot]") {
  auto atk = compile("main:\n  wait(2)\n  p = probe(db, \"mysql\")\nend\n", Role::Attacker);
  auto def = compile("main:\n  isolate(web)\nend\n", Role::Defender);
  MatchConfig cfg;
  cfg.world = build_front_door();
  cfg.world.sessions.push_back(Session{0, "web", "www-data", "user", "exploit", true});
  cfg.world.vantage = Vantage{"web", 0, ""};
  cfg.attacker_program = atk.get();
  cfg.defender_program = def.get();
  MatchResult r = run_match(cfg);
  REQUIRE(nth_row(r.log, "vantage_changed", 0)->detail ==
          "vantage on web lost (web is cut off from the internet) - attacker acts from internet");
  REQUIRE(r.final_world.sessions_on("web").size() == 1); // the session lives on; the channel is gone
  REQUIRE(row(r.log, "action_started", "probe")->resolution.vantage == "internet");
}

TEST_CASE("samples (d) and (e): a pivot through a flat network wins; segmentation stops it", "[match][samples][pivot]") {
  auto load = [](const std::string& name) {
    std::ifstream in(std::string(ARENA_SAMPLES_DIR) + "/" + name, std::ios::binary);
    REQUIRE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
  };
  auto atk = compile(load("pivot_attacker.arena"), Role::Attacker);
  auto run = [&](const std::string& defender, uint64_t seed) {
    auto def = compile(load(defender), Role::Defender);
    MatchConfig cfg;
    cfg.world = build_front_door();
    cfg.attacker_program = atk.get();
    cfg.defender_program = def.get();
    cfg.seed = seed;
    return run_match(cfg);
  };

  MatchResult d = run("flat_defender.arena", 1);
  REQUIRE(d.attacker_objective_met);
  REQUIRE(d.first_detection_tick == 0); // the perimeter saw the exploit; it didn't matter
  REQUIRE(nth_row(d.log, "vantage_changed", 0)->detail == "attacker now acts from web");
  const MatchEvent* login = row(d.log, "action_started", "login");
  REQUIRE(login->resolution.vantage == "web");
  REQUIRE(login->resolution.result.as_result().success);

  MatchResult e = run("segmented_defender.arena", 1);
  REQUIRE_FALSE(e.attacker_objective_met);
  REQUIRE(e.final_world.vantage.host == "web"); // the pivot itself still worked
  const MatchEvent* blocked = row(e.log, "action_started", "login");
  REQUIRE(blocked->resolution.vantage == "web");
  bool denied_from_web = false;
  for (const auto& t : blocked->resolution.trace)
    denied_from_web |= t.check == "firewall" && !t.passed &&
                       t.detail == "from web: denied by rule (web -> db:3306) at dmz -> db";
  REQUIRE(denied_from_web);
  REQUIRE_FALSE(row(e.log, "action_completed", "exfil")->delivered_result.as_result().success);

  // Determinism over a pivot match: same hash twice; the seed changes nothing.
  REQUIRE(run("flat_defender.arena", 1).log_hash == d.log_hash);
  REQUIRE(run("flat_defender.arena", 424242).log_hash == d.log_hash);
  REQUIRE(run("segmented_defender.arena", 99).log_hash == e.log_hash);
}
