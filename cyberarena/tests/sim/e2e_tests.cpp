#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <string>

#include "core/api.h"
#include "core/lang/interpreter.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/sim/resolver.h"
#include "core/sim/sim_host.h"
#include "core/sim/symbols.h"

using namespace arena;

namespace {

std::string read_data(const std::string& name) {
  std::ifstream in(std::string(ARENA_TEST_DATA_DIR) + "/" + name, std::ios::binary);
  REQUIRE(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

const Resolution* find_resolution(const SimRunResult& r, const std::string& name, int occurrence = 0) {
  int seen = 0;
  for (size_t i = 0; i < r.actions.size(); ++i) {
    if (r.actions[i].name == name) {
      if (seen == occurrence) return &r.resolutions[i];
      ++seen;
    }
  }
  return nullptr;
}

} // namespace

TEST_CASE("the attacker example runs end-to-end against the real world", "[sim][e2e]") {
  World world = build_front_door();
  SimRunResult r = run_program_sim(read_data("attacker_example.arena"), Role::Attacker, world, 1);
  const std::string first_error = r.errors.empty() ? std::string("(no errors)") : r.errors[0].message;
  INFO(first_error);
  REQUIRE(r.ok);

  // Phase 4b: from the internet only web is visible...
  const Resolution* scan = find_resolution(r, "scan");
  REQUIRE(scan != nullptr);
  REQUIRE(scan->result.as_list().size() == 1);

  const Resolution* exploit = find_resolution(r, "exploit");
  REQUIRE(exploit != nullptr);
  REQUIRE(exploit->result.as_result().success); // web:80 is open by default

  // ...after pivot(web) the inside of the (flat) network shows up.
  const Resolution* pivot = find_resolution(r, "pivot");
  REQUIRE(pivot != nullptr);
  REQUIRE(pivot->result.as_result().success);
  const Resolution* inside = find_resolution(r, "scan", 1);
  REQUIRE(inside != nullptr);
  REQUIRE(inside->result.as_list().size() == 3);

  // db is not exposed to the internet, but internal traffic is allowed by
  // default, so the reused credential works from web.
  const Resolution* login = find_resolution(r, "login");
  REQUIRE(login != nullptr);
  REQUIRE(login->result.as_result().success);
  bool from_web = false;
  for (const auto& row : login->trace)
    if (row.check == "firewall" && row.passed && row.detail.find("from web") != std::string::npos) from_web = true;
  REQUIRE(from_web);
  const Resolution* exfil = find_resolution(r, "exfil");
  REQUIRE(exfil != nullptr);
  REQUIRE(exfil->result.as_result().success);
}

TEST_CASE("the attacker example is stopped by segmentation: deny(web, db, 3306) hides db even from web",
          "[sim][e2e]") {
  World world = build_front_door();
  world.firewall_rules.push_back(FirewallRule{"web", "db", 3306, false});
  SimRunResult r = run_program_sim(read_data("attacker_example.arena"), Role::Attacker, world, 1);
  REQUIRE(r.ok);
  REQUIRE(find_resolution(r, "pivot")->result.as_result().success);
  const Resolution* inside = find_resolution(r, "scan", 1);
  REQUIRE(inside != nullptr);
  REQUIRE(inside->result.as_list().size() == 2); // web, fileserver: db's only port is denied from web

  // find() comes back empty, so login has no host to reach.
  const Resolution* login = find_resolution(r, "login");
  REQUIRE(login != nullptr);
  REQUIRE_FALSE(login->result.as_result().success);
  REQUIRE_FALSE(login->trace.front().passed);
  REQUIRE(login->trace.front().check == "reachable");
  REQUIRE(find_resolution(r, "exfil") == nullptr);
}

TEST_CASE("the attacker example's chain succeeds end-to-end once db is opened up", "[sim][e2e]") {
  World world = build_front_door();
  world.firewall_rules.push_back(FirewallRule{"internet", "db", 3306, true});
  SimRunResult r = run_program_sim(read_data("attacker_example.arena"), Role::Attacker, world, 1);
  REQUIRE(r.ok);
  const Resolution* login = find_resolution(r, "login");
  REQUIRE(login != nullptr);
  REQUIRE(login->result.as_result().success);
  const Resolution* exfil = find_resolution(r, "exfil");
  REQUIRE(exfil != nullptr);
  REQUIRE(exfil->result.as_result().success);
}

TEST_CASE("the defender example's setup produces its intended world effects", "[sim][e2e]") {
  std::vector<Diagnostic> diags;
  const std::string src = read_data("defender_example.arena");
  const std::vector<Token> tokens = lex(src, diags);
  const std::unique_ptr<Program> program = parse(tokens, diags);
  const std::vector<Diagnostic> checked = check(*program, Role::Defender, sim_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());
  REQUIRE(diags.empty());

  World world = build_front_door();
  SimActionHost host(world, Role::Defender, 1);
  Interpreter interp(*program, host);
  auto errors = interp.run_setup();
  REQUIRE(errors.empty());

  // deny(internet, db, any); allow(internet, web, 80) - both appended.
  REQUIRE(world.match_firewall_rule("internet", "db", 3306) != nullptr);
  REQUIRE_FALSE(world.match_firewall_rule("internet", "db", 3306)->allow);
  REQUIRE(world.logging_enabled("web", "http"));
  REQUIRE(std::any_of(world.find_host("web")->files.begin(), world.find_host("web")->files.end(),
                      [](const File& f) { return f.is_decoy; }));
  REQUIRE(world.backups.count("db") == 1);
}

TEST_CASE("the defender example's decoy_used handler fires end-to-end via an injected event",
          "[sim][e2e]") {
  const std::string src = read_data("defender_example.arena");
  std::vector<Diagnostic> diags;
  const std::vector<Token> tokens = lex(src, diags);
  const std::unique_ptr<Program> program = parse(tokens, diags);
  REQUIRE(check(*program, Role::Defender, sim_symbols()).empty());

  World world = build_front_door();
  SimActionHost host(world, Role::Defender, 1);
  Interpreter interp(*program, host);
  REQUIRE(interp.run_setup().empty()); // plants the decoy on web, among other things

  // An attacker trips the decoy - resolve it directly (as tools/run_ast's
  // narrative would show it) to get a real Event, then inject it exactly as
  // SPEC_SIM.md §5 shapes an `on alert(e)` value.
  const long long web_id = world.find_host("web")->handle_id;
  Rng atk_rng(1);
  resolve(world, Role::Attacker,
         ActionCall{"exploit", {Value::make_handle("host", web_id), Value::str("http"), Value::symbol("sqli")}},
         atk_rng);
  Resolution loot =
      resolve(world, Role::Attacker, ActionCall{"loot", {Value::make_handle("host", web_id)}}, atk_rng);
  REQUIRE(loot.events.size() == 1);
  REQUIRE(loot.events[0].kind == "decoy_used");
  REQUIRE(loot.events[0].observed);

  Result event_fields;
  event_fields.set("kind", Value::symbol(loot.events[0].kind));
  event_fields.set("host", Value::make_handle("host", web_id));
  event_fields.set("service", Value::str(loot.events[0].service));
  event_fields.set("source", Value::symbol(loot.events[0].source));
  event_fields.set("confidence", Value::integer(loot.events[0].confidence));
  Value event_value = Value::make_result(event_fields);

  auto errors = interp.run_event("alert", event_value);
  REQUIRE(errors.empty());

  bool saw_block = false;
  for (const auto& a : interp.actions())
    if (a.name == "block") saw_block = true;
  REQUIRE(saw_block); // on alert(e): if e.kind == decoy_used: block(e.source)
}

TEST_CASE("determinism: the attacker example run twice against a fresh world with the same seed "
         "produces identical traces and events",
         "[sim][e2e]") {
  const std::string src = read_data("attacker_example.arena");
  auto run = [&]() {
    World world = build_front_door();
    return run_program_sim(src, Role::Attacker, world, 7);
  };
  SimRunResult a = run();
  SimRunResult b = run();
  REQUIRE(a.ok == b.ok);
  REQUIRE(a.actions.size() == b.actions.size());
  REQUIRE(a.resolutions.size() == b.resolutions.size());
  for (size_t i = 0; i < a.resolutions.size(); ++i) {
    REQUIRE(a.resolutions[i].trace.size() == b.resolutions[i].trace.size());
    for (size_t j = 0; j < a.resolutions[i].trace.size(); ++j) {
      REQUIRE(a.resolutions[i].trace[j].passed == b.resolutions[i].trace[j].passed);
      REQUIRE(a.resolutions[i].trace[j].detail == b.resolutions[i].trace[j].detail);
    }
    REQUIRE(a.resolutions[i].events.size() == b.resolutions[i].events.size());
    for (size_t j = 0; j < a.resolutions[i].events.size(); ++j)
      REQUIRE(a.resolutions[i].events[j].observed == b.resolutions[i].events[j].observed);
  }
}
