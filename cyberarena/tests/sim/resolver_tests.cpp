#include <catch2/catch_test_macros.hpp>

#include "core/sim/resolver.h"

using namespace arena;

namespace {

Value host_handle(const World& w, const std::string& id) {
  const Host* h = w.find_host(id);
  REQUIRE(h != nullptr);
  return Value::make_handle("host", h->handle_id);
}

bool trace_has(const Resolution& r, const std::string& check, bool passed) {
  for (const auto& row : r.trace)
    if (row.check == check) return row.passed == passed;
  return false;
}

} // namespace

TEST_CASE("scan returns every host reachable from the given segment, sorted by handle id",
          "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);
  Resolution r = resolve(w, Role::Attacker, ActionCall{"scan", {Value::symbol("dmz")}}, rng);
  REQUIRE(r.result.kind() == ValueKind::List);
  const auto& hosts = r.result.as_list();
  REQUIRE(hosts.size() == 3); // web, db, fileserver - all transitively reachable from dmz
  for (size_t i = 1; i < hosts.size(); ++i) REQUIRE(hosts[i - 1].as_handle().id < hosts[i].as_handle().id);
  REQUIRE(r.events.size() == 1);
  REQUIRE(r.events[0].kind == "scan_detected");
  REQUIRE(r.events[0].observed); // perimeter scans are always observable

  Resolution bad = resolve(w, Role::Attacker, ActionCall{"scan", {Value::symbol("nope")}}, rng);
  REQUIRE(bad.result.kind() == ValueKind::List);
  REQUIRE(bad.result.as_list().empty());
  REQUIRE_FALSE(bad.trace.empty());
  REQUIRE_FALSE(bad.trace[0].passed);
}

TEST_CASE("exploit succeeds against the exposed, vulnerable web host", "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);
  ActionCall call{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}};
  Resolution r = resolve(w, Role::Attacker, call, rng);
  REQUIRE(r.result.kind() == ValueKind::Result);
  REQUIRE(r.result.as_result().success);
  REQUIRE(trace_has(r, "reachable", true));
  REQUIRE(trace_has(r, "vulnerable", true));
  REQUIRE(trace_has(r, "firewall", true));
  REQUIRE(w.find_host("web")->compromised_state == CompromiseState::Compromised);
  REQUIRE(w.sessions_on("web").size() == 1);
}

TEST_CASE("property A: a failed exploit's trace shows exactly how far it got", "[sim][resolver]") {
  World w = build_front_door();
  // Give db a matching vuln so it passes "vulnerable" - db has no firewall
  // allow rule at all, so this isolates the firewall row as the failure,
  // reproducing the phase prompt's own worked example exactly: reachable
  // YES, vulnerable YES, firewall NO, detected YES/NO.
  w.find_host("db")->services[0].vuln = "sqli";

  Rng rng(1);
  ActionCall call{"exploit", {host_handle(w, "db"), Value::str("mysql"), Value::symbol("sqli")}};
  Resolution r = resolve(w, Role::Attacker, call, rng);

  REQUIRE(r.trace.size() == 4); // reachable, vulnerable, firewall, detected - stops right there
  REQUIRE(r.trace[0].check == "reachable");
  REQUIRE(r.trace[0].passed);
  REQUIRE(r.trace[1].check == "vulnerable");
  REQUIRE(r.trace[1].passed);
  REQUIRE(r.trace[2].check == "firewall");
  REQUIRE_FALSE(r.trace[2].passed); // no allow rule for db -> default deny
  REQUIRE(r.trace[3].check == "detected"); // still computed - the attempt still made noise
  REQUIRE_FALSE(r.result.as_result().success);
  REQUIRE(w.find_host("db")->compromised_state == CompromiseState::Clean); // no effects on failure
}

TEST_CASE("exploit fails cleanly against an unreachable/unknown host", "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);
  ActionCall call{"exploit", {Value::make_handle("host", 999), Value::str("http"), Value::symbol("sqli")}};
  Resolution r = resolve(w, Role::Attacker, call, rng);
  REQUIRE_FALSE(r.result.as_result().success);
  REQUIRE(trace_has(r, "reachable", false));
}

TEST_CASE("login fails by default against db (not exposed to the internet)", "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);
  ActionCall call{"login",
                  {host_handle(w, "db"), Value::str("mysql"), Value::make_handle("credential", 0)}};
  Resolution r = resolve(w, Role::Attacker, call, rng);
  REQUIRE_FALSE(r.result.as_result().success);
  REQUIRE(trace_has(r, "firewall", false));
}

TEST_CASE("credential reuse: a secret looted from web is valid_on db's mysql service",
          "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);

  // Simulate a defender (or Phase 4 lateral movement) opening db up, so this
  // test isolates credential validity as the only remaining variable.
  resolve(w, Role::Defender, ActionCall{"allow", {Value::symbol("internet"), Value::symbol("db"),
                                                  Value::integer(3306)}},
         rng);

  // Foothold on web, then loot its credential.
  resolve(w, Role::Attacker,
         ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);
  Resolution loot = resolve(w, Role::Attacker, ActionCall{"loot", {host_handle(w, "web")}}, rng);
  REQUIRE(loot.result.kind() == ValueKind::Handle);
  REQUIRE(loot.result.as_handle().type == "credential");
  REQUIRE(loot.result.as_handle().id >= 0);

  Resolution login_ok = resolve(
      w, Role::Attacker,
      ActionCall{"login", {host_handle(w, "db"), Value::str("mysql"), loot.result}}, rng);
  REQUIRE(login_ok.result.as_result().success);

  // A fresh/wrong credential (id -1 - "nothing of value") fails, with the
  // right trace: it never gets past account_exists.
  Resolution login_bad = resolve(
      w, Role::Attacker,
      ActionCall{"login", {host_handle(w, "db"), Value::str("mysql"), Value::make_handle("credential", -1)}},
      rng);
  REQUIRE_FALSE(login_bad.result.as_result().success);
  REQUIRE(trace_has(login_bad, "account_exists", false));
}

TEST_CASE("decoy: looting a decoy file always generates a 100%-confidence decoy_used event",
          "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);

  resolve(w, Role::Defender,
         ActionCall{"plant_decoy", {Value::symbol("web"), Value::symbol("creds")}}, rng);
  resolve(w, Role::Attacker,
         ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);
  Resolution loot = resolve(w, Role::Attacker, ActionCall{"loot", {host_handle(w, "web")}}, rng);

  REQUIRE(loot.result.as_handle().id == -1); // the attacker took the bait, not the real credential
  REQUIRE(loot.events.size() == 1);
  REQUIRE(loot.events[0].kind == "decoy_used");
  REQUIRE(loot.events[0].confidence == 100);
  REQUIRE(loot.events[0].observed); // always observable regardless of logging
}

TEST_CASE("defender actions: patch, remove, isolate, backup/restore, kill_session",
          "[sim][resolver]") {
  World w = build_front_door();
  Rng rng(1);

  SECTION("patch clears a service's vuln") {
    REQUIRE(w.find_host("web")->services[0].vuln.has_value());
    Resolution r = resolve(w, Role::Defender,
                           ActionCall{"patch", {Value::symbol("web"), Value::str("http")}}, rng);
    REQUIRE(r.result.as_result().success);
    REQUIRE_FALSE(w.find_host("web")->services[0].vuln.has_value());
  }

  SECTION("remove deletes a named file, fails cleanly if absent") {
    Resolution ok = resolve(w, Role::Defender,
                            ActionCall{"remove", {Value::symbol("db"), Value::str("customers.db")}}, rng);
    REQUIRE(ok.result.as_result().success);
    REQUIRE(w.find_host("db")->files.empty());
    Resolution missing = resolve(
        w, Role::Defender, ActionCall{"remove", {Value::symbol("db"), Value::str("customers.db")}}, rng);
    REQUIRE_FALSE(missing.result.as_result().success);
  }

  SECTION("isolate cuts a host off from the graph, breaking reachability") {
    REQUIRE(w.reachable_from_internet("fileserver"));
    resolve(w, Role::Defender, ActionCall{"isolate", {Value::symbol("fileserver")}}, rng);
    REQUIRE_FALSE(w.reachable_from_internet("fileserver"));
    // isolating one host never disturbs another segment's reachability.
    REQUIRE(w.reachable_from_internet("db"));
  }

  SECTION("backup then restore undoes an attacker's file removal") {
    resolve(w, Role::Defender, ActionCall{"backup", {Value::symbol("db")}}, rng);
    w.find_host("db")->files.clear();
    REQUIRE(w.find_host("db")->files.empty());
    Resolution r = resolve(w, Role::Defender, ActionCall{"restore", {Value::symbol("db")}}, rng);
    REQUIRE(r.result.as_result().success);
    REQUIRE_FALSE(w.find_host("db")->files.empty());
  }

  SECTION("restore fails cleanly without a prior backup") {
    Resolution r = resolve(w, Role::Defender, ActionCall{"restore", {Value::symbol("db")}}, rng);
    REQUIRE_FALSE(r.result.as_result().success);
  }

  SECTION("kill_session marks a session no longer alive") {
    resolve(w, Role::Attacker,
           ActionCall{"exploit", {host_handle(w, "web"), Value::str("http"), Value::symbol("sqli")}}, rng);
    REQUIRE(w.sessions_on("web").size() == 1);
    Resolution insp = resolve(w, Role::Defender, ActionCall{"inspect", {Value::symbol("web")}}, rng);
    const auto sessions = insp.result.field("sessions")->as_list();
    REQUIRE(sessions.size() == 1);
    Resolution killed = resolve(w, Role::Defender, ActionCall{"kill_session", {sessions[0]}}, rng);
    REQUIRE(killed.result.as_result().success);
    REQUIRE(w.sessions_on("web").empty());
  }
}
