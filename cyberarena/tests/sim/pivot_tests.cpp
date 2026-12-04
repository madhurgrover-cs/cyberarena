// Phase 4b: the attacker's vantage, reachability from it, and internal
// firewall rules (SPEC_SIM.md §2b, §4).
#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "core/sim/resolver.h"

using namespace arena;

namespace {

Value host_handle(const World& w, const std::string& id) {
  const Host* h = w.find_host(id);
  REQUIRE(h != nullptr);
  return Value::make_handle("host", h->handle_id);
}

const TraceRow* row(const Resolution& r, const std::string& check) {
  for (const auto& t : r.trace)
    if (t.check == check) return &t;
  return nullptr;
}

bool contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

// The Front Door world with the attacker already holding a session on web.
World with_web_session() {
  World w = build_front_door();
  w.sessions.push_back(Session{0, "web", "www-data", "user", "exploit", true});
  return w;
}

ActionCall login_db(const World& w) {
  return ActionCall{"login", {host_handle(w, "db"), Value::str("mysql"), Value::make_handle("credential", 0)}};
}

} // namespace

TEST_CASE("reachability from the vantage: db is unreachable from the internet, reachable from web",
          "[sim][pivot]") {
  Rng rng(1);
  World w = with_web_session();

  Resolution outside = resolve(w, Role::Attacker, login_db(w), rng);
  REQUIRE_FALSE(outside.result.as_result().success);
  REQUIRE(row(outside, "reachable")->passed); // a link path exists...
  const TraceRow* fw = row(outside, "firewall");
  REQUIRE_FALSE(fw->passed); // ...but the perimeter default-denies it
  REQUIRE(contains(fw->detail, "from internet"));
  REQUIRE(contains(fw->detail, "default deny at the internet boundary"));

  w.vantage = Vantage{"web", 0, ""};
  Resolution inside = resolve(w, Role::Attacker, login_db(w), rng);
  REQUIRE(inside.result.as_result().success);
  REQUIRE(contains(row(inside, "reachable")->detail, "db reachable from web"));
  REQUIRE(contains(row(inside, "firewall")->detail, "from web"));
  REQUIRE(contains(row(inside, "firewall")->detail, "internal traffic allowed by default"));
  REQUIRE(w.sessions_on("db").size() == 1);
}

TEST_CASE("an internal deny(web, db, 3306) blocks an attack from web", "[sim][pivot]") {
  Rng rng(1);
  World w = with_web_session();
  w.vantage = Vantage{"web", 0, ""};
  resolve(w, Role::Defender,
          ActionCall{"deny", {Value::symbol("web"), Value::symbol("db"), Value::integer(3306)}}, rng);

  Resolution r = resolve(w, Role::Attacker, login_db(w), rng);
  REQUIRE_FALSE(r.result.as_result().success);
  const TraceRow* fw = row(r, "firewall");
  REQUIRE_FALSE(fw->passed);
  REQUIRE(fw->detail == "from web: denied by rule (web -> db:3306) at dmz -> db");
  REQUIRE(w.sessions_on("db").empty());

  // A segment-level rule works the same way: deny(dmz, db, any).
  World seg = with_web_session();
  seg.vantage = Vantage{"web", 0, ""};
  resolve(seg, Role::Defender,
          ActionCall{"deny", {Value::symbol("dmz"), Value::symbol("db"), Value::symbol("any")}}, rng);
  REQUIRE_FALSE(resolve(seg, Role::Attacker, login_db(seg), rng).result.as_result().success);
}

TEST_CASE("attacker events name the vantage as their source", "[sim][pivot]") {
  Rng rng(1);
  World w = with_web_session();
  w.vantage = Vantage{"web", 0, ""};
  Resolution r = resolve(
      w, Role::Attacker, ActionCall{"probe", {host_handle(w, "db"), Value::str("mysql")}}, rng);
  REQUIRE(r.events.size() == 1);
  REQUIRE(r.events[0].source == "web");
}

TEST_CASE("pivot succeeds with a session on the host and fails without one", "[sim][pivot]") {
  Rng rng(1);
  World bare = build_front_door();
  const ActionCall pivot_web{"pivot", {Value::symbol("web")}};
  Resolution no = resolve(bare, Role::Attacker, pivot_web, rng);
  REQUIRE_FALSE(no.result.as_result().success);
  REQUIRE(row(no, "reachable")->passed);
  REQUIRE_FALSE(row(no, "has_session")->passed);
  REQUIRE(row(no, "has_session")->detail == "no foothold on web");
  REQUIRE(no.events.empty()); // no session, no movement, no noise
  REQUIRE(bare.vantage.host == "internet");

  World w = with_web_session();
  Resolution yes = start_action(w, Role::Attacker, pivot_web, rng);
  REQUIRE(yes.tick_cost == 1);
  REQUIRE(w.vantage.host == "internet"); // START applies nothing
  REQUIRE(yes.events.size() == 1);
  REQUIRE(yes.events[0].kind == "lateral_movement");
  REQUIRE(yes.events[0].host == "web");
  REQUIRE_FALSE(yes.events[0].observed); // no sink on web/network
  complete_action(w, Role::Attacker, pivot_web, yes, 1);
  REQUIRE(yes.result.as_result().success);
  REQUIRE(w.vantage.host == "web");
  REQUIRE(w.vantage.session == 0);
}

TEST_CASE("lateral_movement is low noise: seen only by a sensitive network sink on the host", "[sim][pivot]") {
  Rng rng(1);
  World w = with_web_session();
  resolve(w, Role::Defender, ActionCall{"enable_logging", {Value::symbol("web"), Value::str("network")}}, rng);
  Resolution quiet = resolve(w, Role::Attacker, ActionCall{"pivot", {Value::symbol("web")}}, rng);
  REQUIRE_FALSE(quiet.events[0].observed); // noise 10 < default threshold 50

  World s = with_web_session();
  resolve(s, Role::Defender,
          ActionCall{"enable_logging", {Value::symbol("web"), Value::str("network"), Value::integer(10)}}, rng);
  REQUIRE(resolve(s, Role::Attacker, ActionCall{"pivot", {Value::symbol("web")}}, rng).events[0].observed);
}

TEST_CASE("scan visibility depends on the vantage: the inside is invisible from outside", "[sim][pivot]") {
  Rng rng(1);
  auto names = [](const World& w, const Resolution& r) {
    std::vector<std::string> out;
    for (const auto& v : r.result.as_list()) out.push_back(w.host_by_handle(v.as_handle().id)->id);
    return out;
  };
  const ActionCall scan{"scan", {Value::symbol("dmz")}};

  World w = with_web_session();
  Resolution outside = resolve(w, Role::Attacker, scan, rng);
  REQUIRE(names(w, outside) == std::vector<std::string>{"web"});
  REQUIRE(row(outside, "visible")->detail == "from internet: 1 host(s) visible; hidden: db, fileserver");

  resolve(w, Role::Attacker, ActionCall{"pivot", {Value::symbol("web")}}, rng);
  Resolution inside = resolve(w, Role::Attacker, scan, rng);
  REQUIRE(names(w, inside) == std::vector<std::string>{"web", "db", "fileserver"});

  // Segmentation hides db again from web.
  resolve(w, Role::Defender, ActionCall{"deny", {Value::symbol("dmz"), Value::symbol("db"), Value::symbol("any")}},
          rng);
  REQUIRE(names(w, resolve(w, Role::Attacker, scan, rng)) == std::vector<std::string>{"web", "fileserver"});
}

TEST_CASE("ruling #8 revisited: exfil depends on the specific session on the target it started with",
          "[sim][pivot][twophase]") {
  Rng rng(1);
  World w = build_front_door();
  w.sessions.push_back(Session{0, "db", "app_db_user", "user", "login", true});
  w.sessions.push_back(Session{1, "db", "app_db_user", "user", "login", true});
  const ActionCall exfil{"exfil", {Value::symbol("db"), Value::str("customers.db"), Value::symbol("slow")}};
  Resolution r = start_action(w, Role::Attacker, exfil, rng);
  REQUIRE(r.session == 0); // the lowest live session on db

  resolve(w, Role::Defender, ActionCall{"kill_session", {Value::make_handle("session", 0)}}, rng);
  REQUIRE(w.sessions_on("db").size() == 1); // session 1 still alive...
  complete_action(w, Role::Attacker, exfil, r, 5);
  REQUIRE_FALSE(r.result.as_result().success); // ...but not the one this transfer rides on
  REQUIRE(r.trace.back().detail == "aborted at completion (tick 5): no foothold on db (session 0 is gone)");
}
