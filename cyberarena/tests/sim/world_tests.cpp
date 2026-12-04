#include <catch2/catch_test_macros.hpp>

#include <algorithm>

#include "core/sim/world.h"

using namespace arena;

TEST_CASE("build_front_door produces the expected topology", "[sim][world]") {
  World w = build_front_door();

  REQUIRE(w.segments.size() == 4);
  REQUIRE(w.find_segment("internet") != nullptr);
  REQUIRE(w.find_segment("dmz") != nullptr);
  REQUIRE(w.find_segment("db") != nullptr);
  REQUIRE(w.find_segment("fileserver") != nullptr);

  REQUIRE(w.hosts.size() == 3);
  const Host* web = w.find_host("web");
  const Host* db = w.find_host("db");
  const Host* fs = w.find_host("fileserver");
  REQUIRE(web != nullptr);
  REQUIRE(db != nullptr);
  REQUIRE(fs != nullptr);
  REQUIRE(web->segment == "dmz");
  REQUIRE(db->segment == "db");
  REQUIRE(fs->segment == "fileserver");

  // Handle ids are stable, 0-based, and match vector index (host_by_handle).
  REQUIRE(w.host_by_handle(web->handle_id) == web);
  REQUIRE(w.host_by_handle(db->handle_id) == db);
  REQUIRE(w.host_by_handle(fs->handle_id) == fs);
}

TEST_CASE("graph reachability is a real transitive BFS query, ignoring the firewall",
          "[sim][world]") {
  World w = build_front_door();

  // internet reaches every internal segment, however many hops away -
  // reachability is pure topology (the firewall is a separate, later check;
  // see resolver_tests.cpp's property-A test for how the two combine).
  REQUIRE(w.graph_reachable("internet", "dmz"));
  REQUIRE(w.graph_reachable("internet", "db"));
  REQUIRE(w.graph_reachable("internet", "fileserver"));
  REQUIRE(w.reachable_from_internet("web"));
  REQUIRE(w.reachable_from_internet("db"));
  REQUIRE(w.reachable_from_internet("fileserver"));

  // A segment with no path at all is unreachable - proven here by cutting
  // the one edge into "fileserver" (this is exactly isolate()'s own effect;
  // see resolver_tests.cpp for the action-level version of this).
  w.links.erase(std::remove_if(w.links.begin(), w.links.end(),
                               [](const Link& l) { return l.a == "fileserver" || l.b == "fileserver"; }),
               w.links.end());
  REQUIRE_FALSE(w.graph_reachable("internet", "fileserver"));
  // db and dmz remain reachable - cutting one segment's link doesn't disturb
  // the rest of the graph.
  REQUIRE(w.graph_reachable("internet", "db"));
}

TEST_CASE("firewall: ordered rules, first-match-wins, default-deny", "[sim][world]") {
  World w = build_front_door();

  // Base world: web:80 is explicitly allowed; everything else default-denies.
  const FirewallRule* r = w.match_firewall_rule("internet", "web", 80);
  REQUIRE(r != nullptr);
  REQUIRE(r->allow);
  REQUIRE(w.match_firewall_rule("internet", "db", 3306) == nullptr); // no rule -> default deny

  // First match wins: add an allow, THEN a deny for the exact same
  // (src, dst, port) - the earlier (allow) rule is still what governs.
  w.firewall_rules.push_back(FirewallRule{"internet", "db", 3306, true});
  w.firewall_rules.push_back(FirewallRule{"internet", "db", 3306, false});
  const FirewallRule* r2 = w.match_firewall_rule("internet", "db", 3306);
  REQUIRE(r2 != nullptr);
  REQUIRE(r2->allow); // the allow rule, added first, wins over the later deny
}
