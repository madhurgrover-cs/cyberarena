#pragma once

// The Phase 3 world model: a small FIXED network (see SPEC_SIM.md §1 for the
// exact topology). Plain structs, one hardcoded builder (build_front_door()).
// No procedural generation, no file loading - that is a later phase.
//
// core/sim/ may depend on core/lang/ (for Value, used by resolver.h); it must
// never depend on anything outside core/ (no networking, no GUI, no
// <iostream> - see CMakeLists.txt's layering comment).

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace arena {

struct Segment {
  std::string id;
  std::string name;
};

// An undirected reachability edge between two segment ids.
struct Link {
  std::string a;
  std::string b;
};

// Ordered; first full match (src, dst, port) wins; no match => the boundary's
// default (SPEC_SIM.md §4: from the internet deny, internal allow).
// `port == std::nullopt` means "any port". `src`/`dst` are matched against a
// segment id, a host id, or the literal "any" - see World::firewall_allows.
struct FirewallRule {
  std::string src;
  std::string dst;
  std::optional<int> port;
  bool allow = false;
};

struct Service {
  std::string name;
  int port = 0;
  std::string version;
  std::optional<std::string> vuln; // a vuln id (e.g. "sqli"), or none
  bool exposed = true;
  bool up = true; // false while patch() is in flight (SPEC_SIM.md §4 start-phase exceptions)
};

struct File {
  std::string name;
  std::string sensitivity; // "low" | "medium" | "high" - informational only
  bool is_decoy = false;
};

// found_on = the id of the host this credential was discoverable on, so
// `loot` can find it without every Host needing its own credential list.
struct Credential {
  std::string user;
  std::string secret;
  std::vector<std::string> valid_on; // service names this credential works on
  std::string found_on;
};

struct Session {
  long long id = 0;
  std::string host;
  std::string user;
  std::string privilege;
  std::string established_by; // "exploit" | "login"
  bool alive = true;
};

// The defender's visibility switch: an event on (host, service) is only
// observable if a matching sink is enabled AND the triggering action's noise
// is >= threshold (see SPEC_SIM.md §3 - Phase 4a made this a deterministic
// comparison, no RNG).
struct LogSink {
  std::string host;
  std::string service;
  bool enabled = true;
  int threshold = 50; // default when enable_logging(...) doesn't name one
};

enum class CompromiseState { Clean, Compromised };

// Phase 4b: the attacker's single vantage - the host it acts from (SPEC_SIM.md
// §2b). Remote actions are evaluated from here; it rides on one specific
// session and is lost (reset to the internet) when that session dies or the
// host is cut off from the internet.
struct Vantage {
  std::string host = "internet"; // "internet" or a host id
  long long session = -1;        // the session on `host` it rides on; -1 on the internet
  std::string lost;              // host of a vantage lost since the attacker last reported it
};

struct Host {
  std::string id;
  std::string name;
  std::string segment;
  long long handle_id = 0; // stable numeric id -> Value::make_handle("host", ...)
  std::vector<Service> services;
  std::vector<File> files;
  std::vector<std::string> users; // login's account_exists check reads this
  CompromiseState compromised_state = CompromiseState::Clean;
};

// A small fixed network. Entities that need a stable numeric handle id
// (hosts, credentials, sessions) live in an index-addressed vector - the
// vector index IS the handle id, so Value::make_handle(type, id) resolves in
// O(1) via World::host_by_handle/credential_by_handle/session_by_handle.
class World {
 public:
  std::vector<Segment> segments;
  std::vector<Link> links;
  std::vector<FirewallRule> firewall_rules;
  std::vector<Host> hosts;
  std::vector<Credential> credentials;
  std::vector<Session> sessions;
  std::vector<LogSink> log_sinks;
  std::unordered_map<std::string, std::vector<File>> backups; // host id -> snapshot
  Vantage vantage;

  Host* find_host(const std::string& id);
  const Host* find_host(const std::string& id) const;
  Host* host_by_handle(long long handle_id);
  const Host* host_by_handle(long long handle_id) const;

  Credential* credential_by_handle(long long handle_id);
  const Credential* credential_by_handle(long long handle_id) const;

  Session* session_by_handle(long long handle_id);
  const Session* session_by_handle(long long handle_id) const;

  const Segment* find_segment(const std::string& id) const;

  Service* find_service(Host& host, const std::string& name) const;
  const Service* find_service(const Host& host, const std::string& name) const;

  // Pure graph connectivity (BFS over `links`), ignoring the firewall
  // entirely. Both ids are segment ids.
  bool graph_reachable(const std::string& from_segment, const std::string& to_segment) const;

  // Convenience: graph_reachable("internet", host.segment) - every attacker
  // action's "reachable" precondition (see SPEC_SIM.md's "acts from the
  // internet" convention).
  bool reachable_from_internet(const std::string& host_id) const;

  // The shortest link path between two segment ids, both ends included (a
  // one-element path when they're equal); empty if not connected. BFS over
  // `links` in stored order, so ties always break the same way.
  std::vector<std::string> segment_path(const std::string& from_segment, const std::string& to_segment) const;

  // A host id's segment, or the id itself for a segment name like "internet".
  std::string segment_of(const std::string& endpoint) const;

  // Why a vantage on (host, session) is not usable, or "" if it is: it needs
  // that session alive on that host and a link path from it to the internet.
  std::string vantage_problem(const std::string& host, long long session) const;

  // Resets an unusable vantage to the internet, noting the lost host.
  void refresh_vantage();

  // Ordered first-match-wins evaluation. A rule's src matches `src` (a host
  // id or "internet") or the segment of host `src`; its dst matches the
  // target host or its segment. Returns the matched rule, or nullptr when no
  // rule matches (the caller applies the default - see SPEC_SIM.md §4).
  const FirewallRule* match_firewall_rule(const std::string& src, const std::string& dst_host_id,
                                          int port) const;

  bool logging_enabled(const std::string& host_id, const std::string& service) const;

  // The threshold of the enabled sink matching (host_id, service) exactly, or
  // nullopt if none is enabled - see SPEC_SIM.md §3. An event's noise must be
  // >= this to be observed; this IS logging_enabled's answer plus the number
  // needed to make that call deterministically (no RNG - see reviews/
  // phase4a-review.md).
  std::optional<int> log_threshold(const std::string& host_id, const std::string& service) const;

  // Credentials with found_on == host_id, excluding none (decoys are Files,
  // never Credentials - see loot's resolver logic).
  std::vector<long long> credentials_on(const std::string& host_id) const;

  std::vector<long long> sessions_on(const std::string& host_id) const;

  long long next_session_id() const { return static_cast<long long>(sessions.size()); }
};

// The one hardcoded network for this phase - see SPEC_SIM.md §1.
World build_front_door();

} // namespace arena
