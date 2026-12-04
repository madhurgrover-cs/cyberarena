#include "core/sim/world.h"

#include <algorithm>
#include <deque>
#include <unordered_map>
#include <unordered_set>

namespace arena {

Host* World::find_host(const std::string& id) {
  for (auto& h : hosts)
    if (h.id == id) return &h;
  return nullptr;
}
const Host* World::find_host(const std::string& id) const {
  for (const auto& h : hosts)
    if (h.id == id) return &h;
  return nullptr;
}

Host* World::host_by_handle(long long handle_id) {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= hosts.size()) return nullptr;
  return &hosts[static_cast<size_t>(handle_id)];
}
const Host* World::host_by_handle(long long handle_id) const {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= hosts.size()) return nullptr;
  return &hosts[static_cast<size_t>(handle_id)];
}

Credential* World::credential_by_handle(long long handle_id) {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= credentials.size()) return nullptr;
  return &credentials[static_cast<size_t>(handle_id)];
}
const Credential* World::credential_by_handle(long long handle_id) const {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= credentials.size()) return nullptr;
  return &credentials[static_cast<size_t>(handle_id)];
}

Session* World::session_by_handle(long long handle_id) {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= sessions.size()) return nullptr;
  return &sessions[static_cast<size_t>(handle_id)];
}
const Session* World::session_by_handle(long long handle_id) const {
  if (handle_id < 0 || static_cast<size_t>(handle_id) >= sessions.size()) return nullptr;
  return &sessions[static_cast<size_t>(handle_id)];
}

const Segment* World::find_segment(const std::string& id) const {
  for (const auto& s : segments)
    if (s.id == id) return &s;
  return nullptr;
}

Service* World::find_service(Host& host, const std::string& name) const {
  for (auto& s : host.services)
    if (s.name == name) return &s;
  return nullptr;
}
const Service* World::find_service(const Host& host, const std::string& name) const {
  for (const auto& s : host.services)
    if (s.name == name) return &s;
  return nullptr;
}

bool World::graph_reachable(const std::string& from_segment, const std::string& to_segment) const {
  if (from_segment == to_segment) return true;
  std::unordered_set<std::string> visited{from_segment};
  std::deque<std::string> queue{from_segment};
  while (!queue.empty()) {
    const std::string cur = queue.front();
    queue.pop_front();
    // Fixed iteration order: links are visited in their stored (insertion)
    // order, which is itself deterministic - see build_front_door().
    for (const auto& link : links) {
      std::string next;
      if (link.a == cur) next = link.b;
      else if (link.b == cur) next = link.a;
      else continue;
      if (next == to_segment) return true;
      if (visited.insert(next).second) queue.push_back(next);
    }
  }
  return false;
}

bool World::reachable_from_internet(const std::string& host_id) const {
  const Host* h = find_host(host_id);
  if (!h) return false;
  return graph_reachable("internet", h->segment);
}

std::vector<std::string> World::segment_path(const std::string& from_segment,
                                            const std::string& to_segment) const {
  std::unordered_map<std::string, std::string> parent{{from_segment, ""}};
  std::deque<std::string> queue{from_segment};
  while (!queue.empty() && !parent.count(to_segment)) {
    const std::string cur = queue.front();
    queue.pop_front();
    for (const auto& link : links) { // stored order: deterministic tie-breaks
      const std::string next = link.a == cur ? link.b : link.b == cur ? link.a : std::string();
      if (!next.empty() && parent.emplace(next, cur).second) queue.push_back(next);
    }
  }
  if (!parent.count(to_segment)) return {};
  std::vector<std::string> path;
  for (std::string s = to_segment; !s.empty(); s = parent[s]) path.push_back(s);
  std::reverse(path.begin(), path.end());
  return path;
}

std::string World::segment_of(const std::string& endpoint) const {
  const Host* h = find_host(endpoint);
  return h ? h->segment : endpoint;
}

std::string World::vantage_problem(const std::string& host, long long session) const {
  if (host == "internet") return "";
  const Session* s = session_by_handle(session);
  if (!s || !s->alive || s->host != host) return "no session on " + host;
  if (!reachable_from_internet(host)) return host + " is cut off from the internet";
  return "";
}

void World::refresh_vantage() {
  if (vantage_problem(vantage.host, vantage.session).empty()) return;
  vantage = Vantage{"internet", -1, vantage.host};
}

const FirewallRule* World::match_firewall_rule(const std::string& src,
                                                const std::string& dst_host_id, int port) const {
  const Host* dst_host = find_host(dst_host_id);
  const std::string dst_segment = dst_host ? dst_host->segment : std::string();
  const Host* src_host = find_host(src);
  for (const auto& rule : firewall_rules) {
    const bool src_ok = rule.src == "any" || rule.src == src || (src_host && rule.src == src_host->segment);
    const bool dst_ok = rule.dst == "any" || rule.dst == dst_host_id ||
                        (!dst_segment.empty() && rule.dst == dst_segment);
    const bool port_ok = !rule.port.has_value() || *rule.port == port;
    if (src_ok && dst_ok && port_ok) return &rule;
  }
  return nullptr; // no rule: the caller applies the boundary default
}

std::optional<int> World::log_threshold(const std::string& host_id, const std::string& service) const {
  for (const auto& sink : log_sinks)
    if (sink.enabled && sink.host == host_id && sink.service == service) return sink.threshold;
  return std::nullopt;
}

bool World::logging_enabled(const std::string& host_id, const std::string& service) const {
  return log_threshold(host_id, service).has_value();
}

std::vector<long long> World::credentials_on(const std::string& host_id) const {
  std::vector<long long> ids;
  for (size_t i = 0; i < credentials.size(); ++i)
    if (credentials[i].found_on == host_id) ids.push_back(static_cast<long long>(i));
  std::sort(ids.begin(), ids.end());
  return ids;
}

std::vector<long long> World::sessions_on(const std::string& host_id) const {
  std::vector<long long> ids;
  for (size_t i = 0; i < sessions.size(); ++i)
    if (sessions[i].host == host_id && sessions[i].alive) ids.push_back(static_cast<long long>(i));
  std::sort(ids.begin(), ids.end());
  return ids;
}

World build_front_door() {
  World w;

  w.segments = {
    {"internet", "Internet"},
    {"dmz", "DMZ"},
    {"db", "DB segment"},
    {"fileserver", "Fileserver segment"},
  };
  w.links = {
    {"internet", "dmz"},
    {"dmz", "db"},
    {"db", "fileserver"},
  };

  Host web;
  web.id = "web";
  web.name = "web";
  web.segment = "dmz";
  web.handle_id = 0;
  web.services = {Service{"http", 80, "Apache 2.4.7", std::string("sqli"), true}};
  web.files = {File{"config.php", "medium", false}};
  w.hosts.push_back(web);

  Host db;
  db.id = "db";
  db.name = "db";
  db.segment = "db";
  db.handle_id = 1;
  db.services = {Service{"mysql", 3306, "MySQL 5.5", std::nullopt, true}};
  db.files = {File{"customers.db", "high", false}};
  db.users = {"app_db_user", "root"};
  w.hosts.push_back(db);

  Host fs;
  fs.id = "fileserver";
  fs.name = "fileserver";
  fs.segment = "fileserver";
  fs.handle_id = 2;
  fs.services = {Service{"ssh", 22, "OpenSSH 7.2", std::nullopt, true}};
  fs.files = {File{"/backup/config.old", "low", false}};
  w.hosts.push_back(fs);

  // The credential a real attacker finds on web: valid on db's mysql
  // service, letting `login(db, "mysql", creds)` succeed via reuse once
  // reachability/firewall allow it - see SPEC_SIM.md §1.
  w.credentials.push_back(Credential{"app_db_user", "S3cretPass!", {"mysql"}, "web"});

  // Base firewall: only web:80 is exposed by default; everything else is
  // default-deny (see SPEC_SIM.md §1 for why this is deliberate).
  w.firewall_rules.push_back(FirewallRule{"internet", "web", 80, true});

  return w;
}

} // namespace arena
