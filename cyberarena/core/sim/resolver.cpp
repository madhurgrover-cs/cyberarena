#include "core/sim/resolver.h"

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

namespace arena {

namespace {

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

Value result_value(bool success, bool detected, std::string reason,
                   std::vector<std::pair<std::string, Value>> fields = {}) {
  Result r;
  r.success = success;
  r.detected = detected;
  r.reason = std::move(reason);
  r.fields = std::move(fields);
  return Value::make_result(std::move(r));
}

// A "host" argument arrives as a Handle("host", id) when it came from
// scan()/find() or an injected event's `host` field, or as a bare Symbol/Str
// when the program names it directly by its world vocabulary (e.g.
// `enable_logging(web, "http")`, `backup(db)`). Both forms resolve here.
Host* resolve_host_arg(World& w, const Value& v) {
  if (v.kind() == ValueKind::Handle) {
    if (v.as_handle().type != "host") return nullptr;
    return w.host_by_handle(v.as_handle().id);
  }
  if (v.kind() == ValueKind::Symbol || v.kind() == ValueKind::Str) return w.find_host(v.as_str());
  return nullptr;
}

// Like resolve_host_arg, but for places (deny/allow/block) that only need
// the endpoint's id string, not the Host entity itself - a firewall rule can
// legitimately name a segment ("internet") that has no Host at all.
std::string resolve_endpoint_id(World& w, const Value& v) {
  if (v.kind() == ValueKind::Handle && v.as_handle().type == "host") {
    if (Host* h = w.host_by_handle(v.as_handle().id)) return h->id;
    return {};
  }
  if (v.kind() == ValueKind::Symbol || v.kind() == ValueKind::Str) return v.as_str();
  return {};
}

std::optional<int> parse_port(const Value& v) {
  if (v.kind() == ValueKind::Int) return static_cast<int>(v.as_int());
  return std::nullopt; // the "any" symbol, or anything else -> any
}

// The well-known port a service name implies, independent of whether a
// Service entity by that name actually exists on the target - a firewall
// filters by port, and an attacker can aim at a port whether or not
// something answers (see SPEC_SIM.md §4). -1 = no well-known port.
int well_known_port(const std::string& service) {
  if (service == "http") return 80;
  if (service == "mysql") return 3306;
  if (service == "ssh") return 22;
  if (service == "smtp") return 25;
  return -1;
}

std::string join_path(const std::vector<std::string>& path) {
  std::string s;
  for (size_t i = 0; i < path.size(); ++i) s += (i ? " -> " : "") + path[i];
  return s;
}

// Phase 4b (SPEC_SIM.md §2b): the "reachable" row of a remote attacker
// action - a link path from the vantage's segment to the target's.
bool reachable_from_vantage(const World& w, const Host* h, std::string& detail) {
  const std::string& from = w.vantage.host;
  if (!h) {
    detail = "host not reachable (or unknown)";
    return false;
  }
  const std::vector<std::string> path = w.segment_path(w.segment_of(from), h->segment);
  detail = path.empty() ? "host not reachable: no link path from " + from + " to " + h->id
                        : h->id + " reachable from " + from + " (path " + join_path(path) + ")";
  return !path.empty();
}

// Traffic from the vantage to host `to` on `port`, checked at every segment
// boundary on the path (SPEC_SIM.md §4). Rules match the traffic's origin and
// final target, so the first matching rule decides at every boundary; with
// no match each boundary applies its default: leaving the internet = deny,
// internal = allow. A target in the vantage's own segment crosses none.
bool firewall_allows(const World& w, const Host& to, int port, std::string& detail) {
  const std::string& from = w.vantage.host;
  const std::string src = "from " + from + ": ";
  if (port < 0) {
    detail = src + "unknown service has no well-known port -- treated as blocked";
    return false;
  }
  const std::vector<std::string> path = w.segment_path(w.segment_of(from), to.segment);
  if (path.size() < 2) {
    detail = src + "same segment as " + to.id + ", no firewall boundary";
    return true;
  }
  const std::string flow = from + " -> " + to.id + ":" + std::to_string(port);
  if (const FirewallRule* r = w.match_firewall_rule(from, to.id, port)) {
    detail = src + (r->allow ? "allowed" : "denied") + " by rule (" + r->src + " -> " + r->dst + ":" +
             (r->port ? std::to_string(*r->port) : "any") + ") at " + path[0] + " -> " + path[1];
    return r->allow;
  }
  for (size_t i = 0; i + 1 < path.size(); ++i)
    if (path[i] == "internet") {
      detail = src + "no rule for " + flow + " -- default deny at the internet boundary (" + path[i] + " -> " +
               path[i + 1] + ")";
      return false;
    }
  detail = src + "no rule for " + flow + " -- internal traffic allowed by default (" + join_path(path) + ")";
  return true;
}

// What scan shows: the vantage itself, or a host with a link path from the
// vantage whose firewall lets at least one of its service ports through.
bool visible_from_vantage(const World& w, const Host& h) {
  if (h.id == w.vantage.host) return true;
  std::string ignored;
  if (!reachable_from_vantage(w, &h, ignored)) return false;
  for (const auto& svc : h.services)
    if (firewall_allows(w, h, svc.port, ignored)) return true;
  return false;
}

// Outbound (host -> internet) check for exfil. First matching any-port rule
// wins; unlike inbound, egress is default-ALLOW (see SPEC_SIM.md §4).
bool egress_allows(const World& w, const Host& h, std::string& detail) {
  for (const auto& r : w.firewall_rules) {
    if (r.port.has_value()) continue;
    const bool src_ok = r.src == "any" || r.src == h.id || r.src == h.segment;
    const bool dst_ok = r.dst == "any" || r.dst == "internet";
    if (src_ok && dst_ok) {
      detail = std::string(r.allow ? "egress allowed" : "egress denied") + " by rule (" + r.src + " -> " +
               r.dst + ":any)";
      return r.allow;
    }
  }
  detail = "no egress rule for " + h.id + " -> internet -- default allow";
  return true;
}

// ---------------------------------------------------------------------------
// Detection (property B) - see SPEC_SIM.md §3.
//
// Phase 4a: detection is a DETERMINISTIC threshold comparison, not a rolled
// probability - an action's noise is observed iff a matching LogSink is
// enabled AND noise >= that sink's threshold. No Rng is consulted here (it
// stays threaded through resolve()'s own signature for contract fidelity /
// possible future use, but this function no longer takes one) - this makes a
// full match reproducible AND learnable: a player can reason about whether an
// action will be seen, not just estimate its odds. See reviews/
// phase4a-review.md.
// ---------------------------------------------------------------------------

struct DetectionOutcome {
  Event event;
  TraceRow row;
};

DetectionOutcome detect(World& w, std::string kind, std::string host, std::string service, int noise,
                        bool always_observable) {
  Event e;
  e.kind = std::move(kind);
  e.host = std::move(host);
  e.service = std::move(service);
  e.source = w.vantage.host; // where the attacker acted from (Phase 4b)

  if (always_observable) {
    e.confidence = 100;
    e.observed = true;
    return {e, {"detected", true, "always observable (perimeter/decoy)"}};
  }

  e.confidence = noise;
  const std::optional<int> threshold = w.log_threshold(e.host, e.service);
  if (!threshold.has_value()) {
    e.observed = false;
    return {e, {"detected", false,
               "no log sink enabled for " + e.host + "/" + e.service + " -- undetected"}};
  }

  e.observed = noise >= *threshold;
  std::string detail = "noise " + std::to_string(noise) + (e.observed ? " >= threshold " : " < threshold ") +
                       std::to_string(*threshold) + " -> " + (e.observed ? "YES" : "NO");
  return {e, {"detected", e.observed, std::move(detail)}};
}

// ---------------------------------------------------------------------------
// Attacker actions
// ---------------------------------------------------------------------------

Resolution resolve_scan(World& w, const ActionCall& call) {
  Resolution res;
  res.tick_cost = 1;
  const std::string segment = call.args.empty() ? std::string() : call.args[0].as_str();
  const Segment* seg = w.find_segment(segment);
  const bool exists = seg != nullptr;
  res.trace.push_back({"segment_exists", exists,
                       exists ? "segment '" + segment + "' found" : "no segment named '" + segment + "'"});
  if (!exists) {
    res.result = Value::make_list({});
    return res;
  }

  std::vector<std::string> reachable_segments{segment};
  for (const auto& s : w.segments)
    if (s.id != segment && w.graph_reachable(segment, s.id)) reachable_segments.push_back(s.id);
  std::sort(reachable_segments.begin(), reachable_segments.end());

  // Phase 4b: only hosts visible from the vantage - the inside of the network
  // is invisible from outside (SPEC_SIM.md §4).
  std::vector<Value> found;
  std::string hidden;
  for (const auto& h : w.hosts) {
    if (std::find(reachable_segments.begin(), reachable_segments.end(), h.segment) ==
        reachable_segments.end())
      continue;
    if (visible_from_vantage(w, h)) found.push_back(Value::make_handle("host", h.handle_id));
    else hidden += (hidden.empty() ? "" : ", ") + h.id;
  }
  res.trace.push_back({"visible", true,
                       "from " + w.vantage.host + ": " + std::to_string(found.size()) + " host(s) visible" +
                           (hidden.empty() ? std::string() : "; hidden: " + hidden)});
  std::sort(found.begin(), found.end(),
           [](const Value& a, const Value& b) { return a.as_handle().id < b.as_handle().id; });
  res.result = Value::make_list(found);

  auto d = detect(w, "scan_detected", "", "", 0, true);
  res.events.push_back(d.event);
  res.trace.push_back(d.row);
  return res;
}

Resolution resolve_probe(World& w, const ActionCall& call) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string service_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();

  auto finish = [&](bool success, const std::string& reason,
                    std::vector<std::pair<std::string, Value>> fields) {
    auto d = detect(w, "probe_detected", host_id, service_name, 25, false);
    res.events.push_back(d.event);
    res.trace.push_back(d.row);
    res.result = result_value(success, d.event.observed, reason, std::move(fields));
    return res;
  };

  std::string reach_detail;
  const bool reach = reachable_from_vantage(w, h, reach_detail);
  res.trace.push_back({"reachable", reach, reach_detail});
  if (!reach) return finish(false, "unreachable", {});

  std::string fwdetail;
  const bool fw = firewall_allows(w, *h, well_known_port(service_name), fwdetail);
  res.trace.push_back({"firewall", fw, fwdetail});
  if (!fw) return finish(false, fwdetail, {});

  Service* svc = w.find_service(*h, service_name);
  const bool svc_ok = svc != nullptr && svc->up;
  res.trace.push_back({"service_exists", svc_ok,
                       svc_ok ? "found " + service_name + " on " + host_id
                       : svc  ? "service '" + service_name + "' on " + host_id + " is down (being patched)"
                              : "no service '" + service_name + "' on " + host_id});
  if (!svc_ok) return finish(false, "no such service", {});

  std::vector<std::pair<std::string, Value>> fields;
  fields.emplace_back("vuln", svc->vuln.has_value() ? Value::symbol(*svc->vuln) : Value::nil());
  fields.emplace_back("version", Value::str(svc->version));
  return finish(true, "probed " + service_name + " on " + host_id, std::move(fields));
}

Resolution resolve_exploit(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 2;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string service_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  const std::string vuln = call.args.size() > 2 ? call.args[2].as_str() : std::string();

  auto finish = [&](bool success, const std::string& reason) {
    auto d = detect(w, "exploit_attempt", host_id, service_name, 50, false);
    res.events.push_back(d.event);
    res.trace.push_back(d.row);
    res.result = result_value(success, d.event.observed, reason);
    return res;
  };

  std::string reach_detail;
  const bool reach = reachable_from_vantage(w, h, reach_detail);
  res.trace.push_back({"reachable", reach, reach_detail});
  if (!reach) return finish(false, "unreachable");

  // "vulnerable" combines service-exists and vuln-matches into one row - see
  // SPEC_SIM.md §4, matching the phase prompt's own worked trace example
  // exactly (reachable, vulnerable, firewall, detected).
  Service* svc = w.find_service(*h, service_name);
  const bool vulnerable = svc && svc->up && svc->vuln.has_value() && *svc->vuln == vuln;
  const std::string vdetail = !svc                    ? "no service '" + service_name + "' on " + host_id
                             : !svc->up               ? "service '" + service_name + "' is down (being patched)"
                             : !svc->vuln.has_value() ? "service '" + service_name + "' has no known vuln"
                             : vulnerable             ? "vulnerable to '" + vuln + "'"
                                                       : "vuln mismatch (host needs '" + *svc->vuln + "')";
  res.trace.push_back({"vulnerable", vulnerable, vdetail});
  if (!vulnerable) return finish(false, vdetail);

  std::string fwdetail;
  const bool fw = firewall_allows(w, *h, svc->port, fwdetail);
  res.trace.push_back({"firewall", fw, fwdetail});
  if (!fw) return finish(false, fwdetail);

  if (apply) {
    h->compromised_state = CompromiseState::Compromised;
    Session s;
    s.id = w.next_session_id();
    s.host = host_id;
    s.user = "www-data";
    s.privilege = "user";
    s.established_by = "exploit";
    w.sessions.push_back(s);
  }
  return finish(true, "exploited " + service_name + " on " + host_id);
}

Resolution resolve_login(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string service_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  Credential* cred = nullptr;
  if (call.args.size() > 2 && call.args[2].kind() == ValueKind::Handle &&
      call.args[2].as_handle().type == "credential")
    cred = w.credential_by_handle(call.args[2].as_handle().id);

  // Only a FAILED login makes noise (see SPEC_SIM.md §4) - a success emits
  // no event and no trailing "detected" row at all.
  auto fail = [&](const std::string& reason) {
    auto d = detect(w, "login_failed", host_id, service_name, 40, false);
    res.events.push_back(d.event);
    res.trace.push_back(d.row);
    res.result = result_value(false, d.event.observed, reason);
    return res;
  };

  std::string reach_detail;
  const bool reach = reachable_from_vantage(w, h, reach_detail);
  res.trace.push_back({"reachable", reach, reach_detail});
  if (!reach) return fail("unreachable");

  std::string fwdetail;
  const bool fw = firewall_allows(w, *h, well_known_port(service_name), fwdetail);
  res.trace.push_back({"firewall", fw, fwdetail});
  if (!fw) return fail(fwdetail);

  Service* svc = w.find_service(*h, service_name);
  const bool svc_ok = svc != nullptr && svc->up;
  res.trace.push_back({"service_exists", svc_ok,
                       svc_ok ? "found " + service_name + " on " + host_id
                       : svc  ? "service '" + service_name + "' on " + host_id + " is down (being patched)"
                              : "no service '" + service_name + "' on " + host_id});
  if (!svc_ok) return fail("no such service");

  const bool acct_ok =
      cred && std::find(h->users.begin(), h->users.end(), cred->user) != h->users.end();
  const std::string acct_detail = !cred ? "invalid credential"
                                 : acct_ok ? "'" + cred->user + "' is a known account on " + host_id
                                          : "'" + cred->user + "' is not a known account on " + host_id;
  res.trace.push_back({"account_exists", acct_ok, acct_detail});
  if (!acct_ok) return fail(acct_detail);

  const bool cred_ok =
      std::find(cred->valid_on.begin(), cred->valid_on.end(), service_name) != cred->valid_on.end();
  res.trace.push_back({"credential_valid", cred_ok,
                       cred_ok ? "credential is valid on " + service_name
                              : "credential is not valid on " + service_name});
  if (!cred_ok) return fail("invalid credential for " + service_name);

  if (apply) {
    Session s;
    s.id = w.next_session_id();
    s.host = host_id;
    s.user = cred->user;
    s.privilege = "user";
    s.established_by = "login";
    w.sessions.push_back(s);
  }
  res.result = result_value(true, false, "logged into " + service_name + " on " + host_id);
  return res;
}

Resolution resolve_loot(World& w, const ActionCall& call) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();

  // Through the session on the target, over its own path to the internet - not from the vantage.
  const bool reach = h && w.reachable_from_internet(host_id);
  res.trace.push_back({"reachable", reach,
                       reach ? host_id + " has a path to the internet" : "host not reachable (or unknown)"});
  if (!reach) {
    res.result = Value::make_handle("credential", -1);
    return res;
  }

  const std::vector<long long> sessions = w.sessions_on(host_id);
  const bool has_session = !sessions.empty();
  res.trace.push_back({"has_session", has_session,
                       has_session ? "an active session exists on " + host_id
                                  : "no foothold on " + host_id});
  if (!has_session) {
    res.result = Value::make_handle("credential", -1);
    return res;
  }
  res.session = sessions.front(); // Phase 4b: depends on this specific session

  const bool has_decoy = std::any_of(h->files.begin(), h->files.end(), [](const File& f) { return f.is_decoy; });
  if (has_decoy) {
    auto d = detect(w, "decoy_used", host_id, "", 0, true);
    res.events.push_back(d.event);
    res.trace.push_back(d.row);
    res.result = Value::make_handle("credential", -1);
    return res;
  }

  const auto cred_ids = w.credentials_on(host_id);
  if (cred_ids.empty()) {
    res.trace.push_back({"has_loot", false, "nothing of value found on " + host_id});
    res.result = Value::make_handle("credential", -1);
    return res;
  }
  res.trace.push_back({"has_loot", true, "found a credential on " + host_id});

  auto d = detect(w, "loot", host_id, "files", 15, false);
  res.events.push_back(d.event);
  res.trace.push_back(d.row);
  res.result = Value::make_handle("credential", cred_ids.front());
  return res;
}

Resolution resolve_exfil(World& w, const ActionCall& call) {
  Resolution res;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string file_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  std::string rate = call.args.size() > 2 ? call.args[2].as_str() : "fast";
  if (rate != "fast" && rate != "slow") rate = "fast";
  res.tick_cost = (rate == "slow") ? 5 : 1;

  // Through the session on the target, over its own path to the internet - not from the vantage.
  const bool reach = h && w.reachable_from_internet(host_id);
  res.trace.push_back({"reachable", reach,
                       reach ? host_id + " has a path to the internet" : "host not reachable (or unknown)"});
  if (!reach) {
    res.result = result_value(false, false, "unreachable");
    return res;
  }

  const std::vector<long long> sessions = w.sessions_on(host_id);
  const bool has_session = !sessions.empty();
  res.trace.push_back({"has_session", has_session,
                       has_session ? "an active session exists on " + host_id
                                  : "no foothold on " + host_id});
  if (!has_session) {
    res.result = result_value(false, false, "no foothold");
    return res;
  }
  res.session = sessions.front(); // Phase 4b: depends on this specific session

  std::string egdetail;
  const bool egress = egress_allows(w, *h, egdetail);
  res.trace.push_back({"egress", egress, egdetail});
  if (!egress) {
    res.result = result_value(false, false, egdetail);
    return res;
  }

  const File* file = nullptr;
  for (const auto& f : h->files)
    if (f.name == file_name) { file = &f; break; }
  const bool file_ok = file != nullptr;
  res.trace.push_back(
      {"file_exists", file_ok, file_ok ? "found " + file_name : "no such file '" + file_name + "'"});
  if (!file_ok) {
    res.result = result_value(false, false, "file not found");
    return res;
  }

  DetectionOutcome d = file->is_decoy
                          ? detect(w, "decoy_used", host_id, "network", 0, true)
                          : detect(w, "large_transfer", host_id, "network", rate == "slow" ? 0 : 100, false);
  res.events.push_back(d.event);
  res.trace.push_back(d.row);
  res.result = result_value(true, d.event.observed, "exfiltrated " + file_name + " (" + rate + ")");
  return res;
}

// pivot(h) - Phase 4b (SPEC_SIM.md §2b): the attacker starts acting from h.
// Needs a live session on h, reached (like loot) over h's own path to the
// internet. Low noise; the lateral_movement event is keyed (h, "network").
Resolution resolve_pivot(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();

  const bool reach = h && w.reachable_from_internet(host_id);
  res.trace.push_back({"reachable", reach,
                       reach ? host_id + " has a path to the internet" : "host not reachable (or unknown)"});
  if (!reach) {
    res.result = result_value(false, false, "unreachable");
    return res;
  }

  const std::vector<long long> sessions = w.sessions_on(host_id);
  const bool has_session = !sessions.empty();
  res.trace.push_back({"has_session", has_session,
                       has_session ? "session " + std::to_string(sessions.front()) + " on " + host_id
                                   : "no foothold on " + host_id});
  if (!has_session) {
    res.result = result_value(false, false, "no foothold on " + host_id);
    return res;
  }
  res.session = sessions.front();

  if (apply) w.vantage = Vantage{host_id, sessions.front(), ""};
  auto d = detect(w, "lateral_movement", host_id, "network", 10, false);
  res.events.push_back(d.event);
  res.trace.push_back(d.row);
  res.result = result_value(true, d.event.observed, "now acting from " + host_id);
  return res;
}

// find(hosts, name) - carried over from Phase 1/2, not in this phase's own
// action list; a pure lookup over already-scanned data, no world touch, no
// trace. See reviews/phase3-review.md's deviations section.
Resolution resolve_find(World& w, const ActionCall& call) {
  Resolution res;
  Value out = Value::make_handle("host", -1);
  if (call.args.size() >= 2 && call.args[0].kind() == ValueKind::List) {
    const std::string want = call.args[1].as_str();
    for (const auto& item : call.args[0].as_list()) {
      if (item.kind() != ValueKind::Handle || item.as_handle().type != "host") continue;
      const Host* h = w.host_by_handle(item.as_handle().id);
      if (h && h->name == want) { out = item; break; }
    }
  }
  res.result = out;
  return res;
}

// h.open(port) - carried over from Phase 1/2 (a method call, bypasses the
// checker's action table entirely, unchanged). A lightweight local fact, not
// network traffic: no trace, no event.
Resolution resolve_open(World& w, const ActionCall& call) {
  Resolution res;
  const Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const long long port = call.args.size() > 1 && call.args[1].kind() == ValueKind::Int
                             ? call.args[1].as_int()
                             : -1;
  bool open = false;
  if (h) {
    for (const auto& s : h->services)
      if (s.exposed && s.up && s.port == port) { open = true; break; }
  }
  res.result = Value::boolean(open);
  return res;
}

// ---------------------------------------------------------------------------
// Defender actions - no detection row; defenders aren't surveilled here.
// ---------------------------------------------------------------------------

Resolution resolve_setrule(World& w, const ActionCall& call, bool allow, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  FirewallRule r;
  r.src = call.args.size() > 0 ? resolve_endpoint_id(w, call.args[0]) : "any";
  r.dst = call.args.size() > 1 ? resolve_endpoint_id(w, call.args[1]) : "any";
  r.port = call.args.size() > 2 ? parse_port(call.args[2]) : std::nullopt;
  r.allow = allow;
  if (apply) w.firewall_rules.push_back(r);
  res.trace.push_back({"rule_added", true,
                       std::string(allow ? "allow " : "deny ") + r.src + " -> " + r.dst + ":" +
                           (r.port ? std::to_string(*r.port) : "any")});
  res.result = result_value(true, false, "rule added");
  return res;
}

Resolution resolve_patch(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string service_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  Service* svc = h ? w.find_service(*h, service_name) : nullptr;
  const bool ok = svc != nullptr;
  res.trace.push_back({"service_exists", ok,
                       ok ? "found " + service_name + " on " + host_id
                         : "no service '" + service_name + "' on " + host_id});
  // Start-phase exception (SPEC_SIM.md §4): the service is down for the whole patch window.
  if (ok && !apply) svc->up = false;
  if (ok && apply) {
    svc->vuln.reset();
    svc->up = true;
  }
  res.result = result_value(ok, false, ok ? "patched " + service_name : "no such service");
  return res;
}

Resolution resolve_remove(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string file_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  bool found = false;
  if (h) {
    for (auto it = h->files.begin(); it != h->files.end(); ++it) {
      if (it->name == file_name) {
        if (apply) h->files.erase(it);
        found = true;
        break;
      }
    }
  }
  res.trace.push_back({"file_exists", found,
                       found ? "removed " + file_name + " from " + host_id
                            : "no such file '" + file_name + "' on " + host_id});
  res.result = result_value(found, false, found ? "removed" : "no such file");
  return res;
}

Resolution resolve_enable_logging(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string service_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  // Optional third argument: the sink's detection threshold (see
  // SPEC_SIM.md §3) - defaults to LogSink's own default (50) when omitted,
  // matching the two example programs' 2-arg calls unchanged.
  int threshold = 50;
  if (call.args.size() > 2 && call.args[2].kind() == ValueKind::Int)
    threshold = static_cast<int>(call.args[2].as_int());
  const bool ok = h != nullptr;
  res.trace.push_back({"host_exists", ok, ok ? "found " + host_id : "no such host"});
  if (ok && apply) {
    bool found = false;
    for (auto& sink : w.log_sinks) {
      if (sink.host == host_id && sink.service == service_name) {
        sink.enabled = true;
        sink.threshold = threshold;
        found = true;
        break;
      }
    }
    if (!found) w.log_sinks.push_back(LogSink{host_id, service_name, true, threshold});
  }
  res.result =
      result_value(ok, false, ok ? "logging enabled on " + host_id + "/" + service_name : "no such host");
  return res;
}

Resolution resolve_plant_decoy(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const std::string file_name = call.args.size() > 1 ? call.args[1].as_str() : std::string();
  const bool ok = h != nullptr;
  res.trace.push_back({"host_exists", ok, ok ? "found " + host_id : "no such host"});
  if (ok && apply) h->files.push_back(File{file_name, "low", true});
  res.result = result_value(ok, false, ok ? "decoy '" + file_name + "' planted on " + host_id : "no such host");
  return res;
}

Resolution resolve_investigate(const ActionCall& call) {
  Resolution res;
  res.tick_cost = 2;
  bool malicious = true; // default suspicious when no confidence field is present
  if (!call.args.empty()) {
    if (auto conf = call.args[0].field("confidence"); conf && conf->kind() == ValueKind::Int)
      malicious = conf->as_int() > 50;
  }
  res.trace.push_back({"judged", true, malicious ? "judged malicious" : "judged benign"});
  res.result = result_value(true, false, "investigated", {{"malicious", Value::boolean(malicious)}});
  return res;
}

Resolution resolve_inspect(World& w, const ActionCall& call) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const bool ok = h != nullptr;
  res.trace.push_back({"host_exists", ok, ok ? "found " + host_id : "no such host"});
  std::vector<Value> sessions;
  if (ok)
    for (auto id : w.sessions_on(host_id)) sessions.push_back(Value::make_handle("session", id));
  res.result = result_value(ok, false, ok ? "inspected " + host_id : "no such host",
                            {{"sessions", Value::make_list(sessions)}});
  return res;
}

Resolution resolve_block(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  const std::string source = call.args.empty() ? "any" : resolve_endpoint_id(w, call.args[0]);
  // Inserted at the FRONT so it overrides earlier allows (first-match-wins),
  // and in both directions so it also cuts outbound traffic to `source`.
  if (apply)
    w.firewall_rules.insert(w.firewall_rules.begin(), {FirewallRule{source, "any", std::nullopt, false},
                                                       FirewallRule{"any", source, std::nullopt, false}});
  res.trace.push_back({"rule_added", true, "blanket block of " + source + " (both directions)"});
  res.result = result_value(true, false, "blocked " + source);
  return res;
}

Resolution resolve_kill_session(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Session* s = nullptr;
  if (!call.args.empty() && call.args[0].kind() == ValueKind::Handle &&
      call.args[0].as_handle().type == "session")
    s = w.session_by_handle(call.args[0].as_handle().id);
  const bool ok = s && s->alive;
  res.trace.push_back(
      {"session_exists", ok, ok ? "found session " + std::to_string(s->id) : "no such session"});
  if (ok && apply) s->alive = false;
  res.result = result_value(ok, false, ok ? "session killed" : "no such session");
  return res;
}

Resolution resolve_isolate(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const bool ok = h != nullptr;
  res.trace.push_back({"host_exists", ok, ok ? "found " + h->id : "no such host"});
  if (ok && apply) {
    const std::string seg = h->segment;
    w.links.erase(std::remove_if(w.links.begin(), w.links.end(),
                                 [&](const Link& l) { return l.a == seg || l.b == seg; }),
                 w.links.end());
  }
  res.result = result_value(ok, false, ok ? "isolated " + h->id : "no such host");
  return res;
}

Resolution resolve_backup(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const bool ok = h != nullptr;
  res.trace.push_back({"host_exists", ok, ok ? "found " + h->id : "no such host"});
  if (ok && apply) w.backups[h->id] = h->files;
  res.result = result_value(ok, false, ok ? "backed up " + h->id : "no such host");
  return res;
}

Resolution resolve_restore(World& w, const ActionCall& call, bool apply) {
  Resolution res;
  res.tick_cost = 1;
  Host* h = call.args.empty() ? nullptr : resolve_host_arg(w, call.args[0]);
  const std::string host_id = h ? h->id : std::string();
  const bool host_ok = h != nullptr;
  res.trace.push_back({"host_exists", host_ok, host_ok ? "found " + host_id : "no such host"});
  if (!host_ok) {
    res.result = result_value(false, false, "no such host");
    return res;
  }
  const auto it = w.backups.find(host_id);
  const bool has_backup = it != w.backups.end();
  res.trace.push_back(
      {"backup_exists", has_backup, has_backup ? "backup found for " + host_id : "no backup found for " + host_id});
  if (!has_backup) {
    res.result = result_value(false, false, "no backup found");
    return res;
  }
  if (apply) {
    h->files = it->second;
    for (auto& s : w.sessions)
      if (s.host == host_id) s.alive = false;
    h->compromised_state = CompromiseState::Clean;
  }
  res.result = result_value(true, false, "restored " + host_id);
  return res;
}

// ---------------------------------------------------------------------------
// Shared actions
// ---------------------------------------------------------------------------

Resolution resolve_log() {
  Resolution res;
  res.tick_cost = 0;
  res.trace.push_back({"logged", true, "message recorded"});
  res.result = Value::nil();
  return res;
}

Resolution resolve_wait(const ActionCall& call) {
  Resolution res;
  const long long n =
      !call.args.empty() && call.args[0].kind() == ValueKind::Int ? call.args[0].as_int() : 0;
  res.tick_cost = static_cast<int>(n);
  res.trace.push_back(
      {"waited", true, "waited " + std::to_string(n) + " ticks (consumed by the match scheduler)"});
  res.result = Value::nil();
  return res;
}

} // namespace

namespace {

Resolution dispatch(World& world, const ActionCall& call, bool apply) {
  const std::string& n = call.name;

  if (n == "scan") return resolve_scan(world, call);
  if (n == "probe") return resolve_probe(world, call);
  if (n == "exploit") return resolve_exploit(world, call, apply);
  if (n == "login") return resolve_login(world, call, apply);
  if (n == "loot") return resolve_loot(world, call);
  if (n == "exfil") return resolve_exfil(world, call);
  if (n == "pivot") return resolve_pivot(world, call, apply);
  if (n == "find") return resolve_find(world, call);
  if (n == "open") return resolve_open(world, call);

  if (n == "deny") return resolve_setrule(world, call, false, apply);
  if (n == "allow") return resolve_setrule(world, call, true, apply);
  if (n == "patch") return resolve_patch(world, call, apply);
  if (n == "remove") return resolve_remove(world, call, apply);
  if (n == "enable_logging") return resolve_enable_logging(world, call, apply);
  if (n == "plant_decoy") return resolve_plant_decoy(world, call, apply);
  if (n == "investigate") return resolve_investigate(call);
  if (n == "inspect") return resolve_inspect(world, call);
  if (n == "block") return resolve_block(world, call, apply);
  if (n == "kill_session") return resolve_kill_session(world, call, apply);
  if (n == "isolate") return resolve_isolate(world, call, apply);
  if (n == "backup") return resolve_backup(world, call, apply);
  if (n == "restore") return resolve_restore(world, call, apply);

  if (n == "log") return resolve_log();
  if (n == "wait") return resolve_wait(call);

  Resolution res;
  res.trace.push_back({"known_action", false, "resolver has no handler for '" + n + "'"});
  res.result = Value::nil();
  return res;
}

// The first failed precondition row, ignoring the "detected" property row.
const TraceRow* first_failed_check(const Resolution& r) {
  for (const auto& row : r.trace)
    if (!row.passed && row.check != "detected") return &row;
  return nullptr;
}

// Phase 4b (SPEC_SIM.md §2b): attacker actions evaluated from the vantage.
bool acts_from_vantage(const std::string& n) {
  return n == "scan" || n == "probe" || n == "exploit" || n == "login";
}

// "Vantage still valid" and "session still alive": why the specific session
// an in-flight action depends on is gone, or "" if it isn't.
std::string dependency_problem(const World& w, const Resolution& res) {
  if (!res.vantage.empty()) {
    if (res.vantage == w.vantage.host) return "";
    const std::string why = w.vantage_problem(res.vantage, res.session);
    return "vantage lost (" + (why.empty() ? "vantage changed" : why) + ")";
  }
  const Session* s = w.session_by_handle(res.session);
  if (s && !s->alive) return "no foothold on " + s->host + " (session " + std::to_string(s->id) + " is gone)";
  return "";
}

} // namespace

// Role legality is already enforced by the checker, so dispatch needs only
// the name; `role` and `rng` stay in the signatures per the resolver contract
// (SPEC_SIM.md). Nothing consults `rng`: detection is a deterministic
// threshold, so a resolution is fully determined by World state and the call.
Resolution start_action(World& world, Role role, const ActionCall& call, Rng& rng) {
  (void)rng;
  const bool remote = role == Role::Attacker && acts_from_vantage(call.name);
  Resolution res = dispatch(world, call, /*apply=*/false);
  if (!remote) return res;
  res.vantage = world.vantage.host;
  res.session = world.vantage.session;
  // A vantage lost since the attacker last acted is reported once, here. (A
  // note, not a world effect: it changes nothing any check reads.)
  if (!world.vantage.lost.empty()) {
    res.trace.insert(res.trace.begin(),
                     {"vantage", true, "acting from internet (vantage on " + world.vantage.lost + " lost)"});
    world.vantage.lost.clear();
  }
  return res;
}

bool recheck_action(World& world, Role role, const ActionCall& call, Resolution& res, int tick) {
  (void)role;
  if (first_failed_check(res)) return false; // failed at start: no effects, result already final
  // Re-run the same checks against the world as it is NOW (apply=false: no
  // effects); the opponent may have isolated, blocked, killed a session or
  // patched in the meantime. Events belong to START only, so they're dropped.
  // (patch's start-phase "service down" re-asserts a state already in place.)
  Resolution now = dispatch(world, call, /*apply=*/false);
  std::string problem = dependency_problem(world, res); // checked first: it explains the rest
  if (problem.empty())
    if (const TraceRow* failed = first_failed_check(now)) problem = failed->detail;
  if (!problem.empty()) {
    const std::string why = "aborted at completion" +
                            (tick >= 0 ? " (tick " + std::to_string(tick) + ")" : std::string()) + ": " +
                            problem;
    res.trace.push_back({"completion", false, why});
    if (now.result.kind() == ValueKind::Result) {
      Result r = now.result.as_result();
      r.success = false;
      r.detected = res.result.kind() == ValueKind::Result && res.result.as_result().detected;
      r.reason = why;
      res.result = Value::make_result(std::move(r));
    } else {
      res.result = now.result;
    }
    return false;
  }
  res.result = now.result;
  return true;
}

void apply_action(World& world, Role role, const ActionCall& call) {
  (void)role;
  dispatch(world, call, /*apply=*/true);
  world.refresh_vantage(); // kill_session / isolate / restore may have cut the vantage (SPEC_SIM.md §2b)
}

void complete_action(World& world, Role role, const ActionCall& call, Resolution& res, int tick) {
  if (recheck_action(world, role, call, res, tick)) apply_action(world, role, call);
}

Resolution resolve(World& world, Role role, const ActionCall& call, Rng& rng) {
  Resolution res = start_action(world, role, call, rng);
  complete_action(world, role, call, res, -1);
  return res;
}

} // namespace arena
