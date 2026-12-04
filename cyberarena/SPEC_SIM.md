# SPEC_SIM.md — Phase 3 world, action, and resolver contract

This is the contract for `core/sim/`, written before the resolver was
implemented. Every action below states its arguments, its exact return
`Value` shape, the preconditions checked (in order — these become the
resolver's trace rows), its effects on the world, its noise/event behavior,
and its (not-yet-consumed) tick cost.

Two conventions apply to every action below unless stated otherwise:

- **Attacker actions always act "from the internet".** Phase 3 has no
  pivoting/session-relative source tracking (that is Phase 4+ territory —
  see `reviews/phase3-review.md` for why this is a deliberate simplification,
  not an oversight). Every reachability/firewall check for an attacker action
  therefore uses a fixed source of `"internet"`.
- **`detected` is a trailing, always-computed property, not a stop-at-first-
  fail precondition.** An attacker action's ordered precondition rows stop at
  the first failure (property A), but the final "detected" row is still
  appended after that — even a firewall-blocked attempt still made noise. See
  §2 for the exact algorithm.

## 1. The world (`build_front_door()`)

Topology (a straight chain, matching the ASCII diagram in the phase prompt
exactly — one segment per host past the firewall):

```
Segment "internet"  (no hosts — the attacker's vantage point)
Segment "dmz"       — Host "web"
Segment "db"        — Host "db"
Segment "fileserver"— Host "fileserver"

Links: internet–dmz, dmz–db, db–fileserver
```

`graph_reachable(a, b)` is a plain BFS over `Link`s, ignoring the firewall
entirely — this is what `scan` uses, and it is the "reachable" trace row for
every other action (transitively: internet reaches every internal segment,
2–3 hops in). `isolate(host)` (see §5) removes the `Link`s touching a host's
own segment, which is exactly why one-segment-per-host was chosen: isolating
one host can never accidentally cut off another.

Hosts and services:

| Host | Segment | Service | Port | Version | Vuln | Files | Credential |
|---|---|---|---|---|---|---|---|
| `web` | `dmz` | `http` | 80 | Apache 2.4.7 | `sqli` | `config.php` | `app_db_user` / `S3cretPass!`, `valid_on: [mysql]`, found on `web` |
| `db` | `db` | `mysql` | 3306 | MySQL 5.5 | — | `customers.db` | — |
| `fileserver` | `fileserver` | `ssh` | 22 | OpenSSH 7.2 | — | `/backup/config.old` | — |

`db.users = ["app_db_user", "root"]` — `login`'s "account_exists" check reads
this (see §3), which is the reason `Host.users` earns its place instead of
sitting unread.

Firewall rules (ordered; `build_front_door()`'s base rule list, before any
`setup:` runs):

1. `allow(internet, web, 80)`

No other base rule — everything else is default-deny. This is deliberate:
the attacker example's `login(db, "mysql", creds)` step is expected to fail
on the firewall row against the *default* world (db is not directly exposed
to the internet — realistic, and it is exactly the "the trace shows how far
it got" demonstration the phase is built around). The **credential reuse**
unit test builds on top of this world by first resolving an `allow(internet,
db, 3306)` action (simulating a defender opening it, or a stand-in for
Phase 4 lateral movement) so that test's success hinges purely on credential
validity, not on firewall state — see `tests/sim/credential_reuse_tests.cpp`.

## 2. Trace rows, Resolution, Event

```cpp
struct TraceRow { std::string check; bool passed; std::string detail; };
struct Event {
  std::string kind;    // e.g. "exploit_attempt" — a Symbol name
  std::string host;    // host id, may be "" (e.g. scan targets a segment)
  std::string service; // may be ""
  std::string source;  // always "internet" in Phase 3
  int confidence;      // 0-100
  bool observed;        // property B's outcome
};
struct Resolution {
  Value result;
  std::vector<TraceRow> trace;
  std::vector<Event> events;   // 0 or 1 in every Phase 3 action
  int tick_cost = 0;           // recorded, NOT consumed (Phase 4)
};
```

`TraceRow.passed` is the boolean outcome of that named check — for a
precondition row, "did this precondition hold"; for the trailing `detected`
row, "was this attempt observed". This double reading is exactly what the
phase prompt's own example line displays (`reachable YES, vulnerable YES,
firewall NO, detected YES`) and is called out explicitly here rather than
left implicit.

**Resolver algorithm**, for every attacker action that touches a
host/service:

1. Run its ordered preconditions. Append one `TraceRow` per check. Stop
   appending at the first `passed == false` (subsequent preconditions are
   never evaluated — nothing to report).
2. If every precondition passed, apply the action's effects to `World&`.
3. Compute detection (§4) and append it as the final trace row, regardless
   of how far step 1 got — an attempt that never reached the target still
   generated traffic. (Exception: if the very first check — e.g. "does this
   segment/host exist at all" — fails, there was no real attempt, so no
   detection row is appended; see each action's table below for which row
   that is.)
4. Build the return `Value` — `success` = "all preconditions passed",
   `detected` = the final row's outcome, `reason` = the first failed
   precondition's detail, or a success message.

Defender actions and `log`/`wait` have no detection row (nobody detects the
defender in this model) — see §5, §6.

## 3. Detection model (property B)

**Phase 4a made this fully deterministic** — no RNG anywhere in the
decision. The seeded `Rng` (`core/sim/rng.h`) is still threaded through
`resolve()`'s signature (kept for contract fidelity / possible future use)
but `detect()` never consults it; a match's tick log is therefore identical
across every seed (see `reviews/phase4a-review.md`'s determinism tests) —
the seed no longer matters for anything Phase 4a builds.

```cpp
DetectionOutcome detect(World&, std::string kind, std::string host, std::string service,
                        int noise, bool always_observable);
```

- `always_observable == true` (perimeter scans, decoy trips): always
  `true`, no `LogSink` consulted. Detail: `"always observable
  (perimeter/decoy)"`.
- Otherwise: if no enabled `LogSink` matches `(host, service)`, `false`.
  Detail: `"no log sink enabled for <host>/<service> — undetected"`.
- Otherwise (a sink is enabled, carrying its own `threshold`, default 50 —
  see `enable_logging` below): observed iff `noise >= threshold`. Detail
  states the exact comparison, e.g. `"noise 60 >= threshold 40 -> YES"` or
  `"noise 30 < threshold 40 -> NO"` — never hides the numbers. This is what
  makes detection *learnable*: a player can reason about whether an action
  will be seen, not just estimate its odds.

`exfil`'s stealth/speed tradeoff (fast = noise 100, slow = noise 0) is now a
guaranteed threshold comparison in either direction for any threshold in
(0, 100] — fast is always `>=` any such threshold, slow is always `<` — so
the property still holds without depending on a seed at all.

`LogSink` matching is exact-string `(host_id, service_key)`; `enable_logging`
(§5) is what populates it, and now also accepts an optional third argument
naming the sink's threshold explicitly (`enable_logging(host, service,
threshold?)`, arity `{2,3}` — defaults to 50, matching the two example
programs' unchanged 2-arg calls). `service_key` for network-level actions
that aren't tied to one `Service` (right now, only `exfil`) is the literal
string `"network"` — a defender calls `enable_logging(host, "network")` to
watch egress from that host.

## 4. Action table

### Attacker

| Action | Args | Returns | Preconditions (in order) | Effects | Noise / event | Tick cost |
|---|---|---|---|---|---|---|
| `scan(segment)` | `Symbol segment` | `List<Handle("host", id)>` — every host in `segment` and every segment transitively reachable from it via `Link`s, sorted by handle id | 1. `segment_exists` | none | always emits `scan_detected`, `always_observable=true` | 1 |
| `probe(host, service)` | `Handle host, Str service` | `Result{success, detected, reason, fields:{vuln: Symbol\|Nil, version: Str}}` | 1. `reachable` 2. `firewall` (service's port) 3. `service_exists` | none (read-only recon) | `probe_detected`, noise 25, keyed `(host, service)` | 1 |
| `exploit(host, service, vuln)` | `Handle host, Str service, Symbol vuln` | `Result{success, detected, reason}` | 1. `reachable` 2. `vulnerable` (service exists **and** its vuln == given symbol, one combined row) 3. `firewall` | on success: `host.compromised_state = Compromised`; create a `Session{user:"www-data", privilege:"user", established_by:"exploit"}` | `exploit_attempt`, noise 50, keyed `(host, service)` | 2 |
| `login(host, service, credential)` | `Handle host, Str service, Handle credential` | `Result{success, detected, reason}` | 1. `reachable` 2. `firewall` 3. `service_exists` 4. `account_exists` (credential's user ∈ target host's `users`) 5. `credential_valid` (service name ∈ credential's `valid_on`) | on success: create a `Session{user, privilege:"user", established_by:"login"}` | only on **failure**: `login_failed`, noise 40, keyed `(host, service)`. A successful login emits no event at all (quiet by design — see review). | 1 |
| `loot(host)` | `Handle host` | `Handle("credential", id)` — `id == -1` means "nothing of value" (unreachable, no foothold, or a decoy) | 1. `reachable` 2. `has_session` (an alive `Session` on this host) | none | if the host carries a decoy `File`: always `decoy_used`, `always_observable=true`, return sentinel `id=-1`. Else if a real `Credential` is `found_on` this host: noise 15, keyed `(host, "files")`, return its id. Else: no credential, `id=-1`, no event. | 1 |
| `exfil(host, file, rate?)` | `Handle host, Str file, Symbol rate` (`rate` optional, default `fast`; `fast`\|`slow`) | `Result{success, detected, reason}` | 1. `reachable` 2. `has_session` 3. `file_exists` | none | if the named file `is_decoy`: always `decoy_used`, `always_observable=true`. Else `large_transfer`, keyed `(host, "network")`, noise **100 if `fast`, 0 if `slow`** — the stealth/speed tradeoff (property C), deliberately the two extremes of the same formula in §3, not a special case. | `fast`: 1, `slow`: 5 |
| `find(hosts, name)` *(carried over from Phase 1/2 — not in the phase's own action list; see review §deviations)* | `List hosts, Str name` | `Handle("host", id)` of the first host in `hosts` whose name equals `name`, or `Handle("host", -1)` if none match | none (pure lookup over already-scanned data; no world touch, no trace) | none | none | 0 |

`h.open(port)` *(carried over from Phase 1/2, a method call — bypasses the
checker's action table entirely, unchanged from Phase 1/2)*: resolves via
the same `ActionCall{"open", [host, port]}` path. Returns `Bool` — `true`
iff the host has an `exposed` service listening on `port`. No reachability/
firewall check (a lightweight local recon fact, not network traffic), no
trace, no event. See review for why this and `find` are honored as-is
rather than folded into the phase's 7-action list.

### Defender

None of these produce an `Event` or a trace's trailing "detected" row —
defenders aren't surveilled in this model. Preconditions still produce
ordered trace rows.

| Action | Args | Returns | Preconditions | Effects | Tick cost |
|---|---|---|---|---|---|
| `deny(src, dst, port)` | `Symbol src, Symbol\|Handle dst, Symbol\|Int port` | `Result{success}` | none | appends `FirewallRule{src, dst, port, allow:false}` | 1 |
| `allow(src, dst, port)` | same | `Result{success}` | none | appends `FirewallRule{..., allow:true}` | 1 |
| `patch(host, service)` | `Handle host, Str service` | `Result{success, reason}` | `service_exists` | clears that service's `vuln` | 1 |
| `remove(host, file)` | `Handle host, Str file` | `Result{success, reason}` | `file_exists` | deletes the named `File` from the host | 1 |
| `enable_logging(host, service, threshold?)` | `Handle host, Str service, Int threshold` (optional, default 50) | `Result{success}` | `host_exists` (service is a free-form key — see §3, it need not name a real `Service`) | upserts an enabled `LogSink{host, service, threshold}` | 1 |
| `plant_decoy(host, file)` | `Handle host, Symbol\|Str file` | `Result{success}` | `host_exists` | adds `File{name: file, is_decoy:true, sensitivity:"low"}` | 1 |
| `investigate(event)` | `Result event` (the `on alert(e)` value) | `Result{success, fields:{malicious: Bool}}` | none | none (read-only judgment) — `malicious = event.confidence > 50` if the event carries a `confidence` field, else `true` | 2 |
| `inspect(host)` | `Handle host` | `Result{success, fields:{sessions: List<Handle("session", id)>}}` | `host_exists` | none | 1 |
| `block(source)` | `Symbol\|Str source` | `Result{success}` | none | appends a blanket `FirewallRule{src: source, dst:"any", port:"any", allow:false}` | 1 |
| `kill_session(session)` | `Handle session` | `Result{success, reason}` | `session_exists` | marks the session not-alive | 1 |
| `isolate(host)` | `Handle host` | `Result{success, reason}` | `host_exists` | removes every `Link` touching the host's segment | 1 |
| `backup(host)` | `Handle host` | `Result{success, reason}` | `host_exists` | snapshots the host's current `files` list | 1 |
| `restore(host)` | `Handle host` | `Result{success, reason}` | `backup_exists` | restores `files` from the snapshot; clears sessions; `compromised_state = Clean` | 1 |

### Shared

| Action | Args | Returns | Preconditions | Effects | Tick cost |
|---|---|---|---|---|---|
| `log(msg)` | `Str msg` | `Nil` | none | none (a narrative statement only) | 0 |
| `wait(n)` | `Int n` | `Nil` | none | none — `n` **is** this call's tick cost (dynamic, unlike every other action's fixed constant above); not consumed until Phase 4 | `n` |

## 5. Event → `on alert` value shape

When a driver (a test, or `tools/run_ast`) decides an `Event` is worth
injecting as a defender alert, it is turned into the same `Result` shape the
example program's `on alert(e)` reads:

```
Result{
  fields: {
    kind:       Symbol(event.kind),
    host:       Handle("host", <id, or -1 if event.host is empty>),
    service:    Str(event.service),
    source:     Symbol(event.source),
    confidence: Int(event.confidence),
  }
}
```

`e.kind == decoy_used`, `e.kind == exploit_attempt and e.confidence > 60`,
`e.source`, `e.host`, `e.service` in `defender_example.arena` all read
directly off this shape.

## 6. Symbol table

`core/sim` extends the Phase 1/2 `default_symbols()` with names introduced
by this phase that a `.arena` program might type as a bareword:
`fast`, `slow`, `large_transfer`, `probe_detected`. `core/sim::sim_symbols()`
returns `default_symbols() ∪ {those four}`; `core/lang` is not touched.
