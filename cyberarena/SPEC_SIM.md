# SPEC_SIM.md — world, action, and resolver contract (Phase 3, updated through 4b)

This is the contract for `core/sim/`, written before the resolver was
implemented. Every action below states its arguments, its exact return
`Value` shape, the preconditions checked (in order — these become the
resolver's trace rows), its effects on the world, its noise/event behavior,
and its (not-yet-consumed) tick cost.

Two conventions apply to every action below unless stated otherwise:

- **Attacker actions act from the attacker's vantage** (Phase 4b, §2b). It
  starts as `"internet"`; `pivot(h)` moves it onto a host the attacker holds a
  session on. Every reachability/firewall check of a remote attacker action
  (`scan`, `probe`, `exploit`, `login`) uses the vantage as its source, and its
  trace rows name it. *(Phase 3 used a fixed source of `"internet"`;
  superseded in 4b.)*
- **`detected` is a trailing, always-computed property, not a stop-at-first-
  fail precondition.** An attacker action's ordered precondition rows stop at
  the first failure (property A), but the final "detected" row is still
  appended after that — even a firewall-blocked attempt still made noise. See
  §2 for the exact algorithm.

## 1. The world (`build_front_door()`)

Topology (a straight chain, matching the ASCII diagram in the phase prompt
exactly — one segment per host past the firewall):

```
Segment "internet"  (no hosts — the attacker's default vantage, §2b)
Segment "dmz"       — Host "web"
Segment "db"        — Host "db"
Segment "fileserver"— Host "fileserver"

Links: internet–dmz, dmz–db, db–fileserver
```

`segment_path(a, b)` is a plain BFS over `Link`s (stored order, so ties
break the same way every run), ignoring the firewall; a remote attacker
action's "reachable" row is "a path exists from the vantage's segment to the
target's", and the firewall row then checks that path (§4, *Firewall*).
`graph_reachable(a, b)` is the same BFS as a yes/no. `isolate(host)` (see §5) removes the `Link`s touching a host's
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

No other base rule. Inbound from the internet is default-deny, so db is not
directly exposed. *(Superseded in 4b: the attacker example now pivots onto
web, and internal traffic is default-allow, so against the default world its
`login(db, "mysql", creds)` succeeds from web — the flat network is the
misconfiguration a defender fixes with segmentation, e.g.
`deny(web, db, 3306)`. Phase 3 expected that login to fail on the firewall
row.)* The **credential reuse**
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
  std::string source;  // the attacker's vantage at START ("internet" or a host id; Phase 4b)
  int confidence;      // 0-100
  bool observed;        // property B's outcome
};
struct Resolution {
  Value result;
  std::vector<TraceRow> trace;
  std::vector<Event> events;   // 0 or 1 in every Phase 3 action
  int tick_cost = 0;           // consumed by core/match (see §2a)
  std::string vantage;         // remote attacker actions: where it acted from (§2b)
  long long session = -1;      // the specific session it depends on (§2b)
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
2. If every precondition passed, apply the action's effects to `World&`
   (in a timed match this happens at COMPLETION, after a re-check — §2a).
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

## 2a. Two-phase actions (Phase 4a STEP 3b)

In a timed match (`core/match`) every action is resolved in two phases.
`resolve()` runs both back to back, so untimed callers (`setup:`, Phase 3's
`SimActionHost`) see exactly the Phase 3 behaviour above.

- **START** (`start_action`, at the tick the action begins): run the ordered
  preconditions, emit events and compute detection, and record the trace —
  steps 1, 3 and 4 above. **No world effects** (step 2 is deferred), except
  the start-phase exceptions listed in §4. The result is provisional.
- **COMPLETION** (`complete_action`, at start tick + `tick_cost`): if START
  failed, nothing happens. Otherwise the action's **same preconditions are
  re-checked against the world as it is now**. That covers everything the
  opponent can change mid-flight: reachability (`isolate`), the firewall
  (`block`/`deny`, including exfil's `egress`), a live session (`has_session`
  — `kill_session`, `restore`), and the target service (`patch`). Events are
  not re-emitted — detection belongs to START.
  - If a check now fails, the action **aborts**: no effects, the result is
    the failure value (`success:false`, `reason:"aborted at completion (tick
    T): <failed check's detail>"`; `loot` returns `Handle("credential", -1)`),
    and one trace row `{check:"completion", passed:false}` is appended.
  - Otherwise the effects apply and the result is final.
- **Zero-cost actions** (`log`, `find`, `open`, `wait(0)` or negative) start
  and complete within the same tick; the fiber carries on without waiting
  for the next tick. They still count against the interpreter's step budget,
  which bounds a loop of them.
- **Within-tick order** (the engine's fixed loop, every tick):
  1. **Complete** every action due this tick, **simultaneously**, in two
     passes: (1) re-check each one against the same world (nothing applied
     yet); (2) apply the effects of every action that passed, in fiber order
     (attacker `main:`, defender `main:`, handlers by spawn order) for
     determinism. Results are the pass-1 view: an `exploit` and an `isolate`
     completing on the same tick both take effect (the exploit was checked
     against the pre-isolate world), and an `inspect` completing alongside an
     `exploit` does not yet see the new session.
  2. **Resume** fibers in fiber order: each delivered result, or one slice for
     a fiber with nothing in flight.
  3. **Start** the actions fibers suspended on, in fiber order (zero-cost ones
     complete right there, see above).
  4. **Fire** observed events from this tick into the defender's queue and
     spawn handlers while analyst slots are free.

## 2b. The vantage (Phase 4b)

The attacker has exactly **one vantage**: the host it acts from
(`World::vantage`: host, the session it rides on, and a "lost" note).

- **Default:** `"internet"`. `pivot(h)` sets it to `h` at completion (pass 2
  of the simultaneous completion, §2a), riding on the lowest-id live session
  on `h`.
- **Valid** while that session is alive **and** `h` still has a link path to
  the internet (the attacker's channel to it). `kill_session`, `restore`
  (kills the session) and `isolate` (cuts the path) therefore lose it.
  Firewall rules don't: the channel already exists.
- **Losing it:** after every applied effect the resolver re-validates the
  vantage; an invalid one resets to `"internet"` immediately (in pass 2) and
  leaves a note. The engine logs a `vantage_changed` row ("vantage on web lost
  (no session on web) - attacker acts from internet"; a pivot logs "attacker
  now acts from web"). The next remote attacker action's START trace begins
  with `{check:"vantage", passed:true, detail:"acting from internet (vantage
  on web lost)"}`, which clears the note.
- **Which session an action depends on** (resolves DECISIONS_PENDING #8):
  remote actions (`scan`, `probe`, `exploit`, `login`) depend on the session at
  the vantage (`Resolution::vantage`/`session`, recorded at START); `loot`,
  `exfil` and `pivot` depend on the session on the target host (the lowest-id
  live one at START). The completion re-check gains a first check for this: if
  the vantage changed, the action aborts with "aborted at completion (tick T):
  vantage lost (no session on web)"; if the target session died, with "...: no
  foothold on db (session 0 is gone)" — even if another session on db is still
  alive.
- Out of scope: more than one vantage, chains of vantages (a vantage on db
  does not depend on the session on web).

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
| `scan(segment)` | `Symbol segment` | `List<Handle("host", id)>` — every host in `segment` and every segment transitively linked to it **that is visible from the vantage** (the vantage itself; otherwise a link path from the vantage plus a firewall that lets at least one of the host's service ports through), sorted by handle id. From the internet the inside of the network is invisible. | 1. `segment_exists` 2. `visible` (informational, always passes: "from internet: 1 host(s) visible; hidden: db, fileserver") | none | always emits `scan_detected`, `always_observable=true` (also from inside) | 1 |
| `probe(host, service)` | `Handle host, Str service` | `Result{success, detected, reason, fields:{vuln: Symbol\|Nil, version: Str}}` | 1. `reachable` (from the vantage) 2. `firewall` (service's port, along the path from the vantage) 3. `service_exists` (and not down for patching) | none (read-only recon) | `probe_detected`, noise 25, keyed `(host, service)` | 1 |
| `exploit(host, service, vuln)` | `Handle host, Str service, Symbol vuln` | `Result{success, detected, reason}` | 1. `reachable` 2. `vulnerable` (service exists, is not down for patching, **and** its vuln == given symbol, one combined row) 3. `firewall` | on success: `host.compromised_state = Compromised`; create a `Session{user:"www-data", privilege:"user", established_by:"exploit"}` | `exploit_attempt`, noise 50, keyed `(host, service)` | 2 |
| `login(host, service, credential)` | `Handle host, Str service, Handle credential` | `Result{success, detected, reason}` | 1. `reachable` 2. `firewall` 3. `service_exists` (and not down for patching) 4. `account_exists` (credential's user ∈ target host's `users`) 5. `credential_valid` (service name ∈ credential's `valid_on`) | on success: create a `Session{user, privilege:"user", established_by:"login"}` | only on **failure**: `login_failed`, noise 40, keyed `(host, service)`. A successful login emits no event at all (quiet by design — see review). | 1 |
| `loot(host)` | `Handle host` | `Handle("credential", id)` — `id == -1` means "nothing of value" (unreachable, no foothold, or a decoy) | 1. `reachable` (the host has a link path to the internet — loot works through the session on it, not from the vantage) 2. `has_session` (an alive `Session` on this host; the lowest-id one is the session it depends on, §2b) | none | if the host carries a decoy `File`: always `decoy_used`, `always_observable=true`, return sentinel `id=-1`. Else if a real `Credential` is `found_on` this host: noise 15, keyed `(host, "files")`, return its id. Else: no credential, `id=-1`, no event. | 1 |
| `exfil(host, file, rate?)` | `Handle host, Str file, Symbol rate` (`rate` optional, default `fast`; `fast`\|`slow`) | `Result{success, detected, reason}` | 1. `reachable` (the host has a link path to the internet; unchanged by the vantage) 2. `has_session` (the session on the target, §2b) 3. `egress` (outbound `host -> internet`: the first any-port rule whose src is `any`/the host/its segment and dst is `any`/`internet` decides; **default allow**) 4. `file_exists` | none in `World`; a successful completion of a real (non-decoy) file is the attacker's match objective | if the named file `is_decoy`: always `decoy_used`, `always_observable=true`. Else `large_transfer`, keyed `(host, "network")`, noise **100 if `fast`, 0 if `slow`** — the stealth/speed tradeoff (property C), deliberately the two extremes of the same formula in §3, not a special case. | `fast`: 1, `slow`: 5 |
| `pivot(host)` *(Phase 4b)* | `Handle host` | `Result{success, detected, reason}` | 1. `reachable` (the host has a link path to the internet) 2. `has_session` (a live session on it; the lowest-id one) | at COMPLETION: the vantage becomes `host`, riding on that session (§2b) | only with a session: `lateral_movement`, noise **10** (low — a default sink at threshold 50 misses it; `enable_logging(host, "network", 10)` sees it), keyed `(host, "network")` | 1 |
| `find(hosts, name)` *(carried over from Phase 1/2 — not in the phase's own action list; see review §deviations)* | `List hosts, Str name` | `Handle("host", id)` of the first host in `hosts` whose name equals `name`, or `Handle("host", -1)` if none match | none (pure lookup over already-scanned data; no world touch, no trace) | none | none | 0 (completes within the tick, §2a) |

`h.open(port)` *(carried over from Phase 1/2, a method call — bypasses the
checker's action table entirely, unchanged from Phase 1/2)*: resolves via
the same `ActionCall{"open", [host, port]}` path. Returns `Bool` — `true`
iff the host has an `exposed` service that is up (not mid-patch) listening on `port`. No reachability/
firewall check (a lightweight local recon fact, not network traffic), no
trace, no event. Tick cost 0 (completes within the tick, §2a). See review for why this and `find` are honored as-is
rather than folded into the phase's 7-action list.

### Firewall (Phase 4b)

Rules are ordered; each matches on `src` (`any`, a host id, or a segment id),
`dst` (same) and `port` (`any` or a number).

- **Inbound / internal** (remote attacker actions): the traffic runs from the
  vantage along `segment_path(vantage segment, target segment)`, and the
  firewall is checked at **every boundary it crosses**. A rule matches the
  traffic's identity — its origin (the vantage host or its segment) and its
  final target (the host or its segment) — not the transit segments, so the
  first matching rule decides at every boundary. With no matching rule each
  boundary applies its default: **leaving the internet = deny**, **internal =
  allow** (a flat network is the misconfiguration segmentation fixes). A
  target in the vantage's own segment crosses no boundary. The row names the
  source and the boundary: "from web: denied by rule (web -> db:3306) at dmz ->
  db", "from web: no rule for web -> db:3306 -- internal traffic allowed by
  default (dmz -> db)", "from internet: no rule for internet -> db:3306 --
  default deny at the internet boundary (internet -> dmz)".
- **Outbound** (exfil's `egress` row): default **allow**, unchanged (ruling #5).
- `block()` still inserts at the front of the list, so it beats every earlier
  rule.

### Defender

None of these produce an `Event` or a trace's trailing "detected" row —
defenders aren't surveilled in this model. Preconditions still produce
ordered trace rows. Effects apply at COMPLETION (§2a).

**Start-phase exceptions** (the complete list — effects that happen at START):

- `patch(host, service)`: at START the service goes **down** (`up = false`;
  attacker `probe`/`exploit`/`login`/`open` against it fail for the whole
  patch window). At COMPLETION its `vuln` is cleared and it comes back up.

| Action | Args | Returns | Preconditions | Effects | Tick cost |
|---|---|---|---|---|---|
| `deny(src, dst, port)` | `Symbol src, Symbol\|Handle dst, Symbol\|Int port` | `Result{success}` | none | appends `FirewallRule{src, dst, port, allow:false}` | 1 |
| `allow(src, dst, port)` | same | `Result{success}` | none | appends `FirewallRule{..., allow:true}` | 1 |
| `patch(host, service)` | `Handle host, Str service` | `Result{success, reason}` | `service_exists` | START: service down; COMPLETION: clears its `vuln`, service back up | 1 |
| `remove(host, file)` | `Handle host, Str file` | `Result{success, reason}` | `file_exists` | deletes the named `File` from the host | 1 |
| `enable_logging(host, service, threshold?)` | `Handle host, Str service, Int threshold` (optional, default 50) | `Result{success}` | `host_exists` (service is a free-form key — see §3, it need not name a real `Service`) | upserts an enabled `LogSink{host, service, threshold}` | 1 |
| `plant_decoy(host, file)` | `Handle host, Symbol\|Str file` | `Result{success}` | `host_exists` | adds `File{name: file, is_decoy:true, sensitivity:"low"}` | 1 |
| `investigate(event)` | `Result event` (the `on alert(e)` value) | `Result{success, fields:{malicious: Bool}}` | none | none (read-only judgment) — `malicious = event.confidence > 50` if the event carries a `confidence` field, else `true` | 2 |
| `inspect(host)` | `Handle host` | `Result{success, fields:{sessions: List<Handle("session", id)>}}` | `host_exists` | none | 1 |
| `block(source)` | `Symbol\|Str source` | `Result{success}` | none | inserts two blanket deny rules at the **front** of the rule list (so they override earlier allows): `{src: source, dst:"any"}` and `{src:"any", dst: source}`, port any — cutting traffic from and to `source` (e.g. `block(internet)` also stops exfil egress) | 1 |
| `kill_session(session)` | `Handle session` | `Result{success, reason}` | `session_exists` | marks the session not-alive | 1 |
| `isolate(host)` | `Handle host` | `Result{success, reason}` | `host_exists` | removes every `Link` touching the host's segment | 1 |
| `backup(host)` | `Handle host` | `Result{success, reason}` | `host_exists` | snapshots the host's current `files` list | 1 |
| `restore(host)` | `Handle host` | `Result{success, reason}` | `backup_exists` | restores `files` from the snapshot; clears sessions; `compromised_state = Clean` | 1 |

### Shared

| Action | Args | Returns | Preconditions | Effects | Tick cost |
|---|---|---|---|---|---|
| `log(msg)` | `Str msg` | `Nil` | none | none (a narrative statement only) | 0 (completes within the tick, §2a) |
| `wait(n)` | `Int n` | `Nil` | none | none — `n` **is** this call's tick cost (dynamic, unlike every other action's fixed constant above), consumed by the match scheduler; `n <= 0` completes within the tick | `n` |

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
`fast`, `slow`, `large_transfer`, `probe_detected`, and (Phase 4b)
`lateral_movement`. `core/sim::sim_symbols()` returns `default_symbols() ∪
{those five}`. The checker's attacker action table gained `pivot` (arity 1)
in Phase 4b.
