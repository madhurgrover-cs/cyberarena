# DECISIONS_PENDING.md — CyberArena

Open points for a human to confirm. Each entry: what was ambiguous or found,
what was chosen, why, and what needs confirming. Newest phase first.

---

## Phase 4b — new entries (2026-12-04)

Defaults taken while implementing the locked Phase 4b design. Each is
implemented, tested and documented in SPEC_SIM.md; listed so you can
overrule.

### 10. `pivot`: cost 1, noise 10, event keyed `(h, "network")`
- **Chosen:** cost 1 tick. Noise 10 ("low"). `lateral_movement` is keyed
  `(h, "network")`, the same key exfil uses, so a defender watches it with
  `enable_logging(h, "network", ...)`. Because noise 10 < the default threshold
  50, **a default sink does not see a pivot**: it takes
  `enable_logging(h, "network", 10)` or lower. The work order's "observable only
  if logging is enabled there" is a necessary condition, not a sufficient one.
- Also: pivot needs `h` to have a link path to the internet (the attacker's
  channel to the session, same as loot), and a pivot without a session emits
  no event (there was no movement), like loot without a session.
- **Confirm:** noise 10 (invisible to default sinks), and the `"network"` key.

### 11. Firewall paths: rules match the traffic's origin and final target, not transit segments
- "Checked at every boundary it crosses" needs a rule-matching meaning.
  **Chosen:** packet identity. A rule's src matches the origin (vantage host
  or its segment) and its dst matches the final target (host or its segment).
  So the first matching rule gives the same verdict at every boundary; only
  the default differs per boundary (leaving the internet = deny, internal =
  allow). A target in the vantage's own segment crosses no boundary.
- Consequence: `deny(dmz, db, any)` does not stop web -> fileserver traffic
  that transits the db segment (tested: from web, fileserver stays visible).
  The alternative ("a rule naming the boundary's segments applies to transit
  traffic") makes `allow(internet, dmz, any)` open everything behind the dmz,
  which seemed worse.
- **Confirm:** packet identity, or should rules also match transit segments?

### 12. Vantage validity = live session + link path to the internet; firewall rules don't cut it
- Loss causes in the design are kill_session, isolate and restore.
  **Chosen:** valid while the pinned session is alive and the host still has a
  link path to the internet. isolate cuts the path; the session itself lives
  on (tested).
- Consequence (visible in the example pair): after the defender example's
  `block(internet)`, an attacker already on web keeps its vantage and keeps
  acting from web, because block is a firewall rule, not a link cut.
  Attacks from web are still subject to `block(web)` or `deny(web, ...)`.
- **Confirm:** or should a blanket `block` of the channel (internet, or the
  vantage host) also lose the vantage?

### 13. loot/exfil/pivot reach the target through its own internet path; event `source` = vantage
- loot, exfil and pivot work through the session on the target, so their
  `reachable` row is "the target has a link path to the internet" (exfil as
  before, locked design item 7), with no vantage firewall check. The row now says
  "web has a path to the internet".
- `Event::source` is the vantage at START (was always "internet"). So after a
  pivot, the defender example's `block(e.source)` would block web.
- **Confirm:** both.

### 14. scan visibility rule; internal scans still always observable
- **Chosen:** a host is visible if it is the vantage, or there is a link path
  from the vantage and the firewall lets at least one of its service ports
  through. scan keeps its Phase 3 scope (hosts in segments linked to the
  scanned segment), filtered by visibility, and gains an informational
  `visible` row ("from internet: 1 host(s) visible; hidden: db, fileserver").
- `scan_detected` stays always observable even when scanning from inside.
- **Confirm:** "at least one open port" as visibility, and the always-observable
  internal scan.

### 15. Same-tick pivot + kill_session; one lost-vantage note
- Per ruling #7, both are checked against the same world, so the pivot
  succeeds and pass 2 applies both in fiber order: the vantage moves to web,
  then is lost. The engine logs two `vantage_changed` rows that tick
  (tested).
- The "acting from internet (vantage on web lost)" row is added to the next
  *remote* attacker action (scan/probe/exploit/login), and START clears the
  note: a bookkeeping write at START that no check reads.
- **Confirm:** fine as is.

### 16. The attacker example now pivots, and succeeds against the default world
- `tests/data/attacker_example.arena` gains `pivot(h)` and rescans from web:
  `db = find(scan(dmz), "db")` (from the internet, `scan` no longer shows db).
  Its AST golden file and the interpreter test's expected call sequence were
  updated.
- Against the default world the chain now **succeeds**: db is closed to the
  internet but internal traffic is allowed. Phase 3's e2e test expected the
  login to fail on the firewall row. It now asserts the pivoted chain (scan
  sees 1 host, pivot, scan sees 3, login from web passes the firewall, exfil
  succeeds). A new test pins the segmented world (`deny(web, db, 3306)`): the
  scan from web hides db, so the example finds no db and never exfils. The
  firewall-row denial itself is pinned by sample (e) and `pivot_tests.cpp`.
- **Confirm:** fine as is.

---

## Phase 4a STEP 3b — new entries (2026-12-04)

### 5. RESOLVED (ruling: accepted): egress is default-allow
- `exfil` now checks `host -> internet` through the firewall. Inbound is
  default-deny, but default-deny egress would make every exfil fail in the
  Front Door world (it has no outbound rules). **Chosen:** the first any-port
  rule matching (src `any`/host/segment, dst `any`/`internet`) decides, and
  no match means allow. Port-specific rules are ignored for egress, since
  exfil has no well-known port.
- **Confirm:** default-allow egress, and ignoring port-specific rules.

### 6. RESOLVED (ruling: accepted): `block(x)` cuts both directions
- Your ruling says `block` during a slow exfil should abort it, but a
  front-inserted `deny x -> any` alone doesn't touch `db -> internet`.
  **Chosen:** `block(x)` inserts `deny x -> any` and `deny any -> x` at the
  front, so `block(internet)` also stops egress to the internet.
- **Confirm:** blanket block means both directions.

### 7. RESOLVED (ruling: CHANGED to simultaneous; implemented): same-tick completions
- **Now:** every action completing on a tick is re-checked against the same
  world (pass 1), then the effects of all that passed are applied in fiber
  order (pass 2). SPEC_SIM.md §2a. Tested: an exploit and an isolate completing
  on the same tick both take effect; an `inspect` completing alongside an
  exploit doesn't see the new session. Race (c) still passes.
- Implementation note (`engine.cpp`, `shortcut:` comment): pass 2 reuses each
  action's checked apply path, which is equivalent to unconditional
  application only because the single attacker fiber applies first and
  defender effects are idempotent among themselves. Revisit if the attacker
  gets several concurrent fibers (Phase 4b).

<details><summary>Original entry</summary>

### 7. Same-tick completions: attacker first
- Completions are processed in fixed fiber order (attacker main, defender
  main, handlers). When an attacker action and a defender action complete on
  the same tick, the attacker's resolves first. Example: an `exploit` (cost 2)
  that triggers an alert whose handler immediately `isolate`s (cost 1, spawned
  the same tick, starts next tick) completes on the same tick as the isolate,
  and wins. Race test (c) therefore uses an isolate that genuinely lands
  earlier.
- **Confirm:** keep attacker-first ties, or apply defender completions first
  (or apply all effects, then deliver results)?

</details>

### 8. RESOLVED in Phase 4b (locked design item 5): actions depend on a specific session
- Remote actions depend on the session at the vantage; loot, exfil and pivot
  on the lowest-id live session on the target at START. Killing that session
  aborts the action even if another session on the host is alive (tested).
  SPEC_SIM.md §2b.

<details><summary>Original entry (accepted for now in 4a; revisit in Phase 4b): "the session the action depends on" = any live session on the target</summary>

- COMPLETION re-runs `has_session`: does the attacker still have *a* live
  session on that host. It doesn't pin the specific session that was alive at
  START. With one foothold (every current scenario) this is the same thing. If
  the attacker holds two sessions on db, killing one doesn't abort the exfil.
- **Confirm:** or pin the exact session id from START.

</details>

### 9. RESOLVED (ruling: accepted as is; "who changed what" debrief noted for Phase 7 in ROADMAP): smaller choices made in 3b
- The abort row's detail is the failed check's own detail ("aborted at
  completion (tick 7): host not reachable (or unknown)"), not "db isolated at
  tick 7". The world doesn't record who changed what, or when.
- Read-only actions (`scan`, `probe`, `inspect`, `loot`, `investigate`)
  return the result computed at COMPLETION (the re-run), so it reflects the
  world when the answer arrives. `inspect(db)` lists the sessions alive at its
  completion tick.
- A defender action's outcome is decided at START (trace, provisional result)
  and re-checked at COMPLETION like any other. The attacker can't change any
  defender precondition today, so defender actions don't abort in practice
  (except `kill_session` on an already-dead session).
- `match_ended` sits on the last tick that produced a row. `MatchResult::
  ended_tick` still reports the tick the loop actually stopped at (one later
  when the match ends because everything finished; `ticks_per_match` when it
  hit the cap). The row's detail states both.

---

## Phase 4a (STEP 2–3, 2026-12-04)

### 1. RESOLVED (ruling: fix accepted): stack overflow in `Task<T>` (`core/lang/coro.h`)
- **Verified in 3b:** with the fix temporarily reverted, both regression tests
  (plain loop, and a loop calling a non-pausing user func) crash with
  `STATUS_STACK_OVERFLOW`. Restored, they pass. The full suite also passes in
  a Release (`-O2`) build.
- **Found:** the first time the engine ran a defender `main:` with a
  pure-compute `while true:` loop, the process died with
  `STATUS_STACK_OVERFLOW` inside the first `Fiber::advance()`. This is not an
  engine bug and it predates Phase 4a: plain `Interpreter::run_main()` with the
  default `Limits` crashes the same way. `Task::await_suspend` returned the
  callee's handle (symmetric transfer) and assumed the compiler turns that into
  a tail call. GCC on Windows x64 at `-O0` doesn't, so every child coroutine
  that finished without suspending added C++ frames, about 1100 within a
  single 5000-step slice. Phase 2's tests and `run_ast` always used
  `step_budget` 50–100, which hid it.
- **Fix:** `await_suspend` now runs the callee inline and returns `bool`. If
  the callee finishes without suspending, the caller carries on on the same
  frame. If it genuinely suspends, it returns `true` and its later completion
  transfers back through `final_suspend` as before. One flag in the promise
  (`running_inline`). This uses no compiler-specific tail-call behaviour. All
  earlier coroutine, interpreter and fiber tests pass unchanged.
- **Regression test:** `interpreter_tests.cpp` "a full default-size
  step-budget slice does not grow the C++ stack", plus the engine's
  endless-defender-main test.
- **Confirm:** this touches the Phase 2 core (`coro.h` only; no changes to
  `eval`/`exec`). It's the one non-test change to `core/lang` this step.

### 2. RESOLVED (ruling: two-phase actions, implemented in 3b): effects timing
- Superseded by SPEC_SIM.md §2a: checks + events at START, re-check + effects
  at COMPLETION, abort if the opponent changed things. Race tests (a)/(b)/(c)
  replace the old race test.

<details><summary>Original entry</summary>

- **What `engine.cpp` does:** world effects, the trace and events happen when
  an action STARTS, and the result reaches the fiber at COMPLETION. That
  matches the ROADMAP's recommendation and is tested ("effects timing …").
- **Consequence:** an action's effect is done the moment it starts, so an
  in-flight exfil can never be *blocked before completion*. The ROADMAP STEP 3
  wording ("slow-exfil vs logging defender ⇒ detected/blocked before
  completion") can't be met. Also, slow exfil has noise 0 by design
  (SPEC_SIM.md §3), so it's never detected at all.
- **What was tested instead:** the race test shows two outcomes from timing
  alone. The defender spots the exploit at tick 0 and isolates db 5 ticks
  later. An attacker whose exfil *starts* before that wins, and the same
  attacker with a `wait(5)` first loses. A third case pins down the
  consequence above: a 5-tick slow exfil that starts before the isolate still
  succeeds, even though it completes after it.
- **Confirm:** keep effects-at-start (an exfil "happens" when it starts)? The
  alternative would be applying some effects at completion (e.g. exfil
  succeeds only if still reachable at T+cost), so slow exfil really races
  detection. That's a design change for you to decide; it isn't implemented.

</details>

### 3. RESOLVED (ruling: zero-cost actions finish within the tick, implemented in 3b)

<details><summary>Original entry</summary>

### 3. Zero-cost actions take 1 tick in the engine
- `log`, `find`, `open` and `wait(0)` cost 0 in SPEC_SIM.md §4, but
  `engine.cpp` uses `max(tick_cost, 1)` (documented there: a fiber resumed in
  step 1 can't be resumed again in the same tick). So `log("x")` costs a tick
  in a match.
- **Chosen:** left as is (it's the engine's documented rule). STEP 5's spec
  sync should state it in SPEC_SIM.md.
- **Confirm:** is a free `log`/`find` worth a more complex within-tick loop?

</details>

### 4. RESOLVED (rulings in 3b): smaller observations
- `first_detection_tick`: left as is (ruling).
- `block()`: now inserted at the front (and both directions, see #6);
  exfil checks egress (#5). The defender example's `block(e.source)` now cuts
  the attacker off (tested).
- `match_ended`: now a `System` row on the last-activity tick (see #9).

<details><summary>Original entry</summary>

### 4. Smaller observations (no change made)
- `first_detection_tick` is only tracked when a defender program exists. An
  attacker-only match always reports "never", even if a sink would have
  observed the noise.
- `block(src)` appends a deny rule at the END of the first-match-wins
  firewall list, so it never overrides an earlier `allow` (e.g. the default
  `allow internet→web:80`, or the defender example's own). `exfil` doesn't
  consult the firewall at all. So the defender example's
  `block(e.source)` has no practical effect. This is Phase 3 semantics; it
  matters for 4a/4b gameplay. For the race test the defender uses
  `isolate(db)` instead.
- The `match_ended` row carries a default `FiberId` (shows as attacker main),
  and `ended_tick` is one past the last tick with activity. Cosmetic.

</details>
