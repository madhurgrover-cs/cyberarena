# Phase 3 review — simulation, resolver, and reason traces

Builds on Phase 0/1/2. Actions now mean something: a small fixed world
(`core/sim/world.h`), a resolver that turns one `ActionCall` into effects +
a `Value` + an ordered reason trace + observable events, and a real
`SimActionHost` that replaces the Phase 2 stub with zero changes to the
interpreter.

---

## 0. Before this phase: SHARED_ACTIONS (checker retrofit)

Done first, per the phase's own preconditions. `core/lang/checker.cpp` now
has three tables — `attacker_actions()`, `defender_actions()`,
`shared_actions()` — and `check_call_target` checks a role's own table OR
the shared table exactly once, rather than duplicating `log`/`wait` into
both role tables. `tests/lang/checker_tests.cpp` adds the required proof: a
shared action checks clean under either role, and a role-specific action
(`patch`/`scan`) still fails for the wrong role even though shared actions
now exist alongside it.

One small, forced extension while doing this: the language has no default-
argument or named-argument syntax (confirmed by reading `parser.cpp` — a
`Call`'s args are a plain positional `vector<ExprPtr>`), but this phase's own
`exfil(host, file, rate?)` needs an optional third argument. `ActionTable`'s
value changed from a single `int` arity to an inclusive `{min, max}` range
(`{"exfil", {2, 3}}`); every other action keeps `min == max`. Flagged the
same way Phase 1/2 flagged their own forced corrections — implemented and
documented rather than blocked on.

## 1. The world (`core/sim/world.h` + `.cpp`)

`build_front_door()` is a straight chain, one segment per host past the
firewall, matching the phase prompt's ASCII diagram exactly:
`internet – dmz(web) – db(db) – fileserver(fileserver)`. This choice (rather
than grouping db+fileserver into one internal segment, which the prompt's
"one segment per host is acceptable" phrasing also allows) is what makes
`isolate(host)` — which removes every `Link` touching a host's own segment —
safe by construction: isolating one host can never accidentally cut off
another. See `SPEC_SIM.md §1` for the full host/service/credential table.

**Reachability vs. firewall are deliberately two separate, sequential
checks**, not one combined "is this allowed" query: `World::graph_reachable`
is a pure BFS over `Link`s, ignoring the firewall entirely (this is what
`scan` uses — a topology sweep, not a permission check); `World::
match_firewall_rule` is the separate, ordered, ally-match rule evaluation.
This is what makes property A's own worked example
(`reachable YES, vulnerable YES, firewall NO, detected YES`) possible at
all — if the two were fused, there would be nothing to show "how far it
got." Every attacker action's reachability/firewall checks use a **fixed
source of `"internet"`** — Phase 3 has no pivoting/session-relative source
tracking (an attacker who has already compromised `web` still "acts from
the internet" for reachability/firewall purposes against `db`). This is a
deliberate simplification, not an oversight: modeling a moving vantage point
belongs with Phase 4's session/tick machinery, and building it now would be
exactly the kind of unrequested abstraction the phase's own rules warn
against. One direct consequence, made into a feature rather than special-
cased around: the attacker example's own `login(db, "mysql", creds)` step
fails against the *default* world (db isn't exposed to the internet) —
this is the "the trace shows how far it got" demonstration working exactly
as designed, not a bug. `tests/sim/e2e_tests.cpp` has both versions: the
example as shipped (login fails at the firewall) and the same program
against a world with `db` opened up (the full chain, including `exfil`,
succeeds).

**Two duplications in the prompt's own entity list were resolved by picking
one representation**, to avoid two sources of truth for the same fact:

- `Host.logging_enabled(per service)` and a separate top-level `LogSink`
  entity describe the same thing. Implemented only the top-level
  `World.log_sinks`; no `Host.logging_enabled` field.
- `Host.sessions[]` and sessions being "created by a successful login/
  exploit" (implying they need a stable id, hence a flat store) likewise
  overlap. Implemented only `World.sessions` (a vector, index = handle id)
  with `World::sessions_on(host_id)` as the query a `Host` field would have
  offered.

**`Vuln{id, preconditions}` was simplified to just an id** (`Service::vuln`
is `optional<string>`, no separate `Vuln` struct at all). Nothing in this
phase's action set reads a vuln's own preconditions beyond "does the id
match the one `exploit` was called with" — keeping the sub-structure would
have been exactly the "field no action reads" the phase's own rules
prohibit.

**Credential/session/host handle ids are vector indices**, not the string
ids the prompt's entity sketch implies. `World::hosts`/`credentials`/
`sessions` are index-addressed vectors (`handle_id == vector index`), so
`Value::make_handle(type, id)` resolves in O(1) via `host_by_handle`/etc.
without a name→id side table. Not explicitly specified either way; chosen
for simplicity, not flagged as a concern.

## 2. `find`/`h.open(port)` — carried over, not "invented"

Neither is in the phase's own 7-action attacker list, but both are used,
unconditionally, by `tests/data/attacker_example.arena` (frozen from Phase
1) and both already have checker support from Phase 1/2 (`find` in
`attacker_actions()`; `h.open(...)` as a method call that has *never* gone
through the checker's action-table validation at all — `resolve_expr`'s
`Call` case only calls `check_call_target` for a free `Ident` callee, never
for a `Member` callee; unchanged since Phase 1/2, not touched here). Since
"both example programs must be runnable end-to-end against this real world"
is a hard requirement, the resolver implements both — as the simplest thing
that could work: `find` is a pure lookup over an already-scanned list (no
world touch, no trace, no tick cost); `open` is a lightweight local fact (is
there an exposed service on this port) with no reachability/firewall check,
since it isn't modeled as network traffic. See `SPEC_SIM.md §4`.

## 3. Detection (property B) — real RNG, not a bare threshold

> **Superseded in Phase 4a:** detection is now a deterministic threshold —
> observed iff a matching log sink is enabled AND `noise >= threshold`. No RNG
> is consulted; the `Rng` is still threaded through `resolve()` but unused,
> and the seed no longer changes any outcome. The probability-based test
> described below was replaced. See `SPEC_SIM.md` §3 and
> `reviews/phase4a-review.md`. The text below is the Phase 3 record.

`core/sim/rng.h`'s `Rng` is a splitmix64 generator, not `std::mt19937_64` —
chosen specifically because `<random>`'s distributions are not guaranteed
bit-identical across standard library implementations, which would quietly
break "same world + same seed ⇒ identical traces on every machine."
splitmix64's output is fully determined by its arithmetic.

Detection genuinely draws from the seeded RNG when a log sink is enabled
(`Rng::roll(noise)`), rather than a hardcoded threshold — `tests/sim/
detection_tests.cpp`'s "an enabled log sink makes detection a real,
seed-driven probability" test proves this directly: the *same* enabled sink
and the *same* noise value (`exploit`'s 50) produce different outcomes for
seed 1 vs. seed 2, purely because the seed differs (seeds were picked by
compiling a tiny standalone probe of the RNG's own arithmetic and reading
off its first draw — see that file's header comment). `exfil`'s fast/slow
noise values (100 and 0) are the deliberate exception: chosen as the two
extremes of the *exact same* `roll()` formula specifically so property C's
required test is airtight without hunting for a lucky seed, not as a
special case in the code (`Rng::roll` handles 0/100 as ordinary boundary
values, no branch dedicated to exfil).

## 4. The resolver (`core/sim/resolver.h` / `.cpp`)

> **Superseded in Phase 4a:** effects are no longer applied immediately.
> In a timed match each action is two-phase: START runs the checks and emits
> events with no world effects (only `patch` takes its service down at
> start); COMPLETION re-checks against the current world and applies the
> effects, or aborts with an "aborted at completion" trace row. `resolve()`
> still runs both phases back to back for untimed callers. See `SPEC_SIM.md`
> §2a and `reviews/phase4a-review.md`.

One `resolve_*` function per action, dispatched by name string in `resolve
()`. Every attacker action that touches a host/service follows the same
shape: an ordered chain of early-return precondition checks (each appending
a `TraceRow`), and a trailing "detected" row appended via a local `finish`/
`fail` lambda that's reached from *every* return path — including early
failures — so a blocked attempt still shows as detected/undetected exactly
like the phase's own worked example. `login` is the one exception: a
*successful* login emits no event and no trailing row at all (quiet by
design — only a **failed** login is noisy in this model); flagged in
`SPEC_SIM.md §4` rather than left implicit.

`resolve()` takes `Role` per the stated contract but doesn't currently
branch on it — the checker already enforces action/role legality before any
program runs, so by the time an `ActionCall` reaches the resolver its name
is already guaranteed legal for the role that issued it. Kept in the
signature (not dropped) for contract fidelity and in case a later phase
needs it (e.g. per-role framing of the same event); commented in place
rather than removed, since removing it would be a bigger, unrequested API
change than keeping an unused-but-documented parameter.

A `host`/`src`/`dst` argument arrives in two different shapes depending on
where a program got it — a `Handle("host", id)` from `scan()`/`find()`/an
injected event's `.host` field, or a bare `Symbol`/`Str` naming a host or
segment directly from world vocabulary (`enable_logging(web, "http")`,
`backup(db)`, `deny(internet, db, any)`). `resolve_host_arg`/
`resolve_endpoint_id` handle both uniformly; this was caught by re-reading
`defender_example.arena` closely (its `setup:` block never calls `scan()`,
so every host reference there is a bareword, not a handle) rather than
assumed from the entity sketch alone.

## 5. `SimActionHost` (`core/sim/sim_host.h`)

A thin wrapper: `perform()` calls `resolve()` and stores the full
`Resolution` (trace + events, not just the `Value`) in an ordered vector a
driver can read via `resolutions()`, indexed identically to `Interpreter::
actions()`. Still fully synchronous — `perform()` returns a `Value`
directly, exactly like `StubActionHost` did — so the interpreter's
suspend/resume machinery (`core/lang/interpreter.cpp`, untouched) doesn't
need to know anything changed. Nothing here assumes "instant" in a way that
would block Phase 4 from making `perform()` span multiple ticks — the
`Resolution` it stores per call is already a complete, self-contained
record; a future scheduler can defer *when* `perform()` returns without
touching this shape.

## 6. Public API (`core/api.h`) and `sim_symbols()`

`run_program_sim(src, role, world, seed)` mirrors `run_program` exactly but
checks against `core/sim::sim_symbols()` — `default_symbols()` plus four
names this phase's own actions introduce as barewords a program might type
(`fast`, `slow`, `large_transfer`, `probe_detected`) — and returns the
ordered `Resolution` list alongside the usual `RunResult` shape.
`core/lang` is untouched; the union happens entirely in `core/sim/
symbols.cpp`.

## 7. `tools/run_ast` and `tools/sim_poke`

`run_ast <file> [role] sim` runs against a real `SimActionHost` +
`build_front_door()` and prints each action's trace rows and events right
after it — this is how property A was eyeballed by hand end-to-end; sample
output for the attacker example (matches `tests/sim/e2e_tests.cpp` exactly):

```
3. exploit(host#0, "http", sqli)
     reachable: YES  (web is reachable)
     vulnerable: YES  (vulnerable to 'sqli')
     firewall: YES  (allowed by rule (internet -> web:80))
     detected: NO  (no log sink enabled for web/http -- undetected)
   -> result{success=true, detected=false}
...
6. login(host#1, "mysql", credential#0)
     reachable: YES  (db is reachable)
     firewall: NO  (no matching rule for db:3306 -- default deny)
     detected: NO  (no log sink enabled for db/mysql -- undetected)
   -> result{success=false, detected=false}
```

`tools/sim_poke.cpp` resolves one hand-built `ActionCall` in isolation
(`sim_poke exploit "#web" http '$sqli'`) for debugging a single action
without a whole program.

## 8. Tests — 85 test cases, all passing (verified, not assumed — see §9)

- `tests/sim/world_tests.cpp`: topology, transitive graph reachability
  (ignoring the firewall), an isolated segment losing reachability without
  disturbing its neighbors, firewall ordering/default-deny/first-match-wins.
- `tests/sim/resolver_tests.cpp`: scan's transitive host enumeration;
  exploit success; **property A's exact ordered rows** for a firewall-
  blocked exploit (`reachable YES, vulnerable YES, firewall NO`, `detected`
  still appended as the 4th row); exploit against an unknown host;
  **credential reuse** (a secret looted from web validated purely by
  `valid_on`, with a wrong/fresh credential failing at `account_exists`);
  **decoy** (100%-confidence, always-observable `decoy_used`); defender
  actions (patch, remove, isolate, backup/restore, kill_session), each with
  a success and a clean-failure case.
- `tests/sim/detection_tests.cpp`: **property B** (no sink ⇒ never
  detected, for any seed; an enabled sink ⇒ a real seed-driven probability,
  proven by two seeds disagreeing under identical world state); **property
  C** (exfil fast/slow, both directions, seed-independent by construction);
  resolver-level determinism (same seed twice ⇒ byte-identical trace/event
  sequence; a different seed is free to, and does, differ).
- `tests/sim/e2e_tests.cpp`: the attacker example end-to-end against the
  default world (login fails at the firewall, exactly as designed) and
  against a world with `db` opened up (the full chain, including `exfil`,
  succeeds); the defender example's `setup:` effects (firewall rules,
  logging, decoy, backup) verified directly against `World` state; the
  decoy → `on alert(decoy_used): block(...)` handler firing end-to-end via
  a real injected event built from a real `Resolution`; full-program
  determinism (two fresh-world runs, same seed, identical resolutions).
- `tests/lang/checker_tests.cpp`: the new SHARED_ACTIONS test (§0).

## 9. A note on this environment (not a Phase 3 design decision)

Windows Application Control initially blocked *any* invocation of the
Catch2-linked `arena_tests.exe` outright (small tool binaries like
`run_ast.exe`/`dump_ast.exe` ran fine); once past that, `ctest`/direct
execution failed a level deeper with `STATUS_ENTRYPOINT_NOT_FOUND`, traced
to **two different copies of `libstdc++-6.dll`/`libgcc_s_seh-1.dll` on
PATH** (a Git-for-Windows MinGW install ahead of the WinLibs MinGW actually
used to compile) — the smaller tool binaries happened not to need any
symbol missing from the stale copy, while Catch2's larger surface area did.
Fixed by statically linking the GCC runtime (`-static-libgcc
-static-libstdc++`, gated on `MINGW`) in `CMakeLists.txt` — unrelated to
Phase 3's substance, but without it the test suite couldn't actually be
*run* in this sandbox to verify any of the above, only compiled. Also
switched `catch_discover_tests` to `DISCOVERY_MODE PRE_TEST` so a plain
`ninja` build doesn't itself need to execute the test binary. All 85 tests
(64 carried over + 21 new) pass under `ctest`, confirmed directly, not
inferred from a clean compile.

## Definition of done — Phase 3

- [x] SHARED_ACTIONS precondition done; checker tests green.
- [x] `cmake -G Ninja && ninja` builds with `-Wall -Wextra`, zero warnings
      (verified via a from-scratch clean rebuild).
- [x] `SPEC_SIM.md` specifies args/return-shape/preconditions/effects/
      noise/tick-cost for every action; return shapes match what the
      example programs assume (verified by actually running them).
- [x] Ordered, stop-at-first-fail traces (property A); detection as a real,
      seeded-RNG function of logging + noise (property B) *(superseded in
      4a: now a deterministic threshold, see §3)*; the exfil fast/
      slow tradeoff (property C) — all directly tested, not just wired.
- [x] `SimActionHost` replaces the stub; `core/lang/interpreter.{h,cpp}`
      have zero changes from Phase 2.
- [x] Both example programs run end-to-end against the real world with
      correct traces; resolver-level and full-program determinism tests
      both pass.
- [x] `core/lang/` has no `core/sim` include anywhere (grep-verified);
      `core/` has no `<iostream>`/networking/GUI include anywhere in this
      phase's new files (grep-verified).
- [x] This file.

## Open questions / deviations for you

1. §0: `ActionTable`'s arity became a `{min, max}` range (only `exfil`
   uses `min != max`) — confirm, or say how you'd rather an optional
   argument be expressed.
2. §1: the "acts from the internet" fixed-source simplification (no
   pivoting) — confirmed as deliberate Phase 3 scope, or should reachability
   already be session/position-relative before Phase 4's scheduler exists?
3. §1: two entity-list duplications (`Host.logging_enabled` vs. `LogSink`;
   `Host.sessions[]` vs. a flat `World.sessions`) were each resolved to a
   single representation — confirm, or say which side you'd rather keep on
   `Host` directly.
4. §2: `find`/`h.open` carried over with minimal (no-trace, no-event)
   treatment rather than folded into the phase's 7-action list — confirm.
5. §3: two new event-kind/rate symbols not in Phase 1/2's vocabulary
   (`probe_detected`, `large_transfer`, `fast`, `slow`), added only in
   `core/sim::sim_symbols()` — confirm the naming, or rename before any
   program in the wild starts depending on them.
6. §9: the static-runtime-linking CMake change is environment-motivated,
   not content-motivated — flagging in case it interacts with a CI image
   that doesn't have this DLL-collision problem (it should be a no-op
   there).
