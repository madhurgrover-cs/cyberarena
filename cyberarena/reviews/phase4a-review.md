# Phase 4a review — tick scheduler, two-phase actions, `arena_cli`

Phase 4a turns two independently running programs into one deterministic,
shared timeline. Actions take real ticks. The defender sees noise while an
attacker action is still in flight and can react, and an action is
re-checked when it completes, so a timely defender can abort it. This is the
race the game is about.

Status at close: clean build, zero warnings (`-Wall -Wextra`), **117/117
tests** passing in Catch2 and CTest, in both Debug and Release (`-O2`).
85 tests at the end of Phase 3.

---

## 1. What was built

| Piece | Where |
|---|---|
| Tick scheduler (`Match`, `run_match`) | `core/match/engine.{h,cpp}` |
| Externally-driven interpreter handle (`Interpreter::Fiber`) | `core/lang/interpreter.{h,cpp}` |
| Two-phase resolution (`start_action`, `recheck_action`, `apply_action`, `complete_action`) | `core/sim/resolver.{h,cpp}` |
| Coroutine stack fix (`Task<T>::await_suspend`) | `core/lang/coro.h` |
| Match narrative CLI | `tools/arena_cli.cpp` |
| Demo scenarios for races (a)/(b)/(c) | `content/samples/` |
| Engine tests | `tests/match/engine_tests.cpp` (18 cases) |

Layering is unchanged: `core/match` uses `core/lang` and `core/sim`. Neither
of those includes `core/match`, and `core/lang` includes nothing from
`core/sim`. Console and file I/O exist only in `tools/` (and tests).

## 2. The tick loop

`Match::tick()` advances one integer tick. There are no threads, no
wall-clock time and no timers. The match ends when `ticks_per_match`
(default 200) is reached, or when every fiber has finished and the event
queue is empty. An endless defender `main:` doesn't hang the match: it just
never runs again once the match is over.

A **fiber** is one independent thread of control: the attacker's `main:`,
the defender's `main:`, and one per fired `on alert(e)` handler. The
attacker comes first, then the defender, then handlers in spawn order. That
insertion order is the fixed iteration order everywhere; nothing observable
iterates a hash map.

`setup:` runs untimed before tick 0 (world initialisation), with both action
phases back to back.

### Within-tick order (SPEC_SIM.md §2a)

1. **Complete** every action due this tick, *simultaneously*, in two passes
   (ruling on DECISIONS_PENDING #7):
   1. re-check each one against the same world, with nothing applied yet;
   2. apply the effects of every action that passed, in fiber order.

   Results reflect the world as pass 1 saw it. An exploit and an isolate
   completing on the same tick both take effect, and an `inspect` completing
   alongside an exploit doesn't yet see the new session (both tested).
2. **Resume** fibers in fiber order: each gets its delivered result, or one
   step-budget slice if nothing was in flight.
3. **Start** the actions fibers suspended on, in fiber order.
4. **Fire** this tick's *observed* events into a bounded FIFO, then spawn
   handlers while analyst slots are free.

An action started at tick T with cost c > 0 completes at tick T + c, never
sooner, because step 1 of tick T has already passed.

## 3. Two-phase actions (ruling on DECISIONS_PENDING #2; SPEC_SIM.md §2a)

- **START:** the ordered preconditions run, events are emitted and detection
  is decided (it happens here and only here), and the trace is recorded. No
  world effects. The result is provisional.
- **COMPLETION:** the action's *same* checks re-run against the world as it
  is now. That covers everything the opponent can change mid-flight:
  reachability (`isolate`), the firewall (`block`/`deny`, including exfil's
  new egress check), a live session (`kill_session`, `restore`) and the
  target service (`patch`). If a check fails, the action **aborts**: no
  effects, a failed result whose reason is "aborted at completion (tick T):
  <failed check's detail>", and a `completion` trace row. Otherwise the
  effects apply.
- **Implementation:** each `resolve_X` got an `apply` flag that gates its
  world mutations. START is `apply=false`; COMPLETION re-runs the same
  function, so there is no second, drift-prone copy of the checks.
  `resolve()` runs START then COMPLETION, so untimed callers (`setup:`,
  Phase 3's `SimActionHost`) see exactly the Phase 3 behaviour, and every
  Phase 3 test passed unchanged.
- **Start-phase exception: `patch` only.** The service goes down at START
  (`Service::up = false`; probe, exploit, login and `open` against it fail
  for the whole patch window). At COMPLETION its vuln is cleared and it
  comes back up.
- **Zero-cost actions** (`log`, `find`, `open`, `wait(0)`) start and complete
  within the same tick, and the fiber carries on immediately. They still
  count against the step budget, which bounds a loop of them. Tested: the
  same program with and without `log` lines has an identical timeline.

**The race this enables** (tests `race (a)/(b)/(c)`, demo pairs in
`content/samples/`):

- (a) A slow exfil makes no noise but needs a live session on db for 5
  ticks. A defender hunting with `inspect` + `kill_session` aborts it.
- (b) A fast exfil is seen at once (noise 100 >= 50), but finishes before the
  `isolate` it triggers lands. The objective is met despite detection.
- (c) An `isolate` landing while a 2-tick exploit is in flight aborts it.

## 4. The analyst limit

`analyst_limit` (default 2) caps concurrent defender responders. A handler
holds a slot from spawn to finish, and the defender `main:` holds one only
while it has an action in flight. Observed events wait in a FIFO capped at
`event_queue_cap` (default 8). On overflow the *oldest* event is dropped and
logged (`event_dropped`). The queue drains oldest-first whenever a slot is
free, so an older event is never skipped for a newer one. Tested with K=1:
the second handler starts on exactly the tick the first finishes, and
overflow drops exactly the expected events.

## 5. How determinism is guaranteed

- **No RNG in resolution.** Detection is a deterministic threshold
  (`noise >= sink threshold`). The `Rng` still exists and is threaded through
  for the resolver contract, but nothing consults it.
- **Fixed iteration order** everywhere: the fiber vector, the passes, the
  event queue. Integers only. No threads, no wall-clock time.
- **Simultaneous same-tick completion** (§2), so the outcome doesn't depend
  on which side happens to be processed first.
- **`MatchResult::log_hash`** (FNV-1a over a canonical dump of the whole
  log). The determinism test runs the same config twice and gets an
  identical hash. Changing only the seed also gives an identical hash and
  outcome, which proves no stray randomness leaked into resolution.

## 6. The coroutine fix (`core/lang/coro.h`) — found by running the engine

The first time the engine ran a defender `main:` with a pure-compute
`while true:` loop, the process died with `STATUS_STACK_OVERFLOW`. The cause
was older than Phase 4a. `Task<T>::await_suspend` returned the child's handle
(symmetric transfer) and assumed the compiler turns that into a tail call.
GCC/MinGW on Windows x64 at `-O0` doesn't, so every child coroutine that
finished without suspending nested one more resume on the C++ stack. About
1100 frames overflowed within a single 5000-step slice. Phase 2's tests and
`run_ast` always used `step_budget` 50–100, which hid it. Plain
`run_main()` with the default limits crashed the same way.

The fix: `await_suspend` runs the child right away and returns `bool`. If
the child finishes without suspending, the caller continues on the same
stack frame. If it genuinely suspends, its later completion transfers back
as before. One flag in the promise. Two regression tests in
`interpreter_tests.cpp` use the default budget (a plain loop, and a loop
calling a non-pausing user function). With the fix reverted, both crash.
The full suite also passes at `-O2`.

## 7. `arena_cli` and the demos

`arena_cli <attacker.arena> <defender.arena> [--seed N] [--ticks N]` runs a
match on the Front Door world. It prints:

- setup actions;
- per tick: STARTED (cost, completion tick, each check, and every event with
  its noise-vs-threshold comparison and whether the defender sees it), then
  COMPLETED (with the result) or ABORTED (with the failed check);
- zero-cost actions as one INSTANT line (`log` as "says:");
- alerts firing and handlers starting, and alerts lost to queue overflow;
- a summary: objective met, first-detection tick, aborted actions, and why
  the match stopped.

Exit codes: 0 = the match ran, 1 = a program didn't compile or read,
2 = usage. `content/samples/README.md` lists the command for each race, and
a test keeps the samples reproducing their races. Both original example
programs also run end to end.

## 8. Deviations and rulings (from DECISIONS_PENDING.md)

| # | Topic | Outcome |
|---|---|---|
| 1 | Stack overflow in `Task<T>` | Fixed (§6); ruling: accepted, verified by revert. |
| 2 | Effects timing | Ruling: two-phase actions (§3). Replaced the original "effects at start" engine rule. |
| 3 | Zero-cost actions took 1 tick | Ruling: finish within the tick (§3). |
| 4 | `first_detection_tick` only with a defender | Ruling: left as is. |
| 4 | `block()` couldn't override earlier allows; exfil ignored the firewall | Ruling: `block` inserts at the front; exfil checks egress. The defender example's `block(e.source)` now has an effect (tested). |
| 4 | `match_ended` row cosmetics | Ruling: `System` row on the last-activity tick. `ended_tick` still reports where the loop stopped. |
| 5 | Egress default | Ruling: default-allow (inbound stays default-deny). |
| 6 | `block(x)` direction | Ruling: both directions (`x -> any` and `any -> x`). |
| 7 | Same-tick completions | Ruling: changed from attacker-first to simultaneous two-pass (§2). |
| 8 | Which session an action depends on | Ruling: any live session on the target, for now. Revisit in Phase 4b (multiple footholds), noted in ROADMAP. |
| 9 | Abort detail names the failed check, not "db isolated at tick 7"; read-only actions report the completion-time world | Ruling: accepted. A "who changed what" debrief is noted for Phase 7 in ROADMAP. |

Other deviations, flagged here for the record:

- The **`shortcut:`** in `engine.cpp` pass 2: applying effects reuses each
  action's checked apply path. That is equivalent to unconditional
  application only because the single attacker fiber applies first and
  defender effects are idempotent among themselves. If the attacker gets
  several concurrent fibers (Phase 4b), switch to unconditional application.
- **The CLI's world is fixed** (`build_front_door()`). Races (a) and (b) need
  db reachable, so their defender `setup:` opens it
  (`allow(internet, db, 3306)`) as the scenario's misconfiguration, rather
  than adding a CLI world option.
- **CTest discovery fix (STEP 1):** a test name containing an unmatched `]`
  broke `catch_discover_tests` (78 tests merged into one bogus entry). It
  was renamed. CTest and Catch2 counts now agree.
- **ROADMAP STEP 3's original race wording** ("slow exfil blocked before
  completion") was impossible under effects-at-start. Two-phase actions are
  the ruling that made it real (race (a)).

## 9. Tests added in Phase 4a (85 -> 117)

- `tests/match/engine_tests.cpp` (18): engine runs the attacker example;
  `wait(n)` consumes n ticks; action duration; effects timing (events at
  START, effects at COMPLETION); interleaving and within-tick order; analyst
  limit; queue overflow; endless defender main; determinism (hash, and seed
  independence); races (a), (b), (c); zero-cost timeline invariance; the
  defender example's `block`; the `match_ended` row; same-tick exploit +
  isolate; same-tick read snapshot; the sample pairs.
- `tests/sim/resolver_tests.cpp` (+5): START has no effects and COMPLETION
  applies them; a mid-flight isolate aborts; the patch window; `block` at the
  front; exfil egress (via `deny` and via `block`).
- `tests/lang/interpreter_tests.cpp` (+2): the default-budget stack
  regression tests.
- `tests/lang/fiber_tests.cpp` (7): the `Fiber` driver API.
- `tests/sim/detection_tests.cpp`: rewritten for threshold detection before
  the break, and one test name fixed for CTest.

## 10. Left for later (not Phase 4a)

Phase 4b, pivoting: reachability from the attacker's current foothold, and
revisiting #8 and the pass-2 `shortcut:`. Then Phase 5 (LAN), Phase 6 (GUI)
and Phase 7 (playtest, including the "who changed what" debrief). See
ROADMAP.md.
