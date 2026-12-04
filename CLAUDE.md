# CLAUDE.md — CyberArena

This file is read automatically at the start of every Claude Code session.
It is the persistent contract for how to work on this project. Read it fully
before doing anything. If a request conflicts with it, stop and flag the
conflict rather than silently following either.

---

## What this project is

CyberArena is a C++20 project: a custom high-level DSL + a coroutine-based
tree-walking interpreter + a deterministic attacker/defender network
simulation. Players write programs in the DSL to attack and defend a
simulated network; the simulation resolves their actions and explains, step
by step, why each succeeded or failed. It is a teaching tool first — the
"why" trace is the whole point. Everything is sandboxed; the DSL has no
primitive that can touch a real OS, file, or socket.

It is built phase by phase. Each phase is documented in `reviews/phaseN-review.md`.

---

## Build & test (the facts)

- Toolchain: MinGW/GCC 16.1.0 (WinLibs UCRT), CMake, Ninja. NOT MSVC.
- Configure:  `cmake -S . -B build -G Ninja`
- Build:      `cmake --build build`
- Test (CTest):   `ctest --test-dir build --output-on-failure`
- Test (direct):  run `build/arena_tests` (Catch2) — the authoritative count
- Warnings: built with `-Wall -Wextra`. **Zero warnings is a hard rule.** A
  new warning is a failure, not a note.

A step is DONE only when it builds clean AND all tests pass. Never report a
step done on a build that didn't run tests.

---

## Architecture — non-negotiable

These are invariants. Breaking one is never "a reasonable tradeoff"; if you
think a task requires breaking one, STOP and flag it.

1. **`core/` is pure.** No networking, no GUI, no `<iostream>`, no file I/O
   anywhere under `core/`. Console/file I/O lives only in `tools/`. Standard
   library headers only, inside `core/`.
2. **Dependencies point downward only:** `core/lang/` → nothing;
   `core/sim/` → may use `core/lang/`; `core/match/` → may use both;
   `tools/` and `server/`/`client/` → may use `core/`. Never upward. In
   particular `core/lang/` must not include anything from `core/sim/` or
   `core/match/`.
3. **Determinism is sacred.** Same world + same programs + same seed ⇒
   identical results, every run, every machine. Integers/fixed-point only in
   resolution (never `float`). Exactly one seeded RNG. Fixed iteration order
   (sort by a stable id before any ordered operation; never rely on hash-map
   order for anything observable).
4. **The `ActionHost` seam is fixed.** The interpreter reaches actions only
   through `co_await perform(...)`. Do not add a side channel around it.
5. **No over-engineering.** Plain structs. No templates-for-their-own-sake,
   no plugin systems, no abstract factories, no fields "for realism" that no
   action reads. Favor readable over clever. When in doubt, build less.

---

## Decisions already locked — do NOT relitigate

These were debated and settled in earlier phases. Treat them as fixed:

- `if` blocks close with `end` (like every other block).
- `ActionHost::perform` returns `Value`, not `Result` (so `scan` can return a
  list).
- Action categories are three: `ATTACKER_ACTIONS`, `DEFENDER_ACTIONS`,
  `SHARED_ACTIONS`. `log` and `wait` are shared. Role legality = in own set
  OR in shared.
- **Detection is deterministic thresholds:** an action with noise N is
  detected iff a matching LogSink is enabled AND `N >= threshold`. No RNG in
  the detection path. The RNG object may still be passed around but must stay
  unused in resolution unless a specific action documents why it needs it.
- Action arity is a `{min, max}` range (only `exfil` currently uses the max,
  for its optional `rate` arg).
- Attacks originate from the attacker's single vantage (default
  "internet"; `pivot(h)` moves it) — Phase 4b. More than one vantage is out
  of scope until a later phase asks for it.

If a change seems to require overturning one of these, that's a STOP-and-ask,
not a judgment call.

---

## How to work (the discipline that makes long unattended runs safe)

This project has always been built in small, verified steps. That discipline
is exactly what lets a session run for a long time without supervision — each
step self-checks, so a wrong turn is caught immediately instead of compounding.

1. **Work in the documented order.** `ROADMAP.md` holds the current task list.
   Do tasks in order. Do not jump ahead to a later phase.
2. **One change at a time, then build + test.** After every meaningful change,
   build and run the tests before moving on. Do not batch three features and
   test at the end.
3. **Commit after every green step** (see Git, below). A commit is a
   checkpoint you can roll back to.
4. **Specs lead code.** If a change alters behavior that `SPEC_SIM.md` or a
   phase review describes, update the doc in the same step. A stale spec is a
   bug. (Note: `phase3-review.md` currently still describes RNG-based
   detection — it is out of date and should be corrected.)
5. **Write the phase review when a phase completes** (`reviews/phaseN-review.md`):
   what was built, key decisions, and any deviation from the plan.
6. **Flag deviations; never silently "fix" ambiguity.** If the plan is unclear
   or an example contradicts the spec, implement the most sensible reading AND
   write it in `DECISIONS_PENDING.md` (create it if absent) with: what was
   ambiguous, what you chose, why, and what you'd want confirmed. Then keep
   going. Do not stall the whole run waiting on one unclear point.

---

## Autonomous / overnight operation — keep going vs stop

When running unattended for a long stretch, the goal is to make real progress
without thrashing. Rules:

**KEEP GOING (don't wait for a human) when:**
- the next task in `ROADMAP.md` is clear and self-contained
- tests pass after your change
- an ambiguity has a sensible default — take it, log it in
  `DECISIONS_PENDING.md`, move on

**STOP and write a clear note (in `DECISIONS_PENDING.md`), then move to the
next INDEPENDENT task rather than guessing, when:**
- a change would break an architecture invariant above
- a genuine design fork appears with no obvious default (the kind of thing a
  human should decide)
- a test that previously passed now fails and the cause isn't obvious within
  a couple of focused attempts — do NOT "fix" it by weakening or deleting the
  test; leave it red, note it, and move on
- you'd need to overturn a locked decision
- you're about to do something irreversible or wide-reaching (mass refactor,
  deleting many files)

**Never, unattended:**
- delete or weaken a test to make a run green
- disable warnings to silence them
- reintroduce nondeterminism (threads, wall-clock, hash-order iteration) to
  make something easier
- change the toolchain or system security settings
- add a dependency not already in the build

If you hit a hard stop and there is genuinely no independent task left to make
progress on, write the summary in `DECISIONS_PENDING.md` and end cleanly with
a short status — don't loop retrying the same failing thing.

---

## Git (set this up before any long unattended run)

This project is currently NOT a git repo. Initialize it before leaving a
session running:

- `git init`, add a `.gitignore` for `build/` and editor cruft, make one
  initial commit of the current working tree.
- Commit after each green step with a short message (`phase4a: wire engine
  into run_match; tests 95/95`).
- Commit messages end with the attribution lines the session is configured to
  add.
- Never commit `build/` or any secrets.

Git is the safety net for unattended work: every green commit is a rollback
point. Without it, a bad autonomous turn has no undo.

---

## Current state (pointer)

See `ROADMAP.md` for the live task list and phase status. Short version:
Phases 0–4b complete. 4a (`reviews/phase4a-review.md`): tick scheduler,
two-phase actions, `arena_cli`. 4b (`reviews/phase4b-review.md`): the
attacker's vantage, `pivot(h)`, reachability and firewall checked along the
path from the vantage (internal traffic default-allow), vantage loss,
specific-session dependencies; demo scenarios (a)–(e) in `content/samples/`.
130 tests green in Debug and Release. Next is Phase 5 (LAN), not started;
open points live in `DECISIONS_PENDING.md`.
