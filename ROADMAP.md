# ROADMAP.md — CyberArena

The live task list and phase status. Work top to bottom. Each task has a
done-check — a task is done only when its check passes AND the build is clean
with zero warnings AND the full test suite passes. Commit after each green
task. See CLAUDE.md for the rules.

Status legend: [x] done · [~] in progress / partial · [ ] not started

---

## Phase status overview

- [x] Phase 0 — build skeleton (CMake/Ninja/Catch2, core vs tools layering)
- [x] Phase 1 — language front end (lexer, parser, checker)
- [x] Phase 2 — coroutine tree-walking interpreter (suspend/resume, sandbox)
- [x] Phase 3 — world, resolver, reason traces, SPEC_SIM.md
- [x] Phase 4a — tick scheduler, two-phase actions, arena_cli (closed; see reviews/phase4a-review.md)
- [x] Phase 4b — pivoting / source-relative reachability (closed; see reviews/phase4b-review.md)
- [ ] Phase 5 — LAN networking (two laptops)
- [ ] Phase 6 — GUI client (ImGui)
- [ ] Phase 7 — playtest & balance

---

## STEP 0 — Repo hygiene (do first, before any long run)

- [x] `git init`; add `.gitignore` (ignore `build/`, editor files); commit the
      current tree as the baseline.
      Check: `git status` clean except intended files; `build/` untracked.

## STEP 1 — Unblock the build (small, mechanical)

- [x] Create `tools/arena_cli.cpp`. A minimal stub that compiles and links is
      fine for now (real narrative output comes in STEP 4). It must at least
      build as the target `CMakeLists.txt` already declares.
      Check: `cmake -S . -B build -G Ninja` configures with no missing-file
      error.
- [x] Create `tests/match/engine_tests.cpp`. May start as an empty Catch2 file
      (one trivial `TEST_CASE` that passes) so the target builds; real tests
      come in STEP 3.
      Check: target builds; `arena_tests` runs.
- [x] Fix the CTest name bug: the test name containing `(0, 100]` in
      `tests/sim/detection_tests.cpp:97` has an unmatched `]` that breaks
      CTest discovery. Rename it so brackets are balanced (e.g. "for any
      threshold in the open-closed range 0 to 100").
      Check: `ctest --test-dir build` lists all tests individually and the
      merged-bogus-entry failure is gone; direct `arena_tests` still green.
- [x] Clean configure + full build + both test runners green.
      Check: CTest count == direct Catch2 count; zero warnings.
      → COMMIT: "phase4a step1: unblock build, fix ctest discovery"

## STEP 2 — Prove the scheduler actually runs (attended — do this before any long unattended run)

The engine has never executed. This step is verification, not new features.
Expect to find real bugs here; that is the point.

- [x] Write a tiny driver (a temporary test or a mode of `arena_cli`) that
      builds the Front Door world and runs the attacker example program alone
      through the engine for a bounded number of ticks.
      Check: it runs to completion without hanging or crashing, and prints (or
      logs) a tick-by-tick sequence of actions.
- [x] Confirm actions consume their `tick_cost`: an action started at tick T
      delivers its result at T + cost, not instantly, not never.
      Check: assert the completion tick of at least one multi-tick action.
- [x] Confirm the `wait` note at `resolver.cpp:672` is now handled by the
      scheduler (wait consumes ticks via the engine, not a no-op).
      Check: a program that `wait`s advances the tick counter accordingly.
      → COMMIT: "phase4a step2: engine runs; tick costs consumed"

If the scheduler misbehaves here and the cause isn't quickly clear, STOP,
record findings in DECISIONS_PENDING.md, and leave it for an attended session
— do not thrash on core scheduler logic unattended.

## STEP 3 — Real engine tests (`tests/match/engine_tests.cpp`)

Fill in the tests the interrupted session never wrote. Each is a small,
independent task — good for unattended work.

- [x] Action duration: result delivered at T+cost, fiber's next line doesn't
      run before then.
- [x] Effects timing: decide and document ONE rule and test it. Recommended —
      effects + trace + events apply at action START; the result is delivered
      to the fiber at COMPLETION. Rationale: a 10-tick exfil must be
      detectable DURING those ticks, else slow-exfil-vs-detection isn't a real
      race. (If engine.cpp already implements a different rule, document what
      it does and test that; flag the mismatch in DECISIONS_PENDING.md.)
- [x] Interleaving: defender `main:` and an `on` handler both make progress in
      one match under the fixed within-tick order (resume → start → fire,
      stable id order within each).
- [x] Analyst limit: with limit K=1, two near-simultaneous events ⇒ second
      handler waits; bounded event-queue overflow is recorded.
- [x] Endless defender `main:` (`while true`) coexists with the match ending
      cleanly at match_end — no hang (per-tick step cap from Phase 2 holds).
- [x] Determinism (headline): `run_match` twice, same config ⇒ byte-identical
      tick log (hash and compare). Then vary ONLY the seed ⇒ result still
      identical (detection is deterministic now, so seed must not change the
      outcome in 4a). If it does change, a stray RNG leaked into resolution —
      stop and find it.
- [x] End-to-end race: slow-exfil vs logging defender ⇒ detected/blocked
      before completion; fast-exfil started earlier ⇒ completes first. Two
      outcomes from timing alone. This proves the phase's point.
      → COMMIT after each green test or small group.

## STEP 3b — Rulings on DECISIONS_PENDING (two-phase actions, firewall, zero-cost)

- [x] Move CLAUDE.md and ROADMAP.md from `.vscode/` to the project root.
- [x] Verify the `coro.h` fix: reverting it makes both regression tests crash
      (plain loop; loop calling a non-pausing user func); full suite green in
      a Release (`-O2`) build.
- [x] Two-phase actions (SPEC_SIM.md §2a): checks + events at START,
      re-check + effects at COMPLETION, abort with a "completion" trace row if
      the opponent changed things; `patch` is the only start-phase exception.
      Race tests (a) slow exfil vs inspect+kill_session, (b) fast exfil vs
      logging+isolate, (c) mid-flight isolate aborts an exploit.
- [x] Zero-cost actions (log, find, open, wait(0)) complete within the tick.
      Check: the same program with and without log lines has an identical
      timeline.
- [x] Firewall: `block()` inserts at the front (both directions); exfil
      checks egress; defender example's `block(e.source)` now has an effect.
- [x] `match_ended` is a System row on the last-activity tick.
- [x] SPEC_SIM.md and DECISIONS_PENDING.md updated (new entries #5–#9).

## STEP 4 — `arena_cli` real output (the "first playable" milestone)

- [x] Flesh out `tools/arena_cli.cpp`:
      `arena_cli <attacker.arena> <defender.arena> [--seed N] [--ticks N]`
      runs a full match and prints a readable tick-by-tick narrative (action
      started/completed with cost, observable events with the noise≥threshold
      comparison, defender handler firing), ending with a summary (attacker
      objective met? first-detection tick?).
      Check: both example programs run end to end and the narrative reads
      sensibly to a human.
      → COMMIT: "phase4a step4: arena_cli full-match narrative"

## STEP 5 — Docs & close out Phase 4a

- [x] Write `reviews/phase4a-review.md`: the tick loop, the within-tick order,
      the effects-timing rule chosen, the analyst-limit model, how determinism
      is guaranteed, and any deviations.
- [x] Correct `reviews/phase3-review.md` §3: it still describes RNG-based
      detection; detection is now deterministic thresholds. Note the change
      rather than rewriting history (e.g. "superseded in 4a: detection is now
      threshold-based").
- [x] Confirm SPEC_SIM.md tick-costs match what engine.cpp actually does.
      Check: spot-check 2–3 actions' costs against the engine's behavior.
      → COMMIT: "phase4a: review + spec sync; phase 4a complete"

Phase 4a is DONE when: clean build, zero warnings, all tests pass (including
the race and determinism tests), `arena_cli` plays a full match, and the two
docs above are written/corrected.

---

## Phase 4b — pivoting and network segmentation

Locked design: see the Phase 4b work order (vantage, path reachability,
internal firewall rules, vantage loss, ruling #8 revisited, scan visibility).
Every step: Debug build clean (zero warnings) + full suite green.

- [x] 4b.1 World plumbing: `Vantage` (host, session, lost note) on `World`;
      `segment_path()` (deterministic BFS path); firewall rules match the
      source host's segment too.
      Check: builds; all existing tests green, unchanged.
- [x] 4b.2 Reachability from the vantage: probe/exploit/login check a link
      path from the vantage's segment, and the firewall at every boundary it
      crosses (inbound from internet default-deny, internal default-allow,
      egress default-allow). Every reachability/firewall row names the source.
      Check: test — db unreachable from internet; reachable from web; an
      internal `deny(web, db, 3306)` blocks an attack from web.
- [x] 4b.3 `pivot(h)` attacker action: needs a live session on h; sets the
      vantage at completion; cost 1; noise 10; `lateral_movement` event on
      h/"network". Checker table + symbol + SPEC_SIM.md.
      Check: test — pivot succeeds with a session, fails without (trace).
- [x] 4b.4 `scan(segment)` lists only hosts reachable from the vantage.
      Check: test — scan from internet vs from web differ (db appears).
- [x] 4b.5 Specific-session dependencies + vantage loss: remote actions ride
      the vantage session, loot/exfil/pivot the session on the target; the
      completion re-check gains "vantage still valid"; a dead/cut-off vantage
      resets to internet in pass 2; the next STARTED trace says so.
      Check: tests — kill_session on web aborts an in-flight action from web
      and resets the vantage; same-tick pivot + kill_session per ruling #7.
- [x] 4b.6 Attacker example uses `pivot(web)`; update its AST golden file and
      the expected chains in tests (no test weakened).
      Check: suite green; change logged in DECISIONS_PENDING.md.
- [x] 4b.7 Engine logs `vantage_changed` rows; `arena_cli` shows "from X" on
      attacker STARTED lines and vantage changes/losses as their own lines.
      Check: CLI output reads correctly on a pivot match.
- [x] 4b.8 Samples (d) pivot succeeds, (e) segmentation stops it + README +
      a test pinning their outcomes; determinism test over a pivot match
      (same hash twice, seed changes nothing).
      Check: tests green; CLI runs both.
- [x] 4b.9 Close out: `reviews/phase4b-review.md`, SPEC_SIM.md, CLAUDE.md
      current state, DECISIONS_PENDING.md (#8 resolved, new forks); full
      suite in Debug and Release (`-O2`).

---

## Later phases (sketch only — do NOT start until 4a is closed and reviewed)

- **Phase 4b — pivoting:** done (task list above). Still open for later: the
  #7 `shortcut:` in engine.cpp if the attacker ever gets several concurrent
  fibers; more than one vantage.
- **Phase 5 — LAN:** `server/` (Asio sessions, lobby, protocol) + client net;
  step the `Match` tick by tick; send only each player's fog-filtered view
  (server-side only). Manual IP entry; no discovery, no host migration.
- **Phase 6 — GUI:** ImGui client — editor, reference panel, network map, log
  feed, phase timer, debrief/trace view.
- **Phase 7 — playtest & balance:** map variants, more starter templates,
  complexity-point counter, replay playback, bot-vs-bot balance tool.
  Debrief: record who changed what, so an abort can say "db isolated at
  tick 7" (DECISIONS_PENDING #9).

Each later phase gets its own detailed task breakdown when we reach it; these
one-liners are just the direction.
