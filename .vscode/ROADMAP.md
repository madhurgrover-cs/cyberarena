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
- [~] Phase 4a — tick scheduler  ← CURRENT WORK (written, never run, not wired)
- [ ] Phase 4b — pivoting / source-relative reachability
- [ ] Phase 5 — LAN networking (two laptops)
- [ ] Phase 6 — GUI client (ImGui)
- [ ] Phase 7 — playtest & balance

---

## STEP 0 — Repo hygiene (do first, before any long run)

- [ ] `git init`; add `.gitignore` (ignore `build/`, editor files); commit the
      current tree as the baseline.
      Check: `git status` clean except intended files; `build/` untracked.

## STEP 1 — Unblock the build (small, mechanical)

- [ ] Create `tools/arena_cli.cpp`. A minimal stub that compiles and links is
      fine for now (real narrative output comes in STEP 4). It must at least
      build as the target `CMakeLists.txt` already declares.
      Check: `cmake -S . -B build -G Ninja` configures with no missing-file
      error.
- [ ] Create `tests/match/engine_tests.cpp`. May start as an empty Catch2 file
      (one trivial `TEST_CASE` that passes) so the target builds; real tests
      come in STEP 3.
      Check: target builds; `arena_tests` runs.
- [ ] Fix the CTest name bug: the test name containing `(0, 100]` in
      `tests/sim/detection_tests.cpp:97` has an unmatched `]` that breaks
      CTest discovery. Rename it so brackets are balanced (e.g. "for any
      threshold in the open-closed range 0 to 100").
      Check: `ctest --test-dir build` lists all tests individually and the
      merged-bogus-entry failure is gone; direct `arena_tests` still green.
- [ ] Clean configure + full build + both test runners green.
      Check: CTest count == direct Catch2 count; zero warnings.
      → COMMIT: "phase4a step1: unblock build, fix ctest discovery"

## STEP 2 — Prove the scheduler actually runs (attended — do this before any long unattended run)

The engine has never executed. This step is verification, not new features.
Expect to find real bugs here; that is the point.

- [ ] Write a tiny driver (a temporary test or a mode of `arena_cli`) that
      builds the Front Door world and runs the attacker example program alone
      through the engine for a bounded number of ticks.
      Check: it runs to completion without hanging or crashing, and prints (or
      logs) a tick-by-tick sequence of actions.
- [ ] Confirm actions consume their `tick_cost`: an action started at tick T
      delivers its result at T + cost, not instantly, not never.
      Check: assert the completion tick of at least one multi-tick action.
- [ ] Confirm the `wait` note at `resolver.cpp:672` is now handled by the
      scheduler (wait consumes ticks via the engine, not a no-op).
      Check: a program that `wait`s advances the tick counter accordingly.
      → COMMIT: "phase4a step2: engine runs; tick costs consumed"

If the scheduler misbehaves here and the cause isn't quickly clear, STOP,
record findings in DECISIONS_PENDING.md, and leave it for an attended session
— do not thrash on core scheduler logic unattended.

## STEP 3 — Real engine tests (`tests/match/engine_tests.cpp`)

Fill in the tests the interrupted session never wrote. Each is a small,
independent task — good for unattended work.

- [ ] Action duration: result delivered at T+cost, fiber's next line doesn't
      run before then.
- [ ] Effects timing: decide and document ONE rule and test it. Recommended —
      effects + trace + events apply at action START; the result is delivered
      to the fiber at COMPLETION. Rationale: a 10-tick exfil must be
      detectable DURING those ticks, else slow-exfil-vs-detection isn't a real
      race. (If engine.cpp already implements a different rule, document what
      it does and test that; flag the mismatch in DECISIONS_PENDING.md.)
- [ ] Interleaving: defender `main:` and an `on` handler both make progress in
      one match under the fixed within-tick order (resume → start → fire,
      stable id order within each).
- [ ] Analyst limit: with limit K=1, two near-simultaneous events ⇒ second
      handler waits; bounded event-queue overflow is recorded.
- [ ] Endless defender `main:` (`while true`) coexists with the match ending
      cleanly at match_end — no hang (per-tick step cap from Phase 2 holds).
- [ ] Determinism (headline): `run_match` twice, same config ⇒ byte-identical
      tick log (hash and compare). Then vary ONLY the seed ⇒ result still
      identical (detection is deterministic now, so seed must not change the
      outcome in 4a). If it does change, a stray RNG leaked into resolution —
      stop and find it.
- [ ] End-to-end race: slow-exfil vs logging defender ⇒ detected/blocked
      before completion; fast-exfil started earlier ⇒ completes first. Two
      outcomes from timing alone. This proves the phase's point.
      → COMMIT after each green test or small group.

## STEP 4 — `arena_cli` real output (the "first playable" milestone)

- [ ] Flesh out `tools/arena_cli.cpp`:
      `arena_cli <attacker.arena> <defender.arena> [--seed N] [--ticks N]`
      runs a full match and prints a readable tick-by-tick narrative (action
      started/completed with cost, observable events with the noise≥threshold
      comparison, defender handler firing), ending with a summary (attacker
      objective met? first-detection tick?).
      Check: both example programs run end to end and the narrative reads
      sensibly to a human.
      → COMMIT: "phase4a step4: arena_cli full-match narrative"

## STEP 5 — Docs & close out Phase 4a

- [ ] Write `reviews/phase4a-review.md`: the tick loop, the within-tick order,
      the effects-timing rule chosen, the analyst-limit model, how determinism
      is guaranteed, and any deviations.
- [ ] Correct `reviews/phase3-review.md` §3: it still describes RNG-based
      detection; detection is now deterministic thresholds. Note the change
      rather than rewriting history (e.g. "superseded in 4a: detection is now
      threshold-based").
- [ ] Confirm SPEC_SIM.md tick-costs match what engine.cpp actually does.
      Check: spot-check 2–3 actions' costs against the engine's behavior.
      → COMMIT: "phase4a: review + spec sync; phase 4a complete"

Phase 4a is DONE when: clean build, zero warnings, all tests pass (including
the race and determinism tests), `arena_cli` plays a full match, and the two
docs above are written/corrected.

---

## Later phases (sketch only — do NOT start until 4a is closed and reviewed)

- **Phase 4b — pivoting:** sessions become vantage points; reachability is
  computed from the attacker's current foothold, not always "from internet";
  the trace records the source ("reachable from web ✓"). Builds on 4a's
  scheduler. This is the lateral-movement / segmentation lesson.
- **Phase 5 — LAN:** `server/` (Asio sessions, lobby, protocol) + client net;
  step the `Match` tick by tick; send only each player's fog-filtered view
  (server-side only). Manual IP entry; no discovery, no host migration.
- **Phase 6 — GUI:** ImGui client — editor, reference panel, network map, log
  feed, phase timer, debrief/trace view.
- **Phase 7 — playtest & balance:** map variants, more starter templates,
  complexity-point counter, replay playback, bot-vs-bot balance tool.

Each later phase gets its own detailed task breakdown when we reach it; these
one-liners are just the direction.
