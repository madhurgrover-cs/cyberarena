# Phase 4b review — pivoting and network segmentation

Phase 4b gives the attacker a **vantage**: the host it acts from. Attacks
start on the internet, where the inside of the network is invisible and
firewalled off. Once the attacker holds a session on a host, `pivot(h)` lets
it act from there, and reachability, the firewall and `scan` are all computed
from that host. Internal traffic is allowed by default, so a flat network is
the misconfiguration; the defender's lesson is segmentation
(`deny(web, db, 3306)`). The work order's design was locked; every default
taken inside it is logged in DECISIONS_PENDING.md #10–#16.

Status at close: clean build, zero warnings (`-Wall -Wextra`), **130/130
tests** passing in Catch2 and CTest, in Debug and in Release (`-O2`). 117 at
the end of Phase 4a.

---

## 1. What was built

| Piece | Where |
|---|---|
| `Vantage` on `World`, `segment_path()`, `vantage_problem()`, `refresh_vantage()` | `core/sim/world.{h,cpp}` |
| Reachability from the vantage, boundary firewall check, scan visibility, `pivot`, session dependencies | `core/sim/resolver.cpp` |
| `Resolution::vantage` / `Resolution::session` | `core/sim/trace.h` |
| `pivot` in the attacker action table; `lateral_movement` symbol | `core/lang/checker.cpp`, `core/sim/symbols.cpp` |
| `vantage_changed` log rows | `core/match/engine.{h,cpp}` |
| "from X" on STARTED lines, VANTAGE / VANTAGE LOST lines, final vantage in the summary | `tools/arena_cli.cpp` |
| Samples (d) and (e) | `content/samples/pivot_attacker.arena`, `flat_defender.arena`, `segmented_defender.arena` |
| Tests | `tests/sim/pivot_tests.cpp` (7), engine (+4), e2e (+1), checker (+1) |

Layering is unchanged. `core/lang` gained one table entry (`pivot`) and no
includes. The vantage lives in `core/sim`; the engine only reads it to log
changes.

## 2. The vantage model (SPEC_SIM.md §2b)

- **One vantage:** a host id (or `"internet"`, the default), plus the session
  it rides on and a "lost" note.
- **`pivot(h)`:** 1 tick. Needs a live session on `h` and `h` connected to
  the internet (the attacker's channel to that session). At completion the
  vantage becomes `h`, riding on the lowest-id live session there. Low noise
  (10): a `lateral_movement` event keyed `(h, "network")`, which a default
  sink (threshold 50) misses (#10).
- **Valid** while that session is alive and `h` still has a link path to the
  internet (#12).
- **Remote actions** (`scan`, `probe`, `exploit`, `login`) are evaluated from
  the vantage. `loot`, `exfil` and `pivot` work through the session on the
  target, over the target's own path to the internet (#13). So exfil is
  unchanged: session on the target plus egress.
- **Event `source`** is the vantage at START (#13).

## 3. How paths are evaluated (SPEC_SIM.md §4, *Firewall*)

1. **`reachable`:** a link path from the vantage's segment to the target's
   (`segment_path`, a BFS over links in stored order, so ties always break the
   same way). The row names the source and path: "db reachable from web (path
   dmz -> db)".
2. **`firewall`:** checked at every boundary on that path. Rules match the
   traffic's identity: its origin (the vantage host or its segment) and its
   final target (the host or its segment). The first matching rule therefore
   decides at every boundary. With no matching rule each boundary applies its
   default. A target in the vantage's own segment crosses no boundary (#11).
   Example rows:
   - "from web: denied by rule (web -> db:3306) at dmz -> db"
   - "from web: no rule for web -> db:3306 -- internal traffic allowed by
     default (dmz -> db)"
   - "from internet: no rule for internet -> db:3306 -- default deny at the
     internet boundary (internet -> dmz)"
3. **`scan(segment)`:** keeps its Phase 3 scope (hosts in segments linked to
   the named one), but lists only hosts visible from the vantage: the vantage
   itself, or a host with a path and at least one service port the firewall
   lets through. A new informational `visible` row lists what was hidden. From
   the internet only web shows; after `pivot(web)` db and fileserver appear
   (#14).

## 4. The defaults

| Traffic | Default | Note |
|---|---|---|
| Inbound from the internet | **deny** | unchanged |
| Outbound to the internet (exfil egress) | **allow** | ruling #5, unchanged |
| Internal (host to host, segment to segment) | **allow** | new: the flat network is the misconfiguration |

`block()` still inserts its two deny rules at the front, so it beats every
earlier rule, including internal allows.

## 5. Losing the vantage

- After every applied effect, `apply_action` re-validates the vantage. If the
  pinned session died (`kill_session`, `restore`) or the host was cut off
  (`isolate`), the vantage resets to `"internet"` right there, in pass 2 of
  the simultaneous completion, and a note is left.
- **The engine** compares the vantage around each pass-2 apply and logs a
  `vantage_changed` row for each change: "attacker now acts from web", or
  "vantage on web lost (no session on web) - attacker acts from internet".
- **An in-flight action** that started from the lost vantage aborts at its
  completion. The re-check's new first step (`dependency_problem`) adds the row
  "aborted at completion (tick 3): vantage lost (no session on web)".
- **The next remote action's START trace** opens with "acting from internet
  (vantage on web lost)", which clears the note (#15).
- **Same tick** (ruling #7): a `pivot` and a `kill_session` of its session
  completing together both take effect. The pivot passes pass 1 and is
  reported as successful; pass 2 applies the pivot and then the kill, so the
  vantage moves to web and is lost on the same tick (two `vantage_changed`
  rows, tested). The single-attacker-fiber `shortcut:` in `engine.cpp` pass 2
  is unchanged and still holds: the attacker applies first.

## 6. Ruling #8 revisited (resolved)

Actions now depend on a **specific** session, recorded at START in
`Resolution::session`:

- **Remote actions:** the vantage's session (with `Resolution::vantage`).
  The re-check aborts if the vantage changed.
- **`loot`, `exfil`, `pivot`:** the lowest-id live session on the target. The
  re-check aborts with "no foothold on db (session 0 is gone)" if that session
  died, even if another session on db is still alive (tested).

## 7. Determinism

Nothing new consults the Rng. Every new loop runs over vectors in stored
order (links, hosts, services, rules), and session choice is "lowest live
id". The samples test runs (d) twice and with a different seed, and (e) with
a different seed, and requires identical log hashes. The Phase 4a
determinism test (attacker example vs defender example, now with a pivot) is
unchanged and green.

## 8. Tests added (117 -> 130)

- **`tests/sim/pivot_tests.cpp` (7):**
  - db unreachable from the internet, reachable from web (trace names the source);
  - internal `deny(web, db, 3306)` and `deny(dmz, db, any)` block an attack from web;
  - events carry the vantage as source;
  - pivot succeeds with a session and fails without one (trace and no event);
  - `lateral_movement` is seen only by a sensitive sink;
  - scan visibility from the internet vs from web vs from web after segmentation;
  - ruling #8: exfil aborts when its specific session dies, with another session alive.
- **Engine (+4):**
  - kill_session on web aborts an in-flight exploit from web and resets the vantage (with the next STARTED note);
  - same-tick pivot + kill_session per ruling #7;
  - isolate loses the vantage;
  - samples (d)/(e) outcomes plus determinism over a pivot match.
- **e2e (+1):** the attacker example against a segmented world.
- **Checker (+1):** `pivot` is attacker-only, arity 1.

Updated to the new rules (no assertion weakened):

- the scan resolver test now scans from a web vantage, where it still expects all 3 hosts;
- the attacker-example e2e test asserts the pivoted chain;
- the interpreter test's expected call sequence gains `pivot` and the second `scan`;
- the AST golden file matches the new example.

## 9. Deviations and defaults (DECISIONS_PENDING.md)

| # | Topic | Default taken |
|---|---|---|
| 8 | Which session an action depends on | Resolved per the locked design (§6). |
| 10 | pivot cost/noise/key | 1 tick, noise 10, `(h, "network")`; invisible to default sinks. |
| 11 | Rule matching along a path | Packet identity (origin and target), not transit segments. |
| 12 | Vantage validity | Session alive + link path to the internet; firewall rules (incl. `block`) don't cut it. |
| 13 | loot/exfil/pivot reach; event source | Through the target's own internet path; source = vantage. |
| 14 | scan visibility | Vantage, or path + at least one allowed service port; internal scans still always observable. |
| 15 | Same-tick pivot + kill; lost note | Both apply (two rows); note shown on the next remote action. |
| 16 | Attacker example | Now pivots and rescans; succeeds against the default (flat) world. |

The attacker example shows #12: after the defender example's
`block(internet)`, the attacker already on web keeps acting from web. It
still fails, because the decoy left it with no usable credential.

## 10. Left for later (not Phase 4b)

Out of scope, per the work order:

- more than one vantage, or chains of vantages;
- extra attacker fibers, which is when the pass-2 `shortcut:` must change;
- attacker event handlers;
- maps from JSON;
- scoring.

Next is Phase 5 (LAN), then Phase 6 (GUI) and Phase 7 (playtest, with the
"who changed what" debrief).
