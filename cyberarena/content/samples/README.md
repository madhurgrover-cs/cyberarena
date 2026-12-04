# Demo scenarios: the Phase 4a races and the Phase 4b pivot

Each pair runs a full match on the Front Door world with `arena_cli`, which
prints a tick-by-tick narrative. Every action STARTS (checks run, noise is
made, nothing changes yet) and COMPLETES its cost in ticks later, when it is
re-checked. If the defender changed things in the meantime, it is ABORTED
with no effect (see `SPEC_SIM.md` §2a).

Build first (`cmake -S . -B build -G Ninja && cmake --build build`), then run
from the `cyberarena/` folder. On Windows use `build\arena_cli.exe`.

| Race | What happens | Command |
|---|---|---|
| (a) slow exfil vs a hunter | The attacker steals `customers.db` slowly (5 ticks, no noise, so no alert ever fires). The defender keeps inspecting db and killing every session it finds, and kills the attacker's session mid-transfer. The exfil is **ABORTED at completion: no foothold on db**. | `build/arena_cli content/samples/race_a_attacker.arena content/samples/race_a_defender.arena --ticks 12` |
| (b) fast exfil vs logging | The same chain with a fast (1-tick, noise 100) exfil. The defender's log sink sees it and the alert fires at once, but the `isolate(db)` it triggers lands a tick after the exfil completes. **Objective MET despite detection.** | `build/arena_cli content/samples/race_b_attacker.arena content/samples/race_b_defender.arena` |
| (c) isolate lands mid-flight | The attacker's `probe` trips a sensitive sensor. The defender isolates web while the follow-up 2-tick `exploit` is still in flight, so the exploit is **ABORTED at completion: host not reachable**. | `build/arena_cli content/samples/race_c_attacker.arena content/samples/race_c_defender.arena` |

Phase 4b adds the attacker's **vantage**: the host it acts from. It starts on
the internet, where only web is visible; `pivot(web)` (needs a session on
web) moves it inside, where internal traffic is allowed unless the defender
segments the network. Attacker STARTED lines show "from internet" / "from
web", and vantage changes get their own VANTAGE lines.

| Sample | What happens | Command |
|---|---|---|
| (d) pivot through a flat network | The attacker exploits web, loots its credential, pivots onto web and logs into db from there: db's MySQL port is closed to the internet, but web -> db is internal traffic, allowed by default. The defender only watches the perimeter (it sees the exploit, which doesn't help). **Objective MET.** | `build/arena_cli content/samples/pivot_attacker.arena content/samples/flat_defender.arena` |
| (e) segmentation stops it | The same attacker against a defender whose setup adds `deny(web, db, 3306)`. The pivot still works, but the login from web is **blocked on the firewall row: "from web: denied by rule (web -> db:3306) at dmz -> db"**, so the exfil has no foothold. **Objective not met.** | `build/arena_cli content/samples/pivot_attacker.arena content/samples/segmented_defender.arena` |

Races (a) and (b) start from a misconfiguration: the defender's `setup:`
opens db's MySQL port to the internet (`allow(internet, db, 3306)`), which is
what lets the attacker reach db at all. Race (a)'s defender hunts forever, so
`--ticks 12` stops the match shortly after the abort.

The original example programs also run end to end (the attacker pivots onto
web, but the decoy left it holding no usable credential for db):

    build/arena_cli tests/data/attacker_example.arena tests/data/defender_example.arena --ticks 30

Options: `--seed N` (detection is deterministic in Phase 4a, so the seed
doesn't change the outcome) and `--ticks N` (the match length cap, default 200).
