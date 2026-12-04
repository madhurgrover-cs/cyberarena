# Phase 2 review — coroutine tree-walking interpreter

Builds on Phase 0/1. Programs now run: variables, control flow, functions,
lists, and — the point of this phase — a running program can suspend on an
action call and resume later with locals and the call stack intact.

---

## 0. Before this phase: a Phase 1 retrofit (symbol resolution)

Phase 2's own preconditions named a design that didn't actually exist in the
repo (`KNOWN_SYMBOLS`, with the parser/checker already emitting distinct
`Symbol`/`Ident` nodes) — Phase 1 had instead resolved symbol-vs-variable with
a positional heuristic in the checker, flagged as an open question at the
time. Per your correction, that heuristic is gone, replaced with:

- **The parser stays purely syntactic.** Every bareword is an `Ident`; the
  parser never decides symbol-vs-variable (see `core/lang/parser.cpp` —
  unchanged from Phase 1 in this respect).
- **The checker resolves it**, against a `SymbolTable` (`std::unordered_set
  <std::string>`) passed in as a parameter — `check(Program&, Role, const
  SymbolTable&)`. This is domain vocabulary (host/segment names, vuln names,
  event kinds, ...), not a language-level constant, so `core/lang` never
  hardcodes it. `check()` now mutates its `Program&` in place: an `Ident`
  that isn't a declared variable (and isn't a known function) is rewritten to
  a `Symbol` node when its name is in the table; otherwise it's an undefined-
  variable diagnostic. **A declared variable always wins over a same-named
  symbol** (ordinary shadowing) — necessary because the same bareword means
  different things in different programs: `creds` is a variable in the
  attacker example (`creds = loot(h)`) and an enum-like symbol in the
  defender example (`plant_decoy(web, creds)`, never assigned there). Scope
  is checked first; the symbol table is only consulted for names with no
  declaration.
- `default_symbols()` (`core/lang/checker.h`) seeds the table used by
  `check_source`/`run_program` — the vocabulary you gave: host/segment names
  (`internet dmz web db fileserver any`), services (`http mysql ssh smtp`),
  vulns (`sqli creds`), event kinds (`decoy_used exploit_attempt
  login_failed scan_detected`). Phase 3's simulation/map passes its own table
  through the same parameter; nothing in `core/lang` changes.

Both example programs still check clean under their own role, with no
positional reasoning anywhere — `tests/lang/checker_tests.cpp` adds a test
that directly proves the table is a parameter (the same program checks clean
or not purely based on what `SymbolTable` is passed to `check()`) and a test
proving the shadowing rule.

---

## 1. The coroutine core (`core/lang/coro.h`)

`Task<T>` is the only coroutine machinery in the project, isolated in its own
file per your instruction, heavily commented. It's the standard "eager task"
pattern (as in cppcoro): `co_await someTask()` calls one coroutine function
from another via **symmetric transfer** — the callee runs immediately, as a
tail call, so a chain of nested `co_await`s costs no C++ stack growth. When
some leaf awaiter genuinely suspends (doesn't transfer to another handle),
that unwinds the *entire* chain in one step, back to whoever called
`.resume()` — every intervening frame is left suspended in memory.

**The one non-obvious, load-bearing detail**, documented prominently in
`coro.h` and proven by `tests/lang/coro_tests.cpp` before any AST code was
written (per the work order): after the first `.resume()` call starts a
chain, a driver must **not** call `.resume()` on that same outermost handle
again to continue past a suspension — that handle is merely parked at "just
initiated a co_await"; resuming it re-enters that expression, not the actual
pause point, and reads the not-yet-produced result (I hit exactly this as an
`optional` assertion failure while first writing the test). The correct
handle is whatever was passed into the **leaf awaiter's own**
`await_suspend(coroutine_handle<> h)` — that `h` names the truly-suspended
frame. Every leaf awaiter therefore stashes `h` into the shared `RunState`
(`interpreter.cpp`) as `run.leaf`, and the driver resumes `run.leaf`, not the
`Task` it started with. `coro_tests.cpp`'s second test builds a three-level
nested toy coroutine chain and resumes it exactly this way, checking that a
paused inner frame's locals survive the pause.

No "suspend reason" is threaded through `promise_type` at all: every
tree-walking function takes the interpreter's own mutable state
(`EvalContext`, wrapping a `RunState&`) as a plain function parameter, and the
two leaf awaiters read/write it directly — simple, ordinary C++, not coroutine
plumbing.

## 2. The Value model (`core/lang/value.h/.cpp`)

`Value` is a tagged struct (matching the project's existing `NodeKind`-tag
style, not `std::variant`, since `Value` is recursive — a `List` holds
`Value`s, `Result::fields` holds `Value`s — and `std::variant` doesn't have
`std::vector`'s standardized incomplete-type support). `Result` is declared
after `Value` in the header and reached through a `shared_ptr` purely to
break that ordering cycle; it carries no reference-identity meaning.

Kinds: `Nil Int Bool Str Symbol List Result Handle`. `Result` is `{success,
detected, reason, fields}` where `fields` is a small order-preserving
`vector<pair<string,Value>>` (not `std::map`, for the same incomplete-type
reason). `Handle` is `{type, id}` — Phase 2 has no simulation to point into,
so it's inert data; later phases give `type` meaning.

**Truthiness**: `nil`/`false`/`0`/`""`/`[]` are false; a `Symbol` is always
true (a symbol name is never "empty"); a `Handle` is always true; a `Result`
is true iff its `success` field is true (the natural reading of `if
r.success:` as the idiom, but it does mean a bare `if r:` on a failed result
is also false — documented in `value.h`).

**Equality**: never crosses kinds (`Value::str("a") != Value::symbol("a")`
despite equal text) — this matters because a checker-resolved `Symbol` and a
scope-declared `Ident` holding the identical string must stay distinguishable
at runtime. `Result` equality compares only `success`/`detected` (the two
fields programs actually branch on); `reason` and the free-form `fields` are
not compared.

**Field access** (`x.foo`) is `Value::field(name)`, returning `nullopt` for
any kind without fields (a plain `Int`/`Str`/`List` has none) — the
interpreter turns a `nullopt` into a runtime diagnostic, not a crash.

## 3. `ActionHost` (`core/lang/host.h`) — one deviation from the sketch

The prompt's sketch declared `virtual Result perform(const ActionCall&)`.
Implemented instead as **`virtual Value perform(const ActionCall&)`**.
Reason: `scan(dmz)` needs to produce something a `for` loop can iterate
(`hosts = scan(dmz)` then `for h in hosts:`), which requires a `List`, not a
`Result` — the two example programs cannot actually run end-to-end with the
seam narrowed to `Result` specifically. `Value` is a strict generalization
(a host that wants `Result` semantics returns `Value::make_result(...)`,
exactly as before) and costs nothing. Flagging this the same way the Phase 1
`if`/`end` fix was flagged — a small, forced-by-the-examples correction,
implemented and documented rather than blocking on it.

`ActionCall` is exactly `{name, args}` as specified — a method call
`h.open(80)` becomes `ActionCall{"open", [h, 80]}` (receiver as `args[0]`),
per the prompt's own rule; there's no separate receiver field.

`StubActionHost` (`tools/stub_host.h`, not `core/`) records every call in
order and returns either a queued per-action-name `Value` (FIFO) or a fixed
default (`Result{success: true, reason: "stub"}`).

## 4. The tree-walker (`core/lang/interpreter.cpp`)

Every evaluation function is a `Task<Value>` coroutine: `eval_expr`,
`exec_stmt`, `exec_block`, `eval_call`, `perform_action`, `call_function`.
The AST is read-only here — checked, `Symbol`/`Ident`-resolved, role-validated
already; the interpreter re-derives none of that (per the phase's
preconditions).

**Control flow / errors, no exceptions**: rather than a separate "signal"
return type threaded through every `Task<Value>`, two flags live on the
per-invocation state and are checked after every `co_await`:
- `EvalContext::has_returned` + `return_value` — set by `return`, checked by
  `exec_block`/`for`/`while` to stop early. Scoped to **one function call**
  (each `call_function` gets a fresh `EvalContext`, so a callee's `return`
  can never leak into the caller's control flow) — the "no closures" design
  already implied by the checker (a `FuncDef` is checked with only its
  params in scope, no link to the enclosing block; the interpreter matches:
  a function call gets a brand-new `Env`, not a child of the caller's).
- `RunState::has_error` + `error` — set by `runtime_error(...)`, checked
  everywhere, shared across the **whole run including into function calls**
  (a runtime error aborts the entire run_setup/run_main/run_event call, there
  is no try/catch in the language). The first error wins; later ones are
  suppressed once `has_error` is set.

**Scoping / assignment semantics** (an interpreter decision the checker's
static, single-pass scope tracking doesn't fully pin down — its `declare()`
always writes into the current block's scope regardless of whether the name
already exists outside it, which is fine for a "have I seen this name"
static check but says nothing about runtime mutation): `Env::assign` walks
outward from the innermost frame and **mutates an existing binding if one
exists**, otherwise creates one in the current frame — ordinary lexical
scoping with mutable variables, the only choice under which an accumulator
pattern (`total = 0` before a loop, `total = total + x` inside it) behaves as
anyone would expect. `Env::declare` (distinct from `assign`) always binds in
the current frame only, used for function params, the event parameter, and
the `for` loop variable (rebound in the same frame each iteration — one
frame is pushed for the whole loop, not one per iteration, which is
observably identical here since nothing captures per-iteration bindings).
Verified directly by a test with a `while` loop mutating an outer counter.

**Binary/unary operators**: `+`/`-`/`< > <= >=` require two `Int`s; `+` also
accepts two `Str`s (concatenation); anything else is a runtime `Diagnostic`
naming both operand kinds, not a crash. `==`/`!=` use `Value::equals` and
accept any kinds (comparing across kinds is just `false`, never an error).
`and`/`or` **short-circuit** — the right operand is not evaluated at all when
the left already decides the result, proven by a test asserting the skipped
side's action call never reaches the host.

**Method-style calls** (`h.open(80)`) become `perform_action(ctx, node,
"open", [receiver, ...args])`, exactly per the language rule; a plain field
read (`r.success`) never goes through the host at all.

## 5. Limits (the sandbox) — `Limits`, defaults in `interpreter.h`

| Limit | Default | Enforcement |
|---|---|---|
| `step_budget` | 5000 | Evaluation steps allowed per resume slice. |
| `max_slices` | 1000 | Slices one `run_*` call pumps through before giving up. |
| `max_call_depth` | 128 | User-function call stack depth. |
| `max_value_size` | 10000 | A list's length, or a string's length after `+`. |

**Budget** is a genuine coroutine suspension (`BudgetAwaiter`), not an error:
exceeding `step_budget` mid-slice suspends, and the driver's `pump()` loop
just starts another slice — recoverable, matches the spec exactly. One gap
caught while writing the budget test: `exec_stmt`'s per-statement counter
never fires for a `while true: end` with an **empty body** (zero statements
per iteration), which would have spun forever without ever suspending: fixed
by also counting each `while`-loop *iteration* itself as a step (`for`
doesn't need this — its iteration count is already bounded by the iterable's
length, which `max_value_size` caps). `pump()` also caps the *total* number
of slices (`max_slices`): a truly-endless program (an intentional forever
loop, like the defender example's `main:`) can never finish on its own, so
after `max_slices` budget-exhausted slices, `run_*` reports a runtime
`Diagnostic` ("did not finish within its total step budget") instead of
looping forever — this is what makes `run_program`/`run_ast` safe to call on
such a program at all. A bounded loop spanning several slices still
completes normally and correctly (tested with `step_budget` deliberately
smaller than the loop's iteration count).

**Call depth** and **value size** are ordinary runtime `Diagnostic`s: deep
recursion past `max_call_depth`, or an action returning an oversized
list/string, each reported with a location, never a C++ stack overflow or a
crash.

## 6. Public API (`core/api.h`) and `Interpreter` (`core/lang/interpreter.h`)

`run_program(src, role, host) -> RunResult{ok, errors, actions}` is exactly
the minimal shape specified: compile (lexer/parser/checker, with
`default_symbols()`); if the checker found anything, return those diagnostics
without running; otherwise run `setup:` then `main:` to completion against
`host` and return the merged runtime diagnostics plus the ordered action
log. It never injects an `on` event — an attacker program has no `setup`/`on`
to run anyway, and there's no event to inject for a defender program without
more context than three parameters can carry.

That's exactly why **event injection lives on `Interpreter` directly**
(`core/lang/interpreter.h`), not folded into `run_program`: `run_setup()` /
`run_main()` / `run_event(name, value)` are separate calls on one long-lived
object (constructed once per program), so a driver — a test, or eventually a
real scheduler — can run setup, then inject as many events as it wants, in
any order, inspecting `actions()` throughout. This is the "richer object"
the phase's own defender-program-shape requirement asks for; `run_program`
stays the minimal single-shot convenience for the common (attacker) case.
Deliberately **no scheduler**: each `run_*` call executes its block to
completion (or budget-exhaustion/error) before returning; nothing interleaves
`main:` with event handlers — that's explicitly Phase 4, not built here.

## 7. `tools/run_ast.cpp`

`run_ast <file> [attacker|defender]` compiles and runs `setup:`/`main:`
against a generic `StubActionHost`, printing the ordered action log and any
diagnostics. It uses `Interpreter` directly with small demo limits
(`step_budget=100, max_slices=3`) rather than `run_program`'s production
defaults — caught by hand while testing this tool: the defender example's
`main:` is an intentionally endless monitoring loop
(`while true: r = inspect(db); wait(20) end`), and running it under
`run_program`'s default 5,000,000-total-step budget is not "hung" (it does
terminate, correctly, with a diagnostic) but is a bad experience for a
quick manual check. Smaller limits report the same honest outcome almost
instantly; `run_program`'s own defaults are untouched.

## 8. Tests — 63 test cases, 311 assertions, all passing

- `value_tests.cpp` (6 cases): factories, the truthiness table, cross-kind
  equality, `Result`/`Handle` field access, scalars having no fields.
- `coro_tests.cpp` (2 cases): `Task<T>` in complete isolation — a
  never-suspends coroutine, and a three-level nested chain proving
  suspend/resume-via-the-leaf-handle with locals surviving the pause (see §1).
- `interpreter_tests.cpp` (18 cases): pure logic (arithmetic, precedence,
  short-circuit `and`/`or` with a proof the skipped side never runs);
  control flow (`if`/`elif`/`else` branch selection, `for` over a runtime
  list, `while` with outer-variable mutation); functions (params, return,
  additive recursion, depth-cap overflow as a diagnostic); suspend/resume
  (chained action results feeding later calls); limits (an endless `while
  true` hitting the budget and being reported, a bounded loop spanning
  several slices still completing); runtime errors (type mismatch, unknown
  field, oversized list) each as a located `Diagnostic`; and both Phase 1
  example programs actually **running** end-to-end against a scripted
  `StubActionHost` — the attacker example's full exfil chain, and the
  defender example's `setup` plus both its `on alert` branches
  (investigate+patch, and block-on-decoy).
- `lexer_tests.cpp`/`parser_tests.cpp`/`checker_tests.cpp` (37 cases, carried
  over from Phase 1, extended for §0's retrofit): unaffected by this phase's
  interpreter work; two new checker tests cover the symbol-table-as-parameter
  behavior and the variable-shadows-symbol rule.

## Definition of done — Phase 2

- [x] `cmake -G Ninja && ninja` builds with `-Wall -Wextra`, zero warnings
      (verified on a from-scratch build).
- [x] `run_program` executes logic and returns an ordered `ActionCall` log.
- [x] Suspend/resume across `co_await perform(...)` works with locals/stack
      intact — proven directly in `coro_tests.cpp`, exercised throughout
      `interpreter_tests.cpp`.
- [x] No infinite `while` can hang the process; the budget is enforced (a
      genuine, resumable suspension) and an overall run terminates with a
      diagnostic rather than looping forever.
- [x] All runtime errors surface as `Diagnostic`s with source positions; no
      uncaught exceptions, no crashes (`unhandled_exception()` calling
      `std::terminate()` is a broken-invariant guard, not a normal path — the
      interpreter itself never throws).
- [x] Both example programs run and produce their intended action chains
      under a scripted `StubActionHost`.
- [x] `core/` remains free of net/GUI/`<iostream>` (include audit re-run for
      this phase's new files).
- [x] This file.

## Open questions for you

1. `ActionHost::perform` returns `Value`, not `Result` (§3) — confirm, or
   name a different way you'd rather the seam produce an iterable list.
2. Carried over from Phase 1, still open: `api.cpp`/`ast.cpp` as
   implementation files for listed headers; `log` as attacker-only.
3. `Env::assign`'s mutate-existing-else-declare-local rule (§4) is an
   interpreter-level design decision the checker's static pass doesn't pin
   down by itself — confirm this is the semantics you want, since it's not
   literally specified anywhere in the prompts.
