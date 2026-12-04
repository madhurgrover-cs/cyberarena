# Phase 1 review — language front end (lexer, parser, checker)

Text → tokens → checked AST. Nothing runs a program.

Pipeline entry point: `arena::check_source(const std::string&, Role)` in
`core/api.h` → lexer → parser → checker, diagnostics concatenated in that
order.

---

## 1. Lexer (`core/lang/{token.h,lexer.h,lexer.cpp}`)

Hand-written, single pass, no INDENT/DEDENT. `lex(src, diags)` returns
`vector<Token>` always terminated by one `Eof`.

- **Token kinds**: `Ident`, `Int`, `String`; keywords `if elif else for while
  func return on setup main and or not true false in end`; symbols
  `: ( ) , . == != < > <= >= = + -`; `Newline`; `Eof`.
- **Every token carries 1-based `line` and `col`** (start of the token).
  `Int` tokens carry `int_value`; `String` tokens carry the decoded
  `str_value` as well as the raw `lexeme`.
- **Whitespace / comments**: spaces, tabs, `\r` skipped; `# … ` to end of line
  skipped. `\n` is significant and produces a `Newline` token.
- **Strings**: `"…"` with `\" \\ \n \t` escapes decoded. An unterminated
  string (newline or EOF before the closing quote) yields a `Diagnostic` at
  the opening-quote position and lexing resumes on the next line — no throw.
- **Unknown character** (e.g. `?`, lone `!`): `Diagnostic`, skip one char,
  continue.

Newlines are emitted as tokens and consumed by the parser as soft statement
separators; runs of them are skipped. This keeps the lexer free of layout
logic.

## 2. AST (`core/lang/{ast.h,ast.cpp}`)

Base `Node` with a `NodeKind` tag + `virtual ~Node()` and per-kind structs;
children owned by `unique_ptr`. `template<class T> T* as(Node*)` does a
checked downcast (`kind == T::Kind`).

- Expressions: `IntLit StrLit BoolLit Symbol Ident Binary Unary Call Member`.
  `BinOp {And Or Eq Ne Lt Gt Le Ge Add Sub}`, `UnOp {Not Neg}`.
- Statements: `Assign Return ExprStmt If For While`. `If` holds
  `vector<Branch>` (the `if` plus each `elif`) and an optional `else_body`.
- Items: `FuncDef SetupBlock EventBlock MainBlock`; `Program` owns a
  `vector<ItemPtr>`.
- `dump(const Program&)` renders a stable, indented tree (used by `dump_ast`
  and by golden tests).

### `Symbol` vs `Ident`: resolved by the checker, not the parser (updated for Phase 2)

The grammar has **no distinct surface syntax** for enum-like symbols — `sqli`,
`dmz`, `decoy_used` are lexically identical to variable references — so the
parser stays purely syntactic and always emits `Ident` for a bareword. See
`reviews/phase2-review.md` §1 for how the checker now resolves each `Ident`
against a caller-supplied `SymbolTable` (rewriting it to `Symbol` in place
when it matches and isn't shadowed by a declared variable). The original
Phase 1 cut of this file described a positional heuristic instead; that has
been replaced entirely by the table-based resolution below — the heuristic no
longer exists in the code.

## 3. Parser (`core/lang/{parser.h,parser.cpp}`)

Recursive descent for items/statements/blocks; Pratt / precedence-climbing for
expressions. Returns a `Program` (possibly partial) plus diagnostics; never
throws.

**Precedence (low → high)**: `or` < `and` < `== != < > <= >=` < `+ -` <
prefix `not` / unary `-` < postfix `()` / `.` < primary. All binary operators
are left-associative. `( … )` groups.

**Blocks close with `end`** — `func`, `setup`, `on`, `main`, `for`, `while`,
**and `if`**. `if / elif / else` branch bodies are read until `elif` / `else`
/ `end` / `EOF`.

**Error recovery**: on an unexpected token the parser records a `Diagnostic`
with line/col, then `synchronize()`s to the next `Newline` / `end` / `elif` /
`else` (or, at top level, the next `func`/`setup`/`on`/`main`) and continues,
so multiple independent errors surface in one run. A per-statement
progress guard prevents infinite loops on pathological input.

### Deviation: the prompt's example programs were under-terminated

The two example programs in the spec, taken literally, are missing `end`
tokens for their **nested** `if` statements:

- attacker: `if r.success:` and `if login(...).success:` have no `end`;
- defender: `if v.malicious:` has no `end`.

With explicit `end` delimiters and *no* indentation significance (both stated
design goals), those programs are ambiguous — e.g. the attacker `else:` would
bind to `if login(...)` (nearest open `if`) instead of `if r.success:` as the
indentation intends. There is no local, indentation-free rule under which the
example's `end` count is correct: "every `if` needs `end`" makes them two
short; "`if` never takes `end`" leaves a stray `end` at top level.

**Resolution chosen:** `if` closes with `end` like every other block (matches
the language spec's own `if <expr>: … end` line and keeps the grammar
uniform and trivial). The fixtures in `tests/data/` add the missing `end`s so
they express the clearly-intended structure:

```
if r.success:
  …
  if login(db, "mysql", creds).success:
    exfil(db, "customers.db")
  end            # <- added
else:
  log(r.reason)
end              # <- added
```

`dump_ast` on both fixtures now yields the intended tree and zero
diagnostics. **Please confirm** this is the reading you want; the alternative
(some form of implicit `if` closing) would make the parser noticeably less
simple and re-introduce a dangling-else rule.

### Other notes

- Only top-level `func` is accepted; a nested `func` is a recoverable error
  ("nested function definitions are not supported"). Not needed by the
  examples.
- Member/method-call names are not validated by the parser (that is checker
  territory, and only for free actions).
- `x = <expr>` assigns to a bare name only; `a.b = …` is not in the grammar.

## 4. Checker (`core/lang/{checker.h,checker.cpp}`)

`check(const Program&, Role)` → `vector<Diagnostic>`. Scope is a stack of
name sets; a new frame is pushed for each `func` / `main` / `setup` / `on`
body and for each `if` / `for` / `while` body. `func` params and the `on`
event parameter are pre-declared; `for` declares its loop variable.

Rules implemented:

| Rule | Message shape |
|------|---------------|
| undefined variable | `undefined variable 'x'` (+ `— did you mean 'y'?` when an in-scope name is within edit distance 2) |
| unknown action | `unknown action 'exploitt' — did you mean 'exploit'?` (hint omitted when nothing is within distance 2) |
| wrong role | `'patch' is a defender action; attacker programs can't use it.` |
| wrong arity (action) | `action 'exploit' expects 3 arguments but got 2` |
| wrong arity (user func) | `function 'add' expects 2 arguments but got 1` |
| `return` outside a function | `'return' outside a function` |
| `setup` / `on` for attacker | `'setup' blocks are only valid in defender programs` |

Hardcoded action tables (name → arity), drawn from the examples:

- `ATTACKER_ACTIONS`: `scan/1 exploit/3 loot/1 find/2 login/3 exfil/2 log/1`
- `DEFENDER_ACTIONS`: `deny/3 allow/3 enable_logging/2 plant_decoy/2 backup/1
  block/1 investigate/1 patch/2 inspect/1 wait/1`

User `func`s are collected before checking, so call order doesn't matter, and
they're callable from either role. Method calls (`h.open(80)`) are not
name/arity checked — only their receiver is checked (must be a variable).
"Did you mean" uses Levenshtein distance ≤ 2.

### Symbol-vs-variable resolution — superseded, see phase2-review.md

**This section is out of date.** It originally described a positional
heuristic (call-argument / comparison-operand positions treated as symbols).
That heuristic has been removed. Symbol-vs-variable resolution is now a flat,
table-driven rule with no positions involved at all — see
`reviews/phase2-review.md` §1 for the current design and why it changed.

## 5. `tools/dump_ast.cpp`

`dump_ast <file.arena> [attacker|defender]` (defaults to attacker). Prints
`== TOKENS ==` (pos, kind, lexeme/value), `== AST ==` (indented tree),
`role:`, then `== DIAGNOSTICS ==`. Exit code 0 iff there are no diagnostics.

## 6. Tests (`tests/lang/*`, Catch2) — 35 cases, 165 assertions, all passing

- **lexer_tests** (10): token-kind mapping, single vs multi-char operators,
  int values, string decoding + escapes, comment skipping, `Newline`
  significance, exact line/col on a two-line sample, unterminated-string
  diagnostic (with position, and lexing continues), unexpected-character
  diagnostic.
- **parser_tests** (14): one case per construct (assign, if/elif/else, nested
  if, for, while, func+return, call+member chain, setup, event, main);
  precedence ordering; left-associativity; multi-error recovery in one block;
  missing-`end` reported with a location; top-level junk skipped; and a
  **golden-AST** comparison of both example programs against
  `tests/data/*.ast.txt`.
- **checker_tests** (13): each rule fires on a crafted bad input and stays
  quiet on the matching good input; enum barewords don't trip
  undefined-variable; user-function arity; both example programs produce
  **zero** diagnostics under their own role; the defender example produces
  diagnostics when checked as an attacker.

Golden files are regenerated from `dump_ast`; they're committed so a parser
change that shifts the tree shows up as a test diff.

## Definition of done — Phase 1

- [x] `cmake -G Ninja && ninja` builds `dump_ast` and `arena_tests`, no
      warnings with `-Wall -Wextra` (verified on a from-scratch build).
- [x] `dump_ast` on both example programs prints a correct AST and zero
      diagnostics with the right role.
- [x] All Catch2 tests pass (35/35).
- [x] No file under `core/` includes anything network- or GUI-related
      (include audit in phase0-review.md).

## Open questions for you

1. **`if` closes with `end`**, confirmed — example fixtures keep the added
   `end`s (§3).
2. ~~Symbol-vs-variable heuristic~~ — resolved: replaced with the
   table-driven design in `reviews/phase2-review.md` §1.
3. `api.cpp` / `ast.cpp` added as implementation files for listed headers
   (see phase0-review.md deviation notes) — still open, no objection raised.
4. `log` is currently an attacker action (it only appears in the attacker
   example). Should it be shared by both roles? — still open.
