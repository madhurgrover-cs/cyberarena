# Phase 0 review — project skeleton

## Scope

CMake/Ninja build skeleton, folder layout, `core/api.h` stub, and a first
passing test to prove the toolchain before any language code was written.

## Toolchain used

This machine had no C++ toolchain, CMake, or Ninja. Installed via `winget`:

| Tool  | Package                              | Version   |
|-------|-------------------------------------|-----------|
| CMake | `Kitware.CMake`                    | 4.4.3     |
| Ninja | `Ninja-build.Ninja`               | 1.13.2    |
| GCC   | `BrechtSanders.WinLibs.POSIX.UCRT` | 16.1.0 (MinGW-w64, UCRT, POSIX threads) |

GCC 16 comfortably exceeds the "GCC 11+" target. `-std=c++20`, no compiler
extensions (`CMAKE_CXX_EXTENSIONS OFF`).

## Layout created

```
cyberarena/
  CMakeLists.txt
  core/
    api.h            api.cpp          # see deviation 1
    lang/
      token.h
      lexer.h        lexer.cpp
      ast.h          ast.cpp          # see deviation 2
      parser.h       parser.cpp
      checker.h      checker.cpp
      diagnostic.h
  tools/
    dump_ast.cpp
  tests/
    lang/{lexer,parser,checker}_tests.cpp
    data/
      attacker_example.arena   attacker_example.ast.txt
      defender_example.arena   defender_example.ast.txt
  reviews/
    phase0-review.md   phase1-review.md
```

## Build wiring

- `cyberarena_core` — static library, the only target under `core/`. Public
  include dir is the repo root so headers are included as `core/lang/…`.
- `dump_ast` — links `cyberarena_core`. Only `tools/` depends on `core/`;
  nothing points the other way.
- `arena_tests` — Catch2 v3.5.4 via `FetchContent` (only third-party dep).
  `catch_discover_tests` registers every `TEST_CASE` with CTest. The test data
  directory is passed in as `ARENA_TEST_DATA_DIR` so tests find their fixtures
  regardless of the working directory.

## Architecture rules — status

1. `core/` is pure. Every include under `core/` is either a sibling `core/`
   header or a standard-library header (`<string>`, `<vector>`, `<optional>`,
   `<unordered_map>`, `<unordered_set>`, `<sstream>`, `<memory>`, `<cctype>`,
   `<algorithm>`). No `<iostream>`, no sockets, no GUI. Console/file I/O lives
   only in `tools/dump_ast.cpp`.
2. Dependencies point downward only: `tools/ -> core/`, `core/ -> {}`.
3. `core/api.h` is the single entry point for non-`core` code; it exposes only
   `check_source(src, role)` for this phase.
4. Nothing executes a program. No interpreter / VM / bytecode exists.
5. No speculative abstraction: plain structs, one hand-written lexer, one
   recursive-descent parser, one checker. No templates beyond a 3-line
   `as<T>()` node cast helper.

## Deviations from the literal spec

**1. Added `core/api.cpp`.** The file list names only `api.h`, but
`check_source` needs a definition. Rather than make `api.h` a heavy header that
pulls the whole pipeline inline into every translation unit, its one function
lives in `api.cpp`. `api.h` stays a thin declaration.

**2. Added `core/lang/ast.cpp`.** Holds the `to_string` enum helpers and the
`dump(const Program&)` tree printer. `dump` is shared by `tools/dump_ast` and
the parser golden tests, so it belongs in the library rather than being copied
into the tool. It is pure string building (`<sstream>`), no console I/O.

Both are implementation files for listed headers, not new components. Flagging
for the record; say if you'd rather fold them into the headers.

## Definition of done — Phase 0

- [x] `cmake -G Ninja && ninja` configures and builds with no warnings
      (`-Wall -Wextra`).
- [x] One trivial test passes (grew into the full suite in Phase 1).
