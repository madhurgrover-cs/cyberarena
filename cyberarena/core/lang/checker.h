#pragma once

#include <unordered_set>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/diagnostic.h"

namespace arena {

// A program is written from one of two viewpoints. The role does not change how
// the program parses, only which actions and blocks the checker allows.
enum class Role { Attacker, Defender };

const char* to_string(Role role);

// The set of enum-like bareword names (host/segment names, vuln names, event
// kinds, port aliases, ...) that resolve to a `Symbol` value rather than a
// variable reference. This is domain content that belongs to whatever defines
// the world a program runs in — the simulation/map in later phases — so the
// checker takes it as a parameter and never hardcodes it.
using SymbolTable = std::unordered_set<std::string>;

// A small seed vocabulary covering the two Phase 1 example programs, used as
// the default when nothing else supplies a table (see check_source in
// core/api.h). Phase 3's simulation/map will pass its own table through the
// same `symbols` parameter instead; nothing in core/lang changes when that
// happens.
const SymbolTable& default_symbols();

// Static checks over a parsed program, resolving barewords along the way.
// `program` is mutated in place: a bareword `Ident` that names a declared
// variable (or a known function) stays an `Ident`; otherwise, if it is in
// `symbols`, it is rewritten to a `Symbol` node; otherwise it is reported as
// an undefined variable. A declared variable always wins over a same-named
// symbol (ordinary shadowing), since the same bareword vocabulary can mean
// different things in different programs (e.g. `creds` is a variable in one
// program and an enum-like symbol in another).
//
// Also reports, per the phase-1 spec:
//   * calls to unknown action names (with "did you mean" hints)
//   * actions used by the wrong role
//   * wrong argument count for known actions / functions
//   * `return` outside a function
//   * `setup` / `on` blocks in an attacker program
std::vector<Diagnostic> check(Program& program, Role role, const SymbolTable& symbols);

} // namespace arena
