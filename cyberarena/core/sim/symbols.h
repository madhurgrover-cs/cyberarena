#pragma once

// The symbol vocabulary a program checked against the real world needs,
// beyond core/lang's Phase 1/2 seed table (core/lang/checker.h's
// default_symbols()) - see SPEC_SIM.md §6. core/lang is not touched: this
// simply unions default_symbols() with the handful of barewords this phase's
// actions introduce (fast/slow rate symbols, and two new event kinds).

#include "core/lang/checker.h"

namespace arena {

const SymbolTable& sim_symbols();

} // namespace arena
