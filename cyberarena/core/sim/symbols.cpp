#include "core/sim/symbols.h"

namespace arena {

const SymbolTable& sim_symbols() {
  static const SymbolTable syms = [] {
    SymbolTable t = default_symbols();
    t.insert({"fast", "slow", "large_transfer", "probe_detected", "lateral_movement"});
    return t;
  }();
  return syms;
}

} // namespace arena
