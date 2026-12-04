#pragma once

#include <cstdint>

namespace arena {

// The ONE seeded RNG threaded through resolve() (see core/sim/resolver.h).
// A small, deterministic, dependency-free generator (splitmix64) rather than
// <random>'s std::mt19937_64 - not for speed, but because <random>'s
// distributions are not guaranteed bit-identical across standard library
// implementations/versions, which would quietly break the "same world + same
// seed => identical traces on every machine" rule (see the phase's
// determinism requirement). splitmix64's output is fully specified by its
// arithmetic, so it behaves identically everywhere.
class Rng {
 public:
  explicit Rng(uint64_t seed) : state_(seed) {}

  // Advances the generator and returns a fresh 64-bit value.
  uint64_t next() {
    uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
  }

  // A uniform integer in [0, 99].
  int percent() { return static_cast<int>(next() % 100); }

  // True with probability `chance_pct`% (clamped to [0, 100]). chance(0) and
  // chance(100) are deterministic by construction - no draw can put them the
  // other way - which is exactly what lets exfil's fast/slow tradeoff (see
  // SPEC_SIM.md §3) prove both outcomes without hunting for a lucky seed.
  bool roll(int chance_pct) {
    if (chance_pct <= 0) return false;
    if (chance_pct >= 100) return true;
    return percent() < chance_pct;
  }

 private:
  uint64_t state_;
};

} // namespace arena
