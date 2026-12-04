#include <catch2/catch_test_macros.hpp>

#include "core/lang/coro.h"

using namespace arena;

namespace {

// A tiny stand-in for interpreter.cpp's real PerformAwaiter, used only to
// prove Task<T>'s suspend/resume mechanics on their own, before any AST or
// Value machinery exists (per the phase 2 work order: get this green first).
struct Pending {
  bool waiting = false;
  int request = 0;
  int answer = 0;
  // The exact frame to resume - see coro.h's "CRITICAL USAGE NOTE". Whichever
  // coroutine is actually suspended (here, always ask()'s frame, however
  // deep the co_await chain above it goes) hands us its own handle.
  std::coroutine_handle<> leaf;
};

struct ToyAwaiter {
  Pending& state;
  int request;
  bool await_ready() const noexcept { return false; }
  void await_suspend(std::coroutine_handle<> h) noexcept {
    state.waiting = true;
    state.request = request;
    state.leaf = h;
  }
  int await_resume() noexcept {
    state.waiting = false;
    return state.answer;
  }
};

Task<int> ask(Pending& state, int n) {
  int a = co_await ToyAwaiter{state, n};
  co_return a;
}

// Two levels of nesting on top of ask(), proving a suspension deep in the
// chain propagates all the way out to the driver, not just to ask()'s
// immediate caller.
Task<int> middle(Pending& state, int n) {
  int a = co_await ask(state, n);
  co_return a + 1;
}

Task<int> outer(Pending& state) {
  int a = co_await middle(state, 10);
  int b = co_await middle(state, 20);
  co_return a + b;
}

} // namespace

TEST_CASE("a coroutine that never awaits completes on the first resume", "[coro]") {
  auto trivial = []() -> Task<int> { co_return 42; };
  Task<int> t = trivial();
  REQUIRE_FALSE(t.done()); // lazy start: nothing has run yet
  t.resume();
  REQUIRE(t.done());
  REQUIRE(t.take_result() == 42);
}

TEST_CASE("Task<T> suspends through nested co_awaits and resumes with state intact",
          "[coro]") {
  Pending state;
  Task<int> t = outer(state);

  // The driver's very first resume runs on the outermost Task - nothing else
  // exists yet for it to run on.
  t.resume();
  REQUIRE_FALSE(t.done()); // suspended on the first ask(), two frames down
  REQUIRE(state.waiting);
  REQUIRE(state.request == 10);

  // Every subsequent resume goes through the leaf handle the awaiter handed
  // us, not through `t` (see coro.h's usage note) - this is exactly what
  // proves the suspension is real and resumable, not just a synchronous call.
  state.answer = 100;
  state.leaf.resume();
  REQUIRE_FALSE(t.done()); // ask() finished, middle()+outer() ran forward,
                          // and suspended again on the second ask() - proving
                          // the first middle()'s local `a` (100) survived.
  REQUIRE(state.waiting);
  REQUIRE(state.request == 20);

  state.answer = 200;
  state.leaf.resume();
  REQUIRE(t.done());
  REQUIRE_FALSE(state.waiting);
  // (100 + 1) + (200 + 1) = 302 - both suspensions' answers made it back
  // through their nested co_awaits into the final result.
  REQUIRE(t.take_result() == 302);
}
