#pragma once

// Task<T> - the one piece of genuinely tricky machinery in this project.
// Isolated here, on its own, with nothing about the language or the
// interpreter mixed in, so it can be understood (and tested) on its own
// terms. interpreter.cpp builds the tree-walker on top of this; it does not
// add any coroutine trickery of its own beyond two small leaf awaiters.
//
// WHAT THIS IS FOR
// -----------------
// The interpreter needs to suspend arbitrarily deep inside nested expression
// and statement evaluation (e.g. three calls and two `if`s down) when it
// reaches an action call, hand control back to a driver, and later resume
// exactly there - same locals, same partially-evaluated expressions, same
// call stack - once the driver supplies an answer. Every evaluation function
// (eval_expr, exec_stmt, ...) is therefore itself a coroutine returning
// Task<T>, and one evaluation function calls another with `co_await`, the
// same way an ordinary function calls another.
//
// HOW SUSPENSION PROPAGATES WITH NO EXTRA PLUMBING
// --------------------------------------------------
// `co_await someTask` (see Task's own await_suspend below) runs B nested
// inside A's await_suspend; if B finishes without genuinely suspending, A just
// continues on that same frame, so sequential awaits never accumulate C++
// stack - only the current nesting depth (eval_expr calling eval_expr, ten
// levels deep) is ever on the stack at once. (Phase 4a fix: this used to rely
// on symmetric transfer being a tail call, which GCC/MinGW at -O0 does not
// guarantee - see Task::await_suspend.) When B completes AFTER a genuine
// suspension, final_suspend transfers back into A.
//
// The payoff: if something deep in that chain hits a LEAF awaiter that
// genuinely suspends (interpreter.cpp's PerformAwaiter or BudgetAwaiter -
// their await_suspend does not transfer anywhere, it just returns), that
// suspension unwinds the *entire* chain of tail-transfers in one step,
// straight back to whoever originally called .resume() - typically the
// driver loop in interpreter.cpp. Every frame in between is left suspended
// in memory, untouched, ready to be resumed later. Nothing here needs to know
// *why* something suspended or route that information anywhere: the
// interpreter passes its own mutable state (RunState/EvalContext, see
// interpreter.h) through ordinary function parameters, and the leaf awaiters
// read/write it directly. Task<T> only has to get the "call another
// coroutine like a function, and let a real suspension skip past me" part
// right.
//
// This is the standard "eager task" coroutine pattern (as used by e.g.
// cppcoro's task<T>), trimmed to exactly what this interpreter needs: no
// cancellation, no scheduler, no thread-safety - just single-threaded,
// synchronous-from-the-driver's-view suspend and resume.
//
// CRITICAL USAGE NOTE - which handle does the driver resume?
// -------------------------------------------------------------
// The driver calls .resume() on the OUTERMOST Task exactly once, to start it.
// After a genuine suspension, the driver must NOT call .resume() on that same
// outermost Task again - by then its coroutine frame is merely parked at
// "just initiated a co_await", and resuming it there re-enters that co_await
// expression, not the place execution actually paused. The correct handle to
// resume is whichever one was passed into the LEAF awaiter's own
// await_suspend(std::coroutine_handle<> h) - that `h` names the innermost,
// truly-suspended frame. So every leaf awaiter (see PerformAwaiter and
// BudgetAwaiter in interpreter.cpp) must stash that handle somewhere the
// driver can read it back (RunState, here), and the driver resumes THAT
// handle each time, not the Task it originally created. Calling .resume() on
// the wrong handle doesn't necessarily crash outright, but it will re-run an
// await_resume() whose value isn't ready yet - see coro_tests.cpp for this
// exact failure mode and the fix.

#include <coroutine>
#include <optional>
#include <utility>

namespace arena {

template <typename T>
class Task {
 public:
  struct promise_type {
    std::optional<T> result;
    std::coroutine_handle<> continuation; // who to resume when this finishes
    // True only while the awaiter's await_suspend is still on the C++ stack
    // waiting for this callee - see Task::await_suspend.
    bool running_inline = false;

    Task get_return_object() {
      return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
    }

    // Lazy start: the coroutine body does not run until someone actually
    // resumes it (directly, or via being co_await-ed) - creating a Task is
    // cheap and side-effect-free, just like taking the address of a function.
    std::suspend_always initial_suspend() noexcept { return {}; }

    // On completion, tail-transfer into whoever was awaiting us (or into
    // std::noop_coroutine() if we're the outermost Task the driver is
    // running directly) instead of just falling off the end - this is the
    // other half of the symmetric-transfer trick described above.
    struct FinalAwaiter {
      bool await_ready() noexcept { return false; }
      std::coroutine_handle<> await_suspend(std::coroutine_handle<promise_type> h) noexcept {
        promise_type& p = h.promise();
        if (p.running_inline) { // finished synchronously: the awaiter continues on its own frame
          p.running_inline = false;
          return std::noop_coroutine();
        }
        return p.continuation ? p.continuation : std::noop_coroutine();
      }
      void await_resume() noexcept {}
    };
    FinalAwaiter final_suspend() noexcept { return {}; }

    void return_value(T v) { result = std::move(v); }

    // Interpreter code never lets a C++ exception escape (runtime problems
    // are reported as Diagnostics, not thrown) - reaching this means that
    // invariant was broken somewhere, which is a bug, not a runtime error.
    [[noreturn]] void unhandled_exception() { std::terminate(); }
  };

  explicit Task(std::coroutine_handle<promise_type> h) : handle_(h) {}
  Task(Task&& other) noexcept : handle_(std::exchange(other.handle_, {})) {}
  Task& operator=(Task&& other) noexcept {
    if (this != &other) {
      if (handle_) handle_.destroy();
      handle_ = std::exchange(other.handle_, {});
    }
    return *this;
  }
  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;
  ~Task() { if (handle_) handle_.destroy(); }

  // Makes Task<T> itself awaitable, so one coroutine function can
  // `co_await another_one(...)` exactly like calling it.
  bool await_ready() const noexcept { return false; }
  //
  // Runs the callee right here and, if it finishes without genuinely
  // suspending, returns false so the awaiting coroutine simply continues on
  // this same C++ frame. Relying on symmetric transfer alone (returning the
  // callee's handle) is NOT enough: it is only stack-free when the compiler
  // emits a tail call, which GCC on Windows x64 does not do at -O0, so every
  // synchronously-completing child nested one more resume() on the C++ stack
  // and a `while true:` loop overflowed the stack within one 5000-step slice.
  // If the callee does genuinely suspend (a leaf awaiter), we return true and
  // its later completion transfers back to `awaiting` via FinalAwaiter.
  bool await_suspend(std::coroutine_handle<> awaiting) noexcept {
    promise_type& p = handle_.promise();
    p.continuation = awaiting;
    p.running_inline = true;
    handle_.resume();
    if (!p.running_inline) return false; // completed inline (FinalAwaiter cleared the flag)
    p.running_inline = false;            // genuinely suspended
    return true;
  }
  T await_resume() { return std::move(*handle_.promise().result); }

  // Entry point for a driver: starts (or continues) this coroutine directly,
  // with nobody else awaiting it. Only ever called on the outermost Task of
  // a run; every nested Task is driven via co_await instead.
  void resume() { handle_.resume(); }
  bool done() const { return handle_.done(); }

  // For the driver only, once done(): the outermost Task is never
  // co_await-ed by anyone (that's what makes it outermost), so nothing else
  // ever calls await_resume() on it to collect the value.
  T take_result() { return std::move(*handle_.promise().result); }

 private:
  std::coroutine_handle<promise_type> handle_;
};

} // namespace arena
