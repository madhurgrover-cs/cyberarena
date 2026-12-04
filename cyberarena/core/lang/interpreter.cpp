#include "core/lang/interpreter.h"

#include <coroutine>
#include <utility>

#include "core/lang/coro.h"

namespace arena {

namespace {

// ---------------------------------------------------------------------------
// Variable environment. One Env per top-level invocation (a setup/main/event
// run, or a user-function call) - functions do not close over an outer
// scope, matching the checker's own scoping (each FuncDef is checked with
// only its params declared, no link to the enclosing block). Within one
// invocation, if/for/while push and pop a frame exactly where the checker
// did; assignment walks outward and mutates an existing binding if one
// exists, otherwise creates one in the current (innermost) frame - ordinary
// lexical scoping with mutable variables.
// ---------------------------------------------------------------------------
class Env {
 public:
  void push_frame() { frames_.emplace_back(); }
  void pop_frame() { frames_.pop_back(); }

  void assign(const std::string& name, Value v) {
    for (auto it = frames_.rbegin(); it != frames_.rend(); ++it) {
      auto found = it->find(name);
      if (found != it->end()) { found->second = std::move(v); return; }
    }
    frames_.back()[name] = std::move(v);
  }

  // Binds a name in the CURRENT frame only, even if it shadows an outer
  // binding - used for function parameters, the for-loop variable (rebound
  // each iteration), and the `on` event parameter. Never used for `x = expr`.
  void declare(const std::string& name, Value v) { frames_.back()[name] = std::move(v); }

  std::optional<Value> lookup(const std::string& name) const {
    for (auto it = frames_.rbegin(); it != frames_.rend(); ++it) {
      auto found = it->find(name);
      if (found != it->end()) return found->second;
    }
    return std::nullopt;
  }

 private:
  std::vector<std::unordered_map<std::string, Value>> frames_;
};

// ---------------------------------------------------------------------------
// State shared by every coroutine frame in ONE run_setup/run_main/run_event
// invocation, including into and out of every user-function call it makes
// (function calls get their own fresh Env, but share this same RunState -
// call depth, the step budget, the host, and a fatal error are global to the
// whole run, not per function). See coro.h's "CRITICAL USAGE NOTE": `leaf` is
// the handle the driver actually resumes after the first .resume() call.
// ---------------------------------------------------------------------------
struct RunState {
  ActionHost& host;
  std::vector<ActionCall>& action_log;
  const std::unordered_map<std::string, const FuncDef*>& functions;
  Limits limits;

  int steps_this_slice = 0;
  int call_depth = 0;

  bool has_error = false;
  Diagnostic error;

  bool awaiting_action = false;
  ActionCall pending_call;
  Value provided_result;

  bool budget_exhausted = false;

  std::coroutine_handle<> leaf; // see coro.h

  RunState(ActionHost& h, std::vector<ActionCall>& log,
           const std::unordered_map<std::string, const FuncDef*>& fns, Limits lim)
      : host(h), action_log(log), functions(fns), limits(lim) {}
};

// Per-call-chain-position context: which Env and which RunState, plus this
// function invocation's own `return` signal (has_returned/return_value do
// NOT live on RunState - a `return` inside a called function must not leak
// into the caller's control flow; call_function gives every call its own
// EvalContext for exactly this reason, while still sharing one RunState).
struct EvalContext {
  RunState& run;
  Env& env;
  bool has_returned = false;
  Value return_value;
};

void runtime_error(RunState& run, const Node* node, std::string msg) {
  if (run.has_error) return; // keep the first error
  run.has_error = true;
  run.error = Diagnostic{node ? node->line : 0, node ? node->col : 0, std::move(msg), std::nullopt};
}

// Suspends the coroutine to hand an ActionCall to the driver. The driver
// calls host.perform(...), stores the answer in run.provided_result, and
// resumes the exact handle this awaiter was given (run.leaf) - not the
// outermost Task (see coro.h).
struct PerformAwaiter {
  RunState& run;
  ActionCall call;
  bool await_ready() const noexcept { return false; }
  void await_suspend(std::coroutine_handle<> h) noexcept {
    run.awaiting_action = true;
    run.pending_call = std::move(call);
    run.leaf = h;
  }
  Value await_resume() noexcept {
    run.awaiting_action = false;
    return std::move(run.provided_result);
  }
};

// Suspends the coroutine once the per-slice step budget is spent, so a
// runaway `while true:` with no action inside it can never hang the process:
// the driver simply starts another slice (see Interpreter::run_top's pump
// loop and its overall max_slices cap).
struct BudgetAwaiter {
  RunState& run;
  bool await_ready() const noexcept { return false; }
  void await_suspend(std::coroutine_handle<> h) noexcept {
    run.budget_exhausted = true;
    run.leaf = h;
  }
  void await_resume() noexcept {
    run.budget_exhausted = false;
    run.steps_this_slice = 0;
  }
};

// ---------------------------------------------------------------------------
// The tree-walker. Every function here is a coroutine (Task<Value>) so that
// reaching an action call anywhere in the tree - however deeply nested -
// can suspend the whole chain; see coro.h for how that propagation works.
// The AST is read-only here: by this point the checker has already resolved
// every bareword to Ident or Symbol and validated actions/roles/arity, so
// the interpreter does not re-check any of that (see the phase 2 prompt's
// preconditions).
// ---------------------------------------------------------------------------

Task<Value> eval_expr(EvalContext& ctx, const Expr* e);
Task<Value> exec_stmt(EvalContext& ctx, const Stmt* s);
Task<Value> exec_block(EvalContext& ctx, const Block& body);
Task<Value> call_function(EvalContext& ctx, const FuncDef& fn, std::vector<Value> args);

Task<Value> perform_action(EvalContext& ctx, const Expr* node, const std::string& name,
                           std::vector<Value> args) {
  ActionCall call{name, std::move(args)};
  ctx.run.action_log.push_back(call); // kept for the caller's action log...
  Value v = co_await PerformAwaiter{ctx.run, std::move(call)}; // ...moved from here
  if (ctx.run.has_error) co_return Value::nil();
  const size_t size = v.kind() == ValueKind::List ? v.as_list().size()
                     : v.kind() == ValueKind::Str ? v.as_str().size()
                                                  : 0;
  if (size > ctx.run.limits.max_value_size) {
    runtime_error(ctx.run, node,
                  "action '" + name + "' returned a value of size " + std::to_string(size) +
                      ", exceeding the limit of " + std::to_string(ctx.run.limits.max_value_size));
    co_return Value::nil();
  }
  co_return v;
}

Value eval_binary(RunState& run, const Expr* node, BinOp op, const Value& lhs, const Value& rhs) {
  switch (op) {
    case BinOp::Eq: return Value::boolean(lhs.equals(rhs));
    case BinOp::Ne: return Value::boolean(!lhs.equals(rhs));
    case BinOp::Add:
      if (lhs.kind() == ValueKind::Str && rhs.kind() == ValueKind::Str) {
        if (lhs.as_str().size() + rhs.as_str().size() > run.limits.max_value_size) {
          runtime_error(run, node, "'+' would build a string longer than the limit of " +
                                       std::to_string(run.limits.max_value_size));
          return Value::nil();
        }
        return Value::str(lhs.as_str() + rhs.as_str());
      }
      [[fallthrough]];
    case BinOp::Sub:
    case BinOp::Lt:
    case BinOp::Gt:
    case BinOp::Le:
    case BinOp::Ge: {
      if (lhs.kind() != ValueKind::Int || rhs.kind() != ValueKind::Int) {
        runtime_error(run, node,
                      std::string("'") + to_string(op) + "' needs two ints (or two strings for '+'), got " +
                          to_string(lhs.kind()) + " and " + to_string(rhs.kind()));
        return Value::nil();
      }
      switch (op) {
        case BinOp::Add: return Value::integer(lhs.as_int() + rhs.as_int());
        case BinOp::Sub: return Value::integer(lhs.as_int() - rhs.as_int());
        case BinOp::Lt:  return Value::boolean(lhs.as_int() < rhs.as_int());
        case BinOp::Gt:  return Value::boolean(lhs.as_int() > rhs.as_int());
        case BinOp::Le:  return Value::boolean(lhs.as_int() <= rhs.as_int());
        case BinOp::Ge:  return Value::boolean(lhs.as_int() >= rhs.as_int());
        default: break;
      }
      break;
    }
    default: break; // And/Or are short-circuited by the caller, see eval_expr
  }
  return Value::nil();
}

Task<Value> eval_call(EvalContext& ctx, const Expr* node, const Call* c) {
  std::vector<Value> args;
  args.reserve(c->args.size());
  for (const auto& a : c->args) {
    Value v = co_await eval_expr(ctx, a.get());
    if (ctx.run.has_error) co_return Value::nil();
    args.push_back(std::move(v));
  }

  if (auto* mem = as<Member>(c->callee.get())) {
    // Method-style call: recv.method(args) -> perform("method", [recv, ...args]).
    Value recv = co_await eval_expr(ctx, mem->object.get());
    if (ctx.run.has_error) co_return Value::nil();
    std::vector<Value> full_args;
    full_args.reserve(args.size() + 1);
    full_args.push_back(std::move(recv));
    for (auto& a : args) full_args.push_back(std::move(a));
    Value v = co_await perform_action(ctx, node, mem->name, std::move(full_args));
    co_return v;
  }

  // The checker guarantees a free call's callee is always an Ident naming a
  // known action or a known function.
  auto* id = as<Ident>(c->callee.get());
  if (!id) co_return Value::nil();

  auto it = ctx.run.functions.find(id->name);
  if (it != ctx.run.functions.end()) {
    Value v = co_await call_function(ctx, *it->second, std::move(args));
    co_return v;
  }

  Value v = co_await perform_action(ctx, node, id->name, std::move(args));
  co_return v;
}

Task<Value> eval_expr(EvalContext& ctx, const Expr* e) {
  if (!e) co_return Value::nil();
  switch (e->kind) {
    case NodeKind::IntLit:
      co_return Value::integer(static_cast<const IntLit*>(e)->value);
    case NodeKind::StrLit:
      co_return Value::str(static_cast<const StrLit*>(e)->value);
    case NodeKind::BoolLit:
      co_return Value::boolean(static_cast<const BoolLit*>(e)->value);
    case NodeKind::Symbol:
      co_return Value::symbol(static_cast<const Symbol*>(e)->name);
    case NodeKind::Ident: {
      auto* id = static_cast<const Ident*>(e);
      if (auto v = ctx.env.lookup(id->name)) co_return *v;
      // The checker guarantees every surviving Ident is declared; this is a
      // defensive fallback, not a normal path.
      runtime_error(ctx.run, e, "undefined variable '" + id->name + "'");
      co_return Value::nil();
    }
    case NodeKind::Member: {
      auto* m = static_cast<const Member*>(e);
      Value obj = co_await eval_expr(ctx, m->object.get());
      if (ctx.run.has_error) co_return Value::nil();
      if (auto f = obj.field(m->name)) co_return *f;
      runtime_error(ctx.run, e,
                    std::string("'") + to_string(obj.kind()) + "' has no field '" + m->name + "'");
      co_return Value::nil();
    }
    case NodeKind::Unary: {
      auto* u = static_cast<const Unary*>(e);
      Value v = co_await eval_expr(ctx, u->operand.get());
      if (ctx.run.has_error) co_return Value::nil();
      if (u->op == UnOp::Not) co_return Value::boolean(!v.truthy());
      if (v.kind() != ValueKind::Int) {
        runtime_error(ctx.run, e, std::string("unary '-' needs an int, got ") + to_string(v.kind()));
        co_return Value::nil();
      }
      co_return Value::integer(-v.as_int());
    }
    case NodeKind::Binary: {
      auto* b = static_cast<const Binary*>(e);
      // and/or short-circuit: the right operand must not be evaluated (no
      // side effects run) when the left already determines the answer.
      if (b->op == BinOp::And || b->op == BinOp::Or) {
        Value lhs = co_await eval_expr(ctx, b->lhs.get());
        if (ctx.run.has_error) co_return Value::nil();
        const bool short_circuits = (b->op == BinOp::And) ? !lhs.truthy() : lhs.truthy();
        if (short_circuits) co_return Value::boolean(lhs.truthy());
        Value rhs = co_await eval_expr(ctx, b->rhs.get());
        if (ctx.run.has_error) co_return Value::nil();
        co_return Value::boolean(rhs.truthy());
      }
      Value lhs = co_await eval_expr(ctx, b->lhs.get());
      if (ctx.run.has_error) co_return Value::nil();
      Value rhs = co_await eval_expr(ctx, b->rhs.get());
      if (ctx.run.has_error) co_return Value::nil();
      co_return eval_binary(ctx.run, e, b->op, lhs, rhs);
    }
    case NodeKind::Call: {
      Value v = co_await eval_call(ctx, e, static_cast<const Call*>(e));
      co_return v;
    }
    default:
      co_return Value::nil();
  }
}

Task<Value> exec_block(EvalContext& ctx, const Block& body) {
  for (const auto& s : body) {
    co_await exec_stmt(ctx, s.get());
    if (ctx.run.has_error || ctx.has_returned) co_return Value::nil();
  }
  co_return Value::nil();
}

Task<Value> exec_stmt(EvalContext& ctx, const Stmt* s) {
  if (!s) co_return Value::nil();
  if (++ctx.run.steps_this_slice > ctx.run.limits.step_budget) {
    co_await BudgetAwaiter{ctx.run};
  }
  switch (s->kind) {
    case NodeKind::Assign: {
      auto* a = static_cast<const Assign*>(s);
      Value v = co_await eval_expr(ctx, a->value.get());
      if (ctx.run.has_error) co_return Value::nil();
      ctx.env.assign(a->name, std::move(v));
      break;
    }
    case NodeKind::Return: {
      auto* r = static_cast<const Return*>(s);
      Value v = r->value ? co_await eval_expr(ctx, r->value.get()) : Value::nil();
      if (ctx.run.has_error) co_return Value::nil();
      ctx.has_returned = true;
      ctx.return_value = std::move(v);
      break;
    }
    case NodeKind::ExprStmt: {
      auto* es = static_cast<const ExprStmt*>(s);
      co_await eval_expr(ctx, es->expr.get());
      break;
    }
    case NodeKind::If: {
      auto* f = static_cast<const If*>(s);
      bool taken = false;
      for (const auto& br : f->branches) {
        Value cond = co_await eval_expr(ctx, br.cond.get());
        if (ctx.run.has_error) co_return Value::nil();
        if (cond.truthy()) {
          ctx.env.push_frame();
          co_await exec_block(ctx, br.body);
          ctx.env.pop_frame();
          taken = true;
          break;
        }
      }
      if (!taken && f->else_body) {
        ctx.env.push_frame();
        co_await exec_block(ctx, *f->else_body);
        ctx.env.pop_frame();
      }
      break;
    }
    case NodeKind::For: {
      auto* fr = static_cast<const For*>(s);
      Value iterable = co_await eval_expr(ctx, fr->iter.get());
      if (ctx.run.has_error) co_return Value::nil();
      if (iterable.kind() != ValueKind::List) {
        runtime_error(ctx.run, s, std::string("'for' needs a list, got ") + to_string(iterable.kind()));
        co_return Value::nil();
      }
      ctx.env.push_frame();
      for (const auto& item : iterable.as_list()) {
        ctx.env.declare(fr->var, item);
        co_await exec_block(ctx, fr->body);
        if (ctx.run.has_error || ctx.has_returned) break;
      }
      ctx.env.pop_frame();
      break;
    }
    case NodeKind::While: {
      auto* w = static_cast<const While*>(s);
      ctx.env.push_frame();
      while (true) {
        // exec_stmt's own budget check (above) only fires for a statement
        // actually executed - an empty `while true: end` body never runs one,
        // so it would spin forever without ever suspending. Count the loop
        // iteration itself as a step too, closing that gap; `for` doesn't
        // need this since its iteration count is bounded by the list's
        // length, which max_value_size already caps.
        if (++ctx.run.steps_this_slice > ctx.run.limits.step_budget) {
          co_await BudgetAwaiter{ctx.run};
        }
        Value cond = co_await eval_expr(ctx, w->cond.get());
        if (ctx.run.has_error) break;
        if (!cond.truthy()) break;
        co_await exec_block(ctx, w->body);
        if (ctx.run.has_error || ctx.has_returned) break;
      }
      ctx.env.pop_frame();
      break;
    }
    default:
      break;
  }
  co_return Value::nil();
}

Task<Value> call_function(EvalContext& ctx, const FuncDef& fn, std::vector<Value> args) {
  if (ctx.run.call_depth >= ctx.run.limits.max_call_depth) {
    runtime_error(ctx.run, &fn,
                  "call stack too deep calling '" + fn.name + "' (limit " +
                      std::to_string(ctx.run.limits.max_call_depth) + ")");
    co_return Value::nil();
  }
  Env callee_env;
  callee_env.push_frame();
  for (size_t i = 0; i < fn.params.size() && i < args.size(); ++i)
    callee_env.declare(fn.params[i], std::move(args[i]));
  EvalContext callee_ctx{.run = ctx.run, .env = callee_env, .has_returned = false, .return_value = Value::nil()};

  ++ctx.run.call_depth;
  co_await exec_block(callee_ctx, fn.body);
  --ctx.run.call_depth;

  if (ctx.run.has_error) co_return Value::nil();
  co_return callee_ctx.has_returned ? std::move(callee_ctx.return_value) : Value::nil();
}

// The driver: runs `task` to completion, feeding action calls to the host and
// pumping through step-budget slices, without ever growing the C++ stack or
// hanging on a runaway loop. See coro.h's usage note for why later resumes go
// through run.leaf, not `task` itself.
std::vector<Diagnostic> pump(Task<Value> task, RunState& run) {
  task.resume();
  int slices = 0;
  while (!task.done()) {
    if (run.awaiting_action) {
      run.provided_result = run.host.perform(run.pending_call);
      run.leaf.resume();
    } else { // run.budget_exhausted
      if (++slices >= run.limits.max_slices) {
        runtime_error(run, nullptr, "program did not finish within its total step budget");
        break;
      }
      run.leaf.resume();
    }
  }
  if (run.has_error) return {run.error};
  return {};
}

} // namespace

// ---------------------------------------------------------------------------
// Phase 4a: Fiber. Owns, on the heap (so it can outlive any single external
// advance()/deliver() call and be resumed arbitrarily later), exactly the
// same RunState/Env/EvalContext/Task machinery run_top() used to build on the
// stack for the duration of one blocking pump() call. The only new logic is
// WHERE that machinery lives and who drives it - see interpreter.h's Fiber
// doc comment. No change to eval_expr/exec_stmt/perform_action/etc.
// ---------------------------------------------------------------------------

namespace {
const Block kEmptyBlock; // for a Fiber over a block the program doesn't define
}

struct Interpreter::Fiber::Impl {
  std::unique_ptr<RunState> run;
  std::unique_ptr<Env> env;
  std::unique_ptr<EvalContext> ctx;
  Task<Value> task; // no default constructor - MUST be set via the member-init list below
  bool started = false;
  std::vector<Diagnostic> diags; // populated once Finished

  static std::unique_ptr<Env> make_env(const std::vector<std::pair<std::string, Value>>& bindings) {
    auto e = std::make_unique<Env>();
    e->push_frame();
    for (const auto& [name, value] : bindings) e->declare(name, value);
    return e;
  }

  // Member-init-list order matches declaration order (run, env, ctx, task),
  // each depending only on members already constructed - this is what lets
  // `task` be directly initialized from exec_block(*ctx, body) instead of
  // needing Task<Value>'s nonexistent default constructor.
  Impl(ActionHost& host, std::vector<ActionCall>& log,
      const std::unordered_map<std::string, const FuncDef*>& fns, Limits lim, const Block& body,
      const std::vector<std::pair<std::string, Value>>& bindings)
      : run(std::make_unique<RunState>(host, log, fns, lim)),
        env(make_env(bindings)),
        ctx(std::make_unique<EvalContext>(
            EvalContext{.run = *run, .env = *env, .has_returned = false, .return_value = Value::nil()})),
        task(exec_block(*ctx, body)) {}
};

Interpreter::Fiber::Fiber(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Interpreter::Fiber::Fiber(Fiber&&) noexcept = default;
Interpreter::Fiber& Interpreter::Fiber::operator=(Fiber&&) noexcept = default;
Interpreter::Fiber::~Fiber() = default;

void Interpreter::Fiber::sync_status() {
  if (impl_->task.done()) {
    status_ = FiberStatus::Finished;
    impl_->diags = impl_->run->has_error ? std::vector<Diagnostic>{impl_->run->error}
                                         : std::vector<Diagnostic>{};
  } else if (impl_->run->awaiting_action) {
    status_ = FiberStatus::AwaitingAction;
  } else {
    // The only other genuine suspension point is BudgetAwaiter - ready for
    // another advance() (the caller decides when, e.g. next tick).
    status_ = FiberStatus::Running;
  }
}

void Interpreter::Fiber::advance() {
  if (status_ == FiberStatus::Finished || status_ == FiberStatus::AwaitingAction) return; // misuse guard
  if (!impl_->started) {
    impl_->started = true;
    impl_->task.resume();
  } else {
    impl_->run->leaf.resume(); // resumes right where BudgetAwaiter parked it
  }
  sync_status();
}

void Interpreter::Fiber::deliver(Value result) {
  if (status_ != FiberStatus::AwaitingAction) return; // misuse guard
  impl_->run->provided_result = std::move(result);
  impl_->run->leaf.resume(); // resumes right after the co_await PerformAwaiter{...}
  sync_status();
}

const ActionCall& Interpreter::Fiber::pending_call() const { return impl_->run->pending_call; }
const std::vector<Diagnostic>& Interpreter::Fiber::diagnostics() const { return impl_->diags; }

Interpreter::Fiber Interpreter::make_fiber(const Block& body,
                                           std::vector<std::pair<std::string, Value>> bindings) {
  auto impl = std::make_unique<Fiber::Impl>(host_, actions_, functions_, limits_, body, bindings);
  return Fiber(std::move(impl));
}

Interpreter::Fiber Interpreter::make_setup_fiber() {
  return make_fiber(setup_ ? setup_->body : kEmptyBlock, {});
}

Interpreter::Fiber Interpreter::make_main_fiber() {
  return make_fiber(main_ ? main_->body : kEmptyBlock, {});
}

Interpreter::Fiber Interpreter::make_event_fiber(const std::string& event_name, Value event_value) {
  auto it = events_.find(event_name);
  if (it == events_.end()) return make_fiber(kEmptyBlock, {});
  return make_fiber(it->second->body, {{it->second->param, std::move(event_value)}});
}

Interpreter::Interpreter(const Program& program, ActionHost& host, Limits limits)
    : program_(program), host_(host), limits_(limits) {
  for (const auto& item : program_.items) {
    if (auto* f = as<FuncDef>(item.get())) functions_[f->name] = f;
    else if (auto* s = as<SetupBlock>(item.get())) setup_ = s;
    else if (auto* m = as<MainBlock>(item.get())) main_ = m;
    else if (auto* e = as<EventBlock>(item.get())) events_[e->event] = e;
  }
}

std::vector<Diagnostic> Interpreter::run_top(
    const Block& body, const std::vector<std::pair<std::string, Value>>& bindings) {
  RunState run(host_, actions_, functions_, limits_);
  Env env;
  env.push_frame();
  for (const auto& [name, value] : bindings) env.declare(name, value);
  EvalContext ctx{.run = run, .env = env, .has_returned = false, .return_value = Value::nil()};
  return pump(exec_block(ctx, body), run);
}

std::vector<Diagnostic> Interpreter::run_setup() {
  if (!setup_) return {};
  return run_top(setup_->body, {});
}

std::vector<Diagnostic> Interpreter::run_main() {
  if (!main_) return {};
  return run_top(main_->body, {});
}

std::vector<Diagnostic> Interpreter::run_event(const std::string& event_name, Value event_value) {
  auto it = events_.find(event_name);
  if (it == events_.end()) return {};
  return run_top(it->second->body, {{it->second->param, std::move(event_value)}});
}

} // namespace arena
