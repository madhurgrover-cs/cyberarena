#include "core/match/engine.h"

#include <algorithm>
#include <string>
#include <utility>

#include "core/sim/resolver.h"

namespace arena {

namespace {

// ---------------------------------------------------------------------------
// Canonicalization + hashing, for MatchResult::log_hash (the determinism
// tests' headline check: same config -> byte-identical log, every run).
// Deliberately minimal - just enough to distinguish anything a test might
// care about, not a general Value pretty-printer (that lives in tools/).
// ---------------------------------------------------------------------------

std::string canonical_value(const Value& v) {
  switch (v.kind()) {
    case ValueKind::Nil: return "nil";
    case ValueKind::Int: return std::to_string(v.as_int());
    case ValueKind::Bool: return v.as_bool() ? "true" : "false";
    case ValueKind::Str: return "\"" + v.as_str() + "\"";
    case ValueKind::Symbol: return "$" + v.as_str();
    case ValueKind::Handle: return v.as_handle().type + "#" + std::to_string(v.as_handle().id);
    case ValueKind::Result: {
      const auto& r = v.as_result();
      return std::string("result{") + (r.success ? "1" : "0") + "," + (r.detected ? "1" : "0") + "}";
    }
    case ValueKind::List: {
      std::string s = "[";
      const auto& items = v.as_list();
      for (size_t i = 0; i < items.size(); ++i) {
        if (i) s += ",";
        s += canonical_value(items[i]);
      }
      return s + "]";
    }
  }
  return "?";
}

std::string canonical_event(const MatchEvent& e) {
  std::string s = std::to_string(e.tick) + "|" + e.kind + "|" +
                  std::to_string(static_cast<int>(e.fiber.role)) + "|" + std::to_string(e.fiber.seq) +
                  "|" + e.call.name + "|";
  for (const auto& a : e.call.args) s += canonical_value(a) + ",";
  s += "|" + canonical_value(e.delivered_result) + "|";
  for (const auto& row : e.resolution.trace) s += row.check + ":" + (row.passed ? "1" : "0") + ";";
  s += "|";
  for (const auto& ev : e.resolution.events)
    s += ev.kind + "," + ev.host + "," + ev.service + "," + std::to_string(ev.confidence) + "," +
        (ev.observed ? "1" : "0") + ";";
  s += "|" + e.related_event.kind + "," + e.related_event.host + "|" + e.detail;
  return s;
}

uint64_t fnv1a(const std::string& s) {
  uint64_t h = 1469598103934665603ULL;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  return h;
}

size_t compute_log_hash(const std::vector<MatchEvent>& log) {
  std::string all;
  for (const auto& e : log) {
    all += canonical_event(e);
    all += '\n';
  }
  return static_cast<size_t>(fnv1a(all));
}

// The `on alert(e)` value shape - see SPEC_SIM.md §5. Duplicated in spirit
// from tests/sim/e2e_tests.cpp's hand-built version (there is no shared
// helper for it in core/sim, since Phase 3 never needed to build one inside
// core/ itself - only test/tool drivers did). Kept here rather than in
// core/sim since it is specifically about feeding a defender program's event
// handler, which is a core/match concern (the tick loop decides when/whether
// to fire one at all).
Value build_alert_value(const World& w, const Event& ev) {
  Result r;
  r.set("kind", Value::symbol(ev.kind));
  long long host_id = -1;
  if (!ev.host.empty()) {
    if (const Host* h = w.find_host(ev.host)) host_id = h->handle_id;
  }
  r.set("host", Value::make_handle("host", host_id));
  r.set("service", Value::str(ev.service));
  r.set("source", Value::symbol(ev.source));
  r.set("confidence", Value::integer(ev.confidence));
  return Value::make_result(r);
}

// Fiber-driven runs (setup/main/handlers - everything Match drives) never go
// through ActionHost at all: Match intercepts each Fiber's pending_call()
// itself and drives start_action()/complete_action() directly, so it can
// split each action into START (checks + events) and COMPLETION (re-check +
// effects + result). This host only exists to satisfy Interpreter's constructor,
// which requires an ActionHost& for its whole lifetime; perform() is never
// actually called.
struct NullActionHost : ActionHost {
  Value perform(const ActionCall&) override { return Value::nil(); }
};
ActionHost& null_host() {
  static NullActionHost host;
  return host;
}

} // namespace

Match::Match(MatchConfig config)
    : config_(std::move(config)), world_(config_.world), rng_(config_.seed) {
  // Setup runs untimed, before tick 0 - it is world initialization (firewall
  // rules, logging, decoys, backups), not part of the timed match, exactly
  // like run_program_sim's setup-then-main split in Phase 3.
  if (config_.attacker_program) {
    attacker_interp_ = std::make_unique<Interpreter>(*config_.attacker_program, null_host());
    run_setup_phase(*attacker_interp_, Role::Attacker); // no-op: attacker programs have no setup:
    Interpreter::Fiber f = attacker_interp_->make_main_fiber();
    fibers_.push_back(
        RunningFiber{FiberId{FiberRole::AttackerMain, 0}, Role::Attacker, std::move(f), {}, {}});
  }
  if (config_.defender_program) {
    defender_interp_ = std::make_unique<Interpreter>(*config_.defender_program, null_host());
    run_setup_phase(*defender_interp_, Role::Defender);
    Interpreter::Fiber f = defender_interp_->make_main_fiber();
    fibers_.push_back(
        RunningFiber{FiberId{FiberRole::DefenderMain, 0}, Role::Defender, std::move(f), {}, {}});
  }
}

void Match::run_setup_phase(Interpreter& interp, Role role) {
  Interpreter::Fiber f = interp.make_setup_fiber();
  const FiberId id{role == Role::Attacker ? FiberRole::AttackerMain : FiberRole::DefenderMain, 0};
  while (f.status() != FiberStatus::Finished) {
    if (f.status() == FiberStatus::AwaitingAction) {
      ActionCall call = f.pending_call();
      Resolution res = resolve(world_, role, call, rng_);
      log_.push_back(MatchEvent{-1, "setup_action", id, call, res, Value(), Event(), ""});
      f.deliver(res.result);
    } else {
      f.advance();
    }
  }
}

int Match::free_analyst_slots() const {
  int busy = 0;
  for (const auto& f : fibers_) {
    if (f.retired) continue;
    // A handler occupies a slot for its whole lifetime (spawn to finish); a
    // deliberate, documented reading of "concurrent defender fibers running
    // actions" - see reviews/phase4a-review.md. main only counts while it
    // has an action in flight, per the phase's own spec line.
    if (f.id.role == FiberRole::DefenderHandler) ++busy;
    else if (f.id.role == FiberRole::DefenderMain && f.has_pending_completion) ++busy;
  }
  return config_.analyst_limit > busy ? config_.analyst_limit - busy : 0;
}

bool Match::all_quiesced() const {
  if (!event_queue_.empty()) return false;
  for (const auto& f : fibers_)
    if (!f.retired) return false;
  return true;
}

MatchEvent Match::make_summary_event() const {
  MatchEvent e;
  e.tick = last_activity_tick_;
  e.kind = "match_ended";
  e.fiber = FiberId{FiberRole::System, 0};
  e.detail = "match ended (last activity tick " + std::to_string(last_activity_tick_) + ", stopped at tick " +
             std::to_string(tick_) + ") - attacker objective met: " +
            (attacker_objective_met_ ? "yes" : "no") + "; first detection: " +
            (first_detection_tick_ == -1 ? std::string("never")
                                        : std::to_string(first_detection_tick_));
  return e;
}

// Delivers f's already-completed action (see complete_action /
// recheck_action + apply_action) at tick t: logs it, updates the objective,
// and hands the final result to the fiber, which runs on immediately.
// `start_rows` = how many trace rows the START phase produced.
void Match::deliver_completed(RunningFiber& f, int t, size_t start_rows, std::vector<MatchEvent>& out) {
  Resolution& res = f.pending;
  // Objective: a real (non-decoy) file actually exfiltrated - i.e. at completion.
  if (f.pending_call.name == "exfil" && res.result.kind() == ValueKind::Result && res.result.as_result().success)
    for (const auto& ev : res.events)
      if (ev.kind == "large_transfer") attacker_objective_met_ = true;

  Resolution completion_rows;
  completion_rows.trace.assign(res.trace.begin() + static_cast<std::ptrdiff_t>(start_rows), res.trace.end());
  out.push_back(MatchEvent{t, "action_completed", f.id, f.pending_call, std::move(completion_rows), res.result,
                           Event{}, ""});
  f.has_pending_completion = false;
  f.runner.deliver(std::move(res.result));
}

// Starts every action f is suspended on. START applies no effects (see
// complete_action); the events it emits are what the defender may observe,
// so a slow action is detectable while still in flight. A zero-cost action
// (log, find, open, wait(0)) completes within this same tick and the fiber
// carries on; the loop still ends because every statement counts against the
// step budget, which parks the fiber (Running) until next tick.
void Match::start_actions(RunningFiber& f, int t, std::vector<MatchEvent>& out, std::vector<Event>& events) {
  while (f.runner.status() == FiberStatus::AwaitingAction) {
    ActionCall call = f.runner.pending_call();
    Resolution res = start_action(world_, f.role, call, rng_);
    events.insert(events.end(), res.events.begin(), res.events.end());
    out.push_back(MatchEvent{t, "action_started", f.id, call, res, Value(), Event{}, ""});

    f.pending_call = std::move(call);
    f.pending = std::move(res);
    f.has_pending_completion = true;
    if (f.pending.tick_cost > 0) {
      f.completion_tick = t + f.pending.tick_cost;
      return;
    }
    const size_t start_rows = f.pending.trace.size();
    complete_action(world_, f.role, f.pending_call, f.pending, t); // zero-cost: alone, nothing to be simultaneous with
    deliver_completed(f, t, start_rows, out);
  }
}

// Phase 4b: one row per vantage change, so a narrative can show pivots and
// losses as their own lines (SPEC_SIM.md §2b).
void Match::log_vantage_change(const Vantage& before, int t, std::vector<MatchEvent>& out) const {
  const std::string& now = world_.vantage.host;
  const std::string detail =
      now != "internet" ? "attacker now acts from " + now
                        : "vantage on " + before.host + " lost (" + world_.vantage_problem(before.host, before.session) +
                              ") - attacker acts from internet";
  out.push_back(
      MatchEvent{t, "vantage_changed", FiberId{FiberRole::AttackerMain, 0}, {}, Resolution{}, Value(), Event{}, detail});
}

void Match::retire_if_finished(RunningFiber& f, int t, std::vector<MatchEvent>& out) {
  if (f.retired || f.runner.status() != FiberStatus::Finished) return;
  f.retired = true;
  std::string detail = f.id.role == FiberRole::AttackerMain   ? "attacker main: finished"
                      : f.id.role == FiberRole::DefenderMain ? "defender main: finished"
                                                              : "handler: finished";
  if (!f.runner.diagnostics().empty())
    detail += " (runtime error: " + f.runner.diagnostics().front().message + ")";
  out.push_back(MatchEvent{t, "fiber_finished", f.id, {}, Resolution{}, Value(), Event{}, detail});
}

std::vector<MatchEvent> Match::tick() {
  if (ended_) return {};
  if (tick_ >= config_.ticks_per_match || all_quiesced()) {
    ended_ = true;
    MatchEvent summary = make_summary_event();
    log_.push_back(summary);
    return {summary};
  }

  const int t = tick_;
  std::vector<MatchEvent> out;

  // -------------------------------------------------------------------
  // Step 1: COMPLETE due actions, then RESUME fibers, in fixed (insertion)
  // order - never hash-map order. Every action completing at THIS tick
  // completes simultaneously (SPEC_SIM.md §2a), in two passes:
  //   (1) re-check each one against the same world - nothing is applied yet;
  //   (2) apply the effects of every action that passed, in fiber order.
  // shortcut: pass 2 re-runs each action's checks before applying, so it
  // relies on the order: the single attacker fiber applies first (world still
  // the pass-1 snapshot), and defender effects are idempotent among
  // themselves. Upgrade to unconditional effect application if the attacker
  // ever gets several concurrent fibers (Phase 4b).
  // Then each fiber, in order, either gets its result or advances one slice.
  // -------------------------------------------------------------------
  std::vector<size_t> due;
  for (size_t i = 0; i < fibers_.size(); ++i)
    if (!fibers_[i].retired && fibers_[i].has_pending_completion && fibers_[i].completion_tick == t) due.push_back(i);
  std::vector<size_t> start_rows(fibers_.size(), 0);
  std::vector<bool> passed(fibers_.size(), false);
  for (size_t i : due) {
    start_rows[i] = fibers_[i].pending.trace.size();
    passed[i] = recheck_action(world_, fibers_[i].role, fibers_[i].pending_call, fibers_[i].pending, t);
  }
  for (size_t i : due) {
    if (!passed[i]) continue;
    const Vantage before = world_.vantage;
    apply_action(world_, fibers_[i].role, fibers_[i].pending_call);
    if (world_.vantage.host != before.host) log_vantage_change(before, t, out); // a pivot landed / vantage lost
  }

  std::vector<size_t> just_suspended;
  for (size_t i = 0; i < fibers_.size(); ++i) {
    RunningFiber& f = fibers_[i];
    if (f.retired) continue;

    if (f.has_pending_completion) {
      if (f.completion_tick != t) continue; // still in flight
      deliver_completed(f, t, start_rows[i], out);
    } else {
      f.runner.advance();
    }

    retire_if_finished(f, t, out);
    if (f.runner.status() == FiberStatus::AwaitingAction) just_suspended.push_back(i);
    // else Running (budget-exhausted mid-slice): due again next tick.
  }

  // -------------------------------------------------------------------
  // Step 2: START actions, same fixed order. An action started at tick T
  // with cost c > 0 completes in step 1 of tick T + c (never sooner: step 1
  // of tick T has already passed); cost 0 completes right here.
  // -------------------------------------------------------------------
  std::vector<Event> events_this_tick;
  for (size_t i : just_suspended) {
    start_actions(fibers_[i], t, out, events_this_tick);
    retire_if_finished(fibers_[i], t, out);
  }

  // -------------------------------------------------------------------
  // Step 3: FIRE events generated this tick. Only OBSERVED events ever
  // reach the defender (unobserved noise is visible in the log via each
  // action_started row's own Resolution, but never spawns a handler).
  // Newly observed events are appended to the persistent FIFO queue (oldest
  // dropped on overflow, logged); then the queue is drained, oldest first,
  // while analyst slots remain free - see free_analyst_slots(). Appending
  // before draining, always from the front, is what keeps this fair: an
  // event from an earlier tick is never skipped in favor of a newer one.
  // -------------------------------------------------------------------
  if (defender_interp_) {
    for (const auto& ev : events_this_tick) {
      if (!ev.observed) continue;
      if (first_detection_tick_ == -1) first_detection_tick_ = t;
      event_queue_.push_back({t, ev});
      if (static_cast<int>(event_queue_.size()) > config_.event_queue_cap) {
        Event dropped = event_queue_.front().second;
        event_queue_.pop_front();
        out.push_back(MatchEvent{t, "event_dropped", FiberId{}, {}, Resolution{}, Value(), dropped,
                                 "event queue over capacity (" + std::to_string(config_.event_queue_cap) +
                                     ") - oldest dropped"});
      }
    }
    while (!event_queue_.empty() && free_analyst_slots() > 0) {
      Event ev = event_queue_.front().second;
      event_queue_.pop_front();
      Value alert = build_alert_value(world_, ev);
      Interpreter::Fiber handler = defender_interp_->make_event_fiber("alert", alert);
      const FiberId id{FiberRole::DefenderHandler, next_handler_seq_++};
      fibers_.push_back(RunningFiber{id, Role::Defender, std::move(handler), {}, {}});
      out.push_back(
          MatchEvent{t, "handler_spawned", id, {}, Resolution{}, Value(), ev, "handling " + ev.kind});
    }
  }

  if (!out.empty()) last_activity_tick_ = t;
  log_.insert(log_.end(), out.begin(), out.end());
  ++tick_;
  return out;
}

MatchResult Match::finish() {
  while (!done()) tick();
  MatchResult r;
  r.log = log_;
  r.final_world = world_;
  r.attacker_objective_met = attacker_objective_met_;
  r.first_detection_tick = first_detection_tick_;
  r.ended_tick = tick_;
  r.log_hash = compute_log_hash(log_);
  return r;
}

MatchResult run_match(const MatchConfig& config) {
  Match m(config);
  return m.finish();
}

} // namespace arena
