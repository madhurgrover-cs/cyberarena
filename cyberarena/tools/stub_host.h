#pragma once

// StubActionHost - a Phase 2 test/tool double for ActionHost. NOT part of
// core/: this is exactly the kind of thing Phase 3's real simulation will
// replace, per core/lang/host.h's contract - the interpreter never changes
// when that happens.
//
// Records every ActionCall it sees, in order, and returns a canned Value:
// either a per-action-name scripted response (consumed in FIFO order), or a
// fixed default if nothing was scripted for that name.

#include <string>
#include <unordered_map>
#include <vector>

#include "core/lang/host.h"

namespace arena {

class StubActionHost : public ActionHost {
 public:
  // Returned for any action with nothing left in its queue.
  Value default_value = Value::make_result(Result{
      .success = true, .detected = false, .reason = "stub", .fields = {}});

  // Scripts the next response(s) to calls named `action_name`, in order.
  void queue(const std::string& action_name, Value response) {
    queued_[action_name].push_back(std::move(response));
  }

  Value perform(const ActionCall& call) override {
    calls_.push_back(call);
    auto it = queued_.find(call.name);
    if (it != queued_.end() && !it->second.empty()) {
      Value v = it->second.front();
      it->second.erase(it->second.begin());
      return v;
    }
    return default_value;
  }

  const std::vector<ActionCall>& calls() const { return calls_; }

 private:
  std::vector<ActionCall> calls_;
  std::unordered_map<std::string, std::vector<Value>> queued_;
};

} // namespace arena
