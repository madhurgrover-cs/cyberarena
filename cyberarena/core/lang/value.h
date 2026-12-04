#pragma once

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace arena {

enum class ValueKind { Nil, Int, Bool, Str, Symbol, List, Result, Handle };

const char* to_string(ValueKind kind);

struct Result; // defined below, after Value: see the note on Value::result_.

// An opaque reference to something in the simulation (a host, an event, ...).
// Phase 2 has no simulation to point into yet, so a handle is just a type tag
// plus an id; later phases give the type tag real meaning. core/lang never
// interprets `type` itself.
struct Handle {
  std::string type;
  long long id = 0;
};

bool operator==(const Handle& a, const Handle& b);

// A runtime value. Tagged by kind(); only the accessors matching that kind are
// meaningful (calling the wrong one is a bug in the caller, same contract as
// std::variant's std::get on the wrong alternative — the interpreter always
// checks kind() first).
//
// Copies are value semantics for everything except Result, which sits behind
// a shared_ptr purely to break the header's forward-declaration cycle with
// Value itself (Result::fields holds Values); it carries no reference-identity
// meaning.
class Value {
 public:
  Value() = default; // nil

  static Value nil();
  static Value integer(long long v);
  static Value boolean(bool v);
  static Value str(std::string v);
  static Value symbol(std::string v);
  static Value make_list(std::vector<Value> items);
  static Value make_result(Result r);
  static Value make_handle(std::string type, long long id);

  ValueKind kind() const { return kind_; }

  long long as_int() const { return i_; }
  bool as_bool() const { return b_; }
  const std::string& as_str() const { return s_; } // Str or Symbol payload
  const std::vector<Value>& as_list() const { return list_; }
  std::vector<Value>& as_list() { return list_; }
  const Result& as_result() const;
  const Handle& as_handle() const { return handle_; }

  // Truthiness: nil, false, 0, "", and [] are false; a symbol, a handle, and
  // a Result (whose truthiness is its `success` field) follow their own rule
  // below. See value.cpp for the exact table.
  bool truthy() const;

  bool equals(const Value& other) const;

  // Member access for `x.foo`. Reads a field off a Result (success, detected,
  // reason, plus whatever extra fields it carries) or a Handle (type, id).
  // Returns nullopt if this value's kind carries no such field.
  std::optional<Value> field(const std::string& name) const;

 private:
  ValueKind kind_ = ValueKind::Nil;
  long long i_ = 0;
  bool b_ = false;
  std::string s_;
  std::vector<Value> list_;
  std::shared_ptr<Result> result_;
  Handle handle_;
};

bool operator==(const Value& a, const Value& b);

struct Result {
  bool success = false;
  bool detected = false;
  std::string reason;
  // Small, order-preserving field set beyond success/detected/reason, e.g.
  // "malicious", "source", "kind" — read via Value::field like the rest.
  std::vector<std::pair<std::string, Value>> fields;

  const Value* find(const std::string& name) const;
  void set(std::string name, Value v);
};

} // namespace arena
