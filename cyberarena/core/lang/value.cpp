#include "core/lang/value.h"

namespace arena {

const char* to_string(ValueKind kind) {
  switch (kind) {
    case ValueKind::Nil:    return "nil";
    case ValueKind::Int:    return "int";
    case ValueKind::Bool:   return "bool";
    case ValueKind::Str:    return "string";
    case ValueKind::Symbol: return "symbol";
    case ValueKind::List:   return "list";
    case ValueKind::Result: return "result";
    case ValueKind::Handle: return "handle";
  }
  return "?";
}

bool operator==(const Handle& a, const Handle& b) {
  return a.type == b.type && a.id == b.id;
}

Value Value::nil() { return Value(); }

Value Value::integer(long long v) {
  Value r;
  r.kind_ = ValueKind::Int;
  r.i_ = v;
  return r;
}

Value Value::boolean(bool v) {
  Value r;
  r.kind_ = ValueKind::Bool;
  r.b_ = v;
  return r;
}

Value Value::str(std::string v) {
  Value r;
  r.kind_ = ValueKind::Str;
  r.s_ = std::move(v);
  return r;
}

Value Value::symbol(std::string v) {
  Value r;
  r.kind_ = ValueKind::Symbol;
  r.s_ = std::move(v);
  return r;
}

Value Value::make_list(std::vector<Value> items) {
  Value r;
  r.kind_ = ValueKind::List;
  r.list_ = std::move(items);
  return r;
}

Value Value::make_result(Result res) {
  Value r;
  r.kind_ = ValueKind::Result;
  r.result_ = std::make_shared<Result>(std::move(res));
  return r;
}

Value Value::make_handle(std::string type, long long id) {
  Value r;
  r.kind_ = ValueKind::Handle;
  r.handle_ = Handle{std::move(type), id};
  return r;
}

const Result& Value::as_result() const { return *result_; }

bool Value::truthy() const {
  switch (kind_) {
    case ValueKind::Nil:    return false;
    case ValueKind::Int:    return i_ != 0;
    case ValueKind::Bool:   return b_;
    case ValueKind::Str:    return !s_.empty();
    case ValueKind::Symbol: return true;  // a symbol name is never "empty"
    case ValueKind::List:   return !list_.empty();
    case ValueKind::Result: return result_->success;
    case ValueKind::Handle: return true;
  }
  return false;
}

bool Value::equals(const Value& other) const {
  if (kind_ != other.kind_) return false;
  switch (kind_) {
    case ValueKind::Nil:  return true;
    case ValueKind::Int:  return i_ == other.i_;
    case ValueKind::Bool: return b_ == other.b_;
    case ValueKind::Str:
    case ValueKind::Symbol:
      return s_ == other.s_;
    case ValueKind::List: {
      if (list_.size() != other.list_.size()) return false;
      for (size_t i = 0; i < list_.size(); ++i)
        if (!list_[i].equals(other.list_[i])) return false;
      return true;
    }
    case ValueKind::Handle:
      return handle_ == other.handle_;
    case ValueKind::Result:
      // A Result's free-form reason/fields aren't compared - programs branch
      // on success/detected, so identity is defined by those two.
      return result_->success == other.result_->success &&
             result_->detected == other.result_->detected;
  }
  return false;
}

bool operator==(const Value& a, const Value& b) { return a.equals(b); }

std::optional<Value> Value::field(const std::string& name) const {
  if (kind_ == ValueKind::Result) {
    if (name == "success") return Value::boolean(result_->success);
    if (name == "detected") return Value::boolean(result_->detected);
    if (name == "reason") return Value::str(result_->reason);
    if (const Value* v = result_->find(name)) return *v;
    return std::nullopt;
  }
  if (kind_ == ValueKind::Handle) {
    if (name == "type") return Value::str(handle_.type);
    if (name == "id") return Value::integer(handle_.id);
    return std::nullopt;
  }
  return std::nullopt;
}

const Value* Result::find(const std::string& name) const {
  for (const auto& kv : fields)
    if (kv.first == name) return &kv.second;
  return nullptr;
}

void Result::set(std::string name, Value v) {
  for (auto& kv : fields) {
    if (kv.first == name) { kv.second = std::move(v); return; }
  }
  fields.emplace_back(std::move(name), std::move(v));
}

} // namespace arena
