#include <catch2/catch_test_macros.hpp>

#include "core/lang/value.h"

using namespace arena;

TEST_CASE("factories set the right kind", "[value]") {
  REQUIRE(Value::nil().kind() == ValueKind::Nil);
  REQUIRE(Value::integer(5).kind() == ValueKind::Int);
  REQUIRE(Value::boolean(true).kind() == ValueKind::Bool);
  REQUIRE(Value::str("x").kind() == ValueKind::Str);
  REQUIRE(Value::symbol("dmz").kind() == ValueKind::Symbol);
  REQUIRE(Value::make_list({}).kind() == ValueKind::List);
  REQUIRE(Value::make_result({}).kind() == ValueKind::Result);
  REQUIRE(Value::make_handle("host", 1).kind() == ValueKind::Handle);
}

TEST_CASE("truthiness table", "[value]") {
  REQUIRE_FALSE(Value::nil().truthy());
  REQUIRE_FALSE(Value::integer(0).truthy());
  REQUIRE(Value::integer(1).truthy());
  REQUIRE(Value::integer(-1).truthy());
  REQUIRE_FALSE(Value::boolean(false).truthy());
  REQUIRE(Value::boolean(true).truthy());
  REQUIRE_FALSE(Value::str("").truthy());
  REQUIRE(Value::str("x").truthy());
  REQUIRE(Value::symbol("dmz").truthy()); // a symbol name is never "empty"
  REQUIRE_FALSE(Value::make_list({}).truthy());
  REQUIRE(Value::make_list({Value::integer(1)}).truthy());
  REQUIRE(Value::make_handle("host", 0).truthy());

  Result ok{.success = true, .detected = false, .reason = "fine", .fields = {}};
  Result fail{.success = false, .detected = false, .reason = "no", .fields = {}};
  REQUIRE(Value::make_result(ok).truthy());
  REQUIRE_FALSE(Value::make_result(fail).truthy());
}

TEST_CASE("equality is per-kind and does not cross kinds", "[value]") {
  REQUIRE(Value::integer(3) == Value::integer(3));
  REQUIRE_FALSE(Value::integer(3) == Value::integer(4));
  REQUIRE(Value::str("a") == Value::str("a"));
  REQUIRE_FALSE(Value::str("a") == Value::symbol("a")); // same text, different kind
  REQUIRE(Value::symbol("dmz") == Value::symbol("dmz"));
  REQUIRE(Value::make_handle("host", 1) == Value::make_handle("host", 1));
  REQUIRE_FALSE(Value::make_handle("host", 1) == Value::make_handle("host", 2));
  REQUIRE_FALSE(Value::integer(0) == Value::boolean(false));

  Value list_a = Value::make_list({Value::integer(1), Value::str("x")});
  Value list_b = Value::make_list({Value::integer(1), Value::str("x")});
  Value list_c = Value::make_list({Value::integer(1), Value::str("y")});
  REQUIRE(list_a == list_b);
  REQUIRE_FALSE(list_a == list_c);
}

TEST_CASE("Result field access via Value::field", "[value]") {
  Result r{.success = true, .detected = false, .reason = "clean login", .fields = {}};
  r.set("malicious", Value::boolean(false));
  Value v = Value::make_result(r);

  REQUIRE(v.field("success") == Value::boolean(true));
  REQUIRE(v.field("detected") == Value::boolean(false));
  REQUIRE(v.field("reason") == Value::str("clean login"));
  REQUIRE(v.field("malicious") == Value::boolean(false));
  REQUIRE_FALSE(v.field("nonexistent").has_value());
}

TEST_CASE("Handle field access via Value::field", "[value]") {
  Value h = Value::make_handle("host", 7);
  REQUIRE(h.field("type") == Value::str("host"));
  REQUIRE(h.field("id") == Value::integer(7));
  REQUIRE_FALSE(h.field("nonexistent").has_value());
}

TEST_CASE("scalar kinds have no fields", "[value]") {
  REQUIRE_FALSE(Value::integer(1).field("anything").has_value());
  REQUIRE_FALSE(Value::str("x").field("anything").has_value());
  REQUIRE_FALSE(Value::make_list({}).field("anything").has_value());
}
