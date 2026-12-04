// sim_poke - resolves one hand-built ActionCall against build_front_door()
// and prints the Resolution (trace + events + result). Handy for debugging a
// single action in isolation without writing a whole .arena program.
//
// usage: sim_poke <action> [arg ...]
//   args are parsed as: an integer if it parses as one, "true"/"false" as
//   Bool, otherwise a Str. Prefix with '#' for a host Handle by id (e.g.
//   "#web"), or '$' for a Symbol (e.g. "$sqli").
//
// example: sim_poke exploit #web http sqli

#include <iostream>
#include <string>

#include "core/lang/host.h"
#include "core/lang/value.h"
#include "core/sim/resolver.h"
#include "core/sim/rng.h"
#include "core/sim/world.h"

namespace {

arena::Value parse_arg(const arena::World& world, const std::string& s) {
  using arena::Value;
  if (!s.empty() && s[0] == '#') {
    const std::string id = s.substr(1);
    const arena::Host* h = world.find_host(id);
    return Value::make_handle("host", h ? h->handle_id : -1);
  }
  if (!s.empty() && s[0] == '$') return Value::symbol(s.substr(1));
  if (s == "true") return Value::boolean(true);
  if (s == "false") return Value::boolean(false);
  bool all_digits = !s.empty();
  for (char c : s)
    if (!isdigit(static_cast<unsigned char>(c)) && c != '-') { all_digits = false; break; }
  if (all_digits) {
    try {
      return Value::integer(std::stoll(s));
    } catch (...) {
    }
  }
  return Value::str(s);
}

std::string format_value(const arena::Value& v) {
  using arena::ValueKind;
  switch (v.kind()) {
    case ValueKind::Nil: return "nil";
    case ValueKind::Int: return std::to_string(v.as_int());
    case ValueKind::Bool: return v.as_bool() ? "true" : "false";
    case ValueKind::Str: return "\"" + v.as_str() + "\"";
    case ValueKind::Symbol: return v.as_str();
    case ValueKind::Handle: return v.as_handle().type + "#" + std::to_string(v.as_handle().id);
    case ValueKind::Result: {
      const auto& r = v.as_result();
      return std::string("result{success=") + (r.success ? "true" : "false") +
            ", detected=" + (r.detected ? "true" : "false") + ", reason=\"" + r.reason + "\"}";
    }
    case ValueKind::List: {
      std::string s = "[";
      const auto& items = v.as_list();
      for (size_t i = 0; i < items.size(); ++i) {
        if (i) s += ", ";
        s += format_value(items[i]);
      }
      return s + "]";
    }
  }
  return "?";
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: sim_poke <action> [arg ...]  (#name = host handle, $name = symbol)\n";
    return 2;
  }
  arena::World world = arena::build_front_door();
  arena::ActionCall call;
  call.name = argv[1];
  for (int i = 2; i < argc; ++i) call.args.push_back(parse_arg(world, argv[i]));

  arena::Rng rng(1);
  arena::Resolution res = arena::resolve(world, arena::Role::Attacker, call, rng);

  std::cout << "== TRACE ==\n";
  for (const auto& row : res.trace)
    std::cout << "  " << row.check << ": " << (row.passed ? "YES" : "NO") << "  (" << row.detail << ")\n";

  std::cout << "== EVENTS ==\n";
  for (const auto& e : res.events)
    std::cout << "  " << e.kind << " host=" << e.host << " service=" << e.service
              << " confidence=" << e.confidence << " observed=" << (e.observed ? "YES" : "NO") << "\n";

  std::cout << "== RESULT ==\n  " << format_value(res.result) << "\n";
  std::cout << "tick_cost: " << res.tick_cost << "\n";
  return 0;
}
