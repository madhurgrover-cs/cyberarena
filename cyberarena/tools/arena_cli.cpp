// arena_cli - runs a full attacker-vs-defender match on the Front Door world
// and prints a tick-by-tick narrative of the two-phase action model:
// STARTED (cost, checks, noise vs threshold) -> COMPLETED or ABORTED.
//
//   arena_cli <attacker.arena> <defender.arena> [--seed N] [--ticks N]
//
// Exit code: 0 = match ran, 1 = a program failed to compile/read, 2 = usage.
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "core/lang/checker.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/match/engine.h"
#include "core/sim/symbols.h"
#include "core/sim/world.h"

using namespace arena;

namespace {

int usage() {
  std::cerr << "usage: arena_cli <attacker.arena> <defender.arena> [--seed N] [--ticks N]\n";
  return 2;
}

bool read_file(const std::string& path, std::string& out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  std::ostringstream ss;
  ss << in.rdbuf();
  out = ss.str();
  return true;
}

// Reads, lexes, parses and checks one program; prints diagnostics on failure.
std::unique_ptr<Program> compile(const std::string& path, Role role) {
  std::string src;
  if (!read_file(path, src)) {
    std::cerr << "error: cannot read " << path << "\n";
    return nullptr;
  }
  std::vector<Diagnostic> diags;
  const std::vector<Token> tokens = lex(src, diags);
  std::unique_ptr<Program> program = parse(tokens, diags);
  std::vector<Diagnostic> checked = check(*program, role, sim_symbols());
  diags.insert(diags.end(), checked.begin(), checked.end());
  if (diags.empty()) return program;
  std::cerr << path << ": " << diags.size() << " problem(s) as "
            << (role == Role::Attacker ? "an attacker" : "a defender") << " program:\n";
  for (const auto& d : diags) std::cerr << "  line " << d.line << ":" << d.col << ": " << d.message << "\n";
  return nullptr;
}

// Values as a player would write them; host handles by name.
std::string show(const Value& v, const World& w) {
  switch (v.kind()) {
    case ValueKind::Nil: return "nil";
    case ValueKind::Int: return std::to_string(v.as_int());
    case ValueKind::Bool: return v.as_bool() ? "true" : "false";
    case ValueKind::Str: return "\"" + v.as_str() + "\"";
    case ValueKind::Symbol: return v.as_str();
    case ValueKind::Handle: {
      const auto& h = v.as_handle();
      if (h.type == "host")
        if (const Host* host = w.host_by_handle(h.id)) return host->name;
      return h.id < 0 ? h.type + " (none)" : h.type + "#" + std::to_string(h.id);
    }
    case ValueKind::Result: {
      const auto& r = v.as_result();
      std::string s = std::string(r.success ? "success" : "FAILED") + (r.reason.empty() ? "" : " - " + r.reason);
      for (const auto& [name, field] : r.fields) s += "; " + name + " = " + show(field, w);
      return s;
    }
    case ValueKind::List: {
      std::string s = "[";
      for (size_t i = 0; i < v.as_list().size(); ++i) s += (i ? ", " : "") + show(v.as_list()[i], w);
      return s + "]";
    }
  }
  return "?";
}

std::string call_text(const ActionCall& c, const World& w) {
  std::string s = c.name + "(";
  for (size_t i = 0; i < c.args.size(); ++i) s += (i ? ", " : "") + show(c.args[i], w);
  return s + ")";
}

std::string who(const FiberId& f) {
  switch (f.role) {
    case FiberRole::AttackerMain: return "attacker   ";
    case FiberRole::DefenderMain: return "defender   ";
    case FiberRole::DefenderHandler: return "handler #" + std::to_string(f.seq) + " ";
    case FiberRole::System: return "match      ";
  }
  return "?";
}

void print_checks(const Resolution& r, const std::string& indent) {
  for (const auto& row : r.trace) {
    if (row.check == "detected") continue;
    std::cout << indent << (row.passed ? "[ok]   " : "[FAIL] ") << row.check << ": " << row.detail << "\n";
  }
}

// The noise-vs-threshold story for each event an action produced at START.
void print_events(const Resolution& r, const std::string& indent) {
  std::string detail;
  for (const auto& row : r.trace)
    if (row.check == "detected") detail = row.detail;
  for (const auto& ev : r.events) {
    std::string where = ev.host.empty() ? "the perimeter" : ev.host + (ev.service.empty() ? "" : "/" + ev.service);
    std::cout << indent << "noise: " << ev.kind << " on " << where << " - " << detail << "  => "
              << (ev.observed ? "DEFENDER SEES IT" : "unseen") << "\n";
  }
}

const TraceRow* abort_row(const Resolution& r) {
  for (const auto& row : r.trace)
    if (row.check == "completion" && !row.passed) return &row;
  return nullptr;
}

} // namespace

int main(int argc, char** argv) {
  std::vector<std::string> files;
  MatchConfig cfg;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if ((a == "--seed" || a == "--ticks") && i + 1 < argc) {
      try {
        const long long n = std::stoll(argv[++i]);
        if (a == "--seed") cfg.seed = static_cast<uint64_t>(n);
        else if (n > 0) cfg.ticks_per_match = static_cast<int>(n);
        else return usage();
      } catch (...) {
        return usage();
      }
    } else if (a.rfind("--", 0) == 0) {
      return usage();
    } else {
      files.push_back(a);
    }
  }
  if (files.size() != 2) return usage();

  auto attacker = compile(files[0], Role::Attacker);
  auto defender = compile(files[1], Role::Defender);
  if (!attacker || !defender) return 1;

  auto has_main = [](const Program& p) {
    for (const auto& item : p.items)
      if (as<MainBlock>(item.get())) return true;
    return false;
  };
  const bool attacker_has_main = has_main(*attacker), defender_has_main = has_main(*defender);

  cfg.world = build_front_door();
  cfg.attacker_program = attacker.get();
  cfg.defender_program = defender.get();
  const World& names = cfg.world; // host names never change during a match
  MatchResult r = run_match(cfg);

  std::cout << "CyberArena match - Front Door world\n"
            << "  attacker: " << files[0] << "\n  defender: " << files[1] << "\n  seed " << cfg.seed
            << ", at most " << cfg.ticks_per_match << " ticks\n"
            << "Each action STARTS (checks + noise, nothing changes yet) and COMPLETES its cost in ticks later,\n"
            << "when it is re-checked: if the defender changed things meanwhile it is ABORTED with no effect.\n";

  int current_tick = -2;
  std::vector<std::string> aborted;
  for (size_t i = 0; i < r.log.size(); ++i) {
    const MatchEvent& e = r.log[i];
    if (e.kind == "match_ended") break;
    if (e.tick != current_tick) {
      current_tick = e.tick;
      std::cout << "\n" << (e.tick < 0 ? std::string("SETUP (before the match starts)") : "tick " + std::to_string(e.tick))
                << "\n";
    }
    const std::string lead = "  " + who(e.fiber);
    const std::string indent(lead.size() + 4, ' ');

    if (e.kind == "setup_action") {
      std::cout << lead << call_text(e.call, names) << " -> " << show(e.resolution.result, names) << "\n";
    } else if (e.kind == "action_started") {
      const bool instant = e.resolution.tick_cost <= 0 && i + 1 < r.log.size() &&
                           r.log[i + 1].kind == "action_completed" && r.log[i + 1].tick == e.tick;
      if (instant) { // zero-cost: started and completed within this tick - one line
        const MatchEvent& done = r.log[++i];
        if (e.call.name == "log")
          std::cout << lead << "says: " << (e.call.args.empty() ? "" : show(e.call.args[0], names)) << "\n";
        else
          std::cout << lead << "INSTANT   " << call_text(e.call, names) << " -> " << show(done.delivered_result, names)
                    << "\n";
        continue;
      }
      const std::string from = e.resolution.vantage.empty() ? "" : " from " + e.resolution.vantage;
      std::cout << lead << "STARTED   " << call_text(e.call, names) << from << "  [" << e.resolution.tick_cost
                << (e.resolution.tick_cost == 1 ? " tick" : " ticks") << ", completes at tick "
                << e.tick + e.resolution.tick_cost << "]\n";
      print_checks(e.resolution, indent);
      print_events(e.resolution, indent);
    } else if (e.kind == "action_completed") {
      if (const TraceRow* ab = abort_row(e.resolution)) {
        std::cout << lead << "ABORTED   " << call_text(e.call, names) << "\n" << indent << ab->detail << "\n";
        aborted.push_back(e.call.name + " at tick " + std::to_string(e.tick));
      } else {
        std::cout << lead << "COMPLETED " << call_text(e.call, names) << " -> " << show(e.delivered_result, names)
                  << "\n";
      }
    } else if (e.kind == "handler_spawned") {
      std::cout << lead << "ALERT FIRES: " << e.related_event.kind << " (confidence " << e.related_event.confidence
                << ") -> on alert(e) handler starts\n";
    } else if (e.kind == "vantage_changed") {
      const bool lost = e.detail.rfind("vantage on ", 0) == 0;
      std::cout << lead << (lost ? "VANTAGE LOST: " : "VANTAGE: ") << e.detail << "\n";
    } else if (e.kind == "event_dropped") {
      std::cout << "  defender   ALERT LOST: " << e.related_event.kind << " - " << e.detail << "\n";
    } else if (e.kind == "fiber_finished") {
      const bool has_main = e.fiber.role == FiberRole::AttackerMain ? attacker_has_main : defender_has_main;
      const std::string block = e.fiber.role == FiberRole::DefenderHandler ? "its on alert(e) handler"
                                : has_main ? "its main: block"
                                           : "- no main: block, it only reacts to alerts";
      std::cout << lead << "finished " << block
                << (e.detail.find("runtime error") != std::string::npos ? " - " + e.detail : "") << "\n";
    }
  }

  std::cout << "\nSUMMARY\n"
            << "  attacker objective (real file exfiltrated): " << (r.attacker_objective_met ? "MET" : "not met") << "\n"
            << "  first detection: "
            << (r.first_detection_tick < 0 ? std::string("never") : "tick " + std::to_string(r.first_detection_tick))
            << "\n  attacker ended acting from: " << r.final_world.vantage.host
            << "\n  actions aborted at completion: " << aborted.size();
  for (size_t i = 0; i < aborted.size(); ++i) std::cout << (i ? ", " : " (") << aborted[i];
  std::cout << (aborted.empty() ? "" : ")") << "\n  match stopped at tick " << r.ended_tick
            << (r.ended_tick >= cfg.ticks_per_match ? " (tick limit reached)" : " (both sides finished)") << "\n";
  return 0;
}
