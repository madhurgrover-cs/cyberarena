#include "core/lang/checker.h"

#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace arena {

const char* to_string(Role role) {
  return role == Role::Attacker ? "attacker" : "defender";
}

const SymbolTable& default_symbols() {
  static const SymbolTable syms = {
    // hosts / segments
    "internet", "dmz", "web", "db", "fileserver", "any",
    // services / ports
    "http", "mysql", "ssh", "smtp",
    // vulns / techniques
    "sqli", "creds",
    // event kinds
    "decoy_used", "exploit_attempt", "login_failed", "scan_detected",
  };
  return syms;
}

namespace {

// An action's allowed argument count, as an inclusive [min, max] range (most
// actions have min == max; exfil's optional rate argument and
// enable_logging's optional threshold argument are the exceptions - see
// SPEC_SIM.md).
struct Arity { int min; int max; };
using ActionTable = std::unordered_map<std::string, Arity>;

std::string plural(int n, const char* noun) {
  return std::to_string(n) + " " + noun + (n == 1 ? "" : "s");
}

std::string arity_desc(const Arity& a) {
  return a.min == a.max ? plural(a.min, "argument")
                        : std::to_string(a.min) + " to " + std::to_string(a.max) + " arguments";
}

const ActionTable& attacker_actions() {
  static const ActionTable t = {
    {"scan", {1, 1}}, {"probe", {2, 2}}, {"exploit", {3, 3}}, {"loot", {1, 1}},
    {"find", {2, 2}}, {"login", {3, 3}}, {"exfil", {2, 3}}, {"pivot", {1, 1}},
  };
  return t;
}

const ActionTable& defender_actions() {
  static const ActionTable t = {
    {"deny", {3, 3}}, {"allow", {3, 3}}, {"patch", {2, 2}}, {"remove", {2, 2}},
    {"enable_logging", {2, 3}}, {"plant_decoy", {2, 2}}, {"investigate", {1, 1}},
    {"inspect", {1, 1}}, {"block", {1, 1}}, {"kill_session", {1, 1}},
    {"isolate", {1, 1}}, {"backup", {1, 1}}, {"restore", {1, 1}},
  };
  return t;
}

// Actions either role may legitimately use. An action is legal for a role if
// it is in that role's own table OR in this shared table - checked exactly
// once, here, rather than duplicating names into both role tables.
const ActionTable& shared_actions() {
  static const ActionTable t = {
    {"log", {1, 1}}, {"wait", {1, 1}},
  };
  return t;
}

int edit_distance(const std::string& a, const std::string& b) {
  const size_t n = a.size(), m = b.size();
  std::vector<int> prev(m + 1), cur(m + 1);
  for (size_t j = 0; j <= m; ++j) prev[j] = static_cast<int>(j);
  for (size_t i = 1; i <= n; ++i) {
    cur[0] = static_cast<int>(i);
    for (size_t j = 1; j <= m; ++j) {
      const int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
      cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
    }
    std::swap(prev, cur);
  }
  return prev[m];
}

// Closest candidate within edit distance 2, or "" if nothing is close.
std::string nearest(const std::string& name,
                    const std::vector<std::string>& candidates) {
  std::string best;
  int best_d = 3;
  for (const auto& c : candidates) {
    const int d = edit_distance(name, c);
    if (d < best_d) { best_d = d; best = c; }
  }
  return best_d <= 2 ? best : std::string();
}

class Checker {
 public:
  Checker(Role role, const SymbolTable& symbols) : role_(role), symbols_(symbols) {}

  std::vector<Diagnostic> run(Program& program) {
    for (auto& item : program.items) {
      if (auto* f = as<FuncDef>(item.get())) funcs_[f->name] = static_cast<int>(f->params.size());
    }
    for (auto& item : program.items) check_item(item.get());
    return std::move(diags_);
  }

 private:
  Role role_;
  const SymbolTable& symbols_;
  std::vector<Diagnostic> diags_;
  std::vector<std::unordered_set<std::string>> scopes_;
  std::unordered_map<std::string, int> funcs_;
  int func_depth_ = 0;

  void diag(int line, int col, std::string msg,
            std::optional<std::string> hint = std::nullopt) {
    diags_.push_back({line, col, std::move(msg), std::move(hint)});
  }

  void push() { scopes_.emplace_back(); }
  void pop() { scopes_.pop_back(); }
  void declare(const std::string& name) {
    if (!scopes_.empty()) scopes_.back().insert(name);
  }
  bool resolved(const std::string& name) const {
    for (auto it = scopes_.rbegin(); it != scopes_.rend(); ++it) {
      if (it->count(name)) return true;
    }
    return false;
  }

  std::vector<std::string> known_action_names() const {
    std::vector<std::string> v;
    for (const auto& kv : attacker_actions()) v.push_back(kv.first);
    for (const auto& kv : defender_actions()) v.push_back(kv.first);
    for (const auto& kv : shared_actions()) v.push_back(kv.first);
    for (const auto& kv : funcs_) v.push_back(kv.first);
    return v;
  }
  // Candidates for a "did you mean" on an undefined variable: anything
  // currently in scope, any known function, or any recognized symbol.
  std::vector<std::string> candidate_names() const {
    std::vector<std::string> v;
    for (const auto& s : scopes_)
      for (const auto& n : s) v.push_back(n);
    for (const auto& kv : funcs_) v.push_back(kv.first);
    for (const auto& n : symbols_) v.push_back(n);
    return v;
  }

  // ---- items -----------------------------------------------------------

  void check_item(Item* it) {
    if (auto* f = as<FuncDef>(it)) {
      push();
      for (const auto& p : f->params) declare(p);
      ++func_depth_;
      check_block(f->body);
      --func_depth_;
      pop();
    } else if (auto* s = as<SetupBlock>(it)) {
      if (role_ != Role::Defender)
        diag(s->line, s->col,
             "'setup' blocks are only valid in defender programs");
      push();
      check_block(s->body);
      pop();
    } else if (auto* e = as<EventBlock>(it)) {
      if (role_ != Role::Defender)
        diag(e->line, e->col,
             "'on' event blocks are only valid in defender programs");
      push();
      declare(e->param);
      check_block(e->body);
      pop();
    } else if (auto* m = as<MainBlock>(it)) {
      push();
      check_block(m->body);
      pop();
    }
  }

  // ---- statements ----------------------------------------------------

  void check_block(Block& body) {
    for (auto& s : body) check_stmt(s.get());
  }

  void check_stmt(Stmt* s) {
    if (!s) return;
    switch (s->kind) {
      case NodeKind::Assign: {
        auto* a = static_cast<Assign*>(s);
        resolve_expr(a->value);
        declare(a->name);
        break;
      }
      case NodeKind::Return: {
        auto* r = static_cast<Return*>(s);
        if (func_depth_ == 0)
          diag(r->line, r->col, "'return' outside a function");
        if (r->value) resolve_expr(r->value);
        break;
      }
      case NodeKind::ExprStmt: {
        auto* es = static_cast<ExprStmt*>(s);
        resolve_expr(es->expr);
        break;
      }
      case NodeKind::If: {
        auto* f = static_cast<If*>(s);
        for (auto& br : f->branches) {
          resolve_expr(br.cond);
          push();
          check_block(br.body);
          pop();
        }
        if (f->else_body) {
          push();
          check_block(*f->else_body);
          pop();
        }
        break;
      }
      case NodeKind::For: {
        auto* fr = static_cast<For*>(s);
        resolve_expr(fr->iter);
        push();
        declare(fr->var);
        check_block(fr->body);
        pop();
        break;
      }
      case NodeKind::While: {
        auto* w = static_cast<While*>(s);
        resolve_expr(w->cond);
        push();
        check_block(w->body);
        pop();
        break;
      }
      default:
        break;
    }
  }

  // ---- expressions -------------------------------------------------
  //
  // Walks an expression, resolving every bareword `Ident` it contains:
  //   * a declared variable (or known function) name stays an `Ident`;
  //   * otherwise, a name in `symbols_` is rewritten in place to a `Symbol`;
  //   * otherwise it's an undefined variable.
  // No positional heuristic: the same rule applies everywhere a bareword can
  // appear (call argument, operand, member receiver, ...).

  void resolve_expr(ExprPtr& e) {
    if (!e) return;
    switch (e->kind) {
      case NodeKind::IntLit:
      case NodeKind::StrLit:
      case NodeKind::BoolLit:
      case NodeKind::Symbol:
        break;
      case NodeKind::Ident: {
        auto* id = static_cast<Ident*>(e.get());
        if (id->name == "<error>") break;
        if (resolved(id->name) || funcs_.count(id->name)) break; // a variable
        if (symbols_.count(id->name)) {                          // a symbol
          auto sym = std::make_unique<Symbol>();
          sym->name = id->name;
          sym->line = id->line;
          sym->col = id->col;
          e = std::move(sym);
          break;
        }
        const std::string s = nearest(id->name, candidate_names());
        if (!s.empty())
          diag(id->line, id->col,
               "undefined variable '" + id->name + "' — did you mean '" + s + "'?", s);
        else
          diag(id->line, id->col, "undefined variable '" + id->name + "'");
        break;
      }
      case NodeKind::Binary: {
        auto* b = static_cast<Binary*>(e.get());
        resolve_expr(b->lhs);
        resolve_expr(b->rhs);
        break;
      }
      case NodeKind::Unary: {
        auto* u = static_cast<Unary*>(e.get());
        resolve_expr(u->operand);
        break;
      }
      case NodeKind::Member: {
        auto* m = static_cast<Member*>(e.get());
        resolve_expr(m->object);
        break;
      }
      case NodeKind::Call: {
        auto* c = static_cast<Call*>(e.get());
        for (auto& a : c->args) resolve_expr(a);
        // The callee names an action or function, not a variable/symbol
        // value, so it does not go through the generic bareword rule above.
        if (auto* mem = as<Member>(c->callee.get())) {
          resolve_expr(mem->object); // method call: obj.m(args)
        } else if (auto* id = as<Ident>(c->callee.get())) {
          check_call_target(id->name, static_cast<int>(c->args.size()),
                            id->line, id->col);
        } else {
          resolve_expr(c->callee);
        }
        break;
      }
      default:
        break;
    }
  }

  void check_call_target(const std::string& name, int argc, int line, int col) {
    if (auto it = funcs_.find(name); it != funcs_.end()) {
      if (argc != it->second)
        diag(line, col, "function '" + name + "' expects " +
                            plural(it->second, "argument") + " but got " +
                            std::to_string(argc));
      return;
    }
    const ActionTable& mine =
        role_ == Role::Attacker ? attacker_actions() : defender_actions();
    const ActionTable& other =
        role_ == Role::Attacker ? defender_actions() : attacker_actions();

    // An action is legal for this role if it's in the role's own table OR in
    // the shared table (both roles may use it) - checked once, here, rather
    // than duplicating shared names into both role tables.
    if (auto it = mine.find(name); it != mine.end()) {
      if (argc < it->second.min || argc > it->second.max)
        diag(line, col, "action '" + name + "' expects " +
                            arity_desc(it->second) + " but got " +
                            std::to_string(argc));
      return;
    }
    if (auto it = shared_actions().find(name); it != shared_actions().end()) {
      if (argc < it->second.min || argc > it->second.max)
        diag(line, col, "action '" + name + "' expects " +
                            arity_desc(it->second) + " but got " +
                            std::to_string(argc));
      return;
    }
    if (other.count(name)) {
      const char* other_role =
          role_ == Role::Attacker ? "defender" : "attacker";
      const char* article = (role_ == Role::Attacker) ? "a" : "an";
      diag(line, col, "'" + name + "' is " + article + " " + other_role +
                          " action; " + to_string(role_) +
                          " programs can't use it.");
      return;
    }
    const std::string s = nearest(name, known_action_names());
    if (!s.empty())
      diag(line, col,
           "unknown action '" + name + "' — did you mean '" + s + "'?", s);
    else
      diag(line, col, "unknown action '" + name + "'");
  }
};

} // namespace

std::vector<Diagnostic> check(Program& program, Role role, const SymbolTable& symbols) {
  Checker c(role, symbols);
  return c.run(program);
}

} // namespace arena
