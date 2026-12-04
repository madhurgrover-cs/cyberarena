#include "core/lang/ast.h"

#include <sstream>

namespace arena {

const char* to_string(NodeKind kind) {
  switch (kind) {
    case NodeKind::IntLit:     return "IntLit";
    case NodeKind::StrLit:     return "StrLit";
    case NodeKind::BoolLit:    return "BoolLit";
    case NodeKind::Symbol:     return "Symbol";
    case NodeKind::Ident:      return "Ident";
    case NodeKind::Binary:     return "Binary";
    case NodeKind::Unary:      return "Unary";
    case NodeKind::Call:       return "Call";
    case NodeKind::Member:     return "Member";
    case NodeKind::Assign:     return "Assign";
    case NodeKind::Return:     return "Return";
    case NodeKind::ExprStmt:   return "ExprStmt";
    case NodeKind::If:         return "If";
    case NodeKind::For:        return "For";
    case NodeKind::While:      return "While";
    case NodeKind::FuncDef:    return "FuncDef";
    case NodeKind::SetupBlock: return "SetupBlock";
    case NodeKind::EventBlock: return "EventBlock";
    case NodeKind::MainBlock:  return "MainBlock";
    case NodeKind::Program:    return "Program";
  }
  return "?";
}

const char* to_string(BinOp op) {
  switch (op) {
    case BinOp::And: return "and";
    case BinOp::Or:  return "or";
    case BinOp::Eq:  return "==";
    case BinOp::Ne:  return "!=";
    case BinOp::Lt:  return "<";
    case BinOp::Gt:  return ">";
    case BinOp::Le:  return "<=";
    case BinOp::Ge:  return ">=";
    case BinOp::Add: return "+";
    case BinOp::Sub: return "-";
  }
  return "?";
}

const char* to_string(UnOp op) {
  switch (op) {
    case UnOp::Not: return "not";
    case UnOp::Neg: return "-";
  }
  return "?";
}

namespace {

struct Printer {
  std::ostringstream out;

  void line(int depth, const std::string& s) {
    for (int i = 0; i < depth; ++i) out << "  ";
    out << s << '\n';
  }

  void expr(const Expr* e, int depth) {
    if (!e) { line(depth, "<null>"); return; }
    switch (e->kind) {
      case NodeKind::IntLit:
        line(depth, "IntLit " + std::to_string(static_cast<const IntLit*>(e)->value));
        break;
      case NodeKind::StrLit:
        line(depth, "StrLit \"" + static_cast<const StrLit*>(e)->value + "\"");
        break;
      case NodeKind::BoolLit:
        line(depth, std::string("BoolLit ") +
                        (static_cast<const BoolLit*>(e)->value ? "true" : "false"));
        break;
      case NodeKind::Symbol:
        line(depth, "Symbol " + static_cast<const Symbol*>(e)->name);
        break;
      case NodeKind::Ident:
        line(depth, "Ident " + static_cast<const Ident*>(e)->name);
        break;
      case NodeKind::Binary: {
        auto* b = static_cast<const Binary*>(e);
        line(depth, std::string("Binary ") + to_string(b->op));
        expr(b->lhs.get(), depth + 1);
        expr(b->rhs.get(), depth + 1);
        break;
      }
      case NodeKind::Unary: {
        auto* u = static_cast<const Unary*>(e);
        line(depth, std::string("Unary ") + to_string(u->op));
        expr(u->operand.get(), depth + 1);
        break;
      }
      case NodeKind::Call: {
        auto* c = static_cast<const Call*>(e);
        line(depth, "Call");
        line(depth + 1, "callee:");
        expr(c->callee.get(), depth + 2);
        if (!c->args.empty()) {
          line(depth + 1, "args:");
          for (const auto& a : c->args) expr(a.get(), depth + 2);
        }
        break;
      }
      case NodeKind::Member: {
        auto* m = static_cast<const Member*>(e);
        line(depth, "Member ." + m->name);
        expr(m->object.get(), depth + 1);
        break;
      }
      default:
        line(depth, std::string("<expr ") + to_string(e->kind) + ">");
        break;
    }
  }

  void block(const Block& body, int depth) {
    for (const auto& s : body) stmt(s.get(), depth);
  }

  void stmt(const Stmt* s, int depth) {
    if (!s) { line(depth, "<null>"); return; }
    switch (s->kind) {
      case NodeKind::Assign: {
        auto* a = static_cast<const Assign*>(s);
        line(depth, "Assign " + a->name);
        expr(a->value.get(), depth + 1);
        break;
      }
      case NodeKind::Return: {
        auto* r = static_cast<const Return*>(s);
        line(depth, "Return");
        if (r->value) expr(r->value.get(), depth + 1);
        break;
      }
      case NodeKind::ExprStmt: {
        auto* es = static_cast<const ExprStmt*>(s);
        line(depth, "ExprStmt");
        expr(es->expr.get(), depth + 1);
        break;
      }
      case NodeKind::If: {
        auto* f = static_cast<const If*>(s);
        line(depth, "If");
        for (size_t k = 0; k < f->branches.size(); ++k) {
          line(depth + 1, k == 0 ? "if:" : "elif:");
          line(depth + 2, "cond:");
          expr(f->branches[k].cond.get(), depth + 3);
          line(depth + 2, "body:");
          block(f->branches[k].body, depth + 3);
        }
        if (f->else_body) {
          line(depth + 1, "else:");
          block(*f->else_body, depth + 2);
        }
        break;
      }
      case NodeKind::For: {
        auto* fr = static_cast<const For*>(s);
        line(depth, "For " + fr->var + " in");
        expr(fr->iter.get(), depth + 1);
        line(depth + 1, "body:");
        block(fr->body, depth + 2);
        break;
      }
      case NodeKind::While: {
        auto* w = static_cast<const While*>(s);
        line(depth, "While");
        line(depth + 1, "cond:");
        expr(w->cond.get(), depth + 2);
        line(depth + 1, "body:");
        block(w->body, depth + 2);
        break;
      }
      default:
        line(depth, std::string("<stmt ") + to_string(s->kind) + ">");
        break;
    }
  }

  void item(const Item* it, int depth) {
    if (!it) { line(depth, "<null>"); return; }
    switch (it->kind) {
      case NodeKind::FuncDef: {
        auto* f = static_cast<const FuncDef*>(it);
        std::string params;
        for (size_t k = 0; k < f->params.size(); ++k) {
          if (k) params += ", ";
          params += f->params[k];
        }
        line(depth, "FuncDef " + f->name + "(" + params + ")");
        block(f->body, depth + 1);
        break;
      }
      case NodeKind::SetupBlock:
        line(depth, "SetupBlock");
        block(static_cast<const SetupBlock*>(it)->body, depth + 1);
        break;
      case NodeKind::EventBlock: {
        auto* e = static_cast<const EventBlock*>(it);
        line(depth, "EventBlock on " + e->event + "(" + e->param + ")");
        block(e->body, depth + 1);
        break;
      }
      case NodeKind::MainBlock:
        line(depth, "MainBlock");
        block(static_cast<const MainBlock*>(it)->body, depth + 1);
        break;
      default:
        line(depth, std::string("<item ") + to_string(it->kind) + ">");
        break;
    }
  }
};

} // namespace

std::string dump(const Program& program) {
  Printer p;
  p.line(0, "Program");
  for (const auto& it : program.items) p.item(it.get(), 1);
  return p.out.str();
}

} // namespace arena
