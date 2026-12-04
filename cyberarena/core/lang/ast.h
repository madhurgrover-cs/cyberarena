#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace arena {

// ---------------------------------------------------------------------------
// AST node model: a small base class carrying source position and an enum tag,
// with one concrete struct per node kind. Children are owned via unique_ptr.
// Consumers switch on `kind` and static_cast, or use the As<T>() helper.
// ---------------------------------------------------------------------------

enum class NodeKind {
  // expressions
  IntLit,
  StrLit,
  BoolLit,
  Symbol,   // enum-like bareword (reserved; see review notes)
  Ident,    // bareword reference (variable or symbol; resolved by the checker)
  Binary,
  Unary,
  Call,
  Member,
  // statements
  Assign,
  Return,
  ExprStmt,
  If,
  For,
  While,
  // top-level items
  FuncDef,
  SetupBlock,
  EventBlock,
  MainBlock,
  Program,
};

const char* to_string(NodeKind kind);

enum class BinOp { And, Or, Eq, Ne, Lt, Gt, Le, Ge, Add, Sub };
enum class UnOp { Not, Neg };

const char* to_string(BinOp op);
const char* to_string(UnOp op);

struct Node {
  explicit Node(NodeKind k) : kind(k) {}
  virtual ~Node() = default;
  NodeKind kind;
  int line = 0;
  int col = 0;
};

using NodePtr = std::unique_ptr<Node>;

template <typename T>
T* as(Node* n) {
  return (n && n->kind == T::Kind) ? static_cast<T*>(n) : nullptr;
}
template <typename T>
const T* as(const Node* n) {
  return (n && n->kind == T::Kind) ? static_cast<const T*>(n) : nullptr;
}

// ---- expressions ---------------------------------------------------------

struct Expr : Node {
  using Node::Node;
};
using ExprPtr = std::unique_ptr<Expr>;

struct IntLit : Expr {
  static constexpr NodeKind Kind = NodeKind::IntLit;
  IntLit() : Expr(Kind) {}
  long long value = 0;
};

struct StrLit : Expr {
  static constexpr NodeKind Kind = NodeKind::StrLit;
  StrLit() : Expr(Kind) {}
  std::string value;
};

struct BoolLit : Expr {
  static constexpr NodeKind Kind = NodeKind::BoolLit;
  BoolLit() : Expr(Kind) {}
  bool value = false;
};

struct Symbol : Expr {
  static constexpr NodeKind Kind = NodeKind::Symbol;
  Symbol() : Expr(Kind) {}
  std::string name;
};

struct Ident : Expr {
  static constexpr NodeKind Kind = NodeKind::Ident;
  Ident() : Expr(Kind) {}
  std::string name;
};

struct Binary : Expr {
  static constexpr NodeKind Kind = NodeKind::Binary;
  Binary() : Expr(Kind) {}
  BinOp op = BinOp::Add;
  ExprPtr lhs;
  ExprPtr rhs;
};

struct Unary : Expr {
  static constexpr NodeKind Kind = NodeKind::Unary;
  Unary() : Expr(Kind) {}
  UnOp op = UnOp::Not;
  ExprPtr operand;
};

struct Call : Expr {
  static constexpr NodeKind Kind = NodeKind::Call;
  Call() : Expr(Kind) {}
  ExprPtr callee;                 // Ident for a free action, Member for a method
  std::vector<ExprPtr> args;
};

struct Member : Expr {
  static constexpr NodeKind Kind = NodeKind::Member;
  Member() : Expr(Kind) {}
  ExprPtr object;
  std::string name;
};

// ---- statements --------------------------------------------------------

struct Stmt : Node {
  using Node::Node;
};
using StmtPtr = std::unique_ptr<Stmt>;
using Block = std::vector<StmtPtr>;

struct Assign : Stmt {
  static constexpr NodeKind Kind = NodeKind::Assign;
  Assign() : Stmt(Kind) {}
  std::string name;
  ExprPtr value;
};

struct Return : Stmt {
  static constexpr NodeKind Kind = NodeKind::Return;
  Return() : Stmt(Kind) {}
  ExprPtr value;  // may be null for a bare `return`
};

struct ExprStmt : Stmt {
  static constexpr NodeKind Kind = NodeKind::ExprStmt;
  ExprStmt() : Stmt(Kind) {}
  ExprPtr expr;
};

struct If : Stmt {
  static constexpr NodeKind Kind = NodeKind::If;
  If() : Stmt(Kind) {}
  struct Branch {
    ExprPtr cond;
    Block body;
  };
  std::vector<Branch> branches;         // the `if` plus each `elif`
  std::optional<Block> else_body;
};

struct For : Stmt {
  static constexpr NodeKind Kind = NodeKind::For;
  For() : Stmt(Kind) {}
  std::string var;
  ExprPtr iter;
  Block body;
};

struct While : Stmt {
  static constexpr NodeKind Kind = NodeKind::While;
  While() : Stmt(Kind) {}
  ExprPtr cond;
  Block body;
};

// ---- top-level items -------------------------------------------------

struct Item : Node {
  using Node::Node;
};
using ItemPtr = std::unique_ptr<Item>;

struct FuncDef : Item {
  static constexpr NodeKind Kind = NodeKind::FuncDef;
  FuncDef() : Item(Kind) {}
  std::string name;
  std::vector<std::string> params;
  Block body;
};

struct SetupBlock : Item {
  static constexpr NodeKind Kind = NodeKind::SetupBlock;
  SetupBlock() : Item(Kind) {}
  Block body;
};

struct EventBlock : Item {
  static constexpr NodeKind Kind = NodeKind::EventBlock;
  EventBlock() : Item(Kind) {}
  std::string event;   // e.g. "alert"
  std::string param;   // e.g. "e"
  Block body;
};

struct MainBlock : Item {
  static constexpr NodeKind Kind = NodeKind::MainBlock;
  MainBlock() : Item(Kind) {}
  Block body;
};

struct Program : Node {
  static constexpr NodeKind Kind = NodeKind::Program;
  Program() : Node(Kind) {}
  std::vector<ItemPtr> items;
};

// Render a parsed program as a readable, indented tree. Pure string building;
// used by tools/dump_ast and by the parser tests as a golden representation.
std::string dump(const Program& program);

} // namespace arena
