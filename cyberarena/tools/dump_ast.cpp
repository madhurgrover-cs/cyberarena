// dump_ast <file.arena> [attacker|defender]
//
// Prints the token stream, then the parsed AST, then the checker diagnostics.
// This is how we eyeball the front end during Phase 1.

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "core/lang/ast.h"
#include "core/lang/checker.h"
#include "core/lang/diagnostic.h"
#include "core/lang/lexer.h"
#include "core/lang/parser.h"
#include "core/lang/token.h"

namespace {

std::string read_file(const std::string& path, bool& ok) {
  std::ifstream in(path, std::ios::binary);
  if (!in) { ok = false; return {}; }
  std::ostringstream ss;
  ss << in.rdbuf();
  ok = true;
  return ss.str();
}

void print_tokens(const std::vector<arena::Token>& toks) {
  std::cout << "== TOKENS ==\n";
  for (const auto& t : toks) {
    std::ostringstream pos;
    pos << t.line << ":" << t.col;
    std::cout << "  " << std::string(8 - std::min<size_t>(8, pos.str().size()), ' ')
              << pos.str() << "  ";
    std::string kind = arena::to_string(t.kind);
    std::cout << kind << std::string(kind.size() < 10 ? 10 - kind.size() : 1, ' ');
    if (t.kind == arena::TokKind::String)
      std::cout << '"' << t.str_value << '"';
    else if (t.kind != arena::TokKind::Newline && t.kind != arena::TokKind::Eof)
      std::cout << t.lexeme;
    std::cout << "\n";
  }
}

void print_diags(const std::vector<arena::Diagnostic>& diags) {
  std::cout << "== DIAGNOSTICS ==\n";
  if (diags.empty()) {
    std::cout << "  (none)\n";
    return;
  }
  for (const auto& d : diags) {
    std::cout << "  line " << d.line << ":" << d.col << ": " << d.message << "\n";
    if (d.hint) std::cout << "        hint: " << *d.hint << "\n";
  }
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2 || argc > 3) {
    std::cerr << "usage: dump_ast <file.arena> [attacker|defender]\n";
    return 2;
  }
  const std::string path = argv[1];
  arena::Role role = arena::Role::Attacker;
  if (argc == 3) {
    const std::string r = argv[2];
    if (r == "attacker") role = arena::Role::Attacker;
    else if (r == "defender") role = arena::Role::Defender;
    else { std::cerr << "role must be 'attacker' or 'defender'\n"; return 2; }
  }

  bool ok = false;
  const std::string src = read_file(path, ok);
  if (!ok) {
    std::cerr << "cannot read file: " << path << "\n";
    return 2;
  }

  std::vector<arena::Diagnostic> diags;
  const std::vector<arena::Token> tokens = arena::lex(src, diags);
  const std::unique_ptr<arena::Program> program = arena::parse(tokens, diags);
  const std::vector<arena::Diagnostic> checks =
      arena::check(*program, role, arena::default_symbols());
  diags.insert(diags.end(), checks.begin(), checks.end());

  print_tokens(tokens);
  std::cout << "\n== AST ==\n" << arena::dump(*program) << "\n";
  std::cout << "role: " << arena::to_string(role) << "\n\n";
  print_diags(diags);

  return diags.empty() ? 0 : 1;
}
