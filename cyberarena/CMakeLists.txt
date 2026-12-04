cmake_minimum_required(VERSION 3.20)
project(cyberarena CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra)
endif()

# Static-link the MinGW runtime (GCC's own DLLs, not the OS/CRT) so built
# executables don't depend on libstdc++-6.dll/libgcc_s_seh-1.dll being found
# on PATH at run time - on this toolchain, a second, older, mismatched copy
# of those DLLs earlier on PATH (e.g. from a separate Git-for-Windows MinGW
# install) makes a process fail to start with STATUS_ENTRYPOINT_NOT_FOUND if
# it needs a libstdc++ symbol the stale copy doesn't have. Harmless on any
# platform/toolchain that doesn't have this problem.
if(MINGW)
  add_link_options(-static-libgcc -static-libstdc++)
endif()

# ---------------------------------------------------------------------------
# core/ : pure library. Text -> tokens -> checked AST. No I/O beyond <string>,
# <vector>, <sstream>. No networking, no GUI. Dependencies point downward only.
# ---------------------------------------------------------------------------
add_library(cyberarena_core
  core/lang/lexer.cpp
  core/lang/ast.cpp
  core/lang/parser.cpp
  core/lang/checker.cpp
  core/lang/value.cpp
  core/lang/interpreter.cpp
  core/sim/world.cpp
  core/sim/resolver.cpp
  core/sim/symbols.cpp
  core/match/engine.cpp
  core/api.cpp
)
target_include_directories(cyberarena_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

# ---------------------------------------------------------------------------
# tools/ : may depend on core/.
# ---------------------------------------------------------------------------
add_executable(dump_ast tools/dump_ast.cpp)
target_link_libraries(dump_ast PRIVATE cyberarena_core)

add_executable(run_ast tools/run_ast.cpp)
target_link_libraries(run_ast PRIVATE cyberarena_core)

add_executable(sim_poke tools/sim_poke.cpp)
target_link_libraries(sim_poke PRIVATE cyberarena_core)

add_executable(arena_cli tools/arena_cli.cpp)
target_link_libraries(arena_cli PRIVATE cyberarena_core)

# ---------------------------------------------------------------------------
# tests/ : Catch2 via FetchContent.
# ---------------------------------------------------------------------------
include(FetchContent)
FetchContent_Declare(
  Catch2
  GIT_REPOSITORY https://github.com/catchorg/Catch2.git
  GIT_TAG        v3.5.4
)
FetchContent_MakeAvailable(Catch2)

add_executable(arena_tests
  tests/lang/lexer_tests.cpp
  tests/lang/parser_tests.cpp
  tests/lang/checker_tests.cpp
  tests/lang/value_tests.cpp
  tests/lang/coro_tests.cpp
  tests/lang/interpreter_tests.cpp
  tests/sim/world_tests.cpp
  tests/sim/resolver_tests.cpp
  tests/sim/detection_tests.cpp
  tests/sim/e2e_tests.cpp
  tests/sim/pivot_tests.cpp
  tests/lang/fiber_tests.cpp
  tests/match/engine_tests.cpp
)
target_link_libraries(arena_tests PRIVATE cyberarena_core Catch2::Catch2WithMain)
target_compile_definitions(arena_tests PRIVATE
  ARENA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data"
  ARENA_SAMPLES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/content/samples")

enable_testing()
list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
include(Catch)
catch_discover_tests(arena_tests DISCOVERY_MODE PRE_TEST)
