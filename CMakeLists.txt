cmake_minimum_required(VERSION 3.20)
project(reCLIdra VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(RECLIDRA_BUILD_TESTS "Build reCLIdra unit tests" ON)

# ==============================================================================
# Third-Party Dependencies (Zydis + optional GoogleTest)
# ==============================================================================
include(FetchContent)

set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
set(ZYAN_FORCE_ASSERTS OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  zydis
  GIT_REPOSITORY https://github.com/zyantific/zydis.git
  GIT_TAG        v4.1.0
  GIT_SHALLOW    TRUE
)

if(RECLIDRA_BUILD_TESTS)
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.15.2
    GIT_SHALLOW    TRUE
  )
  FetchContent_MakeAvailable(zydis googletest)
else()
  FetchContent_MakeAvailable(zydis)
endif()

# ==============================================================================
# Shared Compiler Settings
# ==============================================================================
function(reclidra_configure_target target_name)
  target_include_directories(${target_name} PUBLIC ${PROJECT_SOURCE_DIR})
  if(WIN32)
    target_compile_definitions(${target_name} PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
  endif()
  if(MSVC)
    target_compile_options(${target_name} PRIVATE /utf-8 /W4 /permissive-)
  else()
    target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endfunction()

# ==============================================================================
# Packages (Strict Acyclic DAG)
# ==============================================================================
add_library(reclidra_base STATIC
  reclidra/base/glob.h
  reclidra/base/glob.cc
  reclidra/base/hex.h
  reclidra/base/hex.cc
  reclidra/base/json_reader.h
  reclidra/base/json_reader.cc
  reclidra/base/json_writer.h
  reclidra/base/json_writer.cc
  reclidra/base/mapped_file.h
  reclidra/base/mapped_file.cc
)
reclidra_configure_target(reclidra_base)

add_library(reclidra_pe STATIC
  reclidra/pe/exports.h
  reclidra/pe/exports.cc
  reclidra/pe/imports.h
  reclidra/pe/imports.cc
  reclidra/pe/pdata.h
  reclidra/pe/pdata.cc
  reclidra/pe/pe_image.h
  reclidra/pe/pe_image.cc
  reclidra/pe/relocs.h
  reclidra/pe/relocs.cc
)
reclidra_configure_target(reclidra_pe)
target_link_libraries(reclidra_pe PUBLIC reclidra_base)

add_library(reclidra_analysis STATIC
  reclidra/analysis/call_args.h
  reclidra/analysis/call_args.cc
  reclidra/analysis/call_graph.h
  reclidra/analysis/call_graph.cc
  reclidra/analysis/class_layout.h
  reclidra/analysis/class_layout.cc
  reclidra/analysis/disassembler.h
  reclidra/analysis/disassembler.cc
  reclidra/analysis/function_signature.h
  reclidra/analysis/function_signature.cc
  reclidra/analysis/index_diff.h
  reclidra/analysis/index_diff.cc
  reclidra/analysis/pattern_scanner.h
  reclidra/analysis/pattern_scanner.cc
  reclidra/analysis/rtti_analyzer.h
  reclidra/analysis/rtti_analyzer.cc
  reclidra/analysis/string_scanner.h
  reclidra/analysis/string_scanner.cc
  reclidra/analysis/xref_indexer.h
  reclidra/analysis/xref_indexer.cc
)
reclidra_configure_target(reclidra_analysis)
target_link_libraries(reclidra_analysis
  PUBLIC
    reclidra_base
    reclidra_pe
  PRIVATE
    Zydis
)

add_library(reclidra_cache STATIC
  reclidra/cache/index_model.h
  reclidra/cache/index_store.h
  reclidra/cache/index_store.cc
  reclidra/cache/symbol_store.h
  reclidra/cache/symbol_store.cc
)
reclidra_configure_target(reclidra_cache)
target_link_libraries(reclidra_cache
  PUBLIC
    reclidra_base
    reclidra_pe
    reclidra_analysis
)

add_library(reclidra_cli STATIC
  reclidra/cli/args.h
  reclidra/cli/args.cc
  reclidra/cli/commands.h
  reclidra/cli/commands.cc
  reclidra/cli/mcp_server.h
  reclidra/cli/mcp_server.cc
  reclidra/cli/shell.h
  reclidra/cli/shell.cc
)
reclidra_configure_target(reclidra_cli)
target_link_libraries(reclidra_cli
  PUBLIC
    reclidra_base
    reclidra_pe
    reclidra_analysis
    reclidra_cache
)

add_executable(reclidra
  reclidra/app/main.cc
)
reclidra_configure_target(reclidra)
target_link_libraries(reclidra PRIVATE reclidra_cli)
set_target_properties(reclidra PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${PROJECT_SOURCE_DIR}"
)

# ==============================================================================
# Unit Tests & Hygiene Checks
# ==============================================================================
include(CTest)
if(RECLIDRA_BUILD_TESTS AND BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(
      NAME check_google_cpp_visibility
      COMMAND ${Python3_EXECUTABLE}
              ${PROJECT_SOURCE_DIR}/tools/check_visibility.py
              ${PROJECT_SOURCE_DIR}/reclidra
              --project-prefix reclidra
    )
  endif()

  add_executable(reclidra_unit_tests
    reclidra/base/base_test.cc
    reclidra/analysis/analysis_test.cc
    reclidra/cache/index_store_test.cc
  )
  reclidra_configure_target(reclidra_unit_tests)
  target_link_libraries(reclidra_unit_tests
    PRIVATE
      reclidra_base
      reclidra_pe
      reclidra_analysis
      reclidra_cache
      reclidra_cli
      GTest::gtest_main
  )
  include(GoogleTest)
  gtest_discover_tests(reclidra_unit_tests)
endif()
