# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Template: a native ViNetwork plugin in C++23 (ADR-0001 rev 4 §2, ADR-0006 §5 M3; C++23 mode with C++20 idioms,
# Q-015). Builds with g++-14 or clang:
#   cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-14 && cmake --build build && ctest --test-dir build
# Targets: the plugin `libacme_garage.so`, the smoke test, and one fuzz harness per entry point (replay drivers over
# the corpus with g++; real libFuzzer targets with clang and -DVN_LIBFUZZER=ON).
cmake_minimum_required(VERSION 3.20)
project(acme_garage_plugin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# Export only vn_plugin_query_v1 (VN_PLUGIN_EXPORT); everything else stays local to the plugin.
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

# The SDK's ABI headers (vn_plugin.h, vn_plugin.hpp). Inside the ViNetwork repository they are in abi/.
set(VN_ABI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../abi" CACHE PATH "Directory holding vn_plugin.h and vn_plugin.hpp")
option(VN_LIBFUZZER "Build the fuzz harnesses as libFuzzer targets (clang only)" OFF)

# Generated bindings and fuzz harnesses, shipped in gen/ (vn-idl's plugin_templates_are_fresh test keeps them equal to
# wit/); regenerate after editing the WIT (README.md).
set(GEN "${CMAKE_CURRENT_SOURCE_DIR}/gen")
if(NOT EXISTS "${GEN}/cpp/acme_garage.hpp" OR NOT EXISTS "${GEN}/c/acme_garage.h")
    message(FATAL_ERROR "gen/ is missing the generated bindings: run `vn-idl plugin --deps <sdk>/api wit --out <tmp>` "
                        "and copy them as README.md describes")
endif()
set(WARN -Wall -Wextra -Wpedantic -Werror -Wconversion -Wno-sign-conversion)

add_library(acme_garage_obj OBJECT src/garage.cpp)
target_include_directories(acme_garage_obj PUBLIC "${VN_ABI_DIR}" "${GEN}/c" "${GEN}/cpp")
target_compile_options(acme_garage_obj PRIVATE ${WARN})

# The plugin the host loads. Link libstdc++ statically where you can (ADR-0001 §2: plugins link statically except
# libc and libstdc++, or list every dependency with its digest).
add_library(acme_garage SHARED $<TARGET_OBJECTS:acme_garage_obj>)
target_link_options(acme_garage PRIVATE -Wl,--no-undefined -Wl,-z,now -Wl,-z,relro
                    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/plugin.map")
set_property(TARGET acme_garage APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/plugin.map")

enable_testing()

add_executable(garage_smoke tests/smoke.cpp $<TARGET_OBJECTS:acme_garage_obj>)
target_include_directories(garage_smoke PRIVATE "${VN_ABI_DIR}" "${GEN}/c" "${GEN}/cpp")
target_compile_options(garage_smoke PRIVATE ${WARN})
add_test(NAME smoke COMMAND garage_smoke)

file(GLOB FUZZ_SOURCES "${GEN}/fuzz/acme-garage/cpp/*.cpp")
foreach(src IN LISTS FUZZ_SOURCES)
    get_filename_component(stem "${src}" NAME_WE)
    add_executable(fuzz_${stem} "${src}" $<TARGET_OBJECTS:acme_garage_obj>)
    target_include_directories(fuzz_${stem} PRIVATE "${VN_ABI_DIR}" "${GEN}/c" "${GEN}/cpp")
    if(VN_LIBFUZZER)
        target_compile_options(fuzz_${stem} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_${stem} PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
        target_compile_definitions(fuzz_${stem} PRIVATE VN_FUZZ_STANDALONE)
        file(GLOB corpus "${GEN}/fuzz/acme-garage/corpus/${stem}/*" "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${stem}/*")
        add_test(NAME fuzz_replay_${stem} COMMAND fuzz_${stem} ${corpus})
    endif()
endforeach()
