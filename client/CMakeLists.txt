# SPDX-License-Identifier: MIT OR Apache-2.0
#
# C/C++ build of the client side (contracts rev 3 sec. 4.1; ADR-0001 rev 4 sec. 6): the ABI header tests, the C++23
# stub adapter, the adapter conformance suite and the C++ FFI smoke host. Rust parts (vn-client-core staticlib,
# vn-adapter-mock cdylib) are built by cargo; pass their paths in:
#
#   cargo build -p vn-adapter-mock -p vn-client-core
#   cmake -S client -B <build dir outside the repo> -DVN_CARGO_TARGET_DIR=$CARGO_TARGET_DIR/debug [-DVN_SANITIZE=ON]
#   cmake --build <build dir> && ctest --test-dir <build dir> --output-on-failure
#
# Or run client/adapters/conformance/run.sh, which does all of the above.
cmake_minimum_required(VERSION 3.28)
project(vn_client_cpp LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(VN_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer (Linux/clang/gcc)" OFF)
option(VN_WERROR "Treat warnings as errors" ON)
set(VN_CARGO_TARGET_DIR "" CACHE PATH "cargo output directory holding libvn_adapter_mock and libvn_client_core")

set(VN_ABI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../abi")
add_library(vn_abi INTERFACE)
target_include_directories(vn_abi INTERFACE "${VN_ABI_DIR}")

# Warnings and the contracts sec. 4.3 dialect for every C/C++ target here.
function(vn_target_defaults target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8 $<$<BOOL:${VN_WERROR}>:/WX>)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow $<$<BOOL:${VN_WERROR}>:-Werror>)
        target_compile_options(${target} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti>)
    endif()
    if(VN_SANITIZE AND NOT MSVC)
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all
                                                 -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

enable_testing()
add_subdirectory("${VN_ABI_DIR}/tests" "${CMAKE_CURRENT_BINARY_DIR}/abi-tests")
add_subdirectory(adapters/vn-adapter-stub)
add_subdirectory(adapters/conformance)
add_subdirectory(host)
