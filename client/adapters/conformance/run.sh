#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Client ABI gate (ADR-0001 rev 4 sec. 6 tier T1 "host + stub + mock adapter + ABI layout tests under ASan/UBSan";
# ADR-0005 sec. 12): builds vn-adapter-mock and vn-client-core with cargo, the C/C++ client targets with CMake
# (C11, C++23), checks that abi/vn_client_core.h is up to date, then runs via ctest: the ABI layout tests, the adapter
# conformance suite against the stub and the mock, and the C++ host smoke (staticlib + injected panic) on both.
#
# Usage: sh client/adapters/conformance/run.sh [--sanitize]
#   --sanitize   build the C/C++ side with -fsanitize=address,undefined (Linux)
# Environment: CARGO_TARGET_DIR (default <repo>/target), CARGO_BUILD_JOBS (default 4), CC/CXX (default gcc-14/g++-14
# when installed), VN_CMAKE_BUILD_DIR (default $CARGO_TARGET_DIR/cmake-client[-asan]), VN_SKIP_CARGO=1 to reuse
# already-built Rust artefacts.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
sanitize=OFF
suffix=""
for arg in "$@"; do
    case $arg in
        --sanitize) sanitize=ON; suffix="-asan" ;;
        -h | --help) sed -n '3,15p' "$0"; exit 0 ;;
        *) echo "run.sh: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

target=${CARGO_TARGET_DIR:-$root/target}
jobs=${CARGO_BUILD_JOBS:-4}
build=${VN_CMAKE_BUILD_DIR:-$target/cmake-client$suffix}
cc=${CC:-$(command -v gcc-14 || command -v cc)}
cxx=${CXX:-$(command -v g++-14 || command -v c++)}

if [ "${VN_SKIP_CARGO:-0}" != 1 ]; then
    (cd "$root" && cargo build -p vn-adapter-mock -p vn-client-core)
fi
sh "$root/abi/gen-headers.sh" --check
cmake -S "$root/client" -B "$build" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER="$cc" -DCMAKE_CXX_COMPILER="$cxx" \
    -DVN_SANITIZE="$sanitize" -DVN_CARGO_TARGET_DIR="$target/debug"
cmake --build "$build" -j "$jobs"
ctest --test-dir "$build" --output-on-failure
