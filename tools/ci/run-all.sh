#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Tier-0 gate (ADR-0001 rev 4 §6 table "T0", contracts rev 3 §6 M0). Runs, in order:
#   lint self-tests (each lint must fail on its seeded fixtures), SPDX headers, the D3DX9
#   include rule, cargo fmt --check, clippy -D warnings, tests (nextest when installed, plus
#   doctests), cargo-deny, the architecture lint, a release build and the release
#   dynamic-dependency check.
#
# Usage: sh tools/ci/run-all.sh [--quick] [--offline]
#   --quick    skip the release build and the dynamic-dependency check
#   --offline  no network: cargo --offline; cargo-deny checks licenses/bans/sources only
#              (advisories need the RustSec database and are skipped, loudly)
#
# Honours CARGO_TARGET_DIR and CARGO_BUILD_JOBS; never sets either. With CARGO_TARGET_DIR
# unset cargo uses ./target. Every step runs even after a failure; the exit status is 0 only
# if all steps passed. Set VN_CI_ALLOW_NO_WORKSPACE=1 to tolerate a missing root Cargo.toml
# (only while the workspace skeleton is being created).
# VN_CI_LOCKED=1 (set by .github/workflows/ci.yml) adds --locked to cargo so CI builds exactly
# the committed Cargo.lock (ADR-0001 rev 4 §5 reproducible builds). Local runs leave it unset.
set -u

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
cd "$root" || exit 2

PY=${PYTHON:-python3}
quick=0
offline=0
for arg in "$@"; do
    case $arg in
        --quick) quick=1 ;;
        --offline) offline=1 ;;
        -h | --help) sed -n '3,21p' "$0"; exit 0 ;;
        *) echo "run-all: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

# Extra cargo flags: empty, --offline, --locked, or both. Deliberately word-split below.
net=""
[ "$offline" -eq 1 ] && net="--offline"
[ "${VN_CI_LOCKED:-0}" = 1 ] && net="$net --locked"

passed=""
failed=""
skipped=""

in_actions() { [ "${GITHUB_ACTIONS:-}" = true ]; }
group_start() {
    if in_actions; then echo "::group::$1"; fi
    printf '\n==> %s\n' "$1"
}
group_end() {
    if in_actions; then echo "::endgroup::"; fi
}

# step NAME COMMAND [ARGS...]
step() {
    name=$1
    shift
    group_start "$name"
    if "$@"; then
        passed="$passed $name"
        group_end
    else
        failed="$failed $name"
        group_end
        echo "<== FAILED: $name" >&2
        if in_actions; then echo "::error title=tier-0::step '$name' failed"; fi
    fi
}

skip() {
    skipped="$skipped $1"
    printf '\n==> %s: SKIPPED (%s)\n' "$1" "$2"
}

env_report() {
    echo "repo:             $root"
    echo "CARGO_TARGET_DIR: ${CARGO_TARGET_DIR:-<unset: ./target>}"
    echo "CARGO_BUILD_JOBS: ${CARGO_BUILD_JOBS:-<unset>}"
    echo "cargo flags:      ${net:-<none>}"
    "$PY" --version
    "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' ||
        { echo "Python >= 3.11 is required" >&2; return 1; }
    rustc --version && cargo --version && cargo fmt --version && cargo clippy --version
    cargo deny --version 2>/dev/null || echo "cargo-deny: not installed"
    cargo nextest --version 2>/dev/null | head -n 1 || true
}

run_tests() {
    if cargo nextest --version >/dev/null 2>&1; then
        # shellcheck disable=SC2086  # $net is empty or one flag
        cargo nextest run --workspace --no-tests=pass $net || return 1
        # nextest does not run doctests.
        # shellcheck disable=SC2086
        cargo test --workspace --doc $net
    else
        echo "cargo-nextest not installed; using cargo test"
        # shellcheck disable=SC2086
        cargo test --workspace $net
    fi
}

run_deny() {
    # shellcheck disable=SC2086
    if [ "$offline" -eq 1 ]; then
        echo "offline: advisories SKIPPED (needs the RustSec database)"
        cargo deny $net check licenses bans sources
    else
        cargo deny $net check
    fi
}

step environment env_report
step lint-selftests sh "$here/selftest.sh"
step spdx "$PY" "$here/spdx-check.py"
step d3dx9-include "$PY" "$here/d3dx9-include.py"

if [ -f "$root/Cargo.toml" ]; then
    step fmt cargo fmt --all -- --check
    # shellcheck disable=SC2086
    step clippy cargo clippy --workspace --all-targets $net -- -D warnings
    step tests run_tests
    step cargo-deny run_deny
    if [ "$offline" -eq 1 ]; then
        step arch-lint "$PY" "$here/arch-lint.py" --offline
    else
        step arch-lint "$PY" "$here/arch-lint.py"
    fi
    if [ "$quick" -eq 1 ]; then
        skip release-build "--quick"
        skip dyn-deps "--quick"
    else
        # shellcheck disable=SC2086
        step release-build cargo build --release --workspace $net
        step dyn-deps "$PY" "$here/dyn-deps.py" --cargo-release --closure
    fi
elif [ "${VN_CI_ALLOW_NO_WORKSPACE:-0}" = 1 ]; then
    for s in fmt clippy tests cargo-deny arch-lint release-build dyn-deps; do
        skip "$s" "no root Cargo.toml; VN_CI_ALLOW_NO_WORKSPACE=1"
    done
else
    step workspace sh -c 'echo "no Cargo.toml at the repository root" >&2; exit 1'
fi

# TODO(M1): header diff gates for abi/vn_client_core.h (cbindgen) and, from M3,
#           abi/vn_plugin.h (vn-idl) (ADR-0001 rev 4 §3, §6 T0).
# TODO(M1): C++ build of client/host via CMake presets (g++-14 / clang, -std=c++23),
#           clang-format and clang-tidy (ADR-0001 rev 4 §6, contracts §4.3).
# TODO(M2): npm licence check for tools/vn-tsc; vcpkg licence check once a C++ dependency
#           exists (ADR-0001 rev 4 §11).

printf '\n==> summary\n'
if [ -n "$passed" ]; then echo "passed: $passed"; fi
if [ -n "$skipped" ]; then echo "skipped:$skipped"; fi
if [ -n "$failed" ]; then
    echo "FAILED: $failed" >&2
    exit 1
fi
echo "tier-0: all steps passed"
exit 0
