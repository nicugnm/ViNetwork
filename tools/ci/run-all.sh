#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Tier-0 gate (ADR-0001 rev 4 §6 table "T0", contracts rev 3 §6 M0). Runs, in order:
#   the toolchain pin (rustc = rust-toolchain.toml = workspace rust-version), CI script
#   hygiene (sh -n, Python compile, shellcheck when installed), lint self-tests (each lint
#   must fail on its seeded fixtures), SPDX headers, the D3DX9 include rule, cargo fmt
#   --check, clippy -D warnings, tests (all of them, no fail-fast; nextest when installed,
#   then the doctests as their own step), cargo-deny,
#   the architecture lint, the deployment validation (deploy/check.sh --strict with this
#   build's vn and vn-server), a release build and the release dynamic-dependency check.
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
# The deployment validation needs hadolint, docker (CLI + compose plugin), kustomize,
# kubeconform (sh tools/ci/install-tools.sh deploy-validators), shellcheck and systemd-analyze;
# without them it is skipped with a warning, and VN_CI_REQUIRE_DEPLOY=1 (CI) fails instead.
# The Node receipt verifier tests (sdk/receipt, shared P6 vectors) need Node >= 22.18; without
# it they are skipped with a warning, and VN_CI_REQUIRE_NODE=1 (CI) fails instead.
# VN_REQUIRE_TSC=1 (CI) makes the vn-cli round trip fail instead of skipping its TypeScript cases
# when vn-tsc is not built (node tools/vn-tsc/scripts/build.mjs). The binary-level exit suites are
# not part of this gate: tests/ci/exit-suites.sh, nightly in .github/workflows/nightly.yml.

# Functions below run through step(); shellcheck cannot see that.
# (SC2317 is the shellcheck < 0.10 code for the same check.)
# shellcheck disable=SC2329,SC2317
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
        -h | --help) sed -n '3,28p' "$0"; exit 0 ;;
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

# step NAME COMMAND [ARGS...]; returns the command's success so a later step can depend on it.
step() {
    name=$1
    shift
    group_start "$name"
    if "$@"; then
        passed="$passed $name"
        group_end
        return 0
    fi
    failed="$failed $name"
    group_end
    echo "<== FAILED: $name" >&2
    if in_actions; then echo "::error title=tier-0::step '$name' failed"; fi
    return 1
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

# The gate runs on exactly the pinned toolchain (ADR-0001 rev 4 §6: MSRV = the pin), and
# the pin, the workspace rust-version and the active rustc agree.
check_toolchain_pin() {
    "$PY" - "$root" <<'EOF'
import re, subprocess, sys, tomllib
from pathlib import Path

root = Path(sys.argv[1])
ok = True
pin = tomllib.loads((root / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
if not re.fullmatch(r"\d+\.\d+\.\d+", pin):
    print(f"rust-toolchain.toml: channel '{pin}' is not an exact stable version")
    ok = False
manifest = root / "Cargo.toml"
if manifest.is_file():
    ws = tomllib.loads(manifest.read_text(encoding="utf-8")).get("workspace", {})
    msrv = ws.get("package", {}).get("rust-version")
    if msrv != pin:
        print(f"Cargo.toml [workspace.package] rust-version = {msrv!r}, expected the pin {pin!r}")
        ok = False
out = subprocess.run(["rustc", "--version"], cwd=root, capture_output=True, text=True).stdout
active = (re.match(r"rustc (\S+)", out) or [None, None])[1]
if active != pin:
    print(f"active rustc is {active!r}, expected the pin {pin!r} (RUSTUP_TOOLCHAIN or an override set?)")
    ok = False
print(f"toolchain pin {pin}: {'ok' if ok else 'MISMATCH'}")
sys.exit(0 if ok else 1)
EOF
}

# The CI scripts themselves: POSIX sh syntax, LF line endings, Python syntax (without writing
# __pycache__), and shellcheck when it is installed (it is on GitHub's Ubuntu images [ASSUMED]).
check_ci_scripts() {
    rc=0
    cr=$(printf '\r')
    for f in "$here"/*.sh; do
        sh -n "$f" || { echo "sh -n failed: $f" >&2; rc=1; }
    done
    # A CRLF checkout (core.autocrlf on Windows) breaks sh and shebangs; .editorconfig says LF.
    for f in "$here"/*.sh "$here"/*.py "$here"/*.toml; do
        if grep -q "$cr" "$f"; then echo "CRLF line endings: $f" >&2; rc=1; fi
    done
    "$PY" - "$here" <<'EOF' || rc=1
import sys
from pathlib import Path

bad = 0
for p in sorted(Path(sys.argv[1]).glob("*.py")):
    try:
        compile(p.read_text(encoding="utf-8"), str(p), "exec")
    except SyntaxError as err:
        print(f"{p}: {err}")
        bad = 1
sys.exit(bad)
EOF
    if command -v shellcheck >/dev/null 2>&1; then
        shellcheck --shell=sh "$here"/*.sh || rc=1
    else
        echo "shellcheck not installed: syntax checks only"
    fi
    [ "$rc" -eq 0 ] && echo "ci scripts: ok"
    return "$rc"
}

# Every test runs even after a failure (--no-fail-fast): one failing test must not hide the others.
run_tests() {
    if cargo nextest --version >/dev/null 2>&1; then
        # shellcheck disable=SC2086  # $net is empty or one flag
        cargo nextest run --workspace --no-tests=pass --no-fail-fast $net
    else
        echo "cargo-nextest not installed; using cargo test (doctests included)"
        # shellcheck disable=SC2086
        cargo test --workspace --no-fail-fast $net
    fi
}

# nextest does not run doctests: their own step, run whatever the tests step did.
run_doctests() {
    # shellcheck disable=SC2086  # $net is empty or a list of flags
    cargo test --workspace --doc --no-fail-fast $net
}

# cargo-deny can log "[ERROR] failed to fetch crates" (e.g. a manifest cargo cannot build)
# and still exit 0 on the metadata it did get; the gate counts a logged error as a failure.
# Colour is off so the log level is matched reliably.
run_deny() {
    deny_log=$(mktemp) || return 1
    if [ "$offline" -eq 1 ]; then
        echo "offline: advisories SKIPPED (needs the RustSec database)"
        # shellcheck disable=SC2086  # $net is empty or a list of flags
        cargo deny --color never $net check licenses bans sources 2>"$deny_log"
    else
        # shellcheck disable=SC2086
        cargo deny --color never $net check 2>"$deny_log"
    fi
    deny_rc=$?
    cat "$deny_log" >&2
    if [ "$deny_rc" -eq 0 ] && grep -q '\[ERROR\]' "$deny_log"; then
        echo "cargo-deny exited 0 but logged an [ERROR]; counted as a failure" >&2
        deny_rc=1
    fi
    rm -f "$deny_log"
    return "$deny_rc"
}

# The deployment validators deploy/check.sh --strict runs (it fails on any missing one).
missing_deploy_validators() {
    missing=""
    for t in hadolint docker kustomize kubeconform shellcheck systemd-analyze; do
        command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
    done
    if command -v docker >/dev/null 2>&1 && ! docker compose version >/dev/null 2>&1; then
        missing="$missing docker-compose"
    fi
    [ -d /usr/lib/systemd/system ] || missing="$missing /usr/lib/systemd/system"
    printf '%s' "$missing"
}

# deploy/check.sh --strict over deploy/ and the overlays this build's vn renders (H5, contracts §4.1 deploy/).
deploy_check() {
    # shellcheck disable=SC2086  # $net is empty or a list of flags
    cargo build -p vn-cli -p vn-server $net || return 1
    bin=${CARGO_TARGET_DIR:-$root/target}/debug
    sh "$root/deploy/check.sh" --strict --vn "$bin/vn" --server "$bin/vn-server"
}

deploy_validators_required() {
    echo "deploy validators missing:$deploy_missing (install: sh tools/ci/install-tools.sh deploy-validators)" >&2
    return 1
}

# Node >= 22.18 (runs TypeScript sources directly: sdk/receipt's engines field).
node_for_receipt() {
    command -v node >/dev/null 2>&1 &&
        node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 18) ? 0 : 1)'
}

# The TypeScript owner-backend receipt verifier (@vinetwork/receipt) on the vectors the Rust reference generates
# (contracts §5.3 P6, ADR-0006 §10); `cargo test -p vn-receipt-vectors` keeps the vectors current.
receipt_ts() {
    (cd "$root/sdk/receipt" && node --test test/verify.test.ts)
}

node_required() {
    echo "Node >= 22.18 not found (have: $(node --version 2>/dev/null || echo none)); sdk/receipt tests need it" >&2
    return 1
}

step environment env_report
step toolchain-pin check_toolchain_pin
step ci-scripts check_ci_scripts
step lint-selftests sh "$here/selftest.sh"
step spdx "$PY" "$here/spdx-check.py"
step d3dx9-include "$PY" "$here/d3dx9-include.py"
if [ -f "$root/sdk/receipt/package.json" ]; then
    if node_for_receipt; then
        step receipt-ts receipt_ts
    elif [ "${VN_CI_REQUIRE_NODE:-0}" = 1 ]; then
        step receipt-ts node_required
    else
        skip receipt-ts "Node >= 22.18 not found ($(node --version 2>/dev/null || echo none))"
        echo "WARNING: the sdk/receipt verifier tests did NOT run (Node >= 22.18 needed)" >&2
        if in_actions; then echo "::warning title=tier-0::receipt-ts skipped (no Node >= 22.18)"; fi
    fi
fi

if [ -f "$root/Cargo.toml" ]; then
    step fmt cargo fmt --all -- --check
    # shellcheck disable=SC2086
    step clippy cargo clippy --workspace --all-targets $net -- -D warnings
    step tests run_tests
    if cargo nextest --version >/dev/null 2>&1; then
        step doctests run_doctests
    fi
    step cargo-deny run_deny
    if [ "$offline" -eq 1 ]; then
        step arch-lint "$PY" "$here/arch-lint.py" --offline
    else
        step arch-lint "$PY" "$here/arch-lint.py"
    fi
    deploy_missing=$(missing_deploy_validators)
    if [ -z "$deploy_missing" ]; then
        step deploy-validation deploy_check
    elif [ "${VN_CI_REQUIRE_DEPLOY:-0}" = 1 ]; then
        step deploy-validation deploy_validators_required
    else
        skip deploy-validation "validators not installed:$deploy_missing; sh tools/ci/install-tools.sh deploy-validators"
        echo "WARNING: deploy/check.sh --strict did NOT run (missing:$deploy_missing)" >&2
        if in_actions; then echo "::warning title=tier-0::deploy-validation skipped (missing:$deploy_missing)"; fi
    fi
    if [ "$quick" -eq 1 ]; then
        skip release-build "--quick"
        skip dyn-deps "--quick"
    else
        # dyn-deps only judges artefacts of THIS build: after a failed build, stale binaries
        # in the (possibly cached) target directory would pass it falsely.
        # shellcheck disable=SC2086
        if step release-build cargo build --release --workspace $net; then
            step dyn-deps "$PY" "$here/dyn-deps.py" --cargo-release --closure
        else
            skip dyn-deps "release build failed"
        fi
    fi
elif [ "${VN_CI_ALLOW_NO_WORKSPACE:-0}" = 1 ]; then
    for s in fmt clippy tests doctests cargo-deny arch-lint deploy-validation release-build dyn-deps; do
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
