#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Optional local pre-commit hook: the fast subset of the tier-0 gate (tools/ci/run-all.sh),
# a few seconds instead of minutes. Checks: SPDX headers, the D3DX9 include rule (user
# rule, ADR-0001 rev 4 §10) and `cargo fmt --check`. Clippy, tests, cargo-deny and the
# architecture lint stay in run-all.sh and CI.
#
# Opt in (nothing installs it for you):
#     ln -s ../../tools/ci/pre-commit.sh .git/hooks/pre-commit
# Skip once with `git commit --no-verify`. Honours CARGO_TARGET_DIR (fmt builds nothing).
set -u

# Run as .git/hooks/pre-commit or as tools/ci/pre-commit.sh: both sit two levels below the
# repository root; git itself also runs hooks from the top level.
root=$(git rev-parse --show-toplevel 2>/dev/null) ||
    root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
ci="$root/tools/ci"
PY=${PYTHON:-python3}
rc=0

"$PY" "$ci/spdx-check.py" --root "$root" || rc=1
"$PY" "$ci/d3dx9-include.py" --root "$root" || rc=1
if [ -f "$root/Cargo.toml" ]; then
    (cd "$root" && cargo fmt --all -- --check >/dev/null 2>&1) || {
        echo "pre-commit: cargo fmt --check failed; run 'cargo fmt --all' (or -p <crate>)" >&2
        rc=1
    }
fi

if [ "$rc" -ne 0 ]; then
    echo "pre-commit: FAILED (git commit --no-verify skips this hook)" >&2
fi
exit "$rc"
