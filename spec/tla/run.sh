#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Model-checks spec/tla/Authority.tla with TLC, one configuration per run.
#
#   spec/tla/run.sh models/<name>.cfg [workers]     one model
#   spec/tla/run.sh all [workers]                   every model in models/, compared with its EXPECT line
#
# Needs a Java 11+ runtime and tla2tools.jar (TLA+ tools, MIT). Set TLA2TOOLS to the jar, or put it at
# ~/.cache/vinetwork/tools/tla/tla2tools.jar; set JAVA to pick a runtime. TLC's state files and logs go to
# $VN_TLC_DIR (default ~/.cache/vinetwork/target/tlc), never into the repository. VN_TLC_TIMEOUT (seconds,
# default 1800) bounds each run; a run that hits it reports "timeout".
#
# Each .cfg starts with a line "\* EXPECT: pass" or "\* EXPECT: <InvariantName>" (the counterexample the
# model documents). "all" exits non-zero when a verdict differs from its EXPECT line.
# Status (2026-11-30): the EXPECT lines of this revision were derived by hand-tracing the spec; the shell was
# unavailable in the authoring session, so TLC has not yet confirmed them. Run "all" before relying on them.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
jar="${TLA2TOOLS:-$HOME/.cache/vinetwork/tools/tla/tla2tools.jar}"
java="${JAVA:-java}"
out_dir="${VN_TLC_DIR:-$HOME/.cache/vinetwork/target/tlc}"
limit="${VN_TLC_TIMEOUT:-1800}"
workers="${2:-4}"

if [[ ! -f "$jar" ]]; then
    echo "tla2tools.jar not found at $jar (set TLA2TOOLS)" >&2
    exit 2
fi
mkdir -p "$out_dir"

run_one() {
    local cfg="$1" name log rc
    name="$(basename "$cfg" .cfg)"
    log="$out_dir/$name.log"
    rc=0
    (cd "$here" && timeout "$limit" "$java" -XX:+UseParallelGC -Xmx6g -cp "$jar" tlc2.TLC -noGenerateSpecTE \
        -workers "$workers" -metadir "$out_dir/$name.states" -config "$cfg" Authority.tla) >"$log" 2>&1 || rc=$?
    rm -rf "$out_dir/$name.states"
    local verdict
    if grep -q "Model checking completed. No error has been found." "$log"; then
        verdict="pass"
    elif grep -q "is violated" "$log"; then
        verdict="$(grep -m1 -o 'Invariant [A-Za-z]* is violated' "$log" | awk '{print $2}')"
    elif [[ "$rc" == 124 ]]; then
        verdict="timeout"
    else
        verdict="error"
    fi
    local states depth
    states="$(grep -E '^[0-9,]+ states generated' "$log" | tail -1 || true)"
    depth="$(grep -E 'depth of the complete state graph' "$log" | tail -1 | grep -oE '[0-9]+' || true)"
    echo "$name: $verdict | ${states:-no state count} | depth ${depth:-?} | log: $log"
    printf '%s' "$verdict" >"$out_dir/$name.verdict"
}

if [[ "${1:-}" == "all" ]]; then
    status=0
    for cfg in "$here"/models/*.cfg; do
        rel="models/$(basename "$cfg")"
        expect="$(sed -n 's/^\\\* EXPECT: *//p' "$cfg" | head -1)"
        run_one "$rel"
        got="$(cat "$out_dir/$(basename "$cfg" .cfg).verdict")"
        if [[ "$got" != "$expect" ]]; then
            echo "  MISMATCH: expected $expect" >&2
            status=1
        fi
    done
    exit "$status"
elif [[ -n "${1:-}" ]]; then
    run_one "$1"
else
    echo "usage: $0 models/<name>.cfg [workers] | all [workers]" >&2
    exit 2
fi
