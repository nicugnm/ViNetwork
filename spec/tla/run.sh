#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Model-checks spec/tla/Authority.tla (and the sanity mutants in AuthorityMutants.tla) with TLC.
#
#   spec/tla/run.sh models/<name>.cfg [workers]     one model (or an absolute .cfg path); prints the verdict and the log
#   spec/tla/run.sh all [workers]                   every model in models/, each compared with its EXPECT line
#   spec/tla/run.sh table [workers]                 like "all", but prints a Markdown result table
#
# Needs Java 11+ and tla2tools.jar (TLA+ tools, MIT). The jar is looked up in $TLA2TOOLS, ~/tools/tla2tools.jar,
# then ~/.cache/vinetwork/tools/tla/tla2tools.jar. JAVA picks the runtime, VN_TLC_HEAP the heap (default 6g).
# TLC's state files and logs go to $VN_TLC_DIR (default ~/.cache/vinetwork/target/tlc), never into the repository.
# VN_TLC_TIMEOUT (seconds, default 3600) bounds each run; a run that hits it reports "timeout".
# VN_TLC_QUEUE=mem keeps TLC's BFS queue in the heap (tlc2.tool.queue.MemStateQueue, FIFO) instead of disk files and
# turns TLC's periodic checkpoint off: disk use is then only the fingerprint trace (~tens of bytes per state), and a
# run that outgrows the heap fails ("error") instead of filling the disk. Do not use StateDeque: it is LIFO, so
# traces are not shortest and ProbeDepth bounds (TLCGet("level")) no longer mean "behaviours of <= n states".
#
# Each .cfg starts with "\* EXPECT: pass" or "\* EXPECT: <InvariantName>" (the invariant its counterexample
# violates). A line "\* MODULE: <Name>" selects the root module (default Authority). "all" and "table" exit
# non-zero when any verdict differs from its EXPECT line.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
jar="${TLA2TOOLS:-}"
if [[ -z "$jar" ]]; then
    for j in "$HOME/tools/tla2tools.jar" "$HOME/.cache/vinetwork/tools/tla/tla2tools.jar"; do
        if [[ -f "$j" ]]; then jar="$j"; break; fi
    done
fi
java="${JAVA:-java}"
heap="${VN_TLC_HEAP:-6g}"
out_dir="${VN_TLC_DIR:-$HOME/.cache/vinetwork/target/tlc}"
limit="${VN_TLC_TIMEOUT:-3600}"
workers="${2:-4}"
queue_opts=()
tlc_opts=()
if [[ "${VN_TLC_QUEUE:-disk}" == mem ]]; then
    queue_opts=(-Dtlc2.tool.queue.IStateQueue=MemStateQueue)
    tlc_opts=(-checkpoint 0)
fi

if [[ -z "$jar" || ! -f "$jar" ]]; then
    echo "tla2tools.jar not found (set TLA2TOOLS)" >&2
    exit 2
fi
mkdir -p "$out_dir"

# cfg_field <cfg> <FIELD>: value of the "\* FIELD: value" header line, if any.
cfg_field() {
    awk -v f="$2" 'index($0, "\\* " f ": ") == 1 { v = substr($0, length(f) + 6); sub(/[ \t\r]+$/, "", v); print v; exit }' "$1"
}

# run_one <cfg relative to spec/tla, or absolute>: sets verdict, states, distinct, depth, trace, secs; writes the log.
run_one() {
    local cfg="$1" name log rc module t0 t1
    name="$(basename "$cfg" .cfg)"
    log="$out_dir/$name.log"
    local path="$cfg"
    [[ "$cfg" = /* ]] || path="$here/$cfg"
    module="$(cfg_field "$path" MODULE)"
    module="${module:-Authority}"
    rc=0
    t0=$(date +%s)
    (cd "$here" && timeout "$limit" "$java" -XX:+UseParallelGC "-Xmx$heap" "${queue_opts[@]}" -cp "$jar" tlc2.TLC \
        -noGenerateSpecTE "${tlc_opts[@]}" -workers "$workers" -metadir "$out_dir/$name.states" -config "$cfg" \
        "$module.tla") >"$log" 2>&1 || rc=$?
    t1=$(date +%s)
    rm -rf "$out_dir/$name.states"
    secs=$((t1 - t0))
    if grep -q "Model checking completed. No error has been found." "$log"; then
        verdict="pass"
    elif grep -q "is violated" "$log"; then
        verdict="$(grep -m1 -oE 'Invariant [A-Za-z]+ is violated' "$log" | awk '{print $2}')"
    elif [[ "$rc" == 124 ]]; then
        verdict="timeout"
    else
        verdict="error"
    fi
    local line
    line="$(grep -E '^[0-9,]+ states generated' "$log" | tail -1 || true)"
    states="$(sed -E 's/^([0-9,]+) states generated.*/\1/' <<<"$line")"
    distinct="$(sed -nE 's/.* ([0-9,]+) distinct states found.*/\1/p' <<<"$line")"
    depth="$(grep -E 'depth of the complete state graph' "$log" | tail -1 | grep -oE '[0-9]+' || true)"
    trace="-"
    if [[ "$verdict" != pass && "$verdict" != error && "$verdict" != timeout ]]; then
        trace="$(grep -cE '^State [0-9]+: ' "$log" || true)"
    fi
}

run_list() {
    local mode="$1" status=0 cfg rel expect ok
    if [[ "$mode" == table ]]; then
        echo "| model | expect | result | states generated | distinct | depth | trace | time (s) |"
        echo "|---|---|---|---|---|---|---|---|"
    fi
    for cfg in "$here"/models/*.cfg; do
        rel="models/$(basename "$cfg")"
        expect="$(cfg_field "$cfg" EXPECT)"
        run_one "$rel"
        ok="ok"
        if [[ "$verdict" != "$expect" ]]; then ok="MISMATCH"; status=1; fi
        if [[ "$mode" == table ]]; then
            echo "| $(basename "$cfg" .cfg) | $expect | $verdict ($ok) | ${states:-?} | ${distinct:-?} | ${depth:-?} | $trace | $secs |"
        else
            echo "$(basename "$cfg" .cfg): $verdict [expect $expect: $ok] | states ${states:-?} | distinct ${distinct:-?} | depth ${depth:-?} | trace $trace | ${secs}s"
        fi
    done
    return "$status"
}

case "${1:-}" in
    all)   run_list all ;;
    table) run_list table ;;
    "")    echo "usage: $0 models/<name>.cfg [workers] | all [workers] | table [workers]" >&2; exit 2 ;;
    *)     run_one "$1"
           echo "$(basename "$1" .cfg): $verdict | states ${states:-?} | distinct ${distinct:-?} | depth ${depth:-?} | trace $trace | ${secs}s | log $out_dir/$(basename "$1" .cfg).log" ;;
esac
