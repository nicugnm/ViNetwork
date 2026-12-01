#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Repeat-run stress of the deterministic cluster simulator tests (vn-cell-worker `sim_basic` and `sim_chaos`,
# feature `testkit`). Every run is classified: passed, failed (a test assertion, exit 101) or killed by a signal.
#
#   sh tests/ci/sim-stress.sh [runs]     runs per binary (default 20, or VN_SIM_STRESS_RUNS); the thread count
#                                        rotates 1, 2, 4, default so single-threaded runs are always included
#
# Why this exists (wave 5, instruction/handoff/wave5/Q1-simcrash.md): these binaries are long, single-threaded,
# allocation-heavy and deterministic, and their crates contain no `unsafe`. A run killed by SIGSEGV / SIGILL / SIGBUS
# / SIGABRT is therefore either a soundness bug in a dependency or a fault of the host it runs on. Triage, in order:
#   1. rerun the failing binary under valgrind memcheck: `ERROR SUMMARY: 0 errors` means no invalid memory access
#      happened in any code (ours, dependencies, assembly, glibc);
#   2. compare the crash rate with the host otherwise idle and with every core busy: a CPU out of voltage margin at
#      single-core boost clocks crashes far less often under all-core load; a software bug does not care;
#   3. read the cores (`/wsl-capture-crash` keeps them under %TEMP%\wsl-crashes on WSL): a register state that no
#      memory write can produce (wrong stack pointer after a correct epilogue, a jump into the middle of an
#      instruction) is a hardware fault.
# The load average is printed with every run for step 2.
#
# Honours CARGO_TARGET_DIR. Exit status 0 only if every run passed.

set -u
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
cd "$root" || exit 2

runs=${1:-${VN_SIM_STRESS_RUNS:-20}}
case $runs in
    '' | *[!0-9]*) echo "runs must be a number, got '$runs'" >&2; exit 2 ;;
esac

bins=$(cargo test -p vn-cell-worker --features testkit --test sim_basic --test sim_chaos --no-run \
    --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*"' | sed 's/^"executable":"//; s/"$//')
if [ -z "$bins" ]; then
    echo "building the simulator tests failed; run the cargo command without --message-format to see why" >&2
    exit 2
fi

load() {
    if [ -r /proc/loadavg ]; then cut -d' ' -f1 /proc/loadavg; else echo '?'; fi
}

passed=0
failed=0
signalled=0
log=$(mktemp)
trap 'rm -f "$log"' EXIT
crate=$root/server/vn-cell-worker
for bin in $bins; do
    name=$(basename "$bin" | sed 's/-[0-9a-f]*$//')
    i=1
    while [ "$i" -le "$runs" ]; do
        case $((i % 4)) in
            1) threads=1 ;;
            2) threads=2 ;;
            3) threads=4 ;;
            *) threads=default ;;
        esac
        before=$(load)
        start=$(date +%s)
        if [ "$threads" = default ]; then
            (cd "$crate" && exec "$bin") >"$log" 2>&1
        else
            (cd "$crate" && exec "$bin" --test-threads "$threads") >"$log" 2>&1
        fi
        rc=$?
        secs=$(($(date +%s) - start))
        if [ "$rc" -eq 0 ]; then
            result=passed
            passed=$((passed + 1))
        elif [ "$rc" -gt 128 ]; then
            result="KILLED by signal $((rc - 128))"
            signalled=$((signalled + 1))
        else
            result="FAILED (exit $rc)"
            failed=$((failed + 1))
        fi
        printf '%s run %d/%d threads %s load %s: %s (%ss)\n' "$name" "$i" "$runs" "$threads" "$before" "$result" "$secs"
        if [ "$rc" -ne 0 ]; then
            tail -n 15 "$log" | sed 's/^/    | /'
        fi
        i=$((i + 1))
    done
done

printf '\nsim stress: %d passed, %d failed, %d killed by a signal\n' "$passed" "$failed" "$signalled"
if [ "$signalled" -gt 0 ]; then
    echo "a signal in these safe-Rust tests: triage the host before the code (header of this script)" >&2
fi
[ "$failed" -eq 0 ] && [ "$signalled" -eq 0 ]
