#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# M1 fuzz smoke (threat model §10): builds every M1-gated target with cargo-fuzz (nightly), replays every committed
# reproducer (fuzz/artifacts/<target>/*.bin) and then runs each target for SECONDS (default 60) in parallel. Build
# output and corpora stay on the Linux disk:
#   CARGO_TARGET_DIR  (default $HOME/.cache/vinetwork/target/fuzz)
#   VN_FUZZ_CORPUS    (default $HOME/.cache/vinetwork/fuzz-corpus)
#   VN_FUZZ_JOBS      targets fuzzed at once (default: all)
# Fresh crash reproducers go to fuzz/artifacts/<target>/ (or VN_FUZZ_ARTIFACTS/<target>/).
#
# Reproducer replay (W3secu-7): a committed reproducer must pass, unless it is listed in KNOWN_OPEN below (an open
# finding in another owner's crate). A listed reproducer must still crash: once its finding is fixed the replay
# fails until the entry is removed, so the reproducer becomes a regression test and nobody reads "ok" as "fixed".
#
# Usage: fuzz/run-smoke.sh [seconds] [target...]     seconds = 0: build and replay only.
# Exit status: number of targets with a fresh crash or a failed replay (100: usage, 101: build failure).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
secs="${1:-60}"
shift || true
case "$secs" in '' | *[!0-9]*) echo "usage: $0 [seconds] [target...]" >&2; exit 100 ;; esac
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/vinetwork/target/fuzz}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
corpus_root="${VN_FUZZ_CORPUS:-$HOME/.cache/vinetwork/fuzz-corpus}"
artifacts_root="${VN_FUZZ_ARTIFACTS:-$here/artifacts}"
logs="${VN_FUZZ_LOGS:-$CARGO_TARGET_DIR/fuzz-logs}"
mkdir -p "$logs"

# target:feature (one feature per crate group, fuzz/Cargo.toml)
all=(
  fz01_vnp_payload:proto
  fz02_netcode_handshake:net
  fz03_rebind_path:net
  fz04_relay_admission:relay
  fz06_bus_frames:bus
  fz07_authority:repl
  fz12_cm_commands:cm
  fz13_crash_ring:server
  fz21_client_assets:assets
  fz22_client_stream:client
  fz24_backup_archive:archive
  fz25_control_pipe:server
  fz26_mgmt:mgmt
  fz27_checkpoint:store
)

# Reproducers of open findings in other owners' crates (each has a .txt next to it naming the owner and the fix).
# fz22_client_stream/value-depth-above-MAX_DEPTH.bin left the list when vn-runtime-core's wire.rs began counting
# containers (container_fits), and fz27_checkpoint/cold-start-order-dependent.bin when cold_start got its total
# tie-break (wave 4): both are regression inputs now.
KNOWN_OPEN=(
)

is_known_open() {
  local k
  for k in "${KNOWN_OPEN[@]}"; do [ "$k" = "$1" ] && return 0; done
  return 1
}

sel=("$@")
pick=()
for tf in "${all[@]}"; do
  t="${tf%%:*}"
  if [ "${#sel[@]}" -eq 0 ] || printf '%s\n' "${sel[@]}" | grep -qx "$t"; then pick+=("$tf"); fi
done
if [ "${#pick[@]}" -eq 0 ]; then echo "no such target: ${sel[*]}" >&2; exit 100; fi

cd "$here" || exit 100
for tf in "${pick[@]}"; do
  t="${tf%%:*}"; f="${tf##*:}"
  echo "build $t (feature $f)"
  cargo +nightly fuzz build "$t" --features "$f" >"$logs/$t.build.log" 2>&1 || { echo "BUILD FAILED: $t (see $logs/$t.build.log)"; exit 101; }
done

bin="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
failed_targets=()
note_failed() {
  case " ${failed_targets[*]} " in *" $1 "*) ;; *) failed_targets+=("$1") ;; esac
}

echo "replay committed reproducers"
for tf in "${pick[@]}"; do
  t="${tf%%:*}"
  for r in "$here/artifacts/$t"/*.bin; do
    [ -e "$r" ] || continue
    rel="$t/$(basename "$r")"
    if "$bin/$t" "$r" >"$logs/$t.replay.$(basename "$r").log" 2>&1; then
      if is_known_open "$rel"; then
        printf '  %-58s FIXED? it passes now: remove it from KNOWN_OPEN\n' "$rel"
        note_failed "$t"
      else
        printf '  %-58s ok\n' "$rel"
      fi
    elif is_known_open "$rel"; then
      printf '  %-58s known open (still crashes)\n' "$rel"
    else
      printf '  %-58s REGRESSION (see %s)\n' "$rel" "$logs/$t.replay.$(basename "$r").log"
      note_failed "$t"
    fi
  done
done

if [ "$secs" -gt 0 ]; then
  jobs_max="${VN_FUZZ_JOBS:-${#pick[@]}}"
  pids=()
  for tf in "${pick[@]}"; do
    t="${tf%%:*}"
    while [ "$(jobs -rp | wc -l)" -ge "$jobs_max" ]; do sleep 1; done
    mkdir -p "$corpus_root/$t" "$artifacts_root/$t"
    # Committed seeds (fuzz/seeds/<target>/, e.g. a valid signed backup archive) join the corpus; never artifacts/:
    # a known-open reproducer would crash the run at load (the replay covers them).
    if [ -d "$here/seeds/$t" ]; then cp -n "$here/seeds/$t"/* "$corpus_root/$t"/ 2>/dev/null || true; fi
    "$bin/$t" "$corpus_root/$t" -max_total_time="$secs" -print_final_stats=1 \
      -artifact_prefix="$artifacts_root/$t/" >"$logs/$t.run.log" 2>&1 &
    pids+=("$!:$t")
  done
  for pt in "${pids[@]}"; do
    pid="${pt%%:*}"; t="${pt##*:}"
    if wait "$pid"; then status=ok; else status=CRASH; note_failed "$t"; fi
    runs=$(grep -m1 '^stat::number_of_executed_units' "$logs/$t.run.log" | awk '{print $2}')
    cov=$(grep -E '^#[0-9]+.*DONE' "$logs/$t.run.log" | tail -1 | sed -E 's/.*cov: ([0-9]+).*/\1/')
    printf '%-24s %-6s runs=%-10s cov=%s\n' "$t" "$status" "${runs:-?}" "${cov:-?}"
  done
fi
if [ "${#failed_targets[@]}" -gt 0 ]; then echo "FAILED: ${failed_targets[*]}"; fi
exit "${#failed_targets[@]}"
