#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# M1 fuzz smoke (threat model §10): builds every M1-gated target with cargo-fuzz (nightly) and runs each for
# SECONDS (default 60) in parallel. Build output and corpora stay on the Linux disk:
#   CARGO_TARGET_DIR  (default $HOME/.cache/vinetwork/target/fuzz)
#   VN_FUZZ_CORPUS    (default $HOME/.cache/vinetwork/fuzz-corpus)
# Crash reproducers go to fuzz/artifacts/<target>/ (or VN_FUZZ_ARTIFACTS/<target>/). Exit status: number of
# targets that crashed. Usage: fuzz/run-smoke.sh [seconds] [target...]
set -u
here="$(cd "$(dirname "$0")" && pwd)"
secs="${1:-60}"
shift || true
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
  fz22_client_stream:client
  fz25_control_pipe:server
  fz26_mgmt:mgmt
  fz27_checkpoint:store
)
sel=("$@")
pick=()
for tf in "${all[@]}"; do
  t="${tf%%:*}"
  if [ "${#sel[@]}" -eq 0 ] || printf '%s\n' "${sel[@]}" | grep -qx "$t"; then pick+=("$tf"); fi
done

cd "$here" || exit 100
for tf in "${pick[@]}"; do
  t="${tf%%:*}"; f="${tf##*:}"
  echo "build $t (feature $f)"
  cargo +nightly fuzz build "$t" --features "$f" >"$logs/$t.build.log" 2>&1 || { echo "BUILD FAILED: $t (see $logs/$t.build.log)"; exit 101; }
done

bin="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
pids=()
for tf in "${pick[@]}"; do
  t="${tf%%:*}"
  mkdir -p "$corpus_root/$t" "$artifacts_root/$t"
  "$bin/$t" "$corpus_root/$t" -max_total_time="$secs" -print_final_stats=1 \
    -artifact_prefix="$artifacts_root/$t/" >"$logs/$t.run.log" 2>&1 &
  pids+=("$!:$t")
done
crashed=0
for pt in "${pids[@]}"; do
  pid="${pt%%:*}"; t="${pt##*:}"
  if wait "$pid"; then status=ok; else status=CRASH; crashed=$((crashed + 1)); fi
  runs=$(grep -m1 '^stat::number_of_executed_units' "$logs/$t.run.log" | awk '{print $2}')
  cov=$(grep -E '^#[0-9]+.*DONE' "$logs/$t.run.log" | tail -1 | sed -E 's/.*cov: ([0-9]+).*/\1/')
  printf '%-24s %-6s runs=%-10s cov=%s\n' "$t" "$status" "${runs:-?}" "${cov:-?}"
done
exit "$crashed"
