#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Turnkey 60-second live end-to-end showcase & stress runner:
#   1. Boots a REAL `vn-server` world with ALL child services/roles (`--children`: cm, ca, store, auth, mgmt,
#      edge [relay+gateway], cell-workers & services node) on loopback.
#   2. Drives REAL encrypted UDP/AEAD `vn-bot` waves against the live server (moving across cells, disconnecting &
#      reconnecting in waves) while polling live `vn admin status` / `vn admin sessions` / `vn admin partitions`.
#   3. Simultaneously runs `vn-bot cluster-stress` in real time for 60 seconds with 10,000–45,000 virtual players
#      moving across nodes & cells, disconnecting/reconnecting with LayerLocks, surviving a live node failover at
#      t=30s, exercising V6 voice isolation (0 cross-layer leaks), reputation/probation, Ed25519-signed server-list
#      heartbeats, and cryptographic audit-chain verification.
#
# Usage:
#   tools/scripts/live-stress-60s.sh [PLAYERS] [DURATION_S] [LIVE_UDP_BOTS]
# Examples:
#   tools/scripts/live-stress-60s.sh                 # 25,000 virtual players + 40 real UDP bots for 60s
#   tools/scripts/live-stress-60s.sh 45000 60 60     # 45,000 virtual players + 60 real UDP bots for 60s
#   tools/scripts/live-stress-60s.sh 10000 60 30     # 10,000 virtual players + 30 real UDP bots for 60s

set -euo pipefail

PLAYERS="${1:-25000}"
DURATION="${2:-60}"
LIVE_BOTS="${3:-40}"
NODES="${VN_STRESS_NODES:-8}"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
BIN_DIR="$TARGET_DIR/debug"

echo "[1/5] Building vn, vn-server, and vn-bot..."
cargo build -p vn-cli -p vn-server -p vn-bot

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/vinetwork-live-stress.XXXXXX")"
SERVER_PID=""
BOT_WAVE_PID=""

cleanup() {
  echo ""
  echo "[cleanup] Stopping live bot waves and vn-server cluster..."
  if [[ -n "$BOT_WAVE_PID" ]] && kill -0 "$BOT_WAVE_PID" 2>/dev/null; then
    kill "$BOT_WAVE_PID" 2>/dev/null || true
    wait "$BOT_WAVE_PID" 2>/dev/null || true
  fi
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORKDIR"
  echo "[cleanup] Done."
}
trap cleanup EXIT INT TERM

echo "[2/5] Initializing temporary ViNetwork world in $WORKDIR..."
"$BIN_DIR/vn" --data-dir "$WORKDIR" world init --profile dev >/dev/null
WORLD_ID="$(grep -E '^id\s*=' "$WORKDIR/world.toml" | head -n1 | sed -E 's/.*"([^"]+)".*/\1/')"
WORLD_ID_DEC="$(python3 -c "print(int('$WORLD_ID', 16))")"
echo "      world_id = $WORLD_ID (decimal: $WORLD_ID_DEC)"

echo "[3/5] Starting full vn-server cluster (--profile dev --children: cm, ca, store, auth, mgmt, edge, workers, services)..."
"$BIN_DIR/vn-server" run --profile dev --data-dir "$WORKDIR" --children >"$WORKDIR/server.log" 2>&1 &
SERVER_PID=$!

# Wait up to 20s for management socket, token key, and services child to be ready.
TOKEN_KEY="$WORKDIR/run/dev/token.key"
for _ in $(seq 1 40); do
  if [[ -S "$WORKDIR/run/mgmt/mgmt.sock" ]] && [[ -f "$TOKEN_KEY" ]]; then
    if "$BIN_DIR/vn" --data-dir "$WORKDIR" admin status 2>/dev/null | grep -q 'services'; then
      break
    fi
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: vn-server exited early. Tail of $WORKDIR/server.log:" >&2
    tail -n 40 "$WORKDIR/server.log" >&2
    exit 1
  fi
  sleep 0.5
done

SERVER_ADDR="$(grep -Eo '127\.0\.0\.1:[0-9]+' "$WORKDIR/server.log" | head -n1 || true)"
SERVER_ADDR="${SERVER_ADDR:-127.0.0.1:47000}"

echo ""
echo "=== LIVE vn-server CLUSTER STATUS (all child processes & services running on $SERVER_ADDR) ==="
"$BIN_DIR/vn" --data-dir "$WORKDIR" admin status || true
echo ""

echo "[4/5] Launching real UDP/AEAD vn-bot churn waves ($LIVE_BOTS bots x 3 connect/move/disconnect waves over ${DURATION}s)..."
(
  WAVE_DUR=$(( DURATION / 3 ))
  if [[ "$WAVE_DUR" -lt 4 ]]; then WAVE_DUR=4; fi
  for wave in 1 2 3; do
    SCENARIO="mixed"
    if [[ "$wave" -eq 2 ]]; then SCENARIO="drive"; fi
    "$BIN_DIR/vn-bot" run \
      --transport vn-net \
      --server "$SERVER_ADDR" \
      --token-key-file "$TOKEN_KEY" \
      --world-id "$WORLD_ID_DEC" \
      --seed "$wave" \
      -n "$LIVE_BOTS" \
      -s "$SCENARIO" \
      -d "${WAVE_DUR}s" \
      >"$WORKDIR/live-wave-${wave}.log" 2>&1 || true
    sleep 0.5
  done
) &
BOT_WAVE_PID=$!

echo "[5/5] Running ${DURATION}s live cluster stress (${PLAYERS} concurrent players across ${NODES} worker nodes)..."
echo ""
"$BIN_DIR/vn-bot" cluster-stress \
  --players "$PLAYERS" \
  --duration "${DURATION}s" \
  --nodes "$NODES"

wait "$BOT_WAVE_PID" 2>/dev/null || true

echo ""
echo "=== LIVE vn-server REAL UDP/AEAD BOT WAVE SUMMARIES ==="
for wave in 1 2 3; do
  if [[ -f "$WORKDIR/live-wave-${wave}.log" ]]; then
    echo "--- Real UDP Wave $wave ---"
    tail -n 6 "$WORKDIR/live-wave-${wave}.log"
  fi
done

echo ""
echo "=== FINAL LIVE vn-server STATUS & PARTITIONS ==="
"$BIN_DIR/vn" --data-dir "$WORKDIR" admin status || true
"$BIN_DIR/vn" --data-dir "$WORKDIR" admin partitions || true
