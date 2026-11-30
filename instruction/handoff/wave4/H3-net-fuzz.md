# H3-net-fuzz — running report (security-engineer, wave 4b)

Status: IN PROGRESS (started 2026-12-01). This file is updated after every milestone.

## State found (from the wave-4 WIP, unverified)

- core/vn-net: new `src/wallclock.rs` (W3code-2), `SecurityAggregator` in `src/event.rs` (T4secu-8), candidate
  handling in `src/server.rs` / `src/path.rs` (T4secu-9), tests `wallclock.rs`, `secevents.rs`,
  `netcode_packets_vector.rs` + `vectors/netcode103_packets.txt`, `rebind.rs` extended. `udp.rs` edited at 23:24
  (doc comment only in the diff).
- fuzz: fz21_client_assets (untracked), fz02/fz03/fz27 edits, run-smoke.sh replay of reproducers, fz03 artifacts.
- client/core/vn-client-core/src/assets/mod.rs: private-origin rule edits (W3secu-2).
- tests/ci/exit-suites.sh: fuzz lines edited.

## Plan

1. Review each WIP change against its finding; fix what is wrong.
2. Build + test vn-net / vn-proto / vn-bus / vn-client-core in vn-build; clippy -D warnings; fmt.
3. fz27 root cause (server/vn-cell-manager cold_start: outside my paths -> NEEDS with exact fix) + regression.
4. Re-run netcode.c reference to regenerate vectors (scratch dir), diff byte for byte.
5. Run every fuzz target >= 120 s (nightly, own target dir), report execs / coverage / crashes.

## Milestone 1 (Linux, vn-build, target ~/.cache/vinetwork/target/H3-net-fuzz)

- Reviewed the WIP. Kept: wallclock.rs (current wall clock, purge floor), SecurityAggregator (T4secu-8), the
  candidate rules (T4secu-9), the HttpsFetch host gate (W3secu-2), fz21, fz02 reference op, fz03 newcomer oracle,
  run-smoke.sh replay.
- Changed: the netcode restart rule gets **no** skew allowance again (the WIP had added +2 s; that would let a token
  created up to 2 s before a gateway crash, and possibly used then, connect a second time after the restart, because
  the token history is lost). `DETECT_WINDOW_SECS` 300 -> 60. `private_origin_allowed` now requires the game server
  to be on the player's own network (`is_local_network`: loopback, RFC 1918, link-local, ULA, IPv4-mapped judged as
  IPv4). The WIP's "not public" test let `::ffff:<public v4>` (dual-stack socket view), NAT64 and CGNAT addresses
  of a public server unlock private origins. fz21 oracle extended (mapped forms generated explicitly).
- `cargo test -p vn-net -p vn-proto -p vn-bus`: 26 suites, 0 failed.
- `cargo test -p vn-client-core --features dev-server --lib assets`: 20 passed, 0 failed.
- clippy -D warnings (vn-net, vn-proto, vn-bus, vn-client-core --features dev-server, --all-targets): clean.
- netcode.c reference re-run today (scratch dir ~/.cache/vinetwork/H3-netcode-ref, outside the repo): commit
  1f29a32226fde0575397cb7e2da64c97592add27, netcode.c sha256 8f4c2d5e…148c and netcode.h 7291c9b0…6216 (both as
  recorded in the vector header), libsodium 1.0.18-1ubuntu0.24.04.1 static; the driver extracted from the test's
  module docs: 12 of 12 vector lines IDENTICAL to the committed file (sha256 2fa7fade…e21e both).

## Milestone 2

- Fails-before-fix evidence: HEAD exported with `git archive` to ~/.cache/vinetwork/H3-head (repo untouched), the
  T4secu-8/9 tests reduced to HEAD's API appended to its tests/rebind.rs: 3 of 3 FAIL on HEAD (T4secu-9: the victim
  does not connect within 1 s; T4secu-8: 1,000 RebindReject events for replays and the other session's
  HandshakeReject suppressed, `security_suppressed: 1000`; aggregation: 100 events instead of 1).
- Downstream consumers of `vn_net::Server` (default `WallClock::Detect`): `vn-gateway` 76 passed, `vn-auth --test
  gateway_accepts` 3, `vn-bot --test gateway_seam` 5, `vn-client-core --features dev-server` 91; 0 failed.
- FZ-27 owners' fix (H1a's crates, verified read-only): `vn-cell-manager --test cold_start` 12 passed (incl.
  `a_tick_and_cell_tie_is_decided_the_same_in_every_order`), `vn-repl` checkpoint 4 passed (incl.
  `a_tombstone_beside_an_offer_copy_of_the_same_entity_is_refused`).
- fuzz harness: `networld` now states `WallClock::Simulated` explicitly (deterministic token time).
- In progress: fuzz build of all 13 targets, reproducer replay, then >= 120 s per target.
