# H3-net-fuzz — final report (security-engineer, wave 4b, 2026-12-01)

Status: DONE, apart from the NEEDS below. All results are from the `vn-build` distro.
My files as of the orchestrator's WIP commit 7d57d97 are in that commit. Later changes are uncommitted: the fuzz
infra, fz24, the fz12 reproducers and notes, and the exit-suites fuzz step.

## Result

- **W3code-2 FIXED in vn-net.** Connect-token times are now checked against the current wall clock
  (`core/vn-net/src/wallclock.rs`). The 2 s skew applies only to the expiry ceiling; the "expired" check and the
  restart rule get none. A purge floor stops a backward wall step from reviving a token whose history entry was
  purged. Refusals are logged at most every 10 s with the clock readings. Wall steps are counted
  (`ServerStats::wall_clock_steps`).
- **T4secu-8 FIXED.** Security events are aggregated per (kind, session) per 10 s and carry `count` and
  `window_ms`. Pre-auth events have their own budget (50/s), separate from the session budget (200/s, threat
  model §9). A replayed REBIND sequence raises no event; it is only counted (`rebind_replayed`).
- **T4secu-9 FIXED.** A REBIND candidate address no longer shadows new handshakes. A ConnectionResponse from an
  address with a pending handshake goes to that handshake. A completed handshake removes another session's
  candidate at that address (`candidates_displaced`).
- **Private asset origins (W3secu-2): PARTIAL.** Within `src/assets*` the client no longer takes the server's word:
  - `HttpsFetch` with the web PKI roots never dials a non-public origin, whatever `Welcome` says.
  - `private_origin_allowed` / `is_local_network` give the client-side rule. A dev world gets a private origin
    only with an explicit host flag, or when the game server itself is on loopback, RFC 1918, link-local or ULA.
    IPv4-mapped addresses are judged as IPv4. Public, NAT64, CGNAT and documentation addresses never qualify.
  - Wiring that rule into `script/mod.rs:746` is outside my paths (NEEDS).
- **FZ-27 VERIFIED FIXED** by its owners (H1a). The reproducer replays ok. Two 180 s runs of fz27 were clean, one
  of them against the tree after H1a finished.
- **FZ-2 netcode.c differential: DONE and re-proven today.** The reference `netcode.c` regenerated all 12 committed
  vector lines byte for byte. `fz02` has the reference-packet op.
- **NEW finding H3secu-1 [MINOR, E3], found by fz12 and NOT FIXED (H1a's crate).** The cell manager's snapshot
  decoder accepts states its commands never produce: duplicate id-block grants, held Cells of unknown or
  deny-listed nodes. I wrote and verified the exact fix on a scratch copy (see NEEDS).
- **FZ-24 (coordinator request): DONE.** New target `fz24_backup_archive` for the `vnbak/1` reader, with 7
  committed seeds.

### Per finding

| id | status | regression tests |
|---|---|---|
| W3code-2 | fixed in vn-net; the edge-side items are NEEDS | `tests/wallclock.rs`: `fresh_tokens_are_admitted_after_forward_wall_steps` (3 × +3 s steps), `an_anchored_clock_refuses_the_same_token_this_is_the_w3code_2_failure` (the pre-fix clock, kept as `WallClock::Simulated`), `skew_tolerance_is_explicit_in_both_directions`, `a_backward_wall_step_never_revives_a_purged_token`, `detect_uses_the_system_clock_for_a_real_start_and_simulation_for_an_anchor`; unit `wallclock::tests::*` (4) |
| T4secu-8 | fixed | `rebind.rs::replayed_rebind_flood_raises_no_events_and_never_hides_other_sessions_events`, `rebind.rs::spoofed_rebind_reflection_is_bounded_by_3x_and_never_promotes` (updated), `secevents.rs::handshake_rejects_are_aggregated_per_session_per_10_s`, `event::tests::*` (3) |
| T4secu-9 | fixed | `rebind.rs::a_rebind_candidate_never_shadows_a_new_handshake_from_its_address`; fz03 `SpoofAt`/`Newcomer` ops + `fuzz/artifacts/fz03_rebind_path/rebind-candidate-shadows-handshake.bin` |
| W3secu-2 | partial (assets side done; script host = NEEDS) | `assets::tests::a_dev_claim_never_makes_a_web_pki_client_dial_a_private_origin`, `private_origin_rule_never_takes_the_servers_word_alone`, `pinned_roots_keep_dev_worlds_on_private_origins_working`; fz21 mode 4 |
| FZ-27 / fz27 crash | fixed at root by H1a (vn-cell-manager `decide` total order, vn-repl `validate_batch`) and verified here | `fuzz/artifacts/fz27_checkpoint/cold-start-order-dependent.bin` (a regression input, not KNOWN_OPEN); crate tests `a_tick_and_cell_tie_is_decided_the_same_in_every_order`, `a_tombstone_beside_an_offer_copy_of_the_same_entity_is_refused` |
| W3secu-7 | done | run-smoke.sh replays every reproducer (KNOWN_OPEN must still crash); fz22 replay now shown "ok" on Linux; fuzz/Cargo.lock refreshed |
| FZ-2 (netcode.c) | done | `netcode_packets_vector.rs`: `challenge_token_matches_reference`, `connection_request_matches_reference`, `encrypted_packets_match_reference_byte_for_byte`, `reference_packets_open_and_every_bit_flip_is_refused`; fz02 `Op::Reference` |
| H3secu-1 (new) | open in vn-cell-manager | `fuzz/artifacts/fz12_cm_commands/restore-{duplicate-id-grants,held-by-unknown-node,granted-to-denied-node}.bin` (KNOWN_OPEN) |

**Fails before the fix:** I exported HEAD 8d4af0a with `git archive` to a scratch dir and ran the T4secu-8/9
tests, cut down to HEAD's API, against it. All 3 FAIL on HEAD:
- T4secu-9: the victim does not connect within 1 s.
- T4secu-8 (REBIND flood): 1,000 RebindReject events, the other session's HandshakeReject suppressed,
  `security_suppressed: 1000`.
- T4secu-8 (aggregation): 100 events instead of 1.

W3code-2's pre-fix behaviour is shown in-tree by the `..._this_is_the_w3code_2_failure` test.

### New finding H3secu-1 [MINOR] server/vn-cell-manager/src/state.rs:1603 (`ConsensusState::decode_state`)

- **Attack (E3):** write access to the cell manager's snapshot, a Raft peer's InstallSnapshot, or a restored image.
  Plant a state that grants id block 0 several times and has no high water. `restore_state` accepts it.
- **Effect:** the next `GrantIdBlock` computes `next = 0` and hands block 0 to a second node, so two nodes
  allocate the same EntityIds. The same decoder also accepts held Cells of unknown nodes and Granted Cells of
  deny-listed nodes. By the same pattern (not reached by the oracle), it accepts node ids above `last_node`, so
  the next `EnrollNode` reuses an id and overwrites that node's roles.
- **Cause:** snapshots bypass `apply_command`'s checks. The code is the same at HEAD; earlier runs had not reached
  it.
- **Fix:** a block of invariant checks in `decode_state`, right after `Floors::decode`. The text is in
  `fuzz/artifacts/fz12_cm_commands/restore-duplicate-id-grants.txt`.
- **Verified on a scratch copy of today's tree:**
  - `cargo test -p vn-cell-manager`: 79 passed, 0 failed.
  - All 3 reproducers replay clean.
  - fz12 in fork mode: 196 s, 1,466,131 runs, cov 1840, 0 crashes.

## Changed

- core/vn-net:
  - `src/wallclock.rs` (new)
  - `src/server.rs`, `src/event.rs`, `src/path.rs`, `src/lib.rs`, `src/udp.rs` (doc)
  - `tests/wallclock.rs`, `tests/secevents.rs`, `tests/netcode_packets_vector.rs` (new)
  - `tests/vectors/netcode103_packets.txt` (new)
  - `tests/rebind.rs`
- client/core/vn-client-core/src/assets/mod.rs: the private-origin rule, `is_local_network`, tests.
- fuzz:
  - Targets: `fuzz_targets/fz24_backup_archive.rs` and `fz21_client_assets.rs` (new); `fz02`, `fz03`, `fz27`
    edited.
  - Harness and build: `src/lib.rs` (networld newcomers, explicit `WallClock::Simulated`), `Cargo.toml` (features
    `assets` and `archive`, bins fz21 and fz24), `Cargo.lock` (refreshed).
  - Scripts and docs: `run-smoke.sh` (reproducer replay, KNOWN_OPEN, seeds, fz21/fz24), `README.md`.
  - Seeds: `seeds/fz24_backup_archive/*` (7).
  - Artifacts:
    - New: `artifacts/fz12_cm_commands/*` (3 .bin + .txt), `artifacts/fz03_rebind_path/*`.
    - Notes updated: `artifacts/fz22_*/…txt`, `artifacts/fz27_*/…txt`.
- tests/ci/exit-suites.sh: fuzz step adds `fuzz-replay` (build and replay every run-smoke target; restores a stale
  fuzz/Cargo.lock and reports it). The help text line and help range changed to 3,37.

## Verified (real results, vn-build)

**Crate tests:**
- `cargo test -p vn-net -p vn-proto -p vn-bus`: 26 suites, 226 passed, 0 failed, 0 ignored.
- `cargo test -p vn-client-core --features dev-server`: 7 suites, 91 passed, 0 failed.

**Downstream consumers of the new `Server` default:**
- `vn-gateway`: 76 passed.
- `vn-auth --test gateway_accepts`: 3 passed.
- `vn-bot --test gateway_seam`: 5 passed.
- 0 failed in total.

**Lint and format:**
- `cargo clippy --all-targets -- -D warnings`: clean on vn-net, vn-proto, vn-bus and vn-client-core
  (`--features dev-server`).
- `cargo fmt --check` on the 4 crates and on fuzz/: clean.
- `shellcheck` on run-smoke.sh and exit-suites.sh: clean.

**netcode.c reference (scratch dir outside the repo, deleted afterwards):**
- Source: netcode commit 1f29a32226fde0575397cb7e2da64c97592add27; netcode.c sha256 8f4c2d5e…148c and netcode.h
  7291c9b0…6216, both matching the vector header.
- Built against libsodium 1.0.18-1ubuntu0.24.04.1 (static), using the driver extracted from the test's docs.
- Result: 12/12 vector lines IDENTICAL (both files sha256 2fa7fade…e21e).

**Fuzz (nightly, cargo-fuzz 0.13.2, empty corpora unless seeded, own target dir):**

| target | seconds | runs | cov | result |
|---|---|---|---|---|
| fz01_vnp_payload | 180 | 8,783,940 | 1180 | clean |
| fz02_netcode_handshake | 180 | 390,776 | 3448 | clean |
| fz03_rebind_path | 180 | 187,551 | 3893 | clean |
| fz04_relay_admission | 180 | 278,824 | 3339 | clean |
| fz06_bus_frames | 180 | 512,545 | 9705 | clean |
| fz07_authority | 180 | 1,461,213 | 805 | clean |
| fz12_cm_commands | 180 (plain) | 200,456 | — | CRASH (H3secu-1) |
| fz12_cm_commands | 197 (fork mode, `-ignore_crashes=1`) | 1,610,915 | 1740 | 2 crashes, both H3secu-1 |
| fz13_crash_ring | 180 | 3,529,169 | 614 | clean |
| fz21_client_assets | 180 | 170,350 | 2846 | clean |
| fz22_client_stream | 180 | 6,610,483 | 1501 | clean |
| fz24_backup_archive (7 seeds) | 180 | 205,434 | 3967 | clean |
| fz25_control_pipe | 180 | 33,162,171 | 982 | clean |
| fz26_mgmt | 180 | 198,054 | 3009 | clean |
| fz27_checkpoint | 180 | 1,747,294 | 2421 | clean |
| fz27_checkpoint (tree after H1a finished) | 180 | 1,826,779 | 2426 | clean |

The 13-target run ran all targets in parallel on a shared host. The fz24 and second fz27 runs came later.

**Final `fuzz/run-smoke.sh 0`:** 14/14 targets build. Replay results:

| reproducer | result |
|---|---|
| fz03 rebind-candidate-shadows-handshake | ok |
| fz04 flow-to-removed-gateway | ok |
| fz22 value-depth-above-MAX_DEPTH | ok |
| fz27 cold-start-order-dependent | ok |
| fz12 restore-duplicate-id-grants | known open (still crashes) |
| fz12 restore-held-by-unknown-node | known open (still crashes) |
| fz12 restore-granted-to-denied-node | known open (still crashes) |

Exit 0.

**Not verified:**
- No run longer than 197 s.
- I did not check whether fz24's signed-hostile-manifest mode reached an accepted archive. Its round-trip mode does.
- The vn-server binary test for a late join (> 90 s after edge start) does not exist; see NEEDS.

## Deviations

- **Restart rule without skew.** The previous attempt added the 2 s skew to the netcode restart rule. I removed it.
  The token history is lost on restart, so with the allowance a token created up to 2 s before a gateway crash,
  and possibly used then, could connect a second time. The cost: tokens from an auth whose clock runs behind
  are refused during the first seconds after a gateway start, and the client fetches a new one.
- **`WallClock::Detect` is the default** because the edge is outside my paths:
  - A start reading within 60 s of the system clock resolves to the system clock; anything else is simulated.
    Today the edge (`unix_secs() - 1`) and vn-bot gwsim get the system clock; tests with fixed anchors stay
    simulated.
  - Known edge case: `server/vn-auth/tests/gateway_accepts.rs` uses the anchor 1.8e9, which the real clock
    passes on 2027-01-15 ~08:00 UTC. Runs within ±60 s of that moment would resolve to the system clock.
  - Hosts should set the clock explicitly (NEEDS).
- **Event budget default lowered.** `ServerConfig::security_events_per_sec` default 1000 → 200 (threat model §9:
  ≤ 200/s per child); new `security_pre_auth_events_per_sec` = 50 [INVENTED].
- **fz24 can write its own seeds.** fz24 writes seed files only when `VN_FZ24_SEED_DIR` is set; this is how the
  committed seeds were generated.
- **Shared exit-suites lines.** Besides the fuzz step, exit-suites.sh changes touched the shared help text (one
  line) and the help range.

## Assumptions / Unknowns

- [INVENTED] defaults: 60 s detect window, 50 pre-auth events/s, 4,096 aggregation keys per class, the token-time
  log every 10 s, the fz03 newcomer deadline of 1.5 s.
- No game facts involved. Nothing added to 04-open-questions.md.

## NEEDS

NEEDS: server-engineer (vn-cell-manager, H1a) — H3secu-1: add the invariant block from fuzz/artifacts/fz12_cm_commands/restore-duplicate-id-grants.txt to `ConsensusState::decode_state` right after `Floors::decode` (verified: 79/79 crate tests, 0 crashes in 196 s of fz12), add a crate test that restore_state refuses duplicate grants, a held Cell of an unknown node and a node above last_node, then remove the three fz12 entries from KNOWN_OPEN in fuzz/run-smoke.sh.
NEEDS: server-engineer (vn-server edge) — W3code-2 remainder: set `scfg.wall_clock = vn_net::WallClock::System` explicitly at server/vn-server/src/edge/mod.rs:404 (today `Detect` resolves it); export `dropped_token_time`, `wall_clock_steps`, `rebind_replayed`, `security_aggregated` in the edge's stats summary; add a binary test that joins a client more than 90 s after the edge started.
NEEDS: tooling-engineer (tools/vn-bot) — gwsim runs on a virtual clock but passes the real start reading, so `Detect` gives it the system clock: set `scfg.wall_clock = WallClock::Simulated` in tools/vn-bot/src/gwsim.rs:367. Separately, gwsim mints every token at its start second (`self.unix`), so its tokens are refused 30 s after start.
NEEDS: client-engineer (vn-client-core script host) — W3secu-2 remainder: at client/core/vn-client-core/src/script/mod.rs:746 set `allow_private: crate::assets::private_origin_allowed(self.profile == Profile::Dev, <host dev flag>, <IP of the game server connected to>)`, add the explicit host flag to `ScriptsConfig` and `vn_core_scripts_config`, and build `HttpsFetch` with `.with_private_origins(...)` from that flag instead of inferring it from pinned roots. Until then a host that pins assets roots still dials private origins on a dev claim (connect only; TLS verification still stops reads).
NEEDS: qa-engineer — add "fz24_backup_archive" to ALL_FUZZ_TARGETS in tests/vn-it/tests/m2_toolchains.rs (exit-suites' new `fuzz-replay` step already builds and replays it).
NEEDS: network-architect — record in ADR-0002 §D10 item 2 / spec/net.md: token expiry compares with the gateway's current wall clock, the skew applies to the ceiling only, the restart rule has no skew, plus the security-event aggregation defaults (no wire change, so no protocol version bump).

## User-facing notes for README

- A world keeps admitting players after host wall-clock steps. Gateways check connect-token expiry against the
  current wall clock (auth may run up to 2 s ahead). Embedders of vn-net set `ServerConfig::wall_clock`: `System`
  for real gateways, `Simulated` for simulations.
- Transport security events are aggregated per (kind, session) per 10 s and carry a count. Replayed REBINDs are
  counted, not logged.
- Clients that use the public web PKI never fetch assets from private or LAN addresses, whatever the server
  announces.
- Fuzzing: 14 targets, FZ-24 for backup archives included. `fuzz/run-smoke.sh` replays every committed
  reproducer first. `fuzz/seeds/` holds seeds. fz12 has one open finding in the cell manager (H3secu-1).

## Log

### Milestone 1 (Linux, vn-build, target ~/.cache/vinetwork/target/H3-net-fuzz)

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

### Milestone 2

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

### Milestone 3 (fuzz, nightly cargo-fuzz 0.13.2, target ~/.cache/vinetwork/target/H3-net-fuzz-fz)

- `fuzz/run-smoke.sh 0`: 13/13 targets build; replay of committed reproducers: fz03 rebind-candidate-shadows-
  handshake ok, fz04 flow-to-removed-gateway ok, fz22 value-depth-above-MAX_DEPTH ok, fz27 cold-start-order-dependent
  ok. `fuzz/Cargo.lock` refreshed by the build (+5 lines, dependency lists of workspace crates).
- `VN_FUZZ_JOBS=13 fuzz/run-smoke.sh 180` (13 targets in parallel, 180 s each, empty corpora): 12 clean, fz12 CRASH.

| target | result | runs | cov |
|---|---|---|---|
| fz01_vnp_payload | ok | 8,783,940 | 1180 |
| fz02_netcode_handshake | ok | 390,776 | 3448 |
| fz03_rebind_path | ok | 187,551 | 3893 |
| fz04_relay_admission | ok | 278,824 | 3339 |
| fz06_bus_frames | ok | 512,545 | 9705 |
| fz07_authority | ok | 1,461,213 | 805 |
| fz12_cm_commands | CRASH after 200,456 runs | — | — |
| fz13_crash_ring | ok | 3,529,169 | 614 |
| fz21_client_assets | ok | 170,350 | 2846 |
| fz22_client_stream | ok | 6,610,483 | 1501 |
| fz25_control_pipe | ok | 33,162,171 | 982 |
| fz26_mgmt | ok | 198,054 | 3009 |
| fz27_checkpoint | ok | 1,747,294 | 2421 |

- fz12 crash = NEW finding H3secu-1 (see the final report): vn-cell-manager `decode_state` accepts duplicate id
  grants and grants above the high water; reproducer committed as
  fuzz/artifacts/fz12_cm_commands/restore-duplicate-id-grants.bin (+ .txt with the exact fix), listed in KNOWN_OPEN.
- Running: fz12 180 s in fork mode (-ignore_crashes) on the real tree; fz12 180 s on a scratch copy with the fix
  applied (to find what hides behind it).

### Milestone 4 (after the 05:01 resume)

- fz12 re-run on the real tree in fork mode (`-fork=1 -ignore_crashes=1`, 180 s budget): 197 s, 1,610,915 runs,
  cov 1740; 2 crashes, both H3secu-1 ("id block EntityIdBlockIndex(0) granted twice").
- H3secu-1 root cause confirmed by a scratch decoder: the input's commands are refused; the crash is the hostile
  snapshot half (`restore_state` accepts 6 id grants, 5 of them block 0, with no high water). Same code at HEAD.
- Behind it (scratch copy with only the id-grant check): restore also accepts held Cells of unknown nodes and
  Granted Cells of deny-listed nodes. Full decode-invariant patch written and verified on a scratch copy of the
  tree: vn-cell-manager 79 passed / 0 failed, all 3 reproducers replay clean, fz12 196 s fork mode 1,466,131 runs,
  cov 1840, **0 crashes**. Patch text in fuzz/artifacts/fz12_cm_commands/restore-duplicate-id-grants.txt.
  Reproducers committed: restore-duplicate-id-grants.bin, restore-held-by-unknown-node.bin,
  restore-granted-to-denied-node.bin (all in KNOWN_OPEN; each crashes on the real tree with its own message).
- FZ-24 (coordinator request): new target fuzz/fuzz_targets/fz24_backup_archive.rs (feature `archive`), 4 modes
  (raw bytes / fixture edits / signed hostile manifests / writer-reader round trip). Seeds committed in
  fuzz/seeds/fz24_backup_archive/ (valid, truncated-manifest, truncated-member, flipped-manifest, flipped-member,
  oversized-member, oversized-manifest), all 7 replay clean; run-smoke.sh copies seeds/<t>/ into the corpus.
- tests/ci/exit-suites.sh fuzz step: + `fuzz-replay` (build + replay every run-smoke target; restores a stale
  fuzz/Cargo.lock and says so). shellcheck clean on both scripts.
- Running: fz24 and fz27 180 s each against the current tree (H1a finished).
