# QA7-exit — running report (qa-engineer, wave 7, T2)

Status: FINAL (2026-12-03 05:20). Final report at the end.

## Task
1. Full gate `sh tools/ci/run-all.sh` (CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/server, CARGO_BUILD_JOBS=16),
   every step incl. doctests.
2. Exit suites against the real binary: `sh tests/ci/exit-suites.sh m1`, `m2`, `plugins`, `perf`.
3. Confirm: vn-server `children` worker-kill test (F2 `repl.resolve_fail`) >= 3 runs; `m1_rtj_chaos_bus` >= 3 runs
   (0 security events); m2_primitives incl. the look-alike attack; m3_plugins both layouts; m2_demo / m2_examples
   (API 0.2.0); `core/vn-seclog/tests/catalogue_scan.rs`.
4. Fix test bugs in tests/ (never weaken); product failures reported with owner.

## State found (04:13)
- vn-build `/` 25 GB used (stop at 42 GB); load 0.00; target `server` 19 GB; no other cargo running.
- tests/ working-tree changes from wave 7 (m2_primitives, m3_plugins, fixtures, new `loss.rs`, `m1_loss_oracle.rs`,
  `m2_carried_receipt.rs`, `fixtures/evil/`).

## Progress log
- 04:13 docs read (AGENTS.md, wave7 README, 01/02/03, F2/A5 notes on the children test, QA5-exit).
- 04:15 gate started in the background (`sh tools/ci/run-all.sh`, target `server`, 16 jobs, load 0.00, `/` 25 GB);
  log `~/qa7/gate.log` in vn-build.
- 04:20 tests/ci/exit-suites.sh (mine): the m2-primitives step did not select the wave-7 look-alike attack tests
  (`p6_a_look_alike_event_of_another_resource_cannot_spend_at_its_receipt_method_in_{one_process,the_child_layout}`):
  none of its four filters matched them, so the exit suite never gated R0-1. Filter added (matches both layouts).
  m1-vn-it now also runs `m1_loss_oracle` (W6code-15, deterministic; it also runs in the gate's nextest step).
- 04:19:47 gate finished (vn-build clock; 6 min, warm target), `/` 34 GB. Steps: environment, toolchain-pin, ci-scripts,
  lint-selftests, spdx (944 files, 0), d3dx9-include (18, 0), receipt-ts (68/68), fmt, clippy, doctests (40 suites,
  1 doctest passed, 0 failed), cargo-deny (advisories/bans/licenses/sources ok; warnings only), arch-lint (42 crates,
  0), deploy-validation (0 failed, 0 skipped), release-build (1m14s), dyn-deps (11 artefacts, 0) PASSED;
  **tests FAILED**: nextest 2191 run, 2190 passed (6 slow, 3 leaky), 1 failed, 53 skipped. The failure:
  `vn-client-core::script_budgets script_time_above_the_2_ms_frame_budget_is_deferred_then_throttled`
  (`script_budgets.rs:165`, `(entries_killed, escalations)` left `(1, 0)` right `(0, 0)`: one ~4 ms entry passed
  the 8 ms hard deadline under the parallel nextest load). Re-run alone 5x (load 3.3-3.7): 5/5 PASS; whole binary 2/2.
  Load-sensitive timing test, not a signal. children (incl. worker_kills, 154.65 s), front_join, dev_cluster,
  catalogue_scan, m1_loss_oracle, m2_carried_receipt all PASSED inside this nextest run.
- 04:25 FINDING (product, authority): the gate's PASSING run of vn-server `children worker_kills_…` still logged
  `repl.resolve_fail` / `A3.resolve` (WARN vn::security, severity High in the catalogue) on honest nodes: log
  `target/server/tmp/vn-server-16862.log` lines 1237-1238 (02:16:51, sim-0 cell 50 and sim-1 cell 27, entity 4,
  sender cell 49 lease 4) and 1352 (02:17:13, cell 40, entity 65542, sender cell 38 lease 2). Each comes ~35 ms after
  `migrated in at the same continuity: final checkpoint restored as it is cell=<sender> ... entities=1`, i.e. the cm's
  planned **rebalancing migration** (one Cell every 2 s, highest CellId first, from the survivor to the replacement)
  of a Cell holding an entity. The test passed only because these fell after its two steady windows (window 2 ended
  ~02:16:39). Same pattern in two older logs left by F2/A5 runs at 03:32-03:33 (`vn-server-9593.log` 3 events after
  `cell=38 ... entities=1`; `vn-server-11813.log`, a restart test, 9 events after `cell=50/49 ... entities=1/2`).
  So F2's failure is timing (which Cell the entity sits in decides when its migration happens), not fixed. Raise
  site: `core/vn-repl/src/authority.rs` `on_resolve`, the `genuine` conjunction (entity / `serves(winner, sender)` /
  `b.epoch == msg.epoch` / `!decisions.contains(decision)` / cm signature); which clause fails is not visible at info.
- 04:21-04:28 `exit-suites.sh perf` rc=0 (load 4.6 during the builds, 0.4-1.9 during the timed tests; `/` 37 GB):
  perf-build, perf-build-tools, perf-vn-tsc ok; m1_edge_chaos 7/7 (S11 5% loss + 30 ms jitter: V8 rejects 0,
  revocations 0); m1_tick_p99 3 passed + 1 ignored (soak): InProc tick p99 2495 us, Uds 2623 us (gate < 15 ms,
  200 clients, 3 workers), refuted_inproc 0 events; m2_runtime 4/4 (reload 1000 entities p50 14.3 ms, max 15.1 ms);
  binary_dev_200_bots_tick_p99 release vn-server tick p99 1071 us, 200/200 connected and in session, 0 decode
  errors, 20 over-limit sessions caught, 0 rejects within the limit, bot rss 6.0 -> 11.8 MB; reload on release
  vn-server took_ms 37 (40.99 ms measured).
- 04:30 NEW regression test (mine, tests/): `tests/vn-it/tests/m1_rebalance_after_recovery.rs` (InProc + Uds): real
  bus/cm/store, automatic placement, 4 Cells / 2 workers, 2 parked entities per Cell, reported exit of the worker
  holding the highest CellId, survivor recovers by sweep, a fresh worker joins, cm rebalances (highest CellIds
  first = recovered Cells); asserts migrations happened and moved a recovered Cell, 0 lost / 0 dup, and no `repl.*`
  event except `repl.stale_lease` on live workers.
- 04:31-04:33 the new test REPRODUCES the bug deterministically, 2/2 runs, both transports (load 0.3-0.6): victim
  node 4 held Cells 2 and 4; 4 Resolves; 0 events before the join; fresh worker 5; 2 migrations, both at the same
  continuity, moved Cells 4 and 3; lost [] dup []; then 3 `repl.resolve_fail` / `A3.resolve` at receivers Cell 2
  (entity 65538) and Cell 3 (65538, 65539), sender `(Cell 4, lease 3)` = the migrated recovered Cell. Product bug;
  per the repo convention the tests are `known_failure_*` + `#[ignore = "KNOWN FAILURE (wave 7) …"]`, and
  `exit-suites.sh known` runs them (`known-rebalance`). fmt/clippy (-p vn-it --all-targets -D warnings)/shellcheck
  clean; default `cargo test` lists them as ignored (not passed).
- 04:34 `exit-suites.sh m1` started (background).
- 04:34-04:44 `exit-suites.sh m1` rc=0 (load 0.4-1.3; `/` 39 GB). m1-vn-it: edge_chaos 6 + 1 ignored, gap_routing
  2/2, loss_oracle 2/2, quarantine 2/2, rtj_chaos_bus 6 + 1 ignored (soak), rtj_chaos_sim 2/2 (50.6 s, no signal),
  serialize_always 1/1, store_latency 2/2, tick_p99 0 + 4 ignored (debug, by design; gated by perf). m1-build ok.
  m1-process (debug vn-server, child + dev layouts): 20 passed, 0 failed, 2 filtered (known_failure, dev_200), 613 s.
  Its 24 vn-server logs: 0 `repl.resolve_fail` (3 logs had a migrated-in Cell with entities, none of them recovered
  by a sweep, so the trigger of the new known failure did not occur there).
- 04:45 repeat runs started: vn-server children worker_kills x3, then m1_rtj_chaos_bus x3 (--nocapture).
- 04:45-04:53 repeats (load 0.1-0.4):
  - vn-server children `worker_kills_…_stays_durable`: 3/3 PASS (152.6, 152.7, 152.6 s; restored after
    1.41/1.66 s, 1.81/2.32 s, 1.41/1.26 s; supervisor RTOs 35-48 ms). With the gate's run: 4/4 PASS. BUT run 2's
    server log (`tmp/vn-server-4622.log`) has 3 `repl.resolve_fail` / `A3.resolve` at 02:48:48.54 (cells 50, 27,
    entity 65539, sender cell 49 lease 4) and 02:49:11.04 (cell 40, entity 7, sender cell 38 lease 2), each ~33 ms
    after `migrated in at the same continuity … entities=1` (rebalancing); kill 2 recovered at 02:48:15.56, so they
    fell ~33 s after it, past the test's second steady window. Runs 1 and 3: 0 (run 1 no rebalancing; run 3 only
    Cells with 0 entities migrated). Gate run: 3. => 2 of 4 runs logged the event; the test passes by timing only.
  - m1_rtj_chaos_bus: 3/3 runs x 6 tests PASS (19.3 s each); every chaos run: duplicates 0, lost 0, A3.refuted 0,
    other worker security [] , bus security events on live nodes 0. (The bus Cluster places Cells by hand,
    `auto_place: false`, so it never rebalances: it cannot see the migration bug above.)
- 04:54 `exit-suites.sh m2` started (background).
- 04:54-04:59 `exit-suites.sh m2` rc=0 (load 0.2-1.4; `/` 40 GB). Every step passed: m2-build, m2-vn-tsc,
  m2-runtime 3 + 1 ignored (debug reload p50 42.4 ms), m2-vn-it (m2_examples 2/2 incl. both languages both sides and
  the binary reload, took_ms 23; m2_i5_escape 2/2, every barrier ok), **m2-demo 2/2** (one process: joined 16,
  events in 6 / out 20, refused 0, 2 vehicles, reload took_ms 36; child layout: reload took_ms 16, exit 0) = first
  end-to-end run after S1's API 0.2.0 bump, m2-p9-kv 3/3, m2-p4-leases 9+16+3+13, m2-service-turns 6+5,
  m2-ts-fixtures ok, m2-p6-receipts 20/20, m2-p4-p6-egress 2/2, m2-resume-proof 7/7, m2-resume-proof-auth 13/13,
  **m2-primitives 6/6** (p6 x2, p4 x2, and the look-alike attack x2 now selected), BLOCKED listing 4 (by design).
  Note: m2_demo / m2_examples picked the RELEASE vn-server (the harness takes the newer of debug/release; release was
  built by perf at 04:21 from the same tree).
- 04:59 `exit-suites.sh plugins` started (background).
- 04:59-05:01 `exit-suites.sh plugins` rc=0 (load 0.1-0.5; `/` 40 GB): plugins-vn-new 1/1 (`vn new plugin-rust` +
  `plugin-cpp` outside the repo, cargo offline + CMake/ctest), plugins-build ok, plugins-live m3_plugins 2/2 (one
  process and child layout, 89 s).
- 05:01 extra checks started: m2_demo against the DEBUG vn-server (VN_SERVER_BIN), the look-alike pair with output,
  catalogue_scan alone.
- 05:01-05:03 extra (load 0.2-0.4): m2_demo against the DEBUG vn-server 2/2 (one process: joined 16, events in 6 /
  out 20, refused 0, spawned 2, reload took_ms 44; child layout: reload took_ms 21; exit 0 both). Look-alike pair
  2/2 with output: both layouts `["refused receipt-rejected worker=sim-0 resource=test-evil" x2]`, security rules
  `["P6.event", "P6.event"]`, vault never ran. catalogue_scan alone 3/3 (2.64 s).
- 05:03 second run of the gate's nextest step started (data point for the script_budgets timing failure).
- 05:03-05:06 second full nextest run (exactly the gate's tests step; load up to 9.1): 2191 run, 2190 passed,
  **1 failed: the same `script_budgets` test** (`left: (2, 0)`: 2 entries killed), 55 skipped (53 + the 2 new
  known_failure tests). So the gate's tests step fails 2/2. Narrowing (05:07-05:09): passes 3/3 in nextest per binary,
  3/3 alone in nextest, vn-client-core package in nextest 95/95, 5/5 `cargo test` alone, 15/15 under 0/32/64 busy
  loops (load 1.4-8.7). Fails only inside the full-workspace run. The test file is unchanged since dec83c4 and the
  69956f9 gate passed it; the only wave-7 change to kill logic is W6secu-14 (G5: `vn-runtime-luau/src/vm.rs`
  per-entry wall backstop 16 x deadline + watchdog timer base). Cause NOT determined (a 128 ms wall stall of a ~4 ms
  entry, or CPU-time inflation of the burn vs. its one-shot calibration under the gate's contention).
- 05:10 `exit-suites.sh known` + bus chaos soak (VN_IT_CHAOS_RUNS=10) started (background).
- 05:08-05:13 `exit-suites.sh known` rc=1 as expected for the new one (load 0.5-2.9):
  `known_failure_binary_store_kill_entities_back_within_the_store_rto` **now PASSES** (66 s; store tree back in
  975 ms, the same 8 entities back and stable after 3.03 s, store RTO 5 s) — the wave-3 known failure looks fixed;
  2 more runs started before proposing promotion. `known-rebalance` FAILED as designed (2/2, identical numbers to
  04:31: deterministic). Bus chaos soak `bus_chaos_many_randomized_runs` VN_IT_CHAOS_RUNS=10 (alternating InProc /
  Uds): PASS, 157 s, 170 transfers, 0 duplicate, 0 lost, A3.refuted 0, refused C4 reports 0, bus security events
  on live nodes 0 in all 10 runs, other worker security [] in all 10.
- 05:13-05:15 store-kill strict test runs 2 and 3: PASS both (3.027 s, 3.025 s back and stable; store tree 972 /
  979 ms; load 0.1-1.2). 3/3 => PROMOTED in `tests/vn-it/tests/m1_process.rs`:
  `known_failure_binary_store_kill_entities_back_within_the_store_rto` -> `binary_store_kill_entities_back_within_the_store_rto`
  (ignore reason = the standard "needs the vn-server binary"; doc table and cross-reference updated), so the m1
  exit suite's m1-process step now gates it (selection 21 tests, checked with `--list`). Run under the new name:
  PASS (3.18 s, load 0.4). fmt / clippy -p vn-it --all-targets -D warnings / sh -n + shellcheck: clean.

# FINAL REPORT (QA7-exit, qa-engineer, wave 7)

## Gate (`sh tools/ci/run-all.sh`, target `server`, 16 jobs, 04:13:53-04:19:47, `/` 25 -> 34 GB)
| Step | Result |
|---|---|
| environment / toolchain-pin (1.100.1) / ci-scripts / lint-selftests | PASS |
| spdx (944 files) / d3dx9-include (18 files) | PASS, 0 violations |
| receipt-ts (Node) | PASS 68/68 |
| fmt / clippy -D warnings | PASS |
| tests (nextest, no fail-fast) | **FAIL**: 2191 run, 2190 passed, 1 failed (`vn-client-core::script_budgets script_time_above_the_2_ms_frame_budget_is_deferred_then_throttled`), 53 skipped. Second full run 05:03: same single failure, 55 skipped (+2 new known failures) |
| doctests | PASS (40 suites, 1 doctest, 0 failed) |
| cargo-deny | PASS (warnings only: unmatched licence exception webpki-root-certs, duplicates) |
| arch-lint | PASS (42 crates, 0) |
| deploy-validation | PASS (0 failed, 0 skipped) |
| release-build / dyn-deps | PASS (1m14s) / PASS (11 artefacts, 0) |

## Exit suites (real binaries)
| Suite / criterion | Result | Load (1-min) |
|---|---|---|
| perf (release): edge chaos S11 7/7, tick p99 InProc 2495 us / Uds 2623 us, m2_runtime 4/4, 200 bots binary p99 1071 us, reload took_ms 37 | PASS rc=0 | 0.4-1.9 timed (4.6 builds) |
| m1: vn-it 9 binaries (incl. loss_oracle), m1-process 20/20 | PASS rc=0 | 0.4-1.3 |
| m2: all 15 steps incl. m2-demo 2/2, m2_examples 2/2, m2-primitives 6/6 (look-alike x2), BLOCKED x4 listed | PASS rc=0 | 0.2-1.4 |
| plugins: vn-new 1/1, m3_plugins 2/2 (both layouts) | PASS rc=0 | 0.1-0.5 |
| known: m1_process store kill (now passes, promoted); known-rebalance 0/2 | rc=1 by design | 0.5-2.9 |
| vn-server children worker_kills | 4/4 PASS (gate + 3), but 2/4 logs contain `repl.resolve_fail` after the windows | 0.1-0.4 (+ gate) |
| m1_rtj_chaos_bus | 3/3 runs x 6 PASS, 0 security events; soak 10 runs PASS, 0 events | 0.3-0.4 |
| m2_demo on the debug vn-server | 2/2 PASS | 0.2 |
| catalogue_scan | 3/3 PASS (gate + alone) | 0.2-0.3 |

## Product failures
1. `repl.resolve_fail` / `A3.resolve` (High) on honest receivers after a planned rebalancing migration of a Cell
   whose entities were recovered by a sweep. Deterministic repro `tests/vn-it/tests/m1_rebalance_after_recovery.rs`
   (2/2 transports, 3/3 runs). Owner: server-engineer (authority group: `core/vn-repl/src/authority.rs`
   `on_resolve`, `server/vn-cell-worker/src/cell.rs` migrate-in restatement). Hypothesis (code reading, NOT proven):
   the `genuine` conjunction's `!self.decisions.contains(&b.decision)` classifies the next lease's restatement of an
   already-applied Resolve as a replay before the QA5-P2 restatement branch is reached.
2. Gate tests step red: `script_budgets` fails 2/2 in the full-workspace nextest run only. Owner: client-engineer
   (test) with scripting-engineer (W6secu-14 change in `runtime/vn-runtime-luau/src/vm.rs`, G5). Cause not found.
3. vn-server `children.rs` worker-kill test checks security lines only in two steady windows; the rebalancing
   events land later, so it passes with them in its log. Owner: server-engineer (`server/vn-server/tests/`).
