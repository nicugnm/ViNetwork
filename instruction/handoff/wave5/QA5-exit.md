# QA5-exit — running report (qa-engineer, wave 5, T2)

Status: FINAL (2026-12-01 22:01). The final report is at the end of this file.

## Task
1. Harness fixes routed to QA: (a) m2_demo fixture wait-for-own-ped guard; (b) `World::census_back(need_loss)`
   misses sub-second restores: mark the loss from the supervisor's child-exit event (or sample faster) and count
   OFFERING entities; (c) `simstress` step in `tests/ci/exit-suites.sh` (Q1's lines), `-h` range widened.
2. Full gate `sh tools/ci/run-all.sh` (CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/gate, CARGO_BUILD_JOBS=16).
3. `sh tests/ci/exit-suites.sh m1`, `m2`, `plugins` (+ `perf` if disk allows) against the real binary.
4. Test bugs fixed in tests/; product bugs reported with evidence and owner.

## State found (20:36)
- vn-build `/`: 21 GB used of 1007 GB; `/mnt/c` 1.4 GB free; load 10.9 / 14.5 / 18.4 (another agent's TLC run,
  12 workers, `chief-n1`). Target dirs present: `H1a-clock` (14 GB, A1/A2), `chief-n1` (339 MB). Not mine; untouched.
- tests/ working-tree changes from Q2 (prim fixture guard, m2_primitives P4 at frame 30), I2 (m2_primitives,
  m3_plugins, plug fixture), A2 (m1_store_latency one field), Q1 (`tests/ci/sim-stress.sh`).

## Plan
1. Read census/supervisor code in `tests/vn-it/src`, the m2_demo test and its client script; make fixes (a)-(c).
2. `cargo check`/clippy/fmt of vn-it, then the gate in target `gate`, then exit suites m1, m2, plugins, perf (disk
   permitting), load average recorded per result.

## Progress log
- 20:36 documents read (AGENTS.md, wave5 README, wave4 env brief, Q1, Q2, A2).
- 20:40 (b) mechanism confirmed in A2's kept logs (`H1a-clock/vn-it-logs/vn-server-1564-*.log`): kill 18:05:35.146,
  `child exited` 35.146, `recovered` 35.178, next census 36.075 already `entities=12 ... sim-1:12/4,sim-0:0/0`. The
  supervisor logs no census while it restarts a child, and the survivor Resolves every entity before the next line,
  so `census_back(need_loss = true)` waited for a dip that is never logged.
- 20:44 edits (tests/ only):
  - (b) `tests/vn-it/src/server.rs`: `census_back` marks the loss from the supervisor's `child exited child=sim-N` line
    after census line `mark` (or a census line without the set); only census lines after the loss count as back.
    New: `World::missing_entity` (decodes a single lost EntityId from the census XOR/sum), `World::offering_since`
    (entities OFFERING with >= N refusals in a row and no completed handoff, or escalated; from the cell workers'
    transfer lines), `Launch::log` (extra `--log` directives), `StuckOffer`. `tests/vn-it/tests/m1_process.rs`: both
    worker-kill tests run with `vn_cell_worker::cell=debug` and print the missing entity + stuck offers on failure.
  - (a) the m2_demo "fixture" is `sdk/examples/freeroam-{luau,ts}` (scripting-engineer's, not tests/): the guard is
    on the test side: `World::wait_placement_cell(7, 60 s)` (the dev map's Cell of session 7's placement held by a
    worker) before the scripted client starts; the gateway's `inputs_rejected` is printed and named in the failure
    messages. NEEDS for the examples themselves (below).
  - (c) `tests/ci/exit-suites.sh`: `simstress` header lines, function, case, `all`, knob, `-h` range 3,44.
    `sh -n` + shellcheck clean.
- 20:47 the decisions are pure functions now (`set_back_in`, `offering_in`, `decode_missing`) with 7 unit tests in
  `tests/vn-it/src/server.rs` built from A2's real log lines. `cargo clippy -p vn-it --all-targets -- -D warnings`
  clean, `cargo fmt -p vn-it -- --check` clean, `cargo test -p vn-it --lib` 7 passed (load 7.5).
  Mutation (exit-line branch disabled): `a_restore_between_two_census_lines_counts_from_the_supervisors_exit_line`
  and `a_census_line_before_the_exit_line_is_not_the_recovery` FAIL (5 passed, 2 failed); restored.
- 20:48 gate started: `sh tools/ci/run-all.sh` (target `gate`, 16 jobs), `/` 23 GB used, load 5.4.
- 20:52 gate exit 1 (load 15.9 at the end): every step passed except `tests` (nextest fail-fast: 1814/2034 run,
  1804 passed, 10 failed, 51 skipped; doctests not reached). `--no-fail-fast` re-run (load 10.7 -> 8.1): 2034 run,
  2025 passed, 9 failed, 51 skipped. Serial re-run of the 10 (`-j 1`, load 5.4 -> 0.65): 10/10 FAIL again =
  deterministic, not load.
- 21:00-21:10 attribution of the 5 vn-it failures (tests/, mine): harness bugs from the wave-5 H6-2 handoff:
  - `m1_gap_routing` x2, `m1_serialize_always`: "misrouted" counted (a) updates the gateway routed to the source
    during `departure_grace` (16 ticks; the source forwards them to the new holder over its RTJ forwarding entry,
    `cell.rs` `on_owner` -> `Forwarded`) and (b) updates routed in the step in which the transfer completed (the
    harness records transfers at the end of a step). Fix in `tests/vn-it/src/cluster.rs`: new
    `RouteStats::forwarded` (only within `departure_grace + IN_FLIGHT_TICKS` AND the routed node has a forwarding
    entry to a live ACTIVE/ARRIVING holder), a transfer completed in the current step counts as 0 steps old, and a
    bounded `Cluster::misroutes` record named in the assertions. Before: misrouted 9-12; after: 0.
  - `m1_rtj_chaos_bus` `inproc_chaos_target_kill_at_{half,nine_tenths}_c`: "no arrival within 15 s": the detector
    needed two consecutive steps with an ACTIVE Cell; an H6-2 handoff has a step with none (source let go at the
    Accept, target ARRIVING until the Commit). Fix: keep the last ACTIVE Cell across such steps.
  - Re-run serial (load 0.08-0.3): m1_gap_routing 2/2, m1_serialize_always 1/1, m1_rtj_chaos_bus 5/6 PASS;
    `uds_chaos_ttl_crash` FAILS (product, below).
- 21:10-21:14 product failures, evidence collected (owners below). `cargo test --workspace --doc` (load 1.2): 40
  suites ok, 0 failed. `cargo clippy -p vn-it --all-targets -- -D warnings` clean, fmt clean.
- 21:15-21:22 `sh tests/ci/exit-suites.sh perf` rc=0 (load 0.9 at start, 8.5-11.5 during: the 200-bot runs' own
  threads): m1_tick_p99 release InProc tick p99 3071 us, Uds 2431 us (gate < 15 ms, 200 clients, 3 workers;
  misrouted 0 with the new harness classification); m1_edge_chaos 7/7; m2_runtime 4/4; binary_dev_200_bots_tick_p99
  release vn-server tick p99 1519 us, 200 connected, 0 decode errors, 20 over-limit clients caught, 0 rejects on
  honest clients; reload took_ms 27 (27.97 ms measured) on release vn-server.
- 21:22-21:34 `sh tests/ci/exit-suites.sh m1` rc=1 (load 9-12: another agent's TLC, java ~12 cores). m1-process
  ran the release vn-server (the harness takes the newest of debug/release; release was rebuilt by perf at 21:15).
  - m1-vn-it FAILED on `m1_rtj_chaos_bus::uds_chaos_ttl_crash` only (product, `repl.resolve_fail`); edge_chaos 6/6,
    gap_routing 2/2, quarantine 2/2, rtj_chaos_bus 5/6. cargo stopped at that binary, so the rest ran separately
    (21:35-21:36, load 6-12): serialize_always 1/1, store_latency 2/2, tick_p99 0 run (4 ignored in debug by
    design), rtj_chaos_sim **killed by SIGSEGV** (load 11-12); re-run 3x (load 7.9-8.4): SIGSEGV, SIGSEGV, PASS 2/2
    (60 s). Q1's host-fault class (safe-Rust simulator); not counted either way. No gdb in vn-build to compare the
    fault site; dumps deleted.
  - m1-process 20/20 PASS (613.75 s): worker kill back after 1.77 s (RTO 8 s); two-kill rounds back after 1.67 s and
    1.47 s, 0 refused checkpoint batches, census at the end = the set before, recoveries 32/34 ms; wall-clock drift
    0 ms over the run (the host no longer steps its wall clock: the wall-step part was not exercised).
- 21:37 `tests/ci/exit-suites.sh`: `--no-fail-fast` on every step with several test binaries (perf-vn-it, m1-vn-it,
  m2-vn-it, m2-p4-leases, m2-service-turns). shellcheck clean.
- 21:38-21:44 `sh tests/ci/exit-suites.sh m2` rc=0 (load 10.3-14.7; release vn-server, newest): m2_runtime 3/3
  (+1 ignored), m2_examples 2/2, m2_i5_escape 2/2, m2_demo 2/2 (guard engaged: "Cell 49 (session 7's placement) is
  held" before the scripted client, gateway `inputs_rejected` 0 in both layouts; reload 30 ms / 11 ms on release),
  vn-kv fairness 3/3, vn-services 9+12+3+13, vn-runtime-luau ts_runtime 5/5 + embedding 6/6, ts fixtures current,
  vn-receipt p6 15/15, vn-egress 2/2, vn-front https_flow 7/7, vn-auth resume 13/13, m2_primitives P4/P6 4/4 (both
  layouts). Listed BLOCKED (fail with BLOCKED + missing piece, as expected): P4 split holder across two Spaces, P4
  stale copy, P6 foreign gateway, P9 hostile resource.
- 21:44-21:47 `sh tests/ci/exit-suites.sh plugins` rc=0 (load 13.1-14.6): vn-new plugin projects 1/1 (26.3 s),
  m3_plugins 2/2 (one process + child layout, 80.9 s).
- Crash dumps: deliberate aborts in tests (panic_abort test, plugin-worker kills, seccomp SIGSYS, seeded aborts) and
  host-fault SIGSEGVs are captured by WSL into `C:\Users\Nicu\AppData\Local\Temp\wsl-crashes` (~65 MB per gate
  run): deleted after each of my runs.
- Disk: the vn-build VHDX (`C:\vncache\wsl\vn-build\ext4.vhdx`) stays at 82,626,740,224 bytes (`/` 37 -> 41 GB used
  reuses touched blocks); C: free nevertheless fell 1.30 GB -> 1.04 GB from 20:48 to 21:21 (~10 MB/min, also
  while vn-build was idle and the VHDX size constant): `C:\Users\Nicu\AppData\Local\Temp\DiagOutputDir\
  RdClientAutoTrace\*.etl` (Remote Desktop client auto-trace, 2.1 GB, files of 8-100 MB written continuously).
  Not ours; not touched.
- 21:47-21:51 debug-binary re-run of the changed tests (VN_SERVER_BIN/VN_BIN/VN_MOCK_CLIENT_BIN = debug, load
  14.3-15.7): worker kill PASS (back 2.37 s), two-kill PASS (1.68 s, 2.04 s), m2_demo 2/2 (`inputs_rejected` 0).
  All 7 worker kills of the day: the first census line after `child exited` showed the dip (`entities=4`).
- 21:51-21:55 final gate (load 14.8 -> 15.4) rc=1: every step passed except `tests` (fail-fast after 1023: vn-kv
  `hostile_resources_at_their_limits_wall_clock_mem` and `uds_chaos_ttl_crash`). Final `--no-fail-fast` run (load
  14.0 -> 16.5): 2034 run, 2028 passed, 6 failed, 51 skipped. vn-kv test re-run 5x alone (load 15.3-15.5): 5/5 PASS.
- 21:57-21:59 `VN_SIM_STRESS_RUNS=1 sh tests/ci/exit-suites.sh simstress` (load 14.4): sim_basic passed, sim_chaos
  KILLED by signal 4 (SIGILL); re-run `sh tests/ci/sim-stress.sh 2` (load 13.9-14.7): 4 passed, 0 failed, 0 killed.

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (QA5-exit, qa-engineer, wave 5)

## Items

| Item | State | Regression test / proof |
|---|---|---|
| 1a m2_demo wait-for-own-ped guard | DONE (wave 5, QA5-exit), on the test side: the "fixture" is `sdk/examples/freeroam-{luau,ts}` (scripting-engineer's, the subject of the test). `World::wait_placement_cell(7, 60 s)` waits until a worker holds the Cell of session 7's placement before the scripted client starts; the gateway's `inputs_rejected` is printed and named in the failure messages | m2_demo 2/2 release (load 11.6-12.0) and 2/2 debug (load 15.0-15.7); "Cell 49 (session 7's placement) is held" before the client in every run; `inputs_rejected` 0 |
| 1b census_back loss from the child-exit event + OFFERING visible | DONE (wave 5, QA5-exit). Loss = a census line without the set OR the supervisor's `child exited child=sim-N` line after census line `mark`; only census lines after the loss count as back. OFFERING: `World::offering_since` (>= 3 refused Offers in a row with no completed handoff, or escalated) from the cell workers' transfer lines (`Launch::log("vn_cell_worker::cell=debug")`, on for both worker-kill tests); `World::missing_entity` decodes a single lost EntityId. Both printed in the kill tests' failure messages | `server::tests::a_restore_between_two_census_lines_counts_from_the_supervisors_exit_line` and `..::a_census_line_before_the_exit_line_is_not_the_recovery` FAIL with the exit-line branch disabled (mutation: 5 passed, 2 failed); 5 more unit tests on A2's real log lines |
| 1c `simstress` step | DONE (wave 5, QA5-exit): Q1's header, function, case, `all`, knob, `-h` range 3,44; shellcheck clean | `VN_SIM_STRESS_RUNS=1 ... simstress` runs and classifies |
| 2 gate | RUN: red on `tests` only (product failures P1-P5 + host-fault class) | tables below |
| 3 exit suites | RUN: perf rc=0, m1 rc=1 (one product test), m2 rc=0, plugins rc=0 | tables below |
| extra: harness out of date with H6-2 | FIXED: `RouteStats::forwarded` + same-step transfers (m1_gap_routing x2, m1_serialize_always misroutes 9-12 -> 0; m1_tick_p99 release misrouted 0); arrival detector in m1_rtj_chaos_bus; bounded `Cluster::misroutes` in the assertions | serial at load 0.1-0.3: gap_routing 2/2, serialize_always 1/1, target_kill 2/2 |
| extra: exit-suites hid binaries after a failure | FIXED: `--no-fail-fast` on every multi-binary step | m1-vn-it had stopped at rtj_chaos_bus, 4 binaries never ran |

## Gate (`sh tools/ci/run-all.sh`, target `gate`, 16 jobs)

| Step | Run 1 (20:48, load 5.4 -> 15.9) | Final (21:51, load 14.8 -> 15.4) |
|---|---|---|
| environment, toolchain-pin (1.100.1), ci-scripts, lint-selftests | pass | pass |
| spdx (927 files, 0), d3dx9-include (18, 0), receipt-ts (52/52) | pass | pass |
| fmt, clippy -D warnings | pass | pass |
| tests (nextest, fail-fast) | FAIL: 1814/2034 run, 1804 passed, 10 failed | FAIL: 1023/2034 run, 1021 passed, 2 failed |
| tests `--no-fail-fast` | 2034 run, 2025 passed, 9 failed, 51 skipped (load 10.7 -> 8.1) | 2034 run, 2028 passed, 6 failed, 51 skipped (load 14.0 -> 16.5) |
| doctests (gate skips them after a nextest failure; run alone, load 1.2) | 40 suites ok, 0 failed | — |
| cargo-deny (online, advisories included) | pass | pass |
| arch-lint (42 crates, 0 violations) | pass | pass |
| deploy-validation (check.sh --strict: 0 failed, 0 skipped) | pass | pass |
| release-build (1 m 37 s), dyn-deps (11 artefacts, 0 violations) | pass | pass |

## Exit suites (target `gate`; process tests ran the RELEASE vn-server, the newest; changed tests also on debug)

| Criterion | Result | Load |
|---|---|---|
| perf: tick p99 < 15 ms, 200 clients, in-process / UDS (release) | PASS 3071 us / 2431 us | 8.5-10.2 |
| perf: m1_edge_chaos release, m2_runtime release | PASS 7/7, 4/4 | 8.9-10.2 |
| perf: 200 bots on a release vn-server | PASS: tick p99 1519 us, 200 connected, 0 decode errors, 20 over-limit caught, 0 rejects on honest clients | 11.2-11.5 |
| perf: reload < 1 s via `vn admin reload` (release) | PASS: took_ms 27 (27.97 ms measured) | 11.0 |
| m1: edge_chaos 6/6, gap_routing 2/2, quarantine 2/2, serialize_always 1/1, store_latency 2/2 | PASS | 6.2-12.0 |
| m1: rtj_chaos_bus | FAIL 5/6: `uds_chaos_ttl_crash` (P2) | 11.9 |
| m1: tick_p99 debug | 4 ignored in debug by design (gated by perf) | — |
| m1: rtj_chaos_sim | SIGSEGV; re-runs SIGSEGV, SIGSEGV, PASS 2/2: host-fault class, not counted | 7.9-12.0 |
| m1-process, 20 tests | PASS 20/20 (613.75 s) | 4.8-12.6 |
| m1: worker kill (release / debug) | PASS: back 1.77 s / 2.37 s (RTO 8 s) | 11.8 / 15.0 |
| m1: two worker kills (release / debug) | PASS: 1.67+1.47 s / 1.68+2.04 s, 0 refused checkpoint batches, end census = set before | 11.0 / 15.7 |
| m2: runtime 3/3, examples 2/2, i5_escape 2/2 | PASS | 10.3-11.3 |
| m2: scripted demo both layouts (release / debug) | PASS 2/2 / 2/2; reload 30+11 ms / 88+27 ms | 11.6-12.0 / 14.9-15.7 |
| m2: vn-kv fairness 3/3, vn-services 9+12+3+13, service turns 5+6, ts fixtures, vn-receipt 15/15, egress 2/2, vn-front 7/7, vn-auth resume 13/13 | PASS | 12.6-14.7 |
| m2: P4 + P6 end to end, both layouts | PASS 4/4 | 13.0-14.5 |
| m2: P4 split holder, P4 stale copy, P6 foreign gateway, P9 hostile resource (end to end) | BLOCKED, confirmed (each fails with BLOCKED + missing piece) | 13.1 |
| J3 deferral end to end | NOT COVERED by a binary-level test; crate/unit pass (vn-auth join_flow/front_api deferral, vn-server hooks/hook_lane, vn-runtime-luau TS deferral); the front join itself fails (P1) | — |
| plugins: vn-new projects 1/1, m3_plugins 2/2 | PASS | 13.1-14.6 |
| simstress (1 run per binary) | sim_basic pass, sim_chaos SIGILL; re-run 2 per binary 4/4 | 13.9-14.7 |

Census fix, honest note: in all 7 worker kills today the first census after `child exited` showed the dip, so these
passes did not depend on the exit-line path; it covers A2's sub-second restores (unit tests replay A2's lines).

## Product failures (evidence; not my paths, not fixed)

| # | Test | Evidence | Reproducibility | Owner |
|---|---|---|---|---|
| P1 | vn-server `front_join.rs` x3 (:106, :324, :324) | 503 `{"reason":"retry","status":"denied"}` / child layout 202 `pending`. Wave 5 always builds `JoinService` with `ScriptHooks::owner_hooks`; with no `connection.request` handler `on_request` returns `HookError::Failed("no connection.request handler answered")` (hooks.rs:157-161) and the fail policy denies with RETRY_MESSAGE | deterministic (4/4, incl. load 0.65) | server-engineer |
| P2 | vn-it `m1_rtj_chaos_bus` `uds_chaos_ttl_crash`, `inproc_chaos_target_kill_at_half_c` (:214) | honest Cells raise `repl.resolve_fail` / `A3.resolve` on Resolve announcements after a worker death (e.g. Cell 3, entity 65538, sender Cell 2 lease 1, tick ~430); recovery correct (lost [] dup []) | intermittent at every load (0.1-16) | server-engineer (vn-repl Resolve rule / vn-cell-worker announcements) |
| P3 | vn-server `children.rs:138` | expects 8 children, 9 with the wave-5 `services` child | deterministic | server-engineer |
| P4 | vn-server `children.rs:400` auth kill | `bus.version_regression` (B11) `ReceiptKeySet version N is not above N` at services, sims, edge after the auth restart | 3 of 4 runs | server-engineer; network-architect for B11 semantics |
| P5 | vn-kv `fairness.rs:274` | "the hostile resources never reached their limits" (2 s window) | 1 of 4 workspace runs under 16 jobs; 5/5 alone | server-engineer |
| H | vn-it `m1_rtj_chaos_sim`, `sim_chaos` | SIGSEGV x3, SIGILL x1; re-runs pass | host-fault class (Q1) | human (hardware) |

## Changed (tests/ only; no product code, no README, no commit)

- `tests/vn-it/src/server.rs`, `tests/vn-it/src/cluster.rs`, `tests/vn-it/tests/{m1_process,m2_demo,m1_rtj_chaos_bus,
  m1_gap_routing,m1_serialize_always,m1_tick_p99}.rs`, `tests/ci/exit-suites.sh`.

## Deviations

- 1a on the test side (the examples are the subject); 1b counts OFFERING from debug lines (the census line does not).
- Fuzz not run (outside the requested suites). Own crash dumps in `%TEMP%\wsl-crashes` deleted after each run.

## Assumptions / Unknowns

No game facts involved; nothing added to `04-open-questions.md`.

## NEEDS

- NEEDS: server-engineer — P1-P5 above; and report OFFERING entities in `TickStats` / the census line.
- NEEDS: scripting-engineer — freeroam examples: wait for `vn.entities.localPed()` before emitting (Q2), or
  network-architect decides gateway buffering of pre-placement events.
- NEEDS: tooling-engineer — `tools/ci/run-all.sh`: nextest fail-fast hides failures and skips doctests.
- NEEDS: orchestrator — C: drain is RD client traces in `%TEMP%\DiagOutputDir` (VHDX constant); 9.7 GB free at 22:01.
- NEEDS: orchestrator — Q1's quiet-host `sim-stress.sh 30` acceptance run still open (TLC kept load 8-16 all session).
