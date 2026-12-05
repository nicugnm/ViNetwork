# C2-budgets — running report (client-engineer, wave 8, T2->T3)

Status: FINAL (2026-12-03 06:05). Final report at the end.

## Task
Gate `tests` step red on `vn-client-core::script_budgets script_time_above_the_2_ms_frame_budget_is_deferred_then_throttled`
(`(entries_killed, escalations)` = `(1, 0)` / `(2, 0)` instead of `(0, 0)`), only inside the full-workspace nextest run
(QA7-exit). Reproduce, find the cause with evidence, fix at the root (product or test), regression test, gate green.
Owned: `runtime/vn-runtime-luau/src/{vm,watchdog}.rs` + tests, `client/core/vn-client-core/tests/script_budgets.rs` (+ harness).
Target dir: `server`.

## Progress log
- docs read: AGENTS.md, wave7 README, QA7-exit; code read: vm.rs `Budget`, watchdog.rs, the test.
- vn-build: 32 vCPUs = i9-14900K (hybrid: 8 P-cores x2 HT + 16 E-cores; the guest sees 16 cores x 2), kernel
  6.18.33.2-microsoft-standard-WSL2, `CONFIG_PARAVIRT_TIME_ACCOUNTING` NOT set and `/proc/stat` steal = 0: the guest's
  per-thread CPU clock (`CLOCK_THREAD_CPUTIME_ID`, what the Luau deadline measures) includes time the Hyper-V host
  takes the vCPU away, and the same loop costs more CPU time on an E-core than on a P-core. `/` 7.3 GB used, target
  `server` gone (cold after compaction).
- Two candidate causes: (A) the W6secu-14 wall backstop (16 x 8 ms = 128 ms wall) kills a 4 ms entry that was starved;
  (B) the thread CPU clock charges the burn >= 8 ms (one-shot calibration at P-core/idle speed, burn on an E-core or
  under host steal: needs only a 2x slowdown). The executor's kill log line names the entry's CPU time: (A) < 8 ms,
  (B) >= 8 ms.
- Test diagnostics added (kept: they make the failure self-explaining): calibration (iterations, CPU), hog monitor row
  (entries, cpu, peak entry, kills, deferred) and the host's warn/error lines for the hog in every assertion message.
- Cold build of all workspace test binaries started (target `server`, 16 jobs).
- 05:26-05:29 cold build of the workspace test binaries (target `server` uses cargo's new build-dir layout: test
  binaries under `debug/build/<pkg>/<hash>/out/`), `/` 19 GB.
- 05:29-05:32 run1 = the gate's tests step (`cargo nextest run --workspace --no-tests=pass --no-fail-fast`, 32
  threads), load 1-min up to ~6: 2195 run, 2194 passed, 1 failed, 53 skipped. script_budgets PASSED (0.18 s, test
  778/2195). The failure is NOT mine: `vn-server::children auth_kill_keeps_every_session_and_its_avatar` (90 s,
  `server/vn-server/tests/common/mod.rs:381` "the world did not start ... edge did not become ready"); other wave-8
  agents have `core/vn-repl/src/authority.rs` and `server/vn-server/tests/children.rs` modified in the tree.
- 05:3x run2: full nextest again + a loop running the throttle test (its own process, one at a time) for the whole
  run, to sample it under the full-run contention many times with the new diagnostics.
- 05:33-05:35 run2/run3 of the full nextest could not build: another wave-8 agent's in-progress change
  (`AuthorityFetch` gained a `claim` field: `core/vn-repl/src/wire.rs:146`, `core/vn-bus/src/testing.rs:479` E0063).
  Not mine; worked around with a contention harness instead (next entry).
- 05:35-05:39 contention run c1 (`scratchpad/contend.sh`): every prebuilt test binary of target `server` (228, from
  run1), 32 at a time, each `--test-threads 4`, cwd in a scratch dir, while the throttle test loops in its own process
  (the run1 binary + my diagnostics). Load 1-min peaked 17.3 (1023 threads). **REPRODUCED: 13 FAIL / 1222 runs**, all
  in the high-load phase (runs 17-258). Every failure is a **CPU-time kill, not the wall backstop**: the executor's
  kill lines say "killed after 8.27 / 8.30 / 8.31 / 8.35 / 8.36 / 8.40 / 8.86 / 9.80 ms of CPU against its 8.00 ms
  deadline" (a backstop kill would report < 8 ms of CPU). Calibration under the same load: 200k iterations took
  12.6-20.9 ms of CPU, giving 38k-63k iterations for "4 ms"; the killed entries used >= 2.0-2.45x that. One run
  (r103) got 3 kills -> the hog was suspended. So: QA7's first suspect (W6secu-14 backstop) is REFUTED for this
  failure; cause = the burn's CPU cost varies by more than the test's 2x margin (4 ms target vs 8 ms kill) between
  the one-shot calibration and the run, on this host under load (hybrid P/E cores + Hyper-V time the guest's thread
  CPU clock counts as running, `CONFIG_PARAVIRT_TIME_ACCOUNTING` off). The product enforced its contract (kill at
  >= 8 ms of thread CPU time) correctly.
- Fix, part 1 (TEST, the root cause of the gate failure): `script_budgets.rs` throttle test keeps every assertion
  unchanged but changes the hog's shape from 2 timers x 4 ms (2 x margin to the 8 ms kill) to 16 timers x 0.5 ms
  (same 8 ms per firing frame = same `unthrottled` 4 ms/frame; 16 x margin to the kill; 4 x margin over the 2 ms soft
  budget). The kill threshold stays covered by the endless-entry test (kill frame >= ENTRY_HARD_DEADLINE). Calibration
  is a `Calibration` struct; failure messages (and stderr) carry calibration, hog counters and the host's kill lines.
- Fix, part 2 (PRODUCT hardening asked by the brief; NOT the cause of this failure): the W6secu-14 wall backstop could
  by construction kill an entry whose thread waited > 15 x the deadline in the run queue (a starved, not a blocked,
  thread: the host's load, not the script). `vm.rs` now charges the backstop with wall time minus the thread's
  run-queue wait (`/proc/thread-self/schedstat` field 2, per-thread fd opened once, `pread` ~155 ns vs
  clock_gettime(THREAD_CPUTIME) ~116 ns measured on vn-build); blocked and running time still count, so W6secu-14's
  bound on a blocked entry is unchanged. Unreadable (non-Linux, sandbox without /proc) = every moment counts (= the
  wave-7 behaviour). Tests: `an_entry_waiting_for_a_cpu_past_the_backstop_is_not_killed_until_it_used_its_cpu_time`,
  `only_the_run_queue_wait_is_left_out_of_the_backstop` (a test-only seam adds a run-queue wait the kernel did not
  see), `the_run_queue_wait_is_read_from_the_kernel_and_excludes_sleep` (real kernel). `cargo test -p
  vn-runtime-luau --lib`: 21 passed. Mutation (backstop counting every moment again): the two seam tests FAIL
  ("killed by the backstop after 80.16 ms spent waiting for a CPU (cpu used 45.8 us)"; "killed after 64.43 ms: the
  run-queue half was charged to the 64 ms backstop"); restored (cmp OK).
- 05:4x contention run c2: same harness, the loop alternates A = old test shape (2 x 4 ms) and B = new shape, both
  built with the new product code.
- 05:42-05:46 contention run c2 (232 prebuilt binaries, 32 at a time; load 1-min up to 11.7, 1135 threads; the loop
  alternates A = OLD shape (2 x 4 ms) and B = NEW shape (16 x 0.5 ms), both with the new product code):
  **A 21 FAIL / 671, B 0 FAIL / 671.** Every A failure is the kill assertion (line 212) with CPU-time kills at
  8.25-8.43 ms of CPU, so the product hardening alone does not (and should not) change this failure; the test shape
  does. Idle B run: used 121.8 ms in 120 frames (unthrottled 480 ms), 58 frames over budget, 229 entries, peak entry
  0.81 ms (calibrated 0.5 ms), 0 kills, 43,776 deferrals.
- Observation (not mine, runtime-core): repeating VM timers re-arm on their period grid whatever happened to the
  previous wake (`scheduler.rs` ~264-282), and a throttled resource's wakes go to the executor's `deferred` queue,
  which every `begin_tick` drains and re-defers (`executor.rs` `begin_tick` / `run_deferrable`). For a resource whose
  timer load stays above its class ceiling the backlog grows without a cap (here 229 of ~960 firings ran in 120 frames;
  43,776 re-deferrals = O(queue) host work per tick, not charged to the script). NEEDS to the runtime owner.
- 05:5x checks on my crates (target `server`, load 0.6-2.1): `cargo fmt --check -p vn-runtime-luau -p
  vn-client-core` clean; `cargo clippy --no-deps -p vn-runtime-luau -p vn-client-core --all-targets -- -D warnings`
  clean (without `--no-deps` it stops in `vn-repl`, another agent's in-progress code: `unnecessary_sort_by`-style
  lints at vn-repl ~217, not mine); `cargo test -p vn-runtime-luau -p vn-client-core`: vn-client-core 56 + 9 + 10 + 2
  + 2 + 16 = 95 passed, vn-runtime-luau 21 + 10 + 2 + 6 + 8 + 16 + 5 + 15 + 8 + 4 + 3 + 5 = 103 passed, 0 failed.
- 05:5x gate started: `sh tools/ci/run-all.sh --quick` (target `server`, CARGO_BUILD_JOBS=16), log ~/c2/gate1 in vn-build.
- 05:50-05:55 gate1 `sh tools/ci/run-all.sh --quick` (target `server`, 16 jobs; load 1-min peak 12.5, 1406 threads,
  `/` 25 GB): rc=1. passed: environment toolchain-pin ci-scripts lint-selftests spdx d3dx9-include receipt-ts
  cargo-deny arch-lint. FAILED: fmt clippy tests doctests deploy-validation, **all on other agents' in-progress
  files, none on mine**: fmt diffs in core/vn-bus/src/msg/authority.rs, core/vn-repl/src/{authority,checkpoint,lib,
  walk}.rs, server/vn-cell-manager/src/bus.rs; clippy `core/vn-repl/src/equivocation.rs:217` (sort_by_key);
  doctests/deploy-validation: `server/vn-plugin-host/src/{host.rs:755,worker.rs:345}` non-exhaustive match on new
  `FromWorker::Sealed` / `ToWorker::Seal` (runtime/vn-plugin/src/ipc.rs edited in the tree). **tests step: 2207 run,
  2205 passed, 2 failed, 53 skipped; both `script_budgets` tests PASSED** (750 and 789/2207). The 2 failures:
  `vn-proto::registry_vn_repl bus_framed_schemas_are_the_vn_repl_wire_types` ("repl.AuthorityFetch version": the
  in-progress `AuthorityFetch` change) and `vn-server::children worker_kills_restore_the_same_entities_twice_...`
  (154 s; QA7 product finding 1/3, authority group).
- 05:56 run4: the gate's tests step again with the new-shape loop alongside.
- 05:56-06:02 run4 / run5 (the gate's tests step again): the workspace did NOT build either time because of other
  agents' in-progress edits (`server/vn-server/src/plugins.rs:452` missing `exec_memory`, `supervisor.rs:886`
  `grant_table`). The new-shape loop alongside (one process at a time, under other agents' builds, load 1-min up to
  19.8): 95 + 132 PASS, 0 FAIL.
- 06:04 cleanup: ~/c2 binaries/bench removed (2.9 MB of logs left); `/` 26 GB.

# FINAL REPORT (C2-budgets, client-engineer, wave 8)

## Result
- Reproduced the gate failure (contention harness c1: 13/1222; c2: 21/671). Cause, with evidence: **CPU-time kills,
  not the W6secu-14 wall backstop**. Every kill line reads "killed after 8.25-9.80 ms of CPU against its 8.00 ms
  deadline". The test's 4 ms entries (one-shot calibration, 2 x margin to the 8 ms kill) cost 2.0-2.45 x their
  calibrated CPU under the full-run load on this host (hybrid i9-14900K, WSL2 guest CPU clock counting Hyper-V time,
  `CONFIG_PARAVIRT_TIME_ACCOUNTING` off). The product enforced its contract correctly; QA7's first suspect is refuted.
- Fixed at the root in the TEST: same assertions, workload 16 x 0.5 ms instead of 2 x 4 ms (same 8 ms per firing frame;
  16 x margin to the kill, 4 x over the soft budget); failures and stderr now carry calibration, hog counters and the
  host's kill lines. Same contention, same product code: old shape 21 FAIL / 671, new shape 0 FAIL / 671.
- PRODUCT hardening the brief asked for (the backstop could falsely kill by construction, though it did not here): the
  backstop now charges wall time minus the thread's run-queue wait (`/proc/thread-self/schedstat`), so a starved
  entry is not killed by it; blocked time still counts (W6secu-14's bound kept). Unreadable -> wave-7 behaviour.

## Changed
- `runtime/vn-runtime-luau/src/vm.rs` (run_queue_wait, Budget wait0/backstop/wall_charged, docs, 3 new tests + seam)
- `client/core/vn-client-core/tests/script_budgets.rs` (Calibration, HOG_TIMERS/HOG_ENTRY, diagnostics)
- `instruction/handoff/wave8/C2-budgets.md` (this report). The harness `tests/common/mod.rs`: touched and reverted.

## Verified
- See the log above: fmt / clippy --no-deps -D warnings clean on both crates; 95 + 103 tests passed; mutation of the
  backstop fix -> both new seam tests FAIL, restored (cmp OK); c1/c2 contention numbers; gate1 tests step: both
  script_budgets tests PASS in the full-workspace nextest (2207 run, 2205 passed); the step is red only on
  `vn-proto::registry_vn_repl ...AuthorityFetch version` and `vn-server::children worker_kills_...` (other agents'
  in-progress work / QA7 finding 1). The whole gate could not go green: fmt/clippy/doctests/deploy-validation fail
  on other agents' in-progress files; runs 4-5 did not build (same reason).

## Assumptions / Unknowns
- [ASSUMED] Which share of the 2.0-2.45 x comes from E-core placement and which from Hyper-V time counted as the
  guest thread's CPU is not observable from the guest; the fix does not depend on it.
- [UNKNOWN] Whether Landlock-confined children can read `/proc/thread-self/schedstat` (expected: no, so the
  child layout keeps the wave-7 backstop). Not added to 04-open-questions.md (not my file): proposed below.

## NEEDS
- server-engineer + security-engineer: the backstop fix needs `/proc/thread-self/schedstat` per executor thread; under
  Landlock (all child kinds) it is closed, so script children keep counting run-queue waits. Pre-open it per executor
  thread before `restrict_self` (I can add a `vn_runtime_luau` export if lib.rs is opened to me) or allow it, and keep
  `pread64` in the script-child seccomp allow-list.
- chief-architect: Windows has no per-thread CPU clock in `vm.rs` (`thread_cpu()` = None), so on the real game client
  the 8 ms entry deadline is WALL time and preempted entries are killed on a loaded PC (Q2-regress, unfixed there).
  Proposal: a `QueryThreadCycleTime` clock (windows-sys + an ADR-0001 §6 unsafe allow-list entry). Log as a new Q.
  Also record in ADR-0004 §h that the backstop counts wall time minus run-queue wait where Linux reports it.
- scripting-engineer (runtime-core): repeating timer wakes of a throttled resource pile up without a cap in
  `Executor.deferred` and are re-deferred every tick (43,776 re-deferrals for 229 runs in 120 frames here).
- runtime-architect: the watchdog's overrun report is wall time since the last arm; a starved entry could trip it
  once a production overrun hook exists (none is installed today). The hook should check the thread's CPU first.
- orchestrator: re-run `sh tools/ci/run-all.sh --quick` once the in-progress wave-8 edits (vn-repl, vn-bus,
  vn-cell-manager, vn-plugin, vn-plugin-host, vn-server) build. My part showed green in gate1.

## README notes
- Client/server script budgets: the wall-clock backstop (16 x deadline) no longer counts time an entry's thread
  waited for a CPU (Linux, where /proc is readable). No README edit by me.
