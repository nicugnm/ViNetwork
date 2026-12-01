# Q2-regress — running report (qa-engineer, wave 5, T3)

Status: FINAL (2026-12-01 20:36). Root cause found and fixed in the live tree; the final report is at the end.

## Task
Attribute the regression of `tests/vn-it/tests/m2_primitives.rs` (4 real tests: P6 and P4, one process and child
layout): 4/4 passed for I1 (I1 "Next pass", 124.4 s), 0/4 for I2 (191.3 s). Client events sent at client frame 150
(~2.5 s after connect) never produce script output; events from frame ~210 on arrive. Find the root cause with
evidence and fix it (I2/R1 areas: apply to the live tree with a regression test; A2's crates: patch as NEEDS).

## State found
- vn-build `/`: 19 GB used of 1007 GB; `/mnt/c`: 2.0 GB free; load average falling (5.4 / 28.7 / 37.7).
- Target dirs present: `H1a-clock` (12 GB, another agent), `N1-tla2` (110 MB).
- At `6aaea1d` the m2_primitives file is the wave-4b version; the passing state (I1 next pass) was never committed,
  so `~/q2/base` is a reference only. Attribution is done by reverting candidate changes inside the frozen live
  snapshot `~/q2/live`.

## Plan
1. Snapshot the working tree (tar, no target/.git) into `~/q2/live`, `git archive 6aaea1d` into `~/q2/base`.
2. Build vn-server, vn-mock-client, vn-cli, vn-adapter-mock and the vn-it test in
   `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/Q2-regress` (debug); reproduce 4/4 failing.
3. Evidence: where does the frame-150 event stop (client send, gateway, authority Cell, `SimScripts::client_event`,
   VM)? Add temporary tracing in the snapshot only.
4. Revert candidate changes one at a time in the snapshot until the tests pass.
5. Fix in the owner's area (or NEEDS patch for A2's crates); re-run on the live tree.

## Progress log
- 16:37 snapshots: `~/q2/live` = working tree (tar, 23 MB, its own scratch git `snapshot-1637` so instrumentation can
  be reverted), `~/q2/base` = `git archive 6aaea1d`. The live snapshot compiles (incl. A2's in-flight edits).
- 16:41 build OK (`vn-cli vn-server vn-mock-client vn-adapter-mock` + vn-it tests, debug, target `Q2-regress`).
- 16:41-16:47 uninstrumented snapshot, all four tests x2 (+1 P4 one-process alone), load average 30-32:
  **3 of 9 failed** (not 4/4): P6 one-process (a `receipt invalid` line missing), P6 child layout (`p6.expired` never
  logged), P4 child layout (`p4.acquire` and `p4.fenced` ok, then nothing for 38 s). The failing case is not always
  the first event: in the P6 one-process failure the **fifth** event (frame 390) is the one lost.
- Evidence so far: in every failure the event reached the sim executor (`events in 6` of 6, gateway
  `events_to_cells 6`, `receipts_minted 6`; P4: `client_events: 1`), no A6 restart/defer/suspend, no VM reload.
  In P4/P6-child the lost output comes *after* an `await` (a `services.call` that has a hard 20 s deadline on the sim
  side, and a 34 s `vn.sleep`), so a task that should resume never does or its output vanishes. Placement timing is
  unchanged vs A1's 13:09 logs (64 cells ~1.2-1.35 s), so "events before placement" is not the cause.
- 16:5x instrumentation (snapshot only): sim intake per event, every script log line at the executor, admission of
  deferrable work, top-level entry outcome, sim-side call task start/result/oneshot, completions drained by pump.
- 16:53-17:00 instrumented runs (3 rounds x 4 tests; the first echo of script text doubled the `prim` lines, so the
  test verdicts of those rounds are void; the traces are not). **Two independent mechanisms found:**
  1. **A6 entry kills (the P6 losses, I2's P4-child "split never finishes").** Four sim entries of `test-prim` ended
     `status=Killed` (wall time 0.44 / 1.40 / 4.49 / 4.60 ms; the sim `standard` class deadline is 4 ms, enforced by
     the process-wide wall-clock watchdog in `vn-runtime-luau/src/watchdog.rs`). A kill drops the task, so the rest of
     the handler never runs: e.g. 14358 killed the resume entry that had just logged `p6.replay.first ok` and sent the
     `replay.again` call (the services node refused it and recorded `val.attest_replay`, but its outcome line never
     came); 14564 killed the wake that would log `p6.cross`. Kills are silent: counted in the monitor and struck
     (3 in 60 s suspends the resource), no log line. The executor stored exactly the lines that were forwarded
     (`stored == fwd` in every run), so the log cursor is not losing lines.
  2. **Events sent before the avatar exists (I2's "no `prim p4` line at all").** 15677 (P4 one process): the gateway
     counted `script_events_in: 1, events_to_cells: 0, inputs_rejected: 1` = `route_to_player_cell` "not placed yet"
     (at-most-once by design). The session bound at 14:57:59.18, the 64th cell was granted at 14:58:01.66, and the
     client sent at frame 150 (~2.45 s after connect). Placement timing is unchanged since A1's 13:09 tree
     (first->64th grant 1.17-1.37 s in one-process runs then and now; A1's own 13:09 run also had `inputs_rejected=1`),
     so this is a test race, not a slowdown.
- 17:02-17:11 kill-decision tracing (seq, flag, time past the deadline, and `/proc/thread-self/schedstat` deltas
  since the entry began; snapshot only). 8 kills in 12 test runs (load average 32-34):
  - one-process (schedstat readable): `since_us=4473 oncpu_us=909 runq_wait_us=3425`, `since_us=6260 oncpu_us=706
    runq_wait_us=5515`, `since_us=4144 oncpu_us=656 runq_wait_us=3597`: each entry used < 1 ms of CPU and was
    killed because the thread sat in the run queue (preempted) past the 4 ms **wall-clock** deadline;
  - child layout (5 kills, `since_us` 4338-6484): schedstat reads 0 there (the sandbox hides `/proc/thread-self`),
    so these are not classified.
  - The flag always held the entry's own seq (no stale-expiry race). The "0.44 ms" kill of the first trace is the
    same thing: `cpu` is measured from `started`, read after `budget.begin` armed the watchdog, so a preemption
    right after `begin` is invisible to `cpu` but counts against the deadline.
  - Code: `vn-runtime-luau/src/vm.rs` `Budget::{begin,check}` + `watchdog.rs` arm a wall-clock deadline
    (`Instant::now() + deadline`); `LuauVm::run` reports `cpu = started.elapsed()` (wall), which the executor also
    uses for the ledger charge and the A6 `Overran` VM restart (`cpu > 4 x deadline`). The docs say CPU:
    `KILL_MESSAGE = "budget: the entry ran out of CPU time"`, "the CPU deadline watchdog" (lib.rs), contracts §5.10
    "Script CPU and memory budgets". Unchanged since `6aaea1d`: a latent bug that host load exposes.
- 17:11-20:00 session paused (usage limit); vn-build restarted meanwhile (snapshots and target dir intact).
  20:01 `/mnt/c` 1.6 GB free; `Q2-regress` 4.8 GB, `~/q2` 57 MB. Idle-host control run started (load 0.00).
- 20:01-20:05 **idle-host control** (load 0.00-0.54, same instrumented snapshot binaries): **8 of 8 passed**, 0 kills,
  `inputs_rejected: 0` everywhere; cell grants 6.5-7.1 ms each (vs 18-25 ms at load 32), so the 64th Cell is granted
  1.41-1.54 s after the session binds (vs 2.0-2.5 s), well before frame 150. At load 32-34 the same binaries failed
  1-3 of 4 per round. **Attribution: no code change of A1 / R1 / I2 is implicated.** Host load (other agents' TLA+,
  builds and tests) is the trigger; it exposes two latent defects that predate them (the wall-clock A6 deadline is
  unchanged since `6aaea1d`; the fixture's fixed-frame send races placement, and placement was as slow on A1's 13:09
  tree). I1's 4/4 and I2's 0/4 are both consistent with this.
- 20:10 fixes written in the LIVE tree (runtime/ = R1's finished area, tests/ = qa):
  `runtime/vn-runtime-luau/src/vm.rs` (deadline confirmed against `CLOCK_THREAD_CPUTIME_ID`, re-armed for the CPU
  time left; entry `cpu` = thread CPU time), `runtime/vn-runtime-luau/Cargo.toml` (`rustix` `time`, Linux only, safe
  API, no new `unsafe`), `runtime/vn-runtime-luau/src/watchdog.rs` (doc), `runtime/vn-runtime-core/src/executor.rs`
  (a kill is logged as a Warn in the resource log), `tests/vn-it/fixtures/prim/src/client/main.luau` (events wait for
  the client's own ped), `tests/vn-it/tests/m2_primitives.rs` (comment), tests in `vm.rs` and `tests/budgets.rs`.
- 20:15-20:25 crate verification on the LIVE tree (target `Q2-regress`, debug):
  - `cargo test -p vn-runtime-luau`: all suites pass, incl. new `vm::budget_tests::{an_entry_kept_off_the_cpu_past_its_deadline_is_not_killed_until_it_used_its_cpu_time, time_off_the_cpu_is_not_charged_to_the_entry}`
    and `budgets::a_kill_is_reported_in_the_resource_log`; the existing `the_real_watchdog_kills_without_fuel`,
    `an_entry_stuck_in_a_builtin_escalates`, `the_watchdog_reports_an_entry_still_stuck_past_the_factor` pass with
    the CPU-time `cpu`.
  - `cargo test -p vn-runtime-core`: 79 passed. `cargo clippy -p vn-runtime-luau -p vn-runtime-core --all-targets
    -- -D warnings`: clean. rustfmt (`--edition 2024`) on every touched file: clean after formatting my two files.
  - Mutation check (snapshot copy): with the old kill decision (`expired` instead of `expired &&
    !self.rearm_if_cpu_left()`) the regression test FAILS at "killed after using almost no CPU time"; without the
    new Warn line `a_kill_is_reported_in_the_resource_log` FAILS. (`time_off_the_cpu_is_not_charged_to_the_entry`
    tests the new CPU measure directly, so it has no "before".)
  - `python3 tools/ci/arch-lint.py`: 0 violations. `cargo deny --offline check licenses bans sources`: ok.
    `Cargo.lock`: only the `"rustix"` edge of vn-runtime-luau added.
- 20:08 A/B under the same synthetic load started: A = the pre-fix (instrumented) snapshot binaries, run directly
  (no cargo, nothing rebuilt), 2 rounds x 4 tests with 34 busy loops (`timeout`-bounded) on the 32-thread host.
- 20:08-20:14 **A (pre-fix, synthetic load: 34 busy loops on 32 threads, load average 34-36): 4 of 8 failed**
  (P4 one-process x1, P4 child x2: a kill each, 5/3/8 of 10 `prim` lines; P6 child x1: `inputs_rejected: 1`, the
  `valid` deposit dropped before placement). 5 kills in 8 runs; the three one-process kills used 0.22-0.28 ms of CPU
  after 3.85-6.53 ms in the run queue.
- 20:15 B build (live tree, fixes in) started.
- 20:15 caution: this cargo uses the build-dir layout (`debug/build/<pkg>/<hash>/fingerprint`), and the snapshot and
  the live tree share artifact paths in one target dir, so freshness is decided by mtimes (Q1 saw the same). A first
  B build (27 s) may have linked stale crates. All 135 workspace fingerprints (`vn-*`, `acme-*`) were removed and B
  was rebuilt from the live tree; the B results below are from that build.
- 20:17-20:22 **B (fixed live tree, clean rebuild, the same synthetic load: 34 busy loops, load average 33-37):
  8 of 8 passed** (m2_primitives x2 rounds, both layouts), 0 kill warnings, `inputs_rejected: 0` in all 8 logs.
  (A: 4 of 8 failed, 5 kills, 1 dropped event.) In these B runs placement finished 1.84-2.12 s after bind, before
  frame 150, so the fixture's wait was not exercised; hence the next step.
- 20:22 P4 now requests its case at frame 30 (0.5 s after start, always before placement), so every P4 run exercises
  the fixture's wait-for-ped guard (`tests/vn-it/tests/m2_primitives.rs`).
- 20:22 rebuild (the P4 schedule change + A2's 20:19 edits to vn-repl/cell-worker, live tree).
- 20:23-20:24 **P4 with the frame-30 request, synthetic load (load 25-38): 4 of 4 passed** (both layouts x2).
  Every run: `/case 1` at frame 30 (~0.45 s after connect), the 64th Cell grant 1.90-2.21 s after bind, the first
  `prim p4.acquire` 0.15-0.21 s after that grant, `inputs_rejected=0`, i.e. the client held the event until its ped
  existed; without the guard the gateway would have dropped it.
- 20:24-20:26 **m3_plugins, synthetic load (load 37-43): 2 of 2 passed** (child layout and one process).
- 20:26-20:33 final build (20:22): all four tests under synthetic load (load 35-42) **4 of 4 passed**; all four
  after the burners stopped (load 34 falling to 15, another agent active) **4 of 4 passed**; m3_plugins (load 8-14)
  **2 of 2 passed**. `cargo test -p vn-runtime-luau -p vn-runtime-core`: 15 suites ok, rustfmt clean.
- 20:35 cleanup: `cargo clean` of `Q2-regress` (`Removed 3995 files, 7.5GiB total`), the target dir and `~/q2`
  (snapshots, logs) deleted, no busy loops left. vn-build `/` 28 GB -> 21 GB used; `/mnt/c` 1.4 GB free (the VHDX
  does not shrink).

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (Q2-regress, qa-engineer, wave 5)

## Result

- **No code change of A1, R1 or I2 caused this.** Two latent defects did, and host load exposes both. The same
  pre-fix binaries pass 8/8 on an idle host. At load average 32-36 they fail 3/9 to 6/12 of the runs, and 4/8 under
  a controlled synthetic load. I1 ran 4/4 and I2 0/4 at different host loads. Both defects exist at `6aaea1d`.
- **Mechanism 1: A6 entry kills measured on the wall clock.** This explains I2's lost P6 outcomes, "P4 child: the
  split case never finishes", and I2's m3 child-layout runs that lost a `plug` line although the call ran. The Luau
  watchdog (`runtime/vn-runtime-luau/src/vm.rs` `Budget`, `watchdog.rs`) kills an entry when its deadline passes on
  the **wall clock** (sim `standard` class: 4 ms). A sim thread kept off the CPU is killed after very little CPU:
  traced kills used 0.22-0.91 ms of CPU and spent 3.4-6.5 ms in the run queue. A kill drops the task, so the rest
  of the handler never runs, and nothing was logged. The executor's A6 `Overran` VM restart (`cpu > 4 x deadline`)
  also used wall time. That is the likely cause of A1's m2_demo "VM restarted ... cpu_ms=17 deadline_ms=4" under
  load. The code and docs promise CPU: `KILL_MESSAGE` "ran out of CPU time", "the CPU deadline watchdog", contracts
  §5.10.
- **Mechanism 2: events sent before the avatar exists.** This explains I2's "no `prim p4` line at all". The
  fixture's client sent at a fixed frame (150, ~2.45 s after connect). Under load the world grants its 64 Cells at
  18-25 ms each (6.5-7 ms when idle), so the avatar exists only 2.0-2.5 s after bind. The gateway drops an earlier
  event by design: `route_to_player_cell` "not placed yet", at-most-once, counted as `inputs_rejected: 1`. Placement
  was just as slow on A1's 13:09 tree, whose run also had `inputs_rejected=1`.
- **Fixes, applied to the live tree:**
  1. `vn-runtime-luau`: on Linux an expired deadline kills only once the thread has used it in CPU time
     (`CLOCK_THREAD_CPUTIME_ID` via rustix's safe, fallible API, so no new `unsafe`). Otherwise the deadline is
     re-armed for the CPU time left, under a new sequence. The entry `cpu` (ledger charge, `Overran` check) is now
     thread CPU time. Other platforms, and any clock error, keep the wall clock.
  2. `vn-runtime-core`: a kill writes one Warn line to the resource log ("... the rest of that handler did not
     run").
  3. `tests/vn-it/fixtures/prim` client: events wait until `vn.entities.localPed()` exists; queued events go out
     1 s apart (attest cap). P4 now asks at frame 30, so every P4 run exercises that guard.
- No patch for A2's crates is needed.

## Items

| Item | State | Regression test / proof |
|---|---|---|
| Root cause of the m2_primitives 0/4 | DONE (wave 5, Q2) | traces above; idle control 8/8; A/B under one synthetic load 4/8 -> 8/8 |
| Fix, runtime (R1's area) | DONE (wave 5, Q2) | `vm::budget_tests::an_entry_kept_off_the_cpu_past_its_deadline_is_not_killed_until_it_used_its_cpu_time` (FAILS with the old kill decision: mutation check), `vm::budget_tests::time_off_the_cpu_is_not_charged_to_the_entry`, `budgets::a_kill_is_reported_in_the_resource_log` (FAILS without the log line) |
| Fix, test race (qa) | DONE (wave 5, Q2) | `p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_{one_process,the_child_layout}` now request at frame 30: 4/4 under load, first outcome 0.15-0.21 s after the 64th grant, `inputs_rejected=0` |
| Re-run on the live tree (>= 2 per layout) + m3_plugins | DONE | below |

## Changed (live tree)

- `runtime/vn-runtime-luau/src/vm.rs`:
  - `thread_cpu()`: `CLOCK_THREAD_CPUTIME_ID` on Linux, `None` elsewhere.
  - `Budget` gains `limit`, `cpu0`, `overrun`, `arm`, `cpu_used` and `rearm_if_cpu_left`.
  - `check()` kills only when the CPU budget is used; `remaining()` counts CPU.
  - `LuauVm::run` reports thread CPU time as the entry's `cpu`.
  - Module doc and the `budget_tests` module.
- `runtime/vn-runtime-luau/Cargo.toml`: rustix with feature `time`, Linux targets only. rustix is already a
  workspace dependency and licence-approved.
- `runtime/vn-runtime-luau/src/watchdog.rs`: doc only.
- `runtime/vn-runtime-luau/tests/budgets.rs`: `a_kill_is_reported_in_the_resource_log`.
- `runtime/vn-runtime-core/src/executor.rs`: the `Killed` arm logs one Warn line.
- `tests/vn-it/fixtures/prim/src/client/main.luau`: the wait-for-ped guard.
- `tests/vn-it/tests/m2_primitives.rs`: P4 requests at frame 30; schedule comments corrected (60 frames/s, not 30).
- `Cargo.lock`: only the `"rustix"` edge of vn-runtime-luau (written by cargo).

## Verified (vn-build, `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/Q2-regress`, debug; real runs)

| Binaries | Conditions | m2_primitives (4 tests) | A6 kills | Events dropped before placement |
|---|---|---|---|---|
| snapshot 16:37 | real load 30-32 | 6 of 9 passed | not traced | not traced |
| snapshot + tracing, round 1 | real load 31-33 | verdicts void (tracing doubled the lines) | 4 `Killed` entries | 1 (`inputs_rejected: 1`) |
| snapshot + kill tracing, round 2 | real load 32-34 | 6 of 12 passed | 8 | 0 |
| same pre-fix binaries | idle (load 0.0-0.5) | **8 of 8 passed** | 0 | 0 |
| A: same pre-fix binaries | 34 busy loops, load 34-36 | **4 of 8 passed** | 5 | 1 |
| B: live tree + fixes (20:16) | 34 busy loops, load 33-37 | **8 of 8 passed** | 0 | 0 |
| final live tree (20:22), P4 at frame 30 | 34 busy loops, load 25-38 | **4 of 4 passed** (P4 only, both layouts x2) | 0 | 0 |
| final live tree (20:22) | 34 busy loops, load 35-42 | **4 of 4 passed** | 0 | 0 |
| final live tree (20:22) | burners stopped, load 34 -> 15 | **4 of 4 passed** | 0 | 0 |

- **Runs per layout on the fixed tree.**
  - P4: one process 6, child layout 6. P6: one process 4, child layout 4. All passed.
  - On the final build alone: P4 4 per layout, P6 2 per layout.
- m3_plugins on the final build: 2 of 2 under load (35-43), 2 of 2 after (load 8-14).
- No test was killed by a signal in any of these runs; every failure was an assertion with a traced cause (cf. Q1).
- Crate tests and lints:
  - `cargo test -p vn-runtime-luau -p vn-runtime-core`: 15 suites ok (79 in vn-runtime-core).
  - `cargo clippy -p vn-runtime-luau -p vn-runtime-core --all-targets -- -D warnings`: clean.
  - `rustfmt --edition 2024 --check` on every touched .rs file: clean.
  - `python3 tools/ci/arch-lint.py`: 0 violations.
  - `cargo deny --offline check licenses bans sources`: ok.
- Mutation check: with the old kill decision, the new Budget test FAILS ("killed after using almost no CPU time");
  without the log line, `a_kill_is_reported_in_the_resource_log` FAILS.
- Not run: clippy/tests of vn-it and vn-server as a whole (vn-server code unchanged; vn-it only test-file edits,
  rustfmt-clean); m2_demo, m2_examples, m1_process; release builds; Windows.

## Deviations

- I did not revert candidate changes one at a time. The evidence pointed away from them. The identical binaries
  pass 8/8 at idle. Both mechanisms trace to code unchanged since `6aaea1d` (budget/watchdog) or to a fixture race
  already visible on A1's 13:09 tree. A controlled A/B under one synthetic load isolates the fixes.
- **Shared-host impact.** For ~20 minutes (20:08-20:29) I ran 34 `timeout`-bounded busy loops to reproduce the load
  that other agents had created earlier. They were stopped and verified gone.
- **Fingerprint pitfall.** The snapshot and the live tree share one target dir (build-dir layout). I removed all 135
  workspace fingerprints and rebuilt B from the live tree, so B used no stale crates.
- **Test-file change (`tests/vn-it/tests/m2_primitives.rs`).**
  - P4 now requests its case at frame 30, deliberately before placement.
  - This makes the test stricter, not weaker: it proves the guard on every run.
  - P4's assertions are unchanged; the P6 schedule is unchanged.

## Assumptions / Unknowns

- No game facts; nothing added to `04-open-questions.md`.
- [ASSUMED] The 10 child-layout kills had no schedstat data (the sandbox hides `/proc/thread-self`). I assume they are
  preemptions like the 6 one-process kills: same overshoot, same load dependence.
- Windows (the real client) keeps the wall-clock deadline; a busy game process may cause the same false kills there.

## README notes (user-facing)

- A script entry's deadline (contracts §5.10) counts the CPU time it used on Linux servers. Time the OS gives to
  other threads is no longer charged, so a loaded host does not kill or restart scripts.
- A killed entry now leaves a warning in the resource's log: `budget: an entry was killed after X ms of CPU
  against its Y ms deadline; the rest of that handler did not run`.
- Known behaviour: the gateway drops `client->sim` events sent before the player's avatar is placed (the first
  ~1.5-3.5 s after joining). Client scripts should wait for `vn.entities.localPed()`.

## NEEDS

NEEDS: security-engineer — review the A6 enforcement change in `runtime/vn-runtime-luau/src/vm.rs` (`Budget`).
  - The per-entry deadline now counts thread CPU time on Linux.
  - An expiry with CPU left re-arms under a new sequence.
  - Unchanged: the wall-clock overrun report, fuel mode, and the wall-clock fallback when the clock fails.
  - New consequence: time a script spends blocked in a host call no longer counts toward its deadline or the
    `Overran` restart. Confirm this is acceptable, given that sim host calls must not block.
NEEDS: runtime-architect — two decisions:
  - Ratify in ADR-0004 §h / contracts §5.10 that "per-entry deadline" means thread CPU time where a per-thread CPU
    clock exists (Linux), and wall time elsewhere.
  - Decide whether the Windows client should use `QueryThreadCycleTime`/`GetThreadTimes`.
NEEDS: network-architect — the gateway silently drops `client->sim` events that arrive before the session's avatar
  is placed (`route_to_player_cell`, `inputs_rejected`).
  - Real clients hit this in the first 1.5-3.5 s after joining.
  - Options: buffer them up to 2 s, as for an unknown authority, or tell the client.
  - The m2_primitives fixture now waits, which hides the drop in tests.
NEEDS: qa-engineer (next pass) — two follow-ups:
  - Give the m2_demo fixture (sends at frame 240 = 4 s; child-layout placement took 3.2-3.6 s on A1/A2's loaded
    runs) the same wait-for-ped guard.
  - Re-run m2_demo, m2_examples and m1_process under load with the runtime fix: A1's m2_demo
    "VM restarted ... cpu_ms=17" is the wall-clock `Overran` path this fix removes.
NEEDS: orchestrator — three housekeeping items:
  - Record the load average next to every vn-it result: on this host the e2e suites are load-sensitive.
  - An untracked 0-byte `typescript` file (created 16:25, before this task, not mine) sits in the repo root; keep it
    out of the next commit.
  - `/mnt/c` has 1.4 GB free.
