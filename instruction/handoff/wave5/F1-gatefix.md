# F1-gatefix — running report (server-engineer, wave 5, T2→T3)

Status: FINAL (2026-12-01 23:08). The final report is at the end of this file.

## Task
Fix the product failures QA5 found (QA5-exit.md), each at its root with a regression test, without weakening tests:
- P1 `server/vn-server/tests/front_join.rs` x3: joins through front get 503 retry / 202 pending. No
  `connection.request` handler → hook must be absent; a handler that fails → fail policy. Test both.
- P3 `children.rs:138` hard-coded 8 children (9 with services; +plugin host with `[plugins]`): derive from the plan.
- P4 `children.rs:400` receipt key-set version repeats across auth restarts (B11 `bus.version_regression`).
- P5 `vn-kv/tests/fairness.rs:274` hostile resources miss limits within 2 s under 16 jobs.
- `tools/ci/run-all.sh`: nextest `--no-fail-fast`, always run doctests; shellcheck clean.
Then the full gate and `tests/ci/exit-suites.sh m1`.

OWNED: server/vn-server (hooks.rs, roles/auth.rs, receipts.rs, tests/), server/vn-auth, server/vn-kv,
tools/ci/run-all.sh. NOT: vn-repl, vn-cell-worker, vn-cell-manager, vn-bus.
Target dir: `$HOME/.cache/vinetwork/target/gate`.

## State found (22:03)
- Read AGENTS.md, wave5 README, wave4 env brief, Q1-simcrash, QA5-exit.

## Plan
1. Read hooks.rs / front.rs / hook_lane.rs / vn-auth JoinService + ADR-0004 §d.4/§d.4.1 → P1.
2. children.rs + plan.rs → P3. receipts.rs / roles/auth.rs + ADR-0012 → P4.
3. vn-kv fairness test → P5. run-all.sh → gate fix.
4. Per crate: test, clippy, fmt. Then full gate + exit-suites m1.

## Progress log
- 22:03 documents read.
- 22:15 root causes (reading code + QA5's kept logs in `target/gate/tmp/`):
  - P1: `JoinService` already models J3's "configured hook" as `Option<hook>`; wave 5 installs `ScriptHooks` /
    `LaneHooks` unconditionally, so a world with no resource able to register `connection.onRequest` (service side +
    `connection.hook` grant) gets "no handler answered" → fail closed. Same root for `connection.waitlist` (a full
    world would wait-list instead of `world_full`, J4). Child layout: the services child of a world without resources
    never serves the HookHost queue → 20 s → 202 pending.
  - P4: NOT a version repeat across restarts (versions are `max(persisted+1, wall ms)`; the regressing version equals
    the NEW auth's first signature, e.g. 1796150981385 = 18:49:41.385, the new auth's start). The new auth sends the
    same version twice on one link, 1 s apart: `roles/auth.rs` takes `links = bus.links()` (→ `live`), then
    `due()` re-signs (fsync of the version file: ms), then `broadcast_keyset` enumerates `bus.links()` AGAIN; a link
    that connected in between is marked + sent version V, then `retain_links(&live)` forgets it (stale snapshot), and
    the next 1 s tick treats it as a new link and sends `current()` = V again → B11 at the receiver. Happens when
    all verifiers connect to a freshly started auth at once (restart), hence 3/4.
  - P5: limits are 200 writes/s burst 400 per resource; the rate limiter only trips once a resource drained its
    400-token burst faster than the refill, i.e. after 400/(T-200) s at T writes/s; under 16 jobs T drops and 2 s is
    not enough. The test then measures latencies while the hostile resources are NOT at their limits.
- 22:12-22:24 fixes written (details in the final report): vn-auth `HookError::NotConfigured` /
  `HookOutcome::NotConfigured`, `WaitlistHook` → `Result<i32, HookError>`, `rank_with_hook` → `Option<i32>`;
  vn-server `hooks::{configured_in, presence, never, always, channel_with}`, hook lane `HookReply::NotConfigured`,
  wiring in dev.rs / child.rs; `KeySetAuthority::pass` (one snapshot) + `roles/auth.rs::send_keysets`;
  `plan::{children, child_name}` (supervisor uses them), `Server::planned_children` in the tests; vn-kv fairness
  pressure gate; run-all.sh `--no-fail-fast` + `doctests` step.
- 22:17-22:20 front_join 4/4 PASS (load 0.2): incl. the child layout and the new configured-hook test.
- 22:24 fmt clean, clippy -D warnings clean (vn-server, vn-auth, vn-kv, all targets); `cargo test -p vn-auth -p
  vn-kv`: 178 passed, 0 failed, 1 ignored (the redb fsync timing test, ignored by design); shellcheck 0.9.0 +
  `sh -n` clean on run-all.sh.
- 22:25 fairness under 32 busy loops (100 % CPU, harsher than the gate): limits reached after 2.38-3.79 s (the old
  2 s window would have failed every time: root cause confirmed), refusals continued in the window (2,709-15,140),
  but the debug latency budget failed (polite p99 76-102 ms > 60 ms) 3/3: CPU starvation, not a fairness defect.
  Under 16 busy loops (load 13-14, the gate's level): 4/4 PASS, limits after 0.87-0.91 s, polite p99 20.7-25.2 ms.
- 22:27 shellcheck 0.11.0 (GitHub release, sha256 matched the published asset digest, in `~/scratch-f1/sc11`) and
  0.9.0: run-all.sh clean.
- 22:27 auth-kill x5 + the two P3 tests running (background, sequential). Runs 1-2 PASS (load 8.2 → 1.6).
- 22:29 `cargo test -p vn-server --lib`: 115 passed, 0 failed (load 1.6); `cargo check -p vn-front --tests` ok (its
  tests implement `ConnectionHook`; `HookError` is `#[non_exhaustive]`, the new variant breaks nothing).
- 22:27-22:35 children.rs (debug): `auth_kill_keeps_every_session_and_its_avatar` 5/5 PASS (loads 8.2 → 0.2; the
  test fails on any security event, so no `bus.version_regression`; QA5 had 3/4 FAIL);
  `worker_kills_restore_the_same_entities_twice_and_the_recovered_world_stays_durable` PASS (152.7 s, load 0.2-0.6);
  `killing_the_supervisor_kills_every_child` PASS (load 0.6).
- 22:38-22:42 full gate run 1 (`gate.sh`: run-all.sh, `gate` target, CARGO_BUILD_JOBS=16; `/` 43 GB used, `/mnt/c`
  9.2 GB free; load 0.03 → peak 8.66 → 3.07) rc=1: every step passed except `tests` = nextest 2042 run, 2041
  passed (3 slow), 1 failed, 51 skipped (177.9 s); the 1 = `vn-it::m1_rtj_chaos_bus uds_chaos_ttl_crash` (QA5's P2,
  vn-repl/vn-cell-worker, not mine). `doctests` ran after that failure (the run-all.sh fix): 40 suites, 0 failed.
  `deploy-validation` SKIPPED: MY wrapper did not source `~/.profile`, so `~/.local/bin` (hadolint, kustomize,
  kubeconform, docker) was not on PATH. All of P1/P3/P4/P5's tests passed inside it (front_join 4/4, children incl.
  auth kill and worker kills, vn-kv fairness 2/2).
- 22:44-22:48 gate run 2 (login PATH; load 0.50 → peak 7.80 → 1.57) rc=1: passed environment, toolchain-pin,
  ci-scripts, lint-selftests, spdx (927 files, 0), d3dx9-include (18, 0), receipt-ts (52/52), fmt, clippy, doctests
  (40 suites, 0 failed), cargo-deny (advisories/bans/licenses/sources ok), arch-lint (42 crates, 0), deploy-validation
  (`deploy/check.sh`: 0 failed, 0 skipped), release-build, dyn-deps (11 artefacts, 0); FAILED tests = nextest 2042
  run, 2041 passed (3 slow), 1 failed (`uds_chaos_ttl_crash`, P2 again), 51 skipped (178.1 s).
- 22:50 `exit-suites.sh m1` started (background; load 0.20; debug vn-server 22:48:06 is the newest binary, built by
  the gate's deploy-validation step from this tree). m1-vn-it (22:50-22:53, load 0.2-1.7): edge_chaos 6/6 (+1
  ignored), gap_routing 2/2, quarantine 2/2, rtj_chaos_bus 6/6 (+1 ignored; P2's `uds_chaos_ttl_crash` passed this
  time), serialize_always 1/1, store_latency 2/2, tick_p99 0 run (4 ignored in debug by design); `m1_rtj_chaos_sim`
  KILLED by SIGSEGV (signal 11) → Q1's host-fault class at light load; re-run after m1-process.

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (F1-gatefix, server-engineer, wave 5)

## Items

| Item | State | Root cause | Regression tests |
|---|---|---|---|
| P1 `front_join.rs` x3 (503 retry / 202 pending) | DONE (wave 5, F1-gatefix) | J3 binds the fail policy to a *configured* hook and `JoinService` already models absence as `hook: None`, but wave 5 installs `ScriptHooks` / `LaneHooks` unconditionally; with no handler the bridge answered "no handler answered" (an error) → fail closed. Same root for J4 (a full world wait-listed instead of `world_full`). Child layout without resources: nobody served the queue → 20 s → pending | `vn-server::front_join` 3 x (failed 4/4 in QA5, pass now: no hook resource → admitted); new `a_configured_hook_decides_joins_through_front_and_a_failing_one_fails_closed` (hook accepts, denies with its message, a throwing handler → `retry` 503); `hooks::tests::without_a_hook_resource_the_bridge_is_not_configured_and_with_one_a_silent_handler_fails`, `hooks::tests::a_hook_is_configured_by_a_service_side_resource_approved_for_connection_hook`, `hook_lane::tests::an_unconfigured_services_node_answers_not_configured_across_the_lane`; vn-auth `join_flow::an_unconfigured_hook_is_no_hook_and_a_failing_configured_hook_fails_closed` (both policies, F-1 history untouched, J4 world_full vs wait-list), `hook::tests::an_unconfigured_hook_admits_and_a_failing_configured_hook_meets_the_fail_policy`, `capacity::tests::hook_ranks_and_failures_rank_last` (extended) |
| P3 `children.rs:138` (8 children) | DONE (wave 5, F1-gatefix) | hard-coded count; the services child (and `front` / `plugins` when configured) changed it | `plan::children(&RunConfig)` + `plan::child_name` are now THE plan (the supervisor's `all_children` and child naming call them); `children.rs` compares with `Server::planned_children()` (count and `vn admin status` names) in `worker_kills_restore_...` and `killing_the_supervisor_kills_every_child`; unit `plan::tests::the_plan_has_services_one_sim_per_worker_and_front_only_when_bound` |
| P4 `children.rs:400` (`bus.version_regression`, B11) | DONE (wave 5, F1-gatefix) | NOT a version repeat across restarts (versions are `max(persisted + 1, wall ms)`, persisted with fsync + rename; QA5's kept logs show the regressing version = the NEW auth's first signature on the receiver's link to the new auth, 1 s apart). The auth tick took `links = bus.links()` (pruning set), re-signed (fsync), then `broadcast_keyset` enumerated `bus.links()` again: a link that connected in between got V, was pruned as "not live", and got V again as a "new link" next tick. An auth restart is exactly when every verifier connects at once | `KeySetAuthority::pass(&[link], now)` is the only send path (one snapshot: broadcast if due, else current to links that lack it, prune by that same snapshot; `mark_sent`/`retain_links` private/removed); `roles/auth.rs::send_keysets` used by the tick and by key announcements. Unit `receipts::tests::every_verifier_link_gets_each_key_set_version_once_through_restarts_and_reconnects` (a B11 receiver model over two authorities on one version file); integration `children::auth_kill_keeps_every_session_and_its_avatar` 5/5 + 2 gate runs PASS (QA5: 3/4 FAIL) |
| P5 `vn-kv` fairness (limits not reached in 2 s) | DONE (wave 5, F1-gatefix) | per-resource limit 200 writes/s burst 400: the bucket runs dry only after 400/(T-200) s at T writes/s; under load T drops and the fixed 2 s from the start measured latencies before the hostile resources were at their limits | `hostile_run` now has a pressure gate: the window opens only when EVERY hostile resource has been refused at its limit (deadline 60 s, failure names the per-resource refusals), the hostile writers continue through the window, and the test asserts refusals DURING the window; budgets unchanged. Under 32 busy loops the gate opened after 2.38-3.79 s (the old 2 s window fails there every time) |
| run-all.sh fail-fast + doctests | DONE (wave 5, F1-gatefix) | nextest stopped at the first failure and `|| return 1` skipped doctests | `--no-fail-fast` (nextest and the `cargo test` fallback); doctests are their own `doctests` step that runs whatever `tests` did; header/help range/skip list updated; `sh -n`, shellcheck 0.9.0 and 0.11.0 clean. Proven in both gate runs: `tests` failed and `doctests` still ran (40 suites, 0 failed) |

## What "configured" means now (P1, for the ADR owner)

- Configured = the world's CURRENT resources (the hub's generation, so reloads count) include a resource with a
  service side whose approval contains `connection.hook` — the only grant under which the runtime binds
  `connection.onRequest` / `onWaitlist` (service side only). `vn_server::hooks::configured_in`.
- Not configured → the bridge answers `HookError::NotConfigured` at once → `HookOutcome::NotConfigured`: the join
  proceeds as without step 4 (no fail policy, nothing recorded for F-1); a full world answers `world_full` (J4).
- Configured → everything else (resource not started / failed to start, handler throws or never registered, full
  queue, script side gone, services child unreachable) is a failure of a configured hook → fail policy.
- Child layout: the services child decides and replies `HookReply::NotConfigured` over the hook lane; a world with
  `resources/` that could not be read counts as configured (fail closed); without a reachable services child `auth`
  cannot know and fails (fail policy), as before.
- A `NotConfigured` answer from the (script-domain) services child grants nothing an `Accept` would not.

## Implemented vs remaining

- Implemented: all five items above, with tests; `vn-auth` API: `HookError::NotConfigured`,
  `HookOutcome::NotConfigured`, `WaitlistHook::on_waitlist -> Result<i32, HookError>` (was `String`),
  `rank_with_hook -> Option<i32>`; `vn-server`: `hooks::{Presence, configured_in, presence, never, always,
  channel_with, ScriptHooks::configured}`, `HookReply::NotConfigured`, `KeySetAuthority<L = LinkId>::pass`,
  `plan::{children, child_name}`.
- Remaining / not mine: QA5's P2 (`uds_chaos_ttl_crash`, `repl.resolve_fail` A3.resolve) failed in both gate runs:
  vn-repl / vn-cell-worker, another engineer. QA5's "report OFFERING entities in TickStats / census" is
  vn-cell-worker (not in my paths): NOT DONE.

## Commands (real output; target `gate`; load = 1-min average)

| Command | Result | Load |
|---|---|---|
| `cargo test -p vn-auth -p vn-kv` | 178 passed, 0 failed, 1 ignored (redb fsync timing test, ignored by design) | 0.4-1.1 |
| `cargo test -p vn-server --lib` | 115 passed, 0 failed | 1.6 |
| `cargo test -p vn-server --test front_join` | 4 passed (122.9 s) | 0.2 |
| `cargo clippy -p vn-server -p vn-auth -p vn-kv --all-targets -- -D warnings`; `cargo fmt ... --check` | clean; clean | 0.3 |
| vn-kv fairness `wall_clock_mem` under 32 busy loops (100 % CPU) x3 | limits reached after 2.75 / 3.79 / 2.38 s; window refusals 10,185 / 2,709 / 15,140; FAIL x3 on the unchanged debug budget (polite p99 83.4 / 102.0 / 76.2 ms > 60 ms) | 3.5-13.6 |
| same under 16 busy loops x4 | PASS x4: limits after 0.87-0.91 s, polite p99 20.7-25.2 ms, checkpoint p99 21.8-29.6 ms | 13.2-14.1 |
| `children` `auth_kill_keeps_every_session_and_its_avatar` x5 | 5/5 PASS | 8.2 → 0.2 |
| `children` worker kills (P3) / supervisor kill (P3) | PASS (152.7 s) / PASS | 0.2-0.6 |
| `shellcheck` 0.9.0 and 0.11.0 (sha256 = GitHub's published asset digest), `sh -n` on run-all.sh | clean | — |
| gate run 1 (`sh tools/ci/run-all.sh`, 22:38-22:42) | rc=1: tests 2042 run / 2041 passed / 1 failed (`uds_chaos_ttl_crash`, P2) / 51 skipped; doctests 40 suites 0 failed; deploy-validation SKIPPED (my wrapper's PATH, see log); all else pass | 0.03 → 8.66 |
| gate run 2 (22:44-22:48, login PATH) | rc=1: every step passed (environment, toolchain-pin, ci-scripts, lint-selftests, spdx 927/0, d3dx9 18/0, receipt-ts 52/52, fmt, clippy, doctests 40/0, cargo-deny ok, arch-lint 42/0, deploy-validation 0 failed 0 skipped, release-build, dyn-deps 11/0) except tests: 2042 run, 2041 passed, 1 failed (`uds_chaos_ttl_crash`, P2: `repl.resolve_fail` A3.resolve, Cell 3 / sender Cell 2 lease 1), 51 skipped | 0.50 → 7.80 |
| `sh tests/ci/exit-suites.sh m1` (22:50-23:03) | rc=1: m1-vn-it edge_chaos 6/6, gap_routing 2/2, quarantine 2/2, rtj_chaos_bus 6/6 (P2 passed this time), serialize_always 1/1, store_latency 2/2, tick_p99 4 ignored in debug by design, **rtj_chaos_sim killed by SIGSEGV** (host-fault class, Q1); m1-build ok; m1-process **20/20 PASS** (609.96 s, release vn-server built by gate run 1 from this tree): worker kill back after 1.41 s (RTO 8 s), durability kill back after 1.06 s, auth kill ready after 51 ms with 0 census differences, cm / store kills same 8 entities back after 1.97 / 2.02 s | 0.14-1.67 |
| re-run `cargo test -p vn-it --test m1_rtj_chaos_sim` (23:05) | 2 passed (46.9 s) | 0.14-0.93 |

Disk: `/` 43 GB used; `/mnt/c` 9.2 → 9.0 GB free. Crash dumps of my runs in `%TEMP%\wsl-crashes`: 9 deliberate aborts
(plugin-worker SIGABRT, vn-server seccomp SIGSYS tests) deleted; the m1_rtj_chaos_sim SIGSEGV core (12 MB,
`wsl-crash-1796158357-490-...m1_rtj_chaos_sim-...-11.dmp`) kept for Q1's hardware triage. shellcheck 0.11.0 is in
vn-build `~/scratch-f1/sc11` (download dir, ~3 MB).

## Changed files

- `server/vn-auth/src/{hook.rs, capacity.rs, join.rs}`, `server/vn-auth/tests/{join_flow.rs, front_api.rs}`.
- `server/vn-server/src/{hooks.rs, hook_lane.rs, dev.rs, child.rs, receipts.rs, roles/auth.rs, plan.rs,
  supervisor.rs}`, `server/vn-server/tests/{front_join.rs, children.rs, common/mod.rs}`.
- `server/vn-kv/tests/fairness.rs`; `tools/ci/run-all.sh`; this report.

## Deviations

- Files outside the listed vn-server files: `hook_lane.rs`, `dev.rs`, `child.rs` (P1: the services side decides
  "configured", the bridges are built there) and `plan.rs` + `supervisor.rs` (P3: "derive from the plan" needed the
  plan as a public function; the supervisor now calls it, no behaviour change; restart log names of plugin workers
  read `plugin-N` instead of `plugin-worker`, which the supervisor never restarts anyway).
- vn-auth API changes (all implementors in the repo updated): `WaitlistHook::on_waitlist` error type `String` →
  `HookError`; `rank_with_hook` returns `Option<i32>`; `HookOutcome` (exhaustive) gains `NotConfigured`.
- P4: the task's hypothesis (version repeats across auth restarts) did not hold; the persisted, wall-clock-floored
  version was already monotonic across restarts (now also asserted by the new unit test). The fix is the single
  snapshot per pass. No deterministic pre-fix reproduction of the integration race was attempted (it needs a link
  to connect during the version file's fsync); the evidence is QA5's 3/4 and the 5/5 + 2 gate runs after.
- P5: no nextest config change (`.config/nextest.toml` is outside my paths); see NEEDS.
- The gate stays red on QA5's P2 only (vn-repl / vn-cell-worker, not in my paths).
- No commit, no README edit.

## Assumptions / Unknowns

No game facts involved; nothing added to `04-open-questions.md`. `[INVENTED]`: `PRESSURE_DEADLINE` = 60 s (test).

## NEEDS

- NEEDS: runtime-architect — record in ADR-0004 §d.4.1 (and contracts §5.20 J3/J4 wording) the definition of a
  *configured* connection / wait-list hook implemented here (a current resource with a service side approved for
  `connection.hook`; plugins once M3 wires them), `NotConfigured` = no step 4 / `world_full`, unreadable resources
  count as configured.
- NEEDS: runtime-architect — availability decision: in the child layout, while no services child is reachable,
  `auth` cannot tell "no hook" from "hook down", so a hook-less world denies joins with `retry` during a services
  restart (fail closed, ~RTO). Options: the supervisor passes the services child's last presence in `auth`'s spec,
  or `auth` keeps the last answer per world boot.
- NEEDS: tooling-engineer — consider a nextest override `threads-required = "num-test-threads"` for wall-clock
  latency tests (`vn-kv::fairness hostile_resources_at_their_limits_wall_clock_mem`): at 100 % CPU saturation the
  debug budget (60 ms) fails (76-102 ms measured), at gate load it passes (21-25 ms).
- NEEDS: server-engineer (vn-repl / vn-cell-worker owner) — QA5's P2 `uds_chaos_ttl_crash` (`repl.resolve_fail`
  A3.resolve) failed in both of my gate runs and passed in the m1 suite: still intermittent.
- NEEDS: human (via orchestrator) — another host-fault SIGSEGV (`m1_rtj_chaos_sim`, load 0.2-1.7, passed on
  re-run); core kept, see above (Q1).

## README notes (for the orchestrator)

- J3/J4: a world without a resource approved for `connection.hook` joins through `/join` with no owner hook (as the
  contracts say); with one, a failing handler denies with `retry` unless `fail = open`.
- `tools/ci/run-all.sh` runs every test (no fail-fast) and the doctests as their own step after any failure.
