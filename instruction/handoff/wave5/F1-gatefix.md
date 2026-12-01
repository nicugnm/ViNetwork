# F1-gatefix — running report (server-engineer, wave 5, T2→T3)

Status: IN PROGRESS (started 2026-12-01 22:03).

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
