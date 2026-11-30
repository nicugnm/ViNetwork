# H1a-clock — running report (server-engineer, wave 4b)

Status: IN PROGRESS (started 2026-12-01). Updated after every milestone.

## State found (WIP of the previous attempt, unverified)

- core/vn-types `time.rs`: `ClusterEpoch` (cm-published host-CLOCK_MONOTONIC origin + tick rate, packed u64),
  `Timeline` (pure monotonic→world mapping with bounded slew, forward step > 1 s), `ClusterClock` (shared handle),
  unit + proptests.
- server/vn-cell-worker `driver.rs`: `TickClock` = Fixed | Cluster | Reference; `from_published`, `host_sample`
  (rustix CLOCK_MONOTONIC); `bus_binding.rs`: heartbeat answers correct a derived clock; `set_store`,
  `set_cell_manager` peer updates. New bench `benches/clock.rs`.
- server/vn-cell-manager: cm timeline (resume at a logged `ClockMark`, `publish_epoch`, `adopt_epoch`,
  `maintain_clock_mark`), backup image/restore (`backup_image`, `restore_image`, `RestoreCell/RestoreIdGrant/
  RestoreDecision` commands, state format 2), `latest_batch` error handling, `set_store`, `node_exited`,
  cold-start total tie-break (FZ-27).
- server/vn-store: `archive.rs` (vnbak/1 ustar + signed manifest), `Store::backup_cut` / `restore_from_backup`,
  `StoreCommand::RestoreCell`, replay-before-serve after recovery, store service follows the cm's frame ticks.
- server/vn-server `clock.rs` (`reference`, `cm_epoch`, `child_clock`) and the tick-clock lines in child.rs/dev.rs.
- Known broken: `server/vn-cell-manager/tests/backup.rs:40` does not compile. Nothing verified on Linux.

## Plan

1. Linux `cargo check --all-targets` of my crates; fix compile errors (backup.rs test first).
2. Review the clock design against the task (one source, monotonic + epoch, bounded slew, wall only for display/
   token expiry) and the store acceptance rules; fix gaps.
3. Regression test with injected +1.8 s / 31 s wall steps: restarted workers keep checkpointing (0 refusals), a
   second worker kill restores every entity.
4. cm open items (latest_batch errors, sweep with the store unavailable), store durability after recovery.
5. Backup API: finish/verify; document it here for H1b (vn-mgmt/vn-cli wiring).
6. cargo test / clippy -D warnings / fmt on vn-types, vn-repl, vn-cell-worker, vn-cell-manager, vn-store,
   (vn-server lib for clock.rs if it compiles with H1b's WIP). Record real results here.

## Milestone 1 (Linux, vn-build, target ~/.cache/vinetwork/target/H1a-clock)

- Fixed the compile error in `server/vn-cell-manager/tests/backup.rs` (a local `clock` shadowed the `clock()` helper).
- `cargo check -p vn-types -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store --all-targets`: clean;
  `cargo check -p vn-server --all-targets`: clean (with H1b's WIP).
- `cargo test` on the five crates: 279 passed, 0 failed, 0 ignored (29 test binaries).
- clippy `-D warnings`: 3 errors fixed (archive `chunks_exact` → `as_chunks`, two `arithmetic_side_effects`); now clean.
- rustfmt applied to the five crates (only files in my paths changed); `--check` clean.
- `cargo test -p vn-server --lib -- clock`: 1 passed.
- Host probe (vn-build): CLOCK_REALTIME − CLOCK_MONOTONIC stepped +0.52 s, +0.52 s, +0.50 s at t = 9.6, 41.8, 74.0 s.
