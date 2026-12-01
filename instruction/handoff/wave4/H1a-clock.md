# H1a-clock — final report (server-engineer, wave 4b, 2026-12-01)

Status: DONE for my owned paths. W3code-1 / T4code-22 is fixed and verified on Linux, at harness level and against the
real child-layout binary on this host. Binary-level test assertions in vn-server/tests (W3code-6) and the
`vn admin backup/restore` wiring belong to other owners (NEEDS).

## Result

- **Cluster time (W3code-1, T4code-22).** A world now has one timeline, owned by the cell manager:
  - the cm publishes a `ClusterEpoch` (the host's `CLOCK_MONOTONIC` at world position 0, plus the tick rate) in its
    `Ready`;
  - every child derives its ticks from that epoch and its own `CLOCK_MONOTONIC`;
  - heartbeat answers correct a derived clock with bounded slew (5 %; a clock found more than 1 s behind steps
    forward; ticks never repeat);
  - the one-process layout runs every role on the cm's own clock;
  - a restarted world resumes at a logged `ClockMark`, so no tick is issued twice;
  - a cm restarted while its children live adopts their epoch;
  - wall time is used only for t0 (display), record timestamps and S6 backup age.
- **Store and cm acceptance** rests on the lease (holder, epoch, fence floor) and on stamp order. The one clock check
  left, the future-tick bound, reads the store's tick on the cluster timeline. That tick is never behind the cm's frame
  ticks.
- **cm open items:**
  - `latest_batch` refuses answers about another Cell, or another Cell's batch, instead of reading them as "no
    batch";
  - sweeps wait, with the Cells fenced, while the store is unavailable or restarting;
  - a node whose process exited is reassignable at once, also right after a cm restart;
  - runtime peer updates exist: `CmBus::set_store` and `WorkerBinding::set_store` / `set_cell_manager`.
- **Store durability after recovery:** a reopened partition serves nothing until every logged entry has been
  re-applied.
- **Backup API (ADR-0008 §D6, T-45):**
  - an exact store cut and a cm image;
  - a `vnbak/1` ustar archive with an Ed25519-signed manifest, which the reader verifies before it parses anything;
  - restore into fresh data directories with every id and epoch advanced above the floors;
  - Cells come back fenced and are recovered from the restored checkpoints.

## Findings

| Id | State | Regression test(s) |
|---|---|---|
| W3code-1 [CRITICAL] / T4code-22 | fixed | vn-cell-manager `tests/cluster_seam.rs`: `inproc_wall_steps_restarted_workers_keep_checkpointing_and_a_second_kill_restores_all`, `uds_wall_steps_…` (+1.8 s wall step per simulated 31 s, injected; 0 refusals, second kill restores all), control `inproc_control_wall_anchored_replacements_are_refused_and_lose_entities` (the old `wall − t0` derivation is refused and loses entities, so the scenario detects the defect); `tests/clocks.rs`: `the_cm_tick_ignores_wall_clock_steps`, `a_restarted_cm_resumes_at_the_clock_mark_and_never_repeats_a_tick`, `a_restarted_cm_adopts_the_running_clusters_epoch`; vn-types `time::tests::*` (incl. proptests `start_of_is_the_first_instant_of_the_tick`, `world_never_runs_back`, `processes_started_at_different_times_agree_whatever_the_wall_clock_does`); vn-cell-worker `driver::tests::*`; vn-server `clock::tests::ticking_children_need_a_published_epoch`. Binary runs 1 and 2 below. |
| B8 heartbeat sample (new, found in binary run 1: `offset_us=-516539` after a restart) | fixed | `bus_binding::tests::heartbeat_b8_samples_read_the_clock_not_the_simulation_tick` (fails on the old pairing, checked) |
| T4code-5 / wave-2 T4code-1 cm side (`latest_batch` error handling) | fixed | `bus::tests::a_store_answer_about_another_cell_is_not_an_empty_store` |
| Sweep with the store unavailable | fixed | `inproc_/uds_a_sweep_waits_for_a_restarting_store_and_restores_everything` |
| Store durability after recovery | fixed | vn-store `tests/checkpoint.rs` `a_killed_partition_serves_every_acknowledged_checkpoint_as_soon_as_it_reopens` (fails at checkpoint.rs:774 with the replay wait removed, checked by temporary revert) |
| F1 NEEDS: exited holder reassignable at once after a cm restart | fixed | `tests/leases.rs` `after_a_restart_an_exited_holders_cells_are_reassignable_at_once`; `session::tests::an_exited_node_is_reassignable_at_once_even_right_after_a_restart`, `a_removed_node_keeps_its_last_ack_for_reassignment` |
| F1 NEEDS: runtime peer updates (store death need not restart cm/workers) | crate API done, vn-server wiring not done (H1b's path) | `inproc_/uds_store_restart_with_runtime_peer_updates_keeps_checkpointing_and_recovering`, `inproc_a_store_with_a_lagging_clock_refuses_no_honest_batch` |
| FZ-27 (W3secu-7 part): cold-start order dependence | fixed in code | `tests/cold_start.rs` `a_tick_and_cell_tie_is_decided_the_same_in_every_order`; vn-repl `a_tombstone_beside_an_offer_copy_of_the_same_entity_is_refused`. The fuzz target and reproducer replay were not run by me (fuzz/ is not mine). |
| Backup API (ADR-0008 §D6, T-45) | implemented (library level) | vn-store `tests/archive.rs` (5: restore round trip with advanced ids/epochs; planted/altered/truncated/padded archives refused; live store / other world / future snapshot refused; cut skew refused; key created once, 0600, reloaded); vn-cell-manager `tests/backup.rs` (2); `inproc_/uds_a_restored_backup_brings_every_checkpointed_entity_back_above_the_floors` |
| W3code-6 [MAJOR] (children.rs asserts) | not fixed: server/vn-server/tests is not mine | Equivalent checks done by hand in binary runs 1 and 2 (NEEDS) |
| W3code-8 [MINOR] (migration through the store) | not addressed (not in this task) | binary run 1 shows 12 `repl.stale_lease A3.lease` events on honest workers from migration races |
| W3code-2 (edge token clock) | not mine (core/vn-net) | — |

## Implemented vs remaining

Implemented:
- vn-types `time.rs`: `ClusterEpoch`, `Timeline`, `ClusterClock`, `HostSample`.
- vn-cell-worker:
  - `TickClock` with three modes: Fixed, Cluster and Reference;
  - `host_sample` (rustix `CLOCK_MONOTONIC`);
  - heartbeat correction and B8 samples from one clock reading;
  - peer updates;
  - the `clock` criterion bench.
- vn-cell-manager:
  - timeline, `publish_epoch`, `adopt_epoch` and clock marks (state format 2; format 1 still restores);
  - `backup_image` and `restore_image`;
  - `RestoreCell`, `RestoreIdGrant` and `RestoreDecision`;
  - `latest_batch` errors, `set_store` and `node_exited`;
  - total cold-start tie-break;
  - `CmBus` id/version seeds from the cluster timeline instead of the wall clock.
- vn-store:
  - `archive.rs`;
  - `Store::backup_cut`, which copies under all partition read locks and encodes after the locks are released, so
    appliers pause only for the copies;
  - `Store::restore_from_backup` and `StoreCommand::RestoreCell`;
  - replay before serve;
  - `StoreService::now` follows the cm's frames.
- vn-server: `clock.rs` (`reference`, `cm_epoch`, `child_clock`), plus the tick-clock lines in `child.rs` (child
  clock, cm epoch in `Ready`) and `dev.rs` (cm reference clock).

Remaining (not done):
- age encryption and the `--secrets` member: archives are plaintext only;
- `vn admin backup/restore` wiring (H1b);
- auth's SessionId floor after a restore;
- vn-server use of the runtime peer updates;
- children.rs assertions (W3code-6);
- cross-host epochs (M3: the epoch is valid on one host only);
- migration-race A3.lease events (W3code-8);
- the store logs refusals but has no counter of accepted batches in `--stats-out`.

## Backup / restore API (for H1b: vn-mgmt `backup`, `vn restore`)

B2 forbids vn-store and vn-cell-manager from naming each other's types, so the integrator converts `CmMarks` ↔
`vn_store::backup::HighWaterMarks`. Copy `cm_marks()` / `store_marks()` from
`server/vn-cell-manager/tests/cluster_seam.rs`. The full composition is in `backup_restore_round_trip` and
`Cluster::build_from` there.

Backup (online):
1. Store child: `let cut = store.backup_cut(service.now())?` (`Store::backup_cut(tick: Tick) -> Result<StoreCut,
   StoreError>`; the tick is the store's cluster tick).
2. cm child: `let img = cm.backup_image()?` returns `CmImage { state: Vec<u8>, tick: Tick, marks: CmMarks }`.
3. Load the key with `BackupSigningKey::load_or_create(&<world>/secrets/store/backup.key)` (the path is [INVENTED];
   the file is created 0600 with O_EXCL and never overwritten).
4. Call `write_archive(out, &ArchiveInput { world, snapshot_time: UnixMillis::now(), store: &cut, cm: &CmPart {
   image: img.state, tick: img.tick, marks: store_marks(img.marks) }, extra: &[] }, &key)`.
   - It returns `ArchiveSummary { sha256: [u8; 32], bytes, snapshot_unix_ms, manifest }`.
   - This maps to vn-cli's `BackupOutcome { file, bytes, sha256: "sha256:<hex>", snapshot_unix_ms }`.
   - `ArchiveError::Skew(n)` (cm and store images more than 30 ticks apart) means: take the backup again.
   - Write to a temp file in `data/backups/`, fsync, then rename.
   - Refuse `secrets: true`, and require `plaintext: true` until age lands.

Restore (offline, stopped world, fresh data directories):
1. Read the archive with `read_archive(file, &[trusted], &ReadLimits::default())`.
   - `trusted` = `BackupSigningKey::load(..).public()` from the surviving secrets directory, or
     `BackupPublicKey::from_hex(<operator flag>)`.
   - The signature is checked before anything else is parsed (`ArchiveError::Untrusted`).
2. Choose `now = UnixMillis::now()` once.
3. Open a fresh `Store` and call `store.restore_from_backup(&contents, &RestorePlan { world, now, caps:
   IssueCaps::default(), live: <--from-live marks> })`.
   - It returns `RestoreReport { marks /* advanced */, cells, identities, sessions_dropped, locks_dropped }`.
   - It refuses a non-empty store, another world, another partition count and a future snapshot.
4. Open a fresh `CellManager` for the same world (open initialises it) and call `cm.restore_image(&contents.cm_image,
   cm_marks(&report.marks).floors_above(), Tick::new(max(manifest.cm_tick, manifest.store_tick)))`.
   - It returns `CmRestoreReport`.
   - It refuses a cm that is not fresh, and another world.
5. Shut both down and start the world normally. Every granted Cell comes back fenced and is swept and recovered from
   the restored checkpoints. New grants are at or above the advanced lease-epoch floor, the timeline resumes beyond
   the cut, and sessions are invalidated.
6. auth: start SessionIds above `report.marks.get(Counter::SessionId)` (no API in my paths, NEEDS).

## Verified (Linux, vn-build, `CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1a-clock`, debug unless noted)

- `cargo test -p vn-types -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store --no-fail-fast`: 280 passed,
  0 failed, 0 ignored (29 test binaries). Of these, cluster_seam has 17 and its run took 17.5 s.
- `cargo clippy -p <same five> --all-targets -- -D warnings`: clean. I fixed 3 errors to get there: archive
  `chunks_exact` → `as_chunks`, and two `arithmetic_side_effects`.
- `cargo clippy -p vn-server --all-targets -- -D warnings`: clean (with H1b's WIP at the time).
- `cargo fmt -p <same five> -- --check`: clean. `rustfmt --check server/vn-server/src/clock.rs`: clean. I formatted
  only my own files.
- `cargo test -p vn-server --lib -- clock`: 1 passed.
- Regression tests checked to fail without their fix:
  - store durability: FAILED at checkpoint.rs:774 with the fix removed;
  - B8 sample: FAILED at bus_binding.rs:1296 with the fix removed;
  - W3code-1: the control test passes only because the old derivation is refused and loses entities.
- `cargo bench -p vn-cell-worker --bench clock -- --warm-up-time 1 --measurement-time 3` (bench profile):

  | Bench | Time |
  |---|---|
  | `fixed_now` | 19.4 ns |
  | `cluster_now` | 32.4 ns |
  | `cluster_start_of` | 30.2 ns |
  | `observe_reference_in_sync` | 93.4 ns |
  | `host_sample` | 45.3 ns |

  The cluster clock costs about +13 ns per tick read, which is negligible at 30 Hz.
- Host probe: in vn-build, CLOCK_REALTIME stepped by +0.50 to +0.68 s against CLOCK_MONOTONIC about every 32 s, in
  every measurement.
- Binary run 1 (child layout, 2 workers, 16 walking vn-bot clients):
  - `kill -9 sim-0` at t = 102 s, after +1.76 s of wall steps;
  - `kill -9` of the replacement at t = 166 s, after +2.93 s; it hosted 7 of 16 entities and had lived 64 s;
  - store refusals 0, "in the future" 0;
  - the census set (xor/sum) was the same after both kills, with a 1 s dip to 9;
  - RTO 61 ms and 52 ms.
  - For comparison, the wave-3 binary gave 128 to 613 refusals and lost entities on a second kill.
- Binary run 2 (with the B8 fix):
  - kills at t = 102 s, after +2.64 s, and at t = 111 s; the replacement hosted 12 of 16;
  - the wall stepped +6.43 s by t = 294 s;
  - 0 refusals, the same census set to the end, RTO 48 ms and 41 ms;
  - one B8 warning of −7.4 ms at the replacement's first heartbeat;
  - no `repl.stale_lease`.
- Logs: `~/.cache/vinetwork/target/H1a-clock/run/children{,2}/` (server.log, bots.log, clock.log). Scripts:
  `wallsteps.sh` and `wallsteps2.sh` in my session scratchpad.
- Not run: release vn-server, the vn-it suites, server/vn-server/tests (children.rs etc.), fuzz targets,
  `cargo deny` (no new external crates; rustix gained only the `time` feature), Windows/macOS.

## Deviations

- `Tick` is no longer `floor((wall − t0) × 30)` after a restart or a wall step. It is the cm's cluster timeline: a
  restarted world resumes at the clock mark, up to 60 s ahead, and downtime is not counted. Contracts §2.5 and
  ADR-0003 B8 need updating (NEEDS).
- `ChildSpec.t0_ms` and `Msg::Ready.t0_ms` now carry the packed `ClusterEpoch` (tag 0xC1). A wall-clock t0 is refused,
  and a store or sim child with no epoch fails its start. The field name is unchanged: those structs are H1b's.
- `ClusterClock` is `Copy` over a leaked `Mutex<Timeline>`, one per process role or `CellManager::open`, so that
  `TickClock` stays `Copy` for its callers in vn-server and vn-it.
- The epoch is valid on one host only (shared `CLOCK_MONOTONIC`). On non-Unix it is process-local, which is fine for
  the one-process layout. macOS pairs `Instant` (UPTIME_RAW) with CLOCK_MONOTONIC, which can diverge across sleep.
  A node slewing at 5 % would trip B8's 1000 ppm drift check; this only matters cross-host.
- The backup cut of a cluster of one copies under all partition read locks instead of committing `BackupMark` log
  entries. The cut skew against the cm image is measured in cluster ticks and must be at most 30.
- The supervisor and cm `Ready` flow was used as given (H1b's file).
- [INVENTED] values:
  - `MAX_SLEW_PPM` 50,000; `STEP_FORWARD_AFTER` 1 s; `MAX_CORRECTION` 3600 s; `REFERENCE_TOLERANCE` 1 tick;
  - `CLOCK_MARK_LEAD` 60 s, renewed at 30 s;
  - `MAX_ID_GRANTS_ON_LINK` 4096;
  - `MAX_CUT_SKEW_TICKS` 30; `MAX_MANIFEST_BYTES` 1 MiB; `MAX_MEMBERS` 1024;
  - the signing context string and the backup key path.
- The orchestrator committed the tree as 7d57d97 (WIP) mid-task. My later edits are uncommitted: `bus_binding.rs`
  (B8 sample and its test), `clock.rs` (rustfmt) and this report.

## Assumptions / Unknowns

No game facts are involved. Host facts are observations of this machine (WSL2 clock steps). Nothing was added to
04-open-questions.md.

## For README (user-facing)

- A world tolerates wall-clock steps and skew. Every process derives its ticks from the cell manager's published
  epoch and the monotonic clock.
- Restarted workers keep checkpointing, and a second worker kill restores every entity. Measured on WSL2 with real
  wall steps: 0 refused batches over 5 minutes.
- A whole-world restart resumes the tick timeline beyond every tick issued before.
- `vnbak/1` backup archives with signed manifests, and restore into fresh data directories with ids and epochs
  advanced, exist at library level (vn-store / vn-cell-manager). `vn backup` / `vn restore` are not wired yet, and
  archives are plaintext only.

## NEEDS

- NEEDS: chief-architect (route to network-architect) — ratify cluster time in contracts §2.5 / ADR-0003 B8 and record
  an ADR. This covers:
  - the cm-published epoch on the host CLOCK_MONOTONIC, the packed u64 in `t0_ms`;
  - bounded slew at 5 % and the forward step after 1 s;
  - the ClockMark resume (ticks skip, never repeat; downtime not counted);
  - cm epoch adoption on restart;
  - the B8 sample now being the clock, not the simulation tick;
  - the plan for cross-host children (M3: anchor from a heartbeat exchange instead of the host epoch; B8 drift vs slew).
- NEEDS: H1b-sessions-front (vn-server integrator):
  - wire `vn admin backup` / `vn restore` with the API above;
  - set auth's SessionId floor from `RestoreReport.marks`;
  - optionally rename `t0_ms` to `epoch` in ChildSpec / Ready;
  - use `CmBus::set_store` and `WorkerBinding::set_store` / `set_cell_manager` instead of restarting cm, edge and
    workers on a store death (W3code-3, ADR-0001 death table).
- NEEDS: qa-engineer / vn-server tests owner (W3code-6) — in children.rs, wait about 100 s (three or more wall steps
  on this host) before the worker kill, then assert:
  - zero `checkpoint batch refused` lines after the recovery;
  - the victim hosted entities before each kill;
  - a second kill of the replacement restores the same census set.
- NEEDS: security-engineer — review `server/vn-store/src/archive.rs`: the T-45 signed manifest, the ustar reader
  limits and the key file handling. Add an FZ-24 forged-archive fuzz target for `read_archive` and replay fz27 against
  the new tie-break.
- NEEDS: tooling-engineer — age encryption (K11 `backup.recipients`) and the `--secrets` member for vnbak/1; until then
  archives are plaintext and `--secrets` must be refused.
- NEEDS: whoever takes W3code-8 (vn-cell-manager / vn-cell-worker) — planned migration raises
  `repl.stale_lease A3.lease` on honest workers: 12 in binary run 1, from a draining Cell's messages after its lease
  moved. Ship the snapshot per ADR-0003 §D3, or stop a draining Cell's publications before surrender.

## Follow-up: ADR-0012 F1, F2, F4, F5 (warning) and H3secu-1 (server-engineer, 2026-12-01)

### Result

I implemented the four ADR-0012 items marked "now" (F1, F2, F4, the warning part of F5) and the H3secu-1 fix, and
verified them on Linux. Every test passes; clippy and fmt are clean.

One edit is outside my owned paths: core/vn-bus. F1 needs `HeartbeatAck.horizon`, and `HeartbeatAck` is a vn-bus
catalogue type. I bumped it to schema v2 with an explicit v1 decoder (B1), using exactly the field set in ADR-0012's
D6 table. Nobody else had edited vn-bus in wave 4.

**F1 horizon (D5).**
- **Reads clamp below the horizon.** `ClusterClock` keeps the horizon (raise-only). Every tick read is clamped to
  `horizon − 1`, and the clock is HELD while its timeline is at or beyond it. `start_of(t ≥ horizon)` returns "check
  again in 100 ms", so a driver waits instead of running that tick. A higher horizon releases the clock and the ticks
  skip forward. `TickClock` exposes `observe_horizon`, `horizon` and `held`.
- **The cm.**
  - Its committed `ClockMark` is the horizon, and its own timeline is clamped at it.
  - `maintain_clock_mark` computes the next mark from the raw timeline, so a cm HELD at an old mark catches up in one
    append.
  - New renew rule: `CellManager::heartbeat` returns `CmError::HorizonNear` (counted as `renewals_withheld`) whenever
    `mark − raw now < MIN_HORIZON_LEAD` (10 s).
  - `HeartbeatAck` v2 carries `horizon`, plus `world_rx_us` and `world_tx_us` for M3's exchange.
  - A failing mark append logs an error at most once per 5 s.
- **Workers.** Every heartbeat answer raises the worker's horizon. While HELD, the worker's tick-driven heartbeat
  cadence is frozen, so the binding sends a heartbeat once per second of local monotonic time
  (`HELD_PROBE_EVERY`); otherwise the clock could never be released (see the ADR gaps below).
- **Store.**
  - `StoreService` learns the horizon by sending a `NodeHeartbeat` to the cm every 1 s. The store holds no lease,
    and the cm now takes B8 samples only from cell workers and services.
  - It refuses a `CheckpointWrite` with `batch.tick ≥ horizon` as `Unavailable`. The refusal is counted in
    `ServiceStats::beyond_horizon` and raises no security event.
  - `StoreService::now()` stays below the horizon.

**F2.** The supervisor's hand-back is now `CellManagerOptions::handback` and is adopted inside `CellManager::open`.
This happens before `FenceAll`, before the mark is maintained, and before any tick is read. A hand-back below
`mark − CLOCK_MARK_LEAD` is refused and logged. `adopt_epoch` is removed.
- vn-server `clock.rs` gains `open_cm(.., running)`, which is `roles::cm::open` plus the hand-back.
- `cm_epoch(&cm)` now only publishes.
- In child.rs I changed only the two cm tick-clock lines in `run_cm` (open, then epoch).

**F4.** `ClusterClock` keeps a high-water tick: no reader ever gets a lower tick, whether the local clock runs back
or a re-base moves backwards. World positions (B8, epochs, horizon arithmetic) stay raw.

**F5 (warning part).** The B8 offset warning waits until the first minimum-delay bucket has completed (`primed`). A
single late first sample, such as the −7.4 ms at a replacement's first heartbeat, no longer warns.

**H3secu-1.**
- **The fix.** I applied H3's decode invariants as `ConsensusState::check_reachable`, run at the end of
  `decode_state`. It refuses:
  - a node above `last_node`;
  - a duplicate id-block grant;
  - a grant neither issued (≤ `last_block`) nor restored below the floor;
  - a decision id neither issued nor restored below the floor.
- **Tightened after review.** I made three checks stricter than H3's patch:
  - decision id 0 is refused (H3's `id <= last_decision` admitted it);
  - any held lease (Granted or Revoking, not only Granted) of an unknown or deny-listed node is refused, because
    `DenyNode` expires both states;
  - the same holder rule now also covers partition leases.
- **Fuzz bookkeeping.** I removed the three fz12 entries from `KNOWN_OPEN` in `fuzz/run-smoke.sh`.

### Regression tests (each checked to fail without its fix, by temporary revert)

| Item | Test | Without the fix |
|---|---|---|
| F1, cm level | `tests/clocks.rs` `a_cm_whose_log_cannot_append_holds_every_tick_below_the_horizon_and_stops_renewing`. Uses `MemEngine::fail_next_sync`, 120 simulated s, plus a child that learns the horizon from answers. | Renew rule removed: fails at :317 (never refused). Clamp removed: fails at :309 (cm tick reached the horizon). |
| F1, over the bus (S1) | `tests/cluster_seam.rs` `inproc_a_cm_log_that_cannot_append_fences_every_holder_and_holds_every_clock_below_the_horizon`. Real time, about 62 s. Checks: the worker learns the horizon; renewals are withheld; the holder self-fences ≥ 3 s before the horizon; the worker is HELD and keeps probing; no tick ≥ horizon is read by the worker or the cm; nothing checkpointed at or after the horizon; the store refuses a batch stamped at the horizon. | Ack horizon ignored: fails at :2181. HELD probe removed: fails at :2232. |
| F1, store | `service::tests::the_store_reads_below_its_horizon_and_the_horizon_only_rises` | (new unit test) |
| F1, wire | vn-bus `msg::control::tests::heartbeat_ack_v2_round_trips_and_reads_v1_bodies` | (new) |
| F1 and F4, clock | vn-types `a_clock_never_reads_at_or_beyond_its_horizon_and_is_held_there`, `reads_never_run_back_whatever_the_instant_source_does` (S4) | (new) |
| F2 (S2) | `tests/clocks.rs` `a_restarted_cm_adopts_the_hand_back_before_fence_all_logs_a_tick`. Control: without a hand-back, `FenceAll` is logged ≥ 20 s ahead of the children. With it, the tick is on the adopted timeline. A foreign hand-back is refused. vn-server `clock::tests::only_a_published_epoch_is_handed_back_to_the_cell_manager`. | The old adopt-after-open order can no longer be called; the control shows the tick it produced. |
| F5 | `clocks::tests::an_unprimed_first_bucket_never_warns` (a −7,433 µs first sample) | (new; `offsets_warn_at_5ms_but_never_refuse` and `drifting_nodes_are_refused_leases_until_they_recover` now expect the warning once primed) |
| H3secu-1 | `state::tests::restore_refuses_states_no_command_sequence_produces`: duplicate grant, never-issued grant, held Cell of an unknown node, held Cell of a deny-listed node, node above `last_node`, decision above `last_decision`, decision 0 | Fails at state.rs:1819 with the check disabled. |

### Verified (vn-build, `CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1a-clock`, debug)

- **Tests.**
  - `cargo test -p vn-types -p vn-bus -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store --no-fail-fast`:
    341 passed, 0 failed, 0 ignored, 39 test binaries.
  - `cargo test -p vn-server --lib -- clock`: 2 passed.
  - `cargo check --workspace --all-targets`: clean (with the other agents' WIP at the time).
- **Lint.**
  - `cargo clippy -p vn-types -p vn-bus -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-server
    --all-targets -- -D warnings`: clean.
  - `cargo fmt -p <those six> -- --check` and `rustfmt --check server/vn-server/src/clock.rs`: clean. Only files I
    touched were formatted.
- **Fuzz (H3secu-1).** `fuzz/run-smoke.sh 60 fz12_cm_commands` (nightly, `CARGO_TARGET_DIR=...-fuzz`, corpus and
  artefacts in my target dir):
  - the 3 reproducers `restore-duplicate-id-grants`, `restore-held-by-unknown-node` and
    `restore-granted-to-denied-node` replay ok;
  - 60 s of fuzzing: 635,057 runs, cov 1855, 0 crashes;
  - `fuzz/Cargo.lock` unchanged (same md5 before and after).
- **Live child layout** (debug, 16 walking vn-bot clients, `kill -9` of the cm at t = 45 s and of sim-0 at t = 110 s):
  - The restarted cm logged `adopted the running cluster's epoch ... tick=1369`, horizon 2702, and republished the
    same epoch origin (3591780 ms).
  - 0 `checkpoint batch refused`, 0 "in the future", 0 B8 offset warnings, no HELD and no mark error.
  - RTO 1,175 ms (cm) and 29 ms (sim-0).
  - The census set was identical after both kills and at the end. There were 1 s dips to 0, 15, 7 and 10, and one
    1 s count of 17 during a handoff (known artefact).
  - This run saw **no wall step**: the clock probe printed nothing in 170 s after the distro restarted at 05:01. So it
    checks F1/F2 in the child layout, not wall-step robustness; that was shown before, in runs 1 and 2.
- **Bench** (`tick_clock`, bench profile): `cluster_now` 34.6 ns, up from 32.4 ns with the horizon and high-water
  guard; `fixed_now` 18.5 ns; `cluster_start_of` 29.2 ns; `observe_reference_in_sync` 99.7 ns; `host_sample` 42.2 ns.
- **Flakes seen, not caused by this change as far as I can tell:**
  - In one full run, `vn-cell-worker` `sim_basic` died with SIGSEGV and `sim_chaos` with SIGILL, 3.5 s apart.
  - The kernel log shows `trap invalid opcode ... sp:f0002d1` in a proptest thread: a corrupt stack pointer in two
    unrelated processes at once.
  - Neither reproduced: `sim_basic` 3/3, `sim_chaos` 2/2, then the clean full run above. I could not attribute it, and
    no unsafe code changed.
  - Separately, vn-bus `parity` failed 1 time in 7. The in-process and UDS transcripts differed on
    `unsolicited record: events []` vs `["bus.kind_violation"]`. That is a timing race in the AuthorityRecord step,
    which this change does not touch.

### Where I disagree with or extend the ADR (with evidence)

1. **HELD needs a probe the ADR does not name.** D5 says HELD ends with an "answer with a higher horizon", but the
   worker's heartbeat cadence counts ticks (`worker.rs` `cfg.heartbeat`), and a HELD clock stops them. A HELD worker
   would therefore never ask again and stay HELD forever. I added a 1 Hz probe on `Instant` in the binding; the S1
   test fails without it (:2232). Suggestion: D5/F7 should say heartbeats run on local monotonic time, not ticks.
2. **The ADR does not say how non-heartbeating processes learn the horizon.**
   - The store now probes with `NodeHeartbeat`, and B8 samples come only from lease holders.
   - The edge/gateway, auth and mgmt children still never learn it in the child layout. During a cm log outage the
     edge keeps stamping client-stream ticks past the horizon. The store, workers and cm do not, and nothing the edge
     stamps is persisted.
   - D6's `TimeProbe` (M3) is the clean channel for all of these.
3. **vn-server's worker loop violates I1 ("never runs a tick twice").** `roles/worker.rs` (H1b's file) re-reads
   `clock.now()` every iteration. While HELD, or while the F4 guard holds, it runs the same tick again every 100 ms;
   vn-cell-worker's own driver does not. This is harmless after the self-fence (no Cells), but it breaks I1.
4. **"No horizon" is not defined in the ADR.** I use `horizon = Tick::MAX` for "none known" (v1 bodies), and a zero
   horizon is ignored.

### NEEDS

- NEEDS: chief-architect — route to network-architect: record `HeartbeatAck` v2 in `spec/net.md` (layout
  `seq u64, tick u64, renewed u32, world_rx_us i64, world_tx_us i64, horizon u64`; max 48 B; v1 decoded with world
  times `i64::MIN` and horizon `Tick::MAX`). Ratify the vn-bus edit I made outside my paths. Add to D5 that HELD
  processes probe on local monotonic time, and that the store learns the horizon by heartbeat until `TimeProbe`
  exists.
- NEEDS: chief-architect — route to H1b-sessions-front: in `roles/worker.rs`, skip a loop iteration whose
  `clock.now()` did not advance past the last tick run (I1, ADR-0012 D3). Give the edge a horizon source: a
  `NodeHeartbeat` probe like the store's, or `TimeProbe` in M3.
- NEEDS: chief-architect — route to security-engineer: update `fuzz/artifacts/fz12_cm_commands/restore-duplicate-id-grants.txt`;
  its status line still says OPEN and KNOWN_OPEN (H3's file; the fix and the KNOWN_OPEN edit are done). Look at the
  intermittent vn-bus `parity` race on `unsolicited record`.
