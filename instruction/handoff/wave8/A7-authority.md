# A7-authority — wave 8 report (server-engineer, wave 8, T3)

Status: **DONE** (2026-12-05).

## Plan & Completed Work
1. [x] **Gateway onto `vn_repl::AuthorityView`** + b1/b2 trace replays:
   - Added `fetch_pending`, `pending_request`, `clear_pending_fetch`, `request_fetch`, `mark_gap`, `heard_from` to
     `core/vn-repl/src/authority.rs`.
   - Added `continuity` tracking (`set_continuity` / `continuity`) to `server/vn-gateway/src/partition.rs`.
   - Replaced the ~900-line duplicate A3 shim in `server/vn-gateway/src/authority.rs` with a thin wrapper delegating
     all A3 / H6-2 / H6-3 / H6-5 / H6-11 / continuity (`serves`) / QA7 Resolve-restatement rules to
     `vn_repl::AuthorityView`, preserving gateway-specific eager-fetch interest filtering, wall-clock liveness, fetch
     pacing, and `AuthorityRecord` position fallback.
   - Updated `server/vn-gateway/src/gateway.rs` + `gateway/tests.rs`, `server/vn-server/src/edge/{verify,stream,mod}.rs`
     (zero translation, forwards `FetchRequest.request` and H6-5 `claim`, updates cell continuity on every
     `PartitionMapDelta`), and `tools/vn-bot/src/gwsim.rs`.
   - Added `qa7_resolve_restated_after_planned_migration_is_no_violation` in `vn-gateway`, plus
     `b1_bare_offer_link_refused_by_third_parties` and `b2_refused_bare_offer_cannot_duplicate_committed_transfer` in
     `server/vn-cell-worker/tests/authority_h6.rs`.
   - Verified: `vn-gateway` 71/71 passed (67 lib + 3 `edge_sim` + 1 `edge_udp_relay`), `vn-server --lib edge::` 11/11
     passed, `vn-bot --lib` 36/36 passed, `vn-it --test m1_rebalance_after_recovery` 2/2 passed (inproc + UDS mTLS).
2. [x] **ADR-0003 rev 4.4 "A fence of a live holder"**:
   - Store floor at `Fence{L}`: `server/vn-store/src/checkpoint/core.rs` raises `slot.floor = max(floor, lease_epoch + 1)`
     on `StoreCommand::Fence` (`fence_raises_store_floor_and_refuses_writes_at_or_below_fenced_lease`; `vn-store` 49/49 passed).
   - CM `grant(Recover)` store `Fence` ack + 6 s `REASSIGN_AFTER` live-holder floor: `server/vn-cell-manager/src/{manager,bus}.rs`
     added `live_fenced`, `fence_live_cell()`, `live_fence_wait()`, and `store_fenced` check in `grant(Recover)`.
     Audited all 4 `release_cell` callers in `bus.rs`: voluntary `CellLeaseSurrender` keeps `release_cell`; all 3 live-holder
     fences (`escalate_migrations`, silent sweep reporter, stalled-result `fence_cell`) use `fence_live_cell`.
     Added `rev44_live_holder_fence_enforces_store_fence_ack_and_6s_regrant_floor` (`vn-cell-manager` 120/120 passed).
   - Worker map-mirror drop & 4 s mirror-gap self-fence: `server/vn-cell-worker/src/{msg,worker,bus_binding,testkit}.rs`
     drop Cells when `LeaseInfo` shows the lease ended (`None` / different holder / higher `lease_epoch`) and suppress
     `HeartbeatAck` + self-fence on `Message::MapMirrorGap { open: true }` > 4 s (`SELF_FENCE_AFTER`).
     Added 2 tests in `server/vn-cell-worker/tests/drain.rs` (3/3 passed).
3. [x] **Recovery/crash replays (N1-2, N1-3)**:
   - Extended `server/vn-cell-worker/src/testkit.rs` (`PendingSweep.extra_leases`, `Sim::restart_cm()`, `ColdKeeps` in
     `Sim::cold_start()`, `FakeStore::view()`).
   - Added `n1_2_cm_restart_with_open_decision`, `n1_2_world_crash_with_open_decision`,
     `n1_3_chain_lost_commit_two_crashes` in `server/vn-cell-worker/tests/authority_n1.rs` (18/18 passed; `authority_h6` 14/14 passed).

## Note on M1 RTO measurement
- Live Linux release M1 RTO measurement remains to be recorded on a Linux host (macOS dev run only verifies functional correctness).
