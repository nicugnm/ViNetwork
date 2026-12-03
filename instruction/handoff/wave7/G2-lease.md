# G2-lease — wave 7 report (server-engineer, T3)

Status: **DONE** (2026-12-02). Target dir: `core` (shared with G1-authority). No commit, no README edit.

Findings: W6code-2 (lost lease surrender), W6code-12 (P4 expiry never journaled), W6code-23 (`observe_horizon(MAX)`).

## Result

- **W6code-23 — fixed at the root.** `ClusterClock::observe_horizon` (`core/vn-types/src/time.rs`) stored `Tick::MAX`
  (the "none known" sentinel a v1 `HeartbeatAck` decodes to) as a higher horizon, lifting the clamp. Now it is ignored
  like zero. Worker and services clocks go through `ClusterClock`; edge and store already ignored MAX.
- **W6code-12 — fixed at the root.** Expiry is a journaled end like a release: `JournalRecord::Expired{key, epoch,
  at_world_ms}` (record tag 3, `server/vn-services/src/fence.rs`). One linearization point is kept: the expiry takes
  effect at its record's commit. Between deadline and commit the lease is never admitted and never reported ended
  (admit / view / holder check answer `Unavailable`; mutations of the key wait behind the write, key order kept), so a
  reload can never bring back an end anyone observed. Expiry is journaled by the first operation on the key or the next
  `tick` (≤ 1,024 per pass `[INVENTED]`). Replay ends the grant with the cooldown from the journaled deadline. `compact`
  drops expired keys after their cooldown (as released ones) and keeps only a live grant's last Space move.
  `LocalAuthority` journals + flushes before synchronous reads. cm host: journal pumped right after `FenceCheck` /
  `LeaseHolderCheck`; a `Capacity` refusal compacts the partition and retries the append once under the same
  partition epoch (it used to drop the partition).
- **W6code-2 — fixed on the cell-manager side; one residual needs the worker (NEEDS).** New
  `server/vn-cell-manager/src/surrender.rs`: surrenders owed to the log, one per Cell (bounded by the lease table),
  applied by one task at a time, retried with a capped backoff (200 ms doubling to 5 s `[INVENTED]`) until the log takes
  it or the lease moved on. `CellLeaseRelease` is never dropped (no request-budget permit; a failed release is retried,
  not ignored). Unfinished planned migrations are escalated: after `migration_timeout` the drain revoke is sent once
  more; after a second period the drained lease is released in the log, the holder gets `CellLeaseRevoke{Fenced}`, and
  the Cell is swept (`CellFenced`, C4, A4) and recovered on a live worker. "The holder keeps the Cell" is gone.
  Residual: a lost **FAULTED** surrender (no migration in flight) cannot be detected without the worker's help.

## Changed

- `core/vn-types/src/time.rs` (`observe_horizon`, test).
- `server/vn-services/src/fence.rs` (record, compact, expiry path, docs, unit test), `src/fence_host.rs`
  (`LocalAuthority` reads), `tests/p4_fenced_leases.rs` (4 new, 1 updated).
- `server/vn-cell-manager/src/surrender.rs` (new), `src/lib.rs` (+module, doc row), `src/fence.rs` (trait docs),
  `src/bus.rs`: `on_inbound` (arms `CellLeaseRelease`, `FenceCheck`, `LeaseHolderCheck` only), `journal_write`,
  `compact_fence` (loop body moved to new `compact_partition`), `periodic` (+`retry_surrenders`,
  +`escalate_migrations` before `rebalance`), `rebalance` (timeout `retain` block removed, nothing else); new
  `compact_partition`, `start_surrender`, `holds`, `apply_surrender`, `retry_surrenders`, `escalate_migrations`;
  `State` (+`surrenders`, `revoke_resent`), `CmBusStats` (+`migration_revokes_resent`, `migrations_fenced`,
  `surrenders`, `surrender_retries`), `CmBusConfig` docs (`migration_timeout`, `max_inflight`). `CmBus::grant` checked
  identical to HEAD after G1's reported `sed` incident.
- `server/vn-cell-manager/tests/fence.rs` (`Fx::start_with`, helpers, 3 new tests, 1 updated),
  `tests/cluster_seam.rs` (`Cluster::build_with`, `lose_surrenders`/`lost_surrenders` used in `step`, 1 scenario × 2
  transports appended at the end).

## Verified (vn-build, target `core`)

Regression tests, each proven to FAIL with its fix reverted once (then restored, `REVERT-PROOF` markers gone):

| Finding | Test | With fix reverted | With fix |
|---|---|---|---|
| W6code-23 | `vn-types time::tests::no_horizon_known_never_replaces_a_known_horizon` | FAIL `a known horizon was replaced; left: None, right: Some(Tick(3150))` | pass |
| W6code-12 (b) | `p4_an_expired_lease_never_comes_back_after_a_failover` | FAIL `the expired lease came back after the failover` | pass |
| W6code-12 (b) | cm `fence::an_expired_lease_does_not_come_back_after_a_cell_manager_restart` | FAIL `the expired lease came back after the restart; left: Admitted, right: Stale` | pass |
| W6code-12 (a) | `p4_compaction_drops_keys_left_to_expire_and_keeps_the_state` | FAIL | pass |
| W6code-12 (a) | cm `fence::keys_left_to_expire_are_compacted_out_of_the_journal` | FAIL `301 records left; expected only the live grant` | pass |
| W6code-12 (a, Capacity) | cm `fence::a_full_partition_journal_is_compacted_and_the_append_retried` (only the retry reverted) | FAIL `acquire #1645 at 1048075 journal bytes: Unavailable` | pass |
| W6code-12 | `p4_mutations_after_the_deadline_are_decided_after_the_journaled_expiry` | FAIL | pass |
| W6code-2 | `cluster_seam::{inproc,uds}_a_lost_drain_surrender_never_leaves_the_cell_with_a_worker_that_dropped_it` | FAIL (inproc) `the drained Cell was never recovered: lease Some((NodeId(3), LeaseEpoch(1))) (drained LeaseEpoch(1)), census ([EntityId(4), EntityId(5), EntityId(6)], [])` after 24.5 s | both pass, 6.8 s |
| W6code-2 | `vn-cell-manager surrender::tests::*` (2, table semantics: never forgotten, one per Cell, backoff 200→5000 ms) | (unit) | pass |

Suites (with all fixes; loadavg 1.9-3.7 during runs):

- `cargo test -p vn-types`: 50 + 7 + 11 passed. `cargo clippy -p vn-types --all-targets -- -D warnings`: clean.
- `cargo test -p vn-cell-manager` (full): lib 25, backup 2, clocks 6, **cluster_seam 30** (incl. G1's new ones),
  cold_start 12, fence 13, id_blocks 4, leases 7, resolve 9, state_props 5 — all passed (cluster_seam 62.6 s).
  `cargo clippy -p vn-cell-manager --all-targets --no-deps -- -D warnings`: clean (`--no-deps` because G4's in-flight
  `vn-store/src/idem.rs:490` fails `clippy::manual_is_multiple_of` when deps are linted).
- vn-services (re-run 22:55 after G4's receipt changes converged): `cargo test -p vn-services` all passed — lib 10,
  host 9, p4_fenced_leases 16, p4_recovered_copy 3, schema_declarations 5, script_services 13.
  `cargo clippy -p vn-services --all-targets --no-deps -- -D warnings`: clean. (Between ~22:30 and 22:54 the crate
  did not build because of G4's in-flight changes; that is resolved.)
- `cargo fmt --check -p vn-types -p vn-services -p vn-cell-manager`: only G4's `vn-services/src/script.rs` differs;
  every file I touched is clean.
- Disk: `/` 14 GB used at start, **29 GB at the end** (shared; limit 30 GB) — I stopped building.

## Deviations

- Answers at the expiry instant changed by design: `Admission`/`view`/holder check answer `Unavailable` (retry), not
  `Stale`, until the expiry record commits (one log append on the cm). Two existing tests asserted `Stale` at the
  deadline instant; both now assert the stricter sequence (`Unavailable`, then `Stale` after the commit; never
  `Admitted`). Receiving hosts collapse verdicts to a bool (`admit_fenced`), so scripts still see a refusal either way.
- W6code-2 fallback: a forced fence after 2 × `migration_timeout` releases the lease (`Released`, no reassignment
  wait) while the holder may in theory still host the Cell (if both revokes were lost). Safety then rests on the usual
  fencing: `CellLeaseRevoke{Fenced}` + `CellFenced` make the holder drop it, bus lease checks and the store refuse its
  frames and writes at the old epoch, the sweep (C4/A4) decides copies. Flagged to chief-architect below.
- No vn-cell-worker / vn-bus edits (G1's paths), hence the residual.

## Assumptions / Unknowns

- No game facts involved. New `[INVENTED]` engineering values: 1,024 expiries journaled per authority `tick`;
  surrender retry 200 ms doubling to 5 s; migration escalation = re-send at 1 × `migration_timeout`, fence at 2 ×.
- Journal record layout (`[INVENTED]`, opaque to the cm) gained tag 3 `Expired`. An N-1 binary skips records it cannot
  decode (`CmFence::on_partition_grant`) and never compacts them, i.e. downgrades fall back to the old (resurrecting)
  behaviour, never to a wrong epoch. contracts §5.4 already lists "expiries" in the ConsensusLog.

## NEEDS

NEEDS: G1-authority (server-engineer, owner of vn-cell-worker) — W6code-2 residual, FAULTED surrender: in
`bus_binding.rs` (`send_to_cm`, `Message::LeaseSurrender`) remember each sent surrender `(cell → lease_epoch, reason,
last_sent)` and, from `poll`, re-send the same `CellLeaseRelease` every 1 s while `self.mirror.cell(cell)` still shows
`holder == self.node && lease_epoch == epoch`; forget it once the mirror shows anything else. The cm side is ready and
idempotent (a repeat is `Offered::Duplicate`). Stop as soon as the mirror changes: a re-send after the release commits
fails the bus lease check and counts as a `StaleLease` security event at the cm.

NEEDS: chief-architect — ADR-0003 §D3: confirm that an unfinished planned drain may be escalated to a cm-initiated
release (`Released`, immediate re-grant) after 2 × `migration_timeout`, relying on `CellLeaseRevoke{Fenced}`,
`CellFenced`, bus/store lease checks and the A4 sweep, or require a reassignment wait like `Expired` (which would need
per-lease renewal tracking, since the holder keeps heartbeating).

NEEDS: N3-docs — note in `instruction/spec/net.md` (ConsensusLog entries) that the fenced-lease authority's opaque
record layout has tag 3 `Expired{key, epoch u64, at_world_ms u64}` and that compaction drops released or expired keys
after their cooldown.

## README notes (for the orchestrator; I did not edit README.md)

M2 P4 leases: "lease expiry is journaled; a cell-manager restart never brings an expired lease back; the journal
holds only live and cooling keys". Cluster seam: "a lost or refused lease surrender no longer strands a Cell (cm side;
FAULTED re-send pending in the worker)".
