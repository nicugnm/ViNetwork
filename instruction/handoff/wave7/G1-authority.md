# G1-authority — running report (server-engineer, wave 7, T3)

Status: IN PROGRESS (2026-12-02). Target dir `$HOME/.cache/vinetwork/target/core` (shared with G2-lease), debug.

## State found
- HEAD 69956f9; owned paths clean in the working tree (only `tests/vn-it/fixtures/*/vn-resource.toml` modified by S1).
- vn-build: `/` 6.6 GB used, load 0.00, 32 cores; target dir `core` does not exist yet (cold build).
- wave-6 A3-authority stopped after reading the documents (no code changes).
- ALPN `vn-bus/2` is already normative in `instruction/spec/net.md` (N-A2 row, line 160); fix-plan step 0 lists it.

## Plan (task order)
1. QA5 P2 (`repl.resolve_fail` / `A3.resolve` on healthy Cells after a worker death): root cause, fix, regression, >= 10 passes.
2. W6code-1, -3, -16, -19, -20, -26.
3. Rev 4.3 §9.
4. A2 leftovers.
5. net.md N-A1/N-A4 rows; fz07/fz27 only if disk allows.

## Progress log
- (start) documents read; exploring code.
- **P2 root cause (proven from a debug run, `inproc_chaos_target_kill_at_half_c`, 2 of 8 runs failed before the fix):**
  Cell 2's replacement (lease 2, empty view) is offered entity 65537 by Cell 3, which holds it by the sweep's Resolve
  (epoch 4, decision 4). It refuses (`not_verified`) and fetches; the cm's `AuthorityRecord` (epoch 4, holder 3@1)
  arrives **before** Cell 3's ghost carrying the Resolve announcement at epoch 4. `AuthorityView::on_resolve` required
  `epoch > last_known`, so the honest restatement raised `repl.resolve_fail` / `A3.resolve`. Fix (vn-repl
  `on_resolve`): a genuine (cm-signed, winner = sender, decision unseen) Resolve at or below the verified epoch is a
  restatement (same holder: refresh, `Unchanged`) or stale (older: `Unchanged`; same epoch, other holder: gap + fetch),
  never an event; it is still **accepted** only above the last known epoch, and a replayed decision is still refused.
  Regression: vn-repl `p2_a_resolve_restated_after_the_fetch_answer_is_no_event`,
  `p2_a_stale_or_conflicting_resolve_is_a_gap_or_unchanged_never_an_event` (both FAIL on the old rule, PASS now);
  vn-it `inproc_chaos_target_kill_at_half_c` 12/12 PASS (load 0.15-1.06), `uds_chaos_ttl_crash` 10/10 PASS
  (load 1.2-2.9, 16-18 s each). Debug lines added in the Cell (refused ghost announcement with the view's record; cm
  record outcome; decision id in "recovered by Resolve").
- W6code-26: ALPN `vn-bus/2` (net.md N-A2 already normative); test `tls.rs::a_vn_bus_1_peer_fails_the_handshake`.
- W6code-1: spawns and ownership grants refused while draining (`SpawnError::NoCell` / `None`; placement retries),
  a despawn reopens the final checkpoint (`Cell::reopen_drain`, also used by `on_sweep`), and a reopened drain no
  longer waits for ever on an unanswered earlier batch. Test `vn-cell-worker/tests/drain.rs::
  a_draining_cell_neither_loses_a_spawn_nor_resurrects_a_despawn`: FAILS on HEAD (spawn accepted), FAILS with only
  the despawn reopen removed ("the final batch still holds the despawned entity"), PASSES with the fix.
- Note: vn-services (G2-lease, in flight) did not compile at 20:2x (`LeaseAuthority::expire`); vn-it builds wait.
- W6code-20: the edge's `LeaseHistory` keeps each lease's `continuity_epoch` (from the map, `edge/mod.rs` 2 call
  sites); a Commit's target lease (and a Resolve's winner lease) must **serve** the announcing holder (same lease, or
  an earlier one of the same continuity); a real Commit for an earlier holder of another continuity is dropped
  without an event (`StreamStats::stale_targets`, the gateway fetches). Test `edge::stream::tests::
  a_commit_for_an_earlier_holder_of_the_cell_is_not_accepted_at_the_edge`: FAILS with the old `<=` rule, PASSES.
- W6code-19: entities written as ARRIVING are listed in the in-flight batch and get no `ArrivalCheckpointed`
  (neither the RTJ ack nor a pending sweep ack). Test `authority_h6.rs::
  w6_19_an_arriving_entity_is_not_acknowledged_before_its_commit` (Commits held back 60 ticks, checkpoint every
  10 ticks): FAILS without the filter (1 ack while ARRIVING), PASSES.
- Touched `core/vn-bus/src/testing.rs::sample_receipt` (`resource` field) so vn-bus compiles against G4's in-flight
  receipt v2 (`msg/common.rs`).
- W6code-3: `CmBus::walk_start` now also returns the corroboration origin: the start Cell (Resolve hint or anchor)
  or the creator node; a start that answers `Unknown`/no answer is corroborated from that Cell instead of `Broken`
  for ever. Regression `cluster_seam.rs::{inproc,uds}_a_walk_from_a_stale_resolve_hint_corroborates_from_the_start_cell`
  (3 workers, `short_rtj` 2 s harness option) written; **run pending**: vn-cell-manager does not build while G4's
  in-flight `vn-receipt` (`Receipt.resource`) does not compile. Limitation: corroboration still needs the holder's
  inbound Offer to name the start Cell (one hop); a chain of ≥ 2 hops after the hint expires needs the claim in the
  fetch and proofs in the answers (H6-4/H6-5, A2 leftovers).
- **Incident (coordination with G2-lease):** a line-number `sed` on `vn-cell-manager/src/bus.rs` raced G2's
  concurrent edit and deleted 10 lines of `CmBus::grant` (the grant send + "cell placed"); restored at once from my
  pre-edit copy (identical to HEAD). G2: please re-check `CmBus::grant` against your version. From then on only
  string-anchored edits in shared files.
- W6code-16: not reproduced at crate level. Analysis: the store's production dilation is `DEFAULT_DILATION_M` 125 m
  (copies 250 m), not 32 m (`roles/cm.rs` 32 m is the cm's `CellDef`, the store does not read it), so plain speed
  is not enough; candidates: (a) the store's lease history lags a fresh source lease (`verify_offer` → holder unknown
  → uncarried copy refused); (b) a copy made after a refusal loop let a fast entity drift > 250 m past the source's
  bounds. Added diagnostics: `vn_repl::checkpoint::explain_offer_copy` and a store `warn` "C6: Offer copy refused"
  naming the failing condition, positions, bounds and inbound link; the m1_process runs below look for it.
- Rev 4.3 §9.6 (Resolve index as a cache, Q-044): `CmBusConfig::resolve_index_cap` (default 2^20 [INVENTED]),
  eviction of the **oldest** Resolve (age stamps), counter `CmBusStats::resolve_index_evicted`, and on an index miss
  after any eviction the walk start is looked up in the cm's decision log (`CmBus::resolved_hint`). Not done: the
  claim-based lookup (needs the claim in `AuthorityFetch`, H6-5). Regression `cluster_seam.rs::{inproc,uds}_h6_4_
  unanchored_fetch_after_index_eviction` (A2's test parameterised: cap 1, two entities resolved); run pending (build).
- net.md: N-A1 rows for `CheckpointWriteResult` schema 2 and `SweepResult`/`SweepAck` `seq`; N-A4 rows 0x1010/0x1015
  carry `seq u32`; the two "not listed yet" sentences updated. (Wire not implemented: brief step 5 / §9.1.)
- Crate tests (vn-repl, vn-bus, vn-store; vn-cell-worker `--features testkit`, load 0.4-2.3): all binaries ok, 0
  failed (vn-cell-worker: lib 18, authority_h6 8, drain 1, sim_basic 1, sim_behaviour 8, sim_chaos 4). Clippy
  `-D warnings` clean on vn-repl, vn-bus, vn-store, vn-cell-worker (testkit, all targets).
- Blocked (20:5x-21:1x): vn-cell-manager tests, vn-gateway, vn-server, vn-it need vn-services, which does not
  compile while G4's receipt v2 change is in flight (`vn_receipt::Expect`, `install_keyset_message`).
- W6code-3 and §9.6 runs: `cluster_seam` `{inproc,uds}_a_walk_from_a_stale_resolve_hint_corroborates_from_the_start_cell`,
  `{inproc,uds}_h6_4_unanchored_fetch_after_index_eviction` and A2's two unanchored tests: 6/6 PASS (load 1.7-2.1).
  Mutation (hint/anchor start without origin + no decision-log lookup): the 4 new tests FAIL; restored.
- Orchestrator item (1), W6code-2 residual (G2's NEEDS): `vn-cell-worker` `bus_binding.rs` `PendingSurrenders`: every
  `CellLeaseRelease` sent is remembered (one per Cell, ≤ 4096) and sent again every 1 s (`SURRENDER_RESEND_EVERY`)
  from `poll` while the map mirror shows this node holding that lease epoch; forgotten as soon as it shows anything
  else; counter `BindingStats::surrenders_resent`. Tests: unit `bus_binding::tests::a_surrender_is_resent_until_the_
  map_shows_it`; `cluster_seam` `{inproc,uds}_a_lost_faulted_surrender_is_sent_again_until_the_map_shows_it` (A's link
  to the cm closed, Cell 1 FAULTS by a panicking sim hook, link restored): 2/2 PASS; FAIL with the re-send removed.
- Orchestrator item (2): net.md "ConsensusLog entries": fenced-lease journal record tags 0-3 incl. `Expired{key,
  epoch u64, at_world_ms u64}` (tag 3) and the compaction rule (released or expired keys dropped once their cooldown
  is over; capacity refusal → compact once and retry under the same partition epoch).
- QA5 P2 at the gateway too: `vn-gateway` shim Resolve rule made the same (restatement/stale → `Ignored`, same epoch
  other holder → `Gap`); test `authority::tests::a_resolve_restating_the_fetched_record_is_no_violation` (run below).
- Orchestrator items 3-4: W6code-15 (bounded loss oracle in the testkit: `Sim::check_no_loss` →
  `check_no_loss_within(HANDOFF_BOUND = 10 s)`, new `Violation::StuckInHandoff`; `m1_rtj_chaos_sim` also calls G5's
  `vn_it::loss::settle_and_check`); test `authority_h6.rs::w6_15_a_handoff_stuck_arriving_is_reported_by_the_loss_
  oracle` PASS, FAILS with the stuck check disabled. vn-bus `Denial::clause`: `Assignment` details starting `B12:` →
  rule `B12` (test `tests/authz.rs::b12_assignment_denials_name_rule_b12`). Target-side ARRIVING escalation + cm relay
  (G5's warning) NOT done: brief step 5.

# FINAL REPORT (G1-authority, server-engineer, wave 7)

Status: FINAL (2026-12-02 ~23:50). Stopped at a clean boundary: order items 1-2 done except W6code-16 (diagnosed,
not reproduced), item 3 (§9) only §9.6, item 4 not started, item 5 done; plus four routed items.

| Item | State | Regression test (all fail before the fix unless noted) |
|---|---|---|
| QA5 P2 | FIXED (vn-repl `on_resolve`, gateway shim same rule) | vn-repl `p2_a_resolve_restated_after_the_fetch_answer_is_no_event`, `p2_a_stale_or_conflicting_resolve_is_a_gap_or_unchanged_never_an_event`; gateway `a_resolve_restating_the_fetched_record_is_no_violation` (not mutation-run); vn-it target_kill_half_c 12/12, uds_ttl_crash 10/10, whole binary 5×6/6 |
| W6code-1 | FIXED | `drain.rs::a_draining_cell_neither_loses_a_spawn_nor_resurrects_a_despawn` |
| W6code-3 | FIXED for one hop after the start; ≥2 hops needs H6-4/H6-5 | `cluster_seam` `{inproc,uds}_a_walk_from_a_stale_resolve_hint_corroborates_from_the_start_cell` |
| W6code-16 | NOT FIXED, not reproduced; diagnostics added | — |
| W6code-19 | FIXED | `authority_h6.rs::w6_19_an_arriving_entity_is_not_acknowledged_before_its_commit` |
| W6code-20 | FIXED | `edge::stream::tests::a_commit_for_an_earlier_holder_of_the_cell_is_not_accepted_at_the_edge` |
| W6code-26 | FIXED (`vn-bus/2`) | `tls.rs::a_vn_bus_1_peer_fails_the_handshake` (passes; pre-fix failure not run) |
| §9.6 Resolve index cache | DONE except claim lookup | `cluster_seam` `{inproc,uds}_h6_4_unanchored_fetch_after_index_eviction` |
| W6code-2 residual (G2) | DONE | `bus_binding::tests::a_surrender_is_resent_until_the_map_shows_it`, `cluster_seam` `{inproc,uds}_a_lost_faulted_surrender_is_sent_again_until_the_map_shows_it` |
| W6code-15 (G5) | DONE (oracle); ARRIVING escalation not done | `authority_h6.rs::w6_15_a_handoff_stuck_arriving_is_reported_by_the_loss_oracle` |
| B12 clause (G4) | DONE | `tests/authz.rs::b12_assignment_denials_name_rule_b12` |
| net.md N-A1/N-A4 + journal tag 3 | DONE | doc |
| §9.1-§9.5, §9.2 items 9-11, §9.3 (source_fenced), step 5, H6-3/H6-4 proofs/H6-5 claim, gateway on `vn_repl::AuthorityView`, per-entity Commit, b1/b2 testkit, OFFERING census, fz07/fz27 | NOT DONE (context/time; fuzz skipped per orchestrator) | — |
