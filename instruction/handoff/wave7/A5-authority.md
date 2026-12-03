# A5-authority — running report (server-engineer, wave 7, T3)

Status: FINAL (2026-12-03); final report at the end. Target dir `$HOME/.cache/vinetwork/target/core` (warm, mine alone), debug.

## State found
- HEAD 69956f9 + wave-7 working tree (G1/G2/G4/A4 changes, uncommitted). vn-build `/` 35 GB used (stop line 40 GB),
  load 0.49; `core` target 13 GB.
- A4-authority final: step 5 + rev 4.3 §9.3-§9.5 done (worker, testkit, real cm); NOT done: §9.2 items 1-8, §2.3
  store gate, production vn-store dead-proof skip, §3.9 item 6, §3.8 equivocation, `n1_5_nack_cap_warns`,
  H6-4 walk proofs / full `Moved{link}`, H6-5 claim, H6-3 binding, gateway on `vn_repl::AuthorityView`, b1/b2.

## Plan (task order from the dispatch)
1. §9.2 items 1-8 (unsettled table, kept batches, `SweepClosed`, cold start kept batches, restart), §2.3 store gate
   (`CheckpointOpen`, `CheckpointLatest{lease}`), production vn-store dead-proof skip (lease continuity in the
   store's lease table), §3.9 item 6, `n1_5_nack_cap_warns`.
2. §3.8 equivocation (P1-P3, deny-list + fence + sweep, `repl.equivocation`).
3. H6-4 proofs in walk answers + `Moved{link: CommittedLink}`, H6-5 claim in the fetch, H6-3 decision binding.
4. Gateway on `vn_repl::AuthorityView`, b1/b2 testkit trace replays.

## Progress log
- (start) documents read; exploring code.
- Wire (vn-bus msg/store.rs): `CheckpointWriteResult` v2 (`WriteOutcome::Applied{skipped ≤4096}`, new
  `Recovering`); `CheckpointLatest` v2 `{cell, lease_epoch, fenced}`; new `CheckpointOpen` 0x1307, `SweepClosed`
  0x1308, response `CheckpointControlAck` 0x1309 [INVENTED ids, next free in msg/store.rs]. Deviation: the store
  learns "fenced" from the cm's sweep read (`fenced: true`, one replicated `Fence` command: pin + gate) instead of an
  Open on every grant; first grants / migrations / resumes are open because no fence closed them (same effect).
- vn-store: `CellCheckpoint{pinned, kept, gate}` (state format 3; 1/2 still decode), commands `Fence/Open/Close`
  (tags 6-8), response `Recovering`; `latest_at(cell, lease)`; production dead-proof skip
  (`validate_and_skip` → strip → propose stripped bytes; `ControlView` continuity from map deltas + `CellFenced`;
  >4096 → Unavailable); `Store::{latest_at, open_lease, close_lease, write_batch_skipping}`; service handlers.
- vn-repl: new `settle.rs` (`Unsettled`, `naming`, `batch_settles`), `SweepDecision{dead, witnesses, alert}`,
  `Cand.kept` (item 6: contest against kept batches only → no alert), `SweepRun::{withdraw, decision}`; lib 64/64.
- testkit: fake store kept batches/gate/open/close; fake cm unsettled table, kept batches in the next sweep (extra),
  withdraw, settle pass every checkpoint interval, `SweepClosed`, Open with the result.
- testkit trace tests (authority_n1.rs, all GREEN, 14/14): `n1_2_winner_dies_before_applying`,
  `n1_2_winner_dies_after_applying`, `n1_2_arriving_winner_dies`, `h6_12_replacement_cannot_overwrite_batch`,
  `n1_2_settles_and_closes`; existing vn-cell-worker suites green (lib 19, h6 9, drain 1, sim_basic 1,
  sim_behaviour 8, sim_chaos 4; load 0.1-0.7). Mutations (each alone, reverted, 0 markers): M8 store keeps no
  replaced batch → winner_dies_before/after FAIL; M9 cm records no unsettled entry → the three n1_2 winner tests FAIL;
  M10 no gate → h6_12 FAILS.
- Real cm (vn-cell-manager bus.rs): sweep reads `CheckpointLatest{cell, lease, fenced:true}` + the unsettled
  entries' kept leases (`fenced:false`); `named` += unsettled entities; `SweepRun::start(.., extra, ..)`; every decision
  writes its entry, withdraws earlier runs' decisions and owed Activates; `settle_open` every `settle_every` (5 s)
  on the periodic task (one read per watched Cell, current lease); `close_unneeded` → `SweepClosed` RPC (ack) →
  log; `CheckpointOpen` RPC before a fenced Cell's replacement gets its result (retried); gauges
  `sweep_unsettled`, `sweep_unsettled_age_max_ms` (warn ≥ 60 s); `alert` vs `contested` (item 6).
- §9.2 item 7: ConsensusLog `CmCommand::{SweepFenced, SweepClosed}` (tags 25/26), state field `sweep_open`, snapshot
  format 5 (1-4 still restore); `CellManager::{log_sweep_fenced, log_sweep_closed, open_sweeps}`; at cm start every
  open lease is loaded into `unclosed` and swept again. (No restart test yet: `n1_2_cm_restart_with_open_decision`.)
- §3.9 item 6: `finish_sweeps` decides only when every live worker reported; silent after `report_wait` → asked once
  more (CellFenced re-sent); after 2 × `report_wait` its Cells are released in the log and join the sweep
  (`grow_sweep`, reports carried over); late reports warn + `reports_late`. Test `bus::tests::a4::
  a_sweep_waits_for_every_live_report_then_fences_the_silent_worker_into_it` PASS; M14 (decide at report_wait) FAILS it.
- `n1_5_nack_cap_warns` (testkit, both switch settings) PASS; M13 (no cap in `SweepRun::on_nack`) FAILS it.
- vn-store tests `tests/checkpoint_n1.rs` (new): `n1_1_production_store_skips_a_dead_proof_record`,
  `h6_12_gate_and_kept_batches_in_the_production_store`, `a_cell_fenced_twice_keeps_both_batches_and_the_state_round_trips`
  PASS; M11 (store follows no continuity) FAILS the first; M12 (no gate) FAILS the other two.
- §3.8 equivocation: vn-repl `equivocation.rs` (`EquivocationIndex`: per-transfer and per-(lease, attempt) tables,
  P1/P2/P3, `conflicting`, 60 s pruning, cap 2^18 [INVENTED]; 5 unit tests incl. honest retry and two bare Offers).
  Real cm: verified links from accepted C4 reports, sweep batches (records' proofs, Offer copies with Commits),
  escalated Offers (signature checked) and relay Commits (also a Commit of another Offer) feed the index; a proof →
  `repl.equivocation` (critical, both artefacts) + `deny_and_sweep` (the `on_child_exit` path: DenyNode in the log,
  bus deny-list, `CertDenyList` broadcast, its Cells fenced in one sweep); its reports are ignored afterwards; its
  relayed Commit is not passed on. `repl.transfer_conflict` (medium) on a second target without a proof (escalation)
  and on ≥ 2 live arrivals in one decision. Testkit fake the same. Tests (authority_h6.rs): `h6_8_iv_one_attempt_
  two_targets_is_p3`, `h6_8_iii_two_bare_offers_are_no_proof`, `h6_8_honest_retry_is_not_equivocation` PASS; M15 (no
  P3) FAILS iv. NOT done: b6 (i) P1 via a gateway fetch claim (needs H6-5) and (ii) P2 at process level (the fake's
  relay looks Commits up by attempt; the real cm's Moved arm covers it, unit-tested in vn-repl only).
- net.md: N-A7 "As built" row (0x1302 v2, 0x1305 v2, 0x1307-0x1309, store state format 3) and ConsensusLog format 5
  / commands 25-26.

### Post-verification findings (vn-it, coordinator items)
- vn-it `m1_rtj_chaos_bus` 3 runs × 6/6 PASS (19.3 s each; load 1.7/1.8/1.3). `m1_rtj_chaos_sim`:
  `sim_kill_target_at_half_and_nine_tenths_c_after_arrival` PASS, `sim_randomized_handoff_and_crash_runs_...` FAILED:
  Duplicate{entity 65537, cells [2, 6]} (seed 2141106825688608726, plan CrashRestart/Crash/KillTarget×2). Mine.
  Root causes (both from re-deciding unsettled entities, item 5):
  1. `SweepRun::adopt` did not wait for a loser whose Cell is in `extra` (a kept-batch Cell): its **current** lease is
     live and may hold e (an earlier run restored it there), so the new winner was activated before that Drop applied.
     Fix: wait for every loser not fenced in this sweep. Regression vn-repl `recovery::tests::a_kept_batch_cell_s_
     live_lease_is_awaited_like_any_live_loser` (M16: old condition → FAILS).
  2. A re-decided entity whose earlier run had already **sent** an Activate to a live Cell: that Activate still
     applies (`was` ABSENT matches a restored Cell), the new decision activates another winner. Fix: such an entity
     stays with the earlier run (`SweepRun::activating_cell`, the new run withdraws it and its steps are dropped; its
     kept leases merge into the entry, `Unsettled::keep_more`); only Activates that cannot apply any more (not sent,
     or to a Cell this sweep fences) are withdrawn. Real cm and testkit.
- Coordinator item (2): `catalogue_scan` failed on the literal `"repl.sweep_stalled"` in `authority_n1.rs` (A4's
  assertion message). `repl.sweep_stalled` is a warning, not a security event (rev 4.3 §9.5), so it stays out of the
  catalogue; the message now reads "the sweep-stalled warning". `cargo test -p vn-seclog --test catalogue_scan` 3/3 PASS.
- Re-begun sweeps (item 6) re-broadcast `CellFenced`, so workers answer twice: `decide` now keeps one report per
  (Cell, entity, state kind) (the latest), so an uncontested live holder never looks contested.
- The two fixes above did not clear the chaos-sim case (same plan, other seed). Third cause (the real one for this
  case): re-deciding an unsettled entity whose winner is **live** from its old kept evidence. A kept record below the
  cm's own later Resolve is not superseded by a live chain that does not lead back to its Cell (a Resolve resets the
  lineage), and a holder that received the entity after the reports were taken never reported: the kept record was
  restored beside it. Fix (deviation from §9.2 item 5 "whatever it fences"): an entry is decided again only by a
  sweep that fences one of its **watched** Cells (the winner or a witness died: k1, k4, zW0 all have that), or when
  it watches none (`Unsettled::due`, `kept_leases_of`; real cm + testkit). Unit test `settle::tests::
  only_entries_whose_watched_cell_is_fenced_are_due`. After it: `m1_rtj_chaos_sim` 2/2 PASS (50.9 s, load 0.3-1.2),
  authority_n1 15/15.
- Coordinator item (1): `vn-server --test children worker_kills_restore_the_same_entities_twice_...` run 3 times on my
  code (before the third fix: 1 run; with the first two fixes: 2 runs): PASS each (152.6-152.7 s, load 0.3-1.3), 0
  `resolve_fail`/`A3.resolve` lines in the logs. Not reproduced; the duplicate holders the chaos sim found (fixed
  above) are the mechanism that makes a receiver see a second Resolve announcement for one entity, so they are the
  likely cause of the event F2 saw. NOT proven: F2's failing log was not available to me.

# FINAL REPORT (A5-authority, server-engineer, wave 7)

Status: FINAL (2026-12-03). Stopped at a clean boundary. Task 1 is done, except for two restart/world-crash trace
tests. Task 2 is done for P3 and for the no-proof case; P1 needs H6-5, and P2 has no process-level replay. Tasks 3-4
were not started. Both coordinator items are handled (see "Coordinator items").

## Result
- Rev 4.3 §9.2 "settled before closed" is built end to end. The sans-IO `vn_repl::Unsettled` table and settling are
  used by the real cell manager and by the testkit fake. The store keeps the batches of fenced leases until
  `SweepClosed`. The cm logs open sweep leases (`SweepFenced`/`SweepClosed`) in its ConsensusLog and sweeps them
  again after a restart. Gauges are in place.
- Rev 4.2 §2.3 store gate is built: `CheckpointOpen`, `CheckpointLatest{cell, lease_epoch, fenced}` and
  `Recovering`.
- The production vn-store dead-proof skip is built: the store's lease table follows continuity from map deltas and
  `CellFenced`.
- §3.9 item 6 is built: a sweep is decided only on complete reports. A worker still silent at 2 × `report_wait` has
  its Cells fenced into the sweep.
- `n1_5_nack_cap_warns` is written and passes.
- §3.8 equivocation is built: `vn_repl::EquivocationIndex` (P1-P3), `repl.equivocation` → deny-list + fence + sweep,
  and `repl.transfer_conflict`. It runs in the real cm and in the testkit.
- vn-it chaos runs found three defects in my re-decision path, all fixed:
  1. `adopt` did not wait for the live leases of kept-batch Cells.
  2. An Activate that was already sent was withdrawn anyway.
  3. Live entities were re-decided from stale kept evidence. The fix narrows item 5 (see Deviations).

| Item | State | Regression test (mutation-checked: fails with the fix reverted) |
|---|---|---|
| §9.2 items 1-4: unsettled table, kept batches, settling, `SweepClosed` | DONE | `authority_n1::n1_2_winner_dies_before_applying`, `n1_2_winner_dies_after_applying` (M8 store keeps nothing / M9 cm records nothing), `n1_2_arriving_winner_dies` (M9), `n1_2_settles_and_closes`; vn-repl `settle::tests` (4) |
| §9.2 item 5: re-decide with kept batches (`extra`), withdraw Activates that can no longer apply | DONE, narrowed (see Deviations) | the n1_2 tests above; vn-repl `a_kept_batch_cell_s_live_lease_is_awaited_like_any_live_loser` (M16), `only_entries_whose_watched_cell_is_fenced_are_due`; vn-it `m1_rtj_chaos_sim` (M18 every entry due → duplicate) |
| §9.2 item 6: contest order, no alert when every loser is a kept batch | DONE (`SweepDecision::alert`) | no dedicated test |
| §9.2 item 7: ConsensusLog commands 25/26, snapshot 5, re-sweep at cm start | DONE (code) | NOT tested (`n1_2_cm_restart_with_open_decision` needs a cm-restart harness) |
| §9.2 item 5: cold start reads kept batches (zW0) | DONE in code (testkit cm survives `cold_start`; real cm via the restart re-sweep) | NOT tested (`n1_2_world_crash_with_open_decision`) |
| §9.2 item 8: gauges | DONE | — |
| §2.3 store gate + by-lease reads + close | DONE | `authority_n1::h6_12_replacement_cannot_overwrite_batch` (M10); vn-store `checkpoint_n1::h6_12_gate_and_kept_batches_in_the_production_store`, `a_cell_fenced_twice_keeps_both_batches_and_the_state_round_trips` (M12) |
| §9.1 production dead-proof skip | DONE | vn-store `checkpoint_n1::n1_1_production_store_skips_a_dead_proof_record` (M11) |
| §3.9 item 6: complete reports | DONE | `bus::tests::a4::a_sweep_waits_for_every_live_report_then_fences_the_silent_worker_into_it` (M14) |
| `n1_5_nack_cap_warns` | DONE | `authority_n1::n1_5_nack_cap_warns` (M13) |
| §3.8 equivocation | DONE for P3 and the no-proof case; (i) P1 and (ii) P2 not replayed | vn-repl `equivocation::tests` (5); `authority_h6::h6_8_iv_one_attempt_two_targets_is_p3` (M15), `h6_8_iii_two_bare_offers_are_no_proof`, `h6_8_honest_retry_is_not_equivocation` |
| Task 3: H6-4 walk proofs + `Moved{link: CommittedLink}`, H6-5 claim, H6-3 binding | NOT DONE (context/time) | — |
| Task 4: gateway on `vn_repl::AuthorityView`, b1/b2 testkit replays | NOT DONE (context/time) | — |

## Coordinator items
- **(1) `children.rs::worker_kills_restore_the_same_entities_twice_...` sees `repl.resolve_fail`.**
  - Not reproduced on my code: 3 runs, all PASS (152.6-152.7 s each, load 0.3-1.3), with 0 `resolve_fail`/`A3.resolve`
    lines in the logs. The first run was before the adopt/busy fixes; two runs were with them. None of the three
    runs included the `due` fix.
  - The vn-it chaos sim found duplicate ACTIVE holders created by my re-decision path (3 causes above, fixed). A
    duplicate holder makes receivers see a second, conflicting Resolve announcement, so it is the likely mechanism.
  - Not proven: F2's failing log was not available to me.
- **(2) The `catalogue_scan` failure on `"repl.sweep_stalled"`.** Rev 4.3 §9.5 defines it as a warning, not a
  security event, so it stays out of the catalogue. A4's assertion message now reads "the sweep-stalled warning".
  `catalogue_scan` passes 3/3.

## Changed
- `core/vn-repl/src/{settle.rs (new), equivocation.rs (new), recovery.rs, lib.rs}`
- `core/vn-bus/src/msg/{store.rs, mod.rs}`, `core/vn-bus/src/testing.rs`
- `server/vn-store/src/checkpoint/{core.rs, mod.rs, validate.rs}`, `server/vn-store/src/{partition.rs, service.rs}`,
  `server/vn-store/tests/checkpoint_n1.rs` (new)
- `server/vn-cell-manager/src/{bus.rs, state.rs, manager.rs}`
- `server/vn-cell-worker/src/{testkit.rs, cell.rs, msg.rs, bus_binding.rs}`,
  `server/vn-cell-worker/tests/{authority_n1.rs, authority_h6.rs}`
- `instruction/spec/net.md`: the N-A7 "As built" row; ConsensusLog format 5, commands 25/26.
- Outside my paths, compile-only: one line in `tests/vn-it/tests/m1_store_latency.rs` (`WriteOutcome::applied()`).

## Verified (real output; vn-build, `core` target, debug; `/` 39 GB used)
- `cargo test -p vn-repl -p vn-store -p vn-cell-manager` (last run): every binary ok.
  - vn-repl: lib 71, authority_a3 21, recovery_n1 2.
  - vn-cell-manager: lib 26, cluster_seam 32/32 in 62.6 s.
  - vn-store: checkpoint_n1 3.
  - vn-bus: all binaries ok in the previous run (it was not touched after that).
  - Load 0.9-1.2.
- `cargo test -p vn-cell-worker --features testkit`: lib 19, authority_h6 12, authority_n1 15, drain 1, sim_basic 1,
  sim_behaviour 8 all ok.
  - sim_chaos ended once with `error: test failed` and no FAILED/panic line. That points to a process killed by a
    signal (host CPU note in the wave-7 README).
  - Re-run 3 × alone: 4/4 each (36.1 s, load 0.75-0.93).
- vn-it, load recorded next to each:
  - `m1_rtj_chaos_bus`: 5 runs × 6/6 PASS (19.3-22.4 s, load 1.1-1.8).
  - `m1_rtj_chaos_sim`: 2/2 PASS (50.8-50.9 s, load 0.3-1.2) after the third fix. It FAILED before it (duplicate,
    seed 2141106825688608726 then 2141350375675924476).
- `vn-server --test children worker_kills...`: 3 × PASS, as described under coordinator item (1).
- `cargo clippy --no-deps --all-targets -- -D warnings`: clean on vn-repl, vn-bus, vn-store, vn-cell-manager and
  vn-cell-worker (testkit).
- `rustfmt --edition 2024 --check` on every file I touched: clean. I ran rustfmt per file, not `cargo fmt -p`, so
  F2's files were not touched; I checked that their hashes were unchanged.
- `cargo check -p vn-server -p vn-gateway -p vn-it --tests`: clean.
- `cargo test -p vn-seclog --test catalogue_scan`: 3/3.
- Mutations M8-M18: each run alone, then reverted; 0 markers left.
  - M17 (busy rule off in the fake) did not apply: its sed found no match after rustfmt. The busy rule therefore has
    no mutation-checked test.

## Deviations
- **Store gate.** The store learns "fenced" from the cm's sweep read (`fenced: true`), which is one replicated
  `Fence` command: it pins the lease and closes the gate above it. `CheckpointOpen` is sent only with a fenced Cell's
  sweep result. A lease above no fence (first grant, migration, resume) is open from its grant.
- **Item 5 narrowed.** An unsettled entry is decided again only by a sweep that fences one of its watched Cells, or
  when it watches none. "Whatever it fences" restored stale kept records beside live holders (chaos sim).
- **Already-sent Activates.** An entity whose earlier Activate is out to a Cell the new sweep does not fence stays
  with that run. Only its kept leases are merged into the entry.
- **New ids and messages.** Ids 0x1307 `CheckpointOpen`, 0x1308 `SweepClosed` and 0x1309 `CheckpointControlAck`
  [INVENTED, next free]. Both commands are acknowledged RPCs.
- **Caps** [INVENTED]:
  - 8 kept batches per Cell; one more is refused `Recovering`, failing closed.
  - 16 pinned leases per Cell.
  - 2^20 unsettled entries.
  - 65,536 open sweep leases.
  - 2^18 entries in the equivocation index.
  - `settle_every` 5 s.
- **Silent reporter (§3.9 item 6).** Its Cells are released in the log and join the sweep; the node is not
  deny-listed.
- **Duplicate reports.** `decide` keeps one report per (Cell, entity, state kind), the latest, because workers answer
  re-sent `CellFenced` again.

## Assumptions / Unknowns
- No game facts are involved. Every new number is an [INVENTED] engineering cap and is tagged in code. Nothing was
  added to 04-open-questions.md.

## README notes (for the orchestrator; I did not edit README.md)
- M1 authority (rev 4.3 §9.2 / §2.3 / §3.8 / §3.9 item 6) is built and tested at crate level and in vn-it chaos:
  - "settled before closed" (kept fenced batches, `SweepClosed`, re-sweep of open leases after a cm restart);
  - the store write gate;
  - the production dead-proof skip;
  - complete-report sweeps;
  - equivocation proofs.
- Still open: H6-3, H6-4 and H6-5, and the gateway's switch to `vn_repl::AuthorityView`.

## NEEDS
NEEDS: chief-architect — rule on two deviations: (a) the store gate is closed by the cm's fenced read and opened only after a sweep, while leases above no fence are open from their grant; (b) §9.2 item 5 is narrowed to re-decide an unsettled entity only when a sweep fences a Cell it watches, or when it watches none (vn-it chaos sim produced duplicates otherwise). Does the TLA model's `ReopenSweep` hold with (b)?
NEEDS: network-architect — confirm ids 0x1307/0x1308/0x1309 and the v2 `CheckpointLatest{cell, lease_epoch, fenced}` (N-A7 "As built" row).
NEEDS: server-engineer (next authority task) — H6-4 walk proofs + `Moved{link: CommittedLink}`, H6-5 claim in `AuthorityFetch` (this also unblocks b6 (i) P1), H6-3 binding, gateway on `vn_repl::AuthorityView` + b1/b2 replays, `n1_2_cm_restart_with_open_decision` (needs a cm-restart harness), `n1_2_world_crash_with_open_decision`, `n1_3_chain_lost_commit_two_crashes`, a process-level `n1_2_arriving_record_does_not_settle`, and a mutation-checked test for the busy rule.
NEEDS: qa-engineer — run the §9.8 chaos items on the real bus, and the vn-server children test under load, to confirm the `resolve_fail` that F2 saw is gone.
