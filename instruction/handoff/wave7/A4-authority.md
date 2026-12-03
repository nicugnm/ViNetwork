# A4-authority — running report (server-engineer, wave 7, T3)

Status: IN PROGRESS (2026-12-02). Target dir `$HOME/.cache/vinetwork/target/core` (warm, mine alone), debug.

## State found
- HEAD 69956f9 + G1/G2/G4 working-tree changes. vn-build `/` 33 GB used (stop line 40 GB), load 0.40.
- G1-authority final report: P2, W6code-1/3/19/20/26, §9.6, W6code-15 oracle done; §9.1-§9.5, step 5, H6-3/4/5,
  gateway on `vn_repl::AuthorityView`, per-entity Commit, b1/b2 testkit, OFFERING census NOT done.

## Plan (task order from the dispatch)
1. Brief step 5 + rev 4.3 §9.1-§9.5 + §9.2 items 9-11 (store skip / schema 2, settle-before-close, remove
   `source_fenced`, target ARRIVING escalation, cm relay, SweepAck seq, nack cap, N1-4, N1-5).
2. H6-4 proofs in walk answers, H6-5 claim in fetch, H6-3 decision binding.
3. Gateway on `vn_repl::AuthorityView`, per-entity Commit in checkpoints, b1/b2 testkit, OFFERING census.

## Progress log
- (start) documents read; exploring code.
- Design (deviation from brief §2.1 naming, same content): the per-entity Commit is a new `InboundLink::Committed(
  CommittedLink)` (tag 4) — the brief's `Proof::Offer{.., LinkSig::Commit}`; `InboundLink::Offer` is the
  brief's `LinkSig::Offer` (ARRIVING). No rename to `Proof` (keeps fz27/vn-store tests/benches compiling, which
  are outside my paths). `validate_batch` keeps its signature (step 1 of §9.1); the liveness step is a new
  `vn_repl::checkpoint::dead_proofs` + `strip_skipped`.
- Order of work: (A) vn-repl types + sweep rules (Arriving, valid/pending, H6-7, CAS `was`, Discard, Resolve rule,
  contest order); (B) worker (no promotion, C4 scope, CAS + SweepAck seq, Discard, relay results, target escalation,
  skip handling, deferred tombstone, start_offer guard); (C) testkit fake cm/store; (D) trace tests; (E) vn-bus wire +
  CmBus + vn-store production path.
- (A) vn-repl DONE, green (lib 59 + authority_a3 20; clippy clean): `InboundLink::Committed`, `BatchContext::
  verify_commit`, `proof_is_dead`, `dead_proofs`/`strip_skipped`/`MAX_SKIPPED`, CarriedByEpoch in C6 step 1, copy
  Commit verified; recovery: `LiveState::{Arriving, Passed{link}}`, `ReportedState`, `SweepAction` with `was`,
  `Drop.cancel`, `Discard`; validity/pending rule, H6-7 rules, contest order, Resolve for dead-proof/ARRIVING
  winners, `sweep_with` (per-entity extra fenced Cells), `SweepRun` (sans-IO CAS lifecycle: Activate gated on live
  losers' acks, nack → re-decide, `SWEEP_REDECIDE_MAX` 3 → `Stalled`). New tests `recovery_n1.rs` (2) + 5 unit tests.
- (B) worker: promotion removed (`source_fenced` only marks `source_dead`), C4 scope, `reports_of`, CAS `on_sweep` +
  `SweepAck{seq, nacks}` (repeat → same ack), in-place Activate (ACTIVE/ARRIVING/OFFERING winners), Drop{cancel},
  Discard, forget_incoming on Drop/Discard, `Passed` only with the Commit, target escalation, `on_relay`
  (Have/Refused/Commit/Discard; Refused valid past the 8 s window), skip handling, deferred tombstone, start_offer
  guard, drain re-write after skips. Wire: `SweepResult.seq` (v2), `SweepAck` 0x1015, `AuthorityEscalate.side` (v2),
  new `AuthorityRelay` 0x1016 [INVENTED id, next free; net.md row to add]. Compiles with testkit.
- (C) testkit fake cm on `SweepRun` (seq, re-send every report_wait, stall fence at 4x, relay both sides and for
  pending arrivals), fake store skip. Tests `authority_n1.rs` written (8). Run pending.
- (C)/(D) testkit + tests GREEN: vn-cell-worker `--features testkit` lib 19, authority_h6 9, authority_n1 8, drain 1,
  sim_basic 1, sim_behaviour 8, sim_chaos 4 (load 0.3-0.8). sim_chaos `single_worker_crash_*` passes WITHOUT the
  promotion (the sweep now answers ARRIVING). Two bugs found on the way and fixed: (1) a `SweepRun` re-emitted an
  applied Activate on a late loser ack (infinite nack loop, seen as sim_behaviour hang/SIGSEGV in
  `poisoned_checkpoint_batch_captures_nothing`); (2) `sweep_with` ignored a fenced Cell's **replacement** reports
  (same CellId), so its CAS nack never superseded its old batch. Unit tests for both in vn-repl.
- Test adjustments (not weakenings): `h6_1_late_refused_ignored`, `h6_6_replacement_drops_predecessor_query` and
  `w6_15_...` now also drop the cm's relay frames (otherwise the new relay legitimately ends the stuck state the
  test sets up); the oracle test still shows detection, the relay is covered by `target_escalation_relays_a_lost_
  commit`.
- (E) CmBus ported to `SweepRun` (seq per (cell, lease), outstanding results re-sent every report_wait, stall fence
  after 4x via release + `CellLeaseRevoke{Fenced}` + sweep, `SweepAck` arm with verified nacks, Activate gating,
  `sweep_redecide_fence` M3 switch default off), relay (`AuthorityEscalate{side}` → `AuthorityQuery` → `AuthorityRelay`),
  report_ok for `Arriving`/`Passed{link}` and Commit verification. `AnswerKind::Moved` gains `commit: Option<Sig>`
  (AuthorityAnswer v2, max 512) so the relay can pass the Commit on. Tests running.
- vn-bus all binaries green; vn-cell-manager lib 25, backup 2, clocks 6, **cluster_seam 32/32** (real in-process and
  UDS mTLS buses, the new CmBus sweep/ack/relay path) green; rest of the run pending.
- OFFERING gauge: `WorkerStats::offering` (roles/worker.rs) and `offering` field in the dev census line (dev.rs). The
  child-layout census line is logged by the supervisor (F2's file): NEEDS F2 to add `offering` there.
- ALL GREEN at crate level (load 0.3-1.4): vn-repl 61+20+2; vn-bus all; vn-cell-manager lib 25, backup 2, clocks 6,
  cluster_seam 32, cold_start 12, fence 13, id_blocks 4, leases 7, resolve 9, state_props 5; vn-store all (14+5+8+12+
  3+3); vn-cell-worker (testkit) all. clippy `--no-deps -D warnings` clean on vn-repl, vn-bus, vn-cell-worker
  (testkit), vn-cell-manager. vn-store clippy fails only in `idem.rs:521` (F2's in-flight file, not mine). rustfmt
  applied to every file I touched.
- Mutation runs (each alone, then reverted; 0 markers left): M1 promotion back → `n1_p_..._with_the_offer_copy`
  FAILS; M2 window on the relay's Refused → `n1_4_relay_refusal_after_the_window` FAILS; M3 no dead-proof skip →
  `n1_1_dead_proof_record_is_skipped` FAILS; M4 no CAS check → `h6_9_cas_nack` FAILS; M5 no re-send →
  `n1_5_lost_ack_is_repeated` FAILS; M6 no target escalation → `target_escalation_relays_a_lost_commit` FAILS.
- (resumed after the usage-limit pause, 2026-12-03) net.md N-A4: row 0x1016 `AuthorityRelay` and an
  implementation-status note (what of N-A4 is built, the interim `Moved{.., commit}` answer, `InboundLink::Committed`)
  are in place. vn-it `m1_rtj_chaos_bus` + `m1_rtj_chaos_sim` built in the `core` target (disk 34 GB); run in
  progress.
- vn-it first run: `m1_rtj_chaos_sim` 2/2 PASS; `m1_rtj_chaos_bus` 2/6 PASS, 4 FAIL at `reports_refused == 0` (no
  duplicate, no loss, all recovered). Cause (mine): `Cell::reports_of` built `LiveState::Passed` for any committed
  incoming entry, also from live sources; the cm refuses a Passed whose source is not fenced. Fix: Passed only in
  the C4 answer for that fenced source (`reports_of(e, passed_from)`). After: chaos_bus 4 runs 6/6 PASS each (load
  0.6-1.4, 19-22 s), chaos_sim 2/2 PASS (load 0.7, 50 s); vn-cell-worker suites and cluster_seam 32/32 re-run green.
- Deferred tombstone test `n1_2_deferred_tombstone_rides_after_the_record` PASS; mutation M7 (no deferral) FAILS it.
- clippy `--no-deps -D warnings`: clean on vn-repl, vn-bus, vn-cell-worker (testkit), vn-cell-manager, vn-it.
  vn-server: findings only in edge/mod.rs:1648, hooks.rs:152, resources.rs:721 (not my files; roles/worker.rs and
  dev.rs clean). vn-store: only idem.rs:521 (F2's). Disk 35 GB.

# FINAL REPORT (A4-authority, server-engineer, wave 7)

Status: FINAL (2026-12-03). Stopped at a clean boundary: task 1 (step 5 + rev 4.3) done for the transfer machine,
the sweep and the relay end to end (worker, testkit, real cm); settle-before-close, the store gate and the production
store skip are not done; tasks 2-3 only the per-entity Commit and the OFFERING gauge.

| Item | State | Regression test (fails before the fix: mutation-run) |
|---|---|---|
| §9.3 no promotion; `LiveState::Arriving`; sweep answers ARRIVING (Activate under Resolve, in place / Discard) | DONE | `authority_n1::n1_p_arrival_survives_source_crash_with_the_offer_copy` (M1), `..._older_batch`; vn-repl `an_arrival_whose_fenced_source_kept_the_offer_copy_is_activated`; sim_chaos `single_worker_crash_*` green without the stopgap |
| §3.9 item 2 validity / pending; §3.7 H6-7 rules; Resolve for dead-proof and ARRIVING winners; contest order | DONE (vn-repl) | `an_arrival_with_both_ends_live_is_pending`, `cold_start_pair_evidence_beats_stale_records` (bare-Offer case), `rule_a_live_holder_keeps_and_a_dead_proof_is_resolved` |
| §3.9 item 7 CAS (`was`), `Drop{cancel}`, `Discard`, Activate only after live losers ack | DONE (vn-repl `SweepRun`, testkit, CmBus) | `h6_9_cas_nack` (M4), `sweep_run_gates_the_activate_on_live_losers_and_emits_it_once`, `sweep_run_nack_redecides_with_the_fresh_report`, `plain_actions_carry_was_and_cancel` |
| §9.5 `seq`/`SweepAck`, re-send, stall fence (4x), nack cap (warn; M3 switch `sweep_redecide_fence`) | DONE | `n1_5_lost_ack_is_repeated` (M5), `n1_5_silent_loser_is_fenced`; nack-cap test `n1_5_nack_cap_warns` NOT written |
| §3.2 item 5 target escalation + §3.9 item 3 relay (both sides, pending arrivals) | DONE | `target_escalation_relays_a_lost_commit` (M6) |
| §9.4 relay Refused valid past the 8 s window | DONE | `n1_4_relay_refusal_after_the_window` (M2) |
| §9.1 skip dead proofs (C6 two-step), Cell handling of `skipped`, start_offer guard, drain rewrite | DONE in vn-repl + testkit store + Cell; production vn-store skip NOT done | `n1_1_dead_proof_record_is_skipped` (M3), vn-repl `n1_1_invalid_proof_still_refused`, `n1_1_dead_proof_record_is_skipped_not_refused` |
| §9.2 items 9-11 (forget incoming on Drop/Discard, Passed only with Commit, deferred tombstone) | DONE | `n1_p_..._older_batch` (incoming forgotten), `n1_2_deferred_tombstone_rides_after_the_record` (M7) |
| §3.9 item 1 verified reports incl. Commits; item 5 C4 scope | DONE | cm unit tests (`passed()` now committed), vn-it `m1_rtj_chaos_bus` reports_refused = 0 |
| per-entity Commit in checkpoints | DONE as `InboundLink::Committed` | vn-repl `n1_1_*`, testkit records |
| OFFERING gauge + census | DONE in `WorkerStats::offering` + dev census line; supervisor census line NEEDS F2 | — |
| §9.2 items 1-8 (unsettled table, kept batches, `SweepClosed`, cold start kept batches, restart), §2.3 store gate (`CheckpointOpen`, `CheckpointLatest{lease}`), §3.9 item 6 (complete reports), §3.8 equivocation | NOT DONE | — |
| Task 2: H6-4 proofs in walk answers, H6-5 claim, H6-3 binding | NOT DONE (interim: `Moved` carries the Commit) | — |
| Task 3: gateway on `vn_repl::AuthorityView`, b1/b2 testkit replays | NOT DONE | — |
