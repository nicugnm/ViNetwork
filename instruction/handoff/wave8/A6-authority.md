# A6-authority — running report (server-engineer, wave 8, T3)

Status: IN PROGRESS (2026-12-03). Target dir `$HOME/.cache/vinetwork/target/core` (cold after the disk compaction), debug.

## State found
- HEAD 59569c0 (wave 7 checkpoint), clean tree except `.idea/`. vn-build `/` 6.6 GB used (stop line 35 GB), load 0.40,
  no target dirs (cold), no cargo running.

## Plan (task order from the dispatch)
1. QA7 product failure 1: `repl.resolve_fail` / `A3.resolve` after a rebalancing migration of a recovered Cell
   (`m1_rebalance_after_recovery`); promote the test; extend `children.rs` worker-kill security check to the run end.
2. H6-4 walk proofs + full `Moved{link: CommittedLink}`, H6-5 claim in the fetch, H6-3 decision binding (b3-b5).
3. Gateway onto `vn_repl::AuthorityView`, b1/b2 testkit replays.
4. `n1_2_cm_restart_with_open_decision`, `n1_2_world_crash_with_open_decision`, `n1_3_chain_lost_commit_two_crashes`,
   the already-sent-Activate test.

## Progress log
- (start) documents read (AGENTS.md, wave7 README, 01/02/03, brief, A4/A5/QA7 reports).
- 05:24 vn-it repro build (cold `core`, 33 s). Repro with `VN_IT_LOG=vn_cell_worker::cell=debug`: FAILS (InProc).
  Path: the migrated Cell 4's (lease 3) first **Ghosts** carry `changed` = its Resolve (epoch 2, decision 3/4);
  neighbours' `on_ghost` -> `AuthorityView::on_authority_changed` -> `on_resolve`; the view held (epoch 2, (4,2)).
- Root cause (proven by a unit test that fails before the fix with only that clause false): `on_resolve`'s `genuine`
  includes `!decisions.contains(decision)`, so an applied decision restated by its winner's continuity is a failed
  Resolve before G1's restatement branch is reached (QA7's hypothesis confirmed).
- Fix (`core/vn-repl/src/authority.rs` `on_resolve`): genuineness = entity, winner serves sender, epoch, cm signature.
  A genuine Resolve at/below the verified epoch: restatement/stale (unchanged). An applied decision above what the view
  holds (it forgot the entity): a gap with a fetch, never re-applied, no event. Forged / not-the-winner: still
  `A3.resolve`.
- Tests: new `authority_a3::qa7_a_resolve_restated_after_a_planned_migration_is_no_event`,
  `qa7_an_applied_decision_never_re_applies_and_forgeries_still_fail` (both FAILED before the fix, pass after). Two
  older assertions that encoded the bug ("replay of the same decision by its winner = ResolveFail", `resolve_rules`
  and `p2_a_resolve_restated_after_the_fetch_answer_is_no_event`) now assert Unchanged + no event + the view keeps
  its record (the replay still never re-applies). vn-repl: lib 71, authority_a3 22, recovery_n1 2, all ok.
- vn-it `m1_rebalance_after_recovery`: 2/2 PASS after the fix (33.6 s, load 6.2 -> 3.5 during the build tail);
  `known_failure_` prefix and `#[ignore]` removed; added to `exit-suites.sh m1` (m1-vn-it), `known-rebalance` removed.
- `children.rs` worker-kill: new `whole_run_security_lines` checks every security line from the supervisor start to
  the end of the bots (only `repl.stale_lease` counted, not failed); the run also logs how many planned migrations
  moved a Cell holding entities (the QA7 trigger). Run pending.
- Gateway shim `server/vn-gateway/src/authority.rs` has the same dedup-in-genuine pattern (+ exact winner lease): to
  be removed with task 3 (gateway on `vn_repl::AuthorityView`), not patched twice.
- 05:33 children worker-kill (vn-server debug, `core` target, `/` 20 GB): PASS 153.4 s (load 4.1 -> 4.9; restored after
  2.42 s / 1.57 s, supervisor RTOs 73/57 ms); whole-run check: 0 security events, 0 `repl.stale_lease`, and **4 planned
  migrations of a Cell holding entities** (the QA7 trigger occurred).
- 05:37 mutation (dedup clause back in `genuine`): children worker-kill FAILS at the new whole-run check with the QA7
  events (`repl.resolve_fail` / `A3.resolve` at Cells 50, 27 (sender (49, 4)) and 40 (sender (38, 2))), 151.3 s,
  load 3.5 -> 1.3. Mutation reverted (grep: 0 markers). **Task 1 DONE.**
- Task 2 started: vn-repl `AuthorityClaim` + `AuthorityFetch.claim` (schema 2, cap 256, no v1 reader), the view keeps
  the claim's token + link and sends it; new `vn_repl::walk` (`check_proof`, `commit_refutes`, `resolve_refutes`);
  H6-3 `decision_binds(d, header)` on both contexts (`verify_decision` kept as a failing default only so fz07 still
  compiles), `InboundLink::Decision` proves nothing in C6 and in the walk.
- Task 2 code (05:40-06:20):
  - vn-bus `AnswerKind` = `Holder{epoch, proof: InboundLink}`, `Moved{link: CommittedLink}`, `Unknown`,
    `Offering{epoch, offer, proof}` (tag 4 `HolderVia` retired); worker `answer_query` sends proofs (ARRIVING:
    the uncommitted Offer) and `Moved` only with the Commit (RTJ `Forward.commit` kept with the forwarding entry).
  - cm walk rewritten on `vn_repl::walk` (`walk_with` takes an injected hop query): proofs checked per H6-4 (an
    uncommitted Offer counts only with the Commit of that header, from a `Moved` answer or the source asked once;
    dead links: no record, no event), H6-5 refutation by a verified Commit of the holder at >= its epoch (claim,
    proofs, `Moved` links, and the cm's equivocation index via new `EquivocationIndex::commits_of`) or a Resolve
    above it; never below the cm's newest Resolve (index, decision log, or the claim's verified Resolve: §9.6 item 1);
    refused answers log `repl.pair_violation` naming the **answering** node (counter `walk_refused`; the fetch
    handler no longer blames the fetching node); the walk's verified Commits feed the equivocation index.
    Corroboration accepts only `Holder` answers whose committed proof chains from the broken Cell and is alive.
  - relay arms on the new shapes.
  - Tests: cm `h6_4_bare_holder_not_certified`, `h6_4_an_arrival_counts_only_with_its_commit`,
    `h6_5_stale_holder_refuted` (incl. the claim-less case after the Commit was seen and the A->Z->C case);
    vn-repl `walk::tests` (2), `authority_a3::h6_3_decision_is_single_use`,
    `recovery_n1::h6_3_decision_bound_to_one_transfer_in_c6`, wire round trip of fetch v2.
  - net.md N-A4 implementation-status note (wave 8) and the N-A9 row.
- 06:30 coordinator item 5 received (ADR-0003 rev 4.4 "A fence of a live holder": `grant(Recover)` checks the store's
  `Fence` ack; store floor at `Fence{L}`; holder drops a Cell when its map mirror shows the lease ended, mirror gap
  > 4 s = no heartbeat answer; re-grant >= 6 s after the end commits). Queued after tasks 3-4.
- `AuthorityAnswer` kept at **schema 3** (the A4 interim v2 is "ratified as interim", rev 4.4; the H6-4 form replaces it
  as a clean break, no dual reader); `bus_message!` gained a `v3 breaking` form (shared `@breaking` arm). net.md row
  0x100C updated to 3. vn-bus `samples_cover_the_catalogue` caught a second sample I had added: one sample kept
  (the largest form); new codec test `every_answer_form_round_trips_and_older_schemas_are_refused`.
- 06:45 task 2 verification batch 1 (`/` 25 GB; load 12.4 at the start (another agent building), 7.3 at the end):
  rustfmt applied to my files, `--check` clean. Mutations (each alone, restored; the targeted test FAILS):
  M20 cm treats an invalid proof as proven -> `h6_4_bare_holder_not_certified` FAILS; M21 an uncommitted Offer proof
  counts as proven -> `h6_4_an_arrival_counts_only_with_its_commit` FAILS; M22 no Commit refutes -> `h6_5_stale_holder_refuted`
  FAILS; M23 the view checks the superseded (entity, holder) rule -> `h6_3_decision_is_single_use` FAILS; M25 the
  fetch drops the claim -> `h6_5_the_fetch_carries_the_claim` FAILS. M24 (C6 binding) did not apply (rustfmt reflowed
  the line): redone in batch 2.
- Clippy found 3 findings in my vn-repl changes (`result_large_err` on `lease_check`/`check_offer`: the verdict now
  carries a fetch with a claim, ~200 B, refusal path only -> `#[allow]` with that reason; `sort_by_key`): fixed.
- **Blocker (not mine):** `server/vn-plugin-host` does not compile against the working tree's `runtime/vn-plugin`
  (new `ToWorker::Seal` / `FromWorker::Sealed` variants not matched in host.rs:755 / worker.rs:345): another agent's
  in-flight change. vn-it and vn-server cannot build until it lands; vn-it re-run pending.
- Task 4 (partial): A5's "an already-sent Activate keeps the entity with its run" rule extracted into one shared
  `vn_repl::SweepRun::kept_by_sent_activates` (the cm and the testkit fake both call it; was duplicated inline);
  unit test `recovery::tests::an_already_sent_activate_keeps_its_entity_with_its_run` (mutation M26 in batch 2).
- 07:00 **Incident (mine, recovered):** the batch-2 mutation script was spliced with `head -27` and the cut joined two
  `run` lines, so `run M24 …` became the "test command" of the M20 call; the nested call overwrote the shared backup
  and the outer restore wrote `core/vn-repl/src/checkpoint.rs`'s content into `server/vn-cell-manager/src/bus.rs`.
  Detected by clippy (`unresolved import crate::authority` in bus.rs). Recovery: bus.rs re-read from HEAD with
  `git show HEAD:… >` (no checkout; bus.rs had no other working-tree change: last commit bdb1cfa, tree clean at start,
  owned path) and every edit of mine re-applied from the scratch drafts (walk), the same edits as before (types,
  counter, fetch handler, relay arms, sent-Activate call, tests). checkpoint.rs, recovery.rs and testkit.rs were
  checked intact (their own diffs, `decision_binds` x5, `kept_by_sent_activates`). New script: one backup per
  mutation, no nesting, restore verified with `cmp`. bus.rs re-verified in batch 3 (tests, mutations, clippy).
- Batch 2 results that stand: rustfmt applied; vn-repl lib 74 / authority_a3 24 (+1 since) / recovery_n1 3; cm lib 29;
  vn-cell-worker testkit authority_n1 15, authority_h6 12, sim_chaos 4 (36.6 s); M26 (sent-Activate rule off) FAILS
  `an_already_sent_activate_keeps_its_entity_with_its_run`; vn-cell-worker (testkit) clippy clean.
- 07:20 batch 4 (load 10.5 during vn-it, other agents building): vn-it `m1_rebalance_after_recovery` 2/2 (17.1 s),
  `m1_rtj_chaos_bus` 6/6 + 1 ignored soak (19.4 s), `m1_rtj_chaos_sim` 2/2 (84.9 s); vn-server children worker-kill PASS
  (152.8 s; restored 2.57 s / 2.48 s; RTOs 75/58 ms; whole run: 0 security events, 0 stale_lease; this run had 0
  planned migrations of a Cell with entities). Final checks: rustfmt --check on my 22 files clean; exit-suites.sh
  `sh -n` + shellcheck clean; clippy -D warnings clean on vn-gateway, vn-it (and earlier vn-repl, vn-bus,
  vn-cell-manager, vn-store, vn-cell-worker testkit); vn-server clippy blocked by another agent's in-flight
  `supervisor.rs:352` (`pending_renew` never read) and `plugins.rs:2087` (`exec_memory`), not my files;
  catalogue_scan 3/3. `/` 26 GB.

# FINAL REPORT (A6-authority, server-engineer, wave 8)

Status: FINAL (2026-12-03 07:25). Stopped at a clean boundary: tasks 1 and 2 DONE, task 4 one of four items DONE,
task 3 and item 5 NOT STARTED (context budget). Full details in the progress log above.

| Item | State | Regression test (mutation-checked: fails with the fix reverted) |
|---|---|---|
| T1 QA7 product failure 1 (`repl.resolve_fail` after a planned migration of recovered Cells) | DONE: root cause = dedup clause inside `genuine` in `AuthorityView::on_resolve` (proven: unit test fails with only that clause false) | `authority_a3::qa7_a_resolve_restated_after_a_planned_migration_is_no_event`, `qa7_an_applied_decision_never_re_applies_and_forgeries_still_fail` (fail before the fix); vn-it `m1_rebalance_after_recovery` promoted (2/2, was 0/2) and added to `exit-suites.sh m1`; children worker-kill whole-run check (mutation: FAILS with QA7's 3 events) |
| T2 H6-4 proofs in walk answers, `Moved{link: CommittedLink}` | DONE (cm walk on `vn_repl::walk`; `AuthorityAnswer` schema 3) | cm `h6_4_bare_holder_not_certified` (b4; M20), `h6_4_an_arrival_counts_only_with_its_commit` (M21); vn-bus codec test |
| T2 H6-5 claim in the fetch | DONE (`AuthorityFetch` v2 + `AuthorityClaim`; refutation by Commit/Resolve, also from the equivocation index) | cm `h6_5_stale_holder_refuted` (b5 incl. A→Z→C; M22), `authority_a3::h6_5_the_fetch_carries_the_claim` (M25) |
| T2 H6-3 decision binding | DONE (`decision_binds(d, header)` on both contexts; bare decision id proves nothing) | `authority_a3::h6_3_decision_is_single_use` (b3 view half; M23), `recovery_n1::h6_3_decision_bound_to_one_transfer_in_c6` (b3 C6 half; M24) |
| T3 gateway on `vn_repl::AuthorityView`, b1/b2 testkit replays | NOT STARTED | — |
| T4 already-sent Activate stays with its run | DONE (shared `SweepRun::kept_by_sent_activates`, used by the cm and the testkit) | `recovery::tests::an_already_sent_activate_keeps_its_entity_with_its_run` (M26) |
| T4 `n1_2_cm_restart_with_open_decision`, `n1_2_world_crash_with_open_decision`, `n1_3_chain_lost_commit_two_crashes` | NOT DONE | — |
| Item 5 (ADR-0003 rev 4.4 live-holder fence conditions) | NOT STARTED | — |
