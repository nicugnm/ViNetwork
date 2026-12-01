# A2-authority — running report (server-engineer, wave 5, T3)

Status: FINAL (2026-12-01). The final report is at the end of this file. Target dir `$HOME/.cache/vinetwork/target/H1a-clock` (A1's warm cache), debug.
Fuzz: `$HOME/.cache/vinetwork/target/A2-fuzz` (cleaned after use).

## State found
- A1's tree (wave-5 Part 2 continued): attempt ids (H6-1), Commit/ARRIVING/Cancelled inside the Cell, `departure_grace`,
  57-byte frame header with `ADDRESSED` + `to_cell/to_lease_epoch`, `Hosted::is_held()`, trace-replay harness
  `server/vn-cell-worker/tests/authority_h6.rs` + testkit fault hook.
- Open defect: vn-it m1_process two-worker-kill census 12 → 11 for the last 6 s, aligned with Cell 37's planned
  migration (A1's suspicion: addressing drops frames to a Cell's previous lease across a planned migration).
- vn-server does not compile (I2's in-flight `ChildKind::Plugins` arms in sandbox.rs) — crate-level work until it does.

## Plan (task order)
1. `continuity_epoch` (brief §3.6 / §3.9 item 4): planned migration keeps links + addressed frames valid; fencing
   kills the old lease's signatures. Attribute the two-kill census loss with evidence + crate-level reproduction,
   root fix, regression test failing before the fix, ≥5 passing runs.
2. H6-2 third-party half: `AuthorityLink::{Committed, Resolve}`, vn-repl third-party rule, keyframes, edge commit
   digest verification, gateway shim → `vn_repl::AuthorityView`; trace replays b1/b2.
3. If context allows: H6-3 binding, H6-4 walk proofs, H6-5 claim in fetch; b3/b4/b5.
4. fz07/fz27 to the new header/frame, seeds refreshed, reproducers replayed (nightly, A2-fuzz dir, cleaned).

## Progress log
- (start) documents read; exploring code.
- Defect attribution, evidence so far (A1's logs kept in `~/.cache/vinetwork/target/H1a-clock/vn-it-logs/`):
  - The two failing two-kill runs (`vn-server-23526-*.log` 13:18, `vn-server-39557-*.log` 13:27) lost the **same**
    entity: id 9 (decoded from the census XOR: `3761100406970705827 ^ 11141146927370897351` = `census_hash(9)`).
  - In 23526 the drop (13:20:42.4, 148 s after session 7 bound) happened with **no migration in progress** (the last
    migration was at 13:20:04); in 39557 it coincided with Cell 37's drain (13:30:22.1, 144 s after bind). So the
    alignment with Cell 37 is not causal by itself.
  - No `escalating` line in either log: the entity was not stuck OFFERING (that escalates after 1 s at WARN); it was
    removed (census counts ACTIVE+ARRIVING in Active-phase Cells).
  - Both failing runs started with **all 12 avatars on sim-0** (`per_worker=sim-0:12/12,sim-1:0/0`); all three passing
    runs (A1's 36156 and my 60441, 63872) started 8/4. The early rebalance then migrated populated Cells
    (Cell 49 sweep `reports=2`, Resolves for entities 9 and 12) — e9's history: Resolve into 49@2 (epoch 2), handed
    to sim-0 (epoch 3), restored by Resolve into Cell 27 after the first kill (epoch 5), lost ~100 s later.
  - Debug traces added to the transfer machine (commit/cancel/refuse+reason/sweep-drop/query/stale-addressed, Cell
    drops) and loops over pinned binaries (`$HOME/.cache/vinetwork/a2-bins`), incl. a variant that SIGSTOPs sim-1 for
    8-10 s at start to force the failing 12/0 placement. Results on the current tree: 9 runs with the 8/4 placement
    and 6 with 12/0: **0 census losses**. Other failures seen: 2× RTO flake (round 2 victim hosted 0 entities at the
    kill, so `census_back` sees no dip — test design, qa), 1× all 12 avatars despawned by the orphan sweep under
    heavy parallel load (sessions lost their live gateway; environment/load, not authority).
  - Cell 37 is **ruled out** as the cause in 39557 from the log alone: its migration sweep had `reports=0` and
    recorded **no Resolve**, so at its fence no live worker had an RTJ entry naming 37 or an entity whose proof named
    37, and 37's final batch held no record or copy of e9. A frame addressed to 37's old lease cannot have carried e9.
  - Precursor found in the debug runs: e9 (and e11) sit at the 27/28 ↔ 50 border and are **refused by Cell 50 for
    70+ s** across leases 3, 4, 5 (attempts 1…214) after 50's planned migration at 14:23:39 — a liveness bug of its
    own; refusal reasons now logged (next run).
- Continuity implemented (crate level, compiles, crate tests green except one old-format snapshot test, fixed):
  cm state `continuity_epoch` per Cell (snapshot format 4), `LeaseState::Migrated`, commands `ReleaseMigrated`
  (23) / `GrantMigrated` (24); wire: `CellLeaseGrant`/`PartitionMapDelta` schema 2 with `continuity_epoch`,
  `GrantMode::Migrate`, `ReleaseReason::Migrated`, `OfferCopy.commit` (batch schema 2: CheckpointWrite /
  CheckpointRecovered / CheckpointLatestResult / RtjReturn v2 breaking); `MapMirror` continuity + fence floor;
  worker: drain settle phase (≤ `drain_settle_max` 2 s), settled drains release as `Migrated`, `GrantMode::Migrate`
  restores the final checkpoint as it is (no sweep, no Resolve), continuity-aware addressing and token checks
  (`vn_repl::same_continuity/serves`), `CellFenced` raises continuity at once; vn-repl `AuthorityContext::
  continuity_epoch`, `is_dead`, `check_offer` accepts an earlier target lease of the same continuity.
- Regression test `vn-cell-manager tests/cluster_seam.rs::{inproc,uds}_a_settled_planned_migration_keeps_continuity_
  without_a_sweep`: 5/5 runs pass; mutation (settled drain released as `Released`, i.e. the old sweep-based
  migration) → both FAIL ("did not complete at the same continuity"). State test
  `state::tests::continuity_survives_planned_migrations_only`; views tests `continuity_follows_the_map_and_a_fence_
  raises_it_at_once`, `a_continuity_above_its_lease_does_not_decode`.
- Step 2 (third-party half of H6-2) landed except the gateway shim replacement: `AuthorityLink::{Resolve (2),
  Committed (3)}`; vn-repl third-party rule with continuity and dead links; continuity re-binding of a verified
  holder; Cells announce/keyframe only committed links; edge verifies the Commit digest. Tests (vn-repl
  `authority_a3.rs`): `h6_2_refuser_cannot_announce` (b1: Offer signature in the Commit slot, random signature; gateway
  and Cell-B views), `h6_2_refuser_cannot_hand_on` (b2), `a_committed_link_serves_only_the_same_continuity` (H6-6 /
  H6-12 x2 replay), `a_dead_source_lease_proves_nothing_on_the_plus_one_path` (H6-11),
  `bare_offer_and_bare_decision_links_do_not_decode`; edge `an_offer_signature_in_the_commit_slot_is_refused_at_the_
  edge`.
- Crate tests after both steps: 0 failures (vn-bus, vn-repl, vn-cell-manager, vn-store, vn-cell-worker
  `--features testkit`, vn-server `edge::`, vn-gateway); clippy `-D warnings` clean on vn-bus, vn-repl,
  vn-cell-worker (testkit), vn-cell-manager, vn-store, vn-server, vn-gateway, vn-it; fmt clean.
- Disk: C: at 1.7-2.1 GB free from 16:34 (orchestrator notice); pinned binaries deleted; no fuzz build yet.
- vn-it on the continuity tree (pre-walk-fix vn-server, VN_LOG worker debug): ladder child PASS, ladder dev PASS
  (0 refusals), `m1_rtj_chaos_sim` 2/2 PASS; two-kill 5 runs: 3 PASS, run 1 FAIL (census 11 at the end — the defect,
  now with debug logs), run 4 FAIL (round 2 "not back within 8 s": the crash ring attributed the SIGKILL to session
  12 and the cm quarantined it, `flt.child_abort … quarantining the session` — not authority).
- **DEFECT ATTRIBUTED (proven).** Log `vn-server-14993-*.log` (run 1): the census lost entity 6 at 14:58:39.8 and never
  got it back, but entity 6 never left Cell 27@2 on sim-1: from 14:58:39.3 on, 27 offered it to Cell 50 every 10
  ticks and 50 refused each attempt `why="not_verified"` (attempts 2…30+). The census counts ACTIVE/ARRIVING only and
  is sampled once per second (child stats interval) = every 30 ticks, phase-locked with the 10-tick
  Offer→Refused→retry cycle; every sample hit the OFFERING window, so the entity read as "lost" for the rest of the
  run. A1's failing runs show the same pattern (entity 9 at the 27/28 ↔ 50 border; my earlier freeze runs showed it
  refused by 50 for 70+ s). Root cause (two parts):
  1. **cm walk (root).** Cell 50's view did not know entity 6, so its fetch had no anchor; `CmBus::walk` started at
     the entity's **creator node** (sim-0, killed in round 1) → no answer → `corroborate` accepts only Offer-proven
     `HolderVia` answers, but 27@2 holds the entity **by Resolve** (restored after the kill) and answers `Holder` →
     `FetchError::Broken` on every retry → 50 refuses for ever. Fix: the walk starts at the winner of the cm's own
     newest Resolve when it is newer than the anchor (ADR-0003 §D7 rev 4.2 / brief §3.4, H6-4 walk-start rule):
     `CmBus::{note_resolved, walk_start}`, index `resolved` (≤65,536, seeded from the logged decision stream at cm
     start).
  2. **Why 50 never knew it.** `Hosted::ghost_told` was keyed by CellId: after 50 got a new lease (a fresh Cell with
     an empty view: kill, migration), the source never re-sent the `AuthorityChanged` in its ghosts. Now keyed by
     (cell, lease epoch) and pruned to the current ghost targets.
  - Regression test `cluster_seam.rs::{inproc,uds}_an_unanchored_fetch_finds_an_entity_restored_by_resolve_after_
    its_creator_died` (creator A dies, entity restored by Resolve on B, an unanchored fetch over the bus): with the
    fix 5/5 runs PASS; with the old walk start (mutation `resolved = None`) both FAIL ("no verified record").
  - Not the cause: Cell 37's migration / addressing across a planned migration (A1's hypothesis) — ruled out above.

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (A2-authority, server-engineer, wave 5)

## Result
- **Open defect attributed, proven and fixed at the root.** The two-worker-kill "census 12 → 11" is not a lost entity:
  the entity sits alive in Cell 27 in an endless Offer → `Refused(not_verified)` loop towards Cell 50 (period 10
  ticks); the census counts only ACTIVE/ARRIVING and is sampled every 30 ticks, phase-locked with the loop, so it
  never sees it. Cell 50 refuses because it cannot verify the holder: its view never learnt the entity (the source's
  `ghost_told` was keyed by CellId, so a neighbour with a new lease, i.e. a new view, was never re-told), and its
  unanchored fetch fails for ever: the cm walk started at the entity's **creator node**, which died in round 1, and
  the corroboration accepts only Offer-proven holders while the holder holds it **by Resolve**. Fixed in the cm
  (the walk starts at the winner of the cm's own newest Resolve, brief §3.4 / H6-4) and in the Cell (`ghost_told`
  per neighbour lease). A1's hypothesis (addressing across Cell 37's planned migration) is ruled out by the logs.
- **`continuity_epoch` done** end to end, including planned migration **without a sweep** at the same continuity.
- **H6-2 third-party half done except the gateway shim replacement** (the edge verifies the Commit; the shim still
  has its own types).
- Step 3 (H6-3/H6-4/H6-5, b3-b5): only the H6-4 walk-start rule (part of the defect fix). Fuzz rebuild/replay NOT
  done (C: 1.5 GB free).

## Items
| Item | State | Regression / evidence |
|---|---|---|
| Two-kill census defect | DONE (wave 5, A2): root cause proven from debug logs (`vn-server-14993-*.log`: entity 6 offered to Cell 50, attempts 2…30+, every one `why="not_verified"`; census 11 from 14:58:39.8 while the entity stays in Cell 27). A1's failing runs show the same pattern (entity 9 at the same border) | `cluster_seam.rs::{inproc,uds}_an_unanchored_fetch_finds_an_entity_restored_by_resolve_after_its_creator_died`: 5/5 PASS with the fix, both FAIL with the old walk start (mutation; "no verified record") |
| `continuity_epoch` (§3.6, §3.9 item 4) | DONE (wave 5, A2) | `cluster_seam.rs::{inproc,uds}_a_settled_planned_migration_keeps_continuity_without_a_sweep` 5/5 PASS, both FAIL with the old sweep-based migration (mutation); `state::tests::continuity_survives_planned_migrations_only`; `views::continuity_tests::*` (2); vn-repl `a_committed_link_serves_only_the_same_continuity`, `a_dead_source_lease_proves_nothing_on_the_plus_one_path` |
| `AuthorityLink::{Committed, Resolve}`, third-party rule, keyframes | DONE (wave 5, A2) | vn-repl `h6_2_refuser_cannot_announce` (b1 a/b, gateway and Cell-B views), `h6_2_refuser_cannot_hand_on` (b2), `bare_offer_and_bare_decision_links_do_not_decode`; the `sim_behaviour` forged-link test now uses committed links |
| Edge verification of commit digests | DONE (wave 5, A2) | vn-server `edge::stream::tests::an_offer_signature_in_the_commit_slot_is_refused_at_the_edge` (+ the T4code-4 test on committed links) |
| Gateway shim → `vn_repl::AuthorityView` | NOT DONE: out of budget (1,314-line shim, gateway.rs call sites, a context adapter and the gateway's routing-relevance/fetch policy to port) | — |
| b1/b2 on the testkit (`authority_h6.rs`) | NOT DONE: b1/b2 are replayed at rule level (vn-repl) and at the edge instead | — |
| H6-3, H6-4 (proofs in answers), H6-5, b3-b5 | NOT DONE (only the H6-4 walk-start rule) | — |
| FZ-7 / FZ-27 | PARTIAL: `fz07_authority.rs`, `fz27_checkpoint.rs` updated to the new `OfferHeader` (target token, attempt), committed links (incl. the Offer signature in the Commit slot and a decision-bound Commit) and `verify_commit`; NOT built, seeds NOT refreshed, reproducers NOT replayed: C: had 1.5-2.1 GB free and a nightly instrumented build needs more | — |

## Implemented vs remaining
Implemented: cm `continuity_epoch` per Cell (snapshot format 4; formats 1-3 restore with continuity = lease epoch),
`LeaseState::Migrated`, commands 23 `ReleaseMigrated` / 24 `GrantMigrated`, the `CmBus` Migrate path (no
`CellFenced`, no sweep), `migrations_continuous` stat, the walk-start rule with a bounded Resolve index seeded from the
decision stream; wire `CellLeaseGrant` / `PartitionMapDelta` schema 2 (+ continuity), `GrantMode::Migrate`,
`ReleaseReason::Migrated`, `OfferCopy.commit` (CheckpointWrite / Recovered / LatestResult / RtjReturn schema 2),
`AuthorityLink` tags 2/3; `MapMirror::continuity` with a fence floor; worker drain settle phase (`drain_settle_max`
2 s), Migrate restore (entities with their proofs, RTJ out entries with verified Commits, incoming entries,
tombstones; `CheckpointRecover` retried every 1 s), continuity-aware addressing (binding and Cell) and token checks in
every transfer handler, `ClusterView` continuity (`CellFenced` raises it at once), announcements and keyframes only
with committed links (`Hosted::authority_link`), `ghost_told` per neighbour lease; vn-repl `same_continuity` /
`serves` / `is_dead` / `link_alive`, `continuity_epoch` on `AuthorityContext` and `BatchContext`, the third-party
rule, continuity re-binding of a verified holder, `check_offer` with continuity; debug traces of the transfer machine
(refusal reasons, commits, cancels, sweep drops, Cell drops).

Remaining (brief order): gateway on `vn_repl::AuthorityView`; H6-3 binding signature (`verify_decision(d, &header)`);
proofs in walk answers and the claim in the fetch (H6-4/H6-5); recovery `valid`/`supersedes`, verified reports,
relay, C4 scope, complete-report rule, CAS/`SweepAck`, store gate, equivocation (step 5); C6 checks of
`OfferCopy.commit` and of dead proofs (N1-1 option H1-a); a Commit per batch *entity*, so a migrated Cell's keyframes
restate committed links (today they carry no link for Offer-proven entities: old subscribers follow by continuity,
new ones fetch).

## Commands and real results (vn-build, rustc 1.100.1, `CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1a-clock`)
- `cargo test -p vn-bus -p vn-repl -p vn-cell-manager -p vn-store --no-fail-fast`, `cargo test -p vn-cell-worker
  --features testkit --no-fail-fast`, `cargo test -p vn-server --lib edge::`, `cargo test -p vn-gateway`: 39 binaries,
  **388 passed, 0 assertion failures** except `sim_chaos::single_worker_crash_recovers_every_committed_entity`, which
  FAILED deterministically (`repl.resolve_fail`): a regression of my first `ghost_told` pruning (a neighbour leaving
  and re-entering the ghost set was re-told a Resolve it had accepted), fixed by pruning by lease only. After the fix:
  vn-repl + vn-cell-manager 14 binaries **176 passed, 0 failed**; vn-cell-worker sims over 4 runs: authority_h6 7/7,
  sim_behaviour 8/8, sim_chaos 4/4 and sim_basic 1/1 in every run not killed by SIGSEGV (sim_chaos 1×, sim_basic 2×
  SIGSEGV: the host-CPU fault of Q1-simcrash; the re-runs pass).
- `cargo clippy -p vn-bus -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-server -p vn-gateway
  -p vn-it --features vn-cell-worker/testkit --all-targets -- -D warnings`: clean (re-run for vn-repl, vn-cell-worker,
  vn-cell-manager after the last fix: clean). `cargo fmt --check` on my crates and `rustfmt --check` on the vn-bus,
  vn-server and vn-it files I touched: clean.
- vn-it (debug): ladder child PASS, ladder dev PASS (0 `D9.owner_only`), `m1_rtj_chaos_sim` 2/2 PASS. Two-kill before
  the walk fix: 5 runs, 3 PASS, 1 FAIL = the defect (logs above), 1 FAIL = crash-ring quarantine of the SIGKILL'd
  session (`flt.child_abort … quarantining the session`). After the fix: 5 runs, 2 PASS, 3 FAIL, all three "not back
  within 8 s" with the **full set present** in every census line (restore in ≈330 ms, between two 1-s census lines,
  so `census_back(need_loss = true)` never sees a dip): a harness flake, not a loss (the same flake hit 2 of 15 runs
  on A1's tree). No census loss in any run after the fix.
- Attribution runs: 15 runs on A1's tree (9 with the 8/4 placement, 6 with a forced 12/0 placement by SIGSTOP of
  sim-1); scripts in the session scratchpad (`loop*.sh`, `twokill*.sh`).

## Deviations
- Planned migration still goes through the store (final checkpoint → `CheckpointRecover`), not a direct snapshot
  ship; it is continuous (no sweep) when the drain settles in ≤ 2 s, else the old sweep path runs.
- b1/b2 are replayed at rule level (vn-repl) and at the edge, not on the testkit.
- `verify_decision` keeps its pre-H6-3 signature; a decision-bound committed link is checked with it.
- An ARRIVING entity promoted on its source's `CellFenced` is no longer announced (no committed link exists);
  receivers fetch.
- Outside owned paths (mechanical, needed to compile): `tests/vn-it/tests/m1_store_latency.rs` (one
  `continuity_epoch` field); `server/vn-server/src/edge/stream.rs` (Commit verification + tests; the shim's call site).
- `[INVENTED]`: `drain_settle_max` 2 s, `MAX_RESOLVED` 65,536, `MAX_CONTINUITY` 2^20 per worker view.

## Assumptions / Unknowns
No game facts involved.

## README notes (for the orchestrator)
- Planned Cell migrations no longer fence or sweep: a settled drain hands the Cell to the new worker at the same
  continuity (entities keep their proofs; no Resolve, no `CellFenced`).
- Fencing a Cell kills its lease's signatures at once (`continuity_epoch`); links and addressed frames serve a later
  lease of the same continuity.
- Third parties accept only committed links (the source's Commit); the edge verifies Commit signatures.
- Fixed: an entity whose creator worker died and that lived on by a Resolve could be refused for ever at a Cell
  border (seen as "one entity short" in the two-kill test).

## NEEDS
- NEEDS: qa-engineer — `World::census_back(need_loss = true)` misses sub-second recoveries (3/5 two-kill runs after
  this fix, 2/15 before): mark the loss from the supervisor's exit/fence event or sample faster. The census counts
  ACTIVE/ARRIVING only, so a stuck handoff aliases with the 1-s sample: consider reporting OFFERING entities too.
  The crash ring attributed a SIGKILL to session 12 and the cm quarantined it (two-kill run 4 before the fix).
- NEEDS: chief-architect — re-dispatch: gateway shim → `vn_repl::AuthorityView`; H6-3 binding signature; H6-4 proofs
  in answers and H6-5 claim (b3-b5); step 5; a Commit per batch entity (batch schema) so migrated keyframes restate
  committed links.
- NEEDS: security-engineer / fuzz owner — build fz07/fz27 (nightly, own target dir), refresh their seeds for the
  committed-link/attempt wire and replay the reproducers; needs ≥ 5 GB free on C:.
- NEEDS: network-architect — ratify `instruction/spec/net.md` N-A10 (continuity wire, ConsensusLog format 4 and
  commands 23/24, planned migration without sweep, batch schema 2, `AuthorityLink` tags) and decide whether a planned
  migration may stay store-based.
