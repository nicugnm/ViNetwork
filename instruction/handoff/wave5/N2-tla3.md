# N2-tla3 — running report (network-architect, wave 5, T3)

Status: DONE (2026-12-01). Final report at the end of this file.

## Tasks
1. Merge `instruction/handoff/wave5/AuthorityChief.tla` into `spec/tla` (reviewed): defaults = ADR-0003 rev 4.3
   with every rule on; `_design` configs keep H6-*/N1-* history; one mutant per new rev 4.3 rule.
2. Model C4 report scope so `ArrivalFallback` gets a real counterexample run (or say exactly why not).
3. Fold the rev 4.3 rulings into `instruction/spec/net.md` N-A5…N-A8, N-A10.
4. `spec/tla/README.md` result table.

## Constraints
C: ~1.3 GB free (vn-build vhdx 77 GB lives on C:). One TLC job at a time; metadir
`~/.cache/vinetwork/target/N2-tla3`; `.states` deleted after each run; dir < 3 GB (`du -sh` before every run);
TLC `-checkpoint 0`. A run stopped for disk = not complete.

## Log
- 21:00 read AGENTS/01/02/03, brief §6 and §9 (rev 4.3), ADR-0003 rev 4.3, N1-tla2 report, spec/tla (4 modules,
  64 configs), AuthorityChief.tla and the chief's scratch configs (vn-build `~/.cache/vinetwork/target/chief-n1`;
  its `Authority.tla` is byte-identical to `spec/tla`).
- 21:00 disk: C: 1.3 GB free; the vn-build vhdx (77 GB, on C:) has 36 GB used inside. Decision: TLC runs with
  `-Dtlc2.tool.queue.IStateQueue=StateDeque` (in-memory BFS queue; verified in the jar: `IStateQueue$Factory`
  reads that property) and `-checkpoint 0`, so the metadir holds only fingerprint-trace files; a guard stops a run
  when the metadir passes 2.5 GB or C: drops below 0.7 GB free. An out-of-heap run is "error", not a pass.
- 21:00 merge plan (review of AuthorityChief.tla): rules go into `Authority.tla` as constants (FALSE = rev 4.2):
  `SkipDeadProof` (N1-1), `ReopenSweep` (now ruled), `EagerClose`, `HolderNeed`, `ColdKeeps`, `Rebind`, plus two
  the scratch module does not have: `ForgetIncoming` (brief §9.2 items 9-10: Drop/Discard forget the incoming RTJ
  entry; "passed" only with a Commit held) and `CarriedByEpoch` (§9.1 item 1: "not carried" = (entity, epoch) not
  in the previous batch; the model had "previous batch empty"). Reading switch `ReportScope` (C4 scope, lineage
  ageing, RTJ_in expiry before a crash) for task 2. Promotion stays a rejected option (`AuthorityOptions`).
- 21:40 merged: `Authority.tla` (rev 4.3 constants, `HasCommit`, `Carried`, `CloseSweepNow`, `RebindView`,
  `AgeLineage`, `InScope`, `NoDuplicateWithoutAnyProof`), `AuthorityOptions.tla` (rejected promotion; H1-a option
  removed: now the rule `SkipDeadProof`), `AuthorityMutants.tla` (+M15-M18; extends `AuthorityProbe`),
  `AuthorityProbe.tla` (+`ScopeGuide`). SANY clean. Configs: generator adds the rev 4.3 constants (TRUE in
  defaults and mutants where the ASSUMEs allow; FALSE in `_design`, history and ablation configs s3, t4, k7);
  h1/k1/k4 renamed `*_design`; h2/h3 deleted (= c2/c4 now); new w5, w6, p1, p1c, p2, p2b, m15-m18, q3, k8, sc1, sc2.
- 21:45 runner: StateDeque turned out LIFO (h1 trace 47 states, t2 depth 41): unusable for bounds and traces.
  MemStateQueue is FIFO (t2 depth 34, h1 7 states, as in wave 5). All runs below use MemStateQueue.
- 21:50 merge checks: t2 232,939 / b8 102,503 / honest_transfer 1,913,832 distinct = wave 5 exactly (rev 4.3
  rules inert without crashes or resumes). Chief equivalence: k3 with `ForgetIncoming`/`CarriedByEpoch` off =
  zA exactly (5,072,877 states, 1,190,162 distinct, depth 37).
- 21:55 k3 rev 4.3 pass 1,191,308 distinct; m15 NoLostEntity 16 states; w5 (zW0) NoLostEntity 17; p2 (z4)
  NoLostEntity 15; p1 (z7b) NoDuplicateWithoutAnyProof 8. m17 (decided epoch ignored) SURVIVES k3 (pass, 1.25 M).
- 21:55 C: free 1.04 GB (was 1.3): not this job (vhdx size unchanged at 78,799 MB; N2-tla3 dir 1 MB; another
  agent's `gate` dir inside vn-build grew 16 -> 19 GB, reusing vhdx space).
- (WSL clock) 21:25 queue A done, every verdict = EXPECT except m17: k3 1,191,308 distinct; c2 1,324,999 (with
  ObserversAcceptOnlyLegitimate + NoEpochInflation added, control of m18); c3 1,324,999; c4 1,135,394; c5 1,127,954;
  w1/w4 745,604; w2 522,609; r2 3,918,048; k8 (k3 + C4 scope) 6,275,523; w6 (zW1) 3,032,304; p2b (z4b) 1,502,957;
  p1c (z6b) 508,732 (bound 11); q3 (zR2) 878,588 = chief exactly; k4_design NoLostEntity 24 states; m18
  ObserversAcceptOnlyLegitimate 4 states. Queue B started (sc1, sc2, zW1 equivalence, m17 on k5, k5, k6, m16,
  crash-base mutants, q2, e1, x2, x1).
- run.sh: `VN_TLC_QUEUE=mem` (MemStateQueue + `-checkpoint 0`); bash -n and shellcheck clean.
- net.md: N-A5 (no promotion, RTJ_in on discard, no onward Offer from dead/uncommitted proof, N1-4 window,
  re-binding), N-A6 (walk start/index, C4 scope, absence of evidence, contest order, results always end, settled
  before closed), N-A7 (kept batches, C6 two-step + skip, write answer schema 2, migration, deferred tombstone, cold
  start, ConsensusLog), N-A10 (promotion rejected, re-binding ratified) edited; N-A8 pending results.
- 21:27 first sc1 (generic guide in AuthorityProbe) exploded (2.4 M distinct at level 13 of 22, x3.5 per level):
  stopped by me (results.txt shows it as `error rc=143`, not a result). Replaced by module `AuthorityScope.tla`
  (role constants ScA/ScB/ScC, tight guide); `ScopeGuide` removed from AuthorityProbe.
- 21:28 **sc1 (ArrivalFallback + C4 scope): NoDuplicateWithoutAnyProof violated, 19 states** (142,142 distinct):
  the ruling's argument as a run (trace in README "Revision 4.3"). Controls within the same guide and bound (<= 22
  states): sc2 (ruled) pass 334,989; sc0 (fallback, every holder reports) pass 289,286.
- 21:29 eqW1 (k3 + world crash, ForgetIncoming/CarriedByEpoch off) = chief's zW1 exactly (12,604,408 / 3,031,158 / 38).
- Observation: TLC 2026.11.28 checks invariants on a successor that fails a CONSTRAINT (sc1's last state has two
  announcements in flight with MaxAnn = 1). Bounded runs are therefore conservative; AuthorityProbe comment and README
  corrected (the wave-5 text said such states are not checked).
- net.md N-A8 rewritten (findings -> rulings table, ArrivalFallback run, not-yet-checked list).
- 21:35 k5 (rev 4.3, <= 26 states) pass 5,464,322; k6 pass 2,671,273; m16 NoLostEntity 25 states; m17 on k5 SURVIVES
  (pass 5,425,996): m17/m17b configs now EXPECT pass with the reason (like m4). Crash-base mutants re-run on rev 4.3
  bases, all fail as required: m2 8, m3 4, m5 7, m7 9, m11 13, m14 7 states.
- README: header/history/status, What is modelled (rev 4.3 rows, C4 scope), Time and settling abstractions,
  properties, rules table (rev 4.3 rows, rejected options), merge notes rev 4.3, How to run (VN_TLC_QUEUE=mem),
  bounds (guided probes, constraint-checked successors), Findings "Revision 4.3", mutant table (rev 4.3 column).
- 21:38 q2 (rev 4.3) = chief's zR1 exactly (51,342,237 / 6,794,604 / 43). 21:44 e1 (<= 18 states) pass 10,495,529.
- 21:44 memory: e1 needed ~21 GB RSS at a 1.8 M-state queue (in-heap states are ~8 KB each), so x1 at its rev 4.2
  bound (<= 15 states, 17.6 M distinct) would not fit 62 GB RAM. Queue stopped before x1; x1 re-planned at
  ProbeDepth 15 (<= 14 states; its H6-10/11 traces have 9 and 12-13 states) and q1 bounded at ProbeDepth 25
  (<= 24 states), heap 36g, in queue D with the FIFO re-runs of t2, h1, k1, zA (their first runs predate the
  results log; k1's first run used the LIFO queue) and m17b.
- 21:58 queue D: FIFO re-runs t2 232,939 (= wave 5), h1_design 6 states, k1_design 16 states (both = wave 5), zA
  check again exact, m17b pass 5,425,996 (<= 26). 22:05 x1 at ProbeDepth 15 (<= 14 states) pass 7,291,409; x2 at its
  full bound (<= 16 states) pass 10,734,487 (21:55). q1 bounded (ProbeDepth 25) running.
- Coverage note, "Not covered", status, results block (generated from the run log) written in README.
- 22:11 q1 at ProbeDepth 25 stopped by me at level 19 (2.5 M-state queue, ~24 GB; would not fit): `error rc=143` in
  the log is that stop, not a result. q1 at ProbeDepth 21 (<= 20 states) pass 15,091,830. m17 re-run with its new
  EXPECT: pass. Validation: all 78 configs load (TLC simulate, one trace of depth 3). SANY clean (5 modules).
  Final: N2-tla3 TLC dir 696 KB, no `.states` left; C: 9.8 GB free at the end (freed by someone else).

## FINAL REPORT (N2-tla3, network-architect, 2026-12-01)
## Result
- AuthorityChief.tla merged into spec/tla after review: rev 4.3 rules are `Authority` constants, TRUE in every
  default — SkipDeadProof, CarriedByEpoch, ReopenSweep, EagerClose, HolderNeed, ColdKeeps, Rebind, ForgetIncoming (the
  last two are brief §9.1/§9.2 rules the scratch module lacked); the promotion is a rejected option in
  AuthorityOptions. With those two off the model reproduces zA, zW1, zR1, zR2 exactly; crash-free configs = wave 5.
- Task 2 done: C4 scope modelled (`ReportScope`: scope, 24 s lineage ageing, 12 s RTJ_in expiry, never between a
  crash and the end of its sweep). The ArrivalFallback counterexample is a run: `sc1` fails NoDuplicateWithoutAnyProof
  in 19 states (two honest ACTIVE Cells, no P1-P3; guided search, module AuthorityScope); controls sc2 (ruled) and
  sc0 (fallback, every holder reports) pass <= 22 states — the scope is what hid it.
- History kept failing: h1/k1/k4 now `*_design` (6/16/24 states), zW0 = w5_design (17), p1 = z7b (8), p2 = z4 (15).
  Mutants: m15 (16), m16 (25), m18 (4) fail; **m17 (decided epoch ignored) survives** k3 and k5: not load-bearing in
  the model. ForgetIncoming matters only with the promotion. Deferred tombstone NOT modelled (no sweep rule for
  tombstones). C4-scope reading on honest k3 (k8) passes complete (6.3 M).
- net.md N-A5…N-A10 folded (N-A8 = findings → rulings table + the sc1 run; N-A9 rev 4.3 code deltas per brief).
## Changed
spec/tla/{Authority, AuthorityMutants, AuthorityOptions, AuthorityProbe}.tla, AuthorityScope.tla (new), run.sh
(`VN_TLC_QUEUE=mem`), README.md, models/ (78: +16 new, h2/h3 removed, h1/k1/k4 renamed `_design`, rev 4.3 constants
in all); instruction/spec/net.md N-A5…N-A10 only; this file.
## Verified (TLC 2026.11.28, MemStateQueue, one job at a time)
Every default a rev 4.3 rule can change passes: c2-c5, k3, k8, r2, w1, w2, w4, w6, q2, q3 complete; k5, k6 <= 26,
e1 <= 18, x2 <= 16, x1 <= 14, q1 <= 20 states (x1, q1 tighter than wave 5: heap). Not re-run: s1, c6 (unfinished
before), complete q1. 78/78 configs load; SANY clean; shellcheck clean. Every verdict = EXPECT.
## Assumptions / Unknowns
Model settles on any Cell's batch (superset of the watched Cells); contest order inside a kind not modelled
(superset); TLC checks invariants on constraint-violating successors (bounds conservative). No game facts.
## NEEDS
NEEDS: chief-architect — a sweep/cold-start rule for tombstones (precedence vs records, copies, arrivals, kept
  batches, Resolves) so despawn and the deferred tombstone can be modelled (Q-039); note m17 (epoch not load-bearing).
NEEDS: orchestrator — Q-039 in 04-open-questions: ArrivalFallback now a run (sc1); open: tombstones, cm restart,
  liveness, complete q1/s1/c6/x1@15; net.md N-A1/N-A4 rows (outside my sections) need CheckpointWriteResult schema 2
  and SweepResult/SweepAck `seq`.
NEEDS: security-engineer — use the sc1 trace as the concrete attack for "missing evidence counted for an arrival"
  (T-31/T-44, brief §9.9).
NEEDS: server-engineer — regression test of the sc1 shape (stale arrival + committed branch out of C4 scope → Discard).
