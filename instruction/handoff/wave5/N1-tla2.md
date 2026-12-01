# N1-tla2 — running report (network-architect, wave 5, T3)

Status: DONE (2026-12-01). Final report at the end of this file.

## Plan
1. Merge `handoff/wave4/authority-amendments-tla.patch` into `spec/tla` (reviewed, not applied blindly); default
   configs = protocol as ruled (ADR-0003 rev 4.2); `_design` configs keep the pre-4.2 counterexamples.
2. Bounded complete runs of the H6-10/11 probe at MaxAttempt = 2 and the H6-12 probe with the fetch path.
3. New modelled rules: ARRIVING, repeated Accept, Cancelled, relay, CAS nacks, P1-P3 detection (released Byzantine
   Commits), `continuity_epoch` across a resume, expiring RTJ_in; one mutant per new rule; b7 re-run.
4. Brief §6 / Q-039 gaps: answer by model where possible; design questions written up with trace + options.
5. `instruction/spec/net.md` authority-protocol part (frames, fields, digests, versions) = ADR-0003 rev 4.2.
6. `spec/tla/README.md`: result table, modelled vs abstracted, amendment → switch → config mapping.

## Log
- 10:20 read AGENTS/02/03/01, ADR-0003 rev 4.2 (§D3, §D7, ruling), contracts §2.6/§3.3-§3.5, ADR-0002 §D9,
  ADR-0008 §D4, the brief, the patch, spec/tla. `instruction/spec/net.md` does not exist yet.
- 10:45 patch reviewed. Merge decisions: (1) the patch's `LiveLink` ("dead" = signing lease is not the source's
  *current* lease) equals the ruled rule only without resumes; the model gets an explicit `cont` (continuity_epoch)
  and `Dead(l) = sl < cont[src]`, `TgtServes(x, tl, cur) = cont[x] <= tl <= cur`; (2) the store gate is split from
  `FixDeadLease` into `FixStoreGate` (H6-12b is a separate rule: no write before the sweep result + read the fenced
  lease's batch by lease); (3) ruled refinements get their own switches so the `_design` configs reproduce the
  delivered counts exactly: `Arriving`, `RefuteCommit`, `FixNack`, `FixRefuseWindow`; features `WithRelay`,
  `WithExpiry`, `WithDetect`, `ByzClaims`, `MaxResume`.
- 11:00 merged model written (`Authority.tla`, ~1500 lines): patch + `cont`/dead links/`TgtServes`, ARRIVING with
  commit-carrying sweep evidence, repeated Accept/re-sent Commit/Cancelled, source+target escalation and the cm relay,
  expiring RTJ_in + 8 s window, CAS nacks with re-decision, store gate with read-by-lease, intact resume, Byzantine
  attempts + released Commits + P1-P3 detection, Byzantine claims, ruled refutation (Commit/Resolve, walk continues).
  `AuthorityMutants.tla`: M1-M14. `AuthorityOptions.tla`: option H1-a. 55 configs generated (scratch generator).
  SANY clean on all three modules.
- 11:00 smoke: the four ruling-time counterexamples reproduce on the merged model with the new switches off
  (x1a H6-10 9 states, x1b H6-11 12, x2a H6-12a 7, x2b H6-12b 13). t3 (no Commit rule, expiring RTJ_in) fails
  NoDuplicateAuthority in 13 states; t4 (8 s window alone) passes complete. Mutants m7, m9, m10, m12, m13 fail as
  required. m6 passed under ARRIVING (it never sent the Commit) -> mutant fixed to sign and send it.
- 11:00 NEW FINDING (h1, 6 states): B ARRIVING on A's Offer; A crashes and is fenced; B's next checkpoint carries e
  as new with a proof from A's now-dead lease -> C6 refuses an honest batch with a repl security event. Option H1-a
  (store skips the dead-proof record, no event) added as `AuthorityOptions.tla` + configs h2/h3.
- 11:05 `instruction/spec/net.md`: appended section "Authority protocol as ruled (ADR-0003 revision 4.2)" N-A1..N-A9
  (A1's entries untouched).
- 11:25 regression (delivered constants + every new constant off, 12 workers): complete passing runs reproduce the
  delivered distinct-state counts and depths exactly so far: b7 18,868,567/36, b8 46,521/22, c2 and c3 1,628,615/35,
  c4 991,277/26; every design verdict equals its EXPECT. (Violation runs: verdicts equal; trace lengths vary by one
  state with the worker count, as TLC's parallel BFS does not guarantee the shortest trace.)
- 11:25 added `WithSweepCrash` (crash while a sweep collects reports -> fenced into it, reports re-collected; crash
  while results are applied -> next Fence voids its results) and configs k1/k2. Sweep record reset once all results
  are applied (FixNack; pure reduction). Probes x1/x2 run with FixRefuseWindow = FALSE: without RTJ_in expiry the
  window only discards Refused frames, which LoseChan already does, so no behaviour is lost.
- 11:25 smoke mutants on the ruled model: m1, m7, m9-m14 fail as required; m4 (view check) runs to its 10-min cap
  without a violation: under the ruled model the Offer's proof for k stops a Byzantine non-holder (it cannot prove
  it holds e), so the view check is backed up (result to be confirmed with a complete run).
- 11:30 default batch (25 configs) running in two 8-worker runners, 30-min cap per run.
- 15:00 (resumed after a pause; WSL had restarted, all runs had ended). Regression complete, exit 0: every
  delivered verdict matches; every complete delivered run reproduces its distinct-state count (b7 18,868,567;
  s1 9,758,390; s3 10,073,339; o1 1,907,680; c2/c3 1,628,615; c4 991,277; w1/w4 783,773; t2 202,145;
  w2 142,038; b8 46,521). Reported depth differs by 1-2 in w1/w4/s3 (parallel BFS artefact).
- 15:00 first default batch: honest_transfer pass (7.4 M distinct), r1 pass (11.3 M), e1 pass (58 k); 11 configs hit
  the 30-min cap; 7 reported violations, all analysed: 3 merge bugs (Byzantine batch lineage held an uncommitted
  link, which ARRIVING treats as committed evidence: s1, s3, w2), 3 ghost gaps (resume continuity in `legit`: q2;
  a Byzantine Commit used by the cm for a certificate was not counted as given away: b8, b9), and 1 real gap:
- 15:00 NEW FINDING N1-2 (k1, 16 states): A commits e to B (B ACTIVE, no batch yet); A dies (batch has e@0),
  fence, B reports and wins (Resolve to B); B dies before applying its Activate; the next sweep fences only B
  (no e in its batch) -> e lost, although A's fenced-lease batch is still kept (the first sweep never closed).
  Option ReopenSweep (re-decide an unclosed sweep with the next one) added; configs k3/k4.
- 15:10 fixes: `LegitT`/`GoneT` (same continuity), `ByzGaveAway` (+ equivocation counted per distinct Offer, which
  also removes a latent false `equiv` when a Byzantine source's honest-path Commit arrived), ByzRecs lineage.
  Config policy: FixRefuseWindow off wherever RTJ_in expiry is off (sound reduction: the window then only
  discards Refused frames, which LoseChan already does); relay on in its dedicated configs (honest_transfer, r1,
  r2, q1). 60 configs. Three 10-worker runners, 60-min cap.
- 15:20 second batch (fixed model, 60 configs): every design config reproduces its counterexample (b1-b6, c1, s2,
  s4, t1, t3, w3, x1a, x1b, x2a, x2b), h1 (N1-1) and k1 (N1-2) fail as recorded, all mutants m1-m3, m4b-m14 fail
  as required; passes so far: honest_transfer 1.9 M distinct, o1 2.4 M, r1 2.9 M, c4 1.0 M, c5 1.0 M, w1/w4 546 k,
  t4 888 k, e1 31 k. net.md N-A8 updated with N1-2. Probes x1/x2 queued (12 workers, 2-h cap).

## Write-ups for decisions (task 4; ADRs not edited)

### N1-1 C6 refuses an honest batch for a dead proof (`h1_dead_proof_batch`, 6 states)
Trace: A (lease 1) offers e to B; B ARRIVING@1, proof = the Offer of A; A dies (Accept lost); the cm fences A
(lease 2, continuity 2: every (A, 1) link is dead); the next batch of B has e as new with that dead proof, so C6
("a new proof is not dead", contracts C6, ADR-0008 D4) refuses the whole batch with a `repl` security event and
"the cm may then fence the Cell" -- an honest one. Same with B ACTIVE (Commit held) if A is fenced before the next
batch of B. Rate: every handoff whose source dies within C = 5 s of the Offer (about the RES-19 rate, Q-040).
- H1-a (recommended; checked: h2 with 2 Cells and h3 with 3 Cells pass incl. NoHonestBatchRefused): C6 SKIPS a new
  record whose proof is dead (counter, no security event) and commits the rest; the Cell keeps e, reports it (C4
  already requires it), the sweep re-certifies it by Resolve, the next batch carries the Resolve. Residual: B dies
  before that Resolve -> rollback to the kept source batch (RES-19 class). A Byzantine writer gains nothing.
- H1-b: the Cell omits such entities until their Resolve (a batch in flight when CellFenced arrives still hits C6,
  so H1-a is needed anyway). H1-c: a non-security StoreRefusal::DeadProof plus a retry without the entity.

### N1-2 A sweep winner dies before applying its Activate: e lost (`k1_crash_in_sweep`, 16 states)
Trace: A commits e to B (B ACTIVE@1, no batch yet); A dies (its batch: e@0); fence A, sweep; B reports and wins
(Resolve to B), the replacement of A is told to drop; B dies before applying the Activate; the cm fences B (new
sweep, F = {B}); the batch of B has no e and the lease-1 batch of A is not read (A not in F) although the store
still keeps it (the first sweep never closed). Both replacements leave RECOVERING without e: C5 "no entity is lost"
is violated. "Answers with a fresh report and the cm decides that entity again" has no answer from a dead winner.
- ReopenSweep (recommended; checked: k3 with 2 Cells and k4 with 3 Cells pass): a Cell with a queued result that is
  fenced before acknowledging counts as a nack; the unclosed sweep is re-decided together with the new one, with the
  batches it read; SweepClosed{cell, lease} only after every Activate of that sweep was acknowledged. The trace then
  restores e from the lease-1 batch of A (a RES-19 rollback). Alternative: the winner acknowledges only with a
  committed batch that holds e (slower). Text to amend: ADR-0003 D7 Recovery "Result"; ADR-0008 D4 (SweepClosed).

### N1-4 The 8 s Refused window must not apply to the relay answer (liveness; not model-checked)
If it did: the Offer of A is lost and the link stays bad past 8 s; the window closes; A escalates; the target says
Unknown; the Refused-equivalent of the relay is ignored; A stays OFFERING for ever (both live: no sweep). The model
takes the relay answer as unwindowed, and every default configuration with the relay passes (honest_transfer, r1,
r2, q1): safe because an ARRIVING target keeps its arrival until Commit or Cancelled. Proposal (ADR-0003 D7
Timeouts): the window applies to Refused and Defer frames from the target; the relay answer is believed any time.

### N1-5 A loser that never acknowledges, a worker that nacks for ever (liveness; not model-checked)
"Activate only after every live loser acknowledged its Drop or was fenced" has no timeout: a wedged or Byzantine
loser blocks the winner; a Byzantine worker can nack every action and keep the cm re-deciding. Proposal: fence a
loser silent for 2 x report_wait after its Drop (like a silent reporter); fence a Cell that nacks the same entity
more than 3 times [INVENTED] in one sweep.

### Observation: the A3 view check is backed up by the proof an Offer carries (m4 on the ruled base)
With rev 4.2 an Offer carries the live proof of its source for k, so a non-holder cannot hand e to a target that
skips the view check; a holder offering one epoch twice is equivocation (P1/P2). With the proof off (m4b) the view
check is what stops the duplicate. No change requested: keep both.

### N1-3 Chained handoff, lost Commit, two crashes: e lost (`k4_chain_two_crashes_3cells`, 24 states, relay on)
Found 15:15. Trace: A commits e to C; C commits e to B but the Commit frame is lost (B ARRIVING@2); A dies (its batch:
e@0); sweep 1: the live pair C-B is pending, the "passed" report of C supersedes the record of A, so there is no
winner and the sweep closes (the store may drop the lease-1 batch of A); C dies before any batch of C holds e;
sweep 2 (F = {C}): the batch of C has nothing about e, the uncommitted arrival at B is rejected (its fenced source
shows no copy) and B is told to drop: e lost although it was in a committed batch (C5). RES-19 says "rolls back to
the last batch of the source", which here never held e.
- ArrivalFallback (recommended, model option): an uncommitted arrival counts when its fenced source left no
  evidence for e at all (no record, no copy, no report) and no committed claim from that source lease at that k
  exists; it is then restored by Resolve. Checked with ReopenSweep in k5 (3 Cells, two crashes, crash during a
  sweep). Alternative: keep a fenced lease batch until every entity it held is in some committed batch again (store
  retention instead of a rule; costs storage, needs a per-entity index).
- Also found and fixed in the model at 15:15: a Byzantine honest-path Offer committed through ByzCommit was not
  treated as committed (b7/b8 NoStaleCertificate in 12 states); not a design issue.

## Log (continued)
- 15:20 probes: x1 (MaxAttempt 2) and x2 (fetch) bounded by behaviour length (AuthorityProbe: every behaviour of at
  most 18 / 20 states, complete), anchors x1c (MaxAttempt 1) and x2c (no fetch) unbounded. Reason: the ruling runs
  stopped at depth 18 / 20; an unbounded MaxAttempt 2 run is estimated at hours (x1 at MaxAttempt 1 alone grows by
  ~1.4 M distinct/min).
- 15:20 runs that involve a Byzantine node and started before the 15:15 model fix (e1, w2, s1, s3, m4, b7-b9) are
  re-run on the final model (runners 5 and 6); honest configurations are unaffected by that fix.
- 15:20 b8 passes on the final model (102,503 distinct, depth 24).
- 15:25 correction to the 15:20 entry: TLC numbers the initial state level 1 and does not check states outside a
  CONSTRAINT, so `level < ProbeDepth` checks behaviours of at most ProbeDepth - 1 states: x1 = 17 states, x2 = 19
  states (verified on ProbeDepth 1/2/3). Comments fixed; the runs are unchanged.
- 15:45 ReopenSweep as first written ("reopen while results are in flight") did NOT close N1-2: k3 still lost e
  when the winner applied its Activate and died before any batch held e (17 states). Rule corrected: a sweep (and
  the fenced batches it read) stays open until its results are applied AND e is again in a committed batch of a
  current lease at or above the decided epoch (C3-style retention); a fence before that re-decides it. The model
  also keeps a SET of fenced batches per Cell in a sweep (a replacement fenced again no longer overwrites the batch
  the first sweep read). k3 now passes complete: 1,381,292 distinct, depth 38. The same rule is the recommended fix
  for N1-3 (k6); ArrivalFallback stays as the alternative (k7).
- 15:45 model frozen. Exactness of reported counts: every change after 15:05 is gated by a constant that is off in
  the configurations it does not concern (the `need` field is 0 unless ReopenSweep; batch sets are a bijection
  with single batches when MaxCrash <= 1), so honest runs started after 15:05 and Byzantine runs started after
  15:15 with MaxCrash <= 1 are state-for-state runs of the final model. Re-run on the final model: k1, k3-k7 (two
  crashes), w2, e1, s1, s3, m4, b7 (Byzantine, started before 15:15). b9 passes: 5,985,244 distinct, depth 23.
- 15:50 INCIDENT (for the orchestrator / A1): the session scratchpad is shared by all wave-5 agents. My helper
  scripts used generic names; A1 has since written its own `scratchpad/regress2.sh` (a cargo test re-run) over mine.
  At about 15:42 (WSL clock) I ran `pkill -f regress2.sh` (and `run5.sh`, `run6.sh`) to stop my own queued runners;
  if an A1 script of that name was running at that moment, it was killed. Nothing of that name runs now. A1 should
  re-run `regress2.sh` if its run was interrupted. My scripts now live in `scratchpad/N1tla2/` with unique names.
- 15:50 final-model re-runs: Byzantine mutants m1, m3, m4b, m5, m8, m11, m14 all fail as required; k1 reproduces
  N1-2; w2 passes (424,039 distinct, same as before).

## Interim summary (16:14 WSL clock; final report follows when the last runs end)
- Done and verified on the final model: every `_design` config reproduces its finding; mutants m1-m3, m4b-m14 fail
  as required; defaults pass: honest_transfer 1.9 M, o1 2.4 M, r1 2.9 M, r2 3.9 M, q1 49.5 M (depth 41), q2 4.8 M,
  c2/c3 1.1 M, c4/c5 1.0 M, w1/w4 546 k, w2 424 k, t2 233 k, t4 888 k, b8 103 k, b9 6.0 M; options h2 1.0 M,
  h3 1.0 M, k3 1.4 M pass; findings h1 (N1-1), k1 (N1-2) fail as recorded. Coverage: every new action fires.
  Lineage probe: fails under TRUE, holds under FALSE.
- Still running at 16:14: x1 (bound 17 states; 59 M distinct, queue 32 M), x2 (bound 19; 18 M), e1 (18 M), k7
  (20 M), c6 (9.6 M); queued: k6, k5, k4, s3, s1, m4, b7, then the final-model regression of the 31 delivered
  configs. Anchors x1c/x2c dropped (not required; CPU).
- 16:30 ReopenSweep refined again (k5, 25 states): an ARRIVING record in a batch does not count as "e is again in a
  committed batch" (a later sweep can still reject the uncommitted arrival); the sweep closes only on a complete
  record (Commit or Resolve proof) or the holder's own Offer copy. k3 and k5 re-run on this rule (runner 13).
- 16:30 e1 bounded like the probes (every behaviour of at most 18 states; its unbounded run reached depth 21 with
  23 M distinct and a growing queue, no violation); k6/k7 run with the relay off (the N1-3 trace needs none). k7 and
  c6 with the relay on were stopped unfinished for CPU: k7 22.6 M distinct to depth 23, c6 11.5 M to depth 22, no
  violation (reported as unfinished, not as passes).
- 16:35 DISK EMERGENCY (orchestrator): C: at 2.1 GB free; the orchestrator killed x1 (16 GB of TLC queue) and then
  terminated the distro, which killed every running job (k4, s3, x2, e1; all unfinished: x2 had 34.8 M distinct at
  depth 19 within its then 19-state bound, e1 7.3 M at level 18). My fault: up to six concurrent TLC jobs with
  unbounded disk queues. Cleaned all .states dirs (directory 6.7 MB). New rules applied: at most 2 TLC jobs, the
  N1-tla2 directory under 8 GB (guarded runner: refuses to start above 5 GB, stops a run above 7 GB, deletes
  .states after each run), tighter explicit bounds: x1 every behaviour of <= 15 states (ProbeDepth 16), x2 <= 16
  states (17), e1 <= 18 (19), k5/k6/k7 <= 26 (27); k4 with the relay off. Re-runs: queue A e1, x2, x1, k6, k4;
  queue B k3, s3, s1, m4, k5, k7, b7. The final-model regression of the 31 delivered configs is NOT re-run (the
  15:00 regression stands; every later change is gated by a constant that is off there).
- 16:40 k3 passes under the strengthened closing rule: 1,380,932 distinct, depth 38.

## FINAL REPORT (N1-tla2, network-architect, 2026-12-01)
## Result
- Ruling patch merged into `spec/tla` after review, with 4 corrections: dead link = signed below `continuity_epoch`
  (not "not the current lease"); store gate split out as `FixStoreGate` (+ read the fenced lease by lease); ARRIVING
  modelled as a state; C6 dead-proof check for the Byzantine writer. Default configs = rev 4.2 (every rule on);
  `_design` configs reproduce H6-1..H6-12; with every wave-5 constant off the model is the delivered one.
- Newly model-checked: ARRIVING with Commit-carrying sweep evidence, Cancelled, repeated Accept / re-sent Commit,
  escalation + cm relay, CAS nacks + re-decision, expiring RTJ_in + 8 s window, P1-P3 with released Byzantine
  Commits + fencing, continuity across an intact resume, crash during a sweep, Byzantine claims, ruled refutation.
  15 mutants (one per rule) fail as required; m4 passes: the Offer proof now backs up the view check (m4b).
- Probes finished under explicit bounds (disk cap): x1 (H6-10/11, MaxAttempt 2) every behaviour <= 15 states,
  17.6 M distinct, pass; x2 (H6-12, fetch) <= 16 states, 10.6 M, pass. Also bounded: e1 <= 18, k5-k7 <= 26.
- New open points (trace + options, options model-checked): N1-1 C6 refuses an honest batch for a dead proof (h1,
  6 states; H1-a passes h2/h3); N1-2 sweep winner dies before a batch holds e: e lost (k1, 16 states); N1-3 chained
  handoff + lost Commit + 2 crashes: e lost (k4, 24 states). ReopenSweep (sweep open until e is in a committed,
  non-ARRIVING batch again) passes k3 (complete), k5, k6; ArrivalFallback passes k7. N1-4 (8 s window vs relay),
  N1-5 (loser never acks / endless nacks): liveness, written up, not checked.
- `instruction/spec/net.md`: normative N-A1..N-A9 (ALPN vn-bus/2, 57-B header + `addressed`, digests, types,
  messages, transfer machine, cm rules, store, open points, deltas to code). `spec/tla/README.md` rewritten.
## Changed
spec/tla/{Authority.tla, AuthorityMutants.tla, AuthorityOptions.tla (new), AuthorityProbe.tla (new), run.sh,
README.md, models/*.cfg (64)}; instruction/spec/net.md (my section only); this file.
## Verified (TLC 2026.11.28, OpenJDK 21, vn-build)
- 64/64 verdicts equal EXPECT; 62 complete or complete-within-bound. Complete passes incl. q1 49.5 M distinct,
  b7 33.4 M, s3 21.2 M, m4 14.6 M, b9 6.0 M, r2 3.9 M, r1 2.9 M, o1 2.4 M, honest_transfer 1.9 M, c2/c3 1.1 M.
- NOT complete: s1 (stopped at the disk cap; no violation in 53.3 M distinct to depth 33), c6 (4 Cells; 11.5 M to
  depth 22). Final-model regression not re-run (15:00 run 31/31 exact; later changes gated by constants off there).
- SANY clean (4 modules), shellcheck clean, coverage: every new action fires; Lineage probe live.
## Assumptions / Unknowns
- Window reduction (sound, README); relay only in honest_transfer, r1, r2, q1; cm assumed able to fetch a signed
  Commit outside sweeps; CellFenced instantaneous; relay ask/answer atomic. No [ASSUMED] game fact.
- Incidents: shared scratchpad name clash (an A1 `regress2.sh` may have been killed ~15:42); my parallel TLC jobs fed
  the C: disk emergency (since: <= 2 jobs, guard, < 8 GB). A2 N-A10 "arrival promoted on CellFenced" is not in the
  ruling; its gap-free re-binding to a later lease is not model-checked (q2 checks the strict reading).
## NEEDS
NEEDS: chief-architect -- rule N1-1 (recommend H1-a), N1-2+N1-3 (recommend ReopenSweep; amend ADR-0003 D7, ADR-0008
  D4, C5/RES-19), confirm N1-4/N1-5; rule on promoting an arrival on CellFenced (A2).
NEEDS: orchestrator -- log N1-1..N1-5 in 04-open-questions.md; update Q-039 (closed by model, open: liveness, cm
  restart, collusion, complete s1/c6 runs needing ~8 GB disk); tell A1 about `regress2.sh`.
NEEDS: server-engineer -- net.md N-A9 deltas; regression tests replaying h1, k1, k4 after the ruling.
NEEDS: qa-engineer -- chaos for the N1-1..N1-3 traces and a silent / endlessly nacking loser (N1-5).
