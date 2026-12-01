<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# TLA+ model of entity authority: transfer, RTJ, sweep, Resolve (ADR-0003 revisions 4.2 and 4.3)

`Authority.tla` is the proof obligation of ADR-0003 §D7 ("TLA+ of transfer, sweep, Resolve, the +1 checks, the gap
rule and the cm fetch ... before M3") and contracts §3.5 C5. It models the entity-authority protocol of contracts
§3.4 (A1-A5) and §3.5 (C1-C6), ADR-0003 §D3/§D7 **as ruled in revisions 4.2 and 4.3**, the ADR-0002 §D9 receiver
table and ADR-0008 §D4, and checks it with TLC on small configurations. Companion modules: `AuthorityMutants.tla` (one
broken rule per operator; each must fail), `AuthorityOptions.tla` (options the rulings **rejected**, kept with the
runs that show why), `AuthorityProbe.tla` (an explicit depth bound, and the guide constraint of the C4-scope probes).

History: the wave-4b model (network-architect, H6-tla) found H6-1…H6-9 against the design as written; the
chief-architect's ruling (ADR-0003 "Revision 4.2", 2026-12-01) adopted amendments and, re-running a scratch copy,
found H6-10…H6-12. Wave 5 (network-architect, N1-tla2) merged the ruling's patch (reviewed, not applied as is: merge
notes below), modelled the rules the ruling left unchecked, finished the two probes it left unfinished, and found three
new open points (N1-1, N1-2, N1-3). The chief-architect ruled them in ADR-0003 "Revision 4.3" (found zW0 while
ruling) with a scratch module; N2-tla3 (network-architect) merged it (merge notes, revision 4.3), made the rev 4.3
rules defaults, added mutants for them, modelled C4's report scope and ran the ArrivalFallback counterexample the
ruling had only argued.

## Status (2026-12-01, revision 4.3)

- **Default configurations model the protocol as ruled in revision 4.3**: every rule switch is TRUE (rev 4.2 and
  rev 4.3 rules, with the documented window reduction). Every default configuration that a rev 4.3 rule can change
  (crashes, a whole-world crash, resumes) was re-run on the merged model and passes, completely or within its stated
  behaviour-length bound — see "Results", which also says why q1 (≤20 states) and x1 (≤14 states) ran under
  tighter bounds than before (heap) and why s1, c6 (unfinished in wave 5) and the rev 4.2 ablations s3, k7 were not
  re-run. Configurations without crashes, world crashes or resumes are unchanged by rev 4.3 (state for state:
  checked on t2, b8, honest_transfer); their wave-5 results stand. All 78 configurations load (TLC simulate pass).
- **`_design` configurations reproduce the original counterexamples** (H6-1…H6-12, N1-1…N1-3, zW0) with the rule of
  their finding off. With every rev 4.3 constant off the model is the wave-5 one; with `ForgetIncoming` and
  `CarriedByEpoch` off it reproduces the chief-architect's scratch runs zA, zW1, zR1 and zR2 exactly.
- **Rejected options keep their failing runs**: the promotion of an arrival (`p1`, `p2`) and ArrivalFallback, whose
  counterexample the ruling could only argue and which is now a run under C4's report scope (`sc1`, 19 states).
- **Mutants**: one per rule; all fail as required except m4 (the A3 view check is backed up by the Offer's proof) and
  m17 (the decided epoch of the settling rule: not load-bearing in the modelled configurations) — see Findings.
- **Not checked** (Q-039): despawn, tombstones and the deferred tombstone (needs a sweep rule for tombstones), a cm
  restart that re-sweeps unclosed leases, several entities, liveness (N1-4, N1-5), four Cells.


## What is modelled

One entity `e`. Every variable is "for e".

| Part | In the model | Design source |
|---|---|---|
| Cells | 2-3 Cells with lease epoch and **continuity_epoch** (`cont`); states ABSENT / ARRIVING / ACTIVE / OFFERING (`st`), RECOVERING (`phase`), epoch, proof (`inb`), lineage, outgoing Offer, forwarding entry, RTJ (outgoing copies; incoming entries that may expire) | ADR-0003 §D3, §D7 machine, C3 |
| Transfer | Offer{e, k, source (cell, lease), target (cell, lease), decision, attempt, signed; proof for k; lineage}, Accept / Have / Refused (= Defer) / Query naming the attempt, **Commit**, **Cancelled**, repeated Accept, re-sent Commit, the 8 s Refused window (`CloseWindow`), on per-link FIFO, at-most-once, lease-addressed links (B3, B7) | ADR-0003 §D7 rev 4.2, ADR-0002 §D9 |
| ARRIVING | provisional target: no announcement, no onward Offer, checkpointed with the bare Offer (no acknowledgement to the source), holder of record only at the Commit; reported to sweeps | ADR-0003 §D7, contracts A3 |
| Escalation and relay | source silent → the cm asks the target (Have / Refused-equivalent); target ARRIVING → the cm asks the source (Commit / Discard / nothing); results may be late or lost | ADR-0003 §D7 timeouts, brief §3.9 item 3 |
| Third parties | gateways (`Obs`) and Cells' own views: the +1 rule with a committed link (header names the sender's lease or an earlier one of the same continuity, not dead), Resolve acceptance, the gap rule with the **claim** | contracts A3, ADR-0002 §D9 |
| Partial observers | AuthorityChanged may be lost or reordered; any observer may go stale; a gap triggers `AuthorityFetch{claim}` | A3 gap rule |
| cm fetch | the walk starts at the anchor or the cm's latest Resolve, follows `Moved` / `Offering` / `Holder` answers with proofs (not dead; Commit needed), refutes a Holder by a Commit of its lease at ≥ k or a newer Resolve and continues along the refuting link, never certifies below its latest Resolve; `AuthorityRecord` only answers the receiver's own fetch | ADR-0003 §D7 rev 4.2 |
| Decisions | teleports: the cm signs a decision bound to (entity, k, source lease, target); only the committed Offer carrying it is a link | ADR-0003 §D3 rev 4.2 |
| Checkpoints, store | one committed batch per Cell (record with proof, ARRIVING flag; Offer copies with their Commit once signed); fence floor; C6 write-time validation; **store gate**: no write before the lease's sweep result, the sweep reads the fenced lease's batch by lease; rev 4.3: a record not carried ((entity, epoch) not in the previous batch, `CarriedByEpoch`) whose proof is dead is **left out**, the rest committed (`SkipDeadProof`); fenced batches **kept** per (cell, lease) while a decision is open | C1-C3, C6, ADR-0008 §D4 rev 4.2/4.3 |
| Crashes, fence, sweep | a worker dies; the cm fences it, re-grants at lease + 1 with a new continuity (its signatures die), RECOVERING; C4 reports (ARRIVING, ACTIVE, OFFERING, copies, passed); evidence verified like batches, Commit decides, uncommitted arrivals count only with one end fenced, live pairs are pending; Resolve for dead-proof and ARRIVING winners; compare-and-set actions with **nacks and re-decision**, losers first, Cancelled on Drop / Activate; optionally a crash **during** a sweep (`WithSweepCrash`: fenced into it, or by the next one); rev 4.3: **settled before closed** (`ReopenSweep`: a decision and its batches stay open until e is in a committed batch at >= the decided epoch, `HolderNeed`; closed the moment that holds, `EagerClose`; a fence before re-decides it), a Drop forgets the incoming RTJ entry (`ForgetIncoming`); rejected options `ArrivalFallback` and the promotion (`AuthorityOptions`) | C4, A4, ADR-0003 §D7 rev 4.2/4.3 |
| Resume | cm restart: an intact holder is re-granted at lease + 1 with the same continuity_epoch; old-lease frames are dropped, old-lease links keep serving; rev 4.3: receivers re-bind a verified holder to its later lease of the same continuity without a gap (`Rebind`, N-A10) | contracts A4, ADR-0003 §D3, §D7 rev 4.3 |
| Whole-world crash | every process dies; only committed batches and the lease table survive; cold start = a sweep over all batches; rev 4.3: plus the kept batches of an open decision (`ColdKeeps`) | C5, C6 rev 4.3 |
| C4 scope (reading) | `ReportScope`: a live worker reports a held entity only if a fenced batch names e or its proof or lineage names a fenced (dead) lease; lineage links age out (24 s, `AgeLineage`) and incoming RTJ entries expire (12 s) at any time except between a crash and the end of its sweep. Default configurations keep the wave-5 reading (every holder reports); k8, sc1, sc2 use the scope | C3, C4, ADR-0003 §D7 Reports, Evidence |
| Byzantine holder | one node holds Cell `Byz` under lease `ByzLease` (1 = an original holder, 2 = an honest holder's replacement): signs anything, replays every signature, lies to sources, in walk answers, sweep reports and claims, writes any C6-valid batch, may crash; with `WithDetect` it picks attempt numbers and releases Offers and Commits at will (equivocation), and the cm fences it on a P1-P3 proof | A3 bound, C5, RES-18, T-31, T-44 |

## What is abstracted away

- **Geometry.** Bounds, dilation, hysteresis and reachability always pass (the attacker's best case). RES-18's
  geometric bound for colluding holders is not checked; there is one Byzantine node, so no collusion.
- **Time.** No clocks. Timeouts are nondeterministic: Query, escalation, repeated Accept, window close and staleness
  may happen at any time. Two timing facts are encoded as guards: an incoming RTJ entry expires only once its Cell
  no longer holds e with that Offer and (with the 8 s window) after the source's window closed (12 s after the
  Accept is later than 8 s after the Offer); RTJ_in expiry and lineage ageing never happen between a crash and the
  end of its sweep (`NoCrashPending`: the 12 s retention ≥ C + TTL + sweep and the 24 s lineage age outlast a sweep).
  Without `ReportScope`, configurations with crashes never expire RTJ_in entries and never age lineages. The 60 s
  forwarding entry never expires. Lease expiry and self-fencing are folded into `Crash`.
- **The cm's knowledge.** Outside the sweep `Committed(o)` assumes the cm can obtain a Commit that was signed (the
  walk asks the source, or the predecessor's `Moved`); inside the sweep (with `Arriving`) a Commit counts only where
  a report or a batch carries it. Refutation evidence is the claim plus the proofs and lineages of the honest live
  holders (the holder's stream reaches the gateway). `CellFenced` takes effect at every receiver at once.
- **Relay.** The cm's question and the other side's answer are one atomic step; the result travels on a lossy
  control channel. The cm's `AuthorityQuery` carries no attempt, so a target's highest-attempt watermark is not
  raised by it (FIFO links make the watermark redundant elsewhere; a late arrival is cancelled instead).
- **Sweep re-decision** (FixNack) re-collects every live worker's report rather than only the nacking one's.
- **Byzantine shortcuts.** Its messages take effect at once; in reports it shows a Commit exactly when one exists;
  it never nacks a sweep action or sends `Cancelled`; it is never resumed (`ByzLease` is fixed).
- **Settling** (rev 4.3) is one global open decision (the sweep record with its fenced Cells, kept batches and
  `need`), not the per-entity table (one entity is modelled, so they coincide). It settles on any Cell's current
  batch; the ruled cm reads only its watched Cells (a subset of these closings; a source that handed e on settles by
  its Offer copy, which C3 keeps in its batches until a checkpoint ≥ C after the target's acknowledgement).
- **Not modelled:** ownership and ownership_epoch, owner updates and buffering, ghosts, DamageIntent, Spawn and id
  blocks, **tombstones, despawn and the deferred tombstone** (no rule says how a tombstone competes with other
  evidence in a sweep: NEEDS in the N2-tla3 report), RESYNC keyframes (same rule as AuthorityChanged), Spaces and
  placement, multiple entities, a cm restart (losing in-flight sweeps, or re-sweeping unclosed leases from its log),
  several concurrent Byzantine nodes, liveness under fairness (the relay, sweep results re-sent until acknowledged,
  the re-decision cap: N1-4, N1-5).
- **Signatures** are perfect. The ghost sets `offers`, `commits`, `resolves`, `decs` mean "a valid signature exists".
- **Bounds.** `MaxEpoch`, `MaxLease`, `MaxChan`, `MaxAnn`, `MaxAttempt`, `MaxIds`, `MaxHops`, `MaxCrash`,
  `MaxWorld`, `MaxResume` per configuration, plus `StateBound` (≤ `MaxAnn` announcements and ≤ 1 record in flight
  per receiver). A pass means "no counterexample within these bounds", not a proof for all sizes.

## Properties

| Invariant | Meaning | Source |
|---|---|---|
| `NoDuplicateAuthority` | at most one honest live Cell is ACTIVE for e (ARRIVING and OFFERING do not count) | A1, C5 |
| `NoDuplicateUnlessEquivocation` | the same, unless the Byzantine node gave e away twice at one (e, k, lease) | C5 rev 4.2 |
| `NoDuplicateWithoutProof` | (WithDetect) a duplicate between honest Cells implies a P1-P3 proof among the Byzantine artefacts that reached honest parties | C5 rev 4.2, A4 |
| `NoDuplicateAfterFence` | once the Byzantine node's Cell was fenced and the sweep ran (quiescent), no duplicate is left | C5 rev 4.2 |
| `NoFalseProof` | no P1-P3 proof exists among honest sources' Offers and Commits (retries, relay, sweeps, resumes included) | A4 "two Offers are not a proof" |
| `NoDuplicateProven` | (patch form) at most one honest ACTIVE Cell with a committed proof | rev 4.2 |
| `NoLostEntity` | quiescent (no sweep, no result or relay message, all Cells up and normal, no frame in flight) ⇒ some Cell holds e (an ARRIVING Cell counts while its source committed or still offers that attempt), unless the Byzantine node legitimately held it | C5 |
| `ObserversAcceptOnlyLegitimate` | every verified record of an honest observer is legitimate or an honest source is still offering to it | A3 |
| `NoEpochInflation` | no observer's epoch exceeds every legitimately reached or offered epoch | A3 |
| `NoCaptureOfUnheldEntity` | an honest observer follows the Byzantine node only if it legitimately held e or an honest Offer to it is outstanding | A3 bound, RES-18 |
| `NoStaleCertificate` | the cm never certifies the Byzantine node at an epoch it already gave away while it holds e at no later one | A3 liveness claim (safety proxy) |
| `NoBlockedCertificate` | refutation never withholds the certificate of the current honest holder of record | A3 liveness claim (safety proxy), H6-5 ruling |
| `NoByzantineWin` | Byzantine evidence decides a sweep or cold start only if it legitimately held e or rests on an honest Offer that is still open | A4, C6, RES-18 |
| `NoHonestBatchRefused` | the store never refuses an honest Cell's batch (a refusal is a `repl` security event) | C6 (N1-1; rev 4.3: unreachable under `SkipDeadProof`) |
| `NoDuplicateWithoutAnyProof` | the strongest reading of C5 as restated: a duplicate between honest Cells implies a P1-P3 proof over **every** artefact the Byzantine node signed that an honest party holds (not only the `byzSeen` ones) | C5 rev 4.2/4.3, RES-20 |


## Rules, switches and configurations

Every rule is a constant: FALSE = the design before the revision that ruled it (4.2 or 4.3), TRUE = as ruled.
**Default configurations set every rule TRUE** (subject to the ASSUMEs; ablations s3 and t4 stay at rev 4.2);
a `_design` configuration keeps the rule of its finding FALSE (and reproduces the original counterexample);
a mutant (`m*`, module `AuthorityMutants`) breaks the rule inside a default configuration. Feature constants
(`With*`, `ByzClaims`, `Max*`) choose what a run explores; they are not rules.

| Amendment (ADR-0003 rev 4.2 / 4.3) | Finding | Switch | Fails without it | Mutant | Passing default configs |
|---|---|---|---|---|---|
| attempt in the Offer digest, every answer names it, a refusal is final | H6-1 | `FixAttempt` | `t1_attempt_design` | — | t2, r1, all |
| a Refused counts only within 8 s of the Offer (RTJ_in expires at 12 s) | H6-1 ruling | `FixRefuseWindow` (with `WithExpiry`) | `t3_expiry_design` (no Commit rule, no window) | — | t4 (window alone), t2 (both) |
| the +1 link is the source's Commit (committed link) | H6-2 | `FixCommit` | `b1_…`, `b2_…_design` | m1 (no link at all) | b7, b8, b9 |
| ARRIVING: provisional until the Commit; no onward Offer | H6-2 ruling | `Arriving` | — | m13 (ARRIVING hands on), m6 (source keeps e after signing the Commit) | every default |
| repeated Accept, re-sent Commit, Cancelled | H6-2 ruling | `WithRelay` (feature) | — | m9 (Cancelled for a committed attempt) | honest_transfer, r1, r2, q1 |
| escalation and the cm relay of live pairs | H6-10 ruling | `WithRelay` (feature) | — | m10 (relay invents Have) | same |
| a decision binds (entity, k, source lease, target); only the committed Offer carrying it is a link | H6-3 | `FixDecision` | `b3_decision_design` | — | b7, o1, w2 |
| walk answers carry a live proof; walk from the latest Resolve; never certify below it | H6-4 | `FixHolderProof` | `b4_holder_design` | — | b7, b8, b9, x2 |
| fetch carries the claim; only a Commit or a newer Resolve refutes; the walk continues along it | H6-5 | `FixClaim` + `RefuteCommit` | `b5_stale_certificate_design` | m8 (a bare Offer refutes) | b7, b8, b9 |
| receiver (cell, lease) in every Cell-to-Cell frame | H6-6 | `LeaseAddressed` | `c1_crash_design` | — | c2, all |
| target lease in the Offer digest; a link serves that lease or a later one of the same continuity | H6-12a | `BindTargetLease` | `x2a_replacement_link_design` | m14 (a link serves any later lease) | x2, q1, q2 |
| an uncommitted Offer is no evidence against the source's own record / ACTIVE state | H6-7 | `FixEvidence` | `w3_…_design`, `s2_…_design` | m5 (highest epoch wins) | w2, s3 |
| C5 restated; P1-P3 proofs; the cm fences on a proof | H6-8 | `WithDetect` (feature) + `NoDuplicateWithoutProof` | `b6_equivocation_design` (fact) | m12 (two Offers count as a proof) | e1 |
| reports verified like batches | H6-9 | `FixSweepEvidence` | `s4_byz_sweep_h69_design` | m3 (no C6 for batches) | w2, x1, s3 (s1 unfinished) |
| live pairs are not swept (uncommitted arrival counts only with one end fenced) | H6-10 | `FixSweepPending` | `x1a_stale_report_design` | — | x1 |
| fencing kills the lease's signatures (`continuity_epoch`); the sweep re-certifies by Resolve; the Offer carries the source's live proof | H6-11 | `FixDeadLease` | `x1b_omitted_report_design` | m11 (a fence keeps continuity) | x1, q1, q2 |
| no batch of a lease before its sweep result; the sweep reads the fenced lease's batch by lease | H6-12b | `FixStoreGate` | `x2b_replacement_batch_design` | — | x2, h2 |
| decide only when every live worker reported | H6-9 ruling | (model behaviour) | — | m7 (decide without a report) | c2, r2 |
| compare-and-set actions, losers first; nacks and re-decision | H6-9 ruling | `FixSweepCAS` + `FixNack` | — | — (`s3` ablation, see Results) | c2, r2, k3, x1 (s1 unfinished) |
| an intact resume keeps `continuity_epoch` (old-lease links keep serving) | contracts A4 | `MaxResume` (feature) | — | m11 (the converse) | q1, q2 |
| a crash during a sweep: fenced into it, or by the next one | ADR-0003 chaos list | `WithSweepCrash` (feature) | `k1_crash_in_sweep_design` (N1-2) | — | k3, k5, k8, w5/w6 |
| (pre-existing) Offer copies ride in checkpoints (C3) | — | — | — | m2 | w1 |
| (pre-existing) Offers count only from the holder in the receiver's view (A3) | — | — | — | m4 (not load-bearing under the ruled rules), m4b | — |
| **rev 4.3** the store leaves out a new record whose proof is dead (no refusal, no event) | N1-1 | `SkipDeadProof` | `h1_dead_proof_batch_design` (`NoHonestBatchRefused`, 6 states) | — (the switch off is the broken rule) | every default with crashes |
| **rev 4.3** "new" = (entity, epoch) not in the previous batch | N1-1 text | `CarriedByEpoch` (reading) | — (both readings pass) | — | every default with crashes |
| **rev 4.3** settled before closed: a decision and the fenced batches it read stay open until e is again in a committed batch (complete record or own copy) at >= the decided epoch; a fence before that re-decides it | N1-2, N1-3 | `ReopenSweep` | `k1_crash_in_sweep_design`, `k4_chain_two_crashes_3cells_design` | m15 (close once results are applied), m16 (an ARRIVING record settles) | k3, k5, k6, k8, w6 |
| **rev 4.3** the cm closes the moment the condition holds | N1-2 ruling | `EagerClose` (reading) | — | — | k3, k5, k6, w6 |
| **rev 4.3** decided epoch: the Resolve's, else the kept holder's, else the highest verified | N1-2 ruling | `HolderNeed` | — (both readings pass: zA vs z1) | m17 (epoch ignored): survives k3 and k5 (Findings) | k3, k5, k6 |
| **rev 4.3** a cold start also reads the kept batches of an open decision | zW0 | `ColdKeeps` | `w5_world_crash_open_design` (`NoLostEntity`, 17 states) | — (the switch off is the broken rule) | w6 |
| **rev 4.3** a Drop forgets the dropped arrival's incoming RTJ entry; "passed" only with a held Commit | brief §9.2 items 9-10 | `ForgetIncoming` | with the promotion: `p2_promote_keeprin` (`NoLostEntity`, 15 states); without it the switch is not load-bearing (zA passes) | — | every default with crashes |
| **rev 4.3** a verified holder is re-bound to a later lease of its continuity, never across a fence | N-A10 | `Rebind` | — (strict reading passes too) | m18 (across a fence: `ObserversAcceptOnlyLegitimate`, 4 states) | q2, q3 |
| **REJECTED (rev 4.3)** ArrivalFallback: an uncommitted arrival counts when its fenced source left no evidence | N1-3 | `ArrivalFallback` | — | `sc1_arrival_fallback_scope` (with the C4 scope; Findings) | k7 (honest, every holder reports: passes) |
| **REJECTED (rev 4.3)** promotion of an arrival on its source's `CellFenced` | A2, N-A10 | `Promote` (`AuthorityOptions`) | — | `p1_promote_equivocation` (8 states), `p2_promote_keeprin` (15 states) | p1c, p2b (pass: why it is not enough) |
| `Lineage` reading | — | `Lineage` (TRUE = code, ruled) | — | — | c3, c5, c6 (4 Cells), w4 (FALSE) pass as well |

### Merge notes, revision 4.2 (the ruling's patch, reviewed)

- The patch's `LiveLink` declared a link dead when its signing lease is not the source's **current** lease. That
  equals the ruled rule (below the source Cell's `continuity_epoch`) only while no Cell is resumed; with a resume it
  would kill honest links. The model has an explicit `cont` and `Dead(l) == l.o.sl < cont[l.o.src]`, and every
  "names the holder's lease" check uses `TgtServes(x, tl, cur) == cont[x] <= tl <= cur`. Without resumes both readings
  give identical states (checked: the regression rows).
- The patch put the store gate inside `FixDeadLease`; it is a separate rule (H6-12b): `FixStoreGate`, which also makes
  the sweep read the fenced lease's batch as of the fence (CheckpointLatest by lease).
- The patch modelled ARRIVING as "ACTIVE without a Commit" (`NoDuplicateProven`); the ruled state machine is modelled
  directly (`Arriving`), so `NoDuplicateAuthority` is C5 as restated (ARRIVING is no holder of record).
- New Byzantine C6 rule: a record new to its batch must not carry a dead proof (ruled C6 text); the patch had no such
  check.
- The patch's three switches are kept with their names; with them all FALSE the merged model is the delivered one.


### Merge notes, revision 4.3 (the chief-architect's scratch module, reviewed)

`instruction/handoff/wave5/AuthorityChief.tla` was merged into the four modules, not added as a fifth:

- Its rules became constants of `Authority` (FALSE = rev 4.2): `EagerClose` (`CloseSweepNow`), `HolderNeed` (the
  decided epoch inside `SweepDecide`), `ColdKeeps` (inside `WorldCrash`), `Rebind` (`RebindView`), and
  `Checkpoint_SkipDead` became `SkipDeadProof` inside `Checkpoint`. `ReopenSweep` is now a rule. No `<-` override is
  needed any more; with `ForgetIncoming` and `CarriedByEpoch` off, k3 reproduces the scratch run zA state for state
  (5,072,877 states, 1,190,162 distinct, depth 37).
- `HRec_P` / `HonestReport_P` became `HRec` / `HonestReport` with `HasCommit` (an ACTIVE Cell holds the Commit of its
  proof): identical to the rev 4.2 operators whenever nothing promotes (every ACTIVE Cell of `Authority` holds it;
  checked: t2, b8, honest_transfer reproduce their wave-5 counts). The promotion itself (`PromoteOnFence`,
  `Promote`, `PromoteKeepRin`) moved to `AuthorityOptions` (rejected options, `NEXT NextOpt`).
- `ReopenSweep` takes effect only with checkpoints (`Settle == ReopenSweep /\ WithCkpt`): without batches there is
  nothing to keep (e1's detection sweep is unchanged).
- Two brief §9 rules the scratch module did not have: `ForgetIncoming` (§9.2 items 9-10: a sweep Drop forgets the
  incoming RTJ entry of the dropped arrival, and an ARRIVING winner activated by a Resolve forgets its uncommitted
  one, so a "passed" report always shows a link whose Commit the Cell held) and `CarriedByEpoch` (§9.1 item 1:
  "carried" = (entity, epoch) in the previous batch; the wave-5 model had "the previous batch holds nothing about
  e").
- `NoDuplicateWithoutAnyProof` (P1-P3 over every artefact the Byzantine node signed) is an invariant of `Authority`.
- New reading `ReportScope` (task of the ruling, §9.7 item 3): C4's scope, lineage ageing and RTJ_in expiry with
  crashes (see "What is modelled").
- `AuthorityMutants` and `AuthorityOptions` extend `AuthorityProbe` (so a mutant or option can run under a bound);
  their configurations set `ProbeDepth = 0` when unbounded.


## How to run

```sh
# inside the vn-build distro (Java 11+; tla2tools.jar at ~/tools/tla2tools.jar or $TLA2TOOLS)
spec/tla/run.sh models/t1_attempt_design.cfg     # one model (or an absolute .cfg path); verdict + log path
spec/tla/run.sh all 8                            # every model, compared with its "\* EXPECT:" line
spec/tla/run.sh table 8                          # the same, as a Markdown table
```

Logs and TLC state go to `$VN_TLC_DIR` (default `~/.cache/vinetwork/target/tlc`), never into the repository.
`VN_TLC_TIMEOUT` (default 3600 s) and `VN_TLC_HEAP` (default 6g) bound each run. Each `.cfg` starts with
`\* EXPECT: pass | <InvariantName>`; mutant and option configs add `\* MODULE: AuthorityMutants | AuthorityOptions |
AuthorityProbe`. Counterexamples print through `ALIAS TraceAlias`: Offers as `src>tgt@k/Llease:Ltarget-lease #attempt`
(`dN` decision), Cells as `state@epoch Llease` (`Cn` when the continuity differs), views as `epoch/holder/Llease`
(`?` = unknown, `claim …` = the fetch's claim). Do not edit `run.sh` while a run uses it (bash reads scripts
incrementally). On a short disk set `VN_TLC_QUEUE=mem` (TLC's BFS queue in the heap, FIFO `MemStateQueue`, no
periodic checkpoint): the rev 4.3 runs were made that way, with a heap large enough for the widest BFS level
(`VN_TLC_HEAP=24g` to `36g`); the metadir then holds only the fingerprint trace (≈10 B per distinct state). TLC's
`StateDeque` is LIFO: its traces are not shortest and `ProbeDepth` bounds lose their meaning — never use it here.

## Bounds and reductions (what "pass" means here)

- Every pass is "no counterexample within the configuration's constants" (`Max*`, `StateBound`).
- **Window reduction.** Configurations without RTJ_in expiry (`WithExpiry = FALSE`) run with
  `FixRefuseWindow = FALSE`. Without expiry the 8 s window only makes a source ignore some Refused frames; every such
  behaviour is matched by the same frame being lost (`LoseChan` may drop any frame at any time), so these runs
  explore a superset of the windowed behaviours (the invariants do not read the window flag). The window itself is
  checked where it matters, with expiry: `t2` (with the Commit rule), `t4` (window alone), `t3` (neither: fails).
- **Relay.** Escalation, the relay, repeated Accept and Cancelled (`WithRelay`) are on in `honest_transfer`, `r1`,
  `r2`, `q1` and the relay mutants; the other default configurations check every other rule with the relay off.
- **Sweep record reset.** With `FixNack` the decided sweep (its fenced set and the batches it read) is kept while a
  result is in flight and dropped when the last one is applied: no nack can reopen it then (pure reduction). With
  `ReopenSweep` (rev 4.3) it is kept until the decision is settled (that is the rule, not a reduction).
- **Guided probes (rev 4.3).** `sc1`/`sc2` (C4 scope, Byzantine creator, three honest Cells) add `CONSTRAINT
  ScopeGuide` (`AuthorityProbe`): the Byzantine node offers only its own epoch 0, honest Cells do not checkpoint,
  and only a Cell whose proof is a Byzantine Offer hands e on. A constraint only removes states, so a violation
  found under it is a behaviour of the unconstrained model; a pass under it covers only the guided behaviours.
- **Probes (task of the ruling) and other bounded runs.** `x1_byz_sweep_3cells` (H6-10/H6-11: 3 Cells, Byzantine
  reporter, live sweep, `MaxAttempt = 2`) and `x2_byz_replacement` (H6-12: Byzantine replacement, `ByzLease = 2`,
  with the fetch path) are bounded by **behaviour length**: module `AuthorityProbe`, constraint `DepthBound` = TLC
  level < `ProbeDepth`. TLC numbers the initial state level 1 and does not expand a state outside a constraint,
  so every behaviour of **at most `ProbeDepth` - 1 states** is checked, completely: x1 15 states, x2 16. (TLC
  2026.11.28 still checks a successor that fails a constraint against the invariants before dropping it — seen in
  sc1, whose last state is outside `StateBound` — so some behaviours one step longer are checked too; a
  counterexample can end in such a state and is still a behaviour of the unconstrained model.)
  The ruling's unbounded runs had stopped at depth 18 and 20; the counterexamples these probes exist for are 9 and
  12-13 (x1) and 7 and 13 (x2) states long. Tighter than first planned (17/19 states) because of the disk limit of
  this run (the 17-state x1 run needed > 16 GB of TLC queue). Same mechanism: `e1` (equivocation detection) at most
  18 states (a full detection-fence-sweep-resolution path takes about 16), `k5`/`k6`/`k7` (three Cells, two crashes)
  at most 26 states (the N1-2/N1-3 counterexamples have at most 25). All other constants are as in the config.
- **Stopped, not passes.** `s1_byz_sweep_fixed` (live sweep, Byzantine reporter, 2 Cells; delivered: 9.8 M distinct)
  grows to more than 53 M distinct states under the ruled rules (nacks and re-decisions) and needs about 8 GB of TLC
  queue; it was stopped at the disk limit of this run with no violation in 53.3 M distinct states to depth 33
  (2.3 M left on the queue). Its rules are checked elsewhere: s3 (the same without compare-and-set) completely;
  nacks and re-decision completely in c2, r2, k3; the Byzantine reporter with nacks in x1 (bounded).
  `c6_crash_4cells_inbound_only` (Q-039, four Cells, `Lineage = FALSE`) was stopped for CPU/disk after 11.5 M
  distinct states to depth 22 with no violation. Both are reported as unfinished.


## Results

### Revision 4.3 runs (N2-tla3)

Runs of 2026-12-01 (N2-tla3) in the `vn-build` distro, OpenJDK 21.0.13.1, TLC 2026.11.28, one TLC job at a time,
12-14 workers, `-Xmx16g` to `-Xmx36g`, BFS queue in the heap (`VN_TLC_QUEUE=mem`: `MemStateQueue`, FIFO, no
checkpoint), on the final merged model. Columns as in the wave-5 table below; "note" gives the rev 4.2 (wave 5) count
or the chief-architect's scratch run for comparison. A bound "<= n states" means every behaviour of at most n states
was checked (and, as TLC checks constraint-violating successors too, some of n + 1). Times are wall-clock seconds
rounded up to the 10 s period of the disk watchdog that wrapped every run.

| model | expect | result | states | distinct | depth | trace | time (s) | note |
|---|---|---|---|---|---|---|---|---|
| **default configurations (rev 4.3, every rule on)** | | | | | | | | |
| c2_crash_lease_addressed | pass | pass (ok) | 7,654,511 | 1,324,999 | 37 | - | 20 | rev 4.2: 1,123,136; now also checks ObserversAcceptOnlyLegitimate, NoEpochInflation (control of m18) |
| c3_crash_inbound_only | pass | pass (ok) | 7,654,511 | 1,324,999 | 37 | - | 20 | rev 4.2: 1,123,136 |
| c4_crash_3cells | pass | pass (ok) | 7,737,162 | 1,135,394 | 33 | - | 30 | rev 4.2: 1,011,273 |
| c5_crash_3cells_inbound_only | pass | pass (ok) | 7,694,266 | 1,127,954 | 33 | - | 30 | rev 4.2: 1,003,833 |
| k3_crash_in_sweep_reopen | pass | pass (ok) | 5,073,719 | 1,191,308 | 37 | - | 20 | rev 4.2 option: 1,380,932; chief zA: 1,190,162 |
| k5_crash_in_sweep_reopen_3cells | pass | pass (ok) | 37,294,163 | 5,464,322 | 26 | - | 110 | bound <= 26 states; rev 4.2 option: 5,726,084; chief zC: 5,457,570 |
| k6_chain_reopen_3cells | pass | pass (ok) | 18,111,162 | 2,671,273 | 26 | - | 61 | bound <= 26 states; rev 4.2 option: 2,781,431; chief zB: 2,668,347 |
| k8_crash_in_sweep_scope | pass | pass (ok) | 35,165,602 | 6,275,523 | 38 | - | 90 | new: k3 + C4 scope, RTJ_in expiry, 8 s window |
| r2_relay_crash | pass | pass (ok) | 31,249,729 | 3,918,048 | 38 | - | 71 | rev 4.2: 3,867,551 |
| w1_world_crash | pass | pass (ok) | 4,185,748 | 745,604 | 36 | - | 10 | rev 4.2: 546,207 |
| w4_world_crash_inbound_only | pass | pass (ok) | 4,185,748 | 745,604 | 36 | - | 10 | rev 4.2: 546,207 |
| w2_byzantine_batches | pass | pass (ok) | 3,727,173 | 522,609 | 27 | - | 10 | rev 4.2: 424,039 |
| w6_world_crash_open | pass | pass (ok) | 12,605,370 | 3,032,304 | 38 | - | 40 | new (chief zW1: 3,031,158) |
| q2_resume_observers | pass | pass (ok) | 51,342,237 | 6,794,604 | 43 | - | 90 | rev 4.2: 4,832,385; = chief zR1 exactly |
| q3_resume_byzantine | pass | pass (ok) | 10,604,169 | 878,588 | 27 | - | 30 | new; = chief zR2 exactly |
| e1_equivocation_detect | pass | pass (ok) | 114,283,434 | 10,495,529 | 18 | - | 361 | bound <= 18 states; rev 4.2: 10,654,121 |
| x2_byz_replacement | pass | pass (ok) | 160,314,388 | 10,734,487 | 16 | - | 661 | bound <= 16 states; rev 4.2: 10,611,614 |
| x1_byz_sweep_3cells (ProbeDepth 15) | pass | pass (ok) | 143,716,189 | 7,291,409 | 14 | - | 431 | x1 at ProbeDepth 15: <= 14 states (rev 4.2: <= 15 states, 17,616,900); the H6-10/11 traces have 9 and 12-13 |
| q1_resume_crash (ProbeDepth 21) | pass | pass (ok) | 142,935,860 | 15,091,830 | 20 | - | 260 | q1 bounded (MODULE AuthorityProbe, ProbeDepth = 21): <= 20 states; rev 4.2 complete: 49,507,177 |
| t2_attempt_fixed | pass | pass (ok) | 1,710,489 | 232,939 | 34 | - | 10 | = wave 5 (rev 4.3 inert without crashes) |
| b8_byzantine_fixed_3cells | pass | pass (ok) | 1,281,907 | 102,503 | 24 | - | 10 | = wave 5 |
| honest_transfer | pass | pass (ok) | 20,677,697 | 1,913,832 | 36 | - | 50 | = wave 5 |
| **history (rule of the finding off)** | | | | | | | | |
| h1_dead_proof_batch_design | NoHonestBatchRefused | NoHonestBatchRefused (ok) | 994 | 505 | 8 | 6 | 10 | N1-1 (wave 5: 6 states) |
| k1_crash_in_sweep_design | NoLostEntity | NoLostEntity (ok) | 236,703 | 78,794 | 16 | 16 | 10 | N1-2 (wave 5: 16 states) |
| k4_chain_two_crashes_3cells_design | NoLostEntity | NoLostEntity (ok) | 7,555,166 | 1,325,063 | 24 | 24 | 30 | N1-3 (wave 5: 24 states) |
| w5_world_crash_open_design | NoLostEntity | NoLostEntity (ok) | 738,898 | 239,149 | 17 | 17 | 10 | zW0 (chief: 16 states) |
| **rejected options** | | | | | | | | |
| p1_promote_equivocation | NoDuplicateWithoutAnyProof | NoDuplicateWithoutAnyProof (ok) | 38,852 | 13,687 | 9 | 8 | 10 | rejected promotion; chief z7b: 8 states; bound <= 11 |
| p1c_promote_control | pass | pass (ok) | 5,434,165 | 508,732 | 11 | - | 20 | bound <= 11 states; chief z6b: 511,797 |
| p2_promote_keeprin | NoLostEntity | NoLostEntity (ok) | 349,469 | 115,367 | 16 | 15 | 10 | rejected promotion, entry kept as coded; chief z4: 15 states |
| p2b_promote_forget | pass | pass (ok) | 6,412,022 | 1,502,957 | 37 | - | 20 | chief z4b: 1,500,063 |
| sc1_arrival_fallback_scope | NoDuplicateWithoutAnyProof | NoDuplicateWithoutAnyProof (ok) | 1,374,923 | 142,142 | 20 | 19 | 10 | rejected ArrivalFallback under C4 scope; guided |
| sc2_scope_ruled | pass | pass (ok) | 3,732,652 | 334,989 | 22 | - | 20 | guided, bound <= 22 states |
| sc0_arrival_fallback_allreport | pass | pass (ok) | 3,110,791 | 289,286 | 22 | - | 10 | guided, bound <= 22 states |
| **mutants on rev 4.3 bases** | | | | | | | | |
| m15_sweep_closed_applied | NoLostEntity | NoLostEntity (ok) | 509,008 | 157,101 | 18 | 16 | 10 | k3 base |
| m16_sweep_closed_arriving | NoLostEntity | NoLostEntity (ok) | 23,979,796 | 4,063,943 | 25 | 25 | 70 | k5 base, bound <= 26 |
| m17_sweep_closed_any_epoch | pass | pass (ok) | 5,382,765 | 1,252,259 | 37 | - | 20 | k3 base; survives |
| m17b_sweep_closed_any_epoch_3cells | pass | pass (ok) | 37,094,897 | 5,425,996 | 26 | - | 110 | k5 base, bound <= 26; survives |
| m18_rebind_across_fence | ObserversAcceptOnlyLegitimate | ObserversAcceptOnlyLegitimate (ok) | 464 | 255 | 8 | 4 | 10 | c2 base |
| m2_no_offer_copies | NoLostEntity | NoLostEntity (ok) | 3,806 | 1,227 | 10 | 8 | 10 | rev 4.3 base |
| m3_no_c6 | NoByzantineWin | NoByzantineWin (ok) | 122,048 | 8,116 | 7 | 4 | 10 | rev 4.3 base |
| m5_highest_wins | NoByzantineWin | NoByzantineWin (ok) | 4,767 | 1,334 | 8 | 7 | 10 | rev 4.3 base |
| m7_sweep_no_wait | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 10,692 | 4,030 | 11 | 9 | 10 | rev 4.3 base |
| m11_fence_keeps_continuity | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 9,095,633 | 1,301,260 | 14 | 13 | 30 | rev 4.3 base |
| m14_link_any_later_lease | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 5,599 | 2,212 | 9 | 7 | 10 | rev 4.3 base |
| **merge checks (chief-architect's scratch runs reproduced)** | | | | | | | | |
| k3 (zA check) | pass | pass (ok) | 5,072,877 | 1,190,162 | 37 | - | 30 | k3 with ForgetIncoming, CarriedByEpoch off: = chief zA exactly |
| w6 (zW1 check) | pass | pass (ok) | 12,604,408 | 3,031,158 | 38 | - | 40 | w6 with ForgetIncoming, CarriedByEpoch off: = chief zW1 exactly |

**Not re-run under revision 4.3, and why.**
- Unchanged by rev 4.3 (no crash, whole-world crash, resume or detection sweep with checkpoints, so every rev 4.3
  rule is disabled and the state graph is the wave-5 one; checked state for state on t2, b8 and honest_transfer):
  b7, b9, o1, r1, t4 and the mutants m1, m4, m4b, m6, m8, m9, m10, m12, m13 — their wave-5 rows below stand.
- `_design` configurations of rev 4.2 findings (every rev 4.3 constant FALSE: the wave-5 model): b1-b6, c1, s2, s4,
  t1, t3, w3, x1a, x1b, x2a, x2b — their wave-5 rows stand.
- s3 (ablation of compare-and-set; `ReopenSweep` needs `FixNack`) and k7 (the rejected ArrivalFallback with rev 4.2
  rules) are kept at rev 4.2 on purpose — wave-5 rows stand.
- q1 (crash + resume + relay): its complete rev 4.2 run had 49.5 M distinct states; under rev 4.3 it is larger and
  its widest BFS levels do not fit in the heap (a run bounded at 24 states was stopped at level 19 with a
  2.5 M-state queue, ~24 GB). Run with `MODULE: AuthorityProbe`, `ProbeDepth = 21` (every behaviour of at most 20
  states) instead: table row "q1_resume_crash (ProbeDepth 21)".
- s1 and c6 were unfinished in wave 5 (more than 53 M and 11.5 M distinct states) and were not attempted again.
- x1 was re-run one state shorter than in wave 5 (ProbeDepth 15: every behaviour of at most 14 states; derived
  from the config by `ProbeDepth = 15`): at 15 states its last BFS level does not fit in the heap (in-heap states
  take about 8 KB; e1 needed ~21 GB RSS for a 1.8 M-state level). Its counterexamples (H6-10, H6-11) have 9 and
  12-13 states. x2 fitted at its full bound.


### Revision 4.2 runs (wave 5, N1-tla2)

Kept as the record of wave 5. Configuration names as they were then: h1, k1, k4 are now `*_design`; h2/h3 are
now c2/c4; k3, k5, k6 are now default configurations (their rev 4.3 rows are above).

Runs of 2026-12-01 (wave 5) in the `vn-build` distro (Ubuntu 24.04 under WSL2, 32 logical CPUs shared by up to six
concurrent runs, at most two after a disk incident), OpenJDK 21.0.13.1, TLC 2026.11.28, 4-14 workers per run,
`-Xmx8g` to `-Xmx16g`, through `spec/tla/run.sh` (`VN_TLC_DIR` outside the repository). Every row was produced on the
final model, or on an earlier wave-5 revision that is state-for-state identical for that configuration (later
changes are gated by constants that are off there). "States" counts states generated,
"distinct" distinct states; "depth" is TLC's reported BFS depth (for a violation: how far the search had got);
"trace" is the counterexample's length in states; times are wall-clock seconds including JVM start. States
generated, trace lengths of violations and (by one or two levels) depth vary with the worker count; distinct counts of
complete runs do not. Groups: default configurations (protocol as ruled), `_design` and open-point counterexamples,
mutants, options.

| model | expect | result | states | distinct | depth | trace | time (s) |
|---|---|---|---|---|---|---|---|
| b7_byzantine_fixed | pass | pass (ok) | 805,464,218 | 33,367,088 | 39 | - | 1251 |
| b8_byzantine_fixed_3cells | pass | pass (ok) | 1,281,907 | 102,503 | 24 | - | 9 |
| b9_byz_claims | pass | pass (ok) | 241,095,293 | 5,985,244 | 23 | - | 904 |
| c2_crash_lease_addressed | pass | pass (ok) | 6,393,157 | 1,123,136 | 37 | - | 71 |
| c3_crash_inbound_only | pass | pass (ok) | 6,393,157 | 1,123,136 | 37 | - | 67 |
| c4_crash_3cells | pass | pass (ok) | 6,879,979 | 1,011,273 | 33 | - | 34 |
| c5_crash_3cells_inbound_only | pass | pass (ok) | 6,837,083 | 1,003,833 | 33 | - | 40 |
| c6_crash_4cells_inbound_only | pass | stopped unfinished, no violation (not a pass) | 77,943,713 | 11,521,099 | 22 | - | 1384 |
| e1_equivocation_detect | pass | pass (ok, bound: behaviours <= 18 states) | 115,792,667 | 10,654,121 | 18 | - | 582 |
| honest_transfer | pass | pass (ok) | 20,677,697 | 1,913,832 | 36 | - | 64 |
| o1_honest_observers | pass | pass (ok) | 16,702,304 | 2,370,280 | 38 | - | 56 |
| q1_resume_crash | pass | pass (ok) | 409,045,633 | 49,507,177 | 41 | - | 2766 |
| q2_resume_observers | pass | pass (ok) | 35,046,742 | 4,832,385 | 43 | - | 133 |
| r1_relay_3cells | pass | pass (ok) | 31,459,511 | 2,921,903 | 35 | - | 100 |
| r2_relay_crash | pass | pass (ok) | 30,551,016 | 3,867,551 | 37 | - | 130 |
| s1_byz_sweep_fixed | pass | stopped unfinished, no violation (not a pass) | 695,673,706 | 53,314,366 | 33 | - | 2224 |
| s3_byz_sweep_nocas | pass | pass (ok) | 257,293,958 | 21,152,459 | 36 | - | 996 |
| t2_attempt_fixed | pass | pass (ok) | 1,710,489 | 232,939 | 34 | - | 17 |
| t4_expiry_window | pass | pass (ok) | 7,645,661 | 887,835 | 35 | - | 23 |
| w1_world_crash | pass | pass (ok) | 3,043,813 | 546,207 | 35 | - | 12 |
| w2_byzantine_batches | pass | pass (ok) | 3,279,020 | 424,039 | 26 | - | 32 |
| w4_world_crash_inbound_only | pass | pass (ok) | 3,043,813 | 546,207 | 35 | - | 14 |
| x1_byz_sweep_3cells | pass | pass (ok, bound: behaviours <= 15 states) | 352,077,390 | 17,616,900 | 15 | - | 1210 |
| x2_byz_replacement | pass | pass (ok, bound: behaviours <= 16 states) | 157,461,626 | 10,611,614 | 16 | - | 730 |
| b1_offer_link_design | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 969 | 414 | 7 | 5 | 2 |
| b2_offer_link_dup_design | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 1,109 | 412 | 7 | 6 | 3 |
| b3_decision_design | NoEpochInflation | NoEpochInflation (ok) | 575 | 303 | 6 | 4 | 2 |
| b4_holder_design | NoEpochInflation | NoEpochInflation (ok) | 2,391 | 936 | 9 | 7 | 3 |
| b5_stale_certificate_design | NoStaleCertificate | NoStaleCertificate (ok) | 10,796 | 2,783 | 10 | 9 | 2 |
| b6_equivocation_design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 134 | 94 | 5 | 4 | 3 |
| c1_crash_design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 123,680 | 32,220 | 14 | 13 | 3 |
| h1_dead_proof_batch | NoHonestBatchRefused | NoHonestBatchRefused (ok) | 1,148 | 561 | 10 | 6 | 3 |
| k1_crash_in_sweep | NoLostEntity | NoLostEntity (ok) | 291,883 | 95,967 | 16 | 16 | 7 |
| k4_chain_two_crashes_3cells | NoLostEntity | NoLostEntity (ok) | 7,534,022 | 1,322,542 | 24 | 24 | 28 |
| s2_byz_sweep_design | NoByzantineWin | NoByzantineWin (ok) | 8,179 | 2,899 | 9 | 8 | 2 |
| s4_byz_sweep_h69_design | NoByzantineWin | NoByzantineWin (ok) | 46,620 | 14,496 | 9 | 8 | 4 |
| t1_attempt_design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 2,110 | 626 | 13 | 9 | 1 |
| t3_expiry_design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 64,474 | 15,834 | 14 | 13 | 1 |
| w3_byzantine_batches_design | NoByzantineWin | NoByzantineWin (ok) | 7,910 | 1,961 | 11 | 9 | 2 |
| x1a_stale_report_design | NoByzantineWin | NoByzantineWin (ok) | 117,907 | 30,600 | 9 | 9 | 4 |
| x1b_omitted_report_design | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 1,735,491 | 347,407 | 12 | 12 | 11 |
| x2a_replacement_link_design | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 9,583 | 3,913 | 8 | 7 | 2 |
| x2b_replacement_batch_design | NoLostEntity | NoLostEntity (ok) | 5,031,790 | 887,554 | 13 | 13 | 28 |
| m10_relay_invents_have | NoLostEntity | NoLostEntity (ok) | 1,202 | 552 | 9 | 5 | 2 |
| m11_fence_keeps_continuity | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 9,722,827 | 1,347,519 | 15 | 13 | 157 |
| m12_two_offers_proof | NoFalseProof | NoFalseProof (ok) | 698 | 325 | 8 | 5 | 3 |
| m13_arriving_hands_on | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 6,960 | 2,601 | 10 | 8 | 2 |
| m14_link_any_later_lease | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 3,011 | 1,296 | 8 | 7 | 4 |
| m1_no_link | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 41 | 27 | 4 | 2 | 4 |
| m2_no_offer_copies | NoLostEntity | NoLostEntity (ok) | 5,571 | 1,776 | 11 | 8 | 2 |
| m3_no_c6 | NoByzantineWin | NoByzantineWin (ok) | 27,809 | 2,563 | 5 | 4 | 5 |
| m4_no_view_check | pass | pass (ok) | 262,619,973 | 14,595,047 | 34 | - | 431 |
| m4b_no_view_no_proof | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 285 | 159 | 5 | 3 | 3 |
| m5_highest_wins | NoByzantineWin | NoByzantineWin (ok) | 3,411 | 1,003 | 7 | 7 | 5 |
| m6_source_keeps | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 685 | 299 | 7 | 5 | 2 |
| m7_sweep_no_wait | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 24,183 | 8,129 | 11 | 10 | 3 |
| m8_bare_refutes | NoBlockedCertificate | NoBlockedCertificate (ok) | 5,170 | 771 | 7 | 7 | 4 |
| m9_cancel_committed | NoLostEntity | NoLostEntity (ok) | 2,222 | 1,013 | 9 | 8 | 2 |
| h2_skip_dead_proof | pass | pass (ok) | 5,917,531 | 1,028,223 | 36 | - | 62 |
| h3_skip_dead_proof_3cells | pass | pass (ok) | 6,824,699 | 1,001,145 | 34 | - | 37 |
| k3_crash_in_sweep_reopen | pass | pass (ok) | 5,727,996 | 1,380,932 | 38 | - | 26 |
| k5_crash_in_sweep_reopen_3cells | pass | pass (ok, bound: behaviours <= 26 states) | 38,775,257 | 5,726,084 | 26 | - | 96 |
| k6_chain_reopen_3cells | pass | pass (ok, bound: behaviours <= 26 states) | 18,889,300 | 2,781,431 | 26 | - | 71 |
| k7_chain_fallback_3cells | pass | pass (ok, bound: behaviours <= 26 states) | 14,327,587 | 2,103,847 | 26 | - | 36 |

### Coverage

TLC `-coverage 1` (reports every minute; runs of 200 s with 4 workers, except t4, complete): new distinct
states first reached through each action, summed over the reports. Every action of the rev 4.2 rules
fires in at least one configuration; a 0 means the action is disabled there or only reaches known states.

Rev 4.3 actions (not measured with `-coverage`; evidence that each reaches new states): `AgeLineage` and
`ExpireRin` with crashes appear in sc1's counterexample and change k8's count against k3; `RebindView` changes q2
from 4,832,385 to 6,794,604 distinct states; on k3 the chief-architect's runs show `CloseSweepNow` with the skip
(z0 → z1: 1,380,932 → 1,188,940) and the `HolderNeed` epoch (z1 → zA: 1,190,162); `ForgetIncoming` and `CarriedByEpoch` change k3
from 1,190,162 (zA) to 1,191,308; the `ColdKeeps` branch decides w5 (fails) against w6 (passes).

| config | actions (new distinct states) |
|---|---|
| t4_expiry_window | ExpireRin 35,092, CloseWindow 34,710, RecvRefused 8,705, SendQuery 47,453, RecvQuery 56,494 |
| r2_relay_crash | EscSource 34,365, EscTarget 14,128, RecvRel 42,176, RepeatAccept 32,683, RecvCancelled 2,574, RecvCommit 19,362, Crash 64,799, Fence 89,801, Report 93,959, SweepDecide 30,951, ApplySweep 90,760 |
| e1_equivocation_detect | ByzOffer 66,129, ByzCommit 73,513, Detect 87,544, Fence 79,488, SweepDecide 24,345, ApplySweep 19,532 |
| k3_crash_in_sweep_reopen | Crash 87,996, JoinSweep 4,646, Fence 88,525, SweepDecide 48,871, ApplySweep 279,932, Checkpoint 144,986 |
| q2_resume_observers | Resume 303,232, Stale 152,757, StartWalk 228,243, WalkStep 407,387, RecvRec 61,543, RecvAnn 129,026 |
| b9_byz_claims | ByzGap 242,687, ByzAnnounce 5,457, ByzOffer 32,624, ByzCommit 11,912, WalkStep 249,405, RecvRec 64 |

## Findings

### H6-1 … H6-9 (wave 4b, against the design before revision 4.2)

Traces are TLC's counterexamples against the `_design` configurations, abridged (`run.sh models/<cfg>` prints them in
full). The amendments named here are the wave-4b proposals; ADR-0003 "Revision 4.2" adopted them with changes (the
switch table above maps each to its ruled form). "Code" refers to the wave 3/4 reference implementation.
**H6-1 Answers do not name the Offer attempt: duplicate authority between honest Cells** (t1 fails
`NoDuplicateAuthority`; amendment `FixAttempt`, t2 passes). Two honest Cells, no crash, no Byzantine node:
1. A offers e to B at k = 0 (attempt 1). B is not admissible yet (Defer) and answers `Refused@0`.
2. A's 500 ms timer fires: `Query@0`. A then receives `Refused@0`, returns to ACTIVE@0, and retries: `Offer@0` (attempt 2).
3. B answers the Query (it holds nothing yet): `Refused@0`. Then B admits attempt 2: ACTIVE@1, `Accept@1`.
4. A, OFFERING attempt 2 at the same k, receives the stale `Refused@0` and returns to ACTIVE@0. `Accept@1` is ignored.

A is ACTIVE@0 and B is ACTIVE@1, permanently. Code: `on_query` / `on_refused` match (source or target, k) only;
`offer_retry_after` (8 ticks) is shorter than `offer_query_after` (15 ticks), so a congested B→A link reproduces
it. Amendment: an attempt nonce in the signed Offer digest, echoed by Accept/Have/Refused/Query.

**H6-2 The +1 link is the bare Offer: a Byzantine target captures what it refused** (b1 fails
`NoCaptureOfUnheldEntity`, b2 fails `NoDuplicateUnlessEquivocation`; amendment `FixCommit`, b7/b8 pass).
1. A offers e to Byzantine Z at 0. Z answers `Refused@0`, and A returns to ACTIVE@0.
2. Z sends a gateway `AuthorityChanged{1, Z, previous A, link = A's signed Offer}`. Every A3 check passes, so the
   gateway follows Z, an entity Z never held: the contracts' A3 bound is violated (b1).
3. b2 continues: Z announces the same to Cell B, then signs `Offer@1` to B. B admits it (Z is the holder in its
   view) and becomes ACTIVE@2. Honest A@0 and honest B@2 now both hold e, and Z signed one Offer per epoch, so this
   is not equivocation.

Amendment: B announces only after the source's signed Commit (A signs it on Accept), and third parties take the
Commit as the link. It costs one extra one-way bus hop before observers switch.

**H6-3 A decision link binds only (entity, holder): self-inflation** (b3 fails `NoEpochInflation` with H6-1, -2,
-4, -5 and -7 amended; amendment `FixDecision`, b7 passes).
1. A teleports e to Z under decision d1. Z accepts, and A receives the Accept, so Z@1 is legitimate.
2. Z announces `{2, Z, prev Z, link d1}` to A (now an observer), then `{3, …}`, and so on. Each passes
   epoch = last + 1, previous = last holder, and "d1 moves e to Z". An earlier run found the variant where Z
   announces `{1, Z, prev A, d1}` before answering and then `{2, …}`.

The epoch grows without bound. The same replay re-captures an entity Z held once, after it has moved on. Code:
`verify_decision(d, entity, holder)`. Amendment: the link is the source's signed Offer carrying d, and d binds
(source, source lease, k, target).

**H6-4 The cm walk certifies a bare `Holder{epoch}`** (b4 fails `NoEpochInflation` with every other amendment on;
amendment `FixHolderProof`, b7 passes). A hands e to Z (Z@1 legitimate). A's view of e goes stale and A fetches.
The walk reaches Z, Z answers `Holder{2}`, the cm signs `AuthorityRecord{2, Z}`, and A accepts it. An earlier run
found the same with the walk following A's still-OFFERING state to Z. This breaks A3's
"a bare claim is never accepted on a gap, so no sender can inflate a receiver's epoch". Code: `walk` returns
`record_body(epoch)` for any `Holder{epoch}` ≥ need. Amendment: a Holder or Offering answer carries the inbound
proof of its epoch.

**H6-5 A proven but stale Holder answer is certified for ever** (b5 fails `NoStaleCertificate` with proofs on;
amendment `FixClaim`, b7 passes).
1. The gateway's anchor is A. A hands e to Z at 0. The walk moves to Z.
2. Z hands e back to A (A@2), then answers the walk `Holder{1}` with its valid inbound proof.
3. The cm certifies Z@1. Every refetch walks from the same anchor and gets the same answer, so the gateway never
   converges if A's AuthorityChanged is lost. This contradicts the liveness claim "an honest observer converges once
   the cm answers its fetch".

Proofs show that Z held e, never that it still does. Amendment: the fetch names the claimant whose stream caused the
gap, and the cm refuses a certificate the claimant's proof refutes (Z's own signed Offer at ≥ the certified epoch).

**H6-6 Frames are routed by CellId: a replacement answers for its predecessor** (c1 fails `NoDuplicateAuthority`,
honest Cells only; amendment `LeaseAddressed = TRUE`, c2 passes).
1. B accepts A's Offer (B@1), and the Accept is lost. B checkpoints e@1 and crashes.
2. The cm re-grants B at lease 2 (RECOVERING). The replacement B' answers A's `Query@0` with `Refused@0` (it knows
   nothing), and A returns to ACTIVE@0.
3. The sweep restores B from its batch (`Resolve@3`) and tells A to drop. The two results are separate messages, so
   A@0 and B@3 are both ACTIVE in between. Beyond this 2-Cell model (reasoning, not checked): in that window A can
   hand e to a third Cell, which no drop reaches, and the duplicate becomes permanent.

The A3 lease check covers the *sender's* lease only. Amendment: Cell-to-Cell frames name the receiver's lease epoch,
and a replacement drops its predecessor's frames.

**H6-7 A bare Offer beats the source's own newer record** (w3 fails `NoByzantineWin` at cold start; s2 fails it
in a live sweep; amendment `FixEvidence`, w2 passes).
1. A offers e to Byzantine Z at 0. Z answers Refused (A returns to ACTIVE@0), but writes a batch with e@1 linked
   by A's signed Offer. C6 accepts it: k + 1 with a valid link.
2. After a world crash (w3), or after A's crash while Z reports live (s2), the pair evidence "target's record at
   k + 1 linked to the source's Offer at k" supersedes A's record@0.
3. e is restored from Z's state (w3), or kept by Z (s2).

Code: `supersedes` applies pair evidence against any candidate of the source. The ADR-0008 text says only that it
"beats that Offer copy", leaving A's record against Z's claim to an A4 sweep with no rule. Amendment: an
uncommitted Offer is no evidence against the source's own record or ACTIVE state at k.

**H6-8 Equivocation: pair links cannot stop a Byzantine holder duplicating an entity it holds** (b6 fails
`NoDuplicateAuthority` with every amendment on; no fix modelled). The Byzantine creator signs `Offer@0` to A and
`Offer@0` to B; both admit e. C5's "no duplicate authority" with a Byzantine holder in the model cannot hold as
written. Proposal: restate C5 as `NoDuplicateUnlessEquivocation` (the model checks that form everywhere) and add
equivocation detection. Two signed Offers for the same (e, k, source lease) to different targets are a
self-contained proof; any observer or the cm that sees both fences the signer and sweeps e.

**H6-9 Live C4 reports are not validated like C6 batches** (s4 fails `NoByzantineWin` with H6-1…H6-7 amended;
amendment `FixSweepEvidence`, s1 passes). In a live sweep (a Cell crashed), the Byzantine reporter's evidence counts
whenever its signatures verify (A4: "signed Offer digests"). s4's trace (3 Cells, 7 states):
1. A offers e to B at 0. B crashes before receiving it. The cm fences B, and A reports OFFERING to B.
2. Z, which never held e and was never offered it, reports a self-signed "Offer copy" `Z>B@0`, attaching A's real
   Offer `A>B@0` as its "lineage".
3. Pair evidence lets that lineage supersede A's OFFERING report: "A gave e away at 0".
4. The sweep restores B's replacement from Z's copy (Z-chosen state, `Resolve@2`) and tells A to drop. Rule (c),
   "Y escalated an Offer to X with no Accept → Y", should have kept A.

The same gap admits a claim resting on an Offer its source took back (a refused attempt) while the source's open
attempt went elsewhere. The first attempt at this model had no live sweep with a Byzantine reporter in any passing
config; the gap appeared when s1-s4 were added. Amendment: a live Offer copy carries its source's inbound proof at
that epoch, as C6 asks of batch copies. A claim resting on an Offer counts only with the source's Commit or the
source's own evidence showing that exact Offer outstanding. Invalid live claimants still receive "drop".

### H6-10 … H6-12 (found by the chief-architect while ruling, re-checked here)

**H6-10 A sweep report goes stale (TOCTOU)** (found while ruling; `x1a_stale_report_design` fails `NoByzantineWin`;
closed by `FixSweepPending`, x1 passes). A reports OFFERING to live Z; Z's Refused returns A to ACTIVE; Z then
reports ACTIVE at k+1 on that Offer, A's stale OFFERING report validates it, and A is told to drop. Ruling: live
pairs are not swept (an uncommitted arrival counts only with one end fenced); the relay settles them.

**H6-11 An omitted report, then laundering** (found while ruling; `x1b_omitted_report_design` fails
`NoDuplicateUnlessEquivocation`; closed by `FixDeadLease`, x1 passes; mutant m11 re-opens it). A hands e to Z
(committed) and dies with a batch older than the handoff; Z omits e from its report; the sweep restores A's
replacement by Resolve; Z hands its copy to honest B. Ruling: fencing kills the fenced lease's signatures
(`continuity_epoch`); a holder whose proof names it is re-certified by Resolve.

**H6-12 A Byzantine replacement** (found while ruling; `x2a_replacement_link_design` fails
`NoCaptureOfUnheldEntity`, closed by `BindTargetLease`; `x2b_replacement_batch_design` fails `NoLostEntity`, closed
by `FixStoreGate`; x2 passes; mutant m14 re-opens (a)). The node that replaces an honest holder at lease + 1
(a) announces with its predecessor's inbound link, (b) overwrites the predecessor's last batch before the sweep
reads it.

### Wave 5 (N1-tla2): new open points

All three are ruled in ADR-0003 "Revision 4.3" (next section). The configurations named below are now
`h1_dead_proof_batch_design`, `k1_crash_in_sweep_design` and `k4_chain_two_crashes_3cells_design`; h2/h3 became the
default configurations c2/c4 (`SkipDeadProof` is a default rule); k3, k5, k6 are default configurations; k7 is the
rejected option's run.

**N1-1 C6's dead-proof check refuses an honest batch** (`h1_dead_proof_batch` fails `NoHonestBatchRefused` in 6
states; option H1-a, `h2` and `h3`, passes). Trace:
1. A (ACTIVE@0, lease 1) offers e to B: `Offer A>B@0/L1:L1 #1`.
2. B admits it: ARRIVING@1, proof = A's Offer; `Accept` to A.
3. A's worker dies (the Accept is lost with it).
4. The cm fences A: A is re-granted at lease 2 with continuity 2, so every link signed under (A, 1) is dead.
5. B writes its next batch: e is new to B's batch and its proof is dead, so C6 ("a new proof is not dead") refuses
   the whole batch with a `repl` security event, and the cm "may then fence the Cell" — an honest one.
The same happens when B already holds the Commit but has not checkpointed before A is fenced. It follows every
handoff whose source dies within one checkpoint interval (C = 5 s) of the Offer, i.e. about once per worker crash
(the RES-19 rate, Q-040). Options: **H1-a** (recommended): C6 skips a record whose proof is dead (counter, no
security event) and commits the rest; the Cell keeps e in memory, reports it (its proof names the fenced lease, so
C4 already requires it) and the sweep re-certifies it by Resolve; the next batch carries the Resolve. Residual: if B
dies before that Resolve, e rolls back to the source's kept batch (RES-19 class). A Byzantine writer gains nothing:
the record is not stored. **H1-b**: the Cell leaves such entities out of its batches until their Resolve (needs
`CellFenced` processed before the next batch; a batch already in flight still hits the refusal, so the store needs
H1-a anyway). **H1-c**: keep the refusal but make it a non-security `StoreRefusal::DeadProof` that the Cell retries
without that entity (H1-a plus a round trip and a delayed batch).

**N1-2 A sweep's winner that dies before a batch of it holds the entity loses it** (`k1_crash_in_sweep` fails
`NoLostEntity` in 16 states; option ReopenSweep, `k3` and `k5`, passes). Trace (two honest Cells, `WithSweepCrash`):
1. A offers e to B; B accepts (ARRIVING@1); A receives the Accept and signs the Commit; B receives it (ACTIVE@1).
   B has not written a batch since.
2. A dies; its last batch has e@0. The cm fences A (lease 2) and sweeps; B reports ACTIVE@1 (proof dead).
3. B dies right after reporting. The cm decides: B wins (Resolve R1{B@3}); A's replacement is told to drop.
4. The cm fences B (new sweep, F = {B}); the Activate queued for B is void. B's batch has no e, and A's lease-1
   batch is not read because A is not in the new F.
5. Both replacements leave RECOVERING without e: e is lost (C5 "no entity is lost" violated).
A variant (found while checking the first option) has B *apply* its Activate and die before its next batch: the first
sweep is then closed and the store may drop A's batch. **Option ReopenSweep** (checked): a sweep, and the fenced-lease
batches it read, stay open until its results are applied **and** the entity is again in a committed batch of a
current lease at or above the decided epoch (the C3 rule for Offer copies, applied to sweeps) — as a record with a
complete proof (Commit or Resolve) or its holder's own Offer copy, **not** as an ARRIVING record (k5 found that an
arrival checkpointed without its Commit can still be rejected by the next sweep); `SweepClosed` only then; a fence
before that re-decides it together with the new one, with the kept batches. The trace then restores e from A's
lease-1 batch (a RES-19 rollback). Two weaker closing rules lose e: "until every Activate is acknowledged" (k3, 17
states) and "until any batch, ARRIVING records included, holds e" (k5, 25 states).

**N1-3 A chained handoff with a lost Commit and two crashes loses the entity** (`k4_chain_two_crashes_3cells`
fails `NoLostEntity` in 24 states, three honest Cells; found with the relay on, re-checked with it off; the
ReopenSweep rule above closes it, `k6`; the alternative ArrivalFallback, `k7`, does too). Trace:
1. A hands e to C (committed); C hands e to B and signs the Commit, but the Commit frame is lost: B is ARRIVING@2.
   Neither C nor B has written a batch since.
2. A dies (its batch: e@0) and is fenced. In the sweep, C's "passed" report (A's committed link) supersedes A's
   record; B's uncommitted arrival from live C is a pending live pair (neither candidate nor loser). No winner; the
   sweep closes (the store may now drop A's lease-1 batch).
3. C dies before any batch of C holds e, and is fenced. C's batch has nothing about e; B's arrival rests on an
   uncommitted Offer whose fenced source shows no copy, so it is not evidence (A4) and B, a loser, drops e.
e was in a committed batch (A's), so C5 requires it to survive; RES-19 ("rolls back to the source's last batch")
points at C's batch, which never held e. The ReopenSweep rule of N1-2 closes this too (`k6`): the first sweep is not
closed while e is only in transit, so the second fence re-reads A's batch (a rollback). **Alternative ArrivalFallback**
(`k7`): an uncommitted arrival counts when its fenced source left no evidence for e at all (no record, no copy, no
report) and no committed claim from the same source lease at the same k exists; the arrival is then restored.

**Other observations (no decision needed).**
- The Offer's proof for k (rev 4.2) backs up the A3 view check: mutant m4 (no view check) passes completely on the
  ruled base, because a Byzantine node can only offer an epoch it can prove it held, and offering it twice is
  equivocation; with the proof off (m4b) the view check is what stops the duplicate. Keep both (defence in depth).
- See "Results" for whether compare-and-set/nacks are load-bearing in the modelled configurations (s3 ablation).
- Liveness questions the model cannot check (written up in `instruction/handoff/wave5/N1-tla2.md`, net.md N-A8):
  the 8 s window must not apply to the relay's Refused-equivalent; a loser that never acknowledges its Drop (or a
  worker that nacks for ever) needs a timeout and a cap.

### Revision 4.3 (N2-tla3): the ruling merged and checked

**The ArrivalFallback counterexample, as a run** (`sc1_arrival_fallback_scope` fails `NoDuplicateWithoutAnyProof`
in 19 states). The ruling rejected ArrivalFallback by argument because "every holder reports" in the wave-5 model.
With C4's scope (`ReportScope`: a holder reports e only if a fenced batch names it or its proof or lineage names the
fenced lease; lineage links age out after 24 s, incoming RTJ entries after 12 s) TLC finds it, under the guide
`ScopeGuide` (`AuthorityScope`; every behaviour found under a constraint is a behaviour of the full model). Trace
(Byzantine creator Z, honest A, B, C):
1. Z offers e@0 to B (attempt 2) and releases its Commit: B ACTIVE@1. B offers e to C; C accepts (ARRIVING@2, its
   lineage carries `Z>B #2`); B receives the Accept and commits (B ABSENT); the Commit frame to C is still in flight.
2. B's incoming RTJ entry for `Z>B #2` expires (12 s); the `Z>B #2` link in C's lineage ages out (24 s).
3. Z offers e@0 to A (attempt 1; A's view of e is stale: B's announcement to it is still in flight): A ARRIVING@1.
4. Z writes a batch without e and dies; the cm fences Z (lease 2, its signatures dead).
5. Reports: A reports its arrival (its proof names Z's dead lease); B holds nothing naming Z; C's proof (`B>C`) and
   lineage no longer name Z's lease and Z's batch names nothing, so C is out of scope and reports nothing.
6. With ArrivalFallback A's arrival counts (Z left no evidence, no committed claim from Z at k = 0 is in view): A wins,
   `Resolve R1{A@3}`; A applies it (ACTIVE@3). Then C receives B's Commit: ACTIVE@2.
Two honest ACTIVE Cells, and no proof P1-P3 among everything Z signed (a Commit for attempt 2 and a bare Offer for
attempt 1 are what an honest retry produces). TLC's trace is shorter than the ruling's sketch (C's Commit arrives
after the sweep instead of before), same mechanism. Controls under the same guide and bound (every behaviour of at
most 22 states): the ruled rule with the scope passes (`sc2_scope_ruled`: the arrival is no evidence, A gets
Discard); ArrivalFallback with every holder reporting passes (`sc0_arrival_fallback_allreport`: C's report joins the
contest and one of the two is dropped) — which is exactly why k7 and the ruling's runs could not show it.

**The ruled sweep under C4's scope** (`k8_crash_in_sweep_scope` = k3 with `ReportScope`, RTJ_in expiry and the 8 s
window): pass, complete, 6,275,523 distinct states. The wave-5 simplification "every holder reports" did not hide a
loss or duplicate among two honest Cells with two crashes.

**Mutants of the rev 4.3 rules** (base: a rev 4.3 default configuration): m15 (a decision closes once every result
is applied) fails `NoLostEntity` in 16 states on k3; m16 (an ARRIVING record settles) fails it in 25 states on k5; m18
(re-binding across a fence) fails `ObserversAcceptOnlyLegitimate` in 4 states on c2. **m17 (the decided epoch
ignored: any current batch holding e settles) survives** k3 complete (1,252,259 distinct) and k5 within 26 states
(Results): in these configurations a batch that holds e at an epoch below the decided one is either the winner's own
older record (which still restores e if the winner dies) or a copy that restores into its holder; the loss the epoch
condition guards against needs a live loser whose batch still shows e after its Drop, plus the winner's death
before its next batch — not reachable here. The condition stays (it is the ruled text and costs nothing); the model
does not show it load-bearing.

**Not load-bearing without the promotion**: `ForgetIncoming` (a Drop forgets the incoming RTJ entry). With it off and
no promotion, k3 passes (the chief's zA run, reproduced exactly); with the promotion and the entry kept, honest Cells
lose e (`p2_promote_keeprin`, 15 states); with the promotion and the entry forgotten it passes (`p2b`). Kept as ruled
(defence in depth; it also makes "passed" mean "held the Commit").

**Rejected promotion** (`AuthorityOptions`): `p1_promote_equivocation` (e1 + one crash + the promotion) fails
`NoDuplicateWithoutAnyProof` in 8 states (two bare Offers, both targets promoted, no proof); its control `p1c` passes
within 11 states.


## Sanity checks (a spec that cannot fail proves nothing)

- **Regression of the merge.** With every constant added in wave 5 off, the model is the delivered one: the 31
  delivered configurations (delivered constants, new ones FALSE) were re-run (15:00 revision of the merged model;
  every later change is gated by a wave-5 constant that is off there) with TLC 2026.11.28, 12 workers, and
  every verdict equals the delivered one; every complete (passing) run reproduces the delivered distinct-state count
  exactly — b7 18,868,567; s3 10,073,339; s1 9,758,390; o1 1,907,680; c2 = c3 1,628,615; c4 = c5 991,277;
  w1 = w4 783,773; t2 202,145; w2 142,038; honest_transfer 40,576; b8 46,521. ("States generated", trace lengths of
  violations and, by one or two levels, reported depth vary with the worker count: TLC's parallel BFS.)
- **Every rule has a failing sibling**: a `_design` configuration (the rule off) or a mutant (the rule broken inside
  a default configuration), listed in "Rules, switches and configurations".
- **Mutants** (`AuthorityMutants.tla`), each run on a default base. Wave 5 ran them on rev 4.2 bases; N2-tla3 re-ran
  every mutant whose base a rev 4.3 rule changes (crashes, world crash) on the rev 4.3 base (column "rev 4.3");
  on crash-free bases rev 4.3 changes nothing (state-for-state).

| Mutant | Broken rule | Base | Must violate | Result (rev 4.2) | rev 4.3 |
|---|---|---|---|---|---|
| m1 | third parties accept +1 without a link | b8 | `NoCaptureOfUnheldEntity` | violated | unchanged (crash-free base) |
| m2 | checkpoints carry no Offer copies (C3) | w1 + relay | `NoLostEntity` | violated | violated, 8 states |
| m3 | the store skips C6 for the Byzantine writer | w2 | `NoByzantineWin` | violated | violated, 4 states |
| m4 | a target admits an Offer from a non-holder in its view | b8 | (expect pass) | see Results: backed up by the Offer's proof | unchanged (crash-free base) |
| m4b | m4 with the Offer-carried proof off | b8, FixDeadLease off | `NoDuplicateUnlessEquivocation` | violated | unchanged (crash-free base) |
| m5 | highest epoch wins (sweep, cold start) | w2 | `NoByzantineWin` | violated | violated, 7 states |
| m6 | the source keeps e ACTIVE after signing the Commit | honest_transfer | `NoDuplicateAuthority` | violated | unchanged (crash-free base) |
| m7 | the sweep decides without every live report | c2 + relay | `NoDuplicateAuthority` | violated | violated, 9 states |
| m8 | a bare Offer refutes a Holder answer | b9 | `NoBlockedCertificate` | violated | unchanged (crash-free base) |
| m9 | Cancelled instead of the Commit for a committed attempt | r1 | `NoLostEntity` | violated | unchanged (crash-free base) |
| m10 | the relay hands the source a Have the target never stated | r1 | `NoLostEntity` | violated | unchanged (crash-free base) |
| m11 | a grant after a fence keeps `continuity_epoch` | x1 (MaxAttempt 1) | `NoDuplicateUnlessEquivocation` | violated | violated, 13 states |
| m12 | two Offers for one (e, k, lease) count as a proof | t2 | `NoFalseProof` | violated | unchanged (crash-free base) |
| m13 | an ARRIVING entity may be offered on | r1 | `NoDuplicateAuthority` | violated | unchanged (crash-free base) |
| m14 | a link serves any later lease of its target (no continuity) | x2 without fetch | `NoCaptureOfUnheldEntity` | violated | violated, 7 states |
| m15 | rev 4.3: a decision closes once every result is applied | k3 | `NoLostEntity` | — | violated, 16 states |
| m16 | rev 4.3: an ARRIVING record settles a decision | k5 (<= 26 states) | `NoLostEntity` | — | violated, 25 states |
| m17, m17b | rev 4.3: the decided epoch ignored (any batch holding e settles) | k3; k5 (<= 26 states) | (expect pass: survives) | — | pass, 1,252,259 and 5,425,996 distinct (Findings) |
| m18 | rev 4.3: re-binding across a fence | c2 + observer invariants | `ObserversAcceptOnlyLegitimate` | — | violated, 4 states |

- **Coverage** (`-coverage`): see Results ("Coverage") — every action a configuration enables fires.
- **Regression of the rev 4.3 merge** (N2-tla3): crash-free configurations reproduce their wave-5 counts exactly (t2
  232,939; b8 102,503; honest_transfer 1,913,832); with `ForgetIncoming` and `CarriedByEpoch` off the merged model
  reproduces the chief-architect's scratch runs exactly (zA 5,072,877 states / 1,190,162 distinct / depth 37; zW1
  12,604,408 / 3,031,158 / 38; zR1 = q2 51,342,237 / 6,794,604 / 43; zR2 = q3 878,588 distinct); the history
  configurations reproduce h1 (6 states), k1 (16), k4 (24), zW0 (17). Every one of the 78 configurations loads and
  evaluates its initial state (a loop over `models/*.cfg` with TLC `-simulate num=1 -depth 3`).
- The `Lineage` probe of the delivered model (`LineageIsInboundOnly` fails under `Lineage = TRUE`) is kept.

## Not covered (needs chaos tests, a bigger model or a liveness check)

Liveness under fairness (the relay's progress, the 8 s window versus the relay, results re-sent until acknowledged,
a loser that never acknowledges, the re-decision cap — N1-4/N1-5, ruled in rev 4.3, not checked); a cm restart (one
that loses in-flight sweeps, or one that re-sweeps the unclosed fenced leases from its log); colluding Byzantine
nodes and RES-18 geometry; **tombstones, despawn and the deferred tombstone** (the sweep rule for a tombstone is not
specified at model level: NEEDS in the N2-tla3 report); several entities (the per-entity `unsettled` table); the rev
4.3 contest order inside a kind class (the model lets any candidate of the best class win: a superset); a world
crash with open decisions among three Cells or with results in flight (`WorldCrash` waits for an idle sweep); the C4
scope reading in Byzantine configurations other than the guided sc probes; four Cells (`Lineage = FALSE`) — the
3-Cell runs already need the reductions above; complete runs of q1, s1, c6, x1 at 15 states and k5/k6 without the
length bound (memory and disk); per-receiver delay of `CellFenced` (the model applies it everywhere at once; a Cell
that accepts a dead link before processing it is covered only because it reports after it); Byzantine nacks,
Byzantine `Cancelled`; a Byzantine node that is resumed.
