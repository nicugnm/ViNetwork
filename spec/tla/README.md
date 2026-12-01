<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# TLA+ model of entity authority: transfer, RTJ, sweep, Resolve

`Authority.tla` is the proof obligation of ADR-0003 §D7 ("TLA+ of transfer, sweep, Resolve, the +1 checks, the gap
rule and the cm fetch ... before M3") and contracts §3.5 C5. It models the entity-authority protocol of contracts
§3.4 (A1-A5) and §3.5 (C1-C6), ADR-0003 §D3/§D7, the ADR-0002 §D9 receiver table and ADR-0008 §D4, and checks it
with TLC on small configurations. `AuthorityMutants.tla` holds deliberately broken variants (sanity checks).

Status (2026-12-01): every configuration below was run with TLC 2026.11.28 on OpenJDK 21; the table holds the real
results. The model found **nine design findings (H6-1 … H6-9)**. Each has a configuration that fails:
- H6-1…H6-7: the `_design` configs, where that finding's rule is as written. Some isolate it by switching the other
  amendments on: b3 and b4 have the other H6-1…H6-7 amendments on, and b5 has H6-1…H6-4 and H6-7 on. None of them
  runs a sweep, so H6-9 does not apply.
- H6-8: b6, with every amendment on.
- H6-9: s4, with H6-1…H6-7 amended. Every finding except H6-8 (equivocation) also has a proposed amendment that a passing configuration
checks.
**None of the amendments is in the ADRs or the contracts yet**; they are proposals for the network-architect /
chief-architect to accept or reject.

## What is modelled

One entity `e`. Every variable is "for e".

| Part | In the model | Design source |
|---|---|---|
| Cells | 2-3 Cells, each with a lease epoch; states ABSENT/ACTIVE/OFFERING (`st`), RECOVERING (`phase`), epoch, inbound link, lineage, outgoing Offer, forwarding entry, RTJ (outgoing copies, incoming entries) | ADR-0003 §D7 machine, C3 |
| Transfer | Offer{e, k, signed}, Accept/Have(k+1), Refused(k), Query(k) on per-link FIFO links that may drop any frame (B3); frames to a dead worker are lost | ADR-0003 §D7, ADR-0002 §D9 |
| Third parties | gateways (`Obs`) and Cells' own views: the +1 rule (epoch = last + 1, previous = last holder, link = the previous holder's signed Offer naming the sender, or a cm decision), Resolve acceptance (winner = sender, lease, epoch > last, id unseen), the gap rule | contracts A3, ADR-0002 §D9 |
| Partial observers | AuthorityChanged may be lost or reordered; any observer may go stale (">2 s without an update"); a gap triggers `AuthorityFetch` | A3 gap rule |
| cm fetch | the cm walks `Holder` / `Moved` / `Offering` answers from the observer's anchor (≤ `MaxHops`), checks signatures, signs an `AuthorityRecord`, which is accepted only as the answer to the observer's own fetch with the holder's lease current | ADR-0003 §D7 forwarding chain; code `vn_cell_manager::bus::walk` |
| Decisions | teleports / PlaceDecisions: the cm signs a decision id; the Offer carries it | A3 (ii), ADR-0003 §D3 |
| Checkpoints, store | one committed batch per Cell (record and Offer copies); only the current lease holder writes (fence floor); copies released once the target's committed batch acknowledges e; C6 write-time validation for the Byzantine writer | C1-C3, C6, ADR-0008 §D4 |
| Crashes | a worker dies (or self-fences); frames to it are lost; the cm fences every dead Cell, re-grants it at lease + 1 (RECOVERING) and runs the C4/A4 sweep: live reports + committed batches → `supersedes` / `decide` (as in `vn_repl::recovery`) → one winner, `Resolve{max verified + 2}`, drop results to losers | C4, A4, ADR-0003 §D7 recovery |
| Whole-world crash | every process dies; only committed batches and the lease table survive; cold start = a sweep over all batches | C5, C6, ADR-0008 §D4 |
| Byzantine holder | one node holds Cell `Byz` under the current lease `ByzLease`: signs anything with its own key, replays every signature it has seen, sends any AuthorityChanged an honest receiver would accept, signs Offers at any epoch to anyone (equivocation), lies to sources (Accept/Refused), lies in walk answers and sweep reports, and writes any batch C6 accepts. It may crash; its replacement (lease + 1) is honest | A3 bound, C5, RES-18, threat model T-31, T-44 |

## What is abstracted away

- **Geometry.** Bounds, dilation, hysteresis and reachability always pass (the attacker's best case). RES-18's
  geometric bound for colluding holders is not checked. There is only one Byzantine node, so there is no collusion.
- **Time.** No clocks. Timeouts are nondeterministic: Query may be sent any time while OFFERING, and any observer may
  go stale at any time. C = 5 s, the 12 s RTJ retention and the 60 s forwarding entries are not timed: a copy is
  released when the target's batch acknowledges e. Lease expiry and self-fencing are folded into `Crash`. The 1 s
  escalation of a live but silent target to the cm is not modelled (Query stands in for it).
- **Not modelled:** ownership and ownership_epoch, owner updates and buffering, ghosts, DamageIntent, Spawn and id
  blocks, tombstones and despawn, RESYNC keyframes (same rule as AuthorityChanged), Spaces and placement, multiple
  entities, cm restart (re-grant at lease + 1 without rehydration), crashes **during** a sweep (`Crash` requires no
  sweep in progress), concurrent sweeps.
- **Signatures** are perfect. The ghost sets `offers`, `commits`, `resolves` and `decs` mean "a valid signature
  exists". Two amendments lean on that knowledge, and their passing results assume it can be obtained:
  `Committed(o)` assumes the cm can obtain the source's Commit when one was signed (from the source's forwarding
  entry or batch); `FixClaim` assumes the cm can name any honest live holder as the claimant (the holder's stream
  reaches the gateway that cares about e).
- **Liveness is not checked.** `NoStaleCertificate` is a safety proxy for one liveness claim, and `NoLostEntity` is
  checked only in quiescent states.
- **Bounds.** `MaxEpoch`, `MaxLease`, `MaxChan`, `MaxAnn`, `MaxAttempt`, `MaxIds`, `MaxHops`, `MaxCrash` and
  `MaxWorld` per configuration, plus the `StateBound` constraint (≤ `MaxAnn` announcements and ≤ 1 record in
  flight per receiver). A pass means "no counterexample within these bounds", not a proof for all sizes.

## Properties

| Invariant | Meaning | Source |
|---|---|---|
| `NoDuplicateAuthority` | at most one honest live Cell is ACTIVE for e (OFFERING does not count: it neither simulates nor publishes) | A1, C5 |
| `NoDuplicateUnlessEquivocation` | the same, unless the Byzantine node provably signed two accepted Offers for the same (e, k, lease) | C5 scoped to what pair links can promise (H6-8) |
| `NoLostEntity` | in a quiescent state (no sweep, no pending result, all Cells up and normal, no frame in flight) some Cell holds e, unless the Byzantine node legitimately held it (it may delete it) | C5 |
| `ObserversAcceptOnlyLegitimate` | every verified record of an honest observer names an (epoch, Cell, lease) established by an honest acceptance, a source's received Accept, a sweep decision or a Resolve, or one an honest source is still offering to | task brief; A3 |
| `NoEpochInflation` | no observer's epoch exceeds every legitimately reached or offered epoch | A3 "no sender can inflate a receiver's epoch" |
| `NoCaptureOfUnheldEntity` | an honest observer follows the Byzantine node only if it legitimately held e or an honest Offer to it is still outstanding | A3 bound, RES-18 (verbatim claim) |
| `NoStaleCertificate` | the cm never certifies the Byzantine node at an epoch it has already given away while it holds e at no later one | A3 liveness claim, as a safety proxy |
| `NoByzantineWin` | Byzantine evidence (its live report or its batch) decides a sweep or cold start only if it legitimately held e or rests on an honest Offer to it that its source has not visibly taken back | A4, C6, RES-18, T-44 |

**Early announcements are not violations.** An observer may follow a target while the source's Offer to it is
still outstanding, because B announces in delta(n+1) while its Accept is still travelling (ADR-0003 §D7). The
violation starts when the source takes e back (`PendingTo`). An earlier revision of this model flagged the early
case, so four `_design` configs failed for the wrong reason. Their traces now show the findings they describe.

## Switches

`Lineage` and `LeaseAddressed` choose between readings where the design text leaves a choice. Each `Fix*` is a
proposed amendment: FALSE is the design as written, TRUE the amendment. **No amendment below is in the ADRs or
contracts.**

| Switch | FALSE (as written) | TRUE (proposed amendment) | Finding |
|---|---|---|---|
| `FixAttempt` | Accept/Have/Refused/Query name only (e, k) (ADR-0003 §D7; code `on_query`, `on_refused`) | every Offer carries an attempt nonce in its signed digest; answers name the exact attempt | H6-1 |
| `FixCommit` | the +1 link is the source's signed Offer | the target announces only with the source's signed **Commit** (sent by the source after it receives Accept); the third-party link is the Commit | H6-2 |
| `FixDecision` | a decision link is checked for (entity, sender) (A3 (ii); code `verify_decision(d, entity, holder)`) | the link is the source's signed Offer carrying the decision id, and the decision binds (source, source lease, k, target) | H6-3 |
| `FixHolderProof` | the cm walk certifies a bare `Holder{e, epoch}` answer (code `walk`) | a `Holder` / `Offering` answer must carry the inbound proof of its epoch (Offer + Commit, decision-bound Offer, or Resolve) | H6-4 |
| `FixClaim` | `AuthorityFetch{e, anchor}` carries no claimant | the fetch names the claimant; the cm refuses a certificate when the claimant shows the certified holder's own signed Offer at ≥ that epoch | H6-5 |
| `LeaseAddressed` | Cell-to-Cell frames are routed by CellId; a re-granted Cell receives its predecessor's frames | frames name the receiver's lease epoch; a replacement drops frames for the old lease | H6-6 (TRUE = amendment) |
| `FixEvidence` | in the sweep and at cold start, a target's claim at k + 1 resting on the source's Offer at k beats the source's record (code `supersedes`; the ADR-0008 text leaves it to an A4 sweep with no winner rule) | a bare (uncommitted) Offer is no pair evidence against the source's own record or ACTIVE state at k | H6-7 |
| `FixSweepEvidence` | live C4 reports count if their signatures verify ("signed Offer digests", A4) | a claim resting on an Offer counts only with the source's Commit or the source's own evidence showing that exact Offer outstanding; a live Offer copy needs its source's inbound proof (as C6 asks of batches) | H6-9 |
| `FixSweepCAS` | sweep results apply in any order | hardening: a winner activates only after every loser dropped e, and only if it is still as it reported. **No configuration needs it** (s3 passes without it) | none |
| `Lineage` | — | TRUE: pair evidence uses the whole lineage (code); FALSE: only the inbound link (ADR-0008 §D4 text). Both pass in the honest crash and world-crash models (c2/c3, w1/w4, c4/c5) | reading |

## How to run

```sh
# inside the vn-build distro (Java 11+; tla2tools.jar at ~/tools/tla2tools.jar or $TLA2TOOLS)
spec/tla/run.sh models/t1_attempt_design.cfg     # one model; prints the verdict and the log path
spec/tla/run.sh all 8                            # every model, compared with its "\* EXPECT:" line
spec/tla/run.sh table 8                          # the same, as the Markdown table below
```

Logs and TLC state go to `$VN_TLC_DIR` (default `~/.cache/vinetwork/target/tlc`), never into the repository.
`VN_TLC_TIMEOUT` (default 3600 s) and `VN_TLC_HEAP` (default 6g) bound each run. Each `.cfg` starts with
`\* EXPECT: pass | <InvariantName>`; mutant configs add `\* MODULE: AuthorityMutants`. Counterexamples print
through `ALIAS TraceAlias`. Offers print as `src>tgt@k/Llease #attempt`, Cells as `state@epoch Llease`, views as
`epoch/holder/Llease` (`?` = unknown).

## Results

Final run: `run.sh table 8` on 2026-12-01 05:16-05:39, vn-build (Ubuntu 24.04 under WSL2, 32 logical CPUs, shared
with other jobs), OpenJDK 21.0.13.1, TLC 2026.11.28, 8 workers, `-Xmx6g`. Exit 0: every verdict equals its EXPECT
line. "Depth" is TLC's BFS depth: for a pass, the diameter of the explored graph; for a violation, how far the search
had got when it stopped. "Trace" is the counterexample's length in states. "States" counts states generated, not
distinct states. Times are wall-clock seconds and include JVM start.

| model | role | expect | result | states | distinct | depth | trace | time (s) |
|---|---|---|---|---|---|---|---|---|
| b1_offer_link_design | H6-2 design | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 549 | 260 | 7 | 5 | 1 |
| b2_offer_link_dup_design | H6-2 design | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 1,514 | 504 | 9 | 6 | 1 |
| b3_decision_design | H6-3 design | NoEpochInflation | NoEpochInflation (ok) | 360 | 210 | 6 | 5 | 1 |
| b4_holder_design | H6-4 design | NoEpochInflation | NoEpochInflation (ok) | 2,328 | 904 | 8 | 8 | 1 |
| b5_stale_certificate | H6-5 design | NoStaleCertificate | NoStaleCertificate (ok) | 8,568 | 2,351 | 10 | 9 | 2 |
| b6_equivocation | H6-8, all amendments | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 82 | 68 | 6 | 4 | 1 |
| b7_byzantine_fixed | all amendments; 2 Cells + gateway, teleports, fetch | pass | pass (ok) | 315,356,006 | 18,868,567 | 36 | - | 628 |
| b8_byzantine_fixed_3cells | all amendments; 3 Cells, fetch | pass | pass (ok) | 469,623 | 46,521 | 22 | - | 3 |
| c1_crash_design | H6-6 design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 213,217 | 53,644 | 15 | 13 | 2 |
| c2_crash_lease_addressed | H6-6 amendment; honest crash + sweep | pass | pass (ok) | 10,326,554 | 1,628,615 | 35 | - | 22 |
| c3_crash_inbound_only | c2, ADR-text pair evidence | pass | pass (ok) | 10,326,554 | 1,628,615 | 35 | - | 22 |
| honest_transfer | honest, 3 Cells, observers, fetch | pass | pass (ok) | 295,833 | 40,576 | 29 | - | 2 |
| m1_no_link | mutant M1 (base b8) | NoCaptureOfUnheldEntity | NoCaptureOfUnheldEntity (ok) | 98 | 62 | 5 | 2 | 1 |
| m2_no_offer_copies | mutant M2 (base w1) | NoLostEntity | NoLostEntity (ok) | 1,811 | 685 | 9 | 7 | 1 |
| m3_no_c6 | mutant M3 (base w2) | NoByzantineWin | NoByzantineWin (ok) | 21,301 | 3,170 | 6 | 4 | 1 |
| m4_no_view_check | mutant M4 (base b8) | NoDuplicateUnlessEquivocation | NoDuplicateUnlessEquivocation (ok) | 180 | 138 | 6 | 2 | 0 |
| m5_highest_wins | mutant M5 (base w2) | NoByzantineWin | NoByzantineWin (ok) | 4,321 | 1,464 | 8 | 7 | 2 |
| m6_source_keeps | mutant M6 (base honest_transfer) | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 463 | 229 | 7 | 4 | 1 |
| o1_honest_observers | honest, gateway, teleports, fetch | pass | pass (ok) | 15,151,187 | 1,907,680 | 33 | - | 26 |
| s1_byz_sweep_fixed | all amendments; live sweep, Byzantine reporter | pass | pass (ok) | 110,804,007 | 9,758,390 | 35 | - | 267 |
| s2_byz_sweep_design | H6-7 design (live sweep) | NoByzantineWin | NoByzantineWin (ok) | 24,295 | 7,553 | 9 | 8 | 2 |
| s3_byz_sweep_nocas | s1 without FixSweepCAS | pass | pass (ok) | 115,255,160 | 10,073,339 | 35 | - | 314 |
| s4_byz_sweep_h69 | H6-9 (H6-1…H6-7 amended), 3 Cells | NoByzantineWin | NoByzantineWin (ok) | 26,699 | 8,332 | 9 | 7 | 2 |
| t1_attempt_design | H6-1 design | NoDuplicateAuthority | NoDuplicateAuthority (ok) | 1,881 | 592 | 13 | 9 | 1 |
| t2_attempt_fixed | H6-1 amendment; 3 Cells | pass | pass (ok) | 1,622,959 | 202,145 | 32 | - | 5 |
| w1_world_crash | honest, whole-world crash | pass | pass (ok) | 4,978,309 | 783,773 | 33 | - | 10 |
| w2_byzantine_batches | all amendments; world crash, Byzantine writer | pass | pass (ok) | 958,519 | 142,038 | 24 | - | 4 |
| w3_byzantine_batches_design | H6-7 design (cold start) | NoByzantineWin | NoByzantineWin (ok) | 1,784 | 529 | 9 | 7 | 1 |
| w4_world_crash_inbound_only | w1, ADR-text pair evidence | pass | pass (ok) | 4,978,309 | 783,773 | 33 | - | 10 |
| c4_crash_3cells | honest, 3 Cells, crash + sweep, MaxEpoch 2 | pass | pass (ok)* | 6,940,195 | 991,277 | 26 | - | 17 |
| c5_crash_3cells_inbound_only | c4, ADR-text pair evidence | pass | pass (ok)* | 6,940,195 | 991,277 | 26 | - | 17 |

\* c4/c5 were added after the table run and run separately with `run.sh models/<cfg> 8`. A first attempt at
MaxEpoch 3 was stopped at 5M distinct states with its queue still growing; the reported runs use MaxEpoch 2.

Each reading pair has identical counts: c2/c3, w1/w4, c4/c5, and t2 at MaxEpoch 3 / MaxAttempt 2 (4,723,601 distinct
both ways). The switch is live: the probe `LineageIsInboundOnly` (in `AuthorityMutants.tla`) fails under
`Lineage = TRUE` and holds under FALSE. The ghost set `offers`, with `rin`/`fwd`, already records every path, so
lineage adds no distinct states. In these models the two readings never lead the sweep to different reachable
outcomes.

Coverage (`-coverage`, run separately on honest_transfer, t2, w1, w2, c2 and b8): every action that a configuration
enables was taken at least once. For example, c2 takes Crash, Fence, Report, SweepDecide, ApplySweep and DrainDead
(lease-addressed drops), w2 takes ByzCheckpoint and WorldCrash, and b8 takes every Byzantine action, WalkStep and
RecvRec. Zero counts occur only for features a configuration switches off.

## Findings

Traces are TLC's shortest counterexamples, abridged (`run.sh models/<cfg>` prints them in full). "Code" says whether
the reference implementation (wave 3/4 tree, not edited here) has the same behaviour.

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

**Not findings.** `FixSweepCAS` is unnecessary in every modelled configuration: s3 is s1 without it. The ADR-0008
text reading of pair evidence (`Lineage = FALSE`) loses and duplicates nothing in the honest crash and world-crash
models (c3, w4, and c5 with three Cells). In these models it reaches the same states as the code reading.

## Sanity checks (a spec that cannot fail proves nothing)

- Every `_fixed` / `_addressed` configuration has a sibling that flips one switch and fails: t2/t1, c2/c1, w2/w3,
  b7-b8/b1-b5, s1/s2 and s4.
- `AuthorityMutants.tla` breaks one rule at a time inside a configuration that otherwise passes, and TLC must report
  the invariant the rule exists for. All six do (table rows m1-m6):

| Mutant | Broken rule | Base | Must violate |
|---|---|---|---|
| m1 | third parties accept +1 without a decision link | b8 | `NoCaptureOfUnheldEntity` |
| m2 | checkpoints carry no Offer copies (C3) | w1 | `NoLostEntity` |
| m3 | the store skips C6 validation | w2 | `NoByzantineWin` |
| m4 | a target admits an Offer from a non-holder | b8 | `NoDuplicateUnlessEquivocation` |
| m5 | "highest epoch wins" in sweep and cold start | w2 | `NoByzantineWin` |
| m6 | the source stays ACTIVE after Accept | honest_transfer | `NoDuplicateAuthority` |

## Not covered (needs chaos tests or a bigger model)

Crashes during a sweep (ADR-0003 chaos "X during a sweep"), cm restart and re-grant without rehydration, colluding
Byzantine holders and RES-18 geometry, tombstones and despawn, multiple entities, liveness under fairness, and the
1 s escalation of a silent live target. Also: amendments H6-2/H6-4/H6-7 rely on the cm being able to obtain a
source's Commit, and H6-5 on the claimant's stream reaching the gateway (see "abstracted away").
