# H6-tla — TLA+ model of handoff / RTJ / Resolve (network-architect, wave 4b)

Status: **DONE** (2026-12-01 ~05:50). Final report.

## Result
- `spec/tla/Authority.tla` models entity authority for one entity, as the ADR-0003 §D7 and contracts C5 proof
  obligation. It covers the transfer machine on lossy per-link FIFO links, the third-party "+1" rule with pair and
  decision links, the gap rule and cm chain walk, RTJ and Offer copies, checkpoints with the store's fence and C6
  check, worker crashes, fence, the C4/A4 sweep and Resolve, and a whole-world crash with cold start. It also covers
  partial observers and one Byzantine lease holder (signs anything, replays, lies in answers, walks and reports,
  writes any C6-valid batch).
- I reviewed the model against contracts §3.4/§3.5, ADR-0003 §D7, ADR-0002 §D9 and ADR-0008 §D4 (and the code
  where the text is silent). The previous attempt's verdicts all matched their EXPECT lines, but 4 of its 9
  counterexamples (b1, b3, b4, w3) failed for the wrong reason: an over-strict invariant flagged an early
  announcement that the design permits. Fixing the invariants (not the protocol) made every counterexample show the
  finding it claims.
- **Nine design findings, H6-1…H6-9** (H6-9 is new). Each has a failing config. Eight have a proposed amendment,
  modelled as a switch and checked by a passing config. **None of the amendments is in the ADRs or contracts.**
- Sanity: six mutants each break one rule inside a passing config, and all six fail on their target invariant. A
  probe shows the `Lineage` switch is live. TLC coverage shows every enabled action fires.

## Findings (full traces and amendments: spec/tla/README.md "Findings")
| Id | Finding | Failing config(s) | Proposed amendment (passing configs) | In ADR/contracts? | In code? |
|---|---|---|---|---|---|
| H6-1 | Accept/Have/Refused/Query name only (e, k). A stale Refused (the answer to a Query) sends the source back to ACTIVE after the target accepted the retry: a permanent duplicate between honest Cells, with no Byzantine node and no crash | t1 `NoDuplicateAuthority` | attempt nonce in the signed Offer digest, echoed by every answer (t2) | no | yes: `cell.rs on_query/on_refused` match (cell, k); `offer_retry_after` 8 ticks < `offer_query_after` 15 ticks |
| H6-2 | The +1 link is the bare signed Offer. A Byzantine target refuses the source but presents the Offer: gateways follow it (A3 bound broken), and it hands e to an honest Cell, a duplicate without equivocation | b1 `NoCaptureOfUnheldEntity`; b2 `NoDuplicateUnlessEquivocation` | target announces only with the source's signed Commit, sent after Accept (b7, b8) | no | yes: `authority.rs` accepts the Offer link |
| H6-3 | A decision link is checked only as "d moves e to holder": one decision lets the holder announce +1 again and again | b3 `NoEpochInflation` | link = the decision-carrying signed Offer; the decision binds (src, src lease, k, tgt) (b7) | no ("teleport epoch" is mentioned, but the check is unspecified) | yes: `verify_decision(d, entity, holder)` |
| H6-4 | The cm walk certifies a bare `Holder{epoch}`: epoch inflation through the gap path | b4 `NoEpochInflation` | Holder/Offering answers carry their inbound proof (b7, b8) | no | yes: `vn-cell-manager bus.rs walk` |
| H6-5 | A proven but stale Holder answer is certified; every refetch from that anchor repeats it (breaks "observer converges once the cm answers") | b5 `NoStaleCertificate` | fetch names the claimant; the cm withholds certificates the claimant's proof refutes (b7, b8) | no | yes: `AuthorityFetch{e, anchor}` has no claimant |
| H6-6 | Frames are routed by CellId: a RECOVERING replacement answers its predecessor's Query "Refused"; the source goes ACTIVE while the sweep restores the target | c1 `NoDuplicateAuthority` (honest Cells) | frames name the receiver's lease epoch (c2, c3, c4, c5) | no | yes: `Endpoint::Cell(src.cell)`; the header carries only the sender's lease |
| H6-7 | A target's record at k+1 resting on the source's bare Offer beats the source's own newer record (cold start and live sweep) | w3, s2 `NoByzantineWin` | an uncommitted Offer is no evidence against the source's record/ACTIVE at k (w2) | no (ADR-0008 text leaves it to an A4 sweep with no rule) | yes: `recovery.rs supersedes` |
| H6-8 | Equivocation: a Byzantine holder signs two Offers for the same (e, k); both honest targets hold e. C5 "no duplicate" with a Byzantine holder cannot hold as written | b6 `NoDuplicateAuthority` (every amendment on) | none modelled. Restate C5 as NoDuplicateUnlessEquivocation (checked everywhere) and add detection: two signed Offers for one (e, k, lease) prove it, so fence and sweep | no | n/a |
| H6-9 | Live C4 reports are not validated like C6 batches. A Byzantine reporter that never held e reports a self-signed Offer copy to the fenced Cell, borrowing an honest Offer as "lineage". It beats the live source's OFFERING report, and the replacement is restored from the Byzantine state | s4 `NoByzantineWin` (H6-1…H6-7 amended, 3 Cells) | `FixSweepEvidence`: live copies carry an inbound proof; Offer-based claims need a Commit or the source's own evidence of that exact Offer; invalid live claimants still drop (s1, s3) | no | not checked |
| — | Not findings: `FixSweepCAS` hardening is unnecessary (s3 passes without it); the ADR-text pair-evidence reading is safe in honest crash and world-crash models (c3, c5, w4) | — | — | — | — |

## Changed (owned paths only; no code, ADR or contracts edited)
- `spec/tla/Authority.tla` (1049 → about 1170 lines):
  - invariant fixes: `PendingTo`, `LegitOrPending`, the `cancelled` ghost, `NoCaptureOfUnheldEntity`, and
    `PendingToByz` visibility and equivalence rules; a sweep "Keep" now establishes legit;
  - the `FixSweepEvidence` amendment: `ValidCand`, proof-carrying Byzantine copies, losers computed over all
    candidates;
  - `TraceAlias` and header notes.
- `spec/tla/AuthorityMutants.tla` (new): mutants M1-M6 and the `LineageIsInboundOnly` probe.
- `spec/tla/models/*.cfg`: 31 configs. The 17 original ones are updated; 14 are new: c3, c4, c5, s1-s4, w4,
  m1-m6. All carry `ALIAS TraceAlias` and `FixSweepEvidence`.
- `spec/tla/run.sh`: rewritten. It finds the jar at `~/tools/tla2tools.jar`, reads a `\* MODULE:` header, reports
  runtime and trace length, has a `table` mode, and is shellcheck-clean.
- `spec/tla/README.md` (new): scope, abstractions, properties, switches, how to run, results, findings and sanity
  checks.

## Verified (all in vn-build: OpenJDK 21.0.13.1, TLC 2026.11.28, 32 logical CPUs shared)
- `tla2sany.SANY` on Authority.tla and AuthorityMutants.tla: no errors. `shellcheck run.sh`: clean.
- `spec/tla/run.sh table 8` over the 29 configs present at 05:16-05:39: **exit 0**, so all 29 verdicts equal their
  EXPECT lines.
  - 14 pass: b7, b8, c2, c3, honest_transfer, o1, s1, s3, t2, w1, w2, w4, plus c4 and c5, run separately after the
    table with `run.sh` at MaxEpoch 2 (a MaxEpoch 3 attempt was stopped at 5M distinct states).
  - 11 design counterexamples: b1-b6, c1, s2, s4, t1, w3.
  - 6 mutants fail as required: m1-m6.
- Largest passing runs:

  | Config | States | Distinct | Depth | Time |
  |---|---|---|---|---|
  | b7 | 315,356,006 | 18,868,567 | 36 | 628 s |
  | s3 | 115,255,160 | 10,073,339 | 35 | 314 s |
  | s1 | 110,804,007 | 9,758,390 | 35 | 267 s |
  | o1 | 15,151,187 | 1,907,680 | 33 | 26 s |
  | c2/c3 | 10,326,554 | 1,628,615 | 35 | 22 s |

  Every other config finishes in ≤ 10 s. Full table: spec/tla/README.md "Results".
- I checked every counterexample's action sequence in the final logs against its documented scenario. They match.
- Coverage (`-coverage`) on honest_transfer, t2, w1, w2, c2 and b8: every enabled action was taken.
- Lineage probe: fails under TRUE, holds under FALSE (c4 bounds). The equal state counts for TRUE and FALSE follow
  from the ghost history.

## Deviations
- The invariants differ from the first attempt's. They are weaker only where a trace showed the design permits the
  behaviour; the mutants prove they still catch the broken rules. Each change is commented in the spec.
- b7 is not small: 18.9M distinct states, about 10.5 min on 8 workers. Every other config takes ≤ 5 min.
- run.sh's default TLC dir is `~/.cache/vinetwork/target/tlc`; I used `VN_TLC_DIR` under `.../target/H6-tla/`.

## Not covered
- Crash during a sweep, cm restart, colluding Byzantine holders and RES-18 geometry, tombstones, multiple entities.
- Liveness under fairness, and the 1 s escalation of a silent live target.
- Abstractions the amendments rely on: H6-2/H6-4/H6-7 assume the cm can obtain a signed Commit; H6-5 assumes the
  claimant's stream reaches the fetching gateway.

## User-facing notes for README.md (orchestrator)
- M3 gate "TLA+ of handoff/RTJ": a model exists and runs (`spec/tla/run.sh all`). It **fails on the design as
  written** (H6-1…H6-9). The design passes the model only with the proposed amendments, which still need an ADR
  ruling and code. Status: partial.

## NEEDS
- NEEDS: chief-architect — rule on amendments H6-1…H6-9 and record them in an ADR-0003 revision plus contracts
  A3/A4/C5/C6 and ADR-0002 §D9/ADR-0008 §D4:
  - H6-1: attempt nonce;
  - H6-2: Commit as the +1 link;
  - H6-3: decision binding;
  - H6-4: Holder proofs;
  - H6-5: claimant in AuthorityFetch;
  - H6-6: receiver-lease-addressed frames;
  - H6-7: no bare-Offer evidence against the source's record;
  - H6-8: restate C5 and add equivocation detection with fencing;
  - H6-9: validate live sweep evidence.
  Each has a model switch to flip once decided.
- NEEDS: server-engineer — after the ruling, implement the amendments in `vn-cell-worker`, `vn-repl` (authority,
  recovery) and `vn-cell-manager` (walk, sweep), with regression tests that replay the t1, b1/b2, b3, b4, b5, c1,
  w3/s2, b6 and s4 traces.
- NEEDS: qa-engineer — chaos for what the model omits: crash during a sweep, cm restart with re-grant, 3+ Cells with
  a Byzantine reporter at scale, and the H6-1 timing race (B→A link congested past `offer_retry_after`).
- NEEDS: security-engineer — add the H6-2/H6-3/H6-4/H6-9 attack paths and H6-8 equivocation to threat-model rows
  T-31/T-44.
- NEEDS: orchestrator — log H6-1…H6-9 in `instruction/04-open-questions.md` (outside my owned paths).
