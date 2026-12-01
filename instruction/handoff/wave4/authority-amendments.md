# Authority amendments — implementation brief (ADR-0003 revision 4.2)

From: chief-architect, 2026-12-01. To: server-engineer (A1-authority). Copy: network-architect (§6), qa-engineer
(§7), security-engineer (§8).

Normative text: `instruction/adr/0003-cluster-topology-and-replication.md` §D3, §D7 and "Revision 4.2";
`instruction/spec/contracts.md` §3.4 A3/A4, §3.5 C3-C6 (revision 4.2); `instruction/adr/0002-transport.md` §D9;
`instruction/adr/0008-framework-state-and-owner-data-access.md` §D4. Where this brief and those texts differ, they
win; tell chief-architect. Evidence: `spec/tla/README.md` (H6-1…H6-9) and the scratch runs in §6 (H6-10…H6-12).

**Revision 4.3 (2026-12-01)** adds §9: the ruling on the second model round (N1-1…N1-5) and on the arrival
promotion. Where §9 and §1-§8 differ, §9 wins (C6's dead-proof refusal, when a sweep closes, the relay and the
8 s window, sweep-result acknowledgements).

## 0. What changed, in one screen

| Id | Finding | Ruling | Core of the change |
|---|---|---|---|
| H6-1 | stale Refused re-activates the source | accept, changed | `attempt` (u32 counter per source lease) in the signed Offer digest; every answer names it; Refused is final; Refused honoured ≤8 s |
| H6-2 | bare Offer as "+1" link | accept, changed | source signs a **Commit** on Accept; target is **ARRIVING** (provisional) until it holds it; the link is the committed link |
| H6-3 | decision link bound to (entity, holder) only | accept, changed | decision record binds (entity, k, source lease, target cell); the link is the committed Offer carrying its id (M2 code) |
| H6-4 | cm certifies a bare `Holder{epoch}` | accept, changed | walk answers carry the proof of their epoch |
| H6-5 | stale proven Holder certified for ever | accept, changed | fetch carries the claim; refutation by Commit or Resolve; the walk follows the refuting link |
| H6-6 | frames routed by CellId | accept, changed | receiver (cell, lease_epoch) in every Cell-to-Cell frame; target lease in the Offer digest |
| H6-7 | bare Offer beats the source's record | accept | uncommitted Offer is no evidence against the source's own record or ACTIVE state |
| H6-8 | equivocation | accept, changed | C5 restated; proofs P1-P3 (never "two Offers"); the cm deny-lists the node, fences, sweeps |
| H6-9 | live reports not validated | accept, changed | reports verified like batches; uncommitted arrivals count only with one end fenced; compare-and-set actions |
| H6-10 | new: report goes stale (TOCTOU) | — | live pairs are not swept; the cm relays, the source decides |
| H6-11 | new: omitted report, then laundering | — | fencing kills the lease's signatures (`continuity_epoch`); sweep re-certifies by Resolve |
| H6-12 | new: Byzantine replacement | — | links serve only the lease they name; store accepts no batch before the sweep result |

Protocol impact: a **clean break**. No world is deployed, so nothing is migrated: the changed bus types go to
schema version 2 **without a version-1 reader** (a stated exception to B1's N−1 rule, valid until the first
release), the frame header grows to 57 bytes, the Offer digest domain becomes `vn-bus/offer-digest/v2\0`, the
checkpoint batch schema goes to 2 and dev stores are re-created with `vn world init`. The client protocol (VNP
`protocol_id`) does not change.

## 1. Vocabulary used below

- **attempt** — u32 counter per (source cell, lease_epoch), starts at 1, +1 for every Offer the Cell signs.
- **Commit** — Ed25519 signature by the source's certificate key over
  `SHA-256("vn-bus/offer-commit/v1\0" ‖ OfferHeader encoding)`; made once, when the source receives Accept or Have
  for its outstanding attempt.
- **committed link** — `(OfferHeader, signer NodeId, Commit signature)`. It replaces "the previous holder's signed
  Offer digest" everywhere a third party, the store or the cm checks a transfer.
- **proof** — what established an entity's epoch in its Cell: `Fresh`, `Offer{header, signer, sig}` where `sig` is
  the Offer signature until the Commit arrives and the Commit signature afterwards, or `Resolve`.
- **ARRIVING** — target state between accepting an Offer and holding its Commit. Provisional: see §3.2.
- **dead link** — a link whose source lease epoch is below that Cell's `continuity_epoch`.
- **same continuity** — lease epochs L ≤ L' of one Cell with `continuity_epoch ≤ L` (planned migration, intact
  resume). A link naming target (X, L) serves holder (X, L') only then.

## 2. Wire and type changes (single list)

### 2.1 `vn-repl` types (`core/vn-repl/src/authority.rs`, `checkpoint.rs`, `recovery.rs`)

| Type | Change |
|---|---|
| `OfferHeader` | `target: CellLeaseToken` (was `CellId`); new `attempt: u32` after `decision`. Encoding: entity u64 ‖ k u32 ‖ source (u32, u32) ‖ target (u32, u32) ‖ decision (tag u8 [, u64]) ‖ attempt u32. Digest domain `vn-bus/offer-digest/v2\0`. 33 or 41 bytes |
| `OFFER_COMMIT_DOMAIN` | new: `b"vn-bus/offer-commit/v1\0"`; `OfferHeader::commit_digest()`; `OfferSigner::sign` is reused |
| `CommittedLink` | new: `{header, signer, commit: Signature64}` (101 or 109 bytes); `fn verify(ctx)`: signer held `header.source` (lease history) and the Commit signature verifies |
| `InboundLink` → `Proof` | variants `Fresh`, `Offer{header, signer, sig: LinkSig}`, `Resolve(Resolve)`; `LinkSig = Offer(Signature64) \| Commit(Signature64)`. **`Decision(DecisionId)` is removed** (H6-3) |
| `Lineage` | `BoundedVec<LineageEntry, 16>`, `LineageEntry{link: CommittedLink, made: Tick}`; every element is committed; `made` is the tick at which its target received the Commit, carried along unsigned (advisory: a wrong value only costs bytes or a contest); an entry is dropped once it is 24 s old (new config `lineage_max_age`) |
| `AuthorityLink` | `Committed(CommittedLink)`, `Resolve(Resolve)`. `Offer(SignedOffer)` and `Decision(DecisionId)` are removed |
| `AuthorityFetch` | new `claim: Option<AuthorityClaim>`; `AuthorityClaim{holder: CellLeaseToken, epoch, link: AuthorityLink}` |
| `AuthorityContext` | `verify_decision(&self, d: DecisionId, h: &OfferHeader) -> bool` (binding check); new `continuity_epoch(&self, cell) -> Option<LeaseEpoch>`; new `verify_commit(&self, link: &CommittedLink) -> bool` |
| `BatchContext` | same three changes |
| `OfferCopy` | new `commit: Option<Signature64>` (set when the source signed it) |
| `LiveState` | `Active{epoch, proof, record, lineage}`; new `Arriving{offer: SignedOffer, record}`; `Offering{offer, record, proof, lineage}`; `AcceptedCopy(OfferCopy)`; `Passed{link: CommittedLink, lineage}` |
| `SweepAction` | every variant gains `was: ReportedState` (`{kind, epoch, attempt}` as the Cell reported it); `Drop` gains `cancel: bool`; new `Discard{entity, attempt}` for an ARRIVING entity |
| `ReplEventKind` | new `Equivocation` (`repl.equivocation`), `TransferConflict` (`repl.transfer_conflict`) |

### 2.2 Bus (`core/vn-bus/src/frame.rs`, `msg/authority.rs`, `msg/control.rs`, `authz.rs`)

Frame header, fixed 57 bytes (was 49):
`| len u32 | type u16 | ver u8 | flags u8 | tick u64 | cell u32 | lease_epoch u32 | to_cell u32 | to_lease_epoch u32 | traceparent 25 B | [rpc] | body |`.
`to_*` is the receiving Cell's token on Cell-addressed types and zero otherwise; a new rule column
`addressed: required | none` in `bus_message!` says which. The receiving bus drops a `required` frame unless the
node holds exactly (to_cell, to_lease_epoch) now: counter `bus.stale_addressed`, **no** security event. A
non-zero `to_*` on a `none` type, or zero on a `required` type, is a malformed frame.

| Type | id | Body (version 2, no version-1 reader) | addressed |
|---|---|---|---|
| Offer | 0x1001 | header v2, signature, …, new `proof: Proof` (the source's proof for k), lineage | required |
| Accept | 0x1002 | `{entity, epoch (k+1), attempt}` | required |
| Have | 0x1003 | `{entity, epoch (k+1), attempt}` | required |
| Refused | 0x1004 | `{entity, epoch (k), attempt, reason}` | required |
| Query | 0x1005 | `{entity, epoch (k), attempt}` | required |
| Defer | 0x1006 | `{entity, epoch (k), attempt, retry_after_ms}` | required |
| AuthorityChanged | 0x1007 | link per §2.1 | none |
| AuthorityFetch | 0x1009 | + `claim` | none |
| AuthorityAnswer | 0x100C | `Holder{epoch, proof}`, `Offering{epoch, offer: SignedOffer, proof}`, `Moved{link: CommittedLink}`, `Unknown`; `HolderVia` is folded into `Holder`; max 512 | none |
| CellFenced | 0x100D | unchanged body; receivers apply the dead-link rule from it | none |
| RtjReturn | 0x100E | `LiveState` per §2.1 | none |
| AuthorityEscalate | 0x100F | `{offer: SignedOffer, side: Source \| Target}` | none |
| SweepResult | 0x1010 | actions per §2.1; new answer `SweepAck{cell, nacks: [LiveReport]}` 0x1015 (cell-worker → cm, control, at-most-once) | none |
| ForwardedOwner, ArrivalCheckpointed, Ghost, GhostDrop | — | body field `to` removed (the header carries it) | required |
| **Commit** (new) | 0x1013 | `{entity, epoch (k), attempt, commit: Signature64}`, max 96, data plane, cell → cell, lease required, at-most-once | required |
| **Cancelled** (new) | 0x1014 | `{entity, epoch (k), attempt}`, max 32, same rules | required |
| CellLeaseGrant and partition-map lease entries | — | + `continuity_epoch: LeaseEpoch` | none |
| decision stream records | — | `{id, kind, entity, epoch (k), source: CellLeaseToken, target: CellId}` (M2) | none |

`bus_message!` gets a "breaking v2" form whose decoder refuses version 1 with `UnsupportedVersion`.

### 2.3 Store (`core/vn-repl/src/checkpoint.rs`, `server/vn-store/src/checkpoint/`)

- Batch schema 2: `entities[]{record, proof, lineage}`, `offer_copies[]{offer, record, proof, lineage, commit}`.
- `CheckpointLatest{cell, lease_epoch}` returns the last committed batch **of that lease** (the cm passes the
  fenced lease). The store keeps the fenced lease's last batch until the cm sends `SweepClosed{cell, lease_epoch}`.
- `CheckpointWrite` under lease L is refused with `StoreRefusal::Recovering` until the cm has sent
  `CheckpointOpen{cell, lease_epoch: L}`, which it sends with the sweep result for that Cell (H6-12). A first
  grant, a planned migration and an intact resume have no sweep: the cm opens the lease together with the grant.
  After a cold start every lease opens with its cold-start result. `CheckpointOpen` and `SweepClosed` are new
  control messages cm → store; take the next free ids in `msg/store.rs`.

### 2.4 Cost at D2 scale (50k players; ADR-0003 §D12 rates; [computed] from the sizes above)

- ≈1,040 transfers/s world-wide (675 handoffs + 365 Space changes): +12 bytes Offer header, one proof (≈110 B)
  in the Offer, one Commit frame (≈153 B): ≈0.3 MB/s in total. One more signature and one more verification per
  transfer (the Commit).
- Third parties: the link keeps its size class (101-109 B, was 93-101) and stays **one** verification per
  AuthorityChanged per subscriber, because the Commit signature covers the header.
- Every bus frame +8 bytes: ≈220k frames/s ≈ 1.8 MB/s against ≈6 Gbit/s (0.02%).
- Observers switch ≈2 ticks (≈67 ms) later per transfer (Accept → Commit → announce); inside the 250 ms
  extrapolation allowance. N2 measures: authority moves p99 < 3 ticks, announcement p99 < 5 ticks.
- A worker crash re-certifies every entity whose proof names the fenced lease: low thousands of Resolves
  [ASSUMED], one cm signature each.

## 3. Per amendment: behaviour, code sites, regression test

Test conventions: protocol tests replay the TLC trace step by step on `vn_cell_worker::testkit` (add link delay,
frame drop and a scripted Byzantine Cell to it if missing) in a new `server/vn-cell-worker/tests/authority_h6.rs`;
pure rule tests go to `core/vn-repl/tests/authority_a3.rs` and a new `core/vn-repl/tests/recovery_h6.rs`; cm tests
to `server/vn-cell-manager/tests/resolve.rs` and `cold_start.rs`. Every test asserts after **each** step that at
most one honest Cell is ACTIVE for the entity, and at the end that exactly one Cell holds it.

### 3.1 H6-1 — attempt ids

Behaviour
1. Source: `start_offer` takes `attempt = self.next_attempt` (per Cell, reset when the lease epoch changes) and
   puts it in the header before signing. A retry is a new attempt and a new signature.
2. Target: per source (cell, lease_epoch) keep `highest_attempt_seen`. An Offer whose attempt is not above it is
   answered `Refused` (reason `PairCheck`) and never accepted. Every received Offer and every `Query` for an
   unknown attempt raises it. So a refusal is final.
3. `on_accept`, `on_have`, `on_refused`, `on_defer`: act only if the entity is OFFERING **that attempt** to the
   sender; anything else is dropped silently and counted (`repl.stale_answer`). The present `A3.accept`
   PairViolation stays only for the right attempt with the wrong epoch.
4. `on_refused`/`on_defer` additionally require `now − offering.since ≤ offer_refuse_window` (new config,
   default 8 s = 240 ticks, must stay below `rtj_retention`); later answers are dropped and the source keeps
   querying and escalating.
5. `on_query`: answer `Have(k+1, n)` if the entity is held with that attempt as its proof or RTJ_in has it,
   else `Refused(k, n)`; a RECOVERING Cell answers nothing. Queries repeat every `offer_query_after` while
   OFFERING (today `queried: bool` sends one).
6. Timing ruling: `offer_retry_after` (8 ticks) and `offer_query_after` (15 ticks) keep their defaults; no
   ordering between them is required and config validation must not impose one.

Code sites: `core/vn-repl/src/authority.rs` (`OfferHeader`, digest); `core/vn-bus/src/msg/authority.rs`;
`server/vn-cell-worker/src/cell.rs` (`start_offer`, `on_offer`, `on_query`, `on_accept`, `on_refused`, the Offer
timeout loop in `step`), `msg.rs` (`Message::{Accept, Have, Refused, Query}`), `bus_binding.rs`, `config.rs`,
`rtj.rs` (`InEntry` keyed by attempt).

Regression test `h6_1_stale_refused_after_retry` (trace t1): link B→A delayed 16 ticks. A offers e to B (n=1);
B refuses; A queries at +15 ticks; `Refused(1)` arrives, A is ACTIVE; +8 ticks A offers n=2; B answers the Query
with `Refused(1)`; B accepts n=2; the second `Refused(1)` reaches A while it is OFFERING n=2 and **must be
ignored**; `Accept(2)` arrives; A commits; B is ACTIVE at k+1. Run it again with `offer_retry_after` = 20 ticks and
the second `Refused(1)` delayed 8 ticks more than the first (with retry > Query the race needs that extra delay;
either order must pass). Second test `h6_1_late_refused_ignored`: A is OFFERING n=1 and every answer is dropped;
a `Refused(1)` injected 9 s after the Offer is ignored, A stays OFFERING and has escalated. (Under §3.2 an honest
target that accepted keeps the arrival, and answers Have, for as long as the source can still be offering it, so
this window is defence in depth against a forgotten entry; it must never be the only protection.)

### 3.2 H6-2 — Commit, ARRIVING

Behaviour
1. Target accepts → entity state `Arriving` (new `EntityState` variant): it applies forwarded owner updates
   (`on_forwarded`), is written to checkpoints as a record whose proof has `LinkSig::Offer`, sends
   `Accept(k+1, n)` and repeats it every `accept_repeat` (new config, 8 ticks). It does **not** push an
   `AuthorityChanged`, publish the entity in its stream, publish ghosts for it, run `hook.on_entity_tick`, start
   an Offer, send `ArrivalCheckpointed`, or answer `AuthorityQuery` as `Holder` with a committed proof (it
   answers `Holder{k+1, proof with LinkSig::Offer}`).
2. Source on `Accept`/`Have` for its outstanding attempt: sign the Commit, remove the entity, store the Commit in
   the RTJ out-entry and the forwarding entry, send `Commit`. On a repeated Accept for an attempt it committed:
   re-send the Commit. On an Accept/Have for an attempt that is neither outstanding nor committed, while it holds
   the entity (any state): send `Cancelled`. Otherwise: no answer.
3. Target on `Commit` for its ARRIVING attempt: verify it, switch the proof to `LinkSig::Commit`, go ACTIVE, push
   `AuthorityChanged{k+1, link: Committed}`, extend the lineage, and from the next committed checkpoint send
   `ArrivalCheckpointed`.
4. Target on `Cancelled` for its ARRIVING attempt, or `SweepAction::Discard`: remove the entity, no tombstone.
   An ACTIVE entity (Commit held) ignores `Cancelled`.
5. Target ARRIVING for `offer_escalate_after` (1 s): `AuthorityEscalate{side: Target}`. The cm relays (§3.9).
6. Third parties (`AuthorityView::on_authority_changed`): the link must be `Committed` and verify; header
   (entity, source cell and lease, k) must equal the last verified record; `header.target` must equal the sender's
   token or an earlier lease of the same continuity (keyframes after a migration or a resume restate old links;
   apply the same allowance to a Resolve's winner lease); the link must not be dead. Wrong signature or mismatching header → `repl.pair_violation` (`A3.link`);
   dead link or previous-holder lease changed → gap. Then bounds and reachability as today.
7. One implementation: `server/vn-gateway/src/authority.rs` is a local shim of these rules. Replace it by
   `vn_repl::AuthorityView` (its own header asks for that); do not patch two copies.

Code sites: `cell.rs` (`on_offer`, `on_accept`, new `on_commit`, `on_cancelled`, `publish_stream`,
`publish_ghosts`, `checkpoint`, `step`), `rtj.rs` (`OutEntry.commit`, `Forward.link: CommittedLink`),
`core/vn-repl/src/authority.rs` (`on_authority_changed`, `check_offer`), `server/vn-gateway/src/authority.rs`.

Regression tests (traces b1, b2): `h6_2_refuser_cannot_announce`: Byzantine Z receives A's Offer, answers
Refused, then sends a gateway and Cell B `AuthorityChanged{k+1, Z, previous A}` with (a) the Offer signature in
the Commit slot, (b) a random signature: both are refused with `repl.pair_violation`, the views do not change.
`h6_2_refuser_cannot_hand_on`: Z then offers e at k+1 to B: B refuses (its view still names A); A is the only
holder. `h6_2_commit_lost`: the Commit frame is dropped; B's repeated Accept gets it again; exactly one
announcement. `h6_2_cancelled`: A's Offer is cancelled by a sweep Resolve while B is ARRIVING: B discards.

### 3.3 H6-3 — decision binding (code lands with M2 decisions; rules and types now)

Behaviour: `verify_decision(d, header)` is true only if the cm's decision record with that id binds exactly
`header.entity`, `header.epoch`, `header.source` and `header.target.cell`. A transfer under a decision is an
ordinary committed link with `header.decision = Some(id)`: receivers check it like a pair link, then the
binding, and skip reachability. There is no bare decision link any more (`AuthorityLink::Decision`,
`InboundLink::Decision` removed; C6 `link_proves` loses that arm). The holder requests the decision and supplies
k. `ClusterView::verify_decision` may keep returning `false` in M1.

Code sites: `core/vn-repl/src/authority.rs`, `checkpoint.rs` (`link_proves`), `server/vn-cell-worker/src/ctx.rs`,
`server/vn-store/src/checkpoint/validate.rs`, `fuzz/fuzz_targets/fz07_authority.rs`.

Regression test `h6_3_decision_is_single_use` (trace b3; `core/vn-repl/tests/authority_a3.rs` with a test
context that knows one decision d1 = (e, k, A, Z)): after the legitimate transfer, `AuthorityChanged{k+2, Z,
previous Z}` and `{k+1, Z, previous A}` replays carrying d1 are refused; a batch record at k+2 whose proof
carries d1 fails `validate_batch` with `BatchError::Link`.

### 3.4 H6-4 — proofs in the walk

Behaviour (`server/vn-cell-manager/src/bus.rs` `walk`, `corroborate`): a `Holder{k, proof}` or
`Offering{k, offer, proof}` answer counts only if `proof` proves epoch k for the answering token: `Fresh` (k = 0,
id block granted to that node), an Offer proof whose header names the answering Cell as target at k − 1, with
target lease equal to the answering lease or of the same continuity, **committed** and not dead, or a Resolve
whose winner is the answering token at epoch k. If the proof is an Offer proof without the Commit, the cm uses
the Commit from the `Moved` answer of the same digest it already holds, else asks `proof.header.source.cell`
once (`AuthorityQuery`) and expects `Moved` with it. The cm starts the walk at the winner of its own latest
Resolve for the entity when that epoch is above the anchor's, and never signs a record below it.

Regression test `h6_4_bare_holder_not_certified` (trace b4): Z legitimately at k+1 answers `Holder{k+2}` with no
proof, with its k+1 proof, and with a Resolve for another Cell: `walk` returns no record and logs
`repl.pair_violation`; with `Holder{k+1}` and its real proof the record is (k+1, Z).

### 3.5 H6-5 — claim in the fetch

Behaviour: `AuthorityView::gap(.., claim)` stores the whole claim (holder token, epoch, link) and
`maybe_fetch` sends it. In the walk, a `Holder{k}` answer of x is refuted by (a) a verified Commit whose source
is x's lease (or the same continuity) for this entity at an epoch ≥ k, found in the claim's link, the claimant's
`Holder` answer and lineage, or another answer; (b) a Resolve for the entity above k naming another winner. On
(a) the walk continues at that link's target with `need = link.epoch + 1`. A signed Offer without Commit refutes
nothing. If nothing certifiable remains the fetch fails as today (the receiver retries).

Regression test `h6_5_stale_holder_refuted` (trace b5): A hands e to Z (k+1), Z hands it back (A at k+2), A's
announcement to the gateway is dropped; Z answers `Holder{k+1}` with its valid proof. A fetch without claim gets
no record for Z once A's `Holder{k+2}` proof (a Commit signed by Z at k+1) is seen; a fetch whose claim is A's
announcement gets the record (k+2, A). Third case: three Cells A→Z→C, claim from C.

### 3.6 H6-6 and H6-12a — lease addressing, target lease in the digest

Behaviour: `Envelope` gains `to_lease: Option<LeaseEpoch>`; `Cell::send` fills it: for an Offer the target's
lease epoch from the map (also written into `header.target`); for Query, Commit, Cancelled, Forwarded the
Offer's `header.target`; for answers the token of the frame being answered. The bus (`link.rs`/`authz.rs`), the
in-process loopback in `bus_binding.rs` and `testkit` route all enforce "receiver holds exactly that token".
`on_offer` also checks `header.target == self.token()`. A source whose Offer names a superseded target lease
stays OFFERING and reports it in C4. Every verifier compares `header.target` with the holder's **token**, or
accepts an earlier lease of the same continuity.

Regression tests: `h6_6_replacement_drops_predecessor_query` (trace c1): B accepts A's Offer, the Accept is
dropped, B checkpoints, B's worker is killed, the replacement is granted; A's Query is dropped by the bus
(`bus.stale_addressed` = 1); A is still OFFERING; the sweep restores the replacement by Resolve and A applies
its Drop; never two ACTIVE. `h6_12_replacement_cannot_replay_link` (scratch trace x2): Z accepts from A
(committed), checkpoints, dies; the replacement at lease + 1 sends `AuthorityChanged{k+1, previous A}` with the
predecessor's committed link before its sweep result: gap, no view changes.

### 3.7 H6-7 — uncommitted Offer is no evidence against its source

Behaviour (`core/vn-repl/src/recovery.rs` `supersedes`): pair evidence from link l against candidate b of
l's source at an epoch ≤ l's counts only if l is committed, or b is that source's Offer copy or OFFERING
state. New rule: a source's record or ACTIVE candidate at k supersedes a candidate at k+1 whose proof is an
uncommitted Offer of that source at k. `Committed(l)` is true if the candidate's proof has `LinkSig::Commit`
or any other candidate (the source's copy with `commit`, a `Moved`-style `Passed` report) carries the Commit
for the same digest.

Regression tests (traces w3, s2): `h6_7_cold_start_bare_offer` (`server/vn-cell-manager/tests/cold_start.rs`):
Z refused A's Offer but its committed batch has e at k+1 with the bare Offer; A's batch has e at k; cold start
restores e in A's Cell. `h6_7_live_sweep_bare_offer`: same with A killed and Z reporting ACTIVE at k+1: A's
replacement is restored, Z gets `Drop`.

### 3.8 H6-8 — equivocation

Behaviour (cm, new `server/vn-cell-manager/src/equivocation.rs`): a small index
`(entity, k, source cell, source lease) → {(attempt, digest, has_commit, evidence)}` filled from every verified
link the cm sees (walk answers, fetch claims, C4 reports, batches at sweep and cold start, escalations),
pruned 60 s after the last use. A proof is: P1 two entries with `has_commit` and different digests; P2 an entry
with `has_commit` and another with a higher attempt; P3 (kept per (source lease, attempt)) two different
digests. Two entries without Commit and different attempts are **not** a proof. On a proof:
1. `security::event("repl", "equivocation", node, both artefacts)` (critical, audit family);
2. deny-list the signer's NodeId (B11) and fence every Cell it holds; its live reports are ignored from then on;
3. sweep those Cells as usual; the entity goes to the honest claimant with a Commit, else by contest, under a
   Resolve.
Receivers never fence: a conflicting announcement is a gap whose fetch carries the claim. Unprovable cases
(two targets accepted, at most one Commit) are settled by the relay (§3.9); log `repl.transfer_conflict`.

Regression tests (trace b6, `tests/authority_h6.rs`): scripted Byzantine creator Z offers e at k to A (n=1) and
B (n=2). (i) commits both: both announce; a gateway's fetch with either claim gives the cm P1; assert the
event, Z's node deny-listed, its Cells fenced, one holder after the sweep. (ii) commits n=1 only: B escalates
with Offer n=2; P2. (iii) commits none: both escalate; no proof; assert one holder, no fence, a
`transfer_conflict` event. (iv) uses n=1 for both: P3. Negative `h6_8_honest_retry_is_not_equivocation`: honest A
offers n=1 (refused) then n=2 (accepted, committed): no event, nobody fenced.

### 3.9 H6-9, H6-10, H6-11 — sweep evidence, relay, dead leases

Behaviour
1. **Reports are verified** (`CmBus::report_ok`): every Offer signature, Commit and Resolve; an `AcceptedCopy`'s
   own proof must prove its source epoch like C6 does for batch copies; a report naming a Cell the reporter does
   not hold is refused. A refused report still leaves the reporter as a loser for that entity.
2. **Validity of an uncommitted arrival** (`recovery.rs`, new `fn valid`): a candidate whose proof is an Offer
   without Commit counts as evidence only if the source's own evidence shows exactly that Offer outstanding
   **and** one end is fenced: (source fenced, its batch has that Offer copy) or (arrival is a fenced Cell's batch
   record, the live source reports OFFERING that Offer). With both ends live it is **pending**: removed from the
   candidates and from the losers.
3. **Relay** (cm, on `AuthorityEscalate` and for every pending arrival of an entity a sweep is deciding): ask the
   other side with `AuthorityQuery`; pass on what it signs or states — `Moved` with Commit → send the Commit to
   the target; `Holder`/`Offering` of another attempt, or `Unknown` → send the target `Discard`; target answers
   `Unknown` to a source's escalation → send the source the equivalent of `Refused` for that attempt. The cm
   never tells a live source to drop on the strength of an uncommitted arrival.
4. **Dead leases** (`AuthorityContext::continuity_epoch`): a link whose source lease epoch is below that Cell's
   `continuity_epoch` is dead in `check_offer` (the Offer's `proof`), in `on_authority_changed`, in the walk and
   in `validate_batch` for an entity new to the batch. `CellFenced` raises the fenced Cell's continuity in every
   receiver's map at once (do not wait for the grant).
5. **C4 scope** (`cell.rs` report builder): RTJ entries naming X; every held entity (ARRIVING, ACTIVE, OFFERING)
   that is in `named` or whose proof or lineage has a link with source or target (X, fenced lease).
6. **Decide only on complete reports** (`finish_sweeps`): today the sweep decides after `report_wait` even if
   workers are missing. New: a worker that has not reported after `report_wait` is asked once more; after
   2 × `report_wait` its node is fenced and its Cells join this sweep. Late reports are never dropped silently.
7. **Result**: `Resolve` for every winner except an uncontested live holder whose proof is alive; so every
   winner whose proof names a fenced lease and every ARRIVING winner gets one. Actions carry `was`; the Cell
   applies `Activate`, `Drop`, `Discard` only if its state for the entity equals `was`, else it returns the
   current report in `SweepAck.nacks` and the cm decides that entity again. The cm sends `Activate` only after
   every live loser acknowledged its `Drop` or was fenced. `Drop{cancel: true}` and an `Activate` that ends an
   outstanding Offer make the Cell send `Cancelled` to that Offer's target.
8. **Store gate** (H6-12b): §2.3.

Code sites: `core/vn-repl/src/recovery.rs` (`supersedes`, `decide`, `sweep`, new `valid`), `checkpoint.rs`
(`validate_batch`, `link_proves`), `server/vn-cell-manager/src/bus.rs` (`report_ok`, `on_reports`,
`begin_sweep`, `finish_sweeps`, `decide`, `deliver_owed`, the `AuthorityEscalate` arm), `resolve.rs`,
`cold_start.rs`, `partition_map.rs` and `state.rs` (`continuity_epoch`), `server/vn-cell-worker/src/cell.rs`
(`on_sweep`, report builder, `on_offer`), `server/vn-store/src/checkpoint/`.

Regression tests
- `h6_9_selfsigned_copy_refused` (trace s4): A offers e to B at k; B is killed before it receives the Offer; A
  reports OFFERING; scripted Z reports a self-signed Offer copy Z→B at k with A's Offer as lineage: the report
  is refused (`repl.pair_violation`), A wins by rule (c) with a Resolve, B's replacement gets nothing.
- `h6_10_report_goes_stale` (scratch trace x1): e is named in B's last batch; A offers e to Z; B is killed; A
  reports OFFERING to Z; Z's Refused arrives and A is ACTIVE again; Z reports ACTIVE at k+1 on that Offer: A gets
  no Drop and is the only holder; Z's claim is pending and then discarded by the relay.
- `h6_11_omitted_report_cannot_launder` (scratch trace r1): A hands e to Z (committed), A's last batch still has
  e at k; A is killed; Z reports nothing; the sweep restores A's replacement by Resolve; Z offers e at k+1 to B,
  whose view still names Z: B refuses because Z's proof is signed under A's fenced lease; one honest holder.
  Variant: Z offers to B before B processed `CellFenced`: B accepts, then reports e (lineage names the fenced
  lease), and the sweep keeps B and restores nothing.
- `h6_12_replacement_cannot_overwrite_batch` (scratch trace x2b): Z holds e in its committed batch and dies; the
  replacement writes an empty batch before its sweep result: `StoreRefusal::Recovering`; the sweep restores e.
- `h6_9_cas_nack`: a loser changes state between its report and the result: it nacks, the cm decides again,
  one holder throughout.

## 4. Order of work

1. Types and wire (§2.1, §2.2 frame header, version bumps), codec round-trip and FZ-7/FZ-27 corpus refresh.
2. Transfer machine: attempts, addressing, Commit/ARRIVING/Cancelled (§3.1, §3.2, §3.6) with their tests. This
   alone closes the honest-Cell duplicates (t1, c1).
3. Third-party view and the gateway on `vn_repl::AuthorityView` (§3.2 items 6-7).
4. cm walk and fetch (§3.4, §3.5).
5. Recovery: `recovery.rs`, reports, relay, dead leases, store gate (§3.7, §3.9), then equivocation (§3.8).
6. H6-3 code with M2 decisions.

Steps 1-5 gate M1 exit ("RTJ chaos: 0 duplicate, 0 lost"). Flip nothing else: validation, ownership, ghosts and
interest are untouched.

## 5. Done means

- `cargo nextest run -p vn-repl -p vn-bus -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-gateway` green
  with every test named above present; `bus.serialize = always` run green; fuzz smoke (`fuzz/run-smoke.sh`) green
  after the corpus refresh.
- No code path accepts `AuthorityLink::Offer`, `InboundLink::Decision`, a `Holder` answer without proof or a
  version-1 body of a changed type (grep in the report).
- Report per finding: regression test name and result; what is not done and why.

## 6. TLA+ model (network-architect owns `spec/tla`)

Switches that become **adopted** (TRUE in the default configuration; the `_design` configurations keep their
FALSE and must keep failing): `FixAttempt`, `FixCommit`, `FixDecision`, `FixHolderProof`, `FixClaim`,
`LeaseAddressed`, `FixEvidence`, `FixSweepEvidence`, `FixSweepCAS`, `Lineage`. New switches from this ruling, to
be merged from `instruction/handoff/wave4/authority-amendments-tla.patch` (a diff against the delivered
`Authority.tla`; with all three FALSE the distinct-state counts and depths of c2, t2, w1, w2 and b8 equal the
delivered ones): `BindTargetLease` (H6-12a),
`FixDeadLease` (H6-11, H6-12b), `FixSweepPending` (H6-10, and "no onward Offer before the Commit"), plus the
invariant `NoDuplicateProven`. The patch carries `Authority.tla` and two new configurations (x1, x2); each of the
31 existing `.cfg` files needs the three new `CONSTANTS` lines (FALSE to keep a `_design` or mutant configuration
as it is, TRUE in the adopted default).

Runs made for this ruling (scratch copy in vn-build, TLC 2026.11.28, 16-24 workers; nothing in `spec/tla` was
edited):

| Config | Model | Result |
|---|---|---|
| x1 = s4 with `FixSweepEvidence = TRUE` | delivered | **NoByzantineWin violated**, 9 states (H6-10) |
| x1 + `FixSweepPending` | patched | **NoDuplicateUnlessEquivocation violated**, 13 states (H6-11) |
| x2 = 3 Cells + gateway, `ByzLease = 2`, every delivered amendment | delivered | **NoCaptureOfUnheldEntity violated**, 7 states (H6-12a) |
| x2 + the three new switches, store gate off | patched | **NoLostEntity violated**, 13 states (H6-12b) |
| x1 with the three new switches, `MaxAttempt = 1` | patched | **pass, complete**: 253,081,878 states, 19,536,459 distinct, depth 30, 404 s |
| x1 with the three new switches, `MaxAttempt = 2` | patched | no violation in 42.6 M distinct states to depth 18; stopped at the time limit (not a pass) |
| x2 with the three new switches and the store gate, `WithFetch = FALSE` | patched | **pass, complete**: 220,312,528 states, 7,448,924 distinct, depth 31, 226 s |
| the same with `WithFetch = TRUE` | patched | no violation in 23.6 M distinct states to depth 20; stopped at the time limit (not a pass) |
| s1, c4, w2, b8, w1, honest_transfer, c2, t2, o1 with every switch TRUE | patched | pass (complete) |

Model gaps to close before the M3 gate (each with the run that settles it):
1. `rin` never expires and `RecvQuery` consults nothing else. Add `ExpireRin(c)` (drop an incoming entry of an
   entity no longer held) and let `RecvQuery` answer Have while the Cell holds e with that Offer as its link. Run
   t2 with `FixCommit` and `FixSweepPending` on: expect pass (an arrival is kept until its Commit); with
   `FixCommit` off: expect `NoDuplicateAuthority` to fail (target accepts, hands on, forgets, answers Refused) —
   the case the 8 s Refused window guards.
2. `Refuted` uses `Signed(o)`; the ruling needs a Commit. Replace by `Committed(o)` and run b7, b8: expect pass.
3. The Byzantine node "countersigns the Commit itself" for every Offer, so P1-P3 are trivially true. Model
   released Commits (`byzCommits`) and attempt numbers on `ByzOwn`, add `NoAnnouncedDuplicateWithoutProof`, run
   b6: expect pass.
4. `SweepDecide` waits for every live report; add a variant that decides without one: expect
   `NoDuplicateAuthority` to fail in c2 (this is why §3.9 item 6 exists).
5. Not modelled: Cancelled, repeated Accept, the relay, CAS nacks, cm restart with resume (`continuity_epoch`
   unchanged), crash during a sweep, four Cells with `Lineage = FALSE`.

## 7. Chaos (qa-engineer)

Add to the M1 chaos list: answer link congested past `offer_retry_after`; Commit frame lost; source killed
between Accept and Commit (RES-19: expect a rollback to the source's batch, never a duplicate); a Byzantine
reporter with three or more Cells (false claim, omitted report); a Byzantine replacement; a worker that does not
answer `CellFenced`; kill during a sweep; cm restart with in-flight transfers.

## 8. Threat model (security-engineer)

T-31 and T-44 need the paths H6-2, H6-3, H6-4, H6-9…H6-12 and the equivocation rows (P1-P3, `repl.equivocation`,
`repl.transfer_conflict`); RES-18 keeps its bound; new residuals RES-19 and RES-20 are in the contracts register.

## 9. Revision 4.3 additions (2026-12-01)

From: chief-architect. To: server-engineer (A2-authority, then whoever takes brief step 5). Copy: network-architect
(§9.7), qa-engineer (§9.8), security-engineer (§9.9). Normative text: ADR-0003 §D7 and "Revision 4.3"; contracts
revision 4.3 (A3, A4, C3, C5, C6); ADR-0008 §D4. They win over this section. Evidence: `spec/tla/README.md`
(N1-1…N1-5, traces h1, k1, k4) and the scratch runs in §9.7.

### 9.0 What changed, in one screen

| Id | Finding | Ruling | Core of the change |
|---|---|---|---|
| N1-1 | C6 refuses an honest batch whose new proof died (h1) | H1-a, changed | the store leaves the dead-proof record out, commits the rest and names the skipped ids in its answer; no security event |
| N1-2 | a sweep's winner dies before a batch of it holds the entity (k1) | ReopenSweep, restated | "settled before closed": the cm keeps a decision open, and the store the fenced batches, until the store shows the entity in a committed batch again; the next sweep decides it again |
| N1-3 | chained handoff, lost Commit, two crashes (k4) | the same rule | rollback to the first source's batch; ArrivalFallback **rejected** |
| — | an arrival promoted to ACTIVE when its source is fenced (`Cell::source_fenced`) | **rejected** | ARRIVING until Commit, Cancelled or a sweep result; the sweep answers Activate (Resolve) or Discard |
| N1-4 | the 8 s Refused window against the relay | confirmed | the window applies to the target's own frames only |
| N1-5 | a loser that never acknowledges; a Cell that nacks for ever | confirmed | results re-sent until acknowledged; silent Cells fenced into the sweep; re-decisions capped |
| — | cm walk start after the two-kill loss (A2) | covered by rev 4.2 | plus: no anchor, and the Resolve index is a cache (§9.6) |
| — | a verified holder re-bound to a later lease of its continuity (A2, N-A10) | accepted | as implemented; never across a fence (§9.6) |
| — | whole-world crash with an open decision (found while ruling, zW0) | new rule | the cold start also reads the kept fenced-lease batches (§9.2 item 5) |

Wire impact: `CheckpointWriteResult` goes to schema 2 (`WriteOutcome::Applied` gains `skipped`). `SweepResult`
gains a sequence number and `SweepAck` echoes it (both are step-5 types that do not exist yet). Nothing else.

### 9.1 N1-1 — a dead proof is left out, not refused

Behaviour
1. `validate_batch` checks a record that is not carried (its `(entity, authority_epoch)` is not in the previous
   batch of that Cell) in two steps. First everything except liveness: signature, target lease or continuity,
   epoch k + 1, decision binding, Commit if present, lineage. A failure there is `BatchError::Link` as today (batch
   refused, `repl` security event). Then liveness: if the proof is an Offer link whose source lease epoch is below
   that Cell's `continuity_epoch` in the store's lease table, the record is **skipped**, not an error. The same
   for an Offer copy that is not carried and whose own proof (`OfferCopy.proof`) is dead. A carried record is
   never re-checked (its source may have been fenced since; that is the normal case).
2. The store applies the batch without the skipped records and copies and answers
   `WriteOutcome::Applied{skipped: BoundedVec<EntityId, 4096>}` [INVENTED cap]. Counter
   `store.checkpoint_dead_proof_skipped`; no security event; the cm is not told. If more than 4,096 entries would
   be skipped the store answers `Unavailable` and stores nothing; the Cell writes again at its next interval
   (item 4 then keeps the batch below the cap).
3. Cell, `on_checkpoint_written`: a skipped id is removed from the in-flight batch's `entities` and `copies`
   before anything else. So no `ArrivalCheckpointed` goes to its source, `committed` does not list it (a despawn
   will not write a tombstone the store would refuse), and the next batch carries it again.
4. Cell, optional: once it has processed `CellFenced{X, L}` it may leave out of its batches every entity and copy
   that is not in `committed` and whose proof names (X, ≤L), until the sweep's Resolve replaced that proof. The
   store rule above is the guarantee; this only saves the round trip.
5. Cell, `start_offer`: no Offer for an entity whose proof is dead or has no Commit (every target would refuse
   it); the entity waits for its Resolve.
6. The entity is carried forward by the sweep as rev 4.2 already rules: C4 reports it (its proof names the fenced
   lease), the winner gets a Resolve, and the first batch after that holds it with the Resolve as proof.
7. Planned migration (N-A10): a drain is settled only when no entity is OFFERING or ARRIVING **and the final
   checkpoint skipped nothing**. A final batch with skips is written again after the sweep result (the Resolve
   makes the record storable); if `drain_settle_max` passes first the drain is released as `Released` (sweep
   path), never as `Migrated`: a successor that restores "the final batch as it is" would not have the entity.

Code sites: `core/vn-repl/src/checkpoint.rs` (`validate_batch` returns the skipped ids; `link_proves` split into
"verifies" and "is dead"; `BatchContext::continuity_epoch`), `server/vn-store/src/checkpoint/{validate.rs,
core.rs}` (apply without the skipped entries; deterministic in the Raft command), `core/vn-bus/src/msg/store.rs`
(`WriteOutcome::Applied`, schema 2, answer cap), `server/vn-cell-worker/src/cell.rs` (`on_checkpoint_written`,
`checkpoint`, `start_offer`), `fuzz/fuzz_targets/fz27_checkpoint.rs`.

Regression tests (trace h1; `server/vn-cell-worker/tests/authority_n1.rs`, new, same conventions as §3)
- `n1_1_dead_proof_record_is_skipped`: A offers e to B; B accepts (ARRIVING); the Accept is dropped; A's worker
  is killed; the cm fences A; B writes its next batch before it gets a sweep result. Assert: the write answer is
  `Applied{skipped: [e]}`; no security event anywhere; B is not fenced; B's stored batch has no e; B sent no
  `ArrivalCheckpointed`. Then the sweep runs: with A's batch holding the Offer copy B wins, gets its Resolve and
  its next stored batch holds e with the Resolve as proof; with A's batch older than the Offer, A's replacement
  is restored and B discards. Exactly one holder at the end in both.
- `n1_1_committed_arrival_dead_proof`: the same with the Commit delivered before A dies (B ACTIVE, not yet
  checkpointed): skipped once, then written under the Resolve.
- `n1_1_invalid_proof_still_refused` (`core/vn-repl/tests/recovery_n1.rs`): a new record with a wrong signature,
  and one whose link names another target, each with a fenced source lease: `BatchError::Link`, not a skip.
- `n1_1_skipped_entity_despawn`: B despawns e while it is skipped: no tombstone is written, the batch is accepted.

### 9.2 N1-2 and N1-3 — settled before closed

Behaviour, cell manager
1. A table `unsettled: EntityId → {need: AuthorityEpoch, watch: {CellId}, kept: {(CellId, LeaseEpoch)}}`,
   bounded by the entities sweeps decided and not yet settled (typically ≈C + sweep time).
2. Every sweep decision for an entity writes its entry, except an entity decided dead by a tombstone.
   `need` = the Resolve's epoch; else the kept holder's reported epoch; else (no holder: the entity is in
   transit) the highest verified epoch. `watch` = the Cell the decision leaves holding the entity; with no holder,
   the live Cells whose evidence superseded the batches (they reported the entity as passed on or as an accepted
   copy) and both ends of every pending pair. `kept` = every fenced (cell, lease) whose batch this sweep read and
   that names the entity (record or Offer copy), plus the `kept` of the entry it replaces. "No holder" is never a
   reason to close: reports are taken at different instants, so an entity can be between a source that already
   committed and a target that had not accepted when it reported.
3. Settling. While the table is not empty, every checkpoint interval the cm reads
   `CheckpointLatest{cell, current lease}` for each Cell in some `watch` (one read per Cell, not per entity) and
   removes every entry whose entity that batch shows at an epoch ≥ `need` as (a) a record whose proof is a
   committed link or a Resolve — **never** a record with `LinkSig::Offer` —, (b) that Cell's own Offer copy, or
   (c) a tombstone. If the entity moved on, the watched Cell's batch holds its own Offer copy, which settles it;
   C3 covers it from there. A narrower store query may replace `CheckpointLatest` (network-architect, net.md).
4. Closing. `SweepClosed{cell, lease_epoch}` goes to the store when no entry's `kept` contains that lease.
   Leases whose batch named nothing unsettled close with the decision, as today.
5. The next sweep, whatever it fences, decides every unsettled entity again: the entity goes into `named` of
   its `CellFenced`, the batches in its `kept` are added to the evidence and their Cells count as fenced for that
   entity. A cold start is such a sweep: besides every Cell's latest batch it reads the kept batches of the
   unclosed leases in the log (`cold_start.rs`). Without that a whole-world crash loses an entity whose winner
   had not checkpointed it while the fenced source's replacement already wrote an empty batch (run zW0). An `Activate` for it that was not acknowledged is withdrawn; its Resolve stays signed and is
   superseded by the new one (max verified + 2 counts the cm's own Resolves).
6. Order of preference inside a contest (refines "by kind, then lowest CellId"): ACTIVE with a complete proof,
   ARRIVING, OFFERING, record, copy; within a kind, evidence at or above the cm's latest Resolve for the entity
   first, then the lowest CellId. A contest in which every loser is a kept batch is expected: no operator alert.
7. Restart. The set of fenced leases without `SweepClosed` is in the ConsensusLog (one command when a lease is
   fenced with a batch, one when it is closed). After a restart the cm sweeps each of them again (their batch,
   fresh reports); intact holders answer with their Resolve proofs and nothing moves.
8. Gauge `repl.sweep_unsettled` (entries) and `repl.sweep_unsettled_age_max`; warning above 60 s [INVENTED].

Behaviour, store: fenced-lease batches are kept per (cell, lease_epoch) until that lease's `SweepClosed`; a Cell
fenced again before its first sweep closed keeps both batches; the successor's writes never replace them
(`CheckpointLatest{cell, lease_epoch}` already reads by lease).

Behaviour, worker
9. `SweepAction::Drop` and `Discard` forget the entity's incoming RTJ entry (`rtj.forget_incoming`), as
   `on_cancelled` does. Today `Drop` leaves it, and the next C4 report turns it into `Passed`: with the ruled sweep
   that loses the entity (§9.3, run z4).
10. `LiveState::Passed` is built only for an incoming entry whose Commit the Cell held (`Passed{link:
   CommittedLink, ..}`, §2.1); an entry without Commit is never reported as passed on.
11. Deferred tombstone (contracts C3, ADR-0008 §D4): `despawn` of an entity that `committed` does not list keeps
   its last record, proof and lineage for the next batch (as a record) and pushes the tombstone when that batch
   committed. An ARRIVING entity is never despawned (no script runs on it); Discard needs none of this.

Code sites: `server/vn-cell-manager/src/bus.rs` (`begin_sweep`: merge unsettled entities and kept batches;
`decide`: write entries, withdraw Activates; new `settle_open` on the periodic task; `deliver_owed`), `state.rs`
(two ConsensusLog commands, snapshot format + 1), `core/vn-repl/src/recovery.rs` (`sweep` takes per-entity extra
fenced Cells and batches; contest order; `Kind::Arriving`), `server/vn-store/src/checkpoint/core.rs` (kept batches
per lease, `SweepClosed`), `server/vn-cell-worker/src/cell.rs` (`on_sweep`, `live_reports`, `despawn`,
`checkpoint`), `rtj.rs`.

Regression tests (traces k1, k4 and the README's variants; `server/vn-cell-manager/tests/resolve.rs` and
`cluster_seam.rs` for the process-level ones)
- `n1_2_winner_dies_before_applying` (k1 as in the README): A hands e to B, committed; B has written no batch
  since; A's worker is killed (its batch: e at k); sweep; B reports ACTIVE at k + 1 and is killed right after;
  the cm decides (B wins, Resolve), fences B. Assert: A's lease-1 batch is still in the store; the second sweep
  restores e from it (in A's replacement, by Resolve); exactly one holder; `SweepClosed` for (A, 1) only after
  the holder's batch holds e.
- `n1_2_arriving_winner_dies` (k1 as TLC printed it for the ruling): A offers e to B; B accepts; A checkpoints
  (its batch: the Offer copy); A is killed; B, ARRIVING, reports and wins by Resolve; B is killed before applying;
  same assertions (e is restored from A's Offer copy).
- `n1_2_winner_dies_after_applying`: B applies its Activate and is killed before its next checkpoint: same
  assertions. This is the case "close when every Activate is acknowledged" loses.
- `n1_2_arriving_record_does_not_settle` (the README's k5 variant): the holder's batch holds e only as an
  ARRIVING record (`LinkSig::Offer`): the entry stays, the fenced batch stays, a kill of that Cell loses nothing.
- `n1_3_chain_lost_commit_two_crashes` (k4): A hands e to C (committed); C hands e to B and signs the Commit,
  the Commit frame is dropped (B ARRIVING), no relay answer reaches B; A is killed; sweep 1 ends with no winner
  and B's arrival pending; assert the (A, 1) batch is kept and an entry exists; C is killed before any batch of it
  holds e; sweep 2. Assert: e is restored from A's batch by Resolve, B gets Discard, exactly one holder, no
  security event. Second run with the relay answer delivered before C dies: B is ACTIVE with the Commit and wins.
- `n1_2_settles_and_closes`: after a crash and its sweep every entry disappears within 2C, `SweepClosed` is sent
  for every fenced lease, the store no longer returns those batches.
- `n1_2_despawn_before_checkpoint_settles`: the winner despawns e before its next checkpoint: the next batch
  holds the record, the one after the tombstone; the entry is settled by the first; e does not come back.
- `n1_2_cm_restart_with_open_decision`: kill the cm between the decision and the settling: after the restart the
  unclosed lease is swept again and settles; then kill the winner instead of waiting: e is restored.
- `n1_2_world_crash_with_open_decision` (zW0; `cold_start.rs`): B's worker is dead; A offers e to B and
  checkpoints (its batch: the Offer copy); A is killed; one sweep fences both and restores e into B's replacement
  by Resolve; A's replacement writes an (empty) batch; before B's replacement checkpoints, every process is
  killed. Assert: the cold start restores e (from A's kept lease-1 batch), exactly one holder.
- Every test asserts after each step that at most one honest Cell is ACTIVE for e, and at the end that exactly
  one Cell holds it.

### 9.3 The arrival promotion goes (`Cell::source_fenced`)

Ruling: an arrival is ARRIVING until its Commit, `Cancelled` or a sweep result. `CellFenced` naming its source
lease does not change its state.

Behaviour
1. `source_fenced` stops promoting. On `CellFenced{X, L}` an ARRIVING entity whose Offer names source (X, ≤L)
   stops repeating its Accept and stops escalating (nobody can answer), stays unpublished and is reported in the
   C4 answer as `LiveState::Arriving{offer, record}` (§2.1). Today `live_reports` reports it as `Active`.
2. The sweep answers every such arrival: `Activate` with a Resolve (`was = Arriving`; the Cell goes ACTIVE with the
   Resolve as proof and announces with it), or `Discard`. An arrival the sweep did not hear of cannot exist: the
   report is triggered by the same `CellFenced`. A Cell that accepted an Offer of an already fenced lease before it
   processed `CellFenced` reports the arrival when it does (rev 4.2); after that the frame is dropped at the door
   (sender lease not current).
3. Until brief step 5 lands (`LiveState::Arriving`, `SweepAction::Discard`, Resolve for ARRIVING winners,
   compare-and-set) the stopgap may stay in the tree, under the test name below marked `#[ignore]` with this
   section as the reason. It must be gone, and the tests green, before the recovery part counts as done; it is
   not allowed in the M1 exit run. Removing it without step 5 brings back the liveness bug A2 found
   (`sim_chaos::single_worker_crash_*`), so the two changes land together.

Why (scratch runs, §9.7): a Byzantine source that signs two bare Offers and stops makes both targets ACTIVE with
no proof P1-P3 (z7b, 8 states); with `Drop` keeping the incoming entry, honest Cells lose the entity under the
ruled sweep (z4, 15 states); scripts and timers run on an entity the sweep may roll back.

Code sites: `server/vn-cell-worker/src/cell.rs` (`source_fenced`, `live_reports`, `on_sweep`, `step`),
`core/vn-repl/src/recovery.rs` (`LiveState::Arriving`, `Kind::Arriving`, `fn valid`).

Regression tests (`server/vn-cell-worker/tests/authority_n1.rs`)
- `n1_p_two_bare_offers_then_source_dies` (z7b): scripted Byzantine Z holds e at k (its last batch has the
  record), offers it to A (n = 1) and to B (n = 2), commits neither, and is killed. Assert after every step: no
  honest Cell is ACTIVE for e before the sweep result; no `AuthorityChanged` for e; no script hook ran for e on A
  or B. After the sweep: Z's replacement holds e by Resolve, A and B got Discard, exactly one holder; no
  `repl.equivocation` (two bare Offers are no proof). Variant: Z's batch carries the Offer copy to A: A is
  activated by Resolve, B gets Discard.
- `n1_p_arrival_survives_source_crash`: honest A offers, B accepts, A is killed before it commits; with A's batch
  holding the Offer copy B is activated by Resolve within the sweep; with A's batch older, A's replacement is
  restored and B discards. This replaces the liveness check of `sim_chaos::single_worker_crash_*`.
- `n1_p_drop_forgets_incoming` (z4): as above, B gets Drop or Discard; A's replacement is killed before applying
  its Activate; in the second sweep B reports nothing for e (no `Passed`); e is restored from A's kept batch.

### 9.4 N1-4 — the 8 s window and the relay

Behaviour: `offer_refuse_window` (§3.1 item 4) is checked in `on_refused` and `on_defer` only. The cm's relay
answer to a source's escalation ("the target does not know that attempt", §3.9 item 3) arrives as its own control
message and returns the source to ACTIVE whenever the source is still OFFERING exactly that attempt, however old
the Offer is. If the Offer frame turns up afterwards and the target accepts it, the target's repeated Accept gets
`Cancelled` (§3.2 item 2), or its escalation gets `Discard`.

Code sites: `server/vn-cell-worker/src/cell.rs` (`on_refused`, `on_defer`, the relay result arm),
`server/vn-cell-manager/src/bus.rs` (`AuthorityEscalate` arm).

Regression test `n1_4_relay_refusal_after_the_window`: every frame A → B is dropped for 9 s; A offers e (n = 1),
queries, escalates; the cm asks B (Unknown) and tells A; assert A is ACTIVE at k again and offers n = 2 once the
link is back. Then the late `Offer(1)` is delivered to B: B refuses it (watermark) or, if it arrives before
`Offer(2)`, accepts and is cancelled; exactly one holder throughout.

### 9.5 N1-5 — sweep results always end

Behaviour (cm, with step 5)
1. `SweepResult` carries a sequence number per (cell, lease); `SweepAck` echoes it. The cm re-sends a result every
   `report_wait` until its ack arrives. A Cell answers a repeated result with the same ack and applies nothing
   twice (it remembers the last sequence number it applied).
2. A Cell that has not acknowledged a result after 4 × `report_wait` is fenced into the sweep, like a reporter
   silent for 2 × `report_wait` (§3.9 item 6). Event `repl.sweep_stalled` (warning; not a security event).
3. Re-decisions are counted per (sweep, entity, nacking Cell). Above `sweep_redecide_max` = 3 [INVENTED] the cm
   raises `repl.sweep_stalled` and, from M3 on (workers no longer trusted), fences that Cell into the sweep.
   Until M3 it keeps deciding and only warns.

Code sites: `server/vn-cell-manager/src/bus.rs` (`deliver_owed`, `requeue`, the `SweepAck` arm), `config`
(`sweep_redecide_max`), `server/vn-cell-worker/src/cell.rs` (`on_sweep`).

Regression tests: `n1_5_lost_ack_is_repeated` (the first `SweepAck` of a loser is dropped: the winner still
activates within 2 × `report_wait`, the Drop is applied once); `n1_5_silent_loser_is_fenced` (a loser that
reported, keeps heart-beating and never acknowledges its Drop: fenced after 4 × `report_wait`, the winner
activates, one holder); `n1_5_nack_cap_warns` (a scripted Cell nacks four times: the event, and with the M3
switch on, the fence).

### 9.6 The walk start (A2's two-kill loss) — covered, with one condition

`CmBus::walk_start` implements rev 4.2 (§3.4: "the cm starts the walk at the winner of its own latest Resolve
when that epoch is above the anchor's"), including the case rev 4.3 adds in words: a fetch without an anchor.
The `ghost_told` fix (keyed by (cell, lease epoch)) is within §3.2: a new lease is a new receiver.

Condition: the index must not change what is certified. `MAX_RESOLVED = 65,536` with `pop_first` forgets the
lowest entity ids; a cold start gives every restored entity a Resolve, so a world with more entities than that
falls back to "walk from the creator" for some of them, the defect just fixed. Required before the M1 exit:
1. On an index miss the cm takes the Resolve from the fetch's claim when the claim's link is a Resolve (verified
   with its own key), else from the logged decision stream (the index is seeded from it at start; keep the lookup).
2. A receiver that fetches because of an Offer or a Ghost for an entity it does not know sends the sender's proof
   as the claim (holder = the sender's token, epoch = k, link = the proof when it is a committed link or a
   Resolve).
3. The cap becomes a configuration value sized from the world's entity capacity, default 2^20 [INVENTED], with a
   counter `repl.resolve_index_evicted`; eviction is by oldest Resolve, not by lowest id.

Regression test `h6_4_unanchored_fetch_after_index_eviction` (`cluster_seam.rs`): as A2's
`an_unanchored_fetch_finds_an_entity_restored_by_resolve_after_its_creator_died`, with the index capped at 1 and a
second entity resolved after the first: the fetch for the first entity still returns its record.

**Re-binding (N-A10) is accepted** (ADR-0003 §D7 "Lease addressing", contracts A3): a receiver's verified record
follows its holder to a later lease of the same continuity as soon as its partition map shows it, without a gap;
never across a fence (the continuity changed: gap and fetch). It applies to `AuthorityView` wherever it is used
(Cells, gateways, the edge). Runs zR1, zR2 (§9.7). Keep A2's test
`a_committed_link_serves_only_the_same_continuity` and add `a_verified_holder_is_not_rebound_across_a_fence`
(holder X at lease 1 in the view; X is fenced and re-granted at lease 2: an announcement or Offer from (X, 2)
with a link signed under lease 2 is a gap, not a +1).

### 9.7 TLA+ (network-architect owns `spec/tla`)

Scratch module `instruction/handoff/wave5/AuthorityChief.tla` (extends `AuthorityOptions` and `AuthorityProbe`;
`spec/tla` was not edited). Switches: `Promote`, `PromoteKeepRin`, `EagerClose`, `HolderNeed`, `Rebind`,
`ColdKeeps`; overrides `HRec`, `HonestReport`, `SweepDecide`, `WorldCrash` (and `Checkpoint <-
Checkpoint_SkipDead` where "skip" is listed); `NEXT NextC`;
invariant `NoDuplicateWithoutAnyProof` (P1-P3 over every artefact the Byzantine node signed, not only `byzSeen`).
Runs of 2026-12-01 in vn-build, TLC 2026.11.28, OpenJDK 21, 8-12 workers, one job at a time:

| Run | Base config | Changes | Result |
|---|---|---|---|
| h1, k1, k4 | delivered | — | reproduce: `NoHonestBatchRefused` 6 states; `NoLostEntity` 15 states; `NoLostEntity` 24 states |
| z0 | k3 | scratch module, every switch FALSE | pass, 5,727,996 states, 1,380,932 distinct, depth 38 (= delivered k3) |
| z1 | k3 | `EagerClose`, skip | pass, complete: 1,188,940 distinct, depth 37 |
| zA | k3 | `EagerClose`, `HolderNeed`, skip | pass, complete: 5,072,877 states, 1,190,162 distinct, depth 37 |
| z3 / zB | k6 | `EagerClose`, skip / + `HolderNeed`; `ProbeDepth = 27` | pass (≤26 states): 2,832,475 / 2,668,347 distinct |
| z2 / zC | k5 | the same | pass (≤26 states): 5,618,917 / 5,457,570 distinct |
| z7b | e1, `MaxCrash = 1`, `ProbeDepth = 12` | `Promote`; invariant `NoDuplicateWithoutAnyProof` | **violated, 8 states** |
| z6b | the same | — | pass (≤11 states): 511,797 distinct |
| z4 | k3 | `Promote`, `PromoteKeepRin`, `EagerClose`, skip | **`NoLostEntity` violated, 15 states** |
| z4b | k3 | `Promote`, `EagerClose`, skip | pass, complete: 1,500,063 distinct |
| z5 | k6, `ProbeDepth = 27` | `Promote`, `EagerClose`, skip | pass (≤26 states): 2,957,603 distinct |
| zW0 | k3, `MaxWorld = 1` | as zA (delivered cold start) | **`NoLostEntity` violated, 16 states** |
| zW1 | the same | as zA + `ColdKeeps` (`WorldCrash <- WorldCrash_C`) | pass, complete: 12,604,408 states, 3,031,158 distinct, depth 38 |
| zR2c / zR2 | b8, `MaxResume = 1` | — / `Rebind` | pass, complete: 761,097 / 878,588 distinct |
| zR1 | q2 | `Rebind` | pass, complete: 51,342,237 states, 6,794,604 distinct, depth 43 |
| zT | t2, `ProbeDepth = 18` | `WithRelay = TRUE` (window, expiry and relay together) | pass (≤17 states): 2,009,557 distinct; unbounded: stopped for disk at 5.8 M distinct, depth 20, no violation (not a pass) |

To do in `spec/tla`
1. Make the ruled rules defaults: `ReopenSweep` with closing at any moment (`CloseSweepNow`), the decided epoch
   of `SweepDecide_C` and the cold start of `WorldCrash_C`; `Checkpoint_SkipDead` as `Checkpoint`; `RebindView`.
   k1, k4, h1 and zW0 become `_design` configurations that keep failing. Note for the merge: with `ReopenSweep`
   the delivered `WorldCrash` drops `sweep.bk`, which is the zW0 loss.
2. Keep as rejected options with their failing runs: `ArrivalFallback` (add a note that the model cannot show
   why: every holder reports), `Promote` (z7b, z4).
3. Model C4's scope (a holder reports only if the fenced batch names the entity or its proof or lineage names the
   fenced lease) and lineage ageing; then a Byzantine source with `ArrivalFallback` on should produce the
   duplicate argued in ADR-0003 "Revision 4.3". Until then that rejection rests on the argument.
4. Not modelled and owed before M3 (Q-039): despawn, tombstones and the deferred tombstone; a cm restart with
   open decisions; a world crash with open decisions among three Cells, or while results are in flight (the
   delivered `WorldCrash` waits for an idle sweep); several entities; k5, k6, zB, zC without the length bound
   (disk); liveness of the relay and of sweep results (N1-4, N1-5) under fairness.
5. `spec/net.md`: N-A8 items 1-5 as ruled; N-A10's promotion sentence replaced by §9.3; N-A7 the write answer
   (`skipped`), `SweepResult`/`SweepAck` sequence numbers, the two ConsensusLog commands.

### 9.8 Chaos (qa-engineer)

Add to the M1 list: kill a sweep's winner before its next checkpoint (before and after it applied its Activate);
the k4 chain (drop the second Commit, kill the first source, then the middle Cell inside one checkpoint interval);
kill a source right after two targets accepted (scripted); a worker that acknowledges no sweep result; a checkpoint
written between a neighbour's fence and its sweep result (expect skips, no security event); a cm kill between a
sweep decision and its settling. Exit numbers stay "0 duplicate, 0 lost"; report rollbacks (RES-19) separately,
with their age.

### 9.9 Threat model (security-engineer)

T-31/T-44: add "arrival promoted without a Commit" and "missing evidence counted for an arrival" as rejected
designs with their attack (two bare Offers, then stop); RES-19 is wider (contracts register); a Byzantine winner
that never checkpoints an entity pins one kept batch per fenced lease (≤8 MiB each; gauge and warning in §9.2
item 8) and loses only what it holds.

### 9.10 Order and done

Order: §9.3 item 1's report change and §9.2 items 9-10 go in with step 5 (recovery); §9.1 with the store gate
(§2.3); §9.2 items 1-8 right after step 5; §9.4 and §9.5 with the relay and the compare-and-set results; §9.6
before the M1 exit. Done means: every test named in §9 present and green with the crates of §5; `grep` shows no
call that sets `EntityState::Active` without a Commit or a Resolve; the report lists per finding the test name and
result, and what is not done.
