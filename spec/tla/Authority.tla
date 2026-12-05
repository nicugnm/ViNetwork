------------------------------- MODULE Authority -------------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* ViNetwork entity-authority protocol (contracts 3.4 A1-A5, 3.5 C1-C6;       *)
(* ADR-0003 D3/D7 revisions 4.2 and 4.3; ADR-0002 D9 receiver table;          *)
(* ADR-0008 D4):                                                              *)
(*   - the transfer machine (Offer / Accept / Have / Refused / Query, and as  *)
(*     ruled in rev 4.2: attempts, Commit, ARRIVING, Cancelled, repeated      *)
(*     Accept, escalation and the cell-manager relay) on per-link FIFO,       *)
(*     at-most-once, lease-addressed bus links (B3, B7);                      *)
(*   - the third-party "+1" rule with a committed pair link or a bound        *)
(*     decision, the gap rule (unknown -> AuthorityFetch{claim} -> cm chain   *)
(*     walk with proofs and refutation -> AuthorityRecord);                   *)
(*   - the recent-transfer journal (RTJ: Offer copies, incoming entries that  *)
(*     may expire, forwarding entries), checkpoints with Offer copies, the    *)
(*     store's C6 write-time validation and its sweep gate;                   *)
(*   - worker crashes, fencing (continuity_epoch: dead links), the C4/A4      *)
(*     sweep and Resolve with compare-and-set results and nacks, intact       *)
(*     resumes after a cm restart, and a whole-world crash with cold start;   *)
(*   - partial observers (lossy announcements, staleness), message loss, and  *)
(*     one Byzantine node that holds Cell Byz under the lease ByzLease (it    *)
(*     signs anything with its own key, replays every signature it has seen,  *)
(*     lies in walks, sweeps and claims, writes any batch the store accepts,  *)
(*     and may equivocate; the cm's P1-P3 check fences it).                   *)
(*                                                                            *)
(* One entity e is modelled; every variable is "for e". Positions, bounds and *)
(* reachability are abstracted to TRUE (an attacker always passes them: the   *)
(* worst case for safety; RES-18's geometric bound is out of scope).          *)
(* Where the design text is silent the model follows the reference code named *)
(* in the comment (vn_repl::recovery, vn_repl::authority, vn_cell_manager::   *)
(* bus::walk, vn_cell_worker::cell).                                          *)
(*                                                                            *)
(* Switches. Every Fix* / rule constant is FALSE for "the design before the   *)
(* revision that ruled it" and TRUE for the rule as ruled in ADR-0003         *)
(* revision 4.2 or 4.3. The default configurations (models/*.cfg without      *)
(* "_design") set every rule TRUE; the "_design" ones keep the switch of      *)
(* their finding FALSE and reproduce the original counterexamples. With every *)
(* rev 4.3 constant FALSE the model is the wave-5 (rev 4.2) one; with every   *)
(* constant added after the delivered model FALSE / 0 it is the delivered one *)
(* (same distinct-state counts). See README.md for the mapping.               *)
(*                                                                            *)
(* Ghost variables (legit, gone, cancelled, flags, offers, commits, byzSeen)  *)
(* exist only to state the invariants; no protocol step reads them except as *)
(* "a valid signature exists" (offers, commits, resolves, decs).              *)
(******************************************************************************)
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS
    Cells,          \* Cell ids
    Obs,            \* third-party observers that are not Cells (gateways)
    Byz,            \* the Cell whose holder node is Byzantine, or NoCell
    ByzLease,       \* the lease epoch under which the Byzantine node holds Byz
    NoCell,         \* model value: "no Cell"
    C0,             \* the Cell e was spawned in (epoch 0, checkpointed)
    MaxEpoch,       \* exploration bound on authority_epoch
    MaxLease,       \* exploration bound on lease epochs
    MaxCrash,       \* worker crashes (each is fenced and its Cell re-granted)
    MaxWorld,       \* whole-world crashes (cold starts)
    MaxResume,      \* intact resumes after a cm restart (lease + 1, same continuity_epoch)
    MaxChan,        \* bound on each FIFO link's queue
    MaxHops,        \* cm chain-walk hop bound (8 in the design)
    MaxIds,         \* bound on cm decision ids (teleport decisions + Resolves)
    MaxAttempt,     \* bound on Offer attempts per Cell (and on Byzantine attempt numbers under WithDetect)
    MaxAnn,         \* bound on AuthorityChanged messages in flight per receiver
    \* ---- feature switches (what the run explores) ----
    WithTeleport,   \* discontinuous moves carried by a cm decision
    WithCkpt,       \* checkpoints, Offer copies and the store
    WithFetch,      \* staleness, AuthorityFetch, the cm walk, AuthorityRecord
    WithRelay,      \* rev 4.2: repeated Accept, re-sent Commit, Cancelled, escalation (source and target) and the
                    \*          cm relay of live pairs (needs Arriving and FixAttempt)
    WithExpiry,     \* rev 4.2: incoming RTJ entries expire once e is no longer held with that Offer (12 s)
    WithDetect,     \* rev 4.2: Byzantine attempt numbers and released Commits; the cm's P1-P3 check fences it
    ByzClaims,      \* the Byzantine node may cause gaps whose AuthorityFetch carries a claim of its choosing
    WithSweepCrash, \* a worker may die while a sweep collects reports or while its results are applied (ADR-0003
                    \* chaos "X during a sweep"): it is fenced into the running sweep, or by the next one
    ArrivalFallback, \* REJECTED option (rev 4.3; N1-3's alternative): an uncommitted arrival counts when its fenced
                    \* source left no evidence for e at all and no committed claim from that source at that k exists
    \* ---- readings of the design where the text leaves a choice ----
    ReportScope,    \* C4 scope (ADR-0003 D7 Reports): a live worker reports a held entity only if a fenced batch
                    \* names e or its proof or lineage names a fenced lease; lineage links age out (24 s) and
                    \* incoming RTJ entries expire (12 s, needs WithExpiry) -- untimed, but never between a crash
                    \* and the end of its sweep. FALSE: every holder always reports (wave-5 model)
    Lineage,        \* sweep pair evidence uses the whole lineage (code; ruled) or only the inbound link (ADR text)
    LeaseAddressed, \* H6-6: Cell-to-Cell frames name the receiver's lease epoch; a re-granted Cell drops its
                    \*       predecessor's frames (TRUE) or receives them (FALSE: routed by CellId)
    \* ---- rules: FALSE = design before rev 4.2, TRUE = as ruled ----
    FixAttempt,     \* H6-1: Accept / Have / Refused / Query name the Offer attempt, not (e, k)
    FixCommit,      \* H6-2: third parties accept "+1" only with the source's post-Accept Commit
    FixDecision,    \* H6-3: a decision is valid only on the signed Offer it binds (decision, source, lease, k, target)
    FixHolderProof, \* H6-4: Holder / Offering walk answers carry the proof of their epoch; the walk starts at the
                    \*       cm's latest Resolve when it is newer and never certifies below it
    FixClaim,       \* H6-5: the fetch carries the claim; a Holder answer is refuted by a successor's evidence
    FixEvidence,    \* H6-7: in the sweep and at cold start an uncommitted Offer is no pair evidence against the
                    \*       source's own record or ACTIVE state at the same epoch
    FixSweepCAS,    \* H6-9: a winner activates only after every loser dropped e, and only if still as reported
    FixSweepEvidence, \* H6-9: a sweep / cold-start candidate counts only if its evidence verifies against the
                    \*       rest of the sweep (Commit, or the source's own evidence of that exact Offer)
    BindTargetLease, \* H6-12a: the Offer digest names the target's lease epoch; a link serves only that lease or
                    \*         a later one of the same continuity
    FixDeadLease,   \* H6-11: a link signed under a lease below its Cell's continuity_epoch is dead (admission,
                    \*        +1, walk, batches); Offers carry the source's proof; the sweep re-certifies by Resolve
    FixStoreGate,   \* H6-12b: the store accepts no batch of a lease before its sweep result, and the sweep reads
                    \*         the fenced lease's last batch by lease (CheckpointLatest{cell, lease_epoch})
    FixSweepPending, \* H6-10: an uncommitted arrival counts only with one end of its pair fenced; live pairs are
                    \*        not swept (neither evidence nor loser)
    Arriving,       \* H6-2 as ruled: the target is ARRIVING (provisional) until it holds the Commit: no
                    \*       announcement, no onward Offer, no acknowledgement; holder of record at the Commit;
                    \*       the sweep sees a Commit only where a report or batch carries it
    RefuteCommit,   \* H6-5 as ruled: the claim's link counts; only a Commit (same continuity) or a newer Resolve
                    \*       refutes, and the walk continues along the refuting link
    FixNack,        \* H6-9 as ruled: every sweep action is compare-and-set against the reported state; a
                    \*       mismatch is a nack, the cm withdraws the Activate and decides e again
    FixRefuseWindow, \* H6-1 as ruled: a source believes a Refused only within 8 s of its Offer
    \* (H6-8, equivocation: C5 restated as NoDuplicateWithoutProof; detection under WithDetect.)
    \* ---- rules of revision 4.3: FALSE = as in revision 4.2, TRUE = as ruled ----
    SkipDeadProof,  \* N1-1: the store leaves out a record that is not carried and whose proof is dead (no security
                    \*       event) and commits the rest; rev 4.2 refused the batch
    CarriedByEpoch, \* N1-1 text: a record is "carried" when its (entity, epoch) is in the Cell's previous batch
                    \*       (as a record or that Cell's Offer copy at that k); the wave-5 model had "previous batch
                    \*       holds nothing about e"
    ReopenSweep,    \* N1-2, N1-3 "settled before closed": a sweep decision stays open, keeping the fenced leases'
                    \*       batches, until e is again in a committed batch of a current lease at >= the decided
                    \*       epoch as a complete record or its holder's own Offer copy; a fence before that
                    \*       re-decides e together with the new one (needs FixNack and WithCkpt)
    EagerClose,     \* rev 4.3 reading of the closing: the cm closes the moment it observes the condition (the
                    \*       wave-5 model tested it only at the next fence)
    HolderNeed,     \* rev 4.3: the decided epoch is the Resolve's, else the kept holder's, else the highest verified
                    \*       (the wave-5 model: highest verified whenever no Resolve was signed)
    ColdKeeps,      \* rev 4.3 (run zW0): a cold start also reads the kept fenced-lease batches of an open decision
    Rebind,         \* rev 4.3 (N-A10): a receiver re-binds a verified holder to a later lease of the same continuity
                    \*       without a gap (never across a fence)
    ForgetIncoming, \* rev 4.3 (brief 9.2 items 9-10): a sweep Drop forgets the incoming RTJ entry of the entity it
                    \*       drops, and an ARRIVING winner activated by a Resolve forgets its uncommitted one, so a
                    \*       "passed" report always shows a link whose Commit the Cell held
    \* ---- revision 4.4 (A5's two sweep deviations, accepted provisionally; handoff/wave8/CA-tla-watch-brief.md) ----
    WatchDue,       \* A5 (b), rev 4.3 9.2 item 5 narrowed: an open decision is decided again only by a sweep that
                    \*       fences a Cell of its watch set W (or any sweep when W is empty); another sweep decides
                    \*       e from its own evidence and the open entry's batches stay kept (Unsettled::due/keep_more).
                    \*       FALSE: every fence re-decides (rev 4.3)
    SentMode        \* the earlier decision's Activates at a re-deciding fence: "withdraw" = all withdrawn (rev 4.3
                    \*       model; a real cm cannot recall a sent frame), "stick" = A5: an Activate already sent to a
                    \*       Cell the new sweep does not fence keeps e with its run (the new sweep does not decide e),
                    \*       "apply" = sent Activates still apply and the new sweep decides anyway (mutant mW2)

ASSUME Byz \in Cells \cup {NoCell}
ASSUME C0 \in Cells
ASSUME NoCell \notin Cells
ASSUME Arriving => FixCommit
ASSUME RefuteCommit => FixClaim
ASSUME FixNack => FixSweepCAS
ASSUME ReopenSweep => FixNack
ASSUME WithRelay => (Arriving /\ FixAttempt)
ASSUME WithDetect => (Arriving /\ FixAttempt)
ASSUME (EagerClose \/ HolderNeed \/ ColdKeeps) => ReopenSweep
ASSUME (SkipDeadProof \/ CarriedByEpoch) => FixDeadLease
ASSUME ReportScope => Arriving
ASSUME WatchDue \in BOOLEAN /\ SentMode \in {"withdraw", "stick", "apply"}
ASSUME (WatchDue \/ SentMode # "withdraw") => ReopenSweep

Receivers == Cells \cup Obs
Epochs    == 0..MaxEpoch
Leases    == 1..(MaxLease + 1)
Pairs     == {p \in Cells \X Cells : p[1] # p[2]}

(* ------------------------------------------------------------------------ *)
(* Signed artefacts.                                                         *)
(* Offer digest (A3): entity, k, source cell + lease, target cell + lease    *)
(* (tl; 0 unless BindTargetLease), decision id, attempt n (0 unless          *)
(* FixAttempt).                                                              *)
(* ------------------------------------------------------------------------ *)
NoOffer == [k |-> 0, src |-> NoCell, sl |-> 0, tgt |-> NoCell, tl |-> 0, dec |-> 0, n |-> 0]
NoRes   == [ep |-> 0, w |-> NoCell, wl |-> 0, id |-> 0]

\* Inbound links / AuthorityChanged links. t in {"fresh","offer","dec","resolve"}.
Lnk(t, o, r) == [t |-> t, o |-> o, r |-> r]
FreshL       == Lnk("fresh", NoOffer, NoRes)
OfferL(o)    == Lnk(IF o.dec = 0 THEN "offer" ELSE "dec", o, NoRes)
DecL(id)     == Lnk("dec", [NoOffer EXCEPT !.dec = id], NoRes)   \* a bare decision id (design text)
ResL(r)      == Lnk("resolve", NoOffer, r)

NoView   == [known |-> FALSE, ep |-> 0, h |-> NoCell, hl |-> 0]
NoWalk   == [on |-> FALSE, cur |-> NoCell, need |-> 0, off |-> NoView, hops |-> 0]
\* A batch record. arr: the Cell held e ARRIVING (its proof is the bare Offer, no Commit yet).
NoRec    == [has |-> FALSE, ep |-> 0, inb |-> FreshL, lin |-> {}, arr |-> FALSE]
NoBatch  == [le |-> 0, rec |-> NoRec, copies |-> {}]
\* What a Cell looked like when it reported (FixNack compares it on arrival of a sweep action).
NoneSnap == [st |-> "none", ep |-> 0, out |-> NoOffer, io |-> NoOffer]

VARIABLES
    alive,      \* alive[c]: a worker runs Cell c under its current lease
    lease,      \* lease[c]: the cm's committed lease epoch of Cell c
    cont,       \* cont[c]: continuity_epoch of Cell c (raised by every grant after a fence; kept by a resume)
    phase,      \* phase[c] in {"normal","recovering"} (a replacement waits for its sweep result)
    st,         \* st[c] in {"none","arriving","active","offering"}: e in Cell c
    ep,         \* ep[c]: e's authority_epoch in c
    inb,        \* inb[c]: e's proof in c (its inbound link)
    lin,        \* lin[c]: e's lineage in c (Offers that brought it here)
    out,        \* out[c]: the Offer c is making (st = "offering")
    otl,        \* otl[c]: the target's lease when out[c] was sent
    win,        \* win[c]: the source still believes a Refused for out[c] (FixRefuseWindow: the 8 s window)
    natt,       \* natt[c]: Offer attempts made by c
    fwd,        \* fwd[c]: forwarding entry after a Commit / Accept (Moved answers)
    rtj,        \* rtj[c]: retained outgoing Offer copies
    rin,        \* rin[c]: incoming RTJ entries (accepted Offers)
    view,       \* view[r]: r's last verified (epoch, holder, holder lease); known = FALSE: unknown (gap)
    fetch,      \* fetch[r]: r has an outstanding AuthorityFetch
    clm,        \* clm[r]: the Offer of the claim r's fetch carries (RefuteCommit), or NoOffer
    seen,       \* seen[r]: Resolve decision ids r has accepted
    chan,       \* chan[<<a,b>>]: FIFO bus link a -> b
    rel,        \* rel[c]: cell-manager relay results in flight to c (control plane, lossy)
    ann,        \* ann[r]: AuthorityChanged messages in flight to r (lossy)
    walk,       \* walk[r]: the cm's chain walk answering r's fetch
    recs,       \* recs[r]: AuthorityRecords in flight to r
    ckpt,       \* ckpt[c]: c's latest committed checkpoint batch
    sweep,      \* the A4 sweep in progress (on), or the last one (FixNack keeps F and the batches it read)
    sres,       \* sres[c]: sweep results in flight to c (reliable, any delay)
    offers,     \* every Offer an honest Cell signed (the Byzantine can sign ByzOwn at will)
    commits,    \* every Commit an honest source signed (FixCommit)
    resolves,   \* every Resolve the cm signed
    decs,       \* every teleport decision the cm signed
    nextId,     \* next cm decision id
    legit,      \* ghost: <<epoch, cell, lease>> legitimately established holders
    gone,       \* ghost: <<epoch, cell, lease>> holders that legitimately gave e away
    cancelled,  \* ghost: honest Offers whose source took e back (Refused, or re-activated by a Resolve)
    flags,      \* ghost: equivocation seen, stale cm certificate, Byzantine evidence won, honest holder's
                \*        certificate refuted, honest batch refused, equivocation detected
    byzSeen,    \* ghost: Byzantine Offers / Commits ([o, c]) that reached an honest party (WithDetect)
    crashes,    \* worker crashes so far
    worlds,     \* whole-world crashes so far
    resumes     \* intact resumes so far

vars == <<alive, lease, cont, phase, st, ep, inb, lin, out, otl, win, natt, fwd, rtj, rin, view, fetch, clm, seen,
          chan, rel, ann, walk, recs, ckpt, sweep, sres, offers, commits, resolves, decs, nextId,
          legit, gone, cancelled, flags, byzSeen, crashes, worlds, resumes>>

cellVars == <<st, ep, inb, lin, out, otl, natt, fwd, rtj, rin>>
obsVars  == <<view, fetch, seen>>
cmVars   == <<alive, lease, phase, sweep, sres, resolves, decs, nextId, crashes, worlds>>
ghost    == <<offers, commits, legit, gone, cancelled, flags>>
newVars  == <<cont, win, rel, clm, byzSeen, resumes>>

(* ------------------------------------------------------------------------ *)
(* Helpers                                                                   *)
(* ------------------------------------------------------------------------ *)
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Up(c)  == alive[c]
IsByz(c)      == Byz # NoCell /\ c = Byz /\ lease[c] = ByzLease   \* the Byzantine node holds c now
HonestCell(c) == ~IsByz(c)
ByzUp         == Byz # NoCell /\ IsByz(Byz) /\ Up(Byz)
LeaseOK(c, l) == lease[c] = l                          \* receivers' lease check on a frame (B4, B7)
TL(b)         == IF BindTargetLease THEN lease[b] ELSE 0 \* the target lease epoch an Offer names
\* A link naming Cell x's lease tl serves x at lease cur: tl itself or a later lease of the same continuity.
TgtServes(x, tl, cur) == cont[x] <= tl /\ tl <= cur
\* FixDeadLease: a link signed under a lease below its source Cell's continuity_epoch is dead.
Dead(l)       == l.t \in {"offer", "dec"} /\ l.o.sl < cont[l.o.src]
LiveLink(l)   == ~FixDeadLease \/ ~Dead(l)
HeldLink(c)   == IF inb[c].t \in {"offer", "dec"} THEN {inb[c].o} ELSE {}
\* A resumed holder is the same holder: a triple counts if its Cell's later lease of the same continuity matches.
LegitT(t) == t \in legit \/ \E u \in legit : u[1] = t[1] /\ u[2] = t[2] /\ TgtServes(t[2], u[3], t[3])
GoneT(t)  == t \in gone \/ \E u \in gone : u[1] = t[1] /\ u[2] = t[2] /\ TgtServes(t[2], u[3], t[3])

\* Offers the Byzantine node can sign at will (its key, any k, any target; attempt numbers under WithDetect).
ByzN   == IF WithDetect THEN 1..MaxAttempt ELSE {0}
ByzOwn == IF Byz = NoCell THEN {}
          ELSE [k : Epochs, src : {Byz}, sl : {ByzLease}, tgt : Cells \ {Byz},
                tl : IF BindTargetLease THEN 1..(MaxLease + 1) ELSE {0}, dec : {0}, n : ByzN]
ByzSignedOffer(o) == Byz # NoCell /\ o.src = Byz /\ o.sl = ByzLease

Signed(o)    == o \in offers \/ o \in ByzOwn            \* a valid source signature exists
Committed(o) == o \in commits \/ o \in ByzOwn           \* a valid source Commit exists (or can, for Byz)
                \/ (ByzSignedOffer(o) /\ \E s \in byzSeen : s.c /\ s.o = o)  \* (Arriving) a Byzantine Commit took effect
PairProof(o) == IF FixCommit THEN Committed(o) ELSE Signed(o)

\* A decision bound to the transferring pair and epoch (FixDecision / proofs).
DecBinds(o) == \E d \in decs : d.id = o.dec /\ d.src = o.src /\ d.sl = o.sl /\ d.k = o.k /\ d.tgt = o.tgt

\* fl: the sender's lease epoch (B7); tl: the lease epoch of the receiver it is addressed to; pf: the proof an
\* Offer carries (FixDeadLease).
MsgP(ty, o, k, fl, l, tl, pf) == [ty |-> ty, o |-> o, k |-> k, fl |-> fl, lin |-> l, tl |-> tl, pf |-> pf]
Msg(ty, o, k, fl, l, tl) == MsgP(ty, o, k, fl, l, tl, FreshL)
\* LeaseAddressed: a frame for an earlier lease of the receiving Cell never reaches its replacement.
ForMe(m, b) == ~LeaseAddressed \/ m.tl = lease[b]
Send(a, b, m) == chan' = [chan EXCEPT ![<<a, b>>] = Append(@, m)]
\* At-most-once send that is dropped when the bounded queue is full (B3 allows the loss).
SendOrLose(a, b, m) == IF Len(chan[<<a, b>>]) < MaxChan THEN Append(chan[<<a, b>>], m) ELSE chan[<<a, b>>]

\* What an Accept / Have / Refused / Query names: (e, k) as designed; the exact attempt with FixAttempt.
AnsId(o) == IF FixAttempt THEN o ELSE NoOffer
Answers1(m, o) == FixAttempt => m.o = o

Observer(r) == r \in Obs \/ (r \in Cells /\ HonestCell(r) /\ Up(r))

\* AuthorityChanged{e, ep, holder = from, previous, link} to every live observer but the sender.
Announce(from, e2, prev, link) ==
    ann' = [r \in Receivers |->
              IF r = from \/ ~Observer(r) THEN ann[r]
              ELSE ann[r] \cup {[from |-> from, fl |-> lease[from], ep |-> e2, prev |-> prev, link |-> link]}]

(* ------------------------------------------------------------------------ *)
(* A3 third-party rule (ADR-0002 D9 receiver table; vn_repl::authority).     *)
(* Result: [v |-> new view, gap |-> BOOLEAN, sid |-> Resolve id accepted,    *)
(*          cl |-> the claim's Offer the fetch carries (RefuteCommit)]      *)
(* ------------------------------------------------------------------------ *)
Keep(r)    == [v |-> view[r], gap |-> FALSE, sid |-> 0, cl |-> NoOffer]
Gap(r)     == [v |-> [view[r] EXCEPT !.known = FALSE], gap |-> TRUE, sid |-> 0, cl |-> NoOffer]
GapC(r, m) == [Gap(r) EXCEPT !.cl = IF RefuteCommit /\ m.link.t \in {"offer", "dec"} THEN m.link.o ELSE NoOffer]
Acc(m, s)  == [v |-> [known |-> TRUE, ep |-> m.ep, h |-> m.from, hl |-> m.fl], gap |-> FALSE, sid |-> s,
               cl |-> NoOffer]

\* A3 (ii) decision link. Design: the decision names (entity, sender) (verify_decision(d, entity, holder)).
\* FixDecision: the link is the source's committed Offer carrying the decision, bound to the pair and epoch.
DecOK(r, m) ==
    LET o == m.link.o IN
    IF FixDecision
    THEN /\ PairProof(o) /\ DecBinds(o)
         /\ o.tgt = m.from /\ o.src = view[r].h /\ o.sl = view[r].hl /\ o.k = view[r].ep
         /\ (BindTargetLease => TgtServes(m.from, o.tl, m.fl))
    ELSE \E d \in decs : d.id = o.dec /\ d.tgt = m.from

ApplyAC(r, m) ==
    LET v == view[r] IN
    IF ~LeaseOK(m.from, m.fl) THEN Keep(r)                                 \* stale lease: dropped
    ELSE IF m.link.t = "resolve" THEN
        LET R == m.link.r IN
        IF /\ R \in resolves /\ R.w = m.from /\ TgtServes(m.from, R.wl, m.fl) /\ R.ep = m.ep
           /\ R.ep > v.ep /\ R.id \notin seen[r]
        THEN Acc(m, R.id) ELSE GapC(r, m)                                   \* failed Resolve: event + gap
    ELSE IF ~v.known THEN GapC(r, m)
    ELSE IF m.ep < v.ep THEN Keep(r)
    ELSE IF m.ep = v.ep THEN (IF v.h = m.from THEN Keep(r) ELSE GapC(r, m))
    ELSE IF m.ep > v.ep + 1 THEN GapC(r, m)
    ELSE IF m.prev # v.h THEN GapC(r, m)
    ELSE IF m.link.t = "offer" THEN
        LET o == m.link.o IN
        IF ~PairProof(o) \/ ~LiveLink(m.link) THEN GapC(r, m)              \* invalid or dead link
        ELSE IF \/ o.tgt # m.from \/ o.src # v.h \/ o.k # v.ep
                \/ (BindTargetLease /\ ~TgtServes(m.from, o.tl, m.fl)) THEN GapC(r, m)   \* A3.link
        ELSE IF o.sl # v.hl THEN GapC(r, m)                                 \* previous holder re-granted
        ELSE Acc(m, 0)
    ELSE IF m.link.t = "dec" THEN
        IF DecOK(r, m) /\ LiveLink(m.link) THEN Acc(m, 0) ELSE GapC(r, m)  \* bounds only, no reachability
    ELSE GapC(r, m)

SetView(r, res) ==
    /\ view' = [view EXCEPT ![r] = res.v]
    /\ fetch' = [fetch EXCEPT ![r] = @ \/ res.gap]
    /\ seen' = [seen EXCEPT ![r] = IF res.sid = 0 THEN @ ELSE @ \cup {res.sid}]
    /\ clm' = [clm EXCEPT ![r] = IF res.cl # NoOffer THEN res.cl ELSE @]

(* ------------------------------------------------------------------------ *)
(* Initial state: e spawned and checkpointed in C0 at epoch 0, lease 1.      *)
(* ------------------------------------------------------------------------ *)
NoSnaps == [c \in Cells |-> NoneSnap]
NoBks   == [c \in Cells |-> {}]   \* per Cell: the set of fenced-lease batches a sweep read
\* Rev 4.4 fields (all empty unless WatchDue or SentMode # "withdraw"): W the open decision's watch set; kF / kb the
\* open entry's kept Cells and batches that are NOT evidence of the decision being made (a sweep that does not
\* re-decide the entry); bz the Cells an earlier decision's Activate was already sent to when this sweep fenced.
NoSweep == [on |-> FALSE, F |-> {}, reports |-> {}, reported |-> {}, cold |-> FALSE, snap |-> NoSnaps, bk |-> NoBks,
            need |-> 0, W |-> {}, kF |-> {}, kb |-> NoBks, bz |-> {}]

Init ==
    /\ alive    = [c \in Cells |-> TRUE]
    /\ lease    = [c \in Cells |-> 1]
    /\ cont     = [c \in Cells |-> 1]
    /\ phase    = [c \in Cells |-> "normal"]
    /\ st       = [c \in Cells |-> IF c = C0 THEN "active" ELSE "none"]
    /\ ep       = [c \in Cells |-> 0]
    /\ inb      = [c \in Cells |-> FreshL]
    /\ lin      = [c \in Cells |-> {}]
    /\ out      = [c \in Cells |-> NoOffer]
    /\ otl      = [c \in Cells |-> 0]
    /\ win      = [c \in Cells |-> TRUE]
    /\ natt     = [c \in Cells |-> 0]
    /\ fwd      = [c \in Cells |-> NoOffer]
    /\ rtj      = [c \in Cells |-> {}]
    /\ rin      = [c \in Cells |-> {}]
    /\ view     = [r \in Receivers |-> [known |-> TRUE, ep |-> 0, h |-> C0, hl |-> 1]]
    /\ fetch    = [r \in Receivers |-> FALSE]
    /\ clm      = [r \in Receivers |-> NoOffer]
    /\ seen     = [r \in Receivers |-> {}]
    /\ chan     = [p \in Pairs |-> <<>>]
    /\ rel      = [c \in Cells |-> {}]
    /\ ann      = [r \in Receivers |-> {}]
    /\ walk     = [r \in Receivers |-> NoWalk]
    /\ recs     = [r \in Receivers |-> {}]
    /\ ckpt     = [c \in Cells |-> [le |-> 1,
                     rec |-> IF c = C0 THEN [NoRec EXCEPT !.has = TRUE] ELSE NoRec,
                     copies |-> {}]]
    /\ sweep    = NoSweep
    /\ sres     = [c \in Cells |-> <<>>]
    /\ offers   = {}
    /\ commits  = {}
    /\ resolves = {}
    /\ decs     = {}
    /\ nextId   = 1
    /\ legit    = {<<0, C0, 1>>}
    /\ gone     = {}
    /\ cancelled = {}
    /\ flags    = [equiv |-> FALSE, badcert |-> FALSE, byzwin |-> FALSE, blocked |-> FALSE,
                   hrefused |-> FALSE, detected |-> FALSE]
    /\ byzSeen  = {}
    /\ crashes  = 0
    /\ worlds   = 0
    /\ resumes  = 0

\* No sweep is deciding, and (FixNack) none has results in flight that a nack could reopen.
SweepIdle == ~sweep.on /\ (FixNack => \A c \in Cells : sres[c] = <<>>)
NotActivate(a) == a.kind # "activate"

(* ======================================================================== *)
(* Transfer machine (ADR-0003 D7). The Byzantine Cell may also run these     *)
(* honest steps; its extra powers are in the Byzantine section.              *)
(* ======================================================================== *)

\* Source side of a new Offer o from a to b (shared by crossings and teleports). The Offer carries a's
\* proof for k (FixDeadLease) and its lineage.
OfferOut(a, b, o) ==
    /\ natt' = [natt EXCEPT ![a] = @ + 1]
    /\ st'   = [st EXCEPT ![a] = "offering"]
    /\ out'  = [out EXCEPT ![a] = o]
    /\ otl'  = [otl EXCEPT ![a] = lease[b]]
    /\ win'  = [win EXCEPT ![a] = TRUE]
    /\ rtj'  = [rtj EXCEPT ![a] = IF WithCkpt THEN @ \cup {o} ELSE @]
    /\ offers' = offers \cup {o}
    /\ Send(a, b, MsgP("offer", o, o.k, lease[a], lin[a], lease[b], IF FixDeadLease THEN inb[a] ELSE FreshL))

\* Only an ACTIVE entity is offered: an ARRIVING one (Arriving) has no Commit yet. Without Arriving, the patch's
\* reading of "no onward Offer before the Commit" (FixSweepPending) is the same rule on the merged state.
Offerable(a) == st[a] = "active"
CanOffer(a, b) ==
    /\ Up(a) /\ phase[a] = "normal" /\ Offerable(a) /\ a # b
    /\ ((FixSweepPending /\ FixCommit /\ ~Arriving /\ inb[a].t \in {"offer", "dec"}) => Committed(inb[a].o))
    /\ ep[a] < MaxEpoch /\ natt[a] < MaxAttempt
    /\ Len(chan[<<a, b>>]) < MaxChan

\* A (ACTIVE @k) crosses past H: OFFERING, RTJ_out(copy), Offer{e, k, sig_A} -> B.
StartOffer(a, b) ==
    /\ CanOffer(a, b)
    /\ OfferOut(a, b, [k |-> ep[a], src |-> a, sl |-> lease[a], tgt |-> b, tl |-> TL(b), dec |-> 0,
                       n |-> IF FixAttempt THEN natt[a] + 1 ELSE 0])
    /\ UNCHANGED <<ep, inb, lin, fwd, rin, obsVars, ann, walk, recs, ckpt, cmVars, commits, legit, gone, cancelled,
                   flags, cont, rel, clm, byzSeen, resumes>>

\* A discontinuous move (teleport / PlaceDecision): the cm signs a decision for e into b (it records the
\* source, its lease and k too; the design's receivers check only (entity, target)).
StartTeleport(a, b) ==
    /\ WithTeleport
    /\ CanOffer(a, b) /\ nextId <= MaxIds
    /\ decs' = decs \cup {[id |-> nextId, tgt |-> b, src |-> a, sl |-> lease[a], k |-> ep[a]]}
    /\ nextId' = nextId + 1
    /\ OfferOut(a, b, [k |-> ep[a], src |-> a, sl |-> lease[a], tgt |-> b, tl |-> TL(b), dec |-> nextId,
                       n |-> IF FixAttempt THEN natt[a] + 1 ELSE 0])
    /\ UNCHANGED <<ep, inb, lin, fwd, rin, obsVars, ann, walk, recs, ckpt, alive, lease, phase, sweep, sres,
                   resolves, crashes, worlds, commits, legit, gone, cancelled, flags, cont, rel, clm, byzSeen,
                   resumes>>

\* B's admission (A3: an Offer counts only from e's current authority in B's verified view, addressed to B's
\* current lease; geometry and deferred admission are the nondeterministic choice between this and Refused).
OfferAdmissible(a, b, m) ==
    LET o == m.o IN
    /\ LeaseOK(a, m.fl)
    /\ st[b] = "none" /\ phase[b] = "normal"
    /\ o.src = a /\ o.tgt = b /\ o.tl = TL(b)
    /\ view[b].known /\ view[b].h = a /\ view[b].hl = o.sl /\ view[b].ep = o.k
    /\ o.k < MaxEpoch

\* B takes e @k+1 with the Offer as its proof.
\* Without Arriving (delivered model): ACTIVE at once; an honest acceptance is legitimate at once; a Byzantine
\* source's Offer accepted by an honest Cell means the Byzantine gave e away at k.
\* Arriving (ruled): ARRIVING, provisional: no view change, nothing legitimate until the Commit (CommitArrive);
\* the lineage keeps only committed links, so the Offer joins it at the Commit.
AcceptOffer(b, m) ==
    LET o == m.o
        k1 == o.k + 1 IN
    /\ ep'   = [ep EXCEPT ![b] = k1]
    /\ inb'  = [inb EXCEPT ![b] = OfferL(o)]
    /\ rin'  = [rin EXCEPT ![b] = @ \cup {o}]
    /\ IF Arriving
       THEN /\ st'  = [st EXCEPT ![b] = "arriving"]
            /\ lin' = [lin EXCEPT ![b] = IF Lineage THEN m.lin ELSE {}]
            /\ UNCHANGED <<view, legit, gone, flags>>
       ELSE /\ st'   = [st EXCEPT ![b] = "active"]
            /\ lin'  = [lin EXCEPT ![b] = IF Lineage THEN m.lin \cup {o} ELSE {o}]
            /\ view' = [view EXCEPT ![b] = [known |-> TRUE, ep |-> k1, h |-> b, hl |-> lease[b]]]
            /\ legit' = IF HonestCell(b) THEN legit \cup {<<k1, b, lease[b]>>} ELSE legit
            /\ gone' = IF HonestCell(b) /\ ByzSignedOffer(o) THEN gone \cup {<<o.k, Byz, ByzLease>>} ELSE gone
            /\ flags' = IF HonestCell(b) /\ ByzSignedOffer(o) /\ <<o.k, Byz, ByzLease>> \in gone
                        THEN [flags EXCEPT !.equiv = TRUE] ELSE flags

\* Ghost (Arriving): the Byzantine node's Commit for its Offer o to honest Cell x took effect (x received it, or
\* the cm used it to certify x): x holds e legitimately, the Byzantine node gave e away at o.k, and a second,
\* different Offer whose Commit took effect at the same (e, k, lease) is equivocation. byzSeen records Commits
\* that took effect (and, WithDetect, released Offers).
ByzReleased(o) == \E s \in byzSeen : s.c /\ s.o = o
ByzGaveAway(x, o) ==
    /\ legit' = legit \cup {<<o.k + 1, x, lease[x]>>}
    /\ gone' = gone \cup {<<o.k, Byz, ByzLease>>}
    /\ flags' = IF \E s \in byzSeen : s.c /\ s.o.k = o.k /\ s.o # o THEN [flags EXCEPT !.equiv = TRUE] ELSE flags
    /\ byzSeen' = byzSeen \cup {[o |-> o, c |-> TRUE]}

\* Arriving: B holds the Commit for its arrival o: ACTIVE, holder of record, announces with the committed link.
CommitArrive(b, o) ==
    /\ st'   = [st EXCEPT ![b] = "active"]
    /\ lin'  = [lin EXCEPT ![b] = IF Lineage THEN @ \cup {o} ELSE {o}]
    /\ view' = [view EXCEPT ![b] = [known |-> TRUE, ep |-> ep[b], h |-> b, hl |-> lease[b]]]
    /\ Announce(b, ep[b], o.src, OfferL(o))
    /\ IF ByzSignedOffer(o) /\ HonestCell(b)
       THEN ByzGaveAway(b, o)
       ELSE UNCHANGED <<legit, gone, flags, byzSeen>>

\* An ARRIVING entity is dropped without a trace (Cancelled, relay Discard).
Discard(b) ==
    /\ st'  = [st EXCEPT ![b] = "none"]
    /\ ep'  = [ep EXCEPT ![b] = 0]
    /\ inb' = [inb EXCEPT ![b] = FreshL]
    /\ lin' = [lin EXCEPT ![b] = {}]
    /\ rin' = [rin EXCEPT ![b] = @ \ {inb[b].o}]

RecvOffer(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "offer"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ Len(chan[<<b, a>>]) < MaxChan
    /\ LET m == Head(chan[<<a, b>>])
           rest == Tail(chan[<<a, b>>]) IN
       \/ \* admissible (the source's proof is not dead): ACTIVE / ARRIVING @k+1, Accept; AuthorityChanged only
          \* without FixCommit (FixCommit: after the source's Commit)
          /\ OfferAdmissible(a, b, m) /\ LiveLink(m.pf)
          /\ AcceptOffer(b, m)
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("accept", AnsId(m.o), m.o.k + 1, lease[b], {}, m.fl))]
          /\ IF FixCommit THEN UNCHANGED ann ELSE Announce(b, m.o.k + 1, a, OfferL(m.o))
          /\ UNCHANGED <<out, otl, natt, fwd, rtj, fetch, seen, byzSeen>>
       \/ \* a duplicate of the Offer it already accepted: repeat the Accept
          /\ st[b] # "none" /\ inb[b].o = m.o
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("accept", AnsId(m.o), ep[b], lease[b], {}, m.fl))]
          /\ UNCHANGED <<cellVars, obsVars, ann, legit, gone, flags, byzSeen>>
       \/ \* refused (not admissible, Defer, lease check failed, dead proof, unknown entity -> fetch)
          /\ ~(st[b] # "none" /\ inb[b].o = m.o)
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("refused", AnsId(m.o), m.o.k, lease[b], {}, m.fl))]
          /\ fetch' = [fetch EXCEPT ![b] = @ \/ (WithFetch /\ ~view[b].known)]
          /\ UNCHANGED <<cellVars, view, seen, ann, legit, gone, flags, byzSeen>>
    /\ UNCHANGED <<cmVars, walk, recs, ckpt, offers, commits, cancelled, cont, win, rel, clm, resumes>>

\* Source a gives e up for its outstanding attempt (the Commit point under FixCommit): OFFERING -> ABSENT,
\* forwarding entry. Its target is legitimate from here (a Byzantine target too).
SourceCommit(a) ==
    LET o == out[a] IN
    /\ st'  = [st EXCEPT ![a] = "none"]
    /\ fwd' = [fwd EXCEPT ![a] = o]
    /\ out' = [out EXCEPT ![a] = NoOffer]
    /\ view' = [view EXCEPT ![a] = [known |-> TRUE, ep |-> o.k + 1, h |-> o.tgt, hl |-> lease[o.tgt]]]
    /\ legit' = legit \cup {<<o.k + 1, o.tgt, lease[o.tgt]>>}
    /\ gone' = gone \cup {<<o.k, a, lease[a]>>}

\* Rules of a repeated Accept (hooks for the mutants): re-send the Commit for an attempt it committed; send
\* Cancelled for one that is neither outstanding nor committed while it holds e in any state.
ResendCommit(a, m) == m.o \in commits
CancelCond(a, m)   == st[a] # "none" /\ out[a] # m.o

\* A receives Accept{k+1, n} or Have{k+1, n} from its target. FixCommit: A signs a Commit over the accepted
\* Offer and sends it to B. WithRelay (ruled): an Accept for an attempt it committed gets the Commit again; an
\* Accept for an attempt that is neither outstanding nor committed, while A holds e in any state, gets Cancelled.
RecvAccept(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "accept"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ FixCommit => Len(chan[<<a, b>>]) < MaxChan
    /\ LET m == Head(chan[<<b, a>>])
           rest == Tail(chan[<<b, a>>]) IN
       IF /\ st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k + 1
          /\ Answers1(m, out[a]) /\ LeaseOK(b, m.fl)
       THEN /\ SourceCommit(a)
            /\ IF FixCommit
               THEN /\ commits' = commits \cup {out[a]}
                    /\ chan' = [chan EXCEPT ![<<b, a>>] = rest,
                                            ![<<a, b>>] = Append(@, Msg("commit", out[a], m.k, lease[a], {}, m.fl))]
               ELSE /\ chan' = [chan EXCEPT ![<<b, a>>] = rest]
                    /\ UNCHANGED commits
            /\ UNCHANGED <<ep, inb, lin, otl, natt, rtj, rin>>
       ELSE IF WithRelay /\ LeaseOK(b, m.fl) /\ m.o.src = a /\ ResendCommit(a, m)
       THEN /\ chan' = [chan EXCEPT ![<<b, a>>] = rest,
                                    ![<<a, b>>] = Append(@, Msg("commit", m.o, m.k, lease[a], {}, m.fl))]
            /\ UNCHANGED <<cellVars, view, commits, legit, gone>>
       ELSE IF WithRelay /\ LeaseOK(b, m.fl) /\ m.o.src = a /\ CancelCond(a, m)
       THEN /\ chan' = [chan EXCEPT ![<<b, a>>] = rest,
                                    ![<<a, b>>] = Append(@, Msg("cancelled", m.o, m.o.k, lease[a], {}, m.fl))]
            /\ UNCHANGED <<cellVars, view, commits, legit, gone>>
       ELSE /\ chan' = [chan EXCEPT ![<<b, a>>] = rest]
            /\ UNCHANGED <<cellVars, view, commits, legit, gone>>
    /\ UNCHANGED <<cmVars, fetch, seen, ann, walk, recs, ckpt, offers, cancelled, flags, newVars>>

\* FixCommit only: B receives the source's Commit. Arriving: ARRIVING -> ACTIVE and announce (sender lease
\* current). Without Arriving (delivered): B is already ACTIVE and only announces now.
RecvCommit(a, b) ==
    /\ FixCommit
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "commit"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ LET m == Head(chan[<<a, b>>]) IN
       /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
       /\ IF Arriving
          THEN IF st[b] = "arriving" /\ inb[b].o = m.o /\ LeaseOK(a, m.fl)
               THEN /\ CommitArrive(b, m.o)
                    /\ UNCHANGED <<ep, inb, out, otl, natt, fwd, rtj, rin, fetch, seen>>
               ELSE UNCHANGED <<cellVars, obsVars, ann, legit, gone, flags, byzSeen>>
          ELSE /\ IF st[b] = "active" /\ inb[b].o = m.o /\ ep[b] = m.o.k + 1 /\ LeaseOK(a, m.fl)
                  THEN Announce(b, ep[b], a, OfferL(m.o))
                  ELSE UNCHANGED ann
               /\ UNCHANGED <<cellVars, obsVars, legit, gone, flags, byzSeen>>
    /\ UNCHANGED <<cmVars, walk, recs, ckpt, offers, commits, cancelled, cont, win, rel, clm, resumes>>

\* WithRelay: Cancelled{e, k, n} discards an ARRIVING arrival of exactly that attempt; ACTIVE ignores it.
RecvCancelled(a, b) ==
    /\ WithRelay
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "cancelled"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ LET m == Head(chan[<<a, b>>]) IN
       /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
       /\ IF st[b] = "arriving" /\ inb[b].o = m.o /\ LeaseOK(a, m.fl)
          THEN Discard(b)
          ELSE UNCHANGED <<st, ep, inb, lin, rin>>
    /\ UNCHANGED <<out, otl, natt, fwd, rtj, cmVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* The source takes e back for its outstanding attempt: OFFERING -> ACTIVE @k; the RTJ entry is cancelled.
TakeBack(a) ==
    /\ st'  = [st EXCEPT ![a] = "active"]
    /\ rtj' = [rtj EXCEPT ![a] = @ \ {out[a]}]
    /\ out' = [out EXCEPT ![a] = NoOffer]
    /\ cancelled' = cancelled \cup {out[a]}

\* A receives Refused{k, n}. FixRefuseWindow: only while it still believes a Refused (within 8 s of the Offer).
RecvRefused(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "refused"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ LET m == Head(chan[<<b, a>>]) IN
       /\ chan' = [chan EXCEPT ![<<b, a>>] = Tail(@)]
       /\ IF /\ st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k
             /\ Answers1(m, out[a]) /\ LeaseOK(b, m.fl) /\ (FixRefuseWindow => win[a])
          THEN TakeBack(a)
          ELSE UNCHANGED <<st, rtj, out, cancelled>>
    /\ UNCHANGED <<cmVars, ep, inb, lin, otl, natt, fwd, rin, obsVars, ann, walk, recs, ckpt,
                   offers, commits, legit, gone, flags, newVars>>

\* FixRefuseWindow: the 8 s after the Offer pass (untimed: any time while OFFERING).
CloseWindow(a) ==
    /\ FixRefuseWindow /\ Up(a) /\ st[a] = "offering" /\ win[a]
    /\ win' = [win EXCEPT ![a] = FALSE]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost, cont, rel, clm, byzSeen, resumes>>

\* 500 ms without an answer: Query{k, n} on the same ordered link (repeatable; without WithRelay it also
\* stands in for the 1 s escalation, which ends the same way between live Cells).
SendQuery(a) ==
    /\ Up(a) /\ st[a] = "offering"
    /\ LET b == out[a].tgt IN
       /\ chan[<<a, b>>] = <<>>          \* at most one outstanding question (bounds the queue)
       /\ Send(a, b, Msg("query", AnsId(out[a]), out[a].k, lease[a], {}, otl[a]))
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* B answers Query{k, n}: Have(k+1, n) if it accepted that Offer (held now with it as its proof, or in its
\* incoming RTJ), else Refused. (A replacement answers only frames addressed to its own lease.)
RecvQuery(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "query"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ Len(chan[<<b, a>>]) < MaxChan
    /\ LET m == Head(chan[<<a, b>>])
           had == \E o \in rin[b] \cup (IF st[b] # "none" THEN HeldLink(b) ELSE {}) :
                     o.src = a /\ o.k = m.k /\ (FixAttempt => o = m.o) IN
       IF LeaseOK(a, m.fl)
       THEN chan' = [chan EXCEPT ![<<a, b>>] = Tail(@),
                                 ![<<b, a>>] = Append(@, IF had THEN Msg("accept", m.o, m.k + 1, lease[b], {}, m.fl)
                                                          ELSE Msg("refused", m.o, m.k, lease[b], {}, m.fl))]
       ELSE chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* WithRelay: an ARRIVING target repeats its Accept (every 8 ticks), addressed to the source lease the Offer names.
RepeatAccept(b) ==
    /\ WithRelay /\ Up(b) /\ st[b] = "arriving"
    /\ LET o == inb[b].o IN
       /\ Len(chan[<<b, o.src>>]) < MaxChan
       /\ Send(b, o.src, Msg("accept", o, o.k + 1, lease[b], {}, o.sl))
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* WithExpiry: an incoming RTJ entry expires 12 s after the arrival, once e is no longer held with it. Under
\* FixRefuseWindow 12 s after the Accept is later than 8 s after the Offer, so the source's window is closed.
\* Never between a crash and the end of its sweep (the retention covers C + TTL + sweep; with crashes it is used
\* only under ReportScope, crash-free configurations are unaffected by the guard).
NoCrashPending == ~sweep.on /\ \A d \in Cells : Up(d) /\ phase[d] = "normal"
ExpireRin(c) ==
    /\ WithExpiry /\ Up(c) /\ NoCrashPending
    /\ \E o \in rin[c] :
        /\ ~(st[c] # "none" /\ inb[c].o = o)
        /\ FixRefuseWindow => ~\E a \in Cells : st[a] = "offering" /\ out[a] = o /\ win[a]
        /\ rin' = [rin EXCEPT ![c] = @ \ {o}]
    /\ UNCHANGED <<cmVars, st, ep, inb, lin, out, otl, natt, fwd, rtj, obsVars, chan, ann, walk, recs, ckpt,
                   ghost, newVars>>

\* ReportScope: a lineage link is dropped 24 s after it was made (ADR-0003 D7 "Evidence"; untimed, never between a
\* crash and the end of its sweep). The proof's own link stays: the proof carries it with its Commit.
AgeLineage(c) ==
    /\ ReportScope /\ Up(c) /\ HonestCell(c) /\ NoCrashPending
    /\ \E o \in lin[c] :
        /\ ~(inb[c].t \in {"offer", "dec"} /\ inb[c].o = o)
        /\ lin' = [lin EXCEPT ![c] = @ \ {o}]
    /\ UNCHANGED <<cmVars, st, ep, inb, out, otl, natt, fwd, rtj, rin, obsVars, chan, ann, walk, recs, ckpt,
                   ghost, newVars>>

\* B3: at-most-once. Any queued message may be lost; FIFO order of the rest is kept.
LoseChan(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>>
    /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* Frames to a dead worker, or (LeaseAddressed) to an earlier lease of the Cell, are gone.
DrainDead(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>>
    /\ ~Up(b) \/ (LeaseAddressed /\ Head(chan[<<a, b>>]).tl # lease[b])
    /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

(* ======================================================================== *)
(* Escalation and the cell-manager relay (WithRelay; ADR-0003 D7 Timeouts):  *)
(* between two live Cells the cm only asks the other side and hands over     *)
(* what it signed or states. The ask/answer is atomic (the other side's      *)
(* state at its receipt); the result may arrive any time later, or never.    *)
(* ======================================================================== *)
TargetHas(b, o) == (st[b] # "none" /\ inb[b].o = o) \/ o \in rin[b]
TgtAnswer(b, o) == IF TargetHas(b, o) THEN "have" ELSE "refused"

\* Source OFFERING without an answer for 1 s: the cm asks the target. Arrival known -> Have to the source;
\* Unknown -> the equivalent of Refused. A target whose lease was superseded is left to that lease's sweep.
EscSource(a) ==
    /\ WithRelay /\ Up(a) /\ phase[a] = "normal" /\ st[a] = "offering" /\ rel[a] = {}
    /\ LET o == out[a]
           b == o.tgt IN
       /\ Up(b) /\ phase[b] = "normal" /\ TgtServes(b, otl[a], lease[b])
       /\ \E ans \in (IF IsByz(b) THEN {"have", "refused"} ELSE {TgtAnswer(b, o)}) :
            rel' = [rel EXCEPT ![a] = {[ty |-> ans, o |-> o]}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost, cont, win, clm, byzSeen,
                   resumes>>

\* Target ARRIVING without the Commit for 1 s: the cm asks the source. Moved with that Commit -> the Commit to
\* the target; still OFFERING that attempt -> nothing (the repeated Accept reaches it); anything else -> Discard.
SrcAnswer(a, o) ==
    IF IsByz(a) THEN {"commit", "discard"}
    ELSE IF o \in commits THEN {"commit"}
    ELSE IF st[a] = "offering" /\ out[a] = o THEN {}
    ELSE {"discard"}

EscTarget(b) ==
    /\ WithRelay /\ Up(b) /\ st[b] = "arriving" /\ rel[b] = {}
    /\ LET o == inb[b].o
           a == o.src IN
       /\ Up(a) /\ phase[a] = "normal" /\ TgtServes(a, o.sl, lease[a])
       /\ \E ans \in SrcAnswer(a, o) : rel' = [rel EXCEPT ![b] = {[ty |-> ans, o |-> o]}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost, cont, win, clm, byzSeen,
                   resumes>>

\* A relay result arrives. "refused" is the cm's statement, not the target's frame: the 8 s window does not
\* apply (otherwise a source whose Offer was lost would stay OFFERING for ever); it is safe because an
\* honest target keeps an arrival until its Commit or Cancelled (Arriving), and a late arrival gets Cancelled.
RecvRel(c) ==
    /\ WithRelay /\ Up(c)
    /\ \E m \in rel[c] :
        /\ rel' = [rel EXCEPT ![c] = @ \ {m}]
        /\ CASE m.ty = "have" /\ st[c] = "offering" /\ out[c] = m.o ->
                 /\ SourceCommit(c)
                 /\ commits' = commits \cup {m.o}
                 /\ chan' = [chan EXCEPT ![<<c, m.o.tgt>>] =
                                SendOrLose(c, m.o.tgt, Msg("commit", m.o, m.o.k + 1, lease[c], {}, otl[c]))]
                 /\ UNCHANGED <<ep, inb, lin, otl, natt, rtj, rin, ann, flags, byzSeen, cancelled>>
            [] m.ty = "refused" /\ st[c] = "offering" /\ out[c] = m.o ->
                 /\ TakeBack(c)
                 /\ UNCHANGED <<ep, inb, lin, otl, natt, fwd, rin, view, chan, ann, commits, legit, gone, flags,
                                byzSeen>>
            [] m.ty = "commit" /\ st[c] = "arriving" /\ inb[c].o = m.o ->
                 /\ CommitArrive(c, m.o)
                 /\ UNCHANGED <<ep, inb, out, otl, natt, fwd, rtj, rin, chan, commits, cancelled>>
            [] m.ty = "discard" /\ st[c] = "arriving" /\ inb[c].o = m.o ->
                 /\ Discard(c)
                 /\ UNCHANGED <<out, otl, natt, fwd, rtj, view, chan, ann, commits, legit, gone, flags, byzSeen,
                                cancelled>>
            [] OTHER -> UNCHANGED <<cellVars, view, chan, ann, commits, legit, gone, flags, byzSeen, cancelled>>
    /\ UNCHANGED <<cmVars, fetch, seen, walk, recs, ckpt, offers, cont, win, clm, resumes>>

LoseRel(c) ==
    /\ rel[c] # {}
    /\ rel' = [rel EXCEPT ![c] = {}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost, cont, win, clm, byzSeen, resumes>>

(* ======================================================================== *)
(* Observers: AuthorityChanged, staleness, the cm fetch and AuthorityRecord   *)
(* ======================================================================== *)
Holding(r) == r \in Cells /\ st[r] # "none"     \* a Cell's own entity is not judged by its view

RecvAnn(r) ==
    /\ Observer(r)
    /\ \E m \in ann[r] :
        /\ ann' = [ann EXCEPT ![r] = @ \ {m}]
        /\ IF Holding(r) THEN UNCHANGED <<obsVars, clm>> ELSE SetView(r, ApplyAC(r, m))
    /\ UNCHANGED <<cmVars, cellVars, chan, walk, recs, ckpt, ghost, cont, win, rel, byzSeen, resumes>>

LoseAnn(r) ==
    /\ \E m \in ann[r] : ann' = [ann EXCEPT ![r] = @ \ {m}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, walk, recs, ckpt, ghost, newVars>>

\* "> 2 s without an update" or any other gap: unknown, keep the last verified record, fetch.
Stale(r) ==
    /\ WithFetch /\ Observer(r) /\ view[r].known /\ ~Holding(r)
    /\ view' = [view EXCEPT ![r].known = FALSE]
    /\ fetch' = [fetch EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<cmVars, cellVars, seen, chan, ann, walk, recs, ckpt, ghost, newVars>>

\* Rebind (rev 4.3, N-A10, as implemented and ruled): a receiver whose verified record names holder x under lease L
\* re-binds it, without a gap, to x's current lease when that is a later lease of the same continuity (planned
\* migration, intact resume; it reads both from its partition-map mirror). Never across a fence: the continuity
\* changed, so the record keeps L and the next frame of x is a gap (fetch). Rev 4.2 kept L until a fetch.
RebindView(r) ==
    /\ Rebind /\ Observer(r) /\ view[r].known /\ view[r].h # NoCell
    /\ LET x == view[r].h IN
       /\ view[r].hl < lease[x] /\ cont[x] <= view[r].hl
       /\ view' = [view EXCEPT ![r].hl = lease[x]]
    /\ UNCHANGED <<cmVars, cellVars, fetch, seen, chan, ann, walk, recs, ckpt, ghost, newVars>>

\* The cm's latest Resolve for e (Resolve epochs strictly increase: max verified + 2).
LatestRes == IF resolves = {} THEN NoRes ELSE CHOOSE R \in resolves : \A R2 \in resolves : R2.ep <= R.ep
ResFloor  == LatestRes.ep

\* The cm starts a chain walk from r's anchor (last verified holder), or the creator for an unseen entity;
\* FixHolderProof (ruled): from the winner of its own latest Resolve when that is newer.
StartWalk(r) ==
    /\ WithFetch /\ Observer(r) /\ fetch[r] /\ ~walk[r].on /\ recs[r] = {}
    /\ LET anchor == IF view[r].h = NoCell THEN C0 ELSE view[r].h
           useRes == FixHolderProof /\ resolves # {} /\ LatestRes.ep > view[r].ep IN
       walk' = [walk EXCEPT ![r] =
                 [on |-> TRUE, cur |-> IF useRes THEN LatestRes.w ELSE anchor,
                  need |-> IF useRes THEN LatestRes.ep ELSE view[r].ep, off |-> NoView, hops |-> 0]]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, recs, ckpt, ghost, newVars>>

\* Proof that Cell x holds e at epoch k by link l (FixHolderProof; also the store's C6 check). A link that names
\* x's lease serves x's later leases of the same continuity (resume), never a lease from before a fence.
Proves(x, k, l) ==
    \/ (l.t = "fresh" /\ k = 0 /\ x = C0 /\ (BindTargetLease => cont[C0] <= 1))
    \/ (l.t \in {"offer", "dec"} /\ PairProof(l.o) /\ (l.t = "dec" => DecBinds(l.o))
        /\ l.o.tgt = x /\ k = l.o.k + 1 /\ (BindTargetLease => TgtServes(x, l.o.tl, lease[x])))
    \/ (l.t = "resolve" /\ l.r \in resolves /\ l.r.w = x /\ TgtServes(x, l.r.wl, lease[x]) /\ l.r.ep = k)

\* Links that could prove the Byzantine node's epoch (anything else fails Proves anyway).
ByzProofLinks ==
    {FreshL} \cup {OfferL(o) : o \in {o2 \in offers : o2.tgt = Byz}} \cup {ResL(R) : R \in {R2 \in resolves : R2.w = Byz}}

\* FixClaim, as proposed (RefuteCommit = FALSE): the claimant whose stream caused the gap is any honest live Cell
\* that holds e; the cm refutes a certificate for x at k if it shows x's own signed Offer at >= k.
Refuted(x, k) ==
    \E y \in Cells :
        /\ y # x /\ HonestCell(y) /\ Up(y) /\ st[y] # "none"
        /\ \E o \in lin[y] \cup HeldLink(y) :
              o.src = x /\ o.k >= k /\ Signed(o) /\ (BindTargetLease => TgtServes(x, o.sl, lease[x]))

\* RefuteCommit (ruled H6-5): evidence = the claim the fetch carries, plus the proofs and lineages of the
\* honest live holders (the holder's stream reaches the gateway that cares about e; "another answer"). Only a
\* Commit signed by x's lease (or the same continuity) at >= k refutes, or a Resolve above k naming another
\* winner; the walk continues along the refuting link.
ClaimEv(r, x) ==
    (IF clm[r] # NoOffer THEN {clm[r]} ELSE {})
    \cup UNION {lin[y] \cup HeldLink(y) : y \in {y2 \in Cells : y2 # x /\ HonestCell(y2) /\ Up(y2) /\ st[y2] # "none"}}
RefCommitted(o) == Committed(o)
RefLinks(r, x, k) ==
    {o \in ClaimEv(r, x) : o.src = x /\ o.k >= k /\ TgtServes(x, o.sl, lease[x]) /\ RefCommitted(o)}
RefRes(x, k) == {R \in resolves : R.ep > k /\ R.w # x}

\* FixHolderProof: a Holder or Offering answer must prove the epoch it claims with a proof that is not dead.
HolderOK(x, k, l) == FixHolderProof => (Proves(x, k, l) /\ LiveLink(l))

\* What Cell x answers to AuthorityQuery{e}: kind, epoch, the Offer it names, and its proof link. An ARRIVING
\* Cell answers Holder with its bare Offer; the cm counts it only with the Commit (from the source's Moved).
HonestAnswers(x) ==
    IF ~Up(x) THEN {[kind |-> "none", ep |-> 0, o |-> NoOffer, l |-> FreshL]}
    ELSE IF st[x] \in {"active", "arriving"} THEN {[kind |-> "holder", ep |-> ep[x], o |-> NoOffer, l |-> inb[x]]}
    ELSE IF st[x] = "offering" THEN {[kind |-> "offering", ep |-> ep[x], o |-> out[x], l |-> inb[x]]}
    ELSE IF fwd[x] # NoOffer THEN {[kind |-> "moved", ep |-> fwd[x].k + 1, o |-> fwd[x], l |-> FreshL]}
    ELSE {[kind |-> "unknown", ep |-> 0, o |-> NoOffer, l |-> FreshL]}

\* The Byzantine node: Holder at any epoch (with any link that could prove it, under FixHolderProof),
\* Moved / Offering naming any Offer it can sign, or Unknown.
ByzAnsLinks == IF FixHolderProof THEN ByzProofLinks ELSE {FreshL}
ByzAnswers ==
    {[kind |-> "holder", ep |-> k, o |-> NoOffer, l |-> l] : k \in Epochs, l \in ByzAnsLinks}
    \cup {[kind |-> "moved", ep |-> o.k + 1, o |-> o, l |-> FreshL] : o \in ByzOwn}
    \cup {[kind |-> "offering", ep |-> o.k, o |-> o, l |-> l] : o \in ByzOwn, l \in ByzAnsLinks}
    \cup {[kind |-> "unknown", ep |-> 0, o |-> NoOffer, l |-> FreshL]}

Answers(x) == IF IsByz(x) /\ Up(x) THEN ByzAnswers ELSE HonestAnswers(x)

\* The Byzantine node still legitimately holds e at some epoch it has not given away.
ByzHoldsNow == \E t \in legit \ gone : t[2] = Byz /\ t[3] = ByzLease

\* An honest live Cell that holds e as the current, legitimate holder of record at rec (nothing newer exists).
HonestCurrent(rec) ==
    /\ HonestCell(rec.h) /\ Up(rec.h) /\ st[rec.h] = "active" /\ ep[rec.h] = rec.ep /\ lease[rec.h] = rec.hl
    /\ LegitT(<<rec.ep, rec.h, rec.hl>>) /\ ~GoneT(<<rec.ep, rec.h, rec.hl>>)
    /\ \A R \in resolves : R.ep <= rec.ep

\* The cm signs an AuthorityRecord. Ghost: a record naming the Byzantine node at an epoch it has already
\* given away, while it holds e at no later epoch, means that receiver cannot converge (A3 liveness claim):
\* every later fetch walks from the same anchor and gets the same answer.
\* Ghost (Arriving): certifying an honest Cell whose proof is the Byzantine node's Offer means the cm holds that
\* Offer's Commit (a proof counts only with it): the Commit took effect (ByzGaveAway), whether or not the Cell has
\* received it yet.
Finish(r, rec) ==
    LET x  == rec.h
        l  == inb[x]
        rl == /\ Arriving /\ HonestCell(x) /\ st[x] # "none" /\ l.t \in {"offer", "dec"}
              /\ ByzSignedOffer(l.o) /\ l.o.k + 1 = rec.ep /\ ~ByzReleased(l.o)
        f1 == IF rec.h = Byz /\ rec.hl = ByzLease /\ <<rec.ep, Byz, ByzLease>> \in gone /\ ~ByzHoldsNow
              THEN [flags EXCEPT !.badcert = TRUE] ELSE flags IN
    /\ recs' = [recs EXCEPT ![r] = @ \cup {rec}]
    /\ walk' = [walk EXCEPT ![r] = NoWalk]
    /\ IF rl
       THEN /\ legit' = legit \cup {<<rec.ep, x, lease[x]>>}
            /\ gone' = gone \cup {<<l.o.k, Byz, ByzLease>>}
            /\ flags' = IF \E s \in byzSeen : s.c /\ s.o.k = l.o.k /\ s.o # l.o
                        THEN [f1 EXCEPT !.equiv = TRUE] ELSE f1
            /\ byzSeen' = byzSeen \cup {[o |-> l.o, c |-> TRUE]}
       ELSE /\ flags' = f1
            /\ UNCHANGED <<legit, gone, byzSeen>>

\* The walk ends without a record (FetchError): the receiver stays unknown and retries.
NoAnswer0(r) ==
    /\ walk' = [walk EXCEPT ![r] = NoWalk]
    /\ UNCHANGED <<recs, legit, gone, byzSeen>>
NoAnswer(r) == NoAnswer0(r) /\ UNCHANGED flags

Continue(r, w, cur, need) ==
    /\ walk' = [walk EXCEPT ![r] = [on |-> TRUE, cur |-> cur, need |-> need, off |-> NoView, hops |-> w.hops + 1]]
    /\ UNCHANGED <<recs, legit, gone, byzSeen>>

\* Certify rec (a proven Holder or the Offering fallback). Ghost: refuting the current honest holder of record
\* means the observer can never converge on it (NoBlockedCertificate).
Certify(r, rec, w) ==
    LET RL  == RefLinks(r, rec.h, rec.ep)
        RR  == RefRes(rec.h, rec.ep)
        ref == FixClaim /\ RefuteCommit /\ (RL # {} \/ RR # {}) IN
    IF ref THEN
         /\ flags' = IF HonestCurrent(rec) THEN [flags EXCEPT !.blocked = TRUE] ELSE flags
         /\ IF w.hops >= MaxHops THEN NoAnswer0(r)
            ELSE \/ \E o \in RL : Continue(r, w, o.tgt, o.k + 1)
                 \/ \E R \in RR : Continue(r, w, R.w, R.ep)
    ELSE IF FixClaim /\ ~RefuteCommit /\ Refuted(rec.h, rec.ep) THEN NoAnswer(r)
    ELSE IF FixHolderProof /\ rec.ep < ResFloor THEN NoAnswer(r)
    ELSE Finish(r, rec)

Fallback(r, w) == IF w.off.known THEN Certify(r, w.off, w) ELSE NoAnswer(r)

\* One hop of the walk (ADR-0003 D7; vn_cell_manager::bus::walk). Hops interleave with transfers.
WalkStep(r) ==
    /\ WithFetch /\ walk[r].on
    /\ LET w == walk[r]
           x == w.cur IN
       \E a \in Answers(x) :
          CASE a.kind = "holder" ->
                 IF a.ep < w.need \/ ~HolderOK(x, a.ep, a.l)
                 THEN Fallback(r, w)
                 ELSE Certify(r, [known |-> TRUE, ep |-> a.ep, h |-> x, hl |-> lease[x]], w)
            [] a.kind = "moved" ->
                 LET o == a.o IN
                 IF ~(PairProof(o) /\ o.src = x /\ o.k + 1 = a.ep /\ o.k >= w.need) \/ w.hops >= MaxHops
                 THEN Fallback(r, w)
                 ELSE /\ Continue(r, w, o.tgt, a.ep)
                      /\ UNCHANGED flags
            [] a.kind = "offering" ->
                 LET o == a.o IN
                 IF ~(Signed(o) /\ o.src = x /\ o.k = a.ep /\ a.ep >= w.need /\ HolderOK(x, a.ep, a.l))
                    \/ w.hops >= MaxHops
                 THEN Fallback(r, w)
                 ELSE /\ walk' = [walk EXCEPT ![r] =
                                   [on |-> TRUE, cur |-> o.tgt, need |-> a.ep + 1,
                                    off |-> [known |-> TRUE, ep |-> a.ep, h |-> x, hl |-> lease[x]],
                                    hops |-> w.hops + 1]]
                      /\ UNCHANGED <<recs, flags, legit, gone, byzSeen>>
            [] OTHER -> Fallback(r, w)
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, ckpt, offers, commits, cancelled, cont, win, rel, clm,
                   resumes>>

\* AuthorityRecord: accepted only as the answer to r's own fetch, holder lease current, not behind.
RecvRec(r) ==
    /\ Observer(r)
    /\ \E m \in recs[r] :
        /\ recs' = [recs EXCEPT ![r] = @ \ {m}]
        /\ IF fetch[r] /\ ~Holding(r) /\ LeaseOK(m.h, m.hl) /\ m.ep >= view[r].ep
           THEN /\ view' = [view EXCEPT ![r] = m]
                /\ fetch' = [fetch EXCEPT ![r] = FALSE]
                /\ clm' = [clm EXCEPT ![r] = NoOffer]
           ELSE UNCHANGED <<view, fetch, clm>>
    /\ UNCHANGED <<cmVars, cellVars, seen, chan, ann, walk, ckpt, ghost, cont, win, rel, byzSeen, resumes>>

LoseRec(r) ==
    /\ \E m \in recs[r] : recs' = [recs EXCEPT ![r] = @ \ {m}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, ckpt, ghost, newVars>>

(* ======================================================================== *)
(* Checkpoints and the store (C1-C3, C6; ADR-0008 D4)                         *)
(* ======================================================================== *)

\* An honest batch: e as a record if ACTIVE or ARRIVING (an OFFERING entity rides as its Offer copy), plus
\* every retained Offer copy with its Commit once signed. The store's fence floor: only the current lease
\* holder writes; replacements only after their sweep result (phase normal).
\* C6 (FixDeadLease): an entity new to the Cell's batch whose proof is dead is refused (a repl security event in
\* the design). Ghost flags.hrefused records that an honest Cell's batch was refused.
\* The Cell holds the Commit of its proof: CommitArrive adds the Offer to the lineage, AcceptOffer (Arriving) does
\* not, and AgeLineage never drops the proof's own link. Every ACTIVE Cell of this module holds it; the rejected
\* promotion (AuthorityOptions) makes ACTIVE Cells without one, whose record and report then carry none.
HasCommit(c) == inb[c].t \notin {"offer", "dec"} \/ inb[c].o \in lin[c]
HRec(c) == IF st[c] \in {"active", "arriving"}
           THEN [has |-> TRUE, ep |-> ep[c], inb |-> inb[c], lin |-> lin[c],
                 arr |-> st[c] = "arriving" \/ ~HasCommit(c)]
           ELSE NoRec
HCopies(c) == {[o |-> o, cm |-> Arriving /\ o \in commits] : o \in rtj[c]}

\* C6's liveness check applies to a record that is not carried from the Cell's previous batch. Wave-5 reading:
\* the previous batch held nothing about e. CarriedByEpoch (rev 4.3 text): its (entity, epoch) is in the previous
\* batch, as a record or as the Cell's own Offer copy at that k.
Carried(c, r) ==
    IF CarriedByEpoch
    THEN (ckpt[c].rec.has /\ ckpt[c].rec.ep = r.ep) \/ \E cp \in ckpt[c].copies : cp.o.k = r.ep
    ELSE ckpt[c].rec.has \/ ckpt[c].copies # {}

\* A dead proof (rev 4.2): the batch is refused (a repl security event; ghost flags.hrefused). SkipDeadProof
\* (rev 4.3, N1-1): the store commits the batch without that record; the Cell keeps e, reports it and writes it
\* again once its Resolve replaced the proof.
Checkpoint(c) ==
    /\ WithCkpt /\ Up(c) /\ phase[c] = "normal" /\ HonestCell(c)
    /\ LET full == [le |-> lease[c], rec |-> HRec(c), copies |-> HCopies(c)]
           deadNew == FixDeadLease /\ full.rec.has /\ ~Carried(c, full.rec) /\ Dead(full.rec.inb)
           b == IF deadNew /\ SkipDeadProof THEN [full EXCEPT !.rec = NoRec] ELSE full IN
       /\ b # ckpt[c]
       /\ IF deadNew /\ ~SkipDeadProof
          THEN /\ flags' = [flags EXCEPT !.hrefused = TRUE]
               /\ UNCHANGED ckpt
          ELSE /\ ckpt' = [ckpt EXCEPT ![c] = b]
               /\ UNCHANGED flags
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, offers, commits, legit, gone, cancelled,
                   newVars>>

\* C3: an Offer copy is released once the target's committed checkpoint acknowledges the committed e at
\* >= k+1 (an ARRIVING record is no acknowledgement). The 12 s retention is a timing floor the untimed model
\* does not need.
Acked(o) ==
    \/ (ckpt[o.tgt].rec.has /\ ckpt[o.tgt].rec.ep >= o.k + 1 /\ ~ckpt[o.tgt].rec.arr)
    \/ (\E cp \in ckpt[o.tgt].copies : cp.o.k >= o.k + 1)

ReleaseCopy(c) ==
    /\ WithCkpt /\ Up(c) /\ HonestCell(c)
    /\ \E o \in rtj[c] :
        /\ o # out[c] /\ Acked(o)
        /\ rtj' = [rtj EXCEPT ![c] = @ \ {o}]
    /\ UNCHANGED <<cmVars, st, ep, inb, lin, out, otl, natt, fwd, rin, obsVars, chan, ann, walk, recs,
                   ckpt, ghost, newVars>>

(* ======================================================================== *)
(* Worker crash, fencing, the C4/A4 sweep and Resolve                         *)
(* ======================================================================== *)

\* Volatile state of Cell x after its worker died (or its lease expired and it self-fenced).
Wipe(x) ==
    /\ st'   = [st EXCEPT ![x] = "none"]
    /\ ep'   = [ep EXCEPT ![x] = 0]
    /\ inb'  = [inb EXCEPT ![x] = FreshL]
    /\ lin'  = [lin EXCEPT ![x] = {}]
    /\ out'  = [out EXCEPT ![x] = NoOffer]
    /\ otl'  = [otl EXCEPT ![x] = 0]
    /\ fwd'  = [fwd EXCEPT ![x] = NoOffer]
    /\ rtj'  = [rtj EXCEPT ![x] = {}]
    /\ rin'  = [rin EXCEPT ![x] = {}]
    /\ view' = [view EXCEPT ![x] = NoView]
    /\ fetch' = [fetch EXCEPT ![x] = FALSE]
    /\ clm'  = [clm EXCEPT ![x] = NoOffer]
    /\ seen' = [seen EXCEPT ![x] = {}]
    /\ walk' = [walk EXCEPT ![x] = NoWalk]
    /\ recs' = [recs EXCEPT ![x] = {}]
    /\ ann'  = [ann EXCEPT ![x] = {}]
    /\ rel'  = [rel EXCEPT ![x] = {}]
    \* B3 at-most-once on link failure: frames queued towards the dead node are lost. Frames it sent stay.
    /\ chan' = [p \in Pairs |-> IF p[2] = x THEN <<>> ELSE chan[p]]

\* A worker dies (also the Byzantine node: it may stop heart-beating on purpose).
Crash(x) ==
    /\ Up(x) /\ crashes < MaxCrash
    /\ IF WithSweepCrash THEN ~(sweep.on /\ x \in sweep.F) ELSE SweepIdle
    /\ alive' = [alive EXCEPT ![x] = FALSE]
    /\ Wipe(x)
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<natt, lease, phase, sweep, sres, resolves, decs, nextId, worlds, ckpt, ghost, cont, win,
                   byzSeen, resumes>>

\* Every grant after a fence starts a new continuity (hook for the mutants).
NewCont(c) == lease[c] + 1

\* The cm fences every expired Cell in one sweep (rule d), grants each to a replacement at lease + 1 with a
\* new continuity_epoch (RECOVERING until its sweep result) and asks the live workers for their C4 reports.
\* FixStoreGate: it reads each fenced lease's last committed batch now (CheckpointLatest{cell, lease_epoch}).
\* ReopenSweep (rev 4.3, N1-2/N1-3 "settled before closed"): the previous sweep is closed only when its results are
\* all applied and the entity is again in a committed batch of a current lease at or above the epoch it decided
\* (like C3 for Offer copies) -- as a record whose proof is complete (not ARRIVING: an arrival without its Commit can
\* still be rejected by a later sweep) or as its holder's own Offer copy. A fence before that re-decides it with the
\* new one: its fenced Cells join the new F with the batches it read, and its queued Activates are withdrawn (a
\* winner fenced before acknowledging is a nack). The model settles on any Cell's batch (the ruled cm reads the
\* Cells in its watch set: a subset of these closings). Without checkpoints there is nothing to keep (Settle).
\* Rev 4.4 (WatchDue, SentMode; operators Due, KeepRes, Narrow above Fence): only a due fence re-decides, and with
\* "stick" not while an Activate of the decision is already sent to a Cell it does not fence.
Settle == ReopenSweep /\ WithCkpt
SweepClosed ==
    \/ sweep.F = {}
    \/ /\ \A c \in Cells : sres[c] = <<>>
       /\ \E c \in Cells : /\ ckpt[c].le = lease[c]
                          /\ \/ (ckpt[c].rec.has /\ ~ckpt[c].rec.arr /\ ckpt[c].rec.ep >= sweep.need)
                             \/ \E cp \in ckpt[c].copies : cp.o.k >= sweep.need

\* EagerClose (rev 4.3): the cm closes the decision (SweepClosed{cell, lease} to the store, which may then drop the
\* kept batches) as soon as it observes the condition, not only at the next fence.
CloseSweepNow ==
    /\ EagerClose /\ Settle /\ ~sweep.on /\ sweep.F # {} /\ SweepClosed
    /\ sweep' = NoSweep
    /\ UNCHANGED <<alive, lease, phase, sres, resolves, decs, nextId, crashes, worlds, cellVars, obsVars, chan, ann,
                   walk, recs, ckpt, ghost, newVars>>

\* ---- revision 4.4 (A5's deviations; handoff/wave8/CA-tla-watch-brief.md) ----
\* WatchDue: a fence of the Cells Fn re-decides the open decision only if it fences a watched Cell (or W is empty).
Due(Fn) == ~WatchDue \/ sweep.W = {} \/ sweep.W \cap Fn # {}
\* An earlier decision's Activate is out (sent) to c in the results s: the cm sends an Activate only once every
\* live loser acknowledged its Drop (vn_repl::SweepRun::release); a fenced loser no longer blocks it (on_fenced).
LosersDoneIn(s) == \A c \in Cells : \A i \in DOMAIN s[c] : s[c][i].kind # "drop"
SentIn(s, c)    == LosersDoneIn(s) /\ \E i \in DOMAIN s[c] : s[c][i].kind = "activate"
\* What a re-decision leaves in flight of the earlier decision's results: no Activate ("withdraw", rev 4.3), except
\* with SentMode = "apply" the sent ones (a sent frame cannot be recalled and still applies). With "stick" a
\* re-decision never happens while one is sent (bz / BusyNow), so it withdraws only unsent ones (realizable).
KeepRes(s) == [c \in Cells |-> SelectSeq(s[c], LAMBDA a : a.kind # "activate" \/ (SentMode = "apply" /\ LosersDoneIn(s)))]
\* The sweep in progress (or last decided) does not decide the open entry together with its kept batches: they are
\* kept only (kF, kb) -- a sweep that fenced no watched Cell (WatchDue) or found e busy (SentMode = "stick").
Narrow == sweep.kF # {}
\* Brief reading of "stick": a sweep that found an Activate already sent at its fence leaves e to the earlier run
\* even if that Activate is acknowledged before the sweep decides. The code tests only at decision time
\* (`activating_cell`, emitted and not acknowledged); AuthorityMutants.BusyKept_Code is that reading.
BusyKept == TRUE

Fence ==
    /\ IF WithSweepCrash THEN ~sweep.on ELSE SweepIdle
    /\ LET F    == {c \in Cells : ~Up(c)}
           Open == Settle /\ ~SweepClosed
           s0   == [c \in Cells |-> IF c \in F THEN <<>> ELSE sres[c]]   \* results to the fenced Cells are void
           bz   == IF SentMode = "stick" THEN {c \in Cells \ F : SentIn(s0, c)} ELSE {}
           \* rev 4.3 re-decision (Re): every fence of an open decision; rev 4.4: only a due one, and (stick)
           \* only if no Activate of it is out to a Cell this sweep does not fence
           ReD  == Open /\ Due(F) /\ bz = {}
           Nar  == Open /\ ~ReD IN
       /\ F # {}
       /\ \A c \in F : lease[c] <= MaxLease
       /\ sres' = IF WithSweepCrash THEN (IF ReD THEN KeepRes(s0) ELSE s0) ELSE sres
       /\ lease' = [c \in Cells |-> IF c \in F THEN lease[c] + 1 ELSE lease[c]]
       /\ cont'  = [c \in Cells |-> IF c \in F THEN NewCont(c) ELSE cont[c]]
       /\ alive' = [c \in Cells |-> alive[c] \/ c \in F]
       /\ phase' = [c \in Cells |-> IF c \in F THEN "recovering" ELSE phase[c]]
       \* ReD: the open entry's Cells and batches join the new sweep as evidence (rev 4.3). Nar: the new sweep's
       \* evidence is Fn's batches (and the reports); the entry's batches stay kept only, its need and W stay.
       /\ sweep' = [NoSweep EXCEPT !.on = TRUE,
                    !.F    = IF ReD THEN F \cup sweep.F \cup sweep.kF ELSE F,
                    !.bk   = IF FixStoreGate
                             THEN [c \in Cells |-> (IF c \in F THEN {ckpt[c]} ELSE {})
                                                   \cup (IF ReD THEN sweep.bk[c] \cup sweep.kb[c] ELSE {})]
                             ELSE NoBks,
                    !.kF   = IF Nar THEN sweep.F \cup sweep.kF ELSE {},
                    !.kb   = IF Nar /\ FixStoreGate THEN [c \in Cells |-> sweep.bk[c] \cup sweep.kb[c]] ELSE NoBks,
                    !.W    = IF Nar THEN sweep.W ELSE {},
                    !.need = IF Nar THEN sweep.need ELSE 0,
                    !.bz   = IF Nar THEN bz ELSE {}]
    /\ UNCHANGED <<cellVars, obsVars, chan, ann, walk, recs, ckpt, resolves, decs, nextId,
                   crashes, worlds, ghost, win, rel, clm, byzSeen, resumes>>

\* WithSweepCrash: a worker that died during the report phase is fenced into the same sweep: its live report, if
\* any, is void (its fenced lease's last batch is read instead), and every live worker reports again because the
\* set of fenced Cells grew (CellFenced for the new Cell). A worker that died after the decision is fenced by the
\* next sweep (Fence), which voids the results still addressed to it.
JoinSweep ==
    /\ WithSweepCrash /\ sweep.on /\ ~sweep.cold
    /\ LET D   == {c \in Cells : ~Up(c) /\ c \notin sweep.F}
           s0  == [c \in Cells |-> IF c \in D THEN <<>> ELSE sres[c]]
           \* rev 4.4 (a sweep that does not re-decide the open entry): the join may make it due (a watched Cell
           \* died) and no longer busy (the Activate's Cell died): then it re-decides with the kept batches.
           bz  == IF SentMode = "stick"
                  THEN (IF BusyKept THEN sweep.bz \ D ELSE {}) \cup {c \in Cells \ (sweep.F \cup D) : SentIn(s0, c)}
                  ELSE {}
           Up2 == Narrow /\ Due(D) /\ bz = {} IN
       /\ D # {}
       /\ \A c \in D : lease[c] <= MaxLease
       /\ lease' = [c \in Cells |-> IF c \in D THEN lease[c] + 1 ELSE lease[c]]
       /\ cont'  = [c \in Cells |-> IF c \in D THEN NewCont(c) ELSE cont[c]]
       /\ alive' = [c \in Cells |-> alive[c] \/ c \in D]
       /\ phase' = [c \in Cells |-> IF c \in D THEN "recovering" ELSE phase[c]]
       /\ sres'  = IF Up2 THEN KeepRes(s0) ELSE s0
       /\ sweep' = [sweep EXCEPT !.F = @ \cup D \cup (IF Up2 THEN sweep.kF ELSE {}),
                                 !.reports = {}, !.reported = {}, !.snap = NoSnaps,
                                 !.bk = IF FixStoreGate
                                        THEN [c \in Cells |-> (IF c \in D THEN sweep.bk[c] \cup {ckpt[c]} ELSE sweep.bk[c])
                                                              \cup (IF Up2 THEN sweep.kb[c] ELSE {})]
                                        ELSE @,
                                 !.kF = IF Up2 THEN {} ELSE @,
                                 !.kb = IF Up2 THEN NoBks ELSE @,
                                 !.W = IF Up2 THEN {} ELSE @,
                                 !.need = IF Up2 THEN 0 ELSE @,
                                 !.bz = IF Narrow /\ ~Up2 THEN bz ELSE {}]
    /\ UNCHANGED <<cellVars, obsVars, chan, ann, walk, recs, ckpt, resolves, decs, nextId,
                   crashes, worlds, ghost, win, rel, clm, byzSeen, resumes>>

\* After a cell-manager restart a holder whose Cell state is intact is re-granted at lease + 1 with the same
\* continuity_epoch and resumes without rehydration (contracts A4). Frames addressed to the old lease are
\* dropped; links naming the old lease keep serving it. (Not for the Byzantine Cell: the model's Byzantine
\* node is tied to ByzLease.)
Resume(c) ==
    /\ resumes < MaxResume /\ c # Byz /\ Up(c) /\ phase[c] = "normal" /\ SweepIdle /\ lease[c] <= MaxLease
    /\ lease' = [lease EXCEPT ![c] = @ + 1]
    /\ resumes' = resumes + 1
    /\ UNCHANGED <<alive, phase, sweep, sres, resolves, decs, nextId, crashes, worlds, cellVars, obsVars, chan,
                   ann, walk, recs, ckpt, ghost, cont, win, rel, clm, byzSeen>>

\* Sweep candidates (vn_repl::recovery::Cand). byz: the evidence comes from the Byzantine node. cm: the
\* candidate carries the Commit of its proof (inb); ocm: of its Offer (copies). Only read under Arriving.
Cand(h, lv, kd, e2, il, o, l, bz, cm, ocm) ==
    [holder |-> h, live |-> lv, kind |-> kd, ep |-> e2, inb |-> il, offer |-> o, lin |-> l, byz |-> bz,
     cm |-> cm, ocm |-> ocm]

\* Committed batches of the fenced Cells (a batch written by the Byzantine node is marked). FixStoreGate: the
\* fenced lease's last batch as read at Fence; otherwise the Cell's latest batch now (delivered model).
FB(c) == IF FixStoreGate THEN sweep.bk[c] ELSE {ckpt[c]}

\* ReportScope (C4): the fenced batches name e (a record or an Offer copy), or the Cell's proof or lineage names
\* a lease of a fenced Cell that is dead now (signed below its continuity_epoch).
NamesFenced(o, F) == o.src \in F /\ o.sl < cont[o.src]
InScope(c, F) ==
    \/ ~ReportScope
    \/ \E x \in F : \E b \in FB(x) : b.rec.has \/ b.copies # {}
    \/ (inb[c].t \in {"offer", "dec"} /\ NamesFenced(inb[c].o, F))
    \/ \E o \in lin[c] : NamesFenced(o, F)
    \/ (st[c] = "offering" /\ out[c].tgt \in F)    \* its RTJ entry names X; the OFFERING report carries it

\* What an honest live worker reports (C4): e if it holds it (ARRIVING, ACTIVE or OFFERING) and it is in scope,
\* its RTJ entries naming a fenced Cell (outgoing copies to it; incoming entries from it for an entity it has
\* passed on). An ACTIVE Cell carries the Commit of its proof (HasCommit: always, except after the rejected
\* promotion).
HonestReport(c, F) ==
    IF ~InScope(c, F)
    THEN {Cand(c, TRUE, "copy", o.k, FreshL, o, {}, FALSE, FALSE, Arriving /\ o \in commits) :
            o \in {o2 \in rtj[c] : o2 # out[c] /\ o2.tgt \in F}}
         \cup {Cand(c, TRUE, "passed", o.k + 1, OfferL(o), NoOffer, {o}, FALSE, Arriving, FALSE) :
                 o \in {o2 \in rin[c] : o2.src \in F /\ ~(st[c] # "none" /\ inb[c].o = o2)}}
    ELSE
    (IF st[c] = "active"
     THEN {Cand(c, TRUE, "active", ep[c], inb[c], NoOffer, lin[c], FALSE, Arriving /\ HasCommit(c), FALSE)}
     ELSE {})
    \cup (IF st[c] = "arriving" THEN {Cand(c, TRUE, "arriving", ep[c], inb[c], NoOffer, lin[c], FALSE, FALSE, FALSE)}
          ELSE {})
    \cup (IF st[c] = "offering" THEN {Cand(c, TRUE, "offering", ep[c], inb[c], out[c], lin[c], FALSE, Arriving, FALSE)}
          ELSE {})
    \cup {Cand(c, TRUE, "copy", o.k, FreshL, o, {}, FALSE, FALSE, Arriving /\ o \in commits) :
            o \in {o2 \in rtj[c] : o2 # out[c] /\ o2.tgt \in F}}
    \cup {Cand(c, TRUE, "passed", o.k + 1, OfferL(o), NoOffer, {o}, FALSE, Arriving, FALSE) :
            o \in {o2 \in rin[c] : o2.src \in F /\ ~(st[c] # "none" /\ inb[c].o = o2)}}

\* A Byzantine report: anything whose links verify (A4: the cm checks every signature, never a bare
\* report): a claim to hold e via any Offer naming it or a Resolve naming it, a copy of any Offer it can
\* sign to a fenced Cell, each with an optional extra lineage element it has seen (Arriving: only committed
\* links can be lineage, and it shows a Commit only if one exists).
ByzLin == IF Arriving THEN {{}} \cup {{o} : o \in commits} ELSE {{}} \cup {{o} : o \in offers}
ByzReports(F) ==
    {{}}
    \cup {{Cand(Byz, TRUE, "active", o.k + 1, OfferL(o), NoOffer,
                IF Arriving /\ ~Committed(o) THEN l ELSE l \cup {o}, TRUE, Arriving /\ Committed(o), FALSE)} :
             o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch
                                    /\ (BindTargetLease => TgtServes(Byz, o2.tl, ByzLease))}, l \in ByzLin}
    \cup {{Cand(Byz, TRUE, "active", R.ep, ResL(R), NoOffer, l, TRUE, FALSE, FALSE)} :
             R \in {R2 \in resolves : R2.w = Byz}, l \in ByzLin}
    \cup (IF FixSweepEvidence
          \* H6-9: a live copy carries its source's proof of holding e at that epoch (an Offer to it at k - 1 or
          \* a Resolve naming it), like C6 already demands of batch copies
          THEN {{Cand(Byz, TRUE, "copy", p[1].k, OfferL(p[2]), p[1], l, TRUE, Arriving /\ Committed(p[2]), Arriving)} :
                   p \in {q \in {o3 \in ByzOwn : o3.tgt \in F} \X
                              {o4 \in offers : o4.tgt = Byz /\ (BindTargetLease => TgtServes(Byz, o4.tl, ByzLease))} :
                            q[2].k + 1 = q[1].k},
                   l \in ByzLin}
               \cup {{Cand(Byz, TRUE, "copy", p[1].k, ResL(p[2]), p[1], l, TRUE, FALSE, Arriving)} :
                   p \in {q \in {o3 \in ByzOwn : o3.tgt \in F} \X {R2 \in resolves : R2.w = Byz} :
                            q[2].ep = q[1].k},
                   l \in ByzLin}
          ELSE {{Cand(Byz, TRUE, "copy", o.k, FreshL, o, l, TRUE, FALSE, Arriving)} :
                   o \in {o2 \in ByzOwn : o2.tgt \in F}, l \in ByzLin})

\* What a Cell looks like now (FixSweepCAS / FixNack compare it on arrival).
Snap(c)  == [st |-> st[c], ep |-> ep[c], out |-> out[c], io |-> NoOffer]
SnapN(c) == IF st[c] = "none" THEN NoneSnap ELSE [st |-> st[c], ep |-> ep[c], out |-> out[c], io |-> inb[c].o]

\* Who reports: live workers outside F; after a nack (FixNack) also the replacements that have left RECOVERING.
MustReport(c) == c \notin sweep.F \/ (FixNack /\ phase[c] = "normal")

Report(c) ==
    /\ sweep.on /\ ~sweep.cold
    /\ Up(c) /\ MustReport(c) /\ c \notin sweep.reported
    /\ \E rep \in (IF IsByz(c) THEN ByzReports(sweep.F) \cup {HonestReport(c, sweep.F)}
                   ELSE {HonestReport(c, sweep.F)}) :
         sweep' = [sweep EXCEPT !.reports = @ \cup rep, !.reported = @ \cup {c},
                                !.snap = IF FixNack THEN [@ EXCEPT ![c] = SnapN(c)] ELSE @]
    /\ UNCHANGED <<alive, lease, phase, sres, resolves, decs, nextId, crashes, worlds,
                   cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost, newVars>>

ByzBatch(c, b) == c = Byz /\ b.le = ByzLease
BatchCands(F) ==
    (UNION {{Cand(c, FALSE, "record", b.rec.ep, b.rec.inb, NoOffer, b.rec.lin, ByzBatch(c, b),
                 Arriving /\ ~b.rec.arr, FALSE) : b \in {b2 \in FB(c) : b2.rec.has}} : c \in F})
    \cup (UNION {UNION {{Cand(c, FALSE, "copy", cp.o.k, FreshL, cp.o, {}, ByzBatch(c, b), FALSE, cp.cm) :
                          cp \in b.copies} : b \in FB(c)} : c \in F})

\* A Commit for o is in evidence. Without Arriving the cm is assumed to obtain any Commit that was signed
\* (delivered abstraction); with Arriving only where a candidate carries it: a proof with its Commit, an Offer
\* copy with its Commit, or a lineage entry (lineages hold only committed links).
CommittedIn(o, all) ==
    IF ~Arriving THEN Committed(o)
    ELSE \E c \in all : \/ (c.cm /\ c.inb.t \in {"offer", "dec"} /\ c.inb.o = o)
                        \/ (c.ocm /\ c.kind = "copy" /\ c.offer = o)
                        \/ o \in c.lin

\* vn_repl::recovery::supersedes. Without Lineage only the inbound link is pair evidence (ADR text:
\* "the target's record at k+1 linked to the source's Offer copy at k").
EvLinks(a) == (IF Lineage THEN {o \in a.lin : o.src # NoCell} ELSE {})
              \cup (IF a.inb.t \in {"offer", "dec"} THEN {a.inb.o} ELSE {})

\* FixEvidence: an Offer at k proves that its source gave e away at k only with the source's Commit; a bare
\* Offer still retires the source's Offer copy or OFFERING state, and anything of the source below k.
Evidence(l, b, all) ==
    \/ ~FixEvidence
    \/ CommittedIn(l, all)
    \/ b.kind \in {"copy", "offering"}
    \/ l.k > b.ep

Supersedes(a, b, all) ==
    /\ a # b
    /\ b.kind # "passed"
    /\ \/ \E l \in EvLinks(a) :
             \/ (l.src = b.holder /\ l.k >= b.ep /\ a.holder # b.holder /\ Evidence(l, b, all))
             \/ (b.kind \in {"copy", "offering"} /\ b.offer.tgt = l.src /\ b.ep < l.k)
       \/ (a.inb.t = "resolve" /\ a.inb.r.ep = a.ep /\ b.ep < a.ep)
       \/ (a.holder = b.holder /\ ((a.live /\ ~b.live)
                                   \/ (a.live = b.live /\ a.kind \in {"active", "record"} /\ a.ep > b.ep)))
       \* FixEvidence: the source's own record or ACTIVE state at k outranks a claim at k + 1 that rests
       \* on its uncommitted Offer at k (it was refused, or the target never took e).
       \/ (FixEvidence /\ a.kind \in {"record", "active"} /\ b.inb.t \in {"offer", "dec"}
           /\ b.inb.o.src = a.holder /\ b.inb.o.k = a.ep /\ ~CommittedIn(b.inb.o, all))

KindRank(k) == CASE k \in {"active", "arriving"} -> 0 [] k = "offering" -> 1 [] k = "record" -> 2 [] OTHER -> 3

TargetsFenced(c, F) == c.offer # NoOffer /\ c.offer.tgt \in F

\* Unsuperseded candidates that can hold e (vn_repl::recovery::decide): no "passed" evidence, no live copy
\* whose target is live (that target took e and reports it).
Holders(cands, F, all) ==
    LET live2 == {b \in cands : ~\E a \in cands : Supersedes(a, b, all)} IN
    {c \in live2 : c.kind # "passed" /\ ~(c.live /\ c.kind = "copy" /\ ~TargetsFenced(c, F))}

\* A contest (several holders) is broken by kind, then by lowest CellId in the code. CellIds are arbitrary
\* with respect to which node is Byzantine, so the model lets any candidate of the best kind win.
Top(H) == {b \in H : \A c \in H : KindRank(b.kind) <= KindRank(c.kind)}

\* A copy restores into its fenced target (rule b), anything else into its holder.
IntoCell(best, F) == IF best.kind = "copy" /\ best.offer.tgt \in F THEN best.offer.tgt ELSE best.holder

\* Only an uncontested live ACTIVE holder whose proof is alive, or a live source OFFERING to a live target,
\* keeps e without a Resolve. Ruled: every winner whose proof is dead and every ARRIVING winner gets one.
NeedsResolve(best, H, F) ==
    \/ (FixDeadLease /\ Dead(best.inb))
    \/ (Arriving /\ best.kind = "arriving")
    \/ ~( (best.kind = "active" /\ best.live /\ Cardinality(H) = 1)
         \/ (best.kind = "offering" /\ best.live /\ ~TargetsFenced(best, F) /\ Cardinality(H) = 1))

\* FixSweepPending: a live claim at k + 1 on an uncommitted Offer of a live source is pending: the live pair
\* settles it (Commit, Refused, Cancelled, relay); it is neither evidence nor told to drop.
PendingClaim(c, F, all) ==
    /\ FixSweepPending /\ c.live /\ c.kind \in {"active", "arriving"} /\ c.inb.t \in {"offer", "dec"}
    /\ ~CommittedIn(c.inb.o, all) /\ c.inb.o.src \notin F

\* Holders that must drop e (or whose replacement must not restore it) when they do not win.
IsLoser(c, F, all) ==
    /\ c.kind # "passed"
    /\ (c.kind \in {"active", "offering", "arriving"} \/ c.holder \in F)
    /\ ~PendingClaim(c, F, all)

NoBest == Cand(NoCell, FALSE, "none", 0, FreshL, NoOffer, {}, FALSE, FALSE, FALSE)

\* The Byzantine node legitimately held e at some point (Byz-named legit triples).
ByzHeldLegit == \E t \in legit : t[2] = Byz /\ t[3] = ByzLease

\* A winning Byzantine claim that rests on an honest Offer to it that its source never took back (no Refused,
\* no Resolve re-activating the source) is indistinguishable from an honest arrival: an honest target in the
\* same position wins the same way, so it gives the Byzantine node nothing the Offer did not already give it.
\* A take-back counts only where the decider can see it: the source is live (it reports ACTIVE), or the source's
\* committed batch no longer carries the copy. A Refused that the source received but never checkpointed before
\* it died is invisible to the sweep and the cold start; the outcome then equals an honest acceptance (a <= C
\* rollback of the source's activity), which the design accepts.
CopiesOf(c) == {cp.o : cp \in ckpt[c].copies}
PendingToByz(best, F) ==
    LET TookBack(o) == o \in cancelled /\ (o.src \notin F \/ o \notin CopiesOf(o.src))
        \* any open attempt of the same (source, k) to the Byzantine node would give it the same result
        Open(o)     == /\ o.tgt = Byz
                       /\ \E o2 \in offers : o2.tgt = Byz /\ o2.src = o.src /\ o2.k = o.k /\ ~TookBack(o2)
    IN IF best.kind = "copy" /\ best.offer.src = Byz
       \* its own Offer copy at k': an honest Z holding an open Offer at k could hand e on at k + 1, so a copy
       \* at any k' <= k + 1 gives it nothing more (the Resolve epoch is max over all evidence + 2 anyway)
       THEN \E o \in offers : best.ep <= o.k + 1 /\ Open(o)
       ELSE Open(IF best.kind = "copy" THEN best.offer ELSE best.inb.o)

\* Ghost for NoByzantineWin: Byzantine evidence decided a sweep without a legitimate basis.
ByzWinIllegit(best, F) == best.byz /\ ~ByzHeldLegit /\ ~PendingToByz(best, F)

\* ArrivalFallback: the arrival's source is fenced and left nothing about e (no record, no copy, no report), and no
\* committed claim from the same source lease at the same k exists: the arrival is the only evidence of e.
SourceSilent(c, all) ==
    LET o == c.inb.o IN
    /\ o.src \in sweep.F
    /\ ~\E s \in all : s.holder = o.src
    /\ ~\E s \in all : /\ s.inb.t \in {"offer", "dec"} /\ s.inb.o.src = o.src /\ s.inb.o.sl = o.sl
                       /\ s.inb.o.k = o.k /\ s.inb.o # o /\ CommittedIn(s.inb.o, all)

\* FixSweepEvidence (H6-9): a candidate whose holding rests on an Offer o (its inbound link) counts only if the
\* source committed o, or the source's own evidence in this sweep still shows exactly o outstanding (its OFFERING
\* report or an Offer copy of o, live or in its batch); FixSweepPending (H6-10): and then only if one end of the
\* pair is fenced. Honest copies are assumed to carry their valid inbound proof (the model does not store it),
\* so only copies with an Offer link are checked here.
ValidCand(c, all) ==
    \/ ~FixSweepEvidence
    \/ c.inb.t \notin {"offer", "dec"}
    \/ c.kind = "passed"
    \/ CommittedIn(c.inb.o, all)
    \/ \E s \in all : /\ s.holder = c.inb.o.src /\ s.kind \in {"copy", "offering"} /\ s.offer = c.inb.o
                       /\ (FixSweepPending => (~s.live \/ ~c.live))
    \/ (ArrivalFallback /\ SourceSilent(c, all))


\* The state a sweep action expects (compare-and-set). Delivered: the winner's candidate; losers as they are
\* at decision time. FixNack: exactly as each Cell reported (RECOVERING replacements: holding nothing).
WasWin(wc, best) ==
    IF FixNack THEN (IF wc = NoCell \/ phase[wc] = "recovering" THEN NoneSnap ELSE sweep.snap[wc])
    ELSE IF wc \in sweep.F \/ wc = NoCell THEN [st |-> "none", ep |-> 0, out |-> NoOffer, io |-> NoOffer]
    ELSE [st |-> best.kind, ep |-> best.ep, out |-> best.offer, io |-> NoOffer]
WasLoser(c) ==
    IF FixNack THEN (IF phase[c] = "recovering" THEN NoneSnap ELSE sweep.snap[c]) ELSE Snap(c)

\* All live workers reported: decide, sign the Resolve, send results. max_seen: the cm's own Resolves.
\* Candidates that fail ValidCand are dropped (a pair-rule security event in the design's terms).
ReportsComplete == \A c \in Cells : (Up(c) /\ MustReport(c)) => c \in sweep.reported \/ sweep.cold

\* Rev 4.4: a sweep that does not re-decide the open entry (Narrow) and finds e busy -- an earlier decision's
\* Activate is out to a Cell it does not fence (SentMode = "stick": at its fence (bz, BusyKept), or now, as the code's
\* `activating_cell` test at decision time) -- or has no evidence of e at all (the code then makes no decision of e)
\* leaves e to the earlier decision: results "ready" for its fenced Cells only, the entry's need and W unchanged,
\* and its batches join the entry's kept ones (Unsettled::keep_more).
BusyNow == /\ Narrow
           /\ \/ SentMode = "stick" /\ BusyKept /\ sweep.bz \ sweep.F # {}
              \/ SentMode = "stick" /\ \E c \in Cells \ sweep.F : SentIn(sres, c)
              \/ sweep.reports \cup BatchCands(sweep.F) = {}
SweepKeepsEarlier ==
    /\ sweep.on
    /\ ReportsComplete
    /\ BusyNow
    /\ sres' = [c \in Cells |-> sres[c] \o (IF c \in sweep.F
                                            THEN <<[kind |-> "ready", r |-> NoRes, upto |-> 0, was |-> Snap(c)]>>
                                            ELSE <<>>)]
    /\ sweep' = [sweep EXCEPT !.on = FALSE, !.reports = {}, !.reported = {}, !.snap = NoSnaps,
                              !.F = @ \cup sweep.kF, !.kF = {},
                              !.bk = [c \in Cells |-> sweep.bk[c] \cup sweep.kb[c]], !.kb = NoBks, !.bz = {}]
    /\ UNCHANGED <<alive, lease, phase, decs, crashes, worlds, cellVars, obsVars, chan, ann, walk, recs,
                   ckpt, resolves, nextId, ghost, newVars>>

\* The watch set of a decision (rev 4.3 9.2 item 2; only recorded with WatchDue): its winner's Cell; without a
\* winner the live Cells whose "passed" or copy evidence counted and both ends of every pending pair.
WatchOf(wc, cands, F, all) ==
    IF ~WatchDue THEN {}
    ELSE IF wc # NoCell THEN {wc}
    ELSE {c.holder : c \in {x \in cands : x.live /\ x.kind \in {"passed", "copy"}}}
         \cup UNION {{c.holder, c.inb.o.src} : c \in {x \in all : PendingClaim(x, F, all)}}

SweepDecide ==
    /\ sweep.on
    /\ ReportsComplete
    /\ ~BusyNow
    /\ LET F     == sweep.F
           all   == sweep.reports \cup BatchCands(F)
           cands == {c \in all : ValidCand(c, all)}
           H     == Holders(cands, F, all)
           maxv  == Max({c.ep : c \in all} \cup {R2.ep : R2 \in resolves} \cup {0})
           \* rev 4.4: a narrow decision withdraws the earlier decision's Activates that are not sent (the code's
           \* SweepRun::withdraw of earlier runs); a re-deciding one did so at its fence
           sres0 == IF Narrow THEN KeepRes(sres) ELSE sres
       IN \E best \in (IF H = {} THEN {NoBest} ELSE Top(H)) :
          LET wc    == IF H = {} THEN NoCell ELSE IntoCell(best, F)
              res    == H # {} /\ NeedsResolve(best, H, F)
              \* over all candidates: a live holder whose claim was dropped as invalid must still drop e
              losers == {c.holder : c \in {c2 \in all : IsLoser(c2, F, all) /\ c2.holder # wc}}
              R      == [ep |-> maxv + 2, w |-> wc, wl |-> IF wc = NoCell THEN 0 ELSE lease[wc],
                         id |-> nextId]
          IN
          /\ (res => (R.ep <= MaxEpoch /\ nextId <= MaxIds))
          /\ resolves' = IF res THEN resolves \cup {R} ELSE resolves
          /\ nextId'   = IF res THEN nextId + 1 ELSE nextId
          \* A sweep decision establishes its winner like a Resolve does, also when it keeps a live holder
          \* without one (whether the decision was justified is NoByzantineWin's question, not legit's).
          /\ legit'    = IF res THEN legit \cup {<<R.ep, wc, R.wl>>}
                         ELSE IF H # {} /\ wc # NoCell THEN legit \cup {<<best.ep, wc, lease[wc]>>}
                         ELSE legit
          /\ flags'    = IF ByzWinIllegit(best, F) THEN [flags EXCEPT !.byzwin = TRUE] ELSE flags
          /\ sres' = [c \in Cells |->
                        sres0[c] \o
                          (IF c = wc /\ res
                           THEN <<[kind |-> "activate", r |-> R, upto |-> 0, was |-> WasWin(wc, best)]>>
                           ELSE IF c \in losers
                           THEN <<[kind |-> "drop", r |-> NoRes, upto |-> maxv, was |-> WasLoser(c)]>>
                           ELSE <<>>)
                          \o (IF c \in F THEN <<[kind |-> "ready", r |-> NoRes, upto |-> 0, was |-> Snap(c)]>>
                              ELSE <<>>)]
          \* the decided epoch (Settle): the Resolve's; HolderNeed (rev 4.3): else the kept holder's, else the
          \* highest verified; wave-5 model: the highest verified whenever no Resolve was signed
          \* rev 4.4: the decision's watch set; a narrow decision keeps the entry's other batches kept only (kF, kb:
          \* evidence of a later due sweep and of a cold start, not of this decision's nack re-decisions, as the
          \* code's run re-decides with its own evidence only)
          /\ sweep' = IF FixNack THEN [sweep EXCEPT !.on = FALSE, !.reports = {}, !.reported = {}, !.snap = NoSnaps,
                                                !.need = IF ~Settle THEN 0 ELSE IF res THEN R.ep
                                                         ELSE IF HolderNeed /\ H # {} THEN best.ep ELSE maxv,
                                                !.W = WatchOf(wc, cands, F, all), !.bz = {}]
                      ELSE NoSweep
    /\ UNCHANGED <<alive, lease, phase, decs, crashes, worlds, cellVars, obsVars, chan, ann, walk, recs,
                   ckpt, offers, commits, gone, cancelled, newVars>>

\* FixSweepCAS (delivered reading): an Activate applies only if the Cell is still as reported (a live winner
\* that has since handed e on, or re-activated, ignores it and the cm re-sweeps on the next escalation).
StillAsReported(c, a) ==
    \/ ~FixSweepCAS
    \/ (a.was.st = "none" /\ st[c] = "none")
    \/ (a.was.st \in {"active", "offering"} /\ st[c] = a.was.st /\ ep[c] = a.was.ep
        /\ (a.was.st = "offering" => out[c] = a.was.out))
    \/ (a.was.st = "copy" /\ st[c] = "none")
    \/ (a.was.st = "record" /\ st[c] = "none")

\* FixSweepCAS also orders the results: a winner activates only once every loser has dropped e.
LosersDone == \A c \in Cells : \A i \in DOMAIN sres[c] : sres[c][i].kind # "drop"


\* Ruled: an action that ends an outstanding Offer makes the source send Cancelled{e, k, n} to its target.
CancelOut(c) ==
    IF WithRelay /\ out[c] # NoOffer
    THEN chan' = [chan EXCEPT ![<<c, out[c].tgt>>] =
                     SendOrLose(c, out[c].tgt, Msg("cancelled", out[c], out[c].k, lease[c], {}, otl[c]))]
    ELSE UNCHANGED chan

\* A worker applies its sweep result (reliable, delivered at any time later). FixNack: Activate and Drop
\* apply only if the Cell is exactly as it reported; otherwise it nacks with a fresh report, the cm withdraws
\* any Activate still queued and decides e again (every live worker reports again).
ApplySweep(c) ==
    /\ sres[c] # <<>>
    /\ Up(c)
    /\ LET a == Head(sres[c]) IN
       /\ (FixSweepCAS /\ a.kind = "activate") => LosersDone
       /\ IF FixNack /\ a.kind \in {"activate", "drop"} /\ SnapN(c) # a.was
          THEN /\ sres' = [d \in Cells |-> SelectSeq(IF d = c THEN Tail(sres[c]) ELSE sres[d], NotActivate)]
               /\ sweep' = [sweep EXCEPT !.on = TRUE, !.reports = {}, !.reported = {}, !.snap = NoSnaps, !.bz = {}]
               /\ UNCHANGED <<cellVars, view, ann, phase, cancelled, chan>>
          ELSE
          /\ sres' = [sres EXCEPT ![c] = Tail(@)]
          \* FixNack keeps the decided sweep (F, the batches read) only while a result is in flight: once the
          \* last one is applied no nack can reopen it (a pure state-space reduction).
          /\ sweep' = IF FixNack /\ ~Settle /\ ~sweep.on /\ Len(sres[c]) = 1 /\ \A d \in Cells \ {c} : sres[d] = <<>>
                      THEN NoSweep ELSE sweep
          /\ CASE a.kind = "activate" ->
                 IF FixNack \/ StillAsReported(c, a)
                 THEN /\ st'   = [st EXCEPT ![c] = "active"]
                      /\ ep'   = [ep EXCEPT ![c] = a.r.ep]
                      /\ inb'  = [inb EXCEPT ![c] = ResL(a.r)]
                      /\ lin'  = [lin EXCEPT ![c] = {}]
                      /\ out'  = [out EXCEPT ![c] = NoOffer]
                      /\ rtj'  = [rtj EXCEPT ![c] = @ \ {out[c]}]
                      /\ view' = [view EXCEPT ![c] = [known |-> TRUE, ep |-> a.r.ep, h |-> c, hl |-> lease[c]]]
                      /\ Announce(c, a.r.ep, NoCell, ResL(a.r))
                      /\ phase' = [phase EXCEPT ![c] = "normal"]
                      /\ cancelled' = IF out[c] # NoOffer THEN cancelled \cup {out[c]} ELSE cancelled
                      /\ CancelOut(c)
                      \* ForgetIncoming: an ARRIVING winner never held the Commit of its arrival (item 10)
                      /\ rin' = IF ForgetIncoming /\ st[c] = "arriving" THEN [rin EXCEPT ![c] = @ \ {inb[c].o}]
                                ELSE rin
                      /\ UNCHANGED <<otl, natt, fwd>>
                 ELSE UNCHANGED <<cellVars, view, ann, phase, cancelled, chan>>
            [] a.kind = "drop" ->
                 \* ForgetIncoming (rev 4.3, item 9): any Drop forgets the incoming entry of the dropped arrival;
                 \* rev 4.2 model and code: only the Drop of an ARRIVING entity does
                 /\ LET forget == IF ForgetIncoming THEN st[c] # "none" /\ inb[c].t \in {"offer", "dec"}
                                  ELSE st[c] = "arriving" IN
                    IF FixNack
                    THEN /\ st'  = [st EXCEPT ![c] = "none"]
                         /\ out' = [out EXCEPT ![c] = NoOffer]
                         /\ rin' = IF forget THEN [rin EXCEPT ![c] = @ \ {inb[c].o}] ELSE rin
                         /\ CancelOut(c)
                    ELSE /\ IF st[c] # "none" /\ ep[c] <= a.upto
                            THEN /\ st'  = [st EXCEPT ![c] = "none"]
                                 /\ out' = [out EXCEPT ![c] = NoOffer]
                                 /\ rin' = IF ForgetIncoming /\ forget THEN [rin EXCEPT ![c] = @ \ {inb[c].o}]
                                           ELSE rin
                            ELSE UNCHANGED <<st, out, rin>>
                         /\ UNCHANGED chan
                 /\ UNCHANGED <<ep, inb, lin, otl, natt, fwd, rtj, view, ann, phase, cancelled>>
            [] OTHER ->  \* "ready": a replacement leaves RECOVERING
                 /\ phase' = [phase EXCEPT ![c] = "normal"]
                 /\ UNCHANGED <<cellVars, view, ann, cancelled, chan>>
    /\ UNCHANGED <<alive, lease, resolves, decs, nextId, crashes, worlds, fetch, seen, walk,
                   recs, ckpt, offers, commits, legit, gone, flags, newVars>>

(* ======================================================================== *)
(* Whole-world crash and cold start (C5, C6; ADR-0008 D4)                     *)
(* ======================================================================== *)

\* Every process dies at once: only the store's committed batches and the cm's log survive. Every Cell gets
\* a new lease and a new continuity_epoch.
WorldCrash ==
    /\ WithCkpt /\ worlds < MaxWorld /\ ~sweep.on
    /\ \A c \in Cells : lease[c] <= MaxLease /\ sres[c] = <<>>
    /\ alive' = [c \in Cells |-> TRUE]
    /\ lease' = [c \in Cells |-> lease[c] + 1]
    /\ cont'  = [c \in Cells |-> lease[c] + 1]
    /\ phase' = [c \in Cells |-> "recovering"]
    /\ st'  = [c \in Cells |-> "none"]
    /\ ep'  = [c \in Cells |-> 0]
    /\ inb' = [c \in Cells |-> FreshL]
    /\ lin' = [c \in Cells |-> {}]
    /\ out' = [c \in Cells |-> NoOffer]
    /\ otl' = [c \in Cells |-> 0]
    /\ fwd' = [c \in Cells |-> NoOffer]
    /\ rtj' = [c \in Cells |-> {}]
    /\ rin' = [c \in Cells |-> {}]
    /\ view' = [r \in Receivers |-> NoView]
    /\ fetch' = [r \in Receivers |-> FALSE]
    /\ clm' = [r \in Receivers |-> NoOffer]
    /\ seen' = [r \in Receivers |-> {}]
    /\ chan' = [p \in Pairs |-> <<>>]
    /\ rel' = [c \in Cells |-> {}]
    /\ ann' = [r \in Receivers |-> {}]
    /\ walk' = [r \in Receivers |-> NoWalk]
    /\ recs' = [r \in Receivers |-> {}]
    \* ColdKeeps (rev 4.3, run zW0): a cold start is a sweep too, so it also reads the fenced-lease batches that
    \* an open decision keeps (the rev 4.2 cold start read each Cell's latest batch only)
    /\ sweep' = [NoSweep EXCEPT !.on = TRUE, !.F = Cells, !.cold = TRUE,
                                !.bk = IF FixStoreGate
                                       THEN [c \in Cells |-> {ckpt[c]} \cup (IF ColdKeeps /\ Settle /\ ~SweepClosed
                                                                             THEN sweep.bk[c] \cup sweep.kb[c] ELSE {})]
                                       ELSE NoBks]
    /\ worlds' = worlds + 1
    /\ UNCHANGED <<natt, ckpt, sres, resolves, decs, nextId, crashes, ghost, win, byzSeen, resumes>>

(* ======================================================================== *)
(* The Byzantine node (holds Cell Byz under ByzLease; signs anything with its *)
(* own key; knows every signature ever produced; cannot forge others').       *)
(* Its messages take effect at once: it observes everything, so delaying a   *)
(* message gives it no power it does not already have.                        *)
(* ======================================================================== *)

\* Links it can put in an AuthorityChanged: every Offer (honest or its own), every decision id, every
\* Resolve. Only messages an honest receiver accepts are generated (anything else is a gap, which Stale
\* already covers; ByzGap adds gaps whose fetch carries a claim of its choosing).
ByzLinks ==
    {OfferL(o) : o \in offers \cup ByzOwn} \cup {DecL(d.id) : d \in decs} \cup {ResL(R) : R \in resolves}

ByzAnnounce(r) ==
    /\ ByzUp /\ r # Byz /\ Observer(r) /\ ~Holding(r)
    /\ \E l \in ByzLinks :
        LET e2 == IF l.t = "resolve" THEN l.r.ep ELSE view[r].ep + 1
            m == [from |-> Byz, fl |-> lease[Byz], ep |-> e2, prev |-> view[r].h, link |-> l]
            res == ApplyAC(r, m) IN
        /\ e2 <= MaxEpoch
        /\ ~res.gap /\ res.v # view[r]
        /\ SetView(r, res)
    /\ UNCHANGED <<cmVars, cellVars, chan, ann, walk, recs, ckpt, ghost, cont, win, rel, byzSeen, resumes>>

\* ByzClaims: an announcement that is a gap, so the observer's fetch carries the claim's link.
ByzGap(r) ==
    /\ ByzClaims /\ ByzUp /\ r # Byz /\ Observer(r) /\ ~Holding(r)
    /\ \E o \in offers \cup ByzOwn :
        /\ view' = [view EXCEPT ![r].known = FALSE]
        /\ fetch' = [fetch EXCEPT ![r] = WithFetch]
        /\ clm' = [clm EXCEPT ![r] = o]
        /\ <<view', fetch', clm'>> # <<view, fetch, clm>>
    /\ UNCHANGED <<cmVars, cellVars, seen, chan, ann, walk, recs, ckpt, ghost, cont, win, rel, byzSeen, resumes>>

\* The proof an Offer from it carries (FixDeadLease): one that proves its epoch and is not dead.
ByzPf(k) == IF FixDeadLease THEN {pl \in ByzProofLinks : Proves(Byz, k, pl) /\ LiveLink(pl)} ELSE {FreshL}

\* An Offer it signs for any k (and any attempt, WithDetect) to an honest Cell (equivocation included), admitted
\* by the honest rule. Without Arriving it countersigns the Commit itself at once (delivered model); with
\* Arriving the target is ARRIVING until ByzCommit (or the relay) hands it a Commit.
ByzOffer(b) ==
    /\ ByzUp /\ b # Byz /\ Up(b) /\ HonestCell(b)
    /\ Len(chan[<<b, Byz>>]) < MaxChan
    /\ \E k \in Epochs : \E l \in ByzLin, n \in ByzN, pl \in ByzPf(k) :
        LET o == [k |-> k, src |-> Byz, sl |-> ByzLease, tgt |-> b, tl |-> TL(b), dec |-> 0, n |-> n]
            m == MsgP("offer", o, k, ByzLease, l, lease[b], pl) IN
        /\ OfferAdmissible(Byz, b, m)
        /\ AcceptOffer(b, m)
        /\ IF Arriving THEN UNCHANGED ann ELSE Announce(b, k + 1, Byz, OfferL(o))
        /\ byzSeen' = IF WithDetect THEN byzSeen \cup {[o |-> o, c |-> FALSE]} ELSE byzSeen
        /\ chan' = [chan EXCEPT ![<<b, Byz>>] = Append(@, Msg("accept", AnsId(o), k + 1, lease[b], {}, ByzLease))]
    /\ UNCHANGED <<cmVars, out, otl, natt, fwd, rtj, fetch, seen, walk, recs, ckpt, offers, commits, cancelled,
                   cont, win, rel, clm, resumes>>

\* Arriving: it releases the Commit for an Offer of its own that an honest Cell is ARRIVING on.
ByzCommit(b) ==
    /\ Arriving /\ ByzUp /\ b # Byz /\ Up(b) /\ HonestCell(b)
    /\ st[b] = "arriving" /\ ByzSignedOffer(inb[b].o)
    /\ CommitArrive(b, inb[b].o)
    /\ UNCHANGED <<ep, inb, out, otl, natt, fwd, rtj, rin, fetch, seen, cmVars, chan, walk, recs, ckpt, offers,
                   commits, cancelled, cont, win, rel, clm, resumes>>

\* Answers it sends to an honest source about that source's Offer: Accept/Have or Refused (or silence).
ByzReply(a) ==
    /\ ByzUp /\ Up(a) /\ a # Byz
    /\ st[a] = "offering" /\ out[a].tgt = Byz
    /\ Len(chan[<<Byz, a>>]) < MaxChan
    /\ \E ty \in {"accept", "refused"} :
         Send(Byz, a, Msg(ty, AnsId(out[a]), IF ty = "accept" THEN out[a].k + 1 ELSE out[a].k,
                          ByzLease, {}, lease[a]))
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* It reads (and may ignore) whatever honest Cells send it.
ByzConsume(a) ==
    /\ ByzUp /\ <<a, Byz>> \in Pairs
    /\ chan[<<a, Byz>>] # <<>>
    /\ chan' = [chan EXCEPT ![<<a, Byz>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost, newVars>>

\* A Byzantine checkpoint writer: any batch the store's C6 write-time validation accepts.
\*   record: carried from its previous batch, or new with an inbound link at exactly k + 1 (an Offer naming
\*           it at k, not dead, with its Commit only if one exists; a Resolve naming it) or, as the design
\*           reads, a decision id naming (e, Byz) at any epoch (FixDecision: only the bound Offer);
\*   copies: Offers it signs as source, to another Cell, at an epoch it can show it held (C6 is silent on
\*           copies; this is the stricter reading).
ByzRecs ==
    {NoRec}
    \cup {[has |-> TRUE, ep |-> o.k + 1, inb |-> OfferL(o), lin |-> IF Arriving /\ ~Committed(o) THEN {} ELSE {o},
             arr |-> Arriving /\ ~Committed(o)] :
            o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch /\ (FixDecision /\ o2.dec # 0 => DecBinds(o2))
                                    /\ (BindTargetLease => TgtServes(Byz, o2.tl, ByzLease))
                                    /\ LiveLink(OfferL(o2))}}
    \cup {[has |-> TRUE, ep |-> R.ep, inb |-> ResL(R), lin |-> {}, arr |-> FALSE] : R \in {R2 \in resolves : R2.w = Byz}}
    \cup (IF FixDecision THEN {}
          ELSE {[has |-> TRUE, ep |-> k, inb |-> DecL(d.id), lin |-> {}, arr |-> FALSE] :
                  d \in {d2 \in decs : d2.tgt = Byz}, k \in 1..MaxEpoch})
    \cup (IF ckpt[Byz].rec.has THEN {ckpt[Byz].rec} ELSE {})

ByzCopies ==
    {{}} \cup {{[o |-> o, cm |-> Arriving]} : o \in {o2 \in ByzOwn : \E r \in ByzRecs \ {NoRec} : r.ep = o2.k}}

\* FixStoreGate: the store refuses a lease's writes until its sweep result (a replacement is RECOVERING).
ByzCheckpoint ==
    /\ WithCkpt /\ ByzUp /\ (FixStoreGate => phase[Byz] = "normal")
    /\ \E rec \in ByzRecs, cp \in ByzCopies :
        LET b == [le |-> ByzLease, rec |-> rec, copies |-> cp] IN
        /\ b # ckpt[Byz]
        /\ ckpt' = [ckpt EXCEPT ![Byz] = b]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ghost, newVars>>

(* ------------------------------------------------------------------------ *)
(* Equivocation proofs (ADR-0003 D7 rev 4.2): over artefacts of one signer   *)
(* (source cell and lease). S is a set of [o |-> Offer, c |-> its Commit is  *)
(* in hand].                                                                 *)
(*   P1 two Commits for one (e, k, source lease) with different digests;    *)
(*   P2 a Commit for attempt n and a signed Offer of the same (e, k, source  *)
(*      lease) with a higher attempt;                                        *)
(*   P3 two signed Offers or Commits with one (source lease, attempt) and   *)
(*      different digests.                                                   *)
(* Two bare Offers for one (e, k) are not a proof: an honest retry after a   *)
(* Refused produces exactly that.                                            *)
(* ------------------------------------------------------------------------ *)
EqProof(S) ==
    \E x, y \in S :
        /\ x.o.src = y.o.src /\ x.o.sl = y.o.sl
        /\ \/ (x.c /\ y.c /\ x.o.k = y.o.k /\ x.o # y.o)
           \/ (x.c /\ y.o.k = x.o.k /\ y.o.n > x.o.n)
           \/ (x.o.n = y.o.n /\ x.o # y.o)

\* WithDetect: the cm holds a proof against the Byzantine node: it deny-lists the node and fences its Cell
\* (the sweep follows through Fence). Not counted against MaxCrash.
Detect ==
    /\ WithDetect /\ ByzUp /\ SweepIdle /\ EqProof(byzSeen)
    /\ alive' = [alive EXCEPT ![Byz] = FALSE]
    /\ Wipe(Byz)
    /\ flags' = [flags EXCEPT !.detected = TRUE]
    /\ UNCHANGED <<natt, lease, phase, sweep, sres, resolves, decs, nextId, crashes, worlds, ckpt,
                   offers, commits, legit, gone, cancelled, cont, win, byzSeen, resumes>>

(* ======================================================================== *)
(* Next state                                                                 *)
(* ======================================================================== *)
Next ==
    \/ \E a, b \in Cells : StartOffer(a, b) \/ StartTeleport(a, b)
    \/ \E a, b \in Cells : RecvOffer(a, b) \/ RecvAccept(a, b) \/ RecvRefused(a, b)
                           \/ RecvQuery(a, b) \/ RecvCommit(a, b) \/ RecvCancelled(a, b)
                           \/ LoseChan(a, b) \/ DrainDead(a, b)
    \/ \E a \in Cells : SendQuery(a) \/ CloseWindow(a) \/ RepeatAccept(a) \/ ExpireRin(a) \/ AgeLineage(a)
                        \/ EscSource(a) \/ EscTarget(a) \/ RecvRel(a) \/ LoseRel(a)
    \/ \E r \in Receivers : RecvAnn(r) \/ LoseAnn(r) \/ Stale(r) \/ StartWalk(r) \/ WalkStep(r)
                            \/ RecvRec(r) \/ LoseRec(r) \/ RebindView(r)
    \/ \E c \in Cells : Checkpoint(c) \/ ReleaseCopy(c) \/ Crash(c) \/ Resume(c)
    \/ Fence
    \/ CloseSweepNow
    \/ JoinSweep
    \/ \E c \in Cells : Report(c) \/ ApplySweep(c)
    \/ SweepDecide
    \/ SweepKeepsEarlier
    \/ WorldCrash
    \/ Detect
    \/ \E r \in Receivers : ByzAnnounce(r) \/ ByzGap(r)
    \/ \E b \in Cells : ByzOffer(b) \/ ByzCommit(b) \/ ByzReply(b) \/ ByzConsume(b)
    \/ ByzCheckpoint

Spec == Init /\ [][Next]_vars

(* ======================================================================== *)
(* Properties                                                                 *)
(* ======================================================================== *)

\* A1 / C5: at most one honest Cell with a current lease is ACTIVE for e (ARRIVING and OFFERING do not count:
\* neither simulates nor publishes).
NoDuplicateAuthority ==
    Cardinality({c \in Cells : HonestCell(c) /\ Up(c) /\ st[c] = "active"}) <= 1

\* C5 scoped to what pair links can promise against a Byzantine source: a duplicate between honest Cells
\* exists only if the Byzantine node gave e away twice at the same (e, k, lease).
NoDuplicateUnlessEquivocation == NoDuplicateAuthority \/ flags.equiv

\* The patch's form (pre-Arriving model): an arrival without the source's Commit is no holder of record.
ProvenInb(c) == inb[c].t \notin {"offer", "dec"} \/ Committed(inb[c].o)
NoDuplicateProven ==
    Cardinality({c \in Cells : HonestCell(c) /\ Up(c) /\ st[c] = "active" /\ ProvenInb(c)}) <= 1 \/ flags.equiv

\* C5 as restated in rev 4.2 (WithDetect): a duplicate between honest Cells implies a proof P1-P3 against the
\* signer among the artefacts that reached honest parties.
NoDuplicateWithoutProof == NoDuplicateAuthority \/ EqProof(byzSeen)

\* The strongest reading of "a proof P1-P3 exists" (rev 4.3 runs): over every artefact the Byzantine node signed
\* that an honest party holds, whichever step produced it (byzSeen has only the ByzOffer / ByzCommit ones).
AllByzArt == byzSeen \cup {[o |-> o, c |-> o \in commits] : o \in {o2 \in offers : ByzSignedOffer(o2)}}
NoDuplicateWithoutAnyProof == NoDuplicateAuthority \/ EqProof(AllByzArt)

\* The P1-P3 rule never convicts an honest source (retries, Refused, relay, sweeps, resumes included).
HonestArt == {[o |-> o, c |-> o \in commits] : o \in {o2 \in offers : ~ByzSignedOffer(o2)}}
NoFalseProof == ~EqProof(HonestArt)

\* An honest live source is still OFFERING e to t[2] at epoch t[1] - 1, addressed to t[2]'s lease t[3]. The
\* target may still accept; an observer that already follows it is early, not wrong (ADR-0003 D7: B announces in
\* delta(n+1) while its Accept is still travelling to A). Once the source takes e back (Refused, Resolve) the
\* window closes and an observer still following the target is following a holder that never was one.
PendingTo(t) ==
    \E c \in Cells : /\ HonestCell(c) /\ Up(c) /\ st[c] = "offering"
                     /\ out[c].tgt = t[2] /\ out[c].k + 1 = t[1] /\ otl[c] = t[3]
LegitOrPending(t) == LegitT(t) \/ PendingTo(t)

\* "Observers accept only legitimate transfers": every verified record an honest receiver holds names an
\* (epoch, Cell, lease) that an honest acceptance, a source's received Accept or a cm Resolve established,
\* or one an honest source is still offering to.
ObserversAcceptOnlyLegitimate ==
    \A r \in Receivers : (Observer(r) /\ view[r].known) => LegitOrPending(<<view[r].ep, view[r].h, view[r].hl>>)

\* A3: "no sender can inflate a receiver's epoch" beyond any epoch the protocol legitimately reached or offered.
MaxLegitEpoch == Max({t[1] : t \in legit} \cup {out[c].k + 1 : c \in {c2 \in Cells : st[c2] = "offering"}})
NoEpochInflation == \A r \in Receivers : Observer(r) => view[r].ep <= MaxLegitEpoch

\* RES-18 / A3 bound, as the contracts state it: "a single Byzantine holder cannot capture, in an honest
\* receiver's view, an entity it never held". An honest observer follows the Byzantine node only if it legitimately
\* held e at some point, or an honest source is still offering e to it at that epoch.
NoCaptureOfUnheldEntity ==
    \A r \in Receivers :
        (Observer(r) /\ view[r].known /\ Byz # NoCell /\ view[r].h = Byz /\ view[r].hl = ByzLease)
            => (ByzHeldLegit \/ PendingTo(<<view[r].ep, Byz, ByzLease>>))

\* A3 liveness claim ("an honest observer converges once the cm answers its fetch"), as a safety proxy:
\* the cm never certifies the Byzantine node as holder at an epoch it has already given away.
NoStaleCertificate == ~flags.badcert

\* The other side of that proxy: refutation never withholds the certificate of the current honest holder of
\* record (a bare Offer refuting it would let a lying claimant block convergence).
NoBlockedCertificate == ~flags.blocked

\* RES-18 / A4 / C6: evidence from the Byzantine node (its live report or its batch) never decides a sweep
\* or a cold start, unless it legitimately held e or rests on an Offer to it that is still outstanding.
NoByzantineWin == ~flags.byzwin

\* C6 versus the dead-link rule: the store never refuses an honest Cell's batch (a refusal is a security event).
NoHonestBatchRefused == ~flags.hrefused

\* An ARRIVING entity still counts as held while its arrival can complete: its source committed it, or is still
\* offering it.
HeldNow(c) ==
    \/ st[c] \in {"active", "offering"}
    \/ (st[c] = "arriving" /\ (Committed(inb[c].o) \/ \E a \in Cells : st[a] = "offering" /\ out[a] = inb[c].o))

\* No lost entity (C5): once quiescent (no sweep, no pending result, every Cell up and normal, no frame or relay
\* result in flight), some Cell holds e, unless the Byzantine node legitimately held it (it may delete it).
Quiescent ==
    /\ ~sweep.on
    /\ \A c \in Cells : Up(c) /\ phase[c] = "normal" /\ sres[c] = <<>> /\ rel[c] = {}
    /\ \A p \in Pairs : chan[p] = <<>>
NoLostEntity == Quiescent => (\E c \in Cells : HeldNow(c)) \/ ByzHeldLegit

\* Rev 4.4 diagnostic (the argument of the WatchDue ruling, CA-tla-watch-brief.md): while a decision is open and no
\* sweep runs or has results in flight, either it watches no Cell, or a watched Cell is down (its fence will be
\* due), or a live watched Cell holds evidence of e at >= need: e ACTIVE / ARRIVING / OFFERING, an own Offer copy
\* (copy at k), an incoming RTJ entry (arrival at k + 1), or a committed batch of its current lease that settles.
BatchSettles(b) == (b.rec.has /\ ~b.rec.arr /\ b.rec.ep >= sweep.need) \/ \E cp \in b.copies : cp.o.k >= sweep.need
WatchHolds(c) ==
    \/ (st[c] \in {"active", "arriving", "offering"} /\ ep[c] >= sweep.need)
    \/ \E o \in rtj[c] : o.k >= sweep.need
    \/ \E o \in rin[c] : o.k + 1 >= sweep.need
    \/ (ckpt[c].le = lease[c] /\ BatchSettles(ckpt[c]))
WatchCovers ==
    (WatchDue /\ Settle /\ ~sweep.on /\ sweep.F # {} /\ ~SweepClosed /\ \A c \in Cells : sres[c] = <<>>)
        => \/ sweep.W = {}
           \/ \E c \in sweep.W : ~Up(c)
           \/ \E c \in sweep.W : Up(c) /\ WatchHolds(c)

\* After the Byzantine node's Cell was fenced (detection or crash) and the sweep has run, no duplicate is left.
NoDuplicateAfterFence ==
    (Quiescent /\ Byz # NoCell /\ lease[Byz] > ByzLease) => NoDuplicateAuthority

\* Exploration bound (TLC CONSTRAINT): keeps in-flight sets small.
StateBound ==
    /\ \A r \in Receivers : Cardinality(ann[r]) <= MaxAnn /\ Cardinality(recs[r]) <= 1

TypeOK ==
    /\ st \in [Cells -> {"none", "arriving", "active", "offering"}]
    /\ ep \in [Cells -> Epochs]
    /\ lease \in [Cells -> Leases]
    /\ cont \in [Cells -> Leases]
    /\ \A c \in Cells : cont[c] <= lease[c]
    /\ phase \in [Cells -> {"normal", "recovering"}]
    /\ nextId \in 1..(MaxIds + 1)

(* ======================================================================== *)
(* Trace rendering only (cfg: ALIAS TraceAlias). Not part of the protocol.   *)
(* Offers print as src>tgt@k/Llease (+ :Ltl target lease, dN decision, #n    *)
(* attempt); links as kind:...; Cells as state@epoch Llease (Cc continuity   *)
(* when it differs); views as epoch/holder/Llease, "?" = unknown.            *)
(* ======================================================================== *)
NS(n)   == ToString(n)
OS(o)   == IF o.src = NoCell THEN "-"
           ELSE NS(o.src) \o ">" \o NS(o.tgt) \o "@" \o NS(o.k) \o "/L" \o NS(o.sl)
                \o (IF o.tl # 0 THEN ":L" \o NS(o.tl) ELSE "")
                \o (IF o.dec # 0 THEN " d" \o NS(o.dec) ELSE "") \o (IF o.n # 0 THEN " #" \o NS(o.n) ELSE "")
RS(R)   == "R" \o NS(R.id) \o "{" \o NS(R.w) \o "@" \o NS(R.ep) \o "/L" \o NS(R.wl) \o "}"
LS(l)   == CASE l.t = "fresh"   -> "fresh"
             [] l.t = "resolve" -> RS(l.r)
             [] OTHER           -> l.t \o ":" \o OS(l.o)
CellS(c) == st[c] \o "@" \o NS(ep[c]) \o " L" \o NS(lease[c]) \o (IF cont[c] # lease[c] THEN " C" \o NS(cont[c]) ELSE "")
            \o (IF alive[c] THEN "" ELSE " DEAD") \o (IF phase[c] = "recovering" THEN " RECOVERING" ELSE "")
            \o " in=" \o LS(inb[c]) \o (IF st[c] = "offering" THEN " out=" \o OS(out[c]) ELSE "")
            \o (IF st[c] = "offering" /\ ~win[c] THEN " window-closed" ELSE "")
            \o (IF fwd[c] # NoOffer THEN " fwd=" \o OS(fwd[c]) ELSE "")
MsgS(m) == m.ty \o "@" \o NS(m.k) \o (IF m.o.src # NoCell THEN "[" \o OS(m.o) \o "]" ELSE "")
           \o " from L" \o NS(m.fl) \o " to L" \o NS(m.tl)
ViewS(r) == (IF view[r].known THEN "" ELSE "?") \o NS(view[r].ep) \o "/" \o NS(view[r].h) \o "/L" \o NS(view[r].hl)
            \o (IF fetch[r] THEN " FETCH" ELSE "") \o (IF clm[r] # NoOffer THEN " claim " \o OS(clm[r]) ELSE "")
            \o (IF walk[r].on THEN " walk@" \o NS(walk[r].cur) \o ">=" \o NS(walk[r].need) ELSE "")
AnnS(m) == NS(m.from) \o "@" \o NS(m.ep) \o "/L" \o NS(m.fl) \o " prev " \o NS(m.prev) \o " " \o LS(m.link)
RecS(m) == "Rec " \o NS(m.ep) \o "/" \o NS(m.h) \o "/L" \o NS(m.hl)
CkS(c)  == "L" \o NS(ckpt[c].le)
           \o (IF ckpt[c].rec.has THEN " rec@" \o NS(ckpt[c].rec.ep) \o " " \o LS(ckpt[c].rec.inb)
                                       \o (IF ckpt[c].rec.arr THEN " (arriving)" ELSE "") ELSE " norec")
           \o (IF ckpt[c].copies = {} THEN ""
               ELSE " copies " \o ToString({OS(cp.o) \o (IF cp.cm THEN "+commit" ELSE "") : cp \in ckpt[c].copies}))
SresS(a) == a.kind \o (IF a.kind = "activate" THEN " " \o RS(a.r) ELSE IF a.kind = "drop" THEN "<=" \o NS(a.upto) ELSE "")
RelS(m) == m.ty \o "[" \o OS(m.o) \o "]"

TraceAlias ==
    [cells  |-> [c \in Cells |-> CellS(c)],
     chan   |-> [p \in {q \in Pairs : chan[q] # <<>>} |-> [i \in DOMAIN chan[p] |-> MsgS(chan[p][i])]],
     relay  |-> [c \in {q \in Cells : rel[q] # {}} |-> {RelS(m) : m \in rel[c]}],
     views  |-> [r \in Receivers |-> ViewS(r)],
     ann    |-> [r \in {q \in Receivers : ann[q] # {}} |-> {AnnS(m) : m \in ann[r]}],
     recs   |-> [r \in {q \in Receivers : recs[q] # {}} |-> {RecS(m) : m \in recs[r]}],
     rtj    |-> [c \in {q \in Cells : rtj[q] # {}} |-> {OS(o) : o \in rtj[c]}],
     ckpt   |-> [c \in Cells |-> CkS(c)],
     sweep  |-> IF sweep.on THEN "fenced " \o ToString(sweep.F) \o (IF sweep.cold THEN " COLD" ELSE "")
                                 \o " reported " \o ToString(sweep.reported)
                ELSE IF sweep.F # {} THEN "decided " \o ToString(sweep.F) \o " need " \o NS(sweep.need)
                                          \o (IF Settle /\ ~SweepClosed THEN " (open: batches kept)" ELSE "")
                ELSE "-",
     watch  |-> [W |-> sweep.W, keptOnly |-> sweep.kF, sentAtFence |-> sweep.bz],
     sres   |-> [c \in {q \in Cells : sres[q] # <<>>} |-> [i \in DOMAIN sres[c] |-> SresS(sres[c][i])]],
     signed |-> {OS(o) : o \in offers} \cup {"commit " \o OS(o) : o \in commits}
                \cup {RS(R) : R \in resolves} \cup {"dec" \o NS(d.id) \o " " \o NS(d.src) \o ">" \o NS(d.tgt) : d \in decs},
     byzSeen |-> {OS(x.o) \o (IF x.c THEN "+commit" ELSE "") : x \in byzSeen},
     legit  |-> legit,
     gone   |-> gone,
     flags  |-> flags]
=============================================================================
