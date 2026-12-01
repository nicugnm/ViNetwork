------------------------------- MODULE Authority -------------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* ViNetwork entity-authority protocol (contracts 3.4 A1-A5, 3.5 C1-C6;       *)
(* ADR-0003 D3/D7; ADR-0002 D9 receiver table; ADR-0008 D4):                  *)
(*   - the transfer machine (Offer / Accept / Have / Refused / Query) on      *)
(*     per-link FIFO, at-most-once bus links (B3);                            *)
(*   - the third-party "+1" rule with a pair link or a cm decision link, and  *)
(*     the gap rule (unknown -> AuthorityFetch -> cm chain walk ->            *)
(*     AuthorityRecord);                                                      *)
(*   - the recent-transfer journal (RTJ: Offer copies, incoming entries,      *)
(*     forwarding entries), checkpoints with Offer copies and the store's C6  *)
(*     write-time validation;                                                 *)
(*   - worker crashes, fencing, the C4/A4 sweep and Resolve, and a            *)
(*     whole-world crash with cold start;                                     *)
(*   - partial observers (lossy announcements, staleness), message loss, and  *)
(*     one Byzantine node that holds Cell Byz under a current lease ByzLease  *)
(*     (it signs anything with its own key, replays every signature it has    *)
(*     seen, lies in walks and sweeps, and writes any batch the store         *)
(*     accepts).                                                              *)
(*                                                                            *)
(* One entity e is modelled; every variable is "for e". Positions, bounds and *)
(* reachability are abstracted to TRUE (an attacker always passes them: the   *)
(* worst case for safety; RES-18's geometric bound is out of scope).          *)
(* Where the design text is silent the model follows the reference code named *)
(* in the comment (vn_repl::recovery, vn_repl::authority, vn_cell_manager::   *)
(* bus::walk, vn_cell_worker::cell).                                          *)
(*                                                                            *)
(* Every Fix* constant is FALSE for "the design as written" and TRUE for the  *)
(* proposed fix of the finding it names (see models/*.cfg and README.md). No  *)
(* proposed fix is in the ADRs or contracts yet.                              *)
(*                                                                            *)
(* Ghost variables (legit, gone, cancelled, flags, offers, commits) exist     *)
(* only to state the invariants; no protocol step reads them except as "a     *)
(* valid signature exists" (offers, commits, resolves, decs).                 *)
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
    MaxChan,        \* bound on each FIFO link's queue
    MaxHops,        \* cm chain-walk hop bound (8 in the design)
    MaxIds,         \* bound on cm decision ids (teleport decisions + Resolves)
    MaxAttempt,     \* bound on Offer attempts per Cell
    MaxAnn,         \* bound on AuthorityChanged messages in flight per receiver
    \* ---- feature switches ----
    WithTeleport,   \* discontinuous moves carried by a cm decision
    WithCkpt,       \* checkpoints, Offer copies and the store
    WithFetch,      \* staleness, AuthorityFetch, the cm walk, AuthorityRecord
    \* ---- readings of the design where the text leaves a choice ----
    Lineage,        \* sweep pair evidence uses the whole lineage (code) or only the inbound link (ADR text)
    LeaseAddressed, \* Cell-to-Cell frames name the receiver's lease epoch; a re-granted Cell drops its
                    \* predecessor's frames (TRUE) or receives them (FALSE: routed by CellId, as designed)
    \* ---- proposed fixes (FALSE = the design as written) ----
    FixAttempt,     \* H6-1: Accept / Have / Refused / Query name the Offer attempt, not (e, k)
    FixCommit,      \* H6-2: third parties accept "+1" only with the source's post-Accept Commit
    FixDecision,    \* H6-3: a decision link must be the signed Offer bound to (decision, source, lease, k, target)
    FixHolderProof, \* H6-4: a Holder answer in the cm walk carries the inbound proof of its epoch
    FixClaim,       \* H6-5: the fetch carries the claimant; a Holder answer is refuted by a successor's proof
    FixEvidence,    \* H6-7: in the sweep and at cold start a bare (uncommitted) Offer is no pair evidence
                    \*       against the source's own record or ACTIVE state at the same epoch
    FixSweepCAS,    \* hardening (no design counterexample needed it so far): a winner activates only after
                    \*       every loser dropped e, and only if it is still in the state it reported
    FixSweepEvidence \* H6-9: a sweep / cold-start candidate counts only if its evidence verifies against the
                    \*       rest of the sweep: a claim resting on an Offer needs the source's Commit or the
                    \*       source's own evidence showing that exact Offer outstanding; a live Offer copy needs
                    \*       its source's inbound proof at that epoch
    \* (H6-6 is LeaseAddressed = FALSE; H6-8, equivocation, has no fix in the model: see b6_equivocation.)

ASSUME Byz \in Cells \cup {NoCell}
ASSUME C0 \in Cells
ASSUME NoCell \notin Cells

Receivers == Cells \cup Obs
Epochs    == 0..MaxEpoch
Leases    == 1..(MaxLease + 1)
Pairs     == {p \in Cells \X Cells : p[1] # p[2]}

(* ------------------------------------------------------------------------ *)
(* Signed artefacts.                                                         *)
(* Offer digest (A3): entity, k, source cell + lease, target, decision id;   *)
(* n is the attempt nonce (0 unless FixAttempt).                             *)
(* ------------------------------------------------------------------------ *)
NoOffer == [k |-> 0, src |-> NoCell, sl |-> 0, tgt |-> NoCell, dec |-> 0, n |-> 0]
NoRes   == [ep |-> 0, w |-> NoCell, wl |-> 0, id |-> 0]

\* Inbound links / AuthorityChanged links. t in {"fresh","offer","dec","resolve"}.
Lnk(t, o, r) == [t |-> t, o |-> o, r |-> r]
FreshL       == Lnk("fresh", NoOffer, NoRes)
OfferL(o)    == Lnk(IF o.dec = 0 THEN "offer" ELSE "dec", o, NoRes)
DecL(id)     == Lnk("dec", [NoOffer EXCEPT !.dec = id], NoRes)   \* a bare decision id (design text)
ResL(r)      == Lnk("resolve", NoOffer, r)

NoView   == [known |-> FALSE, ep |-> 0, h |-> NoCell, hl |-> 0]
NoWalk   == [on |-> FALSE, cur |-> NoCell, need |-> 0, off |-> NoView, hops |-> 0]
NoRec    == [has |-> FALSE, ep |-> 0, inb |-> FreshL, lin |-> {}]

VARIABLES
    alive,      \* alive[c]: a worker runs Cell c under its current lease
    lease,      \* lease[c]: the cm's committed lease epoch of Cell c
    phase,      \* phase[c] in {"normal","recovering"} (a replacement waits for its sweep result)
    st,         \* st[c] in {"none","active","offering"}: e in Cell c
    ep,         \* ep[c]: e's authority_epoch in c
    inb,        \* inb[c]: e's inbound link in c
    lin,        \* lin[c]: e's lineage in c (Offers that brought it here)
    out,        \* out[c]: the Offer c is making (st = "offering")
    otl,        \* otl[c]: the target's lease when out[c] was sent
    natt,       \* natt[c]: Offer attempts made by c
    fwd,        \* fwd[c]: forwarding entry after an Accept (Moved answers)
    rtj,        \* rtj[c]: retained outgoing Offer copies
    rin,        \* rin[c]: incoming RTJ entries (accepted Offers)
    view,       \* view[r]: r's last verified (epoch, holder, holder lease); known = FALSE: unknown (gap)
    fetch,      \* fetch[r]: r has an outstanding AuthorityFetch
    seen,       \* seen[r]: Resolve decision ids r has accepted
    chan,       \* chan[<<a,b>>]: FIFO bus link a -> b
    ann,        \* ann[r]: AuthorityChanged messages in flight to r (lossy)
    walk,       \* walk[r]: the cm's chain walk answering r's fetch
    recs,       \* recs[r]: AuthorityRecords in flight to r
    ckpt,       \* ckpt[c]: c's latest committed checkpoint batch
    sweep,      \* the A4 sweep in progress
    sres,       \* sres[c]: sweep results in flight to c (reliable, any delay)
    offers,     \* every Offer an honest Cell signed (the Byzantine can sign ByzOwn at will)
    commits,    \* every Commit an honest source signed (FixCommit)
    resolves,   \* every Resolve the cm signed
    decs,       \* every teleport decision the cm signed
    nextId,     \* next cm decision id
    legit,      \* ghost: <<epoch, cell, lease>> legitimately established holders
    gone,       \* ghost: <<epoch, cell, lease>> holders that legitimately gave e away
    cancelled,  \* ghost: honest Offers whose source took e back (Refused, or re-activated by a Resolve)
    flags,      \* ghost: [equiv, badcert, byzwin] (equivocation seen; stale cm certificate; Byzantine evidence won)
    crashes,    \* worker crashes so far
    worlds      \* whole-world crashes so far

vars == <<alive, lease, phase, st, ep, inb, lin, out, otl, natt, fwd, rtj, rin, view, fetch, seen,
          chan, ann, walk, recs, ckpt, sweep, sres, offers, commits, resolves, decs, nextId,
          legit, gone, cancelled, flags, crashes, worlds>>

cellVars == <<st, ep, inb, lin, out, otl, natt, fwd, rtj, rin>>
obsVars  == <<view, fetch, seen>>
cmVars   == <<alive, lease, phase, sweep, sres, resolves, decs, nextId, crashes, worlds>>
ghost    == <<offers, commits, legit, gone, cancelled, flags>>

(* ------------------------------------------------------------------------ *)
(* Helpers                                                                   *)
(* ------------------------------------------------------------------------ *)
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Up(c)  == alive[c]
IsByz(c)      == Byz # NoCell /\ c = Byz /\ lease[c] = ByzLease   \* the Byzantine node holds c now
HonestCell(c) == ~IsByz(c)
ByzUp         == Byz # NoCell /\ IsByz(Byz) /\ Up(Byz)
LeaseOK(c, l) == lease[c] = l                          \* receivers' lease check on a frame (B4, B7)

\* Offers the Byzantine node can sign at will (its key, any k, any target).
ByzOwn == IF Byz = NoCell THEN {}
          ELSE [k : Epochs, src : {Byz}, sl : {ByzLease}, tgt : Cells \ {Byz}, dec : {0}, n : {0}]
ByzSignedOffer(o) == Byz # NoCell /\ o.src = Byz /\ o.sl = ByzLease

Signed(o)    == o \in offers \/ o \in ByzOwn            \* a valid source signature exists
Committed(o) == o \in commits \/ o \in ByzOwn           \* a valid source Commit exists
PairProof(o) == IF FixCommit THEN Committed(o) ELSE Signed(o)

\* A decision bound to the transferring pair and epoch (FixDecision / proofs).
DecBinds(o) == \E d \in decs : d.id = o.dec /\ d.src = o.src /\ d.sl = o.sl /\ d.k = o.k /\ d.tgt = o.tgt

\* fl: the sender's lease epoch (B7); tl: the lease epoch of the receiver it is addressed to.
Msg(ty, o, k, fl, l, tl) == [ty |-> ty, o |-> o, k |-> k, fl |-> fl, lin |-> l, tl |-> tl]
\* LeaseAddressed: a frame for an earlier lease of the receiving Cell never reaches its replacement.
ForMe(m, b) == ~LeaseAddressed \/ m.tl = lease[b]
Send(a, b, m) == chan' = [chan EXCEPT ![<<a, b>>] = Append(@, m)]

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
(* Result: [v |-> new view, gap |-> BOOLEAN, sid |-> Resolve id accepted]    *)
(* ------------------------------------------------------------------------ *)
Keep(r)   == [v |-> view[r], gap |-> FALSE, sid |-> 0]
Gap(r)    == [v |-> [view[r] EXCEPT !.known = FALSE], gap |-> TRUE, sid |-> 0]
Acc(m, s) == [v |-> [known |-> TRUE, ep |-> m.ep, h |-> m.from, hl |-> m.fl], gap |-> FALSE, sid |-> s]

\* A3 (ii) decision link. Design: the decision names (entity, sender) (verify_decision(d, entity, holder)).
\* FixDecision: the link is the source's signed Offer carrying the decision, bound to the pair and epoch.
DecOK(r, m) ==
    LET o == m.link.o IN
    IF FixDecision
    THEN /\ PairProof(o) /\ DecBinds(o)
         /\ o.tgt = m.from /\ o.src = view[r].h /\ o.sl = view[r].hl /\ o.k = view[r].ep
    ELSE \E d \in decs : d.id = o.dec /\ d.tgt = m.from

ApplyAC(r, m) ==
    LET v == view[r] IN
    IF ~LeaseOK(m.from, m.fl) THEN Keep(r)                                 \* stale lease: dropped
    ELSE IF m.link.t = "resolve" THEN
        LET R == m.link.r IN
        IF /\ R \in resolves /\ R.w = m.from /\ R.wl = m.fl /\ R.ep = m.ep
           /\ R.ep > v.ep /\ R.id \notin seen[r]
        THEN Acc(m, R.id) ELSE Gap(r)                                       \* failed Resolve: event + gap
    ELSE IF ~v.known THEN Gap(r)
    ELSE IF m.ep < v.ep THEN Keep(r)
    ELSE IF m.ep = v.ep THEN (IF v.h = m.from THEN Keep(r) ELSE Gap(r))
    ELSE IF m.ep > v.ep + 1 THEN Gap(r)
    ELSE IF m.prev # v.h THEN Gap(r)
    ELSE IF m.link.t = "offer" THEN
        LET o == m.link.o IN
        IF ~PairProof(o) THEN Gap(r)                                        \* invalid link: event + gap
        ELSE IF o.tgt # m.from \/ o.src # v.h \/ o.k # v.ep THEN Gap(r)     \* A3.link: event + gap
        ELSE IF o.sl # v.hl THEN Gap(r)                                     \* previous holder re-granted
        ELSE Acc(m, 0)
    ELSE IF m.link.t = "dec" THEN
        IF DecOK(r, m) THEN Acc(m, 0) ELSE Gap(r)                           \* bounds only, no reachability
    ELSE Gap(r)

SetView(r, res) ==
    /\ view' = [view EXCEPT ![r] = res.v]
    /\ fetch' = [fetch EXCEPT ![r] = @ \/ res.gap]
    /\ seen' = [seen EXCEPT ![r] = IF res.sid = 0 THEN @ ELSE @ \cup {res.sid}]

(* ------------------------------------------------------------------------ *)
(* Initial state: e spawned and checkpointed in C0 at epoch 0, lease 1.      *)
(* ------------------------------------------------------------------------ *)
Init ==
    /\ alive    = [c \in Cells |-> TRUE]
    /\ lease    = [c \in Cells |-> 1]
    /\ phase    = [c \in Cells |-> "normal"]
    /\ st       = [c \in Cells |-> IF c = C0 THEN "active" ELSE "none"]
    /\ ep       = [c \in Cells |-> 0]
    /\ inb      = [c \in Cells |-> FreshL]
    /\ lin      = [c \in Cells |-> {}]
    /\ out      = [c \in Cells |-> NoOffer]
    /\ otl      = [c \in Cells |-> 0]
    /\ natt     = [c \in Cells |-> 0]
    /\ fwd      = [c \in Cells |-> NoOffer]
    /\ rtj      = [c \in Cells |-> {}]
    /\ rin      = [c \in Cells |-> {}]
    /\ view     = [r \in Receivers |-> [known |-> TRUE, ep |-> 0, h |-> C0, hl |-> 1]]
    /\ fetch    = [r \in Receivers |-> FALSE]
    /\ seen     = [r \in Receivers |-> {}]
    /\ chan     = [p \in Pairs |-> <<>>]
    /\ ann      = [r \in Receivers |-> {}]
    /\ walk     = [r \in Receivers |-> NoWalk]
    /\ recs     = [r \in Receivers |-> {}]
    /\ ckpt     = [c \in Cells |-> [le |-> 1,
                     rec |-> IF c = C0 THEN [has |-> TRUE, ep |-> 0, inb |-> FreshL, lin |-> {}] ELSE NoRec,
                     copies |-> {}]]
    /\ sweep    = [on |-> FALSE, F |-> {}, reports |-> {}, reported |-> {}, cold |-> FALSE]
    /\ sres     = [c \in Cells |-> <<>>]
    /\ offers   = {}
    /\ commits  = {}
    /\ resolves = {}
    /\ decs     = {}
    /\ nextId   = 1
    /\ legit    = {<<0, C0, 1>>}
    /\ gone     = {}
    /\ cancelled = {}
    /\ flags    = [equiv |-> FALSE, badcert |-> FALSE, byzwin |-> FALSE]
    /\ crashes  = 0
    /\ worlds   = 0

(* ======================================================================== *)
(* Transfer machine (ADR-0003 D7). The Byzantine Cell may also run these     *)
(* honest steps; its extra powers are in the Byzantine section.              *)
(* ======================================================================== *)

\* Source side of a new Offer o from a to b (shared by crossings and teleports).
OfferOut(a, b, o) ==
    /\ natt' = [natt EXCEPT ![a] = @ + 1]
    /\ st'   = [st EXCEPT ![a] = "offering"]
    /\ out'  = [out EXCEPT ![a] = o]
    /\ otl'  = [otl EXCEPT ![a] = lease[b]]
    /\ rtj'  = [rtj EXCEPT ![a] = IF WithCkpt THEN @ \cup {o} ELSE @]
    /\ offers' = offers \cup {o}
    /\ Send(a, b, Msg("offer", o, o.k, lease[a], lin[a], lease[b]))

CanOffer(a, b) ==
    /\ Up(a) /\ phase[a] = "normal" /\ st[a] = "active" /\ a # b
    /\ ep[a] < MaxEpoch /\ natt[a] < MaxAttempt
    /\ Len(chan[<<a, b>>]) < MaxChan

\* A (ACTIVE @k) crosses past H: OFFERING, RTJ_out(copy), Offer{e, k, sig_A} -> B.
StartOffer(a, b) ==
    /\ CanOffer(a, b)
    /\ OfferOut(a, b, [k |-> ep[a], src |-> a, sl |-> lease[a], tgt |-> b, dec |-> 0,
                       n |-> IF FixAttempt THEN natt[a] + 1 ELSE 0])
    /\ UNCHANGED <<ep, inb, lin, fwd, rin, obsVars, ann, walk, recs, ckpt, cmVars, commits, legit, gone, cancelled,
                   flags>>

\* A discontinuous move (teleport / PlaceDecision): the cm signs a decision for e into b (it records the
\* source, its lease and k too; the design's receivers check only (entity, target)).
StartTeleport(a, b) ==
    /\ WithTeleport
    /\ CanOffer(a, b) /\ nextId <= MaxIds
    /\ decs' = decs \cup {[id |-> nextId, tgt |-> b, src |-> a, sl |-> lease[a], k |-> ep[a]]}
    /\ nextId' = nextId + 1
    /\ OfferOut(a, b, [k |-> ep[a], src |-> a, sl |-> lease[a], tgt |-> b, dec |-> nextId,
                       n |-> IF FixAttempt THEN natt[a] + 1 ELSE 0])
    /\ UNCHANGED <<ep, inb, lin, fwd, rin, obsVars, ann, walk, recs, ckpt, alive, lease, phase, sweep, sres,
                   resolves, crashes, worlds, commits, legit, gone, cancelled, flags>>

\* B's admission (A3: an Offer counts only from e's current authority in B's verified view; geometry and
\* deferred admission are the nondeterministic choice between this and Refused).
OfferAdmissible(a, b, m) ==
    LET o == m.o IN
    /\ LeaseOK(a, m.fl)
    /\ st[b] = "none" /\ phase[b] = "normal"
    /\ o.src = a /\ o.tgt = b
    /\ view[b].known /\ view[b].h = a /\ view[b].hl = o.sl /\ view[b].ep = o.k
    /\ o.k < MaxEpoch

\* B becomes ACTIVE @k+1 with the Offer as its inbound link. Ghosts: an honest acceptance is legitimate at
\* once; a Byzantine source's Offer accepted by an honest Cell means the Byzantine gave e away at k.
AcceptOffer(b, m) ==
    LET o == m.o
        k1 == o.k + 1 IN
    /\ st'   = [st EXCEPT ![b] = "active"]
    /\ ep'   = [ep EXCEPT ![b] = k1]
    /\ inb'  = [inb EXCEPT ![b] = OfferL(o)]
    /\ lin'  = [lin EXCEPT ![b] = IF Lineage THEN m.lin \cup {o} ELSE {o}]
    /\ rin'  = [rin EXCEPT ![b] = @ \cup {o}]
    /\ view' = [view EXCEPT ![b] = [known |-> TRUE, ep |-> k1, h |-> b, hl |-> lease[b]]]
    /\ legit' = IF HonestCell(b) THEN legit \cup {<<k1, b, lease[b]>>} ELSE legit
    /\ gone' = IF HonestCell(b) /\ ByzSignedOffer(o) THEN gone \cup {<<o.k, Byz, ByzLease>>} ELSE gone
    /\ flags' = IF HonestCell(b) /\ ByzSignedOffer(o) /\ <<o.k, Byz, ByzLease>> \in gone
                THEN [flags EXCEPT !.equiv = TRUE] ELSE flags

RecvOffer(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "offer"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ Len(chan[<<b, a>>]) < MaxChan
    /\ LET m == Head(chan[<<a, b>>])
           rest == Tail(chan[<<a, b>>]) IN
       \/ \* admissible: ACTIVE @k+1, Accept, AuthorityChanged (FixCommit: after the source's Commit)
          /\ OfferAdmissible(a, b, m)
          /\ AcceptOffer(b, m)
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("accept", AnsId(m.o), m.o.k + 1, lease[b], {}, m.fl))]
          /\ IF FixCommit THEN UNCHANGED ann ELSE Announce(b, m.o.k + 1, a, OfferL(m.o))
          /\ UNCHANGED <<out, otl, natt, fwd, rtj, fetch, seen>>
       \/ \* a duplicate of the Offer it already accepted: repeat the Accept
          /\ st[b] # "none" /\ inb[b].o = m.o
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("accept", AnsId(m.o), ep[b], lease[b], {}, m.fl))]
          /\ UNCHANGED <<cellVars, obsVars, ann, legit, gone, flags>>
       \/ \* refused (not admissible, Defer, lease check failed, unknown entity -> fetch)
          /\ ~(st[b] # "none" /\ inb[b].o = m.o)
          /\ chan' = [chan EXCEPT ![<<a, b>>] = rest,
                                  ![<<b, a>>] = Append(@, Msg("refused", AnsId(m.o), m.o.k, lease[b], {}, m.fl))]
          /\ fetch' = [fetch EXCEPT ![b] = @ \/ (WithFetch /\ ~view[b].known)]
          /\ UNCHANGED <<cellVars, view, seen, ann, legit, gone, flags>>
    /\ UNCHANGED <<cmVars, walk, recs, ckpt, offers, commits, cancelled>>

\* A receives Accept{k+1} or Have{k+1} from its target: OFFERING -> ABSENT, forwarding entry.
\* FixCommit: A signs a Commit over the accepted Offer and sends it to B.
RecvAccept(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "accept"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ FixCommit => Len(chan[<<a, b>>]) < MaxChan
    /\ LET m == Head(chan[<<b, a>>])
           rest == Tail(chan[<<b, a>>]) IN
       IF /\ st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k + 1
          /\ Answers1(m, out[a]) /\ LeaseOK(b, m.fl)
       THEN /\ st'  = [st EXCEPT ![a] = "none"]
            /\ fwd' = [fwd EXCEPT ![a] = out[a]]
            /\ out' = [out EXCEPT ![a] = NoOffer]
            /\ view' = [view EXCEPT ![a] = [known |-> TRUE, ep |-> m.k, h |-> b, hl |-> m.fl]]
            /\ legit' = legit \cup {<<m.k, b, m.fl>>}           \* a Byzantine target is legitimate from here
            /\ gone' = gone \cup {<<out[a].k, a, lease[a]>>}
            /\ IF FixCommit
               THEN /\ commits' = commits \cup {out[a]}
                    /\ chan' = [chan EXCEPT ![<<b, a>>] = rest,
                                            ![<<a, b>>] = Append(@, Msg("commit", out[a], m.k, lease[a], {}, m.fl))]
               ELSE /\ chan' = [chan EXCEPT ![<<b, a>>] = rest]
                    /\ UNCHANGED commits
            /\ UNCHANGED <<ep, inb, lin, otl, natt, rtj, rin>>
       ELSE /\ chan' = [chan EXCEPT ![<<b, a>>] = rest]
            /\ UNCHANGED <<cellVars, view, commits, legit, gone>>
    /\ UNCHANGED <<cmVars, fetch, seen, ann, walk, recs, ckpt, offers, cancelled, flags>>

\* FixCommit only: B receives the source's Commit and announces with it as the link.
RecvCommit(a, b) ==
    /\ FixCommit
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "commit"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ LET m == Head(chan[<<a, b>>]) IN
       /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
       /\ IF st[b] = "active" /\ inb[b].o = m.o /\ ep[b] = m.o.k + 1 /\ LeaseOK(a, m.fl)
          THEN Announce(b, ep[b], a, OfferL(m.o))
          ELSE UNCHANGED ann
    /\ UNCHANGED <<cmVars, cellVars, obsVars, walk, recs, ckpt, ghost>>

\* A receives Refused{k}: OFFERING -> ACTIVE @k; the RTJ entry is cancelled.
RecvRefused(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "refused"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ LET m == Head(chan[<<b, a>>]) IN
       /\ chan' = [chan EXCEPT ![<<b, a>>] = Tail(@)]
       /\ IF /\ st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k
             /\ Answers1(m, out[a]) /\ LeaseOK(b, m.fl)
          THEN /\ st'  = [st EXCEPT ![a] = "active"]
               /\ rtj' = [rtj EXCEPT ![a] = @ \ {out[a]}]
               /\ out' = [out EXCEPT ![a] = NoOffer]
               /\ cancelled' = cancelled \cup {out[a]}
          ELSE UNCHANGED <<st, rtj, out, cancelled>>
    /\ UNCHANGED <<cmVars, ep, inb, lin, otl, natt, fwd, rin, obsVars, ann, walk, recs, ckpt,
                   offers, commits, legit, gone, flags>>

\* 500 ms without an answer: Query{k} on the same ordered link (repeatable; stands in for the 1 s
\* escalation too, which ends the same way between live Cells).
SendQuery(a) ==
    /\ Up(a) /\ st[a] = "offering"
    /\ LET b == out[a].tgt IN
       /\ chan[<<a, b>>] = <<>>          \* at most one outstanding question (bounds the queue)
       /\ Send(a, b, Msg("query", AnsId(out[a]), out[a].k, lease[a], {}, otl[a]))
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

\* B answers Query{k}: Have(k+1) if it accepted that Offer (held now or in its incoming RTJ), else Refused.
\* (A replacement in RECOVERING answers too: the design does not say otherwise; vn_cell_worker::cell::on_query.)
RecvQuery(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>> /\ Head(chan[<<a, b>>]).ty = "query"
    /\ Up(b) /\ ForMe(Head(chan[<<a, b>>]), b)
    /\ Len(chan[<<b, a>>]) < MaxChan
    /\ LET m == Head(chan[<<a, b>>])
           had == \E o \in rin[b] : o.src = a /\ o.k = m.k /\ (FixAttempt => o = m.o) IN
       IF LeaseOK(a, m.fl)
       THEN chan' = [chan EXCEPT ![<<a, b>>] = Tail(@),
                                 ![<<b, a>>] = Append(@, IF had THEN Msg("accept", m.o, m.k + 1, lease[b], {}, m.fl)
                                                          ELSE Msg("refused", m.o, m.k, lease[b], {}, m.fl))]
       ELSE chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

\* B3: at-most-once. Any queued message may be lost; FIFO order of the rest is kept.
LoseChan(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>>
    /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

\* Frames to a dead worker, or (LeaseAddressed) to an earlier lease of the Cell, are gone.
DrainDead(a, b) ==
    /\ <<a, b>> \in Pairs
    /\ chan[<<a, b>>] # <<>>
    /\ ~Up(b) \/ (LeaseAddressed /\ Head(chan[<<a, b>>]).tl # lease[b])
    /\ chan' = [chan EXCEPT ![<<a, b>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

(* ======================================================================== *)
(* Observers: AuthorityChanged, staleness, the cm fetch and AuthorityRecord   *)
(* ======================================================================== *)
Holding(r) == r \in Cells /\ st[r] # "none"     \* a Cell's own entity is not judged by its view

RecvAnn(r) ==
    /\ Observer(r)
    /\ \E m \in ann[r] :
        /\ ann' = [ann EXCEPT ![r] = @ \ {m}]
        /\ IF Holding(r) THEN UNCHANGED obsVars ELSE SetView(r, ApplyAC(r, m))
    /\ UNCHANGED <<cmVars, cellVars, chan, walk, recs, ckpt, ghost>>

LoseAnn(r) ==
    /\ \E m \in ann[r] : ann' = [ann EXCEPT ![r] = @ \ {m}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, walk, recs, ckpt, ghost>>

\* "> 2 s without an update" or any other gap: unknown, keep the last verified record, fetch.
Stale(r) ==
    /\ WithFetch /\ Observer(r) /\ view[r].known /\ ~Holding(r)
    /\ view' = [view EXCEPT ![r].known = FALSE]
    /\ fetch' = [fetch EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<cmVars, cellVars, seen, chan, ann, walk, recs, ckpt, ghost>>

\* The cm starts a chain walk from r's anchor (last verified holder), or the creator for an unseen entity.
StartWalk(r) ==
    /\ WithFetch /\ Observer(r) /\ fetch[r] /\ ~walk[r].on /\ recs[r] = {}
    /\ walk' = [walk EXCEPT ![r] =
                 [on |-> TRUE, cur |-> IF view[r].h = NoCell THEN C0 ELSE view[r].h,
                  need |-> view[r].ep, off |-> NoView, hops |-> 0]]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, recs, ckpt, ghost>>

\* Proof that Cell x holds e at epoch k by link l (FixHolderProof; also the store's C6 check).
Proves(x, k, l) ==
    \/ (l.t = "fresh" /\ k = 0 /\ x = C0)
    \/ (l.t \in {"offer", "dec"} /\ PairProof(l.o) /\ (l.t = "dec" => DecBinds(l.o))
        /\ l.o.tgt = x /\ k = l.o.k + 1)
    \/ (l.t = "resolve" /\ l.r \in resolves /\ l.r.w = x /\ l.r.wl = lease[x] /\ l.r.ep = k)

\* Links that could prove the Byzantine node's epoch (anything else fails Proves anyway).
ByzProofLinks ==
    {FreshL} \cup {OfferL(o) : o \in {o2 \in offers : o2.tgt = Byz}} \cup {ResL(R) : R \in {R2 \in resolves : R2.w = Byz}}

\* FixClaim: the fetch names the claimant whose stream caused the gap (modelled as: any honest live Cell
\* that holds e); the cm refutes a certificate for x at k if the claimant shows x's own signed Offer at >= k
\* (x signed e away; a bare Offer suffices here because it only withholds a certificate, never grants one).
Refuted(x, k) ==
    \E y \in Cells :
        /\ y # x /\ HonestCell(y) /\ Up(y) /\ st[y] # "none"
        /\ \E o \in lin[y] \cup (IF inb[y].t \in {"offer", "dec"} THEN {inb[y].o} ELSE {}) :
              o.src = x /\ o.k >= k /\ Signed(o)

\* FixHolderProof: a Holder or Offering answer must prove the epoch it claims.
HolderOK(x, k, l) == FixHolderProof => Proves(x, k, l)

\* What Cell x answers to AuthorityQuery{e}: kind, epoch, the Offer it names, and its proof link.
HonestAnswers(x) ==
    IF ~Up(x) THEN {[kind |-> "none", ep |-> 0, o |-> NoOffer, l |-> FreshL]}
    ELSE IF st[x] = "active" THEN {[kind |-> "holder", ep |-> ep[x], o |-> NoOffer, l |-> inb[x]]}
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

\* The cm signs an AuthorityRecord. Ghost: a record naming the Byzantine node at an epoch it has already
\* given away, while it holds e at no later epoch, means that receiver cannot converge (A3 liveness claim):
\* every later fetch walks from the same anchor and gets the same answer.
Finish(r, rec) ==
    /\ recs' = [recs EXCEPT ![r] = @ \cup {rec}]
    /\ walk' = [walk EXCEPT ![r] = NoWalk]
    /\ flags' = IF rec.h = Byz /\ rec.hl = ByzLease /\ <<rec.ep, Byz, ByzLease>> \in gone /\ ~ByzHoldsNow
                THEN [flags EXCEPT !.badcert = TRUE] ELSE flags

\* The walk ends without a record (FetchError): the receiver stays unknown and retries.
NoAnswer(r) ==
    /\ walk' = [walk EXCEPT ![r] = NoWalk]
    /\ UNCHANGED <<recs, flags>>

Certify(r, rec) == IF FixClaim /\ Refuted(rec.h, rec.ep) THEN NoAnswer(r) ELSE Finish(r, rec)

Fallback(r, w) == IF w.off.known THEN Certify(r, w.off) ELSE NoAnswer(r)

\* One hop of the walk (ADR-0003 D7; vn_cell_manager::bus::walk). Hops interleave with transfers.
WalkStep(r) ==
    /\ WithFetch /\ walk[r].on
    /\ LET w == walk[r]
           x == w.cur IN
       \E a \in Answers(x) :
          CASE a.kind = "holder" ->
                 IF a.ep < w.need \/ ~HolderOK(x, a.ep, a.l)
                 THEN Fallback(r, w)
                 ELSE Certify(r, [known |-> TRUE, ep |-> a.ep, h |-> x, hl |-> lease[x]])
            [] a.kind = "moved" ->
                 LET o == a.o IN
                 IF ~(PairProof(o) /\ o.src = x /\ o.k + 1 = a.ep /\ o.k >= w.need) \/ w.hops >= MaxHops
                 THEN Fallback(r, w)
                 ELSE /\ walk' = [walk EXCEPT ![r] = [on |-> TRUE, cur |-> o.tgt, need |-> a.ep,
                                                      off |-> NoView, hops |-> w.hops + 1]]
                      /\ UNCHANGED <<recs, flags>>
            [] a.kind = "offering" ->
                 LET o == a.o IN
                 IF ~(Signed(o) /\ o.src = x /\ o.k = a.ep /\ a.ep >= w.need /\ HolderOK(x, a.ep, a.l))
                    \/ w.hops >= MaxHops
                 THEN Fallback(r, w)
                 ELSE /\ walk' = [walk EXCEPT ![r] =
                                   [on |-> TRUE, cur |-> o.tgt, need |-> a.ep + 1,
                                    off |-> [known |-> TRUE, ep |-> a.ep, h |-> x, hl |-> lease[x]],
                                    hops |-> w.hops + 1]]
                      /\ UNCHANGED <<recs, flags>>
            [] OTHER -> Fallback(r, w)
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, ckpt, offers, commits, legit, gone, cancelled>>

\* AuthorityRecord: accepted only as the answer to r's own fetch, holder lease current, not behind.
RecvRec(r) ==
    /\ Observer(r)
    /\ \E m \in recs[r] :
        /\ recs' = [recs EXCEPT ![r] = @ \ {m}]
        /\ IF fetch[r] /\ ~Holding(r) /\ LeaseOK(m.h, m.hl) /\ m.ep >= view[r].ep
           THEN /\ view' = [view EXCEPT ![r] = m]
                /\ fetch' = [fetch EXCEPT ![r] = FALSE]
           ELSE UNCHANGED <<view, fetch>>
    /\ UNCHANGED <<cmVars, cellVars, seen, chan, ann, walk, ckpt, ghost>>

LoseRec(r) ==
    /\ \E m \in recs[r] : recs' = [recs EXCEPT ![r] = @ \ {m}]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, ckpt, ghost>>

(* ======================================================================== *)
(* Checkpoints and the store (C1-C3, C6; ADR-0008 D4)                         *)
(* ======================================================================== *)

\* An honest batch: e as a record if ACTIVE (an OFFERING entity rides as its Offer copy), plus every
\* retained Offer copy. The store's fence floor: only the current lease holder writes.
Checkpoint(c) ==
    /\ WithCkpt /\ Up(c) /\ phase[c] = "normal" /\ HonestCell(c)
    /\ LET b == [le |-> lease[c],
                 rec |-> IF st[c] = "active" THEN [has |-> TRUE, ep |-> ep[c], inb |-> inb[c], lin |-> lin[c]]
                         ELSE NoRec,
                 copies |-> rtj[c]] IN
       /\ b # ckpt[c]
       /\ ckpt' = [ckpt EXCEPT ![c] = b]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ghost>>

\* C3: an Offer copy is released once the target's committed checkpoint acknowledges e at >= k+1
\* (the 12 s retention is a timing floor the untimed model does not need).
Acked(o) ==
    \/ (ckpt[o.tgt].rec.has /\ ckpt[o.tgt].rec.ep >= o.k + 1)
    \/ (\E o2 \in ckpt[o.tgt].copies : o2.k >= o.k + 1)

ReleaseCopy(c) ==
    /\ WithCkpt /\ Up(c) /\ HonestCell(c)
    /\ \E o \in rtj[c] :
        /\ o # out[c] /\ Acked(o)
        /\ rtj' = [rtj EXCEPT ![c] = @ \ {o}]
    /\ UNCHANGED <<cmVars, st, ep, inb, lin, out, otl, natt, fwd, rin, obsVars, chan, ann, walk, recs,
                   ckpt, ghost>>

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
    /\ seen' = [seen EXCEPT ![x] = {}]
    /\ walk' = [walk EXCEPT ![x] = NoWalk]
    /\ recs' = [recs EXCEPT ![x] = {}]
    /\ ann'  = [ann EXCEPT ![x] = {}]
    \* B3 at-most-once on link failure: frames queued towards the dead node are lost. Frames it sent stay.
    /\ chan' = [p \in Pairs |-> IF p[2] = x THEN <<>> ELSE chan[p]]

\* A worker dies (also the Byzantine node: it may stop heart-beating on purpose).
Crash(x) ==
    /\ Up(x) /\ crashes < MaxCrash /\ ~sweep.on
    /\ alive' = [alive EXCEPT ![x] = FALSE]
    /\ Wipe(x)
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<natt, lease, phase, sweep, sres, resolves, decs, nextId, worlds, ckpt, ghost>>

\* The cm fences every expired Cell in one sweep (rule d), grants each to a replacement at lease + 1
\* (RECOVERING until its sweep result) and asks the live workers for their C4 reports.
Fence ==
    /\ ~sweep.on
    /\ LET F == {c \in Cells : ~Up(c)} IN
       /\ F # {}
       /\ \A c \in F : lease[c] <= MaxLease
       /\ lease' = [c \in Cells |-> IF c \in F THEN lease[c] + 1 ELSE lease[c]]
       /\ alive' = [c \in Cells |-> alive[c] \/ c \in F]
       /\ phase' = [c \in Cells |-> IF c \in F THEN "recovering" ELSE phase[c]]
       /\ sweep' = [on |-> TRUE, F |-> F, reports |-> {}, reported |-> {}, cold |-> FALSE]
    /\ UNCHANGED <<cellVars, obsVars, chan, ann, walk, recs, ckpt, sres, resolves, decs, nextId,
                   crashes, worlds, ghost>>

\* Sweep candidates (vn_repl::recovery::Cand). byz: the evidence comes from the Byzantine node.
Cand(h, lv, kd, e2, il, o, l, bz) ==
    [holder |-> h, live |-> lv, kind |-> kd, ep |-> e2, inb |-> il, offer |-> o, lin |-> l, byz |-> bz]

\* What an honest live worker reports (C4): e if it holds it, its RTJ entries naming a fenced Cell
\* (outgoing copies to it; incoming entries from it for an entity it has passed on).
HonestReport(c, F) ==
    (IF st[c] = "active" THEN {Cand(c, TRUE, "active", ep[c], inb[c], NoOffer, lin[c], FALSE)} ELSE {})
    \cup (IF st[c] = "offering" THEN {Cand(c, TRUE, "offering", ep[c], inb[c], out[c], lin[c], FALSE)} ELSE {})
    \cup {Cand(c, TRUE, "copy", o.k, FreshL, o, {}, FALSE) : o \in {o2 \in rtj[c] : o2 # out[c] /\ o2.tgt \in F}}
    \cup {Cand(c, TRUE, "passed", o.k + 1, OfferL(o), NoOffer, {o}, FALSE) :
            o \in {o2 \in rin[c] : o2.src \in F /\ ~(st[c] # "none" /\ inb[c].o = o2)}}

\* A Byzantine report: anything whose links verify (A4: the cm checks every signature, never a bare
\* report): a claim to hold e via any Offer naming it or a Resolve naming it, a copy of any Offer it can
\* sign to a fenced Cell, each with an optional extra lineage element it has seen.
ByzLin == {{}} \cup {{o} : o \in offers}
ByzReports(F) ==
    {{}}
    \cup {{Cand(Byz, TRUE, "active", o.k + 1, OfferL(o), NoOffer, l \cup {o}, TRUE)} :
             o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch}, l \in ByzLin}
    \cup {{Cand(Byz, TRUE, "active", R.ep, ResL(R), NoOffer, l, TRUE)} :
             R \in {R2 \in resolves : R2.w = Byz}, l \in ByzLin}
    \cup (IF FixSweepEvidence
          \* H6-9: a live copy carries its source's proof of holding e at that epoch (an Offer to it at k - 1 or
          \* a Resolve naming it), like C6 already demands of batch copies
          THEN {{Cand(Byz, TRUE, "copy", p[1].k, OfferL(p[2]), p[1], l, TRUE)} :
                   p \in {q \in {o3 \in ByzOwn : o3.tgt \in F} \X {o4 \in offers : o4.tgt = Byz} :
                            q[2].k + 1 = q[1].k},
                   l \in ByzLin}
               \cup {{Cand(Byz, TRUE, "copy", p[1].k, ResL(p[2]), p[1], l, TRUE)} :
                   p \in {q \in {o3 \in ByzOwn : o3.tgt \in F} \X {R2 \in resolves : R2.w = Byz} :
                            q[2].ep = q[1].k},
                   l \in ByzLin}
          ELSE {{Cand(Byz, TRUE, "copy", o.k, FreshL, o, l, TRUE)} :
                   o \in {o2 \in ByzOwn : o2.tgt \in F}, l \in ByzLin})

Report(c) ==
    /\ sweep.on /\ ~sweep.cold
    /\ Up(c) /\ c \notin sweep.F /\ c \notin sweep.reported
    /\ \E rep \in (IF IsByz(c) THEN ByzReports(sweep.F) \cup {HonestReport(c, sweep.F)}
                   ELSE {HonestReport(c, sweep.F)}) :
         sweep' = [sweep EXCEPT !.reports = @ \cup rep, !.reported = @ \cup {c}]
    /\ UNCHANGED <<alive, lease, phase, sres, resolves, decs, nextId, crashes, worlds,
                   cellVars, obsVars, chan, ann, walk, recs, ckpt, ghost>>

\* Committed batches of the fenced Cells (a batch written by the Byzantine node is marked).
BatchCands(F) ==
    {Cand(c, FALSE, "record", ckpt[c].rec.ep, ckpt[c].rec.inb, NoOffer, ckpt[c].rec.lin,
          c = Byz /\ ckpt[c].le = ByzLease) : c \in {c2 \in F : ckpt[c2].rec.has}}
    \cup UNION {{Cand(c, FALSE, "copy", o.k, FreshL, o, {}, c = Byz /\ ckpt[c].le = ByzLease) :
                   o \in ckpt[c].copies} : c \in F}

\* vn_repl::recovery::supersedes. Without Lineage only the inbound link is pair evidence (ADR text:
\* "the target's record at k+1 linked to the source's Offer copy at k").
EvLinks(a) == (IF Lineage THEN {o \in a.lin : o.src # NoCell} ELSE {})
              \cup (IF a.inb.t \in {"offer", "dec"} THEN {a.inb.o} ELSE {})

\* FixEvidence: an Offer at k proves that its source gave e away at k only with the source's Commit; a bare
\* Offer still retires the source's Offer copy or OFFERING state, and anything of the source below k.
Evidence(l, b) ==
    \/ ~FixEvidence
    \/ Committed(l)
    \/ b.kind \in {"copy", "offering"}
    \/ l.k > b.ep

Supersedes(a, b) ==
    /\ a # b
    /\ b.kind # "passed"
    /\ \/ \E l \in EvLinks(a) :
             \/ (l.src = b.holder /\ l.k >= b.ep /\ a.holder # b.holder /\ Evidence(l, b))
             \/ (b.kind \in {"copy", "offering"} /\ b.offer.tgt = l.src /\ b.ep < l.k)
       \/ (a.inb.t = "resolve" /\ a.inb.r.ep = a.ep /\ b.ep < a.ep)
       \/ (a.holder = b.holder /\ ((a.live /\ ~b.live)
                                   \/ (a.live = b.live /\ a.kind \in {"active", "record"} /\ a.ep > b.ep)))
       \* FixEvidence: the source's own record or ACTIVE state at k outranks a claim at k + 1 that rests
       \* on its uncommitted Offer at k (it was refused, or the target never took e).
       \/ (FixEvidence /\ a.kind \in {"record", "active"} /\ b.inb.t \in {"offer", "dec"}
           /\ b.inb.o.src = a.holder /\ b.inb.o.k = a.ep /\ ~Committed(b.inb.o))

KindRank(k) == CASE k = "active" -> 0 [] k = "offering" -> 1 [] k = "record" -> 2 [] OTHER -> 3

TargetsFenced(c, F) == c.offer # NoOffer /\ c.offer.tgt \in F

\* Unsuperseded candidates that can hold e (vn_repl::recovery::decide): no "passed" evidence, no live copy
\* whose target is live (that target took e and reports it).
Holders(cands, F) ==
    LET live2 == {b \in cands : ~\E a \in cands : Supersedes(a, b)} IN
    {c \in live2 : c.kind # "passed" /\ ~(c.live /\ c.kind = "copy" /\ ~TargetsFenced(c, F))}

\* A contest (several holders) is broken by kind, then by lowest CellId in the code. CellIds are arbitrary
\* with respect to which node is Byzantine, so the model lets any candidate of the best kind win.
Top(H) == {b \in H : \A c \in H : KindRank(b.kind) <= KindRank(c.kind)}

\* A copy restores into its fenced target (rule b), anything else into its holder.
IntoCell(best, F) == IF best.kind = "copy" /\ best.offer.tgt \in F THEN best.offer.tgt ELSE best.holder

\* Only an uncontested live ACTIVE holder, or a live source OFFERING to a live target, keeps e without one.
NeedsResolve(best, H, F) ==
    ~( (best.kind = "active" /\ best.live /\ Cardinality(H) = 1)
     \/ (best.kind = "offering" /\ best.live /\ ~TargetsFenced(best, F) /\ Cardinality(H) = 1))

\* Holders that must drop e (or whose replacement must not restore it) when they do not win.
IsLoser(c, F) == c.kind # "passed" /\ (c.kind \in {"active", "offering"} \/ c.holder \in F)

NoBest == Cand(NoCell, FALSE, "none", 0, FreshL, NoOffer, {}, FALSE)

\* What a Cell looks like now (FixSweepCAS compares it on arrival).
Snap(c) == [st |-> st[c], ep |-> ep[c], out |-> out[c]]

\* The Byzantine node legitimately held e at some point (Byz-named legit triples).
ByzHeldLegit == \E t \in legit : t[2] = Byz /\ t[3] = ByzLease

\* A winning Byzantine claim that rests on an honest Offer to it that its source never took back (no Refused,
\* no Resolve re-activating the source) is indistinguishable from an honest arrival: an honest target in the
\* same position wins the same way, so it gives the Byzantine node nothing the Offer did not already give it.
\* (An earlier revision required the source's committed batch to carry the copy; that flagged the benign
\* "target checkpointed, source crashed before its next batch" case as a Byzantine win.)
\* A take-back counts only where the decider can see it: the source is live (it reports ACTIVE), or the source's
\* committed batch no longer carries the copy. A Refused that the source received but never checkpointed before
\* it died is invisible to the sweep and the cold start; the outcome then equals an honest acceptance (a <= C
\* rollback of the source's activity), which the design accepts.
PendingToByz(best, F) ==
    LET TookBack(o) == o \in cancelled /\ (o.src \notin F \/ o \notin ckpt[o.src].copies)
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

\* FixSweepEvidence (H6-9): a candidate whose holding rests on an Offer o (its inbound link) counts only if the
\* source committed o, or the source's own evidence in this sweep still shows exactly o outstanding (its OFFERING
\* report or an Offer copy of o, live or in its batch). An Offer the source took back (it reports ACTIVE, or its
\* newer batch has its record and no copy of o) proves nothing. Honest copies are assumed to carry their valid
\* inbound proof (the model does not store it), so only copies with an Offer link are checked here.
ValidCand(c, all) ==
    \/ ~FixSweepEvidence
    \/ c.inb.t \notin {"offer", "dec"}
    \/ c.kind = "passed"
    \/ Committed(c.inb.o)
    \/ \E s \in all : s.holder = c.inb.o.src /\ s.kind \in {"copy", "offering"} /\ s.offer = c.inb.o

\* All live workers reported: decide, sign the Resolve, send results. max_seen: the cm's own Resolves.
\* Candidates that fail ValidCand are dropped (a pair-rule security event in the design's terms).
SweepDecide ==
    /\ sweep.on
    /\ \A c \in Cells : (Up(c) /\ c \notin sweep.F) => c \in sweep.reported \/ sweep.cold
    /\ LET F     == sweep.F
           all   == sweep.reports \cup BatchCands(F)
           cands == {c \in all : ValidCand(c, all)}
           H     == Holders(cands, F)
           maxv  == Max({c.ep : c \in all} \cup {R2.ep : R2 \in resolves} \cup {0})
       IN \E best \in (IF H = {} THEN {NoBest} ELSE Top(H)) :
          LET win    == IF H = {} THEN NoCell ELSE IntoCell(best, F)
              res    == H # {} /\ NeedsResolve(best, H, F)
              \* over all candidates: a live holder whose claim was dropped as invalid must still drop e
              losers == {c.holder : c \in {c2 \in all : IsLoser(c2, F) /\ c2.holder # win}}
              R      == [ep |-> maxv + 2, w |-> win, wl |-> IF win = NoCell THEN 0 ELSE lease[win],
                         id |-> nextId]
              was    == IF win \in F \/ win = NoCell THEN [st |-> "none", ep |-> 0, out |-> NoOffer]
                        ELSE [st |-> best.kind, ep |-> best.ep, out |-> best.offer]
          IN
          /\ (res => (R.ep <= MaxEpoch /\ nextId <= MaxIds))
          /\ resolves' = IF res THEN resolves \cup {R} ELSE resolves
          /\ nextId'   = IF res THEN nextId + 1 ELSE nextId
          \* A sweep decision establishes its winner like a Resolve does, also when it keeps a live holder
          \* without one (whether the decision was justified is NoByzantineWin's question, not legit's).
          /\ legit'    = IF res THEN legit \cup {<<R.ep, win, R.wl>>}
                         ELSE IF H # {} /\ win # NoCell THEN legit \cup {<<best.ep, win, lease[win]>>}
                         ELSE legit
          /\ flags'    = IF ByzWinIllegit(best, F) THEN [flags EXCEPT !.byzwin = TRUE] ELSE flags
          /\ sres' = [c \in Cells |->
                        sres[c] \o
                          (IF c = win /\ res
                           THEN <<[kind |-> "activate", r |-> R, upto |-> 0, was |-> was]>>
                           ELSE IF c \in losers
                           THEN <<[kind |-> "drop", r |-> NoRes, upto |-> maxv, was |-> Snap(c)]>>
                           ELSE <<>>)
                          \o (IF c \in F THEN <<[kind |-> "ready", r |-> NoRes, upto |-> 0, was |-> Snap(c)]>>
                              ELSE <<>>)]
          /\ sweep' = [on |-> FALSE, F |-> {}, reports |-> {}, reported |-> {}, cold |-> FALSE]
    /\ UNCHANGED <<alive, lease, phase, decs, crashes, worlds, cellVars, obsVars, chan, ann, walk, recs,
                   ckpt, offers, commits, gone, cancelled>>

\* FixSweepCAS: an Activate applies only if the Cell is still as reported (a live winner that has since
\* handed e on, or re-activated, ignores it and the cm re-sweeps on the next escalation).
StillAsReported(c, a) ==
    \/ ~FixSweepCAS
    \/ (a.was.st = "none" /\ st[c] = "none")
    \/ (a.was.st \in {"active", "offering"} /\ st[c] = a.was.st /\ ep[c] = a.was.ep
        /\ (a.was.st = "offering" => out[c] = a.was.out))
    \/ (a.was.st = "copy" /\ st[c] = "none")
    \/ (a.was.st = "record" /\ st[c] = "none")

\* FixSweepCAS also orders the results: a winner activates only once every loser has dropped e.
LosersDone == \A c \in Cells : \A i \in DOMAIN sres[c] : sres[c][i].kind # "drop"

\* A worker applies its sweep result (reliable, delivered at any time later).
ApplySweep(c) ==
    /\ sres[c] # <<>>
    /\ Up(c)
    /\ LET a == Head(sres[c]) IN
       /\ (FixSweepCAS /\ a.kind = "activate") => LosersDone
       /\ sres' = [sres EXCEPT ![c] = Tail(@)]
       /\ CASE a.kind = "activate" ->
                 IF StillAsReported(c, a)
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
                      /\ UNCHANGED <<otl, natt, fwd, rin>>
                 ELSE UNCHANGED <<cellVars, view, ann, phase, cancelled>>
            [] a.kind = "drop" ->
                 /\ IF st[c] # "none" /\ ep[c] <= a.upto
                    THEN /\ st'  = [st EXCEPT ![c] = "none"]
                         /\ out' = [out EXCEPT ![c] = NoOffer]
                    ELSE UNCHANGED <<st, out>>
                 /\ UNCHANGED <<ep, inb, lin, otl, natt, fwd, rtj, rin, view, ann, phase, cancelled>>
            [] OTHER ->  \* "ready": a replacement leaves RECOVERING
                 /\ phase' = [phase EXCEPT ![c] = "normal"]
                 /\ UNCHANGED <<cellVars, view, ann, cancelled>>
    /\ UNCHANGED <<alive, lease, sweep, resolves, decs, nextId, crashes, worlds, fetch, seen, chan, walk,
                   recs, ckpt, offers, commits, legit, gone, flags>>

(* ======================================================================== *)
(* Whole-world crash and cold start (C5, C6; ADR-0008 D4)                     *)
(* ======================================================================== *)

\* Every process dies at once: only the store's committed batches and the cm's log survive.
WorldCrash ==
    /\ WithCkpt /\ worlds < MaxWorld /\ ~sweep.on
    /\ \A c \in Cells : lease[c] <= MaxLease /\ sres[c] = <<>>
    /\ alive' = [c \in Cells |-> TRUE]
    /\ lease' = [c \in Cells |-> lease[c] + 1]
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
    /\ seen' = [r \in Receivers |-> {}]
    /\ chan' = [p \in Pairs |-> <<>>]
    /\ ann' = [r \in Receivers |-> {}]
    /\ walk' = [r \in Receivers |-> NoWalk]
    /\ recs' = [r \in Receivers |-> {}]
    /\ sweep' = [on |-> TRUE, F |-> Cells, reports |-> {}, reported |-> {}, cold |-> TRUE]
    /\ worlds' = worlds + 1
    /\ UNCHANGED <<natt, ckpt, sres, resolves, decs, nextId, crashes, ghost>>

(* ======================================================================== *)
(* The Byzantine node (holds Cell Byz under ByzLease; signs anything with its *)
(* own key; knows every signature ever produced; cannot forge others').       *)
(* Its messages take effect at once: it observes everything, so delaying a   *)
(* message gives it no power it does not already have.                        *)
(* ======================================================================== *)

\* Links it can put in an AuthorityChanged: every Offer (honest or its own), every decision id, every
\* Resolve. Only messages an honest receiver accepts are generated (anything else is a gap, which Stale
\* already covers).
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
    /\ UNCHANGED <<cmVars, cellVars, chan, ann, walk, recs, ckpt, ghost>>

\* An Offer it signs for any k to an honest Cell (equivocation included), admitted by the honest rule;
\* it countersigns the Commit itself.
ByzOffer(b) ==
    /\ ByzUp /\ b # Byz /\ Up(b) /\ HonestCell(b)
    /\ Len(chan[<<b, Byz>>]) < MaxChan
    /\ \E k \in Epochs, l \in ByzLin :
        LET o == [k |-> k, src |-> Byz, sl |-> ByzLease, tgt |-> b, dec |-> 0, n |-> 0]
            m == Msg("offer", o, k, ByzLease, l, lease[b]) IN
        /\ OfferAdmissible(Byz, b, m)
        /\ AcceptOffer(b, m)
        /\ Announce(b, k + 1, Byz, OfferL(o))
        /\ chan' = [chan EXCEPT ![<<b, Byz>>] = Append(@, Msg("accept", AnsId(o), k + 1, lease[b], {}, ByzLease))]
    /\ UNCHANGED <<cmVars, out, otl, natt, fwd, rtj, fetch, seen, walk, recs, ckpt, offers, commits, cancelled>>

\* Answers it sends to an honest source about that source's Offer: Accept/Have or Refused (or silence).
ByzReply(a) ==
    /\ ByzUp /\ Up(a) /\ a # Byz
    /\ st[a] = "offering" /\ out[a].tgt = Byz
    /\ Len(chan[<<Byz, a>>]) < MaxChan
    /\ \E ty \in {"accept", "refused"} :
         Send(Byz, a, Msg(ty, AnsId(out[a]), IF ty = "accept" THEN out[a].k + 1 ELSE out[a].k,
                          ByzLease, {}, lease[a]))
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

\* It reads (and may ignore) whatever honest Cells send it.
ByzConsume(a) ==
    /\ ByzUp /\ <<a, Byz>> \in Pairs
    /\ chan[<<a, Byz>>] # <<>>
    /\ chan' = [chan EXCEPT ![<<a, Byz>>] = Tail(@)]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, ann, walk, recs, ckpt, ghost>>

\* A Byzantine checkpoint writer: any batch the store's C6 write-time validation accepts.
\*   record: carried from its previous batch, or new with an inbound link at exactly k + 1 (an Offer naming
\*           it at k, a Resolve naming it) or, as the design reads, a decision id naming (e, Byz) at any
\*           epoch (FixDecision: only the bound Offer);
\*   copies: Offers it signs as source, to another Cell, at an epoch it can show it held (C6 is silent on
\*           copies; this is the stricter reading).
ByzRecs ==
    {NoRec}
    \cup {[has |-> TRUE, ep |-> o.k + 1, inb |-> OfferL(o), lin |-> {o}] :
            o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch /\ (FixDecision /\ o2.dec # 0 => DecBinds(o2))}}
    \cup {[has |-> TRUE, ep |-> R.ep, inb |-> ResL(R), lin |-> {}] : R \in {R2 \in resolves : R2.w = Byz}}
    \cup (IF FixDecision THEN {}
          ELSE {[has |-> TRUE, ep |-> k, inb |-> DecL(d.id), lin |-> {}] :
                  d \in {d2 \in decs : d2.tgt = Byz}, k \in 1..MaxEpoch})
    \cup (IF ckpt[Byz].rec.has THEN {ckpt[Byz].rec} ELSE {})

ByzCopies ==
    {{}} \cup {{o} : o \in {o2 \in ByzOwn : \E r \in ByzRecs \ {NoRec} : r.ep = o2.k}}

ByzCheckpoint ==
    /\ WithCkpt /\ ByzUp
    /\ \E rec \in ByzRecs, cp \in ByzCopies :
        LET b == [le |-> ByzLease, rec |-> rec, copies |-> cp] IN
        /\ b # ckpt[Byz]
        /\ ckpt' = [ckpt EXCEPT ![Byz] = b]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ghost>>

(* ======================================================================== *)
(* Next state                                                                 *)
(* ======================================================================== *)
Next ==
    \/ \E a, b \in Cells : StartOffer(a, b) \/ StartTeleport(a, b)
    \/ \E a, b \in Cells : RecvOffer(a, b) \/ RecvAccept(a, b) \/ RecvRefused(a, b)
                           \/ RecvQuery(a, b) \/ RecvCommit(a, b) \/ LoseChan(a, b) \/ DrainDead(a, b)
    \/ \E a \in Cells : SendQuery(a)
    \/ \E r \in Receivers : RecvAnn(r) \/ LoseAnn(r) \/ Stale(r) \/ StartWalk(r) \/ WalkStep(r)
                            \/ RecvRec(r) \/ LoseRec(r)
    \/ \E c \in Cells : Checkpoint(c) \/ ReleaseCopy(c) \/ Crash(c)
    \/ Fence
    \/ \E c \in Cells : Report(c) \/ ApplySweep(c)
    \/ SweepDecide
    \/ WorldCrash
    \/ \E r \in Receivers : ByzAnnounce(r)
    \/ \E b \in Cells : ByzOffer(b) \/ ByzReply(b) \/ ByzConsume(b)
    \/ ByzCheckpoint

Spec == Init /\ [][Next]_vars

(* ======================================================================== *)
(* Properties                                                                 *)
(* ======================================================================== *)

\* A1 / C5: at most one honest Cell with a current lease is ACTIVE for e.
NoDuplicateAuthority ==
    Cardinality({c \in Cells : HonestCell(c) /\ Up(c) /\ st[c] = "active"}) <= 1

\* C5 scoped to what pair links can promise against a Byzantine source: a duplicate between honest Cells
\* exists only if the Byzantine node provably signed two accepted Offers for the same (e, k, lease).
NoDuplicateUnlessEquivocation == NoDuplicateAuthority \/ flags.equiv

\* An honest live source is still OFFERING e to t[2] at epoch t[1] - 1, addressed to t[2]'s lease t[3]. The
\* target may still accept; an observer that already follows it is early, not wrong (ADR-0003 D7: B announces in
\* delta(n+1) while its Accept is still travelling to A). Once the source takes e back (Refused, Resolve) the
\* window closes and an observer still following the target is following a holder that never was one.
PendingTo(t) ==
    \E c \in Cells : /\ HonestCell(c) /\ Up(c) /\ st[c] = "offering"
                     /\ out[c].tgt = t[2] /\ out[c].k + 1 = t[1] /\ otl[c] = t[3]
LegitOrPending(t) == t \in legit \/ PendingTo(t)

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

\* RES-18 / A4 / C6: evidence from the Byzantine node (its live report or its batch) never decides a sweep
\* or a cold start, unless it legitimately held e or rests on an Offer to it that is still outstanding.
NoByzantineWin == ~flags.byzwin

\* No lost entity (C5): once quiescent (no sweep, no pending result, every Cell up and normal, no frame
\* in flight), some Cell holds e, unless the Byzantine node legitimately held it (it may delete it).
Quiescent ==
    /\ ~sweep.on
    /\ \A c \in Cells : Up(c) /\ phase[c] = "normal" /\ sres[c] = <<>>
    /\ \A p \in Pairs : chan[p] = <<>>
NoLostEntity == Quiescent => (\E c \in Cells : st[c] \in {"active", "offering"}) \/ ByzHeldLegit

\* Exploration bound (TLC CONSTRAINT): keeps in-flight sets small.
StateBound ==
    /\ \A r \in Receivers : Cardinality(ann[r]) <= MaxAnn /\ Cardinality(recs[r]) <= 1

TypeOK ==
    /\ st \in [Cells -> {"none", "active", "offering"}]
    /\ ep \in [Cells -> Epochs]
    /\ lease \in [Cells -> Leases]
    /\ phase \in [Cells -> {"normal", "recovering"}]
    /\ nextId \in 1..(MaxIds + 1)

(* ======================================================================== *)
(* Trace rendering only (cfg: ALIAS TraceAlias). Not part of the protocol.   *)
(* Offers print as src>tgt@k (+ dN decision, #n attempt); links as kind:...; *)
(* Cells as state@epoch Llease; views as epoch/holder/Llease, "?" = unknown. *)
(* ======================================================================== *)
NS(n)   == ToString(n)
OS(o)   == IF o.src = NoCell THEN "-"
           ELSE NS(o.src) \o ">" \o NS(o.tgt) \o "@" \o NS(o.k) \o "/L" \o NS(o.sl)
                \o (IF o.dec # 0 THEN " d" \o NS(o.dec) ELSE "") \o (IF o.n # 0 THEN " #" \o NS(o.n) ELSE "")
RS(R)   == "R" \o NS(R.id) \o "{" \o NS(R.w) \o "@" \o NS(R.ep) \o "/L" \o NS(R.wl) \o "}"
LS(l)   == CASE l.t = "fresh"   -> "fresh"
             [] l.t = "resolve" -> RS(l.r)
             [] OTHER           -> l.t \o ":" \o OS(l.o)
CellS(c) == st[c] \o "@" \o NS(ep[c]) \o " L" \o NS(lease[c])
            \o (IF alive[c] THEN "" ELSE " DEAD") \o (IF phase[c] = "recovering" THEN " RECOVERING" ELSE "")
            \o " in=" \o LS(inb[c]) \o (IF st[c] = "offering" THEN " out=" \o OS(out[c]) ELSE "")
            \o (IF fwd[c] # NoOffer THEN " fwd=" \o OS(fwd[c]) ELSE "")
MsgS(m) == m.ty \o "@" \o NS(m.k) \o (IF m.o.src # NoCell THEN "[" \o OS(m.o) \o "]" ELSE "")
           \o " from L" \o NS(m.fl) \o " to L" \o NS(m.tl)
ViewS(r) == (IF view[r].known THEN "" ELSE "?") \o NS(view[r].ep) \o "/" \o NS(view[r].h) \o "/L" \o NS(view[r].hl)
            \o (IF fetch[r] THEN " FETCH" ELSE "")
            \o (IF walk[r].on THEN " walk@" \o NS(walk[r].cur) \o ">=" \o NS(walk[r].need) ELSE "")
AnnS(m) == NS(m.from) \o "@" \o NS(m.ep) \o "/L" \o NS(m.fl) \o " prev " \o NS(m.prev) \o " " \o LS(m.link)
RecS(m) == "Rec " \o NS(m.ep) \o "/" \o NS(m.h) \o "/L" \o NS(m.hl)
CkS(c)  == "L" \o NS(ckpt[c].le)
           \o (IF ckpt[c].rec.has THEN " rec@" \o NS(ckpt[c].rec.ep) \o " " \o LS(ckpt[c].rec.inb) ELSE " norec")
           \o (IF ckpt[c].copies = {} THEN "" ELSE " copies " \o ToString({OS(o) : o \in ckpt[c].copies}))
SresS(a) == a.kind \o (IF a.kind = "activate" THEN " " \o RS(a.r) ELSE IF a.kind = "drop" THEN "<=" \o NS(a.upto) ELSE "")

TraceAlias ==
    [cells  |-> [c \in Cells |-> CellS(c)],
     chan   |-> [p \in {q \in Pairs : chan[q] # <<>>} |-> [i \in DOMAIN chan[p] |-> MsgS(chan[p][i])]],
     views  |-> [r \in Receivers |-> ViewS(r)],
     ann    |-> [r \in {q \in Receivers : ann[q] # {}} |-> {AnnS(m) : m \in ann[r]}],
     recs   |-> [r \in {q \in Receivers : recs[q] # {}} |-> {RecS(m) : m \in recs[r]}],
     rtj    |-> [c \in {q \in Cells : rtj[q] # {}} |-> {OS(o) : o \in rtj[c]}],
     ckpt   |-> [c \in Cells |-> CkS(c)],
     sweep  |-> IF sweep.on THEN "fenced " \o ToString(sweep.F) \o (IF sweep.cold THEN " COLD" ELSE "")
                                 \o " reported " \o ToString(sweep.reported)
                ELSE "-",
     sres   |-> [c \in {q \in Cells : sres[q] # <<>>} |-> [i \in DOMAIN sres[c] |-> SresS(sres[c][i])]],
     signed |-> {OS(o) : o \in offers} \cup {"commit " \o OS(o) : o \in commits}
                \cup {RS(R) : R \in resolves} \cup {"dec" \o NS(d.id) \o " " \o NS(d.src) \o ">" \o NS(d.tgt) : d \in decs},
     legit  |-> legit,
     gone   |-> gone,
     flags  |-> flags]
=============================================================================
