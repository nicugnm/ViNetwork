---------------------------- MODULE AuthorityChief ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Scratch module of the chief-architect ruling "ADR-0003 revision 4.3"       *)
(* (2026-12-01). Not part of spec/tla: it extends the wave-5 modules as they  *)
(* are and is handed to network-architect for merging. Configurations and     *)
(* results: instruction/handoff/wave4/authority-amendments.md section 9.7.    *)
(*                                                                            *)
(*  Promote        the arrival promotion found in the implementation (net.md  *)
(*                 N-A10): an ARRIVING entity whose source lease was fenced   *)
(*                 turns ACTIVE at once, without the Commit and without an    *)
(*                 announcement. REJECTED by the ruling (z7b, z4 fail).       *)
(*  PromoteKeepRin TRUE: a later Drop keeps the promoted entity's incoming    *)
(*                 RTJ entry (as coded), which is then reported as "passed".  *)
(*  EagerClose     settled-before-closed as an implementation runs it: the    *)
(*                 cell manager closes an open sweep at ANY moment its        *)
(*                 closing condition holds (the delivered model tests it only *)
(*                 at the next fence).                                        *)
(*  HolderNeed     the decided epoch as worded in ADR-0003 D7 rev 4.3: the    *)
(*                 Resolve's, else the kept holder's, else the highest        *)
(*                 verified (delivered model: highest verified whenever no    *)
(*                 Resolve was signed).                                       *)
(*  Rebind         net.md N-A10: a verified holder is re-bound to a later     *)
(*                 lease of its continuity without a gap (RebindView).        *)
(*  ColdKeeps      a cold start also reads the fenced-lease batches that an   *)
(*                 unsettled decision keeps (WorldCrash_C).                   *)
(*                                                                            *)
(* HRec_P / HonestReport_P replace HRec / HonestReport and SweepDecide_C      *)
(* replaces SweepDecide (cfg "<-"). A promoted entity is ACTIVE but holds no  *)
(* Commit, so its batch record and its report carry none. With every switch   *)
(* FALSE the three equal the originals (checked: k3 gives 1,380,932 distinct  *)
(* states, depth 38, as delivered).                                           *)
(*                                                                            *)
(* A config for this module is a delivered config plus                        *)
(*   Promote / EagerClose / PromoteKeepRin / HolderNeed / Rebind / ColdKeeps, *)
(*   ProbeDepth = n (0 = unbounded)                                           *)
(*   HRec <- HRec_P   HonestReport <- HonestReport_P                          *)
(*   SweepDecide <- SweepDecide_C   WorldCrash <- WorldCrash_C                *)
(*   [Checkpoint <- Checkpoint_SkipDead]                                      *)
(*   NEXT NextC   CONSTRAINT StateBound   CONSTRAINT DepthBound               *)
(******************************************************************************)
EXTENDS AuthorityOptions, AuthorityProbe

CONSTANTS Promote, EagerClose, PromoteKeepRin, HolderNeed, Rebind, ColdKeeps

\* The Cell holds the Commit of its Offer proof: CommitArrive adds the Offer to the lineage, AcceptOffer does not.
HasCommit(c) == inb[c].t \notin {"offer", "dec"} \/ inb[c].o \in lin[c]
Promoted(c)  == st[c] = "active" /\ ~HasCommit(c)

PromoteOnFence(b) ==
    /\ Promote /\ Up(b) /\ st[b] = "arriving" /\ Dead(inb[b])
    /\ st'   = [st EXCEPT ![b] = "active"]
    /\ view' = [view EXCEPT ![b] = [known |-> TRUE, ep |-> ep[b], h |-> b, hl |-> lease[b]]]
    \* PromoteKeepRin = FALSE: a later Drop of the promoted entity forgets its incoming RTJ entry, as a Drop of an
    \* ARRIVING one does (modelled here, at the promotion; the entry is not consulted while the entity is held).
    \* TRUE: the entry stays, as in the code (SweepAction::Drop does not call forget_incoming) and is later
    \* reported as "passed" evidence.
    /\ rin' = [rin EXCEPT ![b] = IF PromoteKeepRin THEN @ ELSE @ \ {inb[b].o}]
    /\ UNCHANGED <<cmVars, cont, ep, inb, lin, out, otl, win, natt, fwd, rtj, fetch, clm, seen, chan, rel, ann,
                   walk, recs, ckpt, offers, commits, legit, gone, cancelled, flags, byzSeen, resumes>>

HRec_P(c) == IF st[c] \in {"active", "arriving"}
             THEN [has |-> TRUE, ep |-> ep[c], inb |-> inb[c], lin |-> lin[c],
                   arr |-> st[c] = "arriving" \/ Promoted(c)]
             ELSE NoRec

HonestReport_P(c, F) ==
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

\* The cm closes the open sweep as soon as it observes the closing condition (SweepClosed{cell, lease} to the store).
CloseSweepNow ==
    /\ EagerClose /\ ReopenSweep /\ ~sweep.on /\ sweep.F # {} /\ SweepClosed
    /\ sweep' = NoSweep
    /\ UNCHANGED <<alive, lease, phase, sres, resolves, decs, nextId, crashes, worlds, cellVars, obsVars, chan, ann,
                   walk, recs, ckpt, ghost, newVars>>

\* HolderNeed (rev 4.3 text): the epoch a decision must see in a committed batch before it is settled is the
\* Resolve's epoch, else the kept holder's own epoch, else (no holder: a transfer left pending) the highest
\* verified epoch. The delivered model uses "max verified" also when a holder is kept without a Resolve.
\* SweepDecide_C is Authority!SweepDecide with that one change (cfg: SweepDecide <- SweepDecide_C).
SweepDecide_C ==
    /\ sweep.on
    /\ ReportsComplete
    /\ LET F     == sweep.F
           all   == sweep.reports \cup BatchCands(F)
           cands == {c \in all : ValidCand(c, all)}
           H     == Holders(cands, F, all)
           maxv  == Max({c.ep : c \in all} \cup {R2.ep : R2 \in resolves} \cup {0})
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
                        sres[c] \o
                          (IF c = wc /\ res
                           THEN <<[kind |-> "activate", r |-> R, upto |-> 0, was |-> WasWin(wc, best)]>>
                           ELSE IF c \in losers
                           THEN <<[kind |-> "drop", r |-> NoRes, upto |-> maxv, was |-> WasLoser(c)]>>
                           ELSE <<>>)
                          \o (IF c \in F THEN <<[kind |-> "ready", r |-> NoRes, upto |-> 0, was |-> Snap(c)]>>
                              ELSE <<>>)]
          /\ sweep' = IF FixNack THEN [sweep EXCEPT !.on = FALSE, !.reports = {}, !.reported = {}, !.snap = NoSnaps,
                                                !.need = IF ~ReopenSweep THEN 0 ELSE IF res THEN R.ep
                                                        ELSE IF HolderNeed /\ H # {} THEN best.ep ELSE maxv]
                      ELSE NoSweep
    /\ UNCHANGED <<alive, lease, phase, decs, crashes, worlds, cellVars, obsVars, chan, ann, walk, recs,
                   ckpt, offers, commits, gone, cancelled, newVars>>


\* Every artefact the Byzantine node signed that an honest party holds, whichever step produced it (byzSeen only
\* has the ByzOffer / ByzCommit ones): the strongest reading of "a proof P1-P3 exists".
AllByzArt == byzSeen \cup {[o |-> o, c |-> o \in commits] : o \in {o2 \in offers : ByzSignedOffer(o2)}}
NoDuplicateWithoutAnyProof == NoDuplicateAuthority \/ EqProof(AllByzArt)

\* ColdKeeps (rev 4.3 text: "the next sweep, whatever it fences"): a cold start is a sweep too, so it also reads the
\* fenced-lease batches an unsettled decision still keeps. The delivered WorldCrash reads only each Cell's latest
\* batch. WorldCrash_C is Authority!WorldCrash with that one change (cfg: WorldCrash <- WorldCrash_C).
WorldCrash_C ==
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
    /\ sweep' = [NoSweep EXCEPT !.on = TRUE, !.F = Cells, !.cold = TRUE,
                                !.bk = IF FixStoreGate
                                       THEN [c \in Cells |-> {ckpt[c]} \cup (IF ColdKeeps /\ ReopenSweep /\ ~SweepClosed
                                                                             THEN sweep.bk[c] ELSE {})]
                                       ELSE NoBks]
    /\ worlds' = worlds + 1
    /\ UNCHANGED <<natt, ckpt, sres, resolves, decs, nextId, crashes, ghost, win, byzSeen, resumes>>

\* Rebind (net.md N-A10, as implemented): a receiver whose verified record names holder x under lease L re-binds
\* it, without a gap, to x's current lease when that is a later lease of the same continuity (planned migration,
\* intact resume: it reads both from its partition-map mirror). The delivered model keeps the old lease, so the
\* next link or Offer of the resumed holder is a gap or a refusal until a fetch.
RebindView(r) ==
    /\ Rebind /\ Observer(r) /\ view[r].known /\ view[r].h # NoCell
    /\ LET x == view[r].h IN
       /\ view[r].hl < lease[x] /\ cont[x] <= view[r].hl
       /\ view' = [view EXCEPT ![r].hl = lease[x]]
    /\ UNCHANGED <<cmVars, cellVars, fetch, seen, chan, ann, walk, recs, ckpt, ghost, newVars>>

NextC ==
    \/ Next
    \/ \E b \in Cells : PromoteOnFence(b)
    \/ CloseSweepNow
    \/ \E r \in Receivers : RebindView(r)
=============================================================================
