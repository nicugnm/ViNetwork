---------------------------- MODULE AuthorityMutants ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Sanity checks for Authority.tla: each operator below is a deliberately     *)
(* broken variant of one protocol rule. A models/m*_*.cfg config substitutes  *)
(* it ("Op <- Op_Broken") into a configuration that passes, and TLC must then *)
(* report the invariant the rule exists for. A mutant that passes would mean  *)
(* the invariant cannot see the rule, i.e. the passing result proves nothing  *)
(* (or the rule is not load-bearing in the model; README says which).        *)
(******************************************************************************)
EXTENDS AuthorityProbe

(* M1. Third-party rule without the decision link (A3 (ii) dropped): any       *)
(*     AuthorityChanged at last_known + 1 naming the last holder as previous   *)
(*     is accepted, whatever its link.                                         *)
ApplyAC_NoLink(r, m) ==
    LET v == view[r] IN
    IF ~LeaseOK(m.from, m.fl) THEN Keep(r)
    ELSE IF ~v.known THEN Gap(r)
    ELSE IF m.ep = v.ep + 1 /\ m.prev = v.h THEN Acc(m, 0)
    ELSE Keep(r)

(* M2. Checkpoints carry no Offer copies (C3 dropped): an entity in transit is *)
(*     in no committed batch.                                                  *)
Checkpoint_NoCopies(c) ==
    /\ WithCkpt /\ Up(c) /\ phase[c] = "normal" /\ HonestCell(c)
    /\ LET b == [le |-> lease[c], rec |-> HRec(c), copies |-> {}] IN
       /\ b # ckpt[c]
       /\ ckpt' = [ckpt EXCEPT ![c] = b]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ghost, newVars>>

(* M3. The store's C6 write-time validation dropped: the Byzantine writer may  *)
(*     put e into its batch at any epoch with no inbound link.                 *)
\*     (The body repeats ByzRecs: "ByzRecs <- ByzRecs_Unchecked" also rebinds any use of ByzRecs inside it.)
ByzRecs_Unchecked ==
    {NoRec}
    \cup {[has |-> TRUE, ep |-> o.k + 1, inb |-> OfferL(o), lin |-> {o}, arr |-> FALSE] :
            o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch}}
    \cup {[has |-> TRUE, ep |-> R.ep, inb |-> ResL(R), lin |-> {}, arr |-> FALSE] : R \in {R2 \in resolves : R2.w = Byz}}
    \cup (IF ckpt[Byz].rec.has THEN {ckpt[Byz].rec} ELSE {})
    \cup {[has |-> TRUE, ep |-> k, inb |-> FreshL, lin |-> {}, arr |-> FALSE] : k \in 1..MaxEpoch}

(* M4. The target admits an Offer from a Cell that is not e's holder in its  *)
(*     verified view (A3: "Offer ... count only from the entity's current     *)
(*     authority in the receiver's verified view" dropped).                    *)
OfferAdmissible_NoView(a, b, m) ==
    LET o == m.o IN
    /\ LeaseOK(a, m.fl)
    /\ st[b] = "none" /\ phase[b] = "normal"
    /\ o.src = a /\ o.tgt = b /\ o.tl = TL(b)
    /\ o.k < MaxEpoch

(* M5. "Highest epoch wins" at cold start and in the sweep: a candidate        *)
(*     supersedes every candidate with a lower epoch, whatever the evidence.   *)
Supersedes_Highest(a, b, all) == a # b /\ b.kind # "passed" /\ a.ep > b.ep

(* M6. The source keeps e ACTIVE after the target's Accept (OFFERING -> ABSENT *)
(*     dropped); with FixCommit it still signs and sends the Commit.           *)
RecvAccept_KeepActive(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "accept"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ FixCommit => Len(chan[<<a, b>>]) < MaxChan
    /\ LET m == Head(chan[<<b, a>>]) IN
       IF st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k + 1 /\ Answers1(m, out[a])
       THEN /\ st'  = [st EXCEPT ![a] = "active"]
            /\ out' = [out EXCEPT ![a] = NoOffer]
            /\ legit' = legit \cup {<<m.k, b, m.fl>>}
            /\ commits' = IF FixCommit THEN commits \cup {out[a]} ELSE commits
            /\ chan' = [chan EXCEPT ![<<b, a>>] = Tail(@),
                                    ![<<a, b>>] = IF FixCommit
                                                  THEN Append(@, Msg("commit", out[a], m.k, lease[a], {}, m.fl))
                                                  ELSE @]
       ELSE /\ chan' = [chan EXCEPT ![<<b, a>>] = Tail(@)]
            /\ UNCHANGED <<st, out, legit, commits>>
    /\ UNCHANGED <<cmVars, ep, inb, lin, otl, natt, fwd, rtj, rin, obsVars, ann, walk, recs, ckpt,
                   offers, gone, cancelled, flags, newVars>>

(* ---- rev 4.2 rules (one mutant each) ------------------------------------ *)

(* M7. The sweep decides without every live worker's report (the code's       *)
(*     report_wait timeout; ADR-0003 D7 "decides only when every live worker  *)
(*     has reported").                                                        *)
ReportsComplete_No == TRUE

(* M8. A bare Offer refutes a Holder answer (H6-5 as proposed; ruled: only a  *)
(*     Commit or a newer Resolve).                                            *)
RefCommitted_Bare(o) == Signed(o)

(* M9. A source answers a repeated Accept for an attempt it committed with    *)
(*     Cancelled instead of re-sending the Commit.                            *)
ResendCommit_Never(a, m) == FALSE
CancelCond_Committed(a, m) == out[a] # m.o

(* M10. The relay hands a source Have although the target knows no arrival    *)
(*      (it passes on something the target did not state).                   *)
TgtAnswer_Have(b, o) == "have"

(* M11. A grant after a fence keeps the continuity_epoch: the fenced lease's  *)
(*      signatures stay alive (H6-11 dead-lease rule dropped).                *)
NewCont_Keep(c) == cont[c]

(* M12. Two Offers for one (e, k, source lease) count as a proof (the rejected *)
(*      "fence on two Offers"): an honest retry after Refused is convicted.   *)
EqProof_TwoOffers(S) ==
    \E x, y \in S : x.o.src = y.o.src /\ x.o.sl = y.o.sl /\ x.o.k = y.o.k /\ x.o # y.o

(* M13. An ARRIVING entity may be offered on before its Commit.               *)
Offerable_Arriving(a) == st[a] \in {"active", "arriving"}

(* M14. A link naming lease L of Cell x serves every later lease of x, across *)
(*      fences (the continuity_epoch condition dropped).                      *)
TgtServes_AnyLater(x, tl, cur) == tl <= cur


(* ---- rev 4.3 rules (one mutant each; see README for the failing sibling of the others) ---- *)

(* M15. Settled-before-closed weakened to "closed once every result is        *)
(*      applied" (every Activate acknowledged): rejected in rev 4.3 (k3      *)
(*      variant of N1-2: the winner applies and dies before any batch).      *)
SweepClosed_Applied ==
    \/ sweep.F = {}
    \/ \A c \in Cells : sres[c] = <<>>

(* M16. An ARRIVING record (proof without its Commit) settles the decision:   *)
(*      rejected in rev 4.3 (k5 variant of N1-2).                             *)
SweepClosed_Arriving ==
    \/ sweep.F = {}
    \/ /\ \A c \in Cells : sres[c] = <<>>
       /\ \E c \in Cells : /\ ckpt[c].le = lease[c]
                          /\ \/ (ckpt[c].rec.has /\ ckpt[c].rec.ep >= sweep.need)
                             \/ \E cp \in ckpt[c].copies : cp.o.k >= sweep.need

(* M17. The decided epoch ignored: any current batch that holds e, at any     *)
(*      epoch, settles the decision.                                          *)
SweepClosed_AnyEpoch ==
    \/ sweep.F = {}
    \/ /\ \A c \in Cells : sres[c] = <<>>
       /\ \E c \in Cells : /\ ckpt[c].le = lease[c]
                          /\ \/ (ckpt[c].rec.has /\ ~ckpt[c].rec.arr)
                             \/ ckpt[c].copies # {}

(* M18. Re-binding across a fence: a verified holder follows its Cell to any  *)
(*      later lease (the continuity condition of N-A10 dropped).              *)
RebindView_AcrossFence(r) ==
    /\ Rebind /\ Observer(r) /\ view[r].known /\ view[r].h # NoCell
    /\ LET x == view[r].h IN
       /\ view[r].hl < lease[x]
       /\ view' = [view EXCEPT ![r].hl = lease[x]]
    /\ UNCHANGED <<cmVars, cellVars, fetch, seen, chan, ann, walk, recs, ckpt, ghost, newVars>>

(* ---- rev 4.4 (CA-tla-watch-brief.md) ------------------------------------ *)

(* MW1. WatchDue broken: no fence is ever due, so an open decision is never   *)
(*      decided again (the k1 mechanism: a watched winner dies before its     *)
(*      batch and nothing re-decides).                                        *)
Due_Never(Fn) == FALSE

(* Reading, not a mutant: SentMode = "stick" as coded -- busy only while the  *)
(* earlier Activate is sent and not acknowledged at decision time             *)
(* (`activating_cell`), not already when it was sent at the fence (brief).   *)
BusyKept_Code == FALSE

(* MW2 needs no operator: SentMode = "apply" (a sent Activate still applies   *)
(*      and the re-decision ignores it) is a value of the constant.           *)

(* Reachability probes for the rev 4.4 branches (not mutants: each is an     *)
(* invariant that must FAIL on a WatchDue / "stick" configuration, showing   *)
(* that the branch is reached; README "Revision 4.4 runs").                  *)
ProbeNoNarrowDecision == ~(Narrow /\ ~sweep.on)             \* a sweep decided e without the kept batches
ProbeNoSentAtFence    == sweep.bz = {}                      \* a fence found an Activate already sent
ProbeNoKeepEarlier    == ~(sweep.on /\ ReportsComplete /\ BusyNow)   \* a sweep left e to the earlier decision
ProbeWatchVacuous     ==                                    \* WatchCovers' premise with a non-empty, live W
    ~(/\ Settle /\ ~sweep.on /\ sweep.F # {} /\ ~SweepClosed /\ \A c \in Cells : sres[c] = <<>>
      /\ sweep.W # {} /\ \A c \in sweep.W : Up(c))

(* No operator needed for SkipDeadProof, ColdKeeps and ForgetIncoming: the   *)
(* switch off inside a rev 4.3 configuration is the broken rule (models       *)
(* h1_*, w5_* and p2_*; README "Rules, switches and configurations").         *)

(* Probe, not a mutant: holds iff lineages never grow beyond the inbound Offer *)
(* (Lineage = FALSE). Shows the Lineage switch is live although TRUE and     *)
(* FALSE give equal state counts (the ghost set offers already records every *)
(* path, so lineage adds no distinct states).                               *)
LineageIsInboundOnly == \A c \in Cells : Cardinality(lin[c]) <= 1
=============================================================================
