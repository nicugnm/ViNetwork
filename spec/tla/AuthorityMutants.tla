---------------------------- MODULE AuthorityMutants ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Sanity checks for Authority.tla: each operator below is a deliberately     *)
(* broken variant of one protocol rule. A models/m*_*.cfg config substitutes  *)
(* it ("Op <- Op_Broken") into a configuration that passes, and TLC must then *)
(* report the invariant the rule exists for. A mutant that passes would mean  *)
(* the invariant cannot see the rule, i.e. the passing result proves nothing. *)
(******************************************************************************)
EXTENDS Authority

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
    /\ LET b == [le |-> lease[c],
                 rec |-> IF st[c] = "active" THEN [has |-> TRUE, ep |-> ep[c], inb |-> inb[c], lin |-> lin[c]]
                         ELSE NoRec,
                 copies |-> {}] IN
       /\ b # ckpt[c]
       /\ ckpt' = [ckpt EXCEPT ![c] = b]
    /\ UNCHANGED <<cmVars, cellVars, obsVars, chan, ann, walk, recs, ghost>>

(* M3. The store's C6 write-time validation dropped: the Byzantine writer may  *)
(*     put e into its batch at any epoch with no inbound link.                 *)
\*     (The body repeats ByzRecs: "ByzRecs <- ByzRecs_Unchecked" also rebinds any use of ByzRecs inside it.)
ByzRecs_Unchecked ==
    {NoRec}
    \cup {[has |-> TRUE, ep |-> o.k + 1, inb |-> OfferL(o), lin |-> {o}] :
            o \in {o2 \in offers : o2.tgt = Byz /\ o2.k < MaxEpoch}}
    \cup {[has |-> TRUE, ep |-> R.ep, inb |-> ResL(R), lin |-> {}] : R \in {R2 \in resolves : R2.w = Byz}}
    \cup (IF ckpt[Byz].rec.has THEN {ckpt[Byz].rec} ELSE {})
    \cup {[has |-> TRUE, ep |-> k, inb |-> FreshL, lin |-> {}] : k \in 1..MaxEpoch}

(* M4. The target admits an Offer from a Cell that is not e's holder in its  *)
(*     verified view (A3: "Offer ... count only from the entity's current     *)
(*     authority in the receiver's verified view" dropped).                    *)
OfferAdmissible_NoView(a, b, m) ==
    LET o == m.o IN
    /\ LeaseOK(a, m.fl)
    /\ st[b] = "none" /\ phase[b] = "normal"
    /\ o.src = a /\ o.tgt = b
    /\ o.k < MaxEpoch

(* M5. "Highest epoch wins" at cold start and in the sweep: a candidate        *)
(*     supersedes every candidate with a lower epoch, whatever the evidence.   *)
Supersedes_Highest(a, b) == a # b /\ b.kind # "passed" /\ a.ep > b.ep

(* M6. The source keeps e ACTIVE after the target's Accept (OFFERING -> ABSENT *)
(*     dropped).                                                               *)
RecvAccept_KeepActive(b, a) ==
    /\ <<b, a>> \in Pairs
    /\ chan[<<b, a>>] # <<>> /\ Head(chan[<<b, a>>]).ty = "accept"
    /\ Up(a) /\ ForMe(Head(chan[<<b, a>>]), a)
    /\ LET m == Head(chan[<<b, a>>]) IN
       /\ chan' = [chan EXCEPT ![<<b, a>>] = Tail(@)]
       /\ IF st[a] = "offering" /\ out[a].tgt = b /\ m.k = out[a].k + 1 /\ Answers1(m, out[a])
          THEN /\ st'  = [st EXCEPT ![a] = "active"]
               /\ out' = [out EXCEPT ![a] = NoOffer]
               /\ legit' = legit \cup {<<m.k, b, m.fl>>}
          ELSE UNCHANGED <<st, out, legit>>
    /\ UNCHANGED <<cmVars, ep, inb, lin, otl, natt, fwd, rtj, rin, obsVars, ann, walk, recs, ckpt,
                   offers, commits, gone, cancelled, flags>>
(* Probe, not a mutant: holds iff lineages never grow beyond the inbound Offer *)
(* (Lineage = FALSE). Shows the Lineage switch is live although TRUE and     *)
(* FALSE give equal state counts (the ghost set offers already records every *)
(* path, so lineage adds no distinct states).                               *)
LineageIsInboundOnly == \A c \in Cells : Cardinality(lin[c]) <= 1
=============================================================================
