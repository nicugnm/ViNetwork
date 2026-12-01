---------------------------- MODULE AuthorityOptions ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Options the model raised or the implementation tried that are NOT the     *)
(* ruled protocol (models/p*.cfg). ADR-0003 revision 4.3 REJECTED both kept   *)
(* here; their configurations keep the failing runs that show why.           *)
(*   ArrivalFallback is a constant of Authority (its counterexample needs     *)
(*   ReportScope: the sc1 configuration).                                     *)
(*   Option H1-a (N1-1) became the rule SkipDeadProof of Authority (rev 4.3). *)
(*                                                                            *)
(* Promote        the arrival promotion found in the implementation (net.md  *)
(*                N-A10, `Cell::source_fenced`): an ARRIVING entity whose     *)
(*                source lease was fenced turns ACTIVE at once, without the   *)
(*                Commit and without an announcement. REJECTED (rev 4.3).     *)
(* PromoteKeepRin TRUE: a later Drop keeps the promoted entity's incoming RTJ *)
(*                entry (as coded), which is then reported as "passed".       *)
(*                                                                            *)
(* Merged from the chief-architect's scratch module (handoff/wave5/           *)
(* AuthorityChief.tla). The record and report of a promoted entity (ACTIVE    *)
(* without a Commit) are Authority's HRec / HonestReport (HasCommit), so no   *)
(* override is needed. A config: MODULE AuthorityOptions, NEXT NextOpt.       *)
(******************************************************************************)
EXTENDS AuthorityProbe

CONSTANTS Promote, PromoteKeepRin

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

NextOpt ==
    \/ Next
    \/ \E b \in Cells : PromoteOnFence(b)
=============================================================================
