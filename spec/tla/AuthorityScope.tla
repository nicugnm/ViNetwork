---------------------------- MODULE AuthorityScope ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Guided search for the rev 4.3 argument against ArrivalFallback (ADR-0003   *)
(* "Revision 4.3", N1-3 alternative), which needs C4's report scope           *)
(* (Authority's ReportScope reading) and three honest Cells besides the       *)
(* Byzantine creator: models/sc*.cfg.                                         *)
(*                                                                            *)
(* ScopeGuide is a CONSTRAINT: it only removes states, so every behaviour     *)
(* TLC reports under it is a behaviour of the unconstrained model (a real     *)
(* counterexample); a pass under it covers only the guided behaviours. It     *)
(* fixes the roles of the argument and prunes what the argument does not use: *)
(*   ScA  the stale target: the Byzantine node's attempt 1 at epoch 0;        *)
(*   ScB  the committed target: attempt 2, the one the Byzantine commits;     *)
(*   ScC  the onward holder: ScB hands e on to it (committed).                *)
(* Honest Cells do not crash, do not checkpoint and send no Query; only ScB   *)
(* offers, once, to ScC; the Byzantine node writes no Offer copy. Everything  *)
(* else (message loss, announcements, lineage ageing, RTJ expiry, the         *)
(* Byzantine node's batch, crash, fence, reports, decision, results) is free. *)
(******************************************************************************)
EXTENDS AuthorityProbe

CONSTANTS ScA, ScB, ScC

ASSUME {ScA, ScB, ScC} \subseteq Cells /\ Cardinality({ScA, ScB, ScC}) = 3 /\ Byz \notin {ScA, ScB, ScC}

ScopeGuide ==
    /\ \A s \in byzSeen : s.o.k = 0 /\ ((s.o.tgt = ScA /\ s.o.n = 1) \/ (s.o.tgt = ScB /\ s.o.n = 2))
    /\ \A c \in Cells : st[c] = "offering" => (c = ScB /\ out[c].tgt = ScC)
    /\ natt[ScB] <= 1
    /\ \A c \in Cells \ {Byz} : (c # ScB => natt[c] = 0) /\ alive[c] /\ ~ckpt[c].rec.has /\ ckpt[c].copies = {}
    /\ \A p \in Pairs : \A i \in DOMAIN chan[p] : chan[p][i].ty # "query"
    /\ ckpt[Byz].copies = {}
=============================================================================
