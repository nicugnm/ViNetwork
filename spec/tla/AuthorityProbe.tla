---------------------------- MODULE AuthorityProbe ----------------------------
(******************************************************************************)
(* SPDX-License-Identifier: MIT OR Apache-2.0                                 *)
(*                                                                            *)
(* Explicit exploration bounds for the probe configurations whose full state  *)
(* space is out of reach (models/x1_*, x2_* with a "\* MODULE: AuthorityProbe" *)
(* header). A run that completes under a bound checks EVERY behaviour that    *)
(* satisfies it; the bound is stated in the config and in README.md.          *)
(******************************************************************************)
EXTENDS Authority

CONSTANT ProbeDepth   \* first TLC level outside the model; 0 = unbounded

\* Depth bound. TLC numbers the initial state level 1, and a state that fails a CONSTRAINT is not expanded, so this
\* explores exactly the behaviours of at most ProbeDepth - 1 states (checked on small bounds: ProbeDepth 1 -> no
\* state, 2 -> the initial state only, 3 -> depth 2). Observed with TLC 2026.11.28 (N2-tla3): a successor that fails
\* a CONSTRAINT is still checked against the invariants before it is dropped (sc1's counterexample ends in a state
\* outside StateBound), so every behaviour of at most ProbeDepth - 1 states is checked, and some one step longer.
DepthBound == ProbeDepth = 0 \/ TLCGet("level") < ProbeDepth
=============================================================================
