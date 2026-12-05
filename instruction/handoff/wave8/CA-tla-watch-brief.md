# Brief for network-architect: model A5's two sweep deviations (chief-architect, 2026-12-03)

Owner of `spec/tla`: network-architect. Ruling context: ADR-0003 "Revision 4.4" (A5 deviations accepted
provisionally; this run is the condition). Run per `spec/tla/README.md` "How to run" (`VN_TLC_QUEUE=mem`, one job at a
time, disk rules of the current wave README).

## What the code does that the model does not

1. **WatchDue** (A5, rev 4.3 §9.2 item 5 narrowed). An open decision (unsettled entry) is decided again only by a
   sweep that fences a Cell in its watch set, or by any sweep when the set is empty. The model re-decides on *every*
   fence (`Fence`: `Re == Settle /\ ~SweepClosed`). In the code a sweep that fences only unwatched Cells decides from
   its own evidence; the entry's kept batches stay kept and merge into the entry it writes (`Unsettled::keep_more`).
2. **SentMode** (A5, "already-sent Activates"). The model withdraws in-flight Activates of non-fenced Cells at a
   re-deciding fence (`SelectSeq(sres[c], NotActivate)`). A real cm cannot recall a sent frame, and a sent Activate
   still applies (`was` ABSENT matches). The code instead keeps an entity whose Activate is already out to a Cell the
   new sweep does not fence with its earlier run: the new run does not decide it and only merges kept batches.

## Model change (semantics; operator names are suggestions)

- Constants `WatchDue` (BOOLEAN) and `SentMode \in {"withdraw", "stick", "apply"}`; `ASSUME (WatchDue \/ SentMode #
  "withdraw") => ReopenSweep`. FALSE / `"withdraw"` reproduce rev 4.3 exactly (check: k3 state count unchanged).
- Sweep record gains `W` (watch set) and `kF`, `kb` (kept-only Cells and batches). `NoSweep`: `W |-> {}, kF |-> {},
  kb |-> NoBks`.
- `SweepDecide` sets `W` (brief §9.2 item 2): `IF wc # NoCell THEN {wc} ELSE {c.holder : c \in cands with c.live /\
  c.kind \in {"passed", "copy"}} \cup {c.holder, c.inb.o.src : c \in all with PendingClaim(c, F, all)}`; and merges
  the kept-only part into the decided entry: `F' = F \cup kF`, `bk' = bk \cup kb` (per Cell), `kF' = {}`.
- `Fence` (and `JoinSweep` likewise), with `Fn` the newly fenced Cells:
  - `Due == ~WatchDue \/ sweep.W = {} \/ sweep.W \cap Fn # {}`;
  - `Sent(c) == \E i \in DOMAIN sres[c] : sres[c][i].kind = "activate"` for `c \notin Fn`, counted only when
    `LosersDone` (in the code an Activate is sent only after every loser acknowledged);
  - `Busy == SentMode = "stick" /\ \E c \in Cells \ Fn : Sent(c)`;
  - `ReD == Settle /\ ~SweepClosed /\ Due /\ ~Busy` → exactly today's `Re` branch (union of F and batches as
    evidence; Activates withdrawn — except with `SentMode = "apply"`, where `Sent` Activates stay in `sres`);
  - `Settle /\ ~SweepClosed /\ ~ReD` → the new sweep's evidence is `Fn`'s batches only; `kF' = sweep.F \cup
    sweep.kF`, `kb'` likewise; no Activate is withdrawn.
  - `Busy` → the next `SweepDecide` emits only `"ready"` results for `Fn` and keeps `need` and `W` (the earlier
    run still owns e); its batches join the kept-only set.
- `ColdKeeps`: the cold start also reads `kb`. `SweepClosed` / `CloseSweepNow`: unchanged, over the merged entry.
- Diagnostic invariant `WatchCovers` (expected to hold; it is the argument of the ruling): while a decision is open
  and no sweep runs, either `W = {}`, or some Cell of `W` is down, or some live Cell of `W` holds evidence at ≥
  `need` (ACTIVE/ARRIVING/OFFERING at ≥ need, an own Offer copy or incoming entry at ≥ need, or a current batch that
  settles the entry). If it fails, report the trace: the narrowing then needs `W` to follow handoffs (add the target
  of a watched Cell's committed Offer).
- Every existing configuration gets `WatchDue = FALSE` and `SentMode = "withdraw"` first (no result may change).

## Configurations (exact: base file + these changes; header comment names the base and this brief)

| New file | Base | Changes | EXPECT |
|---|---|---|---|
| `k3w_watch_due.cfg` | `k3_crash_in_sweep_reopen.cfg` | `WatchDue = TRUE`, `SentMode = "stick"`; `INVARIANTS` + `WatchCovers` | pass (complete) |
| `k3s_sent_stick.cfg` | k3 | `WatchDue = FALSE`, `SentMode = "stick"` | pass (complete) |
| `k5w_watch_due_3cells.cfg` | `k5_crash_in_sweep_reopen_3cells.cfg` | as k3w; `ProbeDepth = 27` kept | pass (≤ 26 states) |
| `k6w_chain_watch_due.cfg` | `k6_chain_reopen_3cells.cfg` | as k3w | pass (≤ 26 states) |
| `k8w_scope_watch_due.cfg` | `k8_crash_in_sweep_scope.cfg` | as k3w (`ReportScope = TRUE` kept) | pass (complete) |
| `w6w_world_crash_watch_due.cfg` | `w6_world_crash_open.cfg` | as k3w | pass (complete) |
| `k9_unwatched_fence_3cells.cfg` | k5 | `MaxCrash = 3`, `WithSweepCrash = FALSE`, `ReportScope = TRUE`, `WatchDue = TRUE`, `SentMode = "stick"`, `ProbeDepth = 28`; `INVARIANTS` + `WatchCovers` | pass (≤ 27 states) |
| `k9d_unwatched_fence_3cells_rev43.cfg` | k9 | `WatchDue = FALSE`, `SentMode = "withdraw"` | pass (baseline) |
| `mW1_never_due.cfg` (`MODULE: AuthorityMutants`, new operator `Due_Never == FALSE` via `Due <- Due_Never`) | k3w | — | `NoLostEntity` (the k1 mechanism: a watched winner dies and nothing re-decides) |
| `mW2_sent_apply.cfg` | k5 | `WatchDue = FALSE`, `SentMode = "apply"` | `NoDuplicateAuthority` (A5's second cause: rev 4.3's "an unacknowledged Activate is void" is not realizable) |

If k9 does not reach a state with an open decision and a fenced unwatched Cell within the bound, add a guide
constraint (`AuthorityProbe`, like `ScopeGuide`) that keeps the first decision's winner alive until a second Cell is
fenced, and say so in the README. If mW2 passes, report it: the "stick" rule is then not load-bearing in the model and
A5's second cause is a code artefact to find.

## Report back

Results table (states, distinct, depth, verdict) in `spec/tla/README.md` "Results" under a new "Revision 4.4 runs"
heading; switch rows in "Rules, switches and configurations"; `NEEDS: chief-architect` with any failing trace. If
every EXPECT holds, flip the defaults (`WatchDue = TRUE`, `SentMode = "stick"`) in every as-ruled configuration and
re-run the ones a crash can reach (k3, k5, k6, k8, w6, q1, c2, r2, x1 within their bounds).
