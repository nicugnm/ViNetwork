# CA-rulings — wave-7 design questions and ratifications (chief-architect, T3, 2026-12-03, documents only)

## Result
1. **Plugin seal → new ADR-0013, Accepted** (condition: security-engineer reviews the filter and self-test with the code). F2's seal design is adopted: `ToWorker::Seal` / `FromWorker::Sealed`, a second TSYNC filter that blocks `PROT_EXEC` mmap/mprotect/pkey_mprotect plus `shmat(SHM_EXEC)` and `memfd_create`, and a 4-probe self-test that fails closed (`plugin.seal_failed`). Changes from F2: the opt-out is named `exec_memory` (execve stays denied), needs operator approval and gets its own worker. **The plugins child gets no Landlock rule on `resources/`.** Instead the supervisor pushes `PluginGrants{generation, resources, grants}` (≤1 MiB). Per-file Landlock is rejected because restarting plugins on every resource-set change breaks hot reload. Implementer list: ADR-0013 "Remaining" 1-5.
2. **A5 (a), store gate set by the fenced read: accepted.** A fenced Cell is re-granted only after its sweep decided. Two conditions: `grant(Recover)` checks the `Fence` ack, and `Fence{L}` also refuses later writes at ≤L, because a fenced holder may still be alive and the store's lease view can lag. **(b), narrowed re-decision: accepted provisionally.** The model cannot judge it: `ReopenSweep` re-decides on every fence and has a single global decision. My argument for safety: a live watched Cell holds the entity at ≥need until its own batch settles it, and the kept batches stay merged into the entry. I also found that the model withdraws Activates already in flight, which a real cm cannot do. A5's rule (a sent Activate keeps the entity with its run) is the realizable version. No run made. Exact configs and the `WatchCovers` invariant are in `CA-tla-watch-brief.md`.
3. **G2: yes, with conditions** (ADR-0003 §D3 "A fence of a live holder"; the same rule covers A4's stall fence, A5's silent reporter and deny-lists). The lease ends as a fence: continuity is raised, the store gate and floor apply, and the Cell is swept. The holder also drops the Cell when its map mirror shows the lease ended (a mirror gap over 4 s counts as no heartbeat answer). The re-grant waits at least 6 s after the end commits. This restores the timing guarantee that `Expired` gives.
4. **Ratified:**
   - G4/N3: codes 16/17; no PluginHost `ServiceCall`; `receipt.resource` = the item's resource; record ≤512 B; `idem` = CallId refused; key liveness 45 s (≥30+10+2); announce limits.
   - Evidence classes: ratified except `UnknownGateway`, which becomes "counted only" (a key-propagation race must not raise a security event against an honest player).
   - A5: 0x1307-0x1309 and `CheckpointLatest` v2 (cm-only sender), plus its caps.
   - A4: 0x1016; `AuthorityAnswer` v2 as interim until H6-4.
   - G3: 4 connect-token keys; `TokenKeys` stays interim until a bus type exists. The auth snapshot is OK for one host, with rewrites capped at ≈10 MB/s and a delta journal required before M3. `first_join` stays log-only until it is durable. `plugin:<id>` hooks are refused at config time until M3.
   - Voice: `voice.long-spurt`, `[voice]` keys, and `voice.limit_changed` (as an audit record).
   - G2/A5/G3/G4 [INVENTED] values added to Q-047.
   - **Not ratified:** F2's shared `[resources.<r>]` namespace. Per-resource limits move to `[resources.limits.<r>]` and `[resources]` refuses unknown keys (ADR-0004 rev 4.4).
5. **§4.1** now lists `vn-seclog`, `vn-idl-ir`, `vn-receipt`, `sdk/guides`, `sdk/receipt` (with the test-only `vn-receipt-vectors`) and `sdk/mgmt`. In arch-lint.toml these moved into `packages`; `pending_contracts` is now `[]`.
6. **ADR status:**
   - **ADR-0012 Accepted.** Reviews are on record; its [ASSUMED] facts are host facts, flagged, and gated by Q-036/Q-037 before M3. Contract deltas 1-10 and 12 are applied. Delta 11 is done in ADR-0003 and ADR-0008; ADR-0002 and net.md are routed.
   - **ADR-0007 stays Proposed.** The security T4 review is done, but the network-architect review it names (§D1, §D11-§D13, deltas 14-15) was never made.
   - **ADR-0011 stays Proposed.** Security reviewed rev 1 §D7 only. Rev 2 (libopus on untrusted frames, telemetry privacy, FZ-33) still needs a delta review.

## Changed
New files:
- `adr/0013-plugin-worker-sealing.md`
- `handoff/wave8/CA-tla-watch-brief.md`
- this file

Edited:
- `adr/0001` (pointer), `adr/0003` (rev 4.4, §D3, §D7, clocks), `adr/0004` (rev 4.4), `adr/0007` (status), `adr/0008` (§D6), `adr/0011` (rev 2.1), `adr/0012` (Accepted)
- `spec/contracts.md` (rev 4.5)
- `04-open-questions.md` (Q-039, Q-047)
- `handoff/wave4/integration-needs.md`
- `tools/ci/arch-lint.toml`

## Verified
Documents only. No build, no `wsl`, no TLC run, and arch-lint was not run. I checked the deviations against the code by reading it: store `Fence`/gate, the cm `sweeping` guard, `escalate_migrations`, worker `CellFenced`/`LeaseInfo`, `is_forgery`, and plugins.rs hub use.

## Assumptions / Unknowns
- No game facts are involved.
- ADR-0013 S1-S5 (seccomp stacking/TSYNC, glibc lazy loads, Windows ACG) are [ASSUMED]. The runtime self-test guards them.
- Rev 4.4 (b) and the sent-Activate rule are argued, not model-checked. This is recorded in Q-039.

NEEDS: network-architect — run handoff/wave8/CA-tla-watch-brief.md (WatchDue, SentMode, WatchCovers, k3w…w6w, k9, mW1, mW2); confirm the A4/A5 net.md rows; apply ADR-0012 delta 11 to ADR-0002 §D5/§D9 and net.md; review ADR-0007 §D1, §D11-§D13 and deltas 14-15 (its only acceptance blocker).
NEEDS: security-engineer — delta review of ADR-0011 rev 2 (§D3 libopus/TMR-10, whether aggregate voice telemetry is personal data, FZ-33 oracle); catalogue plugin.seal_failed, plugin.unsealed, voice.limit_changed (audit); F-4 skew 5 s → 2 s; review ADR-0013 code.
NEEDS: server-engineer — ADR-0013 items 1-5; the ADR-0003 rev 4.4 conditions (Fence ack check in grant, store floor at Fence, mirror drop, 6 s re-grant floor); `UnknownGateway` out of `is_forgery`; `[resources.limits.<r>]`; refuse `plugin:<id>` hooks; snapshot rewrite cap.
NEEDS: orchestrator — README/implementation-plan at the next checkpoint (ADR-0012 Accepted, ADR-0013 new, contracts 4.5).
