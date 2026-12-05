# A7-authority — running report (server-engineer, wave 8, T3)

Status: IN PROGRESS (2026-12-03). Target dir `$HOME/.cache/vinetwork/target/core` (warm), debug only.

## State found
- HEAD 59569c0; working tree carries A6's wave-8 authority work (uncommitted) and other agents' in-flight changes.
- vn-build `/` 26 GB used (stop line 35 GB), load 5.5; target dirs `core`, `server`, `N4-tla` exist.

## Plan (task order from the dispatch)
1. Gateway onto `vn_repl::AuthorityView` (remove the shim with QA7's dedup bug + exact winner-lease check), b1/b2 as
   testkit trace replays.
2. ADR-0003 rev 4.4 "A fence of a live holder": `grant(Recover)` checks the store's `Fence` ack; store floor at
   `Fence{L}`; worker drops a Cell when its map mirror shows the lease ended (mirror gap > 4 s = no heartbeat answer);
   cm re-grant >= 6 s after the end commits; audit which lease-end paths use `Released`; measure M1 RTO.
3. `n1_2_cm_restart_with_open_decision` (cm-restart harness), `n1_2_world_crash_with_open_decision`,
   `n1_3_chain_lost_commit_two_crashes`.

## Progress log
- (start) read wave7 README, A6 report, CA rulings, ADR-0003 §D3/§D7/rev 4.4, brief §3.2/§9.2.
