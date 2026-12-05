# N4-tla-review — network-architect (T3, 2026-12-03) — RUNNING REPORT (in progress)

Tasks (from wave8/CA-rulings.md NEEDS): 1 TLA watch brief; 2 A4/A5 net.md rows; 3 ADR-0012 delta 11 → ADR-0002 §D5/§D9 + net.md; 4 ADR-0007 review.

## Progress
- [~] 1 TLA. Model edited (WatchDue, SentMode, W/kF/kb/bz, SweepKeepsEarlier, WatchCovers; Due_Never, BusyKept_Code,
  4 reachability probes in AuthorityMutants). All 78 old cfgs got `WatchDue = FALSE`, `SentMode = "withdraw"`.
  k3 rev 4.3 values: 5,073,719 / 1,191,308 / depth 37 = recorded run exactly.
  Done: k3w pass (8,301,049 / 1,859,441 / 36, 24 s); k3s pass (8,594,697 / 1,926,734 / 37, 24 s);
  mW1 NoLostEntity (16-state trace, as k1). Probes all reached (narrow decision 9 st., sent-at-fence 6, keep-earlier 7,
  non-vacuous WatchCovers premise 7).
  Running (background): w6w, k8w, k6w, k5w, mW2; then k9d, k9.
- [ ] 2 net.md A4/A5 rows vs core/vn-bus/src/msg/*.rs — checked: 0x1016, 0x100C (now v3, A6), 0x1305 v2, 0x1307-0x1309
  match the code; edits pending (N-A1 table rows, N-A7 first bullet).
- [x] 3 ADR-0012 delta 11: ADR-0002 rev 4.3 (§D5 TIMESYNC flags/resync, §D9 heartbeat v2 + TimeProbe, receiver row);
  net.md NodeHeartbeat v2, TimeProbe 0x2017/0x2018, HeartbeatAck ratified, VNP draft log; ADR-0012 status + history.
- [ ] 4 ADR-0007 review note.
