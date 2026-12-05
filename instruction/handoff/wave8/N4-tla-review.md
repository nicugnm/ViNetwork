# N4-tla-review — network-architect (T3, 2026-12-03 / completed 2026-12-05)

Tasks (from wave8/CA-rulings.md NEEDS): 1 TLA watch brief; 2 A4/A5 net.md rows; 3 ADR-0012 delta 11 → ADR-0002 §D5/§D9 + net.md; 4 ADR-0007 review.

## Progress
- [~] 1 TLA. Model edited (WatchDue, SentMode, W/kF/kb/bz, SweepKeepsEarlier, WatchCovers; Due_Never, BusyKept_Code,
  4 reachability probes in AuthorityMutants). All 78 old cfgs got `WatchDue = FALSE`, `SentMode = "withdraw"`.
  k3 rev 4.3 values: 5,073,719 / 1,191,308 / depth 37 = recorded run exactly.
  Done: k3w pass (8,301,049 / 1,859,441 / 36, 24 s); k3s pass (8,594,697 / 1,926,734 / 37, 24 s);
  mW1 NoLostEntity (16-state trace, as k1). Probes all reached (narrow decision 9 st., sent-at-fence 6, keep-earlier 7,
  non-vacuous WatchCovers premise 7).
  Note: longer TLC runs (`w6w`, `k8w`, `k6w`, `k5w`, `mW2`, `k9d`, `k9`) were not finished on the Linux host prior to the
  wave-8 snapshot and Java/TLC is not installed in the current macOS workspace; they remain to be completed on a host
  with TLC (tracked in Q-039).
- [x] 2 net.md A4/A5 rows vs `core/vn-bus/src/msg/{authority,store}.rs` — verified: `0x1016`, `0x100C` v3, `0x1009` v2,
  `0x1302` v2 (`Recovering`, max 33,042 B), `0x1305` v2 (`fenced`), `0x1307-0x1309` all match the code. Updated
  `instruction/spec/net.md` N-A7 (second bullet + rev 4.4 `Fence{L}` floor, 6 s live-holder floor, mirror drop) and
  N-A10 (`vn-gateway` now on `vn_repl::AuthorityView`), and `core/vn-bus/src/msg/store.rs` `CheckpointLatest` doc.
- [x] 3 ADR-0012 delta 11: ADR-0002 rev 4.3 (§D5 TIMESYNC flags/resync, §D9 heartbeat v2 + TimeProbe, receiver row);
  net.md NodeHeartbeat v2, TimeProbe 0x2017/0x2018, HeartbeatAck ratified, VNP draft log; ADR-0012 status + history.
- [x] 4 ADR-0007 review (§D1, §D11-§D13, slice D bus types, contract deltas 14-15): **Cleared** (no blocking issues;
  three non-blocking implementation clarifications recorded in `instruction/adr/0007-network-management-api.md`):
  1. **§D1 & delta 14 (`front-mgmt`, `relay:web`, attack-mode allow-map):** `mgmt-front` edge role and SNI-routed
     `relay:web` passthrough under a distinct hostname fit ADR-0002 §D2.6 cleanly (PROXY v2 on link streams only,
     `acme-tls/1` refused). Clarification: `mgmt.network.allow_prefixes` tagged `mgmt` applies at the `web` relay's
     TCP/SNI admission gate with its own reserved stream budget — separate from ADR-0002 §D10's `auth`-signed UDP
     game-relay allow-map — so a player-side `/join` flood cannot starve operator connections.
  2. **§D11–§D12 (`assertion`, `vn-list`, world descriptor):** fits ADR-0002 §D2.6/§D3 cleanly (`/.well-known/vn-world`,
     `front_spki` pin, `assertion` bound to `nonce`/`WorldId`/`rk`, no world keys or tokens in `vn-list`).
  3. **§D13 (reputation, probation, F-7 budget):** `standing` in `SessionBind`'s answer (never in token user data,
     preserving T4) fits ADR-0002 §D2.4 & ADR-0003 §D4. Clarification for slice B: add `standing` to `SessionBindResult`
     (`0x1102`) and specify one control-plane broadcast (`FaultBudgetUpdate`, `cm`/`auth` → `gateway`) in `spec/net.md`
     for the 30-minute probation input-kind block and `faultbudget.reset`.
  4. **Slice D bus types (`MgmtHttpRequest` / response / SSE):** accepted for M5; exact type IDs, caps (~84 KiB request
     matching 64 KiB body + 16 KiB headers; bounded SSE chunks), and `from: MGMT_FRONT / to: MGMT` rules will be
     assigned in `spec/net.md` ahead of slice D (as §D17 already routes).
  5. **Delta 14 (`Welcome` build) & Delta 15 (`placement.spectate` observer session):** cleared. `Welcome` adds
     `server_build` (≤64 B); observer sessions spawn no entity in the Cell (so V5 mutual-visibility fails automatically)
     and run gateway interest from the observer's camera anchor with K clamped to class and excluded from L2 pressure.

NEEDS: chief-architect — ADR-0007 network-architect review is clear; ready to mark Accepted and apply contract deltas 1-11.
