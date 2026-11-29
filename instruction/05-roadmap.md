> **SUPERSEDED (2026-11-28).** Replaced by the build order M0–M5 in `spec/contracts.md` (GTA VI work on hold per D1;
> no C# host per D7). Kept for history.

# Roadmap

| Phase | Name | Deliverables | Exit criteria |
|---|---|---|---|
| 0 | Foundations | ADR-0001..0010 drafted, workspace skeleton, CI, threat model v0 | chief-architect accepts ADRs; CI green on empty skeleton |
| 1 | Headless core | vn-net (handshake, channels, encryption), vn-core ECS + snapshots, mock adapter, protocol v0 | 2 mock clients sync entities; chaos tests pass |
| 2 | Runtime | Lua host, resource manifest/loader, event bus, IDL codegen, hot reload | example resource runs server+client; sandbox tests pass |
| 3 | Scale | Interest management, routing buckets, delta compression, bandwidth budgeting | 200 simulated players, tick p99 < 15 ms |
| 4 | Platform | Persistence, admin API/RCON, master server, launcher/updater, JS/WASM hosts | end-to-end: launcher → browser → join mock server |
| 5 | Game adapter | `vn-adapter-gtavi` (blocked on Q-001/Q-003) — walk/drive/shoot/sync | parity demo on real game |
| 6 | Ecosystem | SDK, docs site, 3 example gamemodes, C# host, UI layer | external dev builds a mode from docs only |

Rule: phases 0–4 do not depend on the game. Phase 5 starts only when research-analyst clears Q-001/Q-003/Q-005.
