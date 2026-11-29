# Human decisions (binding)

Agents design to these and do not re-litigate them. Only the human changes them. Newest first.
If a decision turns out to be technically impossible, say so with evidence and propose the closest alternative — don't silently deviate.

## 2026-11-29 — implementation start

| ID | Decision | Affects |
|---|---|---|
| D12 | After round 4, **start coding**: implementation runs **in parallel with multiple engineer agents at effort xhigh** (human instruction). The routing policy still picks the model per tier; the effort floor for coding agents is xhigh. | 07-routing.md, all code |

## 2026-11-29 — scope correction

| ID | Decision | Affects |
|---|---|---|
| D11 | **ViNetwork is the framework/platform, not a game server** — like FiveM/RageMP for GTA VI. We build the networking, the client and server runtimes, the scripting runtime, the APIs/SDKs and the tooling. **Database and other game-specific choices are the server owner's decision.** (Human, 2026-11-29: "Database and others should be owner's decision. We build the networking, api sdks and others, not an actual server.") | contracts, all ADRs |

**Orchestrator's reading of D11 (binding until the human corrects it):**
- *Framework provides:* game-facing client + Rust client core; the `vn-server` runtime (cluster of one → cluster: relays, gateways, cells, cell manager), sync/replication, region shards, layers and cells; resource system (manifest, deps, hot reload, sandbox, capabilities); Luau + TypeScript runtimes; API definitions, generated Luau/TS SDKs, docs, templates; the C plugin ABI; the connection/identity flow with owner hooks; management API/CLI and metrics; launcher/updater; dev tooling and the bot/mock harness.
- *Owners decide and build on top:* the database (any engine — reached through plugins or HTTP they choose), economy/money, inventory, jobs, housing, vehicle ownership, heists/police/wanted systems, accounts/whitelists/bans/priority, admin panels, gamemodes, hosting.
- *Framework ships no* built-in economy, ledger, inventory, SQL broker or game database. It offers **generic primitives** owners can build safely on: typed, validated events; idempotency keys; leases with fencing tokens; engagement links and locks (used by layering); attested caller context; HTTP and plugin capabilities; a minimal per-resource key-value store (like FiveM's resource KVP; owners may ignore or disable it). SDK examples showing e.g. a safe economy are **non-normative**.
- *Framework-internal state* (cluster log, entity checkpoints, session metadata; keys live in the separate secrets directory) lives in an embedded store in the server's data directory — an implementation detail, never an owner database.

## 2026-11-29 — round 3 (answers to Q-023, Q-024, Q-014)

| ID | Decision | Affects |
|---|---|---|
| D8 | **TypeScript is compiled to Luau** (`vn-tsc`) on server **and** client: one VM family everywhere, identical behaviour on both sides, no V8 at first. A server-only V8 integration host may be added later only if a defined trigger fires (e.g. npm-heavy integrations, benchmarks). Closes Q-023. | ADR-0004, ADR-0006 |
| D9 | **No FiveM porting tools**: no converter, no DB wrapper, no FiveM-style facade, no CfxLua runtime. FiveM (and RageMP/alt:V) are used **only as design references** for how a framework's APIs can work (events, exports, state, threads/timers, resource manifests) — clean-room: no copied code, docs, names or marks. Supersedes D6; closes Q-013 and Q-024. | ADR-0004, ADR-0006, research |
| D10 | **Licence: dual MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`). Dependencies must be licence-compatible (allow-list in `deny.toml`); no GPL code (e.g. ESX, QBCore, Qbox, ox_inventory) in the repo. Closes Q-014. | ADR-0001, all code |

## 2026-11-28 — round 2 (after ADR-0001..0006 drafts and their review)

| ID | Decision | Affects |
|---|---|---|
| D1 | Build the **game-agnostic framework first** (cluster, protocol, scripting, mock client). The GTA VI adapter is **on hold** until the legal/platform question (Q-002) is decided. | roadmap, ADR-0005 |
| D2 | Scale: **up to 50,000 concurrent players in ONE world** (not 50k split into whole-world copies). The world is **sharded by map counties/regions**. The framework is **cluster-built** and scales out when needed, but **starts as "one" framework**: a single deployable that runs as one unit and grows into a cluster on the same code paths. | ADR-0001, ADR-0003 |
| D3 | **Host-agnostic.** Runs on any host (bare metal, cloud, containers, a single PC). No provider-specific design or recommendations; operator concerns (e.g. DDoS) are solved with portable framework features. | ADR-0002, ADR-0003, tooling |
| D4 | Crowds are handled with **copies (layers) of the crowded area — never queues**: players move around a seamless map. Design it from how shipped games do it. | ADR-0003, ADR-0004, design |
| D5 | Scripting: **Lua** (Luau and/or FiveM's Lua dialect) **and TypeScript in parallel**, both first-class. | ADR-0004, ADR-0006 |
| D6 | ~~FiveM script compatibility: **undecided**~~ (superseded by D9) — research what is possible and worth it, then recommend. | ADR-0004 |
| D7 | Languages: **C, C++, Rust, Lua(u), TypeScript.** **No C#/.NET** (maybe much later, community-driven). Framework services (auth etc.) are Rust. | ADR-0001, ADR-0004 |

## 2026-11-28 — round 1

| ID | Decision | Affects |
|---|---|---|
| R1 | Agent, model and effort routing is autonomous per `07-routing.md`; the human does not pick models or effort. | all dispatches |
| R2 | Core implementation languages: C++ and/or Rust (scripting languages are separate, see D5). | ADR-0001 |
