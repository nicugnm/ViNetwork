# Vision

## Goal
A full multiplayer **framework/platform** for GTA VI in the FiveM / RageMP / alt:V class — the networking, the client and
server runtimes, the scripting runtime, APIs/SDKs, plugin interfaces, launcher and tooling — that lets server owners run
worlds of **up to 50,000 concurrent players** (D2). We build the platform, **not a game server** (D11): databases,
economy, inventories, jobs, admin panels and gamemodes are the **server owner's** decisions, built on our APIs.

## Pillars
1. **Authoritative over state and rules.** Owning clients simulate physics (as in FiveM OneSync); the server owns
   game state, rules, ownership and validation, and never trusts client input.
2. **One world, sharded by the map.** The world is split into **region shards** (map counties/regions), crowded
   regions get **copies (layers)** instead of queues, and compute-heavy areas split further into cells. Players move
   seamlessly; they never see shard borders or reconnect.
3. **Cluster-native, starts as one.** One deployable runs as a single unit ("cluster of one") and grows into a
   cluster by adding nodes — same code paths, no fork between "small server" and "big server".
4. **Game-agnostic core.** Everything game-specific hides behind the Game Adapter, so the framework is buildable,
   testable and demoable with the mock adapter — and survives game updates. The GTA VI adapter is on hold (D1).
5. **Host-agnostic.** Runs on any host: a single PC, bare metal, cloud, containers. No provider lock-in (D3).
6. **Scriptable everything.** Gameplay is resources in **Lua(u) and TypeScript, in parallel** (D5), with one API
   definition generating both. Hot reload, typed SDK, great docs, one-command local server.

## Framework vs owner (D11)
| The framework provides | The server owner decides / builds |
|---|---|
| Client (game-facing mod + Rust client core), launcher, updater, server browser listing | Gamemode and all gameplay rules |
| `vn-server` runtime: cluster of one → cluster, sync, region shards, layers, cells | Database engine and schema (via plugins/HTTP they choose) |
| Networking/protocol, relays, DoS features | Economy, money, inventory, jobs, housing, vehicles, heists, police/wanted |
| Resource system, Luau + TypeScript runtimes, sandbox/capabilities | Accounts, whitelists, bans, login priority, identity providers to enable |
| API definitions, generated SDKs, docs, templates, non-normative examples | Admin panels and dashboards (on the management API) |
| Generic primitives (validated events, idempotency, leases/fencing, links/locks, KV, HTTP, plugins) | Hosting and operations (D3) |

## Languages (D7)
C++ (game-facing client shell), Rust (server roles, shared core, client core, tools), C (ABI boundaries and native
plugins), Lua(u) and TypeScript (scripting). No C#/.NET.

## Non-goals
- Bypassing, patching, or interfering with Rockstar's official online services or anti-cheat.
- Distributing any Rockstar/Take-Two assets, code, keys, or leaked material.
- Piracy enablement. Clients must own a legitimate copy.
- C#/.NET scripting (not planned; maybe a community extension much later).
- Built-in gameplay systems or a mandated database (economy, ledger, inventory, SQL broker): owner territory (D11).

## Legal / platform (human decision pending — Q-002)
GTA VI is console-only as of 2026-11-28; Rockstar's 2026-09-10 Mod Guidelines limit multiplayer modding to its
licensed Creator Platform, and Take-Two shut down alt:V and RAGE:MP in 2026 (see `research/netcode-scale.md` §G).
Decision D1: build the game-agnostic framework first; any GTA VI adapter waits for Q-002. The project stays
clean-room and must remain useful without GTA VI.

## Success criteria (v1.0 — exact budgets are set in ADR-0003)
- Mock-adapter simulation: **50,000 bots in one world** across region shards, with layering and cell splits
  exercised under movement, vehicles, aircraft and crowd events; tick and bandwidth budgets met.
- The same build runs a small server as a single process on one PC.
- Resource hot reload < 1 s; third-party resource sandbox with no FS/net/process access without a capability grant.
- Full docs + SDK (Lua(u) and TypeScript) + 3 example gamemodes.
