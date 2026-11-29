# ViNetwork

**An open-source multiplayer framework for Grand Theft Auto VI, in the spirit of FiveM / RageMP.** It is built to run
**up to 50,000 players in one world**, sharded by the map's counties and regions, with copies of crowded areas and a
cluster that starts as a single process and grows across machines.

> **Status: in active development (milestone M1 nearly done, M2 in progress).** The networking, the server cluster runtime,
> the scripting runtime and the SDK are being built **game-agnostic first**, using a mock world and a mock client. The
> GTA VI client adapter is **on hold**: GTA VI is console-only (released 2026-11-19, no PC version), and Rockstar's
> 2026 mod guidelines limit multiplayer modding to its licensed Creator Platform. See [Legal and platform](#legal-and-platform).

---

## What ViNetwork is (and is not)

ViNetwork is the **platform**: the part FiveM or RageMP provide, not the part a server owner builds.

| ViNetwork provides | Server owners decide and build |
|---|---|
| Client runtime (Rust client core plus the game adapter ABI), launcher/updater (planned) | Gamemodes and all gameplay rules |
| `vn-server`: one binary, a "cluster of one" on a single PC, growing into a multi-machine cluster | Their database (any engine, through plugins or HTTP) |
| Secure networking (netcode-1.03-style handshake, AEAD, relays, DoS features) | Economy, money, inventory, jobs, housing, vehicles, heists, police |
| World sharding: region shards → copies (layers) of crowded areas → cells | Accounts, whitelists, bans, login priority, which identity providers to enable |
| Resource system with **Luau** and **TypeScript** (TypeScript is compiled to Luau), sandboxed | Admin panels and dashboards (built on the management API) |
| API definitions (WIT) and generated SDK typings and docs, plugin C ABI | Hosting (any host: a PC, bare metal, cloud, containers) |
| Generic primitives: validated events, idempotency, leases/fencing, links/locks, KV, HTTP, plugin services | |

ViNetwork ships **no built-in economy, inventory or game database**. FiveM, RageMP and alt:V are used only as **clean-room
design references**: no code, docs or names are copied, and no porting tools are built.

## Goals

- **Scale.** Up to 50k concurrent players in one world. The world is split into **Region shards** (map counties and districts).
  Crowded areas get **copies (layers)** instead of queues, and busy areas split into **Cells** for CPU. Players move seamlessly
  and never reconnect on a border.
- **Cluster-native, starts as one.** The same binary and the same code paths run as a single process on one PC, or as a cluster.
- **Server-authoritative over state and rules.** Owning clients simulate physics (as in FiveM OneSync); the server validates
  movement, hits and ownership and never trusts client input.
- **Secure by default.** Encrypted, authenticated transport; mTLS between every server process; script sandboxes; a
  fail-closed process sandbox on Linux; a capability model for resources.
- **Host-agnostic and game-agnostic.** No provider lock-in. Everything game-specific sits behind the Game Adapter ABI.

## Architecture

```mermaid
flowchart LR
  subgraph PC["Player PC"]
    GA["Game Adapter (C ABI)<br/>mock today · GTA VI on hold"] --- CC["vn-client-core (Rust)<br/>net · interpolation · Luau scripts"]
  end
  CC -- "UDP · netcode-1.03 handshake · AEAD" --> R["Relays<br/>(public edge, DoS absorption)"]
  R --> G["Gateways<br/>sessions · interest K=128 · 20 Hz frames"]
  subgraph CLUSTER["vn-server cluster (one binary; a 'cluster of one' runs it all on one host)"]
    G <-- "bus (mTLS)" --> CW["Cell workers<br/>30 Hz tick · validation · handoffs · sim scripts"]
    CW <--> CM["Cell manager<br/>openraft · leases · partition map"]
    CW --> ST["Store<br/>embedded (redb) · checkpoints"]
    G <--> CM
    SV["Services<br/>keyed service scripts"] <--> CM
    AU["Auth<br/>connect tokens · identity hooks"]
    CA["CA<br/>per-world certificates"]
    MG["Mgmt<br/>local socket · vn admin"]
    KV["KV · Egress (HTTP) · Assets"]
  end
  OWN["Owner systems<br/>their DB, web panels, Discord…"] -. "plugins / HTTP" .- SV
```

**World hierarchy.** Region shards come from map data. Copies exist only where crowded, and cells split for CPU:

```
World (up to 50k players)
 └─ County        e.g. five counties on the official Leonida map (gameplay labels, jurisdictions)
     └─ Region    the server shards: static polygons, district-sized in dense counties
         └─ Layer group → Layers   copies of a crowded area (e.g. a whole metro), opened and drained together
             └─ Cell               automatic compute partitions of a Region-layer
                 └─ Entity         peds, vehicles, objects (owned by a client or the server)
```

**Processes in a cluster of one** (`vn-server run`): a minimal supervisor (no roles, secrets or listeners) re-executes the
binary into children:
- **core children**: cell manager, CA, store, auth, management socket;
- an **edge child**: relay and gateway;
- **script children**: cell workers and services.

They talk over inherited Unix sockets with mTLS. On Linux, script children run under seccomp-bpf plus Landlock, and startup
refuses public listeners if that sandbox is unavailable.

Design details: [`instruction/spec/contracts.md`](instruction/spec/contracts.md) (vocabulary and contracts) and the ADRs in
[`instruction/adr/`](instruction/adr/).

## What is implemented, and what is not

Milestones are defined in [`instruction/spec/contracts.md` §6](instruction/spec/contracts.md); the delivery plan is in
[`instruction/implementation-plan.md`](instruction/implementation-plan.md).

| Milestone | Scope | Status |
|---|---|---|
| **M0** Foundations | workspace, toolchain pin (Rust 1.100.1), licence policy (`deny.toml`), SPDX/D3DX9/architecture/dynamic-dependency lints with self-tests, CI gate | ✅ done |
| **M1** Cluster of one + mock client | secure transport (`vn-net`), cluster bus with mTLS (`vn-bus`), map partitions and replication (`vn-spatial`, `vn-repl`), cell worker with handoffs, journals and checkpoints, single-voter Raft cell manager, embedded store, CA, auth, management socket, relay, gateway, `vn-server` supervisor/children/sandbox, mock world, bots, client core, adapter ABI (C, plus a C++23 stub adapter), M1 exit-test suite | 🟡 nearly done. Works end to end (bots connect, move and hand off). Known issues: velocity validation rejects honest movement when ticks stall under CPU starvation; one A3 check flags honest handoffs (test marked ignored). Reviews in progress. |
| **M2** Scripting and primitives | IDL (`vn-idl`: WIT → Rust/Luau/TS/docs), v0 SDK API (`sdk/api`), Luau runtime and sandbox, `vn-tsc` (TypeScript → Luau), KV, HTTP egress (SSRF-safe), assets | 🟡 in progress. The crates exist and are tested. **Not yet:** scripts running inside a live server or client, the HTTPS join/resume front, identity providers (device-key, OIDC), `vn new/build/check/verify`, `vn backup/restore`, templates and example gamemodes, Luau fuzzing. |
| **M3** Distributed | multi-host bus, enrollment, store replication, off-site relays, plugin host and SDK, tenant separation, `vn doctor` | ⬜ not started |
| **M4** Layers and 50k | placer, copies (layers), drain, deferred admission, cell split/merge, 3-voter HA, crowd and scale benchmarks | ⬜ not started (static cells only today) |
| **M5** Platform | network management API, server list, launcher + TUF updater, voice | ⬜ not started |
| Hold | GTA VI adapter, overlay, UI | ⏸ on hold (legal/platform) |

The workspace currently builds on Linux with about 1,300 passing tests, clippy `-D warnings`, rustfmt, cargo-deny and the
project lints all clean (`tools/ci/run-all.sh`).

## Quickstart (Linux, verified)

Requirements: Rust (the toolchain is pinned in `rust-toolchain.toml` and installed by rustup automatically). For the C++
stub adapter: CMake ≥ 3.28 and g++ ≥ 14 (or another C++23 compiler).

```bash
# Build everything (keep build output off slow or full disks)
export CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target
cargo build --workspace
B=$CARGO_TARGET_DIR/debug

# 1. Create a world: world id, offline root CA, secrets and data directories
$B/vn --data-dir ./world world init

# 2. Run it in the dev profile (one process, loopback only); it prints the bot command line
$B/vn-server run --profile dev --data-dir ./world

# 3. In another terminal: connect 50 bots over the real secure transport (use the world id the server printed)
$B/vn-bot run --transport vn-net --server 127.0.0.1:47000 \
  --token-key-file ./world/run/dev/token.key --world-id <WORLD_ID> -n 50 --duration 10

# 4. Inspect the running world over the local management socket
$B/vn --data-dir ./world admin status
```

To run the production child layout locally instead of one process, add `--children` to `vn-server run --profile dev`.
`vn-server self-test` reports the Linux sandbox status.

Run the full gate like CI does: `tools/ci/run-all.sh`.

## Scripting examples (API v0, subject to change)

Resources are written in **Luau** or **TypeScript**. TypeScript is compiled to Luau by `vn-tsc`, so both run in the same
sandboxed VM on the server and on the client. The API is defined once in WIT ([`sdk/api`](sdk/api)), and the typings and docs
are generated into [`sdk/types`](sdk/types).

> These examples follow the v0 API generated from the IDL (`sdk/types`). Two pieces are still M2 work in progress:
> running resources inside a live `vn-server`, since the runtime is tested in isolation today, and replacing the runtime's
> hand-written Luau binding with the one generated from the IDL, since it currently spells logging as `vn.log(level, msg)`.

`vn-resource.toml`, the resource manifest:

```toml
[resource]
name = "hello-world"
version = "0.1.0"
api = "0.1"

[sides.sim]                       # runs on the cell workers (server)
entry = "src/sim/main.luau"
[sides.client]                    # runs in the player's client (compiled to Luau)
entry = "src/client/main.ts"

[capabilities]
request = ["kv"]                  # everything beyond the baseline must be requested and granted
```

`src/sim/main.luau`, server-side Luau:

```lua
local vn = require("@vn/sim")

vn.on("resource.start", function()
    vn.log.info("hello-world started")
end)

vn.on("player.joined", function(ev)
    vn.log.info("player joined: " .. tostring(ev.player))
    -- timers instead of busy loops; every handler runs under a CPU budget
    vn.timers.after(5000, function()
        vn.log.info("5 seconds later")
    end)
end)
```

`src/client/main.ts`, client-side TypeScript (compiled to Luau by `vn-tsc`):

```ts
import { on, log } from "@vn/client";

on("resource.start", () => {
  log.info("hello from the client");
});
```

Owner-specific systems, such as a database-backed economy, are built by the server owner on these primitives: plugin
services or HTTP for their own database, idempotency keys, fenced leases, and attested caller context. Non-normative SDK
examples of this are planned for M2/M3.

## Repository layout

```
core/      shared crates: vn-types, vn-proto, vn-net, vn-bus, vn-spatial, vn-repl, vn-storage, vn-mockworld
server/    server roles: vn-relay, vn-gateway, vn-cell-worker, vn-services, vn-cell-manager, vn-ca, vn-auth,
           vn-store, vn-mgmt, vn-kv, vn-egress, vn-assets, and the vn-server binary
client/    vn-client-core (Rust staticlib), vn-mock-client, adapters (vn-adapter-mock, C++23 vn-adapter-stub, conformance)
abi/       C headers: vn_adapter.h (Game Adapter ABI, ADR-0005), vn_client_core.h (generated)
runtime/   vn-runtime-core (manifest, capabilities, scheduler, events, budgets, reload), vn-runtime-luau (sandboxed Luau)
sdk/       api/ (WIT API definitions), types/ (generated Luau/TS typings and docs)
tools/     vn (CLI), vn-bot (load generator), vn-idl (IDL compiler), vn-tsc (TypeScript → Luau), ci/ (lints, gate)
tests/     vn-it: integration and M1 exit-criteria tests
data/      mockworld: the synthetic test map (no GTA data)
instruction/  design: decisions, vision, contracts, ADRs, threat model, research, reviews, plan
```

## Documentation

| Read | For |
|---|---|
| [`instruction/decisions.md`](instruction/decisions.md) | the binding project decisions (D1–D12) |
| [`instruction/00-vision.md`](instruction/00-vision.md) | goals, pillars, framework vs owner |
| [`instruction/spec/contracts.md`](instruction/spec/contracts.md) | vocabulary, invariants, crate table, build order |
| [`instruction/adr/`](instruction/adr/) | architecture decisions: languages and workspace, transport, cluster and replication, scripting, game adapter ABI, IDL, framework state |
| [`instruction/spec/threat-model.md`](instruction/spec/threat-model.md) | security assets, attackers, mitigations, residuals |
| [`instruction/design/layering-policy.md`](instruction/design/layering-policy.md) | how copies (layers) of crowded areas work |
| [`instruction/implementation-plan.md`](instruction/implementation-plan.md) | delivery waves and current status |
| [`AGENTS.md`](AGENTS.md) | rules for contributors, human and AI |

## Legal and platform

ViNetwork is clean-room. It contains no Rockstar or Take-Two code, assets or leaked material, and it does not interfere
with official online services or anti-cheat. As of late 2026, GTA VI has no PC release, Rockstar's mod guidelines restrict
multiplayer modding to its licensed Creator Platform, and Take-Two shut down the alt:V and RAGE:MP GTA V platforms. The
GTA VI adapter therefore stays on hold until the project's legal position is decided. Everything else is game-agnostic and
useful on its own.

## For contributors (human and AI)

Start with [`AGENTS.md`](AGENTS.md) and [`instruction/README.md`](instruction/README.md). Every source file carries an SPDX
header, and `tools/ci/run-all.sh` must pass.

## License
Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
