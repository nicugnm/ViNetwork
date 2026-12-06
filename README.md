# ViNetwork

**An open-source multiplayer framework for Grand Theft Auto VI, in the spirit of FiveM / RageMP.** It is built to run
**up to 50,000 players in one world**, sharded by the map's counties and regions, with copies of crowded areas and a
cluster that starts as a single process and grows across machines.

> **Status: game-agnostic platform complete across M0–M5 (awaiting Linux bare-metal / soak verification); GTA VI adapter on hold.** The networking, the server cluster runtime,
> the scripting runtime, the management API, server list, TUF launcher, voice SFU and the SDK are built **game-agnostic**, using a mock world and a mock client. The
> GTA VI client adapter is **on hold**: GTA VI is console-only (released 2026-11-19, no PC version), and Rockstar's
> 2026 mod guidelines limit multiplayer modding to its licensed Creator Platform. See [Legal and platform](#legal-and-platform).

---

## What ViNetwork is (and is not)

ViNetwork is the **platform**: the part FiveM or RageMP provide, not the part a server owner builds.

| ViNetwork provides | Server owners decide and build |
|---|---|
| Client runtime (Rust client core plus the game adapter ABI), TUF updater & launcher (`vn-launcher`), server list (`vn-list`), voice SFU (`vn-voice`) | Gamemodes and all gameplay rules |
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
| **M1** Cluster of one + mock client | secure transport (`vn-net`), cluster bus with mTLS (`vn-bus`), map partitions and replication (`vn-spatial`, `vn-repl`), cell worker with handoffs, journals and checkpoints, single-voter Raft cell manager, embedded store, CA, auth, management socket, relay, gateway, `vn-server` supervisor/children/sandbox, mock world, bots, client core, adapter ABI (C, plus a C++23 stub adapter), M1 exit-test suite, 12 fuzz targets, `SECURITY.md` | 🟡 **working, Wave 8 authority hardening complete.** 200 bots at tick p99 ≈ 1.3 ms (release, Linux); kill -9 of any child recovers with the same entities; worlds restart after a stop; the seccomp (x32-safe) + Landlock sandbox gates public exposure. **Waves 4b–7:** cluster time tolerant of wall-clock steps (ADR-0012 Accepted), token expiry against current wall clock, cm/store/auth kills keep sessions, TLA+ rev 4.2/4.3 fixes (attempt ids, Commit/ARRIVING, 57-byte receiver-lease header, continuity across planned migrations, committed links, settle-before-close sweeps, cm relay, store gate & dead-proof skip, equivocation P3, bus ALPN `vn-bus/2`). **Wave 8:** QA7 `m1_rebalance_after_recovery` fixed (`on_resolve` dedup), H6-3 (`decision_binds`), H6-4 (`AuthorityAnswer` v3 proofs), H6-5 (`AuthorityFetch` v2 claims), `vn-gateway` & `edge` moved onto the shared `vn_repl::AuthorityView` with b1/b2 replays, ADR-0003 rev 4.4 live-holder fence conditions (store floor at `Fence{L}`, `grant(Recover)` store-`Fence` ack + 6 s re-grant floor, worker map-mirror drop & 4 s mirror-gap self-fence), N1-2/N1-3 restart & crash replays, and child bus-certificate renewal at 2/3 lifetime without dropping live links. **Open:** Linux release exit-suite re-verification and remaining TLC watch runs (`w6w`..`k9`); "0 duplicate / 0 lost in 10^6 transfers" awaits M3 chaos runs. |
| **M2** Scripting and primitives | IDL (`vn-idl`: WIT → Rust/Luau/TS/docs), v0 SDK API (`sdk/api`), Luau runtime with a binding **generated from the IDL**, `vn-tsc` (TypeScript → Luau), client scripting with capability ceiling and verified asset download, KV, HTTP egress (SSRF-safe), assets, HTTPS `/join`/`/resume` front with proof-of-possession, device-key and OIDC identity providers, `vn new/build/check/verify/doctor`, templates, example gamemodes | 🟡 **working (live `vn-kv` + `vn-egress` hosted & bound in `vn-server`).** The freeroam example runs in **Luau and TypeScript on server and client** with net events both ways; hot reload 24–70 ms. **Waves 4b–7:** P4 fenced leases and P6 receipts v2 end to end in `vn-server` (both layouts); services node with argument validation, `callers=` rules and durable per-resource idempotency claims; J3/J4 named connection hooks incl. join deferral; mandatory security-event log (`vn-seclog`, priority queue for audit/high-severity events in wave 8); all-or-nothing `vn backup`/`vn restore` with stable PlayerIds and run-time connect-token key rotation; SDK API 0.2. **Wave 8 + Live Wiring:** `[resources.limits.<r>]` with `deny_unknown_fields` (ADR-0004 rev 4.4), `UnknownGateway` counted-only, auth snapshot rewrite rate cap (~10 MB/s), `vn-ca` weak Ed25519 key rejection, explicit `net.*` security rules, client `script_budgets` stabilized, persistent `vn-kv` redb (`kv.redb`, P9) and SSRF-safe `EgressRuntime` (`vn-egress`, P7/P8) bound live to `vn.kv.*` and `vn.http.fetch` in `sim` and `services` executors in single-process `dev` mode (CAS, P3 `CallId` dedupe, fences, SSRF refusal). **Open:** cross-process UDS lane RPCs for `vn.kv.*` / `vn.http.fetch` from sandboxed `script` children to `store`/`ChildKind::Egress` in `--children` mode (currently `store` opens `kv.redb` and `ChildKind::Egress` initializes `EgressRuntime`, but supervisor spawn + script-side proxy lanes are not yet attached), `tools/vn-tsc` `node_modules` install/run, and P4/P6 chaos soak on Linux. |
| **M3** Distributed | multi-host bus, enrollment, store replication, off-site relays, plugin host and SDK, tenant separation, `vn doctor` | 🟡 **multi-host fabric, Raft replication, relay web pool, bus lanes, egress, live `cluster.*` ops & cross-host time implemented and wired into `vn-server` (awaiting Linux bare-metal / multi-box soak verification).** Implemented and verified in tests: TCP+mTLS bus transport (`vn-bus::tcp`) with 32 B `VNB2` routing preamble & `LinkMatrix` + inproc/UDS/TCP parity; cm-signed `MembershipSnapshot` / `AssignmentSnapshot` (TD5 replacement, N/N−1 grace) / `SignedDenyListSnapshot` + active link closure (`deny_nodes`, retaining historical `PeerKeys` for ADR-0003 A3/A4/C6/H6-9 pre-crash `Offer`/`Commit` verification); `vn-enroll/1` MAC-bound out-of-band join bundles pinning the genuine CA root X.509 certificate SPKI (`cert_spki_sha256`) and CA per-host role grants/rate caps (`vn-ca::host_enroll`); `HostRegistry` (`vn-cell-manager::cluster`), `HostAgent` (`vn-server::hostagent`), live `ClusterAdminState` wired in `vn-server` `mgmt` (`vn cluster enroll|nodes|relays|voters`, with `revoke` propagating `bus.deny_nodes`); all 9 ADR-0014 `mgmt.cluster_*` / `node.*` audit events catalogued in `vn-seclog` (rev 4.4); bus-backed OpenRaft `RaftNetworkV2` (`vn-storage::bus_network`, 4 MiB SHA-256 snapshot streaming, 3-voter `vn-store` & ConsensusLog failover + `StoreRedirect`); relay TCP-443 SNI/ALPN web pool (`acme-tls/1` refused), PROXY v2 (`vn-front::proxy`), F-3 per-relay ticket keys & attack-mode probation waves (`vn-relay::attack`); cross-host `0x25xx` bus lanes (`front↔auth`, `auth↔hooks` incl. `plugin:<id>`, `services↔store` idempotency); live `EgressRuntime` (`ChildKind::Egress`); ADR-0012 cross-host four-timestamp `RemoteTimeSync` (≤5 ms qualification, drift monitor, F9 tick window). **Open:** spawning `ChildKind::Host`/`ChildKind::Egress` from `supervisor.rs` across physical hosts, Linux seccomp/Landlock multi-host soak, two-world bare-metal tenant drill, and 2k-bots-per-box gate. |
| **M4** Layers and 50k | placer, copies (layers), drain, deferred admission, cell split/merge, 3-voter HA, crowd and scale benchmarks | 🟡 **live zero-loss OpenRaft Cell auto-split/merge, dynamic `LayerManager`, `CellLoadReport` (`0x2019`), `Mgmt` mTLS `MapMirror`, 3-voter HA ConsensusLog & 50k stress driver implemented and wired into `vn-server` (awaiting Linux bare-metal crowd soak).** Live `sim-*` workers emit 1 Hz `CellLoadReport` (`0x2019`, counting `Active`, `Arriving`, and in-flight `Offering` entities) to `cm`, where `CmBus` runs `AutoSplitController` (`max_cell_extent_m` prevents idle collapse of baseline static cells) + `LayerManager` (`LayeringPolicy` default & `rp_city` presets, L2–L8, L10 non-base `SpaceId` derived from `auth_space >> 32`) directly through OpenRaft `ConsensusLog` with restart-safe `reconstruct_retired_cells` and make-before-break `draining_retired` (children placed first; `PartitionMap::is_superseded` bypasses border hysteresis so every retiring-cell entity hands off via standard RTJ `Offer/Accept/Commit`, including across adjacent non-overlapping borders; parents revoked only after fresh post-retirement `entities == 0` report or 30 s fallback). Real `PartitionMapDelta` (`bounds_m` + `layer`) and `LayerTableDelta` broadcast over mTLS to `CellWorker`, `Gateway`, `Services`, and `Mgmt` (`vn admin leases` & live web dashboard, which detects both immediate and draining-parent splits). Verified live over encrypted UDP in both `dev` (`live_autosplit_e2e`, 3× consecutive 16/16 entities, 0 lost/dup) and 9-process `--children` mode (24/24 bots, 0% loss, `64 → 66` live split cells, 0 restarts), plus 3-voter HA `CellManager` failover and 10k–50k `vn-bot cluster-stress`. **Open:** bare-metal 50k live-process crowd soak benchmark on Linux. |
| **M5** Platform | network management API, server list, launcher + TUF updater, voice | 🟡 **platform crates, live `vn-server` wiring, SDK & live dashboard implemented (awaiting Linux live soak & client Opus audio hardware integration).** Implemented, wired into `vn-server`, and verified in tests: **Network Management API & Observability** (`vn-mgmt`: ADR-0007 Ed25519 PoP sessions, RBAC + step-up + service principals, WebAuthn L3 §6.1.1, Crockford recovery verifier keys, persistent `fsync`-per-record SHA-256 hash-chained `run/mgmt/audit.jsonl` failing closed on tamper + Ed25519-signed `AuditCheckpoint` + `vn admin verify-audit`, T6/F-7 `ReputationLedger`, bounded HTTP/1.1 + SSE + Prometheus `/mgmt/v1/metrics` pre-bound via `VN_MGMT_HTTP_BIND` before Linux Landlock/seccomp so `mgmt` seccomp stays `AF_UNIX`-only, zero-dependency TS SDK in `sdk/mgmt/`, non-normative live web visualizer in `sdk/mgmt/dashboard/` rendering real `vn-server` Cells/splits/layers + OS CPU/RAM, and Luau telemetry resource `sdk/examples/metrics-telemetry/`); **Server List & Assertions** (`vn-list` + live `ListPublisher` in `vn-server` writing atomic signed `world-descriptor.json` when `VN_LIST_NAME` + `VN_LIST_JOIN_URL` are set, TOFU `WorldDirectory`, and world-pinned central `IdentityAssertion`); **Launcher & TUF Updater** (`vn-launcher`: threshold-signed TUF verifier & SPKI-pinned `LaunchPlan` for `vn-mock-client`); **Voice SFU** (`vn-voice` wired live as `VoiceEdge` in `vn-server/edge`: **zero Opus codec crates in `vn-server`** verified via `cargo tree`, live unreliable encrypted UDP `0x0A VOICE` VNP chunk forwarding both directions, 5 Hz authoritative `(space, position)` mirror from `Gateway::player_positions()`, RFC 6716 20 ms mono TOC validation, dual-side V6 `SpaceId`-isolated proximity audibility, script channels/talk slots, unlinkable HMAC block tokens, Top-N dominant-speaker selection, and spurt/rate abuse caps). **Open:** client-side OS audio capture/playback (`cpal`/`libopus`) hardware soak and Linux multi-box validation. |
| Hold | GTA VI adapter, overlay, UI | ⏸ on hold (legal/platform) |

The latest Linux checkpoint (wave 7, 2026-12-03) passed **2,190 of 2,191 tests** plus 40 doctest suites,
clippy `-D warnings`, rustfmt, cargo-deny, SPDX, shellcheck, arch-lint (0 violations), deploy validation, Node receipt
verifier (68/68), release build, dynamic-dependency check, and all exit suites (`tests/ci/exit-suites.sh perf m1 m2
plugins`: tick p99 2.5 ms with 200 clients and 1.07 ms for 200 bots on release, M1 process 21/21, RTJ chaos 0 dup / 0
lost, M2 demo/examples/P4/P6, native plugins). **Full M0–M5 Audit (2026-12-06, verified on macOS arm64):**
`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings across all 45 crates),
`spdx-check.py` (1,005 files, 0 violations), `d3dx9-include.py` (18 C/C++ files, 0 violations), `arch-lint.py` (45 crates,
0 violations/warnings), zero-Opus check on `vn-server`, **2,197 Rust tests passing** across all 45 workspace crates
(2,196 in debug incl. `vn-it::m1_rtj_chaos_bus` 6/6, `live_production_wiring` 4/4 incl. live encrypted UDP `0x0A VOICE`,
and 3× consecutive `live_autosplit_e2e` 16/16 entities; plus `vn-kv::fairness::hostile_resources_at_their_limits_wall_clock_mem`
passing in `--release` at polite KV p99 = 9.22 ms / checkpoint p99 = 8.97 ms while refusing 56,422 hostile writes in
2.72 s — unoptimized debug builds cannot saturate 4,000 commits/s within 60 s; 51 explicitly `#[ignore]` binary/perf/soak/fuzz
suites skipped), **6/6 C++23 client CMake/CTest targets** (`abi.layout.{c,cpp}`, `conformance.{stub,mock}`, `host.smoke.{stub,mock}`),
**76/76 Node SDK tests** (`sdk/mgmt`, `sdk/mgmt/dashboard`, `sdk/receipt`), and a live 9-process `--children` UDS+mTLS
cluster run (`24/24` encrypted UDP bots, 0% loss, 0 decode errors, 0 restarts, live `64 → 66` OpenRaft `CellSplit`
detected by `dashboard/server.ts` & Prometheus `/metrics`, bit-for-bit CA root X.509 SPKI pin in `vnjoin1_`, pre-bound
ADR-0007 HTTP/SSE health `200` + metrics `401 problem+json`, signed `world-descriptor.json`, offline `vn admin verify-audit` OK).
Linux-only seccomp/Landlock/plugin-worker runtime tests, `cargo-deny`, deploy validators, multi-box release soak, `tools/vn-tsc`
`node_modules` test suite, and the remaining TLC watch runs await verification on a Linux host.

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
$B/vn --data-dir ./world admin leases --json   # live OpenRaft Cell bounds_m + layers from mgmt mTLS MapMirror

# 5. Optional: launch the live web observability & 2D Cell-map dashboard (zero npm deps)
node sdk/mgmt/dashboard/server.ts --data-dir ./world --port 8787
# Open http://127.0.0.1:8787  (Prometheus endpoint: http://127.0.0.1:8787/metrics)
```

To run the production child layout locally instead of one process, add `--children` to `vn-server run --profile dev`
(the supervisor forwards only role-scoped config vars to `cm` and `mgmt` per ADR-0001 I5).
To watch live OpenRaft Cell splits under small local bot counts, set `VN_AUTOSPLIT_ENTITIES=12 VN_AUTOSPLIT_SUSTAIN_S=3`
(optional layer triggers: `VN_LAYER_OPEN_PRESSURE`, `VN_LAYER_OPEN_SUSTAIN_S`).
To enable the optional ADR-0007 PoP HTTP/SSE + Prometheus `/mgmt/v1/metrics` endpoint inside `vn-server`, set
`VN_MGMT_HTTP_BIND=127.0.0.1:9090` (pre-bound before Linux Landlock/seccomp).
To emit atomic signed `run/mgmt/world-descriptor.json` heartbeats for `vn-list`, set `VN_LIST_NAME` and
`VN_LIST_JOIN_URL` (optional: `VN_LIST_REGION`, `VN_LIST_TAGS`, `VN_LIST_FRONT_SPKI_SHA256`).
Verify the persistent hash-chained management audit log offline with `vn admin verify-audit ./world/run/mgmt/audit.jsonl`.
`vn-server self-test` reports the Linux sandbox status.

Run the full gate like CI does: `tools/ci/run-all.sh`.

## Run an example gamemode (verified)

```bash
B=$CARGO_TARGET_DIR/debug
$B/vn --data-dir ./world world init --profile dev
# build the Luau freeroam example into the world's resources (TypeScript examples need Node 22 + tools/vn-tsc)
$B/vn build sdk/examples/freeroam-luau --out ./world/resources/example-freeroam-luau
$B/vn-server run --profile dev --data-dir ./world          # prints the world id

# a headless client: downloads and verifies the client bundle, runs the client script, types chat commands
$B/vn-mock-client --server 127.0.0.1:47000 --token-key-file world/run/dev/token.key --world-id <WORLD_ID> \
  --manifest-key "$(cat world/run/dev/assets-manifest.pub)" --assets-ca world/run/dev/assets-ca.pem \
  --scenario idle --frames 600 --script-command "240:say hello" --script-command "300:car 1"
# → [server] Welcome to freeroam. …   /say echoes back   /car 1 spawns a vehicle

$B/vn --data-dir ./world admin reload    # hot reload after rebuilding a resource (dev profile)
```

## Scripting examples (API v0, subject to change)

Resources are written in **Luau** or **TypeScript**. TypeScript is compiled to Luau by `vn-tsc`, so both run in the same
sandboxed VM on the server and on the client. The API is defined once in WIT ([`sdk/api`](sdk/api)), and the typings and docs
are generated into [`sdk/types`](sdk/types).

> The runtime's Luau binding is generated from the IDL, so these calls are exactly what `sdk/types` documents. Complete,
> runnable gamemodes are in [`sdk/examples`](sdk/examples): `freeroam-luau`, `freeroam-ts` and the non-normative
> `economy-safely`.

`vn-resource.toml`, the resource manifest:

```toml
[resource]
name = "hello-world"
version = "0.1.0"
api = "0.2"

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
services or HTTP for their own database, idempotency keys, fenced leases, and attested caller context. See the non-normative
[`sdk/examples/economy-safely`](sdk/examples/economy-safely).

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
