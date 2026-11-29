> **SUPERSEDED (2026-11-28).** This v0 baseline (64→500 players, QUIC-ish transport, C#/QuickJS options) is replaced by
> `spec/contracts.md` and ADR-0001…0006 revision 2 (Proposed). Kept for history; do not design from it.

# Baseline architecture (v0 — chief-architect owns; changes via ADR)

## Components

```
 ┌────────────── Player PC ──────────────┐            ┌──────────── Server host ────────────┐
 │ Launcher (Rust/Tauri)                 │            │ vn-server (Rust, tokio + sim thread)│
 │   login, server browser, updater      │            │  ├ vn-net      transport/session    │
 │ vn-client (C++20, injected)           │  UDP+TLS   │  ├ vn-core     ECS world, replication│
 │  ├ Game Adapter (gtavi | mock)        │ ◄────────► │  ├ vn-runtime  script hosts (WASM/Lua│
 │  ├ Net client + prediction/interp     │  (QUIC-ish │  │             /JS/C#) + sandbox     │
 │  ├ Script host (client-side)          │  reliable/ │  ├ vn-persist  SQL/KV + migrations   │
 │  └ Overlay/UI (CEF or custom, DX12)   │  unreliable│  ├ vn-admin    RCON/HTTP API/metrics │
 └───────────────────────────────────────┘  channels) │  └ resources/  third-party scripts   │
                                                       └──────────────────────────────────────┘
         Master list / auth service (Rust, HTTP) — server directory, heartbeat, tokens
```

## Game Adapter (the key abstraction)
C++ abstract interface, ABI-stable (C ABI shim) so adapters can be swapped/updated independently:
- **Lifecycle:** attach/detach, frame hook, safe-point scheduling (run on game thread).
- **World:** spawn/despawn/get/set for ped, vehicle, object; transform, velocity, health, model, animation state.
- **Control:** suppress singleplayer systems (traffic/AI/story scripts), time/weather ownership, streaming/culling hooks.
- **Input/Camera/UI:** input capture, camera control, draw-list hook for overlay.
- **Natives:** `invoke(hash, args)` + name→hash registry (data-driven, per game build).
- **Capabilities:** adapter reports `[CONFIRMED]/[ASSUMED]` feature flags so higher layers degrade gracefully.
Implementations: `vn-adapter-mock` (headless sim, deterministic — **first deliverable**), `vn-adapter-gtavi` (blocked on game availability + RE).

## Network model (initial proposal; network-architect to ratify)
- Transport: UDP with own reliability layer (or QUIC via `quinn`) — ADR-0002 decides. Encrypted + authenticated from first packet.
- Server tick 30 Hz sim, snapshot send 15–30 Hz adaptive; delta-compressed, quantized, bit-packed.
- Entity ownership: server-authoritative by default; **client-authoritative with server validation** only for the local player's ped/vehicle movement (anti-lag), plus bounded rewind for hit validation.
- Interest management: spatial grid / BVH "scope" per player; priority accumulator for bandwidth budget. Routing buckets (virtual worlds/instances) à la RageMP dimensions.
- State sync primitives: entities, components (typed, versioned), state bags (key/value w/ replication rules), events (reliable RPC).
- Client: interpolation buffer (≈100 ms), extrapolation cap, reconciliation for owned entities.

## Runtime / resources
- Resource = folder + `manifest` (name, version, deps, capabilities, entry files, shared/client/server split). Hot reload.
- Hosts: **Lua 5.4** (default, fast iteration), **JS/TS** (QuickJS or V8 — ADR), **C#** (.NET hosted or WASM), **WASM** (preferred sandbox for untrusted).
- Capability-based permissions (fs, net, db, exec = denied by default). Per-resource CPU/memory budgets and watchdogs; crash isolation.
- Public API generated from a single IDL (`sdk/api/*.idl`) → Rust/C++/Lua/TS bindings + docs. No hand-written drift.
- Event bus (local/server/client/net events), commands, convars, exports across resources.

## Persistence & ops
- Postgres/SQLite via `sqlx`, migrations per resource, async query API in scripts. Redis optional.
- Observability: tracing + Prometheus metrics + replayable network capture. Admin: RCON + HTTP API + web panel.
- Packaging: server as single binary + `resources/`; Docker image; client via launcher with signed updates.

## Cross-cutting
- Deterministic mock-adapter sim drives integration tests, load tests, and netcode chaos (loss/jitter/reorder).
- Versioned protocol with compatibility negotiation. Feature flags at handshake.
- Telemetry opt-in only.

## Initial ADR queue (chief-architect to create)
0001 Language split & workspace layout · 0002 Transport · 0003 Entity/replication model · 0004 Scripting hosts & sandbox ·
0005 Game Adapter ABI · 0006 API IDL & codegen · 0007 Auth & master server · 0008 Persistence · 0009 UI layer · 0010 Legal/anti-cheat posture
