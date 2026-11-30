# Implementation plan (orchestrator-owned)

Goal (human, 2026-11-29): **finish everything established until only the GTA VI client is needed.**
The scope is milestones M0–M5 of `spec/contracts.md` §6. The Hold items stay out: GTA VI adapter, shell, overlay and UI (D1).
Every wave ends with: workspace build + tests + clippy + tooling lints green, code/security review, fixes, and a commit and push on
`feat/architecture-and-m1`.

| Wave | Milestone | Content | Status |
|---|---|---|---|
| 1 | M0 + M1 crates | tooling/CI/licence lints; vn-proto/net, vn-bus, vn-spatial/repl/cell-worker, vn-cell-manager/store, vn-ca/auth/mgmt, vn-relay/gateway/services, mockworld/bots/vn CLI, client core + ABI (ADR-0005) + mock/stub adapters; r4.1 doc fixes | **done** 2026-11-29: 11 commits, gate green (812 tests); shims remain → wave 2 |
| 2 | M1 integration | vn-server: supervisor, core/edge/script children, cluster of one, `vn dev`; end-to-end 200 bots, tick p99 < 15 ms; M1 exit tests (RTJ chaos 0 dup/0 lost, attributed quarantine, child kills/RTO, no orphans, serialize-always, gap routing); SECURITY.md; T4 code + security review; fixes | **wave 2 done** 2026-11-30 (seams integrated, vn-server cluster of one, M1 exit suite; M2 crates idl/sdk-api, runtime, vn-tsc, kv/egress/assets). T4 reviews: M1 exit not met (recovery, sandbox x32, V8 lockout) → **wave 3 done** 2026-11-30: recovery/restart fixed, sandbox hardened, fuzz targets, SECURITY.md; reviews: clock-anchoring (critical), session lifecycle and front wiring open → wave 4 |
| 3 | M2 scripting & primitives | vn-idl (WIT → IR → Rust host traits, Luau/TS typings, docs); vn-runtime-core (manifest, capabilities, scheduler, events, budgets, hot reload, primitives P1–P9); vn-runtime-luau; vn-tsc (TSTL 1.37.3 fork, P1–P10 patches, differential suite); vn-kv; front/egress/assets; identity providers device-key/oidc and hooks J3/J4; Linux I5 sandbox + fail-closed self-test; backup/restore; Luau fuzzing; sdk/ (api WIT, types, templates, non-normative examples in Luau and TS) | **mostly done** (wave 2–3): examples run on both sides in both languages, reload 24–70 ms; open: P4/P6, service scripts, front in production layout, backup/restore, security-event writer → wave 4 |
| 4 | M3 distributed | multi-host bus, role-bound enrollment, child-certificate revocation; store replication; off-site outbound-dialled relays, web pool, DNS-01/CAA checks; T9; plugin host + vn_plugin.h + plugin SDK; tenant separation; `vn doctor --hosting/--exposure`; runbooks; chaos; TLA+ spec of handoff/RTJ | planned |
| 5 | M4 layers & scale | placer, layer groups with layers, drain, group-edge attachment, deferred admission, predictive approach placement, cell split/merge, 3-voter HA; crowd scenarios; scale benchmark harness (bot fleets, measured numbers) | planned |
| 6 | M5 platform | ADR-0007 network management API; vn-list (server list) + delisting; launcher + TUF updater + SDK channel; voice ADR; launcher → browser → join with vn-mock-client | planned |
| 7 | Release hardening | docs site, packaging (archives, OCI image, systemd/windows-service), CI green on Linux + Windows, final reviews | planned |
