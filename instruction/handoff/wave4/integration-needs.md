# Wave 4b → integration: routed NEEDS (orchestrator-owned)

Collected from the wave-4b reports; each item names its source report. The integration wave (vn-server wiring) and
the review/CI follow-ups take their tasks from here. Status: open unless marked.

## vn-server wiring (server-engineer, integration agent)

- **P6 receipt minting in the gateway** (H2): `vn_receipt::Minter::resuming(...)`; for every validated `client->*`
  event with an attest audience, after the attest cap, call `mint(MintRequest{..., record:
  &vn_runtime_core::wire::encode_value(&payload, 768)?, ...})`; carry the envelope into the sim's
  `EntryContext.receipt` (today `None` in `server/vn-server/src/scripts/sim.rs`).
- **P6 key sets in auth** (H2): sign `vn_receipt::KeySet` with the attestation root (`KeySet::sign_message`), broadcast
  bus `ReceiptKeySet` (0x2105) ≥ every 60 s, serve the `KeySet::sign` bytes over HTTPS for owner backends.
- **P4 lease authority in the cell manager** (H2): host `vn_services::fence::LeaseAuthority` with all
  `vn.leases/authority` partitions in the cm process; `JournalSink` over the ConsensusLog (append only if the
  partition lease epoch still matches); feed `placer_moved`; call `tick`.
- **Bus messages** (H2): lease acquire/renew/release/view and the recovered-copy check; `FenceCheck` (0x200A) carries
  a `SpaceId` without its kind and its result cannot say WrongSpace/NotMember/Unavailable; confirm store and egress
  may send it.
- **Sim executors** (H2): `vn:leases` host (`LeasesHost` + `ActorBinding`), `set_lease_recheck`, `arrive_recovered`
  for every restored entity (despawn on `Stale`, keep recovering on `Unavailable`).
- **vn-kv / vn-egress** (H2): fence check built on `admit_fenced`.
- **Services child** (H2): runs `ScriptServices` (keyed and singleton placement).
- **Security-event log** (H2): every child installs `SecLogLayer`; the supervisor runs `prune_world`.
- **Plugin-host child** (H4): see H4's role API in its report.
- **Backup/restore** (H1a/H1b): `vn admin backup/restore` over mgmt on vn-store's backup API (if H1b did not finish it).
- Then un-BLOCK `tests/vn-it/tests/m2_primitives.rs` end to end.

## Design/ADR follow-ups

- runtime-architect + vn-idl owner (H2): ratify the `service:<resource>/<service>` receipt audience in ADR-0006/P6 and
  accept it in the vn-idl lint `valid_audience` (today only `plugin:` and `https:`); `vn build` emits service method
  declarations into the bundle (replacing the interim `services.json`).
- security-engineer (H2): extend threat-model §9 with the 24 event types the code emits but the catalogue lacks:
  auth.quarantine, bus.* (10), flt.child_abort, flt.quarantine_kick, flt.ring_refused, lane.malformed, mgmt.reload,
  node.clock_drift, node.denied_heartbeat, node.unknown_heartbeat, sup.child_not_reading, sup.control_flood,
  sup.control_malformed, sup.control_violation, val.kick. Review H2-1..H2-6 and the vn-receipt verifier.
- ADR-0007 (chief-architect report): T4 security review; MT-1..MT-19, FZ-28..30 and `mgmt` event types into the threat
  model; network-architect review of bus types / relay:web / observer sessions; runtime-architect `mgmt.*`
  capability row, `mgmt.notify`, `vn:mgmt` IDL package.
- ADR-0011 voice: fold `questions/0004-voice-defaults.md` (10 m default range, max_streams vs down_cap, local mute frees the slot, ~8 s hold limit, per-slot spurt override, 250–300 ms silence, NS default gated on Q-034 measurement, positional emitters to P1 after M5) and `questions/0005-*` (Q-032/Q-033) into rev 2. (network-architect report): chief-architect acceptance of the contract deltas (ADR-0002 §D9 reversal,
  ADR-0003 §D9 wording); security-engineer threat-model deltas T-46..T-53, TMR-9..11, FZ-28..30, `voice` events.

## CI / tooling (tooling-engineer)

- H5: run `deploy/check.sh --strict --vn <vn> --server <vn-server>` from `tools/ci/run-all.sh`; install the five
  validators (docker CLI, compose, hadolint, kustomize, kubeconform) in CI.
- H2: mirror the exit-suites m2 steps `m2-ts-fixtures` (`node runtime/vn-runtime-luau/tests/ts/build.mjs --check`)
  and `m2-service-turns` (`cargo test -p vn-runtime-luau --test ts_runtime --test embedding`).

## Backlog (later waves)

- H5: `vn doctor` config/argv inline-secret checks (§5.7); vn-server §3.2 in-process-scripts opt-out setting;
  `--no-supervisor` / Windows service; replace the invented relay part of `deploy.toml` with the M3 relay config;
  a real container daemon / k8s node / systemd host proof (human or infra).
- H2 limits: durable ≥24 h service-call dedupe (P3); IDL validation of service arguments; TS receipt verifier for Node
  owner backends in `sdk/`; per-resource lease quota counters before the 50k gates.
- Windows: vn-cli builds (orchestrator fixed `Admin::reload`); vn-server, vn-plugin-host and the vn-bus UDS tests are
  unix-only by design for now (wave 7: Windows).

## Added from H1a-clock (2026-12-01)

- qa-engineer (W3code-6): in server/vn-server/tests/children.rs (or vn-it), kill a worker after > 100 s, assert 0
  `checkpoint batch refused`, assert the victim hosted entities, require a second kill to restore the same set.
- security-engineer: review `server/vn-store/src/archive.rs` (signed manifest per T-45, reader limits, key file).
- tooling-engineer: age encryption and the `--secrets` member for `vnbak/1` (archives are plaintext-only today).
- W3code-8 owner (cm bus): planned Cell migration raises `repl.stale_lease A3.lease` events on honest workers
  (12 in H1a's binary run 1).
- contracts §2.5 / ADR-0003 B8: ticks ≠ (wall − t0) × 30 after restarts; ratified by ADR-0012 (in progress).
- Cross-host children (M3) need a non-monotonic-shared epoch anchor (ADR-0012).

## Added from H4-plugin-host (2026-12-01)

- vn-server integrator: wire `PluginHost` per the role API in `handoff/wave4/H4-plugin-host.md` (sandboxing spawner,
  host functions, lease/receipt gatekeeper, world-config grants, per-plugin data/secrets dirs; Linux-gated).
- tooling-engineer (vn-cli): `vn new plugin-rust|plugin-cpp` copies templates whose path deps only resolve in-repo —
  decide real plugin targets with SDK-path placeholders vs skipping template dirs without `vn-resource.toml`;
  `vn plugin fuzz` is not built.
- security-engineer: review the unsafe code in vn-plugin-host and vn-plugin-sdk `rt`/`fuzz`; confirm the new host
  rules (resources refused `vn:*` interfaces; resource callers must be `sim` or `service`); breaking SDK change:
  `vn_plugin_query_v1`/`rt::query` are now `unsafe`.
- Remaining plugin work: manifest signature + SBOM checks, Windows loading, musl `/proc/self/fd` loading [ASSUMED],
  RES-13 soname preload [ASSUMED]; IPC round trip 110 µs (4 thread hand-offs) is an optimisation candidate.

## Added from ADR-0012 cluster time (2026-12-01)

- In progress: H1a resumed for F1 (horizon), F2, F4, F5-warning. F8 (restore tick advance) → H1b.
- M3 wave: F3 (`host_sample` on Windows QPC / macOS — **no Windows child-layout world before F3**), F6 cross-host
  TimeProbe exchange + qualification gate, F7 self-fence on `Instant` + cm liveness rule, F9 receiver tick-window
  rule, F10 `node_wall_skew_ms` + `vn doctor` check + metrics.
- F11 SDK docs/typings for `vn.time.now()` semantics (runtime-architect/scripting-engineer).
- chief-architect: accept ADR-0012, apply its 12 contract deltas; align threat-model F-4 receipt skew "≤5 s" with the
  implemented 2 s. research-analyst: Q-036 host clock facts. qa-engineer: S1–S6 pre-M3 tests, M3 T1–T9, Q-037 bus RTT
  benchmark. security-engineer: review ADR-0012 D10 + threat-model T-43 / Byzantine-timestamp row.
- Ops note: multi-host worlds need auth/gateway/receipt-verifier wall clocks within ~2 s (measured and warned, not
  required NTP).

## Added from H3-net-fuzz (2026-12-01)

- Routed now: H3secu-1 (cm `decode_state` invariants) → H1a; edge `WallClock::System`, edge stats export, 90 s join
  binary test, `fz24_backup_archive` in `ALL_FUZZ_TARGETS` → H1b.
- tooling-engineer (tools/vn-bot): gwsim must set `scfg.wall_clock = WallClock::Simulated` (tools/vn-bot/src/gwsim.rs
  ~367); gwsim mints every token at its start second, so its tokens are refused 30 s after start.
- client-engineer (W3secu-2): `client/core/vn-client-core/src/script/mod.rs:746` → use
  `crate::assets::private_origin_allowed(profile == Dev, <host dev flag>, <game server IP>)`; add the explicit host
  flag to `ScriptsConfig` and `vn_core_scripts_config`; set `HttpsFetch::with_private_origins(...)` from that flag.
- network-architect: record in ADR-0002 §D10 item 2 / spec/net.md: token expiry vs the gateway's current wall clock,
  skew on the expiry ceiling only, no skew for the restart rule, security-event aggregation defaults (no wire change).
- Known edge case: one vn-auth test anchors at 1.8e9 s (2027-01-15 ~08:00 UTC) — hosts should set the clock source
  explicitly rather than rely on detection.

## Added from H1b-sessions-front (2026-12-01)

- Integration (services child): serve `crate::hooks::HookHost` from the service executor and build `JoinService` with
  `ScriptHooks::owner_hooks()` (J3/J4 live in a world).
- Coordinator item 3 not done: cm/store kills still restart cm+store+workers together (edge stays; clients keep
  sessions, entities back in ~2.2–3.5 s) → use `CmBus::set_store`, `WorkerBinding::set_store/set_cell_manager`.
- runtime-architect: pass the `pending-join` handle into `vn:connect/hooks#on-request` and implement
  `pending-join.defer/update` (J3 deferral).
- network-architect: bus catalogue types for the [INVENTED] auth lanes (gateway→auth session end + live report,
  auth→gateway token keys, front↔auth calls); a vn-net API to rotate connect-token keys at run time.
- chief-architect rulings: `--lan` (W3secu-8; interim: one-process mode binds private addresses only); auth session
  table in `secrets/auth/sessions.snap` vs the store (ADR-0008 §D1).
- vn-ca owner (W3code-9): `Ca` constructor continuing the issuance log across ca restarts (`IssuanceLog::resume`).
- tooling-engineer: `vn restore` runs `vn-server restore --data-dir <world> --from <archive>`.
- qa-engineer: a client that exceeds the movement class once then behaves (honest half of W3code-5).
- security/server-engineer (W3secu-5): give the edge a staged copy of only client-side resource files (plan in the
  H1b report; naive narrowing breaks hot reload).

## Added from H1a follow-up (ADR-0012 F1/F2/F4/F5 + H3secu-1, 2026-12-01)

- network-architect: record `HeartbeatAck` v2 in spec/net.md (`seq u64, tick u64, renewed u32, world_rx_us i64,
  world_tx_us i64, horizon u64`, ≤ 48 B; v1 decodes with world times `i64::MIN`, horizon `Tick::MAX`); ratify H1a's
  vn-bus edit (outside its paths); ADR-0012 D5: HELD processes probe on local monotonic time; the store heartbeats
  for the horizon until `TimeProbe` (M3); define "no horizon known" (= `Tick::MAX`).
- vn-server integrator: `roles/worker.rs` must skip a pass whose `clock.now()` has not moved past the last tick run
  (invariant I1 — today a HELD worker reruns the same tick every 100 ms); give the edge a horizon source (store-like
  heartbeat now, `TimeProbe` in M3).
- qa-engineer: unexplained one-off crashes in one full run — vn-cell-worker `sim_basic` SIGSEGV and `sim_chaos`
  SIGILL 3.5 s apart (kernel: corrupt stack pointer), not reproduced in 5 reruns; stress-repeat both under
  `--test-threads` variations and on a non-WSL host if possible. vn-bus `parity` flakes 1/7 on a timing race.
