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

## Added from runtime-architect rulings (wave 5, RA-rulings.md)

- Routed: service audience grammar + `$key` binding lint, `schema.json`, SDK time text, vn:mgmt → vn:runtime move and
  API 0.2 bump → R1; J3 deferral semantics, schema.json reader, P3 durable idempotency keys (≥24 h, refuse-when-full)
  and service-argument validation (both now M2 exit) → I1.
- chief-architect: apply RA contract deltas (P6 `service:` form, RES-3 wording, P3 M2/M3 split, J3, §5.18/§4.1
  `sdk/mgmt`, §6 M2 exit additions); rule whether a plugin served by > 1 plugin-host process (M3) needs a shared
  replay cache; route the 10 voice WIT fixes (ADR-0006 rev 4.2) to the ADR-0011 owner before slice V0.
- security-engineer: review RES-3 wording for `service:` audiences; J3 deferral releasing the capacity reservation.

## Added from C1-client (wave 5)

- DONE: W3secu-2 (client ABI 1.3: `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` = bit 0 of the existing `flags`).
- chief-architect: record client core ABI 1.3 in ADR-0001 rev 4 §3 / contracts §4.2 (bit instead of a new field);
  write the client asset address rule into contracts (§5.12): private assets origin only for a dev world AND the
  host's explicit flag; pinned roots, the server's claim or a local game server never imply it.
- security-engineer: review the W3secu-2 fix (LAN/loopback server alone does not open private origins; the host flag
  also applies with public web roots).
- qa-engineer (gate): run vn-it m2_demo/m2_examples against ABI 1.3.

## Added from the T4 ruling on H6-1…H6-12 (ADR-0003 rev 4.2)

- In progress: A1-authority implements `handoff/wave4/authority-amendments.md` steps 1–5 (required before M1 exit),
  incl. gateway on `vn_repl::AuthorityView`; N1-tla2 merges the model patch, finishes probes, writes spec/net.md.
- security-engineer: threat model T-31/T-44 rows for H6-2/3/4/9–12 and equivocation (brief §8).
- qa-engineer: chaos cases in brief §7; M1 exit now includes the H6 trace-replay tests.
- README: the TLA+ gate stays "partial" until the code passes the trace replays.

## Added from R1-idl-sdk (wave 5)

- DONE: AL003 (new runtime crate `vn-idl-ir`), `service:` audience lint + `$key` rule + 128 B cap, `vn build` →
  `schema.json` (`vn-schema/1`), Node receipt verifier `sdk/receipt` (rejects Ed25519 weak keys: Node 22/OpenSSL
  3.5.4 accepts a known forgery for weak keys), time docs, API train 0.1.1 with `vn:runtime/commands` (unstable).
- Routed: `parse_binds` `$key`/`$player` + `callers=dependents/granted` checks → I1; arch-lint canonical list +
  receipt-verifier CI step → T1.
- After I1 finishes (orchestrator, mechanical): API 0.2.0 bump — `client/core/vn-client-core/src/script/mod.rs:683`
  `vn_api::mgmt::commands_dispatch` → `vn_api::runtime::commands_dispatch`; `runtime/vn-runtime-luau/tests/embedding.rs`
  lines 198 (same) and 260 (`vn:mgmt/commands#register` → `vn:runtime/commands#register`); `api = "0.1"` → `"0.2"` in
  `runtime/vn-runtime-core/src/manifest.rs:1039`, `client/core/vn-client-core/tests/fixtures/ts-client/vn-resource.toml:7`,
  `client/host/vn-mock-client/tests/fixtures/hello-client/vn-resource.toml:6`,
  `server/vn-services/tests/p4_recovered_copy.rs:36`, `server/vn-services/tests/script_services.rs:50`; then R1's
  step 2 (train 0.2.0, examples `api = "0.2"`).
- chief-architect: contracts §4.1 rows for `vn-idl-ir`, `sdk/receipt/` (+ `vn-receipt-vectors`), `sdk/guides/`.
- security-engineer: review `sdk/receipt/src/ed25519.ts` + backend guidance; check other Node/OpenSSL Ed25519 verifiers.

## Added from T1-tooling (wave 5)

- DONE: gwsim virtual-clock tokens; `vn restore` → `vn-server restore`; plugin-aware `vn new` (standalone projects);
  `vn doctor` config/argv secret checks; CI deploy-validation + receipt-ts + m2 mirrors + pinned validators/Node;
  vn-cli Windows warning-free; arch-lint 0/0 (pending_contracts list); `vn backup --out` now 0600 (was 0644).
- chief-architect: contracts §4.1 rows for vn-idl-ir, vn-receipt, vn-seclog → then move them from
  `pending_contracts` to `packages` in tools/ci/arch-lint.toml.
- server-engineer: `vn-server restore --from-live <old data dir>` (feeds `RestorePlan.live`) for `vn restore --from-live`.
- security-engineer: review `tools/vn-cli/src/doctor/secrets.rs` heuristics/severity and the 0600 backup change.
- scripting-engineer: sdk/templates README + plugin template READMEs describe `vn new plugin-rust|plugin-cpp`.
- CI not yet run on GitHub (ci.yml changed): verify after the next push.

## Added from A1-authority (wave 5)

- DONE: P4 lease authority hosted in the cm (journal, epoch-conditional commits, self-grant, tick, backup); FenceCheck
  v2 + lease messages 0x2011–0x2016; W3code-8 fixed; spec/net.md created (HeartbeatAck v2); H6-1 done.
- PARTIAL: H6-6 (no 57-byte frame header yet), H6-2 (Cell-internal only; third parties still accept the Offer link;
  gateway not on `vn_repl::AuthorityView`). NOT DONE: H6-3, H6-4, H6-5, H6-7…H6-12, brief steps 3–6 → re-dispatch.
- I1: copy `server/vn-cell-manager/tests/common/fence_bridge.rs` into vn-server, `install_fence` before `CmBus::run`,
  fill the cm `Assignments`, `LeasesHost`/`AuthorityRecheck` clients, `admit_fenced` checks, link store/egress/
  plugin-host to the cm; `testing.rs` sample for 0x2106.
- chief-architect: move `vn_services::fence` into a core crate (B2) so the cm links it directly.
- security-engineer: fz07/fz27 to the new Offer header + corpora; review lease-call actor binding.
- **Open defect:** sim_basic/sim_chaos SIGSEGV in 37/60 runs on the pre-Part-2 build (null data pointer in
  `Vec::dedup` = memory corruption); not reproduced on the current tree, ASan clean; cause unknown → must be found
  before any M1 claim (qa-engineer: nightly stress with `--features testkit`).

## Added from R1 follow-up (wave 5)

- DONE: J3 deferral in runtime + codegen (`vn_runtime_core::join::PendingJoinHost`, `Executor::deliver_join_request`);
  TS async-reply false "function values cannot cross a VM boundary" bug fixed. Wiring → I2 (item 4).
- API 0.2.0 bump (after I2 finishes vn-server): R1 is ready; besides the 9 listed lines it needs
  `client/core/vn-client-core/tests/common/mod.rs:50`, `tests/c_abi.rs:410,577`, `server/vn-server/src/hooks.rs:272`,
  `src/resources.rs:510`, `server/vn-services/tests/schema_declarations.rs:27`, `tests/vn-it/fixtures/prim/vn-resource.toml:7`,
  `tools/vn-cli/src/verify.rs:540`, `src/resource.rs:231`, `tools/vn-cli/tests/roundtrip.rs:885` ("0.2" refused → "0.3"),
  doc line `client/core/vn-client-core/src/script/mod.rs:72` → authorise R1 for all of them in one pass.

## Added from Q1-simcrash (wave 5)

- Not a code bug: host CPU mis-executes under light load (handoff/wave5/Q1-simcrash.md). Re-run safe-Rust tests killed
  by a signal before treating them as code bugs; build release artifacts on CI.
- tooling-engineer: add the `simstress` nightly step to tests/ci/exit-suites.sh (exact lines in Q1's report; script
  tests/ci/sim-stress.sh exists) and widen the `-h` range.
- orchestrator: after the hardware mitigation (or in a quiet window), run `sh tests/ci/sim-stress.sh 30` on the current
  tree with nothing else running — the acceptance test.

## Added from I2-integration (wave 5)

- DONE: plugin-host child (+ `[plugins]` world.toml, two seccomp exceptions, m3_plugins e2e), J3/J4 auth↔services lane +
  deferral, durable idem claims (vn-store `idem`).
- OPEN: item 2 kv/egress hosting (needs bus KV + HTTP request types → network-architect), item 3 peer updates (touches
  A2's crates), item 6 W3secu-5 (`landlock_with` ready), plugin `receipt-bind` check, `[plugins]` reload, batched fsync
  for idem claims, `ServiceCall.idem` owner key field, plugin LoadConfig dirs delivery (vn-plugin-host), script-side
  plugin codec (runtime-architect).
- chief-architect: ADR for the plugin layout + the durable idempotency table; contracts §4.1 rows for vn-server deps.
- security-engineer: plugin sandbox exceptions + plugin gate; event types `svc.idem_full`, `svc.idem_replay`,
  `val.fence_refused`; J3 reservation release.
- tooling-engineer: mirror exit-suites `plugins-build`/`plugins-live` in CI.
- REGRESSION being debugged by Q2: m2_primitives 0/4 since I1's 4/4.

## Added from A2-authority (wave 5)

- DONE: two-kill "loss" root-caused (stuck handoff, not a loss): cm fetch walk now starts at the newest Resolve's winner
  (H6-4 walk-start rule), announcement memory keyed by (Cell, lease); `continuity_epoch` (planned migration without
  sweep when transfers settle in 2 s; fence invalidates the lease's signatures); committed links for third parties
  (H6-2 third-party half) + edge Commit verification; regression tests in cluster_seam.rs / authority_a3.rs.
- NEXT authority engineer (after the rev 4.3 ruling): gateway onto `vn_repl::AuthorityView`; H6-3; H6-4 proofs in walk
  answers; H6-5 (b3–b5 trace replays); brief step 5; per-entity Commit in checkpoints so a migrated Cell's keyframes
  carry committed links; b1/b2 as testkit trace replays; rev 4.3 additions (h1/k1/k4).
- qa-engineer: `World::census_back(need_loss = true)` misses restores faster than one census line — mark the loss from
  the supervisor's exit event or sample faster; count OFFERING entities so a stuck handoff is visible; crash ring once
  blamed a SIGKILL on session 12 and the cm quarantined it.
- security-engineer: build/replay fz07/fz27 with the new Offer header and refresh seeds (needs ≥ 5 GB free on C:).
- network-architect: ratify net.md N-A10; decide whether planned migration may stay store-based.

## Added from Q2-regress (wave 5)

- DONE: Luau per-entry deadline on thread CPU time (Linux; wall elsewhere), kills logged; prim fixture waits for its ped.
- security-engineer: review `runtime/vn-runtime-luau/src/vm.rs` `Budget` (time blocked in host calls no longer counts).
- runtime-architect: ratify ADR-0004 §h / contracts §5.10: deadline = thread CPU time where available; Windows client
  `QueryThreadCycleTime` vs `GetThreadTimes`.
- network-architect: gateway drops `client->sim` events before the avatar is placed (`route_to_player_cell`,
  `inputs_rejected`), which real players hit 1.5–3.5 s after joining → buffer ≤ 2 s or tell the client.
- Orchestrator rule: record the load average next to every vn-it result on this host.

## Added from the rev 4.3 ruling (wave 5)

- Next authority engineer (A3, after the QA5 checkpoint commit): brief §9 — remove `source_fenced` promotion together
  with step 5; `Drop` forgets the incoming RTJ entry; build `Passed` only with a Commit; Resolve index as a cache (Q-044);
  settled-before-closed sweeps; store skips dead-proof records and names skipped ids; cold start reads kept batches;
  deferred tombstones (Q-045); drain whose final batch skipped an entity must not release as `Migrated`; trace replays
  h1/k1/k4 + new ones; plus the A2 leftovers (gateway AuthorityView, H6-3, H6-4 proofs, H6-5, step 5, per-entity Commit
  in checkpoints, b1/b2 testkit replays, fz07/fz27).
- qa-engineer: chaos items brief §9.8; report rollbacks separately from losses. security-engineer: T-31/T-44 §9.9.
- README/plan at next checkpoint: ADR-0003 is rev 4.3; M1 exit also depends on brief §9.

## Added from QA5-exit (wave 5)

- P2 → A3 (authority): `uds_chaos_ttl_crash` / `inproc_chaos_target_kill_at_half_c`: healthy Cells flag
  `repl.resolve_fail` / `A3.resolve` on Resolve announcements after a worker dies (recovery correct); also add an
  OFFERING count to `TickStats` and the census line.
- scripting-engineer: freeroam examples' client sides wait for `vn.entities.localPed()` before emitting (or the gateway
  buffers early events — network-architect).
- Orchestrator: quiet-host `sh tests/ci/sim-stress.sh 30` acceptance run still open (needs no TLC/other load).

## Added from N2-tla3 (wave 5)

- A3 (authority): regression test of the sc1 shape (stale arrival, committed branch outside C4 scope → Discard); net.md
  N-A1/N-A4 rows: CheckpointWriteResult schema 2, SweepResult/SweepAck `seq` field.
- chief-architect: sweep + cold-start ranking rule for tombstones (vs records, copies, arrivals, kept batches,
  Resolves) so despawn/deferred tombstones can be modelled; note mutant m17 survives.
- security-engineer: sc1 trace as the concrete attack for "missing evidence counted for an arrival" (T-31/T-44).

## Added from F1-gatefix (wave 5)

- DONE: P1 (hook "configured" only with a resource approved for `connection.hook`; `HookError::NotConfigured`), P3
  (`Server::planned_children()`), P4 (auth tick sent the key set twice per pass), P5 (fairness window after limits),
  run-all `--no-fail-fast` + doctests step. vn-auth API: `WaitlistHook` → `Result<i32, HookError>`,
  `rank_with_hook` → `Option<i32>`, `HookOutcome::NotConfigured`.
- runtime-architect: write "configured hook" into ADR-0004 §d.4.1 / contracts J3/J4.
- chief-architect decision: child layout while the services child is down — auth can't tell "no hook" from "hook
  down" → joins get `retry`; options: supervisor passes the last answer in auth's spec, or auth keeps it per boot.
- tooling-engineer: nextest override `threads-required = "num-test-threads"` for wall-clock latency tests.

## Added from S1-api02 (wave 6)

- DONE in source: SDK API 0.2.0 (commands → `vn:runtime`, `world-mgmt` lint), vn-idl diff gate fix (deprecation covers
  members/world entries), freeroam clients hold events until `localPed()`.
- PENDING verification (next gate run, ≥ 1 GB free on C:): `cargo test -p vn-it --test m2_examples --test m2_demo --
  --ignored --test-threads 1`; clippy/fmt on touched crates; re-run vn-idl diff/lint tests and runtime-luau embedding.
- qa-engineer: stale comment above `wait_placement_cell` in tests/vn-it/tests/m2_demo.rs.
- chief-architect: ADR-0006 §4 deprecation rule as enforced by the diff gate + `world-mgmt` lint; sdk/mgmt catalogue
  stays with ADR-0007 slice A.

## Added from N3-docs (wave 7)

- chief-architect ratify: `ServiceReply` codes 16 DUPLICATE / 17 IDEM_UNAVAILABLE; removing `PluginHost` from
  `ServiceCall.from` (B12 gives it no side); bus check `receipt.resource` == item resource in `ClientBatch`;
  `attested_record` ≤ 512 B; refusing at decode an `idem` equal to the CallId; for ADR-0011 acceptance: capability
  `voice.long-spurt`, new `[voice]` config keys, event `voice.limit_changed`.
- security-engineer: differential oracle in threat-model FZ-33; is aggregate voice telemetry personal data?

## Added from G2-lease (wave 7)

- DONE: W6code-23 (horizon MAX ignored), W6code-12 (lease expiry journaled, tag 3, compaction, full-journal compaction
  retry), W6code-2 cm side (surrender.rs, retries, migration escalation re-send at 1× / fence at 2× migration_timeout).
- Routed to G1: worker-side surrender re-send for FAULTED Cells; net.md ConsensusLog tag 3 `Expired`.
- chief-architect: ADR-0003 §D3 — may an unfinished planned drain be fenced after 2× migration_timeout as `Released`
  (immediate re-grant; safety on CellLeaseRevoke{Fenced}, CellFenced, bus/store lease checks, A4 sweep)?
- New [INVENTED]: ≤ 1,024 expiries per authority pass; surrender retry 200 ms doubling to 5 s; escalation 1×/2×.

## Added from G3-sessions and G4-receipts (wave 7)

- Verification pending for both (disk line): vn-server clippy + lib/integration tests (children, front_join,
  dev_cluster), vn-it m1_process, m2_primitives, m3_plugins, fail-first revert runs; touch vn-plugin-host sources first
  (stale shared-target artifacts).
- G3 → G4 seam: in `roles/auth.rs` `CertDenyList`: `state.with_receipts(|ks| ks.revoke(&nodes)); send_keysets(...)`.
- G3/store: `vn_store::idem::BACKUP_MEMBER` into the archive allow-list; wire `IdemTable::export`/`idem::import` into
  backup/restore; `[resources.<r>] idem_keys`/`idem_horizon_h` → `ScriptConfig.idem.per_resource`; KV host refuses
  owner keys once KV is hosted.
- G1: map `Denial::Assignment` details starting `B12:` to rule `B12` in `authz.rs` `clause()`.
- W6secu-12 rest: seccomp forbidding PROT_EXEC after plugin load (needs an "all loaded" IPC signal); plugins child reads
  manifests only.
- tooling: `vn idl lint` attest max-bytes ≤ 512 + package rule; `vn restore --trust-key/--force-older` passthrough.
- m3 `park`/`take` now answer `no-player` (act only for `ctx.attested`): declare `receipt=` in a pinned garage WIT and
  regenerate plugin artifacts; write the R0-1 m2 attack test and m3 negative tests.
- vn-store: streaming archive reader + per-partition restore.
- Decided (orchestrator): `hook = "none"` + a resource requesting `connection.hook` → server admits; doctor WARNS.
- chief-architect ratify (G4): codes 16/17, PluginHost not a ServiceCall sender, receipt.resource == item resource,
  idem ≠ CallId at decode, 45 s key liveness, announce limits, evidence-failure classes; (G3) 4 accepted connect-token
  keys, `LaneMsg::TokenKeys` interim path; auth snapshot size (~25 MB at 60k sessions, 250 ms rewrite), `first_join`
  after restart, `plugin:<id>` hooks (TODO M3).

## Added from F2-followups (wave 7)

- DONE: typed security events (KNOWN_TYPELESS empty), deny-list → receipt-key revoke, idem keys in backups + per-resource
  config, m3 plugin receipt= end to end (bug: auth never sent SessionRecord to the plugin host), R0-1 look-alike attack
  test + m3 forged-envelope tests, vn restore flags, census `offering`, 4 clippy items.
- security-engineer: review `plugins.rs` `check_plugin_binds`, the auth SessionRecord receiver change, the edge `net.*`
  action/rule mapping.
- chief-architect: item 5 (W6secu-12 rest) — approve the plugin-worker seal design (ToWorker::Seal/FromWorker::Sealed,
  seccomp TSYNC PROT_EXEC filter, per-plugin `exec = true` opt-out) and the manifest-only plugins child (ADR); ratify
  that `[resources.<r>]` keys share a namespace with `[resources]` field names.
- Routed to A5: `repl.sweep_stalled` uncatalogued; children two-kill sees `repl.resolve_fail` with A5's in-flight code.

## Added from A5-authority (wave 7)

- chief-architect: rule A5's deviations — store gate closed by the cm's sweep read (no Open on grant); §9.2 item 5
  narrowed to sweeps that fence a watched Cell (does TLA `ReopenSweep` still hold?); network-architect: ids
  0x1307/0x1308/0x1309, `CheckpointLatest` v2 `{cell, lease_epoch, fenced}`.
- Next authority engineer: H6-4/H6-5/H6-3, gateway on `vn_repl::AuthorityView` + b1/b2 replays,
  `n1_2_cm_restart_with_open_decision` (cm-restart harness), `n1_2_world_crash_with_open_decision`,
  `n1_3_chain_lost_commit_two_crashes`, mutation-checked test for an already-sent Activate staying with its run.
- qa-engineer: §9.8 chaos items on the real bus.

## Added from CA-rulings (wave 8, chief-architect, 2026-12-03; `handoff/wave8/CA-rulings.md`)

- Ruled: every chief-architect item of the wave-7 sections above (N3, G2, G3/G4, F2, A5). Records: ADR-0013 (new,
  Accepted), ADR-0003 revision 4.4, ADR-0004 revision 4.4, ADR-0011 rev 2.1, ADR-0012 Accepted, ADR-0007 status,
  contracts revision 4.5, Q-039/Q-047 updates; arch-lint `pending_contracts` emptied.
- server-engineer (authority, A6 or next): `grant(.., Recover)` refuses without the store's `Fence` ack for the
  previous lease; store `Fence{cell, L}` also refuses later writes at ≤ L; worker drops a hosted Cell when its map
  mirror shows the lease ended (and a mirror gap > 4 s counts as no heartbeat answer); cm re-grants a live-holder
  fence ≥6 s after its commit. Each with a fail-first test.
- server-engineer (plugins): ADR-0013 "Remaining for implementers" 1-5 (seal frames, filter, self-test, grouping,
  `PluginGrants`, no `resources/` for the `plugins` child).
- server-engineer (services/receipts): move `UnknownGateway` out of `ReceiptError::is_forgery` (contracts P6 failure
  classes, rev 4.5) with a test (an honest receipt under a key the verifier's set lacks raises no security event);
  `[connection] hook = "plugin:<id>"` refused at config resolve until the plugin hook is wired (M3); `first_join`
  stays log-only until it comes from durable state; auth snapshot rewrite bandwidth capped (Q-047).
- server-engineer (config): `[resources.limits.<r>]` instead of `[resources.<r>]`, `[resources]` refuses unknown keys
  (ADR-0004 revision 4.4); tooling/scripting: templates and docs.
- network-architect: run `handoff/wave8/CA-tla-watch-brief.md`; confirm the A4/A5 net.md rows (ratified); ADR-0012
  delta 11 for ADR-0002 §D5/§D9 and net.md; review ADR-0007 §D1, §D11-§D13, deltas 14-15 (its only acceptance
  blocker); `LaneMsg::TokenKeys` and the idem lane stay interim until their bus types (before multi-host).
- security-engineer: review of ADR-0011 rev 2 deltas (its only acceptance blocker); catalogue `plugin.seal_failed`,
  `plugin.unsealed`, `voice.limit_changed` (audit); threat-model F-4 skew 5 s → 2 s (ADR-0012 δ9); review the
  ADR-0013 code when it lands.

## Added from S2-security (wave 8)

- chief-architect: accept ADR-0011 applying C1–C5 (client-side frame filter before libopus; no auto spurt roll-over in
  latch mode; telemetry export rules a–f; no real frame bytes in shadow-decoder reports; rate-limit set-spurt-limit);
  Q-033 note; W8secu-1 as an ADR-0013 revision.
- human (DPA owner): legal classification of the opt-in aggregate voice telemetry (S2: personal data unless exported
  under rules a–f).
- network-architect: auth-signed session binding in the receipt envelope so `https:` verifiers can check the bound
  gateway (RES-4).
- server-engineer: W8secu-3 (vn-ca CSRs accept small-order Ed25519 keys, service.rs:143), W8secu-4 (plugin-host
  load-refusal type chosen by a substring of plugin-controlled text, host.rs:452), W8secu-5 (5 of 6 edge net.* events
  logged with rule "unspecified", edge/mod.rs:252); derive `receives_keyset` from the bus rule; design the store copy
  of audit families.
- tooling-engineer: W8secu-2 (seclog emit queue drops audit/high records without naming their types, writer.rs:325).
- Routed to S3 now: W8secu-1, plugin.unsealed action none, seal_failed per plugin. ADR-0013 T4 code review after S3.

## Added from C2-budgets (wave 8)

- DONE: script_budgets fixed (test sizing; 0/671 vs 21/671), backstop excludes run-queue wait (schedstat, Linux).
- server-engineer + security-engineer: Landlock closes /proc in all children, so script children keep the wave-7
  backstop; pre-open each executor thread's `/proc/thread-self/schedstat` before `restrict_self` (export from
  runtime-luau lib.rs) and keep `pread64` in the script-child seccomp allow-list.
- scripting-engineer (real bug): repeating timer wakes of a throttled resource pile up uncapped in `Executor.deferred`
  and are re-deferred every tick (43,776 re-deferrals for 229 entries in 120 frames) — cap/coalesce.
- runtime-architect: a future production overrun hook must check thread CPU before acting (wall time since arm).
- chief-architect: Windows per-thread CPU clock (new open question above); ADR-0004 §h note on the backstop.
- orchestrator: re-run `run-all.sh --quick` once wave-8 edits build.

## Added from A6-authority (wave 8)

- chief-architect: confirm in contracts A3 that a Resolve already applied, restated by its winner's continuity, is a
  restatement (no event, never applied twice); and that the walk certifies no holder whose proof died with a fenced
  lease (waits for the sweep's Resolve), incl. in corroboration.
- network-architect: confirm AuthorityAnswer schema 3 (interim v2 retired), AuthorityFetch v2 `claim` (cap 256), seeding
  refuting evidence from the cm equivocation index as H6-5's "once seen".
- security-engineer: fz07 → `decision_binds`; fz27 stop generating `InboundLink::Decision`; review the on_resolve
  event-semantics change and the walk blaming the answering node.
- qa-engineer: m1_rebalance_after_recovery now runs in the gate's nextest step (~17 s per transport).
