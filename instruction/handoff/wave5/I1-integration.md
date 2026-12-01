# I1-integration — final report (server-engineer, T3, wave 5)

Status: FINAL (2026-12-01; m1_process has 3 unattributed D9.owner_only failures, see Commands run). Built and tested in vn-build with `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/H1b-sessions-front`
(debug). Results of the long suites are in "Commands run" (filled in at the end of the session).

## Result

The primitives wave 4b built at crate level now run in the live `vn-server`, in both layouts:

- **P6:** the gateway mints a receipt for every accepted `@vn attest` script event (over the attest cap: delivered
  without one, RA ruling d), the sim forwards it, `auth` signs the receipt key set under the world's attestation root
  and broadcasts it, and the new **services node** verifies receipts before invoking. `m2_primitives` P6 passes end to
  end in one process and in the child layout: valid once, then replayed / substituted-argument / cross-audience /
  IDL-invalid / expired are refused with their rule in the world's security log.
- **P4:** the cell manager hosts the fenced-lease authority (A1's `CmFence`), sim executors get `vn:leases` and the
  recovered-copy re-check, and the services node admits fenced calls at the authority. `m2_primitives` P4 passes end
  to end in both layouts (forged epoch, missing fence, released lease and the stale holder are refused; exactly one
  of old/new epoch is admitted).
- **Services:** service sides run in a services node (one-process thread, or a sandboxed `services` script child)
  with `ScriptServices` (keyed/singleton placement, partitions granted by the cm, `schema.json` declarations, IDL
  argument validation, `dependents`/`granted` ACLs, `$key`/`$player` binds, P3 attempt/full-table rules).
- **Also:** every process writes the security-event log; the `ca` keeps one issuance chain across restarts; a HELD
  worker never runs a tick twice and the edge learns the horizon.

Still BLOCKED end to end (each test says what is missing): P4 split holder across two Spaces and the stale-copy
verdict (M2 has one Space), P6 foreign gateway (edge restart with a rebinding client), P9 (KV not hosted).
Not done: plugin-host child, peer updates instead of the cm/store cascade, W3secu-5, J3/J4 in the child layout and
J3 deferral, HTTPS key-set endpoint, vn-kv/vn-egress fence hosting, durable ≥24 h idempotency keys.

## Items

| # | Item | State | Regression / proof |
|---|---|---|---|
| 1 | Services child + J3/J4 | DONE (both layouts) for services; J3/J4 DONE in one process only (accept/deny/waitlist via `crate::hooks`); child-layout J3/J4 and J3 deferral NOT DONE (NEEDS: auth ↔ services lane; runtime `pending-join.defer/update` still absent) | m2_primitives P4/P6 in both layouts |
| 2 | P6 minting / key sets | DONE except the HTTPS endpoint (NOT DONE: `KeySetAuthority::current_bytes()` is ready; front route + lane call missing) | vn-gateway `attest_script_events_carry_a_verifiable_receipt_and_over_the_cap_go_without_one`; vn-server `receipts::tests::{announced_keys_are_signed_under_the_root_and_verify_receipts_of_that_gateway_only, versions_survive_a_restart_and_bad_windows_are_refused}`; m2_primitives P6 (asserts no `bus.version_regression` for 0x2105) |
| 3 | P4 sim / kv / egress | sim + services DONE; vn-kv / vn-egress fence NOT DONE (neither is hosted by vn-server; `crate::fence::BusAuthorityClient` + `admit_fenced` are ready for them) | m2_primitives `p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_{one_process,the_child_layout}` |
| 4 | Security-event log | DONE | `seclog::tests::child_files_rotate_at_spawn_and_keep_one_verifiable_chain_across_restarts`, `seclog::tests::a_record_removed_outside_the_pruner_is_reported_as_a_broken_chain`; m2_primitives reads the per-child files |
| 5 | Plugin-host child | NOT DONE (time; H4's role API unchanged) | — |
| 6 | Peer updates instead of the cascade | NOT DONE (needs a `Peer` control message into the worker thread and a CmCmd, plus kill tests) | — |
| 7 | Worker I1 + edge horizon | DONE | `roles::worker::tests::a_held_clock_never_runs_the_same_tick_twice` (tests the `TickGate` the loop now uses), `edge::horizon_tests::the_edge_never_stamps_a_tick_at_or_beyond_the_learned_horizon` |
| 8 | W3code-9 Ca resume | DONE | vn-ca `ca_flow::a_restarted_ca_continues_one_issuance_chain_and_refuses_a_log_with_a_missing_predecessor` (fails without `Ca::resuming`: no such API), `ca_flow::a_torn_final_line_is_not_part_of_the_log`; vn-server `tests/common::issuance_records` now requires one chain from genesis |
| 9 | W3secu-5 staged edge view | NOT DONE (plan in H1b report unchanged) | — |
| RA-a | J3 deferral semantics | NOT DONE (runtime host functions absent) | — |
| RA-b | `schema.json` reader | DONE (`vn_services::script::declarations_from_schema`; `services.json` fallback) | vn-services `schema_declarations::schema_json_declares_methods_placement_acls_receipts_and_fences` |
| RA-c | P3 + argument validation | argument validation DONE; attempt-based refusal and full-table refusal DONE in vn-services (both hosts); durable ≥24 h idem keys in the store NOT DONE; the bus does not carry the attempt yet (NEEDS) | `schema_declarations::every_call_argument_is_validated_against_the_methods_idl_types`; vn-services `host::a_full_table_refuses_new_calls_and_unknown_retries_are_never_run` (replaces `a_retry_of_an_evicted_call_is_refused_never_run_twice`, whose eviction behaviour the ruling retired); m2_primitives `p6.invalid` |
| R1-1 | `$key` / `$player` binds | DONE | vn-runtime-core `receipt::tests::reserved_key_and_player_binds_parse_and_compare_with_the_call`; vn-services `schema_declarations::keyed_services_with_key_and_player_binds_are_declared` |
| R1-2 | `dependents` / `granted` ACLs | DONE | vn-services `schema_declarations::dependents_and_granted_callers_are_checked_against_dependencies_and_grants` |
| new | Repeated identical script log lines were dropped from the server log (both executors remembered only the last line) | FIXED (`scripts::LogCursor`) | `scripts::tests::repeated_identical_log_lines_are_all_forwarded_and_ring_drops_are_handled` (found by the P6 run: the second `vault put` line was missing) |

Findings fixed during the end-to-end runs (first P6 run failed on them): the periodic key-set broadcast re-sent one
version (`bus.version_regression` at every receiver: ReceiptKeySet is a monotonic bus type) → every broadcast
re-signs, and `KeySetAuthority::mark_sent` never sends a link one version twice; the services node's heartbeat had no
B8 phase, so the cm flagged `node.clock_drift` and would refuse new partitions → B8 sample as the worker binding
takes it, and the answer's tick and horizon steer the node's clock; IDL-invalid arguments were answered `other` →
`invalid-arguments`.

## Implemented (files)

- `server/vn-server/src/seclog.rs` (new): late-bound `SecLogLayer` with its own target filter; supervisor opens each
  child's `logs/security/security-<child>.jsonl` append-only, rotates at spawn, verifies the chain head, moves a
  broken chain aside, passes the fd first in `Start`; supervisor and one-process write `Sink::Dir`; pruner every 60 s
  (`prune_world`, 4 GiB cap `[INVENTED]`). Wiring in `cli.rs`, `child.rs`, `supervisor.rs`.
- `server/vn-ca/src/{log,service}.rs`: `Ca::{resuming, load_resuming}`, `log::{last_verified, complete_lines}`,
  `CaError::Chain`; the ca child uses one `secrets/ca/issuance.jsonl` verified from genesis (torn tail dropped).
- `server/vn-server/src/roles/worker.rs`: `TickGate` (I1); `edge/mod.rs`: horizon probe + clamp, receipt key.
- `server/vn-gateway/src/{gateway,batch,session}.rs`: minting after the attest cap, `ItemKind::Script.receipt`,
  stats `receipts_{minted,over_cap,unavailable}`, `set_receipt_minter`.
- `core/vn-bus/src/msg/{session,mod}.rs`: `ReceiptKeyAnnounce` 0x2106 (gateway → auth); `src/testing.rs`: its codec
  sample (coordinator-routed, one entry).
- `server/vn-server/src/receipts.rs` (new): `GatewaySigner`, `KeySetAuthority`, `attestation_root`; auth wiring in
  `roles/auth.rs`; sim envelope in `scripts/sim.rs`.
- `server/vn-server/src/roles/services.rs` (new), `scripts/calls.rs` (new), `roles/cm.rs` (`serve_partitions`,
  `install_fence`, `SERVICE_PARTITIONS`), `fence.rs` (new, from A1's reference), `scripts/sim.rs` (`SimBinding`,
  `SimLinks`, recovered-copy re-checks), `plan.rs` (`ChildKind::Services`), `supervisor.rs`, `child.rs`,
  `sandbox.rs`, `dev.rs`, `resources.rs` (`schema_json`, `services_json`), `hooks.rs` (docs), `scripts/mod.rs`
  (`LogCursor`).
- `server/vn-services/src/{script,call,host}.rs`: `declarations_from_schema`, `validate_call_args`, `ResourceAcl`,
  `ResourcePolicy`, `set_schema`, `set_resource_policy`, `ServiceError::{InvalidArguments, UnknownRetry}`,
  `ServiceCall.attempt`, full-table refusal; tests `tests/schema_declarations.rs` (new), `tests/host.rs`.
- `runtime/vn-runtime-core/src/receipt.rs` (coordinator-routed): `$key`/`$player`.
- `tests/vn-it/tests/m2_primitives.rs` (rewritten: 4 real tests + 4 BLOCKED), `tests/vn-it/fixtures/prim/` (new
  fixture resource), `tests/vn-it/tests/m2_demo.rs` (reload now counts the services executor: 3).

## Deviations

- `ServiceCall` v2 (activation `key`, and `attempt`) is not on the bus: `core/vn-bus/src/testing.rs` builds the
  struct literally (not my path, in flight by A1). Calls over the bus run under the empty key (a keyed service is one
  activation; `services.call` with a non-empty key answers `unavailable`), and every bus arrival is attempt 0 (the
  in-memory dedupe still answers retries while the node runs). Patch kept at
  `C:\Users\Nicu\AppData\Local\Temp\claude\e02aa1505ba52b89\80b27321-cc13-4aa3-aa6d-f95d002a9017\scratchpad\servicecall-v2-key.patch`.
- TD5 interim (`roles::services::ScriptAssignment`): every script node hosts every world resource (each loads all of
  them) and a linked cell worker may assert any entity actor; the cm child marks every enrolled script child. The
  lease authority still checks the holder entity and Space at admission.
- Keyed-service partitions: the cm runner grants all `0..16` partitions to the newest live services node and sends
  `PartitionLeaseGrant` itself (the cm library grants on request but never sends it). P = 16 as both layouts have
  always opened the cell manager.
- Routing to the services node is by bus role (cluster of one), not the partition map.
- Canonical key bytes for `$key` = the script-wire encoding of the key value `[INVENTED]`.
- `log.chain_broken` is not in the security catalogue: a broken child chain is a plain error (NEEDS).
- The one-process layout writes its security log as child `dev`; the supervisor as `supervisor`.
- A1 edited files in my paths for the authority amendments (`server/vn-server/src/edge/stream.rs`,
  `tests/vn-it/tests/m1_rtj_chaos_sim.rs`); I did not touch or format them.

## Assumptions / Unknowns

No game facts. `[INVENTED]` and marked in code: receipt key rotation 24 h + 1 h overlap, announce every 10 s,
broadcast ≥ every 30 s, `attest_floor` = wall ms × 2^20, security-log world cap 4 GiB / rotation 64 MiB / prune 60 s,
services heartbeat 1 s, 8 waiters per call, 100,000 pending calls, error codes 1–15 of `ServiceResult::Err`, partition
scan 1 s / 256 grants per scan, recovered-copy re-check retry 1 s, key-set version file `receipt-keyset.version`,
attestation root `secrets/auth/attestation-root.key` and `run/attestation-root.pub`. Nothing added to
04-open-questions.md (not my path).

## NEEDS

NEEDS: chief-architect (route to the vn-bus owner / network-architect) — `ServiceCall` v2 with `key: Option<BoundedBytes<256>>` and `attempt: u32` (my `key` patch is in the scratchpad; `testing.rs` needs `key: None`), and ratification of `ReceiptKeyAnnounce` 0x2106 (gateway → auth, the gateway is the authenticated sender).
NEEDS: chief-architect — an auth ↔ services lane (or bus types) for the J3/J4 hook calls in the child layout, and a vn-front route + lane call for the signed receipt key set over HTTPS (`KeySetAuthority::current_bytes()` exists).
NEEDS: runtime-architect (with scripting-engineer) — `pending-join.defer/update` host functions and the live handle in the generated dispatcher (J3 deferral, ADR-0004 rev 4.2 §d.4.1); still absent in vn-runtime-core / vn-runtime-luau.
NEEDS: security-engineer — a catalogue type `log.chain_broken`; review the TD5 interim of `ScriptAssignment` and the receipt-key announce path; review `vn_runtime_core::receipt` `$key`/`$player` (key bytes = script-wire encoding).
NEEDS: store owner (H1a) — a durable idempotency-key table for service calls (≥24 h, ADR-0008 §D7 records) so P3 "never twice" holds across a services-node restart for owner idem keys.
NEEDS: tooling-engineer — `tests/ci/exit-suites.sh` m2 runs `m2_primitives -- --ignored`, which now holds 4 passing tests (need `vn`, `vn-server`, `vn-mock-client` built) and 4 BLOCKED ones; run the passing ones by name and list the BLOCKED ones separately.
NEEDS: server-engineer next pass — plugin-host child (H4 role API), peer updates instead of the cm/store cascade, W3secu-5, vn-kv / vn-egress hosting with `admit_fenced`.

## For README (user-facing)

- Resource service sides (`[sides.service.<name>]`) now run in the world (one process: a services thread; child
  layout: a sandboxed `services` child). Sim scripts call them with `vn.services.call(target, method, args, opts)`;
  service methods are declared in the resource's WIT (`vn build` writes `schema.json`), arguments are validated
  against it, `callers=` is enforced (including `dependents` and `granted`).
- `@vn attest` client events carry a gateway receipt (`ctx.receipt`); `receipt=` service methods verify it (single
  use, audience, expiry, bound arguments). The world's attestation root public key is in `run/attestation-root.pub`.
- `vn.leases` works in sim scripts (fenced leases held by the cell manager); `fenced` service methods admit only the
  live epoch.
- Every process writes security events to `<world>/logs/security/security-<child>.jsonl` (hash-chained audit
  families, world-wide byte cap).

## Commands run (real results)

All in vn-build, `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/H1b-sessions-front`, debug builds.

- `cargo test -p vn-ca`: all pass (lib 32, bus_link 3, ca_flow 13, hostile_inputs 3).
- `cargo test -p vn-services`: all pass (lib 10, host 9, p4_fenced_leases 12, p4_recovered_copy 3, schema_declarations 4,
  script_services 13).
- `cargo test -p vn-bus -p vn-gateway -p vn-ca -p vn-services -p vn-runtime-core`: 0 failed.
- `cargo test -p vn-server --lib`: 98 passed (before `LogCursor`); `scripts::tests` 4 passed after it.
- `cargo clippy -p vn-server -p vn-services -p vn-gateway -p vn-ca -p vn-it -p vn-runtime-core -p vn-bus --all-targets
  -- -D warnings`: clean. rustfmt (`--edition 2024`) on every file I changed: clean (module roots formatted via stdin
  so A1's in-flight submodules were not touched).
- `cargo test -p vn-it --test m2_primitives -- --ignored --test-threads 1 <name>`: the 4 real tests pass
  (P4: 12.7 s one process, 13.9 s child layout; P6: 44.9 s one process, 45.4 s child layout).
- `cargo test -p vn-it --test m2_examples -- --ignored --test-threads 1`: 2 passed (35.2 s).
- `cargo test -p vn-it --test m2_demo -- --ignored --test-threads 1`: one process passes (after updating the reload
  executor count to 3: the services executor acknowledges reloads too). Child layout: **flaky**, 3 of 6 runs passed.
  The failures differ: twice a `val.ownership_revoked` `D9.owner_only` against a bot session at the gateway
  (W3code-4 family), once the TypeScript client missed "[server] Respawning in 3 s." The gateway ownership path is
  not touched by my changes (minting only acts on `@vn attest` events); A1 was editing the gateway's authority view
  and `edge/stream.rs` during these runs. Not attributed; see NEEDS (qa-engineer).
- `cargo test -p vn-it --test m1_process -- --ignored --skip known_failure --skip binary_dev_200 --test-threads 2`:
  **16 passed, 4 failed** (625.8 s). Failures:
  - `binary_supervisor_kill_leaves_no_orphans`: expected 8 children, found 9 — the new `services` child (mine).
    Expectation updated in `m1_process.rs` and `server/vn-server/tests/children.rs`
    (`killing_the_supervisor_kills_every_child`); re-run of the vn-it test: **ok** (the services child dies with the
    supervisor too).
  - `binary_ladder_regrant_reaches_the_client_and_repeat_offenders_are_kicked_in_{child,dev}_layout`: 2
    `val.ownership_revoked` `D9.owner_only` per layout (W3code-5 assertion), and
    `binary_two_worker_kills_restore_every_entity_and_checkpoints_stay_accepted`: one `D9.owner_only` after the
    kill. Same family as the m2_demo child-layout flake. NOT attributed. My changes on that path are inactive in these
    worlds (no resources: no sim executor, no receipts) except the edge's horizon probe and tick clamp; an experiment
    without the probe could not be built because vn-bus stopped compiling (A1's in-flight `Rule.addressed` change),
    so the test re-ran the old binary (still 2 events) and proves nothing. Candidate cause to check first: A1's
    W3code-8 change in vn-cell-worker ("a draining Cell publishes nothing"), which the gateway's per-Cell liveness
    (H1b's W3code-4 fix) depends on.
- Not run: `cargo test -p vn-server` integration tests (children.rs, front_join, dev_cluster, sandbox_selftest) —
  the shared tree stopped compiling (vn-bus, A1 in flight) before I could; release builds; fuzz; Windows.
- Disk: `/mnt/c` 20 GB free at the last check (no `cargo clean` needed).

NEEDS: qa-engineer (with A1-authority) — attribute the `val.ownership_revoked` `D9.owner_only` events at the gateway after handoffs (m1_process ladder ×2 layouts, two worker kills; m2_demo child layout 2 of 6 runs) once the shared tree compiles again; start with A1's "a draining Cell publishes nothing" (vn-cell-worker) against the gateway's per-Cell liveness, then rule out the edge's horizon probe (`server/vn-server/src/edge/mod.rs` `probe_horizon`, one line to disable).

## Next pass (2026-12-01, after the coordinator's second brief)

### Result
Two of the seven next-pass items are done and verified at crate level, and the exit suite now gates the passing
end-to-end primitives. The other five are NOT DONE (context budget of this session ran out before them); nothing in
them was started, so there is no half-finished code to clean up.

| # | Item | State | Proof |
|---|---|---|---|
| 5 | `ServiceCall` v2 with `key` and `attempt` | DONE. vn-bus v2 (v1 bodies decode as `key: None`, `attempt: 0`); the sim's `services.call` sends `target.key` and counts an attempt only after an unknown outcome (no answer in time; an explicit "not run" answer is retried at the same attempt); the services node runs keyed calls under their key and refuses an unknown retry (P3). | vn-bus `msg::service::tests::a_version_1_service_call_decodes_as_a_first_attempt_without_a_key`; `proptest_codec` (sample now carries `key` and `attempt: 1`); `cargo test -p vn-bus`: all pass; vn-services P3 test from the first pass |
| 4b | HTTPS route for the signed receipt key set | DONE (crate level + wiring): vn-front `GET /v1/receipt-keys` → `AuthUpstream::receipt_keys` (default: not served) → one process: `auth`'s `KeySetAuthority::current_bytes()`; child layout: `FrontCall::ReceiptKeys` over the auth lane → `FrontAnswer::ReceiptKeys`. Body `{"format":"vn-receipt-keyset/1","signed":<base64>}` `[INVENTED]`. Not exercised end to end over HTTPS. | vn-front `server::tests::routes_are_exact` (route, no body, render); `cargo test -p vn-front`: 28 passed |
| — | exit suite | `tests/ci/exit-suites.sh` m2: builds the four binaries and runs the 4 passing `m2_primitives` tests by name (gating); the 4 BLOCKED ones are listed, not gating. `shellcheck`: clean. | — |
| 1 | Plugin-host child + vn-it test with `sdk/templates/plugin-rust` | NOT DONE | — |
| 2 | vn-kv / vn-egress hosted with `admit_fenced` (P9) | NOT DONE (P9 stays BLOCKED) | — |
| 3 | Peer updates instead of the cm/store cascade | NOT DONE | — |
| 4a | auth ↔ services lane for J3/J4 in the child layout | NOT DONE (one-process J3/J4 works since the first pass) | — |
| 6 | Durable ≥24 h idempotency-key table in vn-store | NOT DONE | — |
| 7 | W3secu-5 | NOT DONE | — |

### Changed (this pass)
- `core/vn-bus/src/msg/service.rs` (v2, `SERVICE_KEY_MAX`, v1 decoder, test); `core/vn-bus/src/testing.rs` (the
  sample's `key`/`attempt`, as authorised); `core/vn-bus/tests/{authz,rpc}.rs`: `key: None, attempt: 0` in their
  `ServiceCall` literals — **deviation**: not in my paths, the minimal additive edit that keeps vn-bus's tests
  compiling after the v2 field change (A1 / vn-bus owner please review).
- `server/vn-server/src/roles/services.rs`, `scripts/calls.rs` (key, attempt), `front.rs`, `lane.rs`,
  `roles/auth.rs`, `dev.rs` (receipt-key route).
- `server/vn-front/src/{server,api,upstream}.rs`.
- `tests/ci/exit-suites.sh` (m2 primitives line), `tests/vn-it/tests/m1_process.rs` and
  `server/vn-server/tests/children.rs` (9 children: the services child; from the end of the first pass).

### Verified (this pass)
- `cargo test -p vn-bus`: all pass. `cargo test -p vn-front`: 13 + 7 + 8 passed. `cargo test -p vn-server --lib`:
  99 passed. `cargo clippy -p vn-server -p vn-front -p vn-bus -p vn-services --all-targets -- -D warnings`: clean.
- `cargo test -p vn-it --test m1_process -- --ignored binary_supervisor_kill_leaves_no_orphans`: ok (9 children, all
  gone after the supervisor's SIGKILL).
- `cargo test -p vn-it --test m2_primitives -- --ignored --test-threads 1 p6_replayed p4_fenced` with `ServiceCall` v2:
  **4 passed** (124.4 s; P4 and P6, one process and child layout).
- rustfmt (`--edition 2024`) on every file of this pass: clean (one file reformatted); `cargo check -p vn-server
  -p vn-front -p vn-bus --all-targets`: no errors.
- Not run this pass: the full m1_process / m2_demo suites again (A1 is attributing `D9.owner_only`), vn-server's
  integration tests, release builds.

### NEEDS (this pass)
NEEDS: vn-bus owner (A1) — review the two-line additions `key: None, attempt: 0` in `core/vn-bus/tests/{authz,rpc}.rs` (outside my paths; needed to keep vn-bus's tests compiling after `ServiceCall` v2).
NEEDS: server-engineer next session — items 1 (plugin-host child + `sdk/templates/plugin-rust` vn-it test), 2 (vn-kv / vn-egress hosted with `admit_fenced`; un-BLOCKs P9), 3 (peer updates instead of the cm/store cascade, with m1_process asserting workers are not restarted), 4a (auth ↔ services lane for J3/J4 in the child layout), 6 (durable ≥24 h idempotency keys as a new vn-store module), 7 (W3secu-5).
NEEDS: tooling-engineer — none for m2_primitives: `tests/ci/exit-suites.sh` now builds `vn-cli vn-server vn-mock-client vn-adapter-mock` and runs the four passing tests by name (`p6_replayed_expired_substituted_and_cross_audience_receipts_are_refused_in_{one_process,the_child_layout}`, `p4_fenced_calls_are_admitted_only_for_the_live_epoch_in_{one_process,the_child_layout}`); mirror that in CI if CI does not call exit-suites.sh.
