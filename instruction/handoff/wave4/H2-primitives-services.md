# H2-primitives-services — final report (wave 4b, scripting-engineer, T3)

## Result

The M2 primitives and service scripts from the wave-4 WIP are finished and verified on Linux (vn-build). That covers:
the P4 fenced-lease authority and its host traits; P6 receipts (gateway minting, the signed key set, the reference
verifier, receipt-bind); service-scope scripts in service executors (keyed and singleton); and the vn-seclog
security-event writer.

The WIP compiled and its tests passed on the first Linux run. But clippy failed (4 errors), rustfmt had diffs in
21 files, and a T3 review found 5 real defects. All 5 are fixed below, each with a regression test that fails
without its fix. End-to-end conformance through vn-server is still BLOCKED, as expected: vn-server wires none of
these primitives yet. `tests/vn-it/tests/m2_primitives.rs` says so and lists exactly what is missing.

A WIP checkpoint commit (7d57d97, made while I was paused at the usage limit) already contains my work up to then.
Everything after it is in the working tree, uncommitted.

## Findings (all mine, found in this wave's review of the WIP)

| Id | Severity | Problem | Status | Regression test |
|---|---|---|---|---|
| H2-1 | major | A service turn answered `DeadlineExceeded` kept running in the VM. Its handler resumed after the deadline and its effects committed, against contracts §5.2 ("then no turn commits"). Another turn of the same key could already be running, which breaks one activation per key. | fixed: `ReplyTo::is_abandoned` / `HostCompleter::is_abandoned` (runtime-core). The Luau VM drops tasks, promise settlements and microtasks of an abandoned dispatch (`Task::turn`, `Settle::turn`, `Microtask`). | `vn-services script_services::a_turn_cancelled_at_its_deadline_never_continues`; `vn-runtime-luau ts_runtime::an_abandoned_typescript_service_turn_never_continues_past_an_await` |
| H2-2 | major | TypeScript `async` serve handlers (allowed by the typings: `... \| Promise<VnResult<...>>`) were answered with the returned promise table, so every TS service method that awaited anything failed. | fixed: the VM adopts a returned thenable (`then(p, ok, err)`; a rejection answers nothing). New TS service fixture `tests/ts/src/service/orders.ts`, compiled by vn-tsc into `tests/ts/out-service/`. build.mjs now compiles one program per side, each with its own lualib bundle. | `ts_runtime::compiled_typescript_async_service_handlers_answer_when_their_promise_settles` |
| H2-3 | major (P4 safety) | The recovered-copy re-check failed open. While the authority did not serve a lease's partition (failover), `holder_check` answered `NoLease` and `arrive_recovered` ran `entity.arrived{recovered}` on a stale copy. | fixed: `HolderCheck::Unavailable` (`LeaseAuthority::serves_all_partitions`), `RecheckVerdict::Unavailable`, `RecoveredArrival::Unavailable` (no handler runs; the embedder keeps the copy recovering and re-checks). `fence_host::recovered_copy_may_run` (fail-open doc) is replaced by `recheck_verdict`. | `p4_recovered_copy::p4_a_recovered_copy_runs_nothing_while_the_authority_cannot_see_every_lease` (without the fix: `Delivered`) |
| H2-4 | minor | `sup.control_malformed` (vn-server supervisor.rs:1197) was missing from the seclog catalogue, so the writer refused that event. | fixed: catalogue extension. | `vn-seclog tests/bridge.rs::every_type_the_workspace_emits_is_catalogued` (lists all 44 types the workspace emits today) |
| H2-5 | major (P3) | Both service hosts (script services and the native `ServiceHost`) evicted dedupe entries without a watermark. Under load (more than `capacity` completions within one 20 s deadline), a retry of an evicted call ran a second time. | fixed: shared `call::Dedupe` with an eviction watermark (ADR-0008 §D7) and `ServiceError::BehindDedupeWatermark` (not retryable). | `vn-services tests/host.rs::a_retry_of_an_evicted_call_is_refused_never_run_twice` (without the fix: `Queued`) |
| H2-6 | minor (P6 liveness) | A gateway process restarting under the same NodeId and key restarts `attest_seq` at 1. Verifiers then refuse honest receipts of resumed sessions as replays for up to 30 s. | hardened: `Minter::resuming(world, gateway, seed, last_seq)`; `Minter::new` documents when to use which. | `p6_receipts::a_restarted_gateway_process_resumes_its_attest_seq` (shows that `new` gets `Replayed`) |
| H2-7 | test honesty | The split-holder chaos test's docstring claimed "late journal writes" that the loop never performed. | fixed: the docstring lists what the chaos actually covers and names the tests that cover journal timing. The loop now also adds a hostile takeover acquire and a forged next epoch from the half left behind. | `p4_split_holder_exactly_one_fenced_operation_succeeds_under_chaos` (300 seeds) |

Wave-3 finding in my paths: W3secu-7, the codec part (wire.rs counts nested containers). The WIP fix and its test
`wire::tests::thirty_three_nested_containers_are_refused_even_with_an_empty_innermost_one` pass. run-smoke.sh
replaying the reproducers belongs to the fuzz owner.

Each "fails without the fix" claim was checked: I backed up the file, disabled the check, ran the test (it failed
as stated), and restored the file. The one exception is H2-4: its catalogue entry was simply absent before the fix.

## Implemented (state of each deliverable)

- **P4 fenced leases** (`server/vn-services/src/fence.rs`, `fence_host.rs`): a sans-I/O authority on the
  keyed-service partition machinery (`vn.leases/authority`).
  - Epochs are `partition_lease_epoch × 2^21 + n`, so they never repeat across failovers.
  - There is one linearization point per key: grants, releases and moves are journaled first; admissions are reads
    of committed state.
  - The holder is a scene or an entity with its attachment group. There is one active Space, and it moves only
    with the whole component.
  - Cooldown follows expiry and release. Dedupe tables have per-resource watermarks.
  - `holder_check` covers recovered copies and fails closed.
  - Host traits for the server: `AuthorityClient`, `ActorBinding`, `JournalSink`, `AuthorityClock`. Adapters:
    `LeasesHost` (`vn:leases`), `AuthorityRecheck`, `admit_fenced` (for `vn_kv::FenceAdmission` and
    `vn_egress::FenceAdmission`; `KvPrincipal::acting` and `Caller::acting` carry the actor's Space).
  - `LocalAuthority` and `MemJournal` serve the one-process layout and tests.
- **P6 receipts** (`runtime/vn-receipt`):
  - The envelope (receipt plus attested record, ≤1024 B) and the gateway `Minter` (per-gateway `attest_seq`).
  - The `KeySet` signed under the attestation root (bus `ReceiptKeySet` 0x2105, no rollback).
  - The reference `Verifier`: world, signer key window, bound gateway, audience, event, player, `exp` with skew,
    lifetime ≤30 s, digest, issued-before-start, single use per (gateway, session, attest_seq) with an eviction
    watermark that survives wall-clock steps, retry under the spending CallId, and a full replay cache that fails
    closed.
  - `receipt-bind` lives in `vn_runtime_core::receipt`.
- **Service-scope scripts** (`server/vn-services/src/script.rs`):
  - `ScriptServices` runs resource service sides in a service `Executor`, with keyed or singleton placement,
    partition leases (B7/B11), one turn per key, dedupe with a watermark, the 20 s deadline with real cancellation,
    and losing a partition cancelling its turns.
  - Before invoking, it runs the P6 receipt gate (verifier per service, `SessionDirectory` for T12, binds) and the
    P4 admission for `fenced` methods.
  - Declarations come from `services.json` ([INVENTED]) until `vn build` emits them.
- **vn-seclog** (`core/vn-seclog`):
  - The `vn:security/event` v1 schema, a catalogue that refuses unknown types, rule required for val/net/sbx, and
    severity overrides that cannot lower `high`+.
  - A non-blocking writer: aggregation per (type, subject) per 10 s on the monotonic clock, pre-auth sampling,
    ≤200/s and ≤1 GiB/day per child, `log.dropped` outside quotas.
  - Per-child files with size rotation or an inherited descriptor, and an audit hash chain across rotations and
    restarts with a prune anchor.
  - The world-wide byte cap (`prune_world`) and the `SecLogLayer` tracing bridge for every existing emitter
    spelling.
  - Mandatory and separate from telemetry: there is no off switch and no network sink.
- **Conformance at crate level**:
  - P4 split holder (300 seeds of chaos) and stale copy: `p4_fenced_leases`, `p4_recovered_copy`.
  - P6 replayed, expired, substituted-argument, cross-audience, foreign-gateway, missing, wrong-event and
    foreign-player receipts, plus key-set rotation and rollback: `p6_receipts`, `script_services`.
  - P9 hostile resource: `vn-kv fairness`.
  - economy-safely (receipt-only purchase, a route paid once per epoch only to the holder in the active Space,
    through the real egress broker): `vn-egress economy_safely`.
- **Remaining**: all vn-server wiring (see NEEDS). Also: durable ≥24 h service dedupe (in memory, 10 min today);
  IDL validation of service arguments; the TS reference verifier for Node owner backends (sdk/, not in my paths
  this wave); plugin services (P8) through vn-plugin-host (H4).
- **Known limitation**: `LeaseAuthority::live_leases_of` (the quota check) scans all keys on every acquire, O(keys).
  It is fine at M2 scale and needs per-resource counters before the 50k load gates.

## Changed

Since the WIP commit 7d57d97 (absolute paths):
- F:\vinetwork\runtime\vn-runtime-core\src\executor.rs, host.rs, embed.rs (calls.rs, wire.rs, receipt.rs are in 7d57d97)
- F:\vinetwork\runtime\vn-runtime-luau\src\vm.rs, binding.rs; tests\ts_runtime.rs; tests\ts\build.mjs, tests\ts\src\service\orders.ts, tests\ts\out-service\ (in 7d57d97 unless edited after)
- F:\vinetwork\runtime\vn-receipt\src\mint.rs, tests\p6_receipts.rs
- F:\vinetwork\runtime\README.md
- F:\vinetwork\server\vn-services\src\call.rs, fence.rs, fence_host.rs, host.rs, script.rs; tests\host.rs, p4_fenced_leases.rs, p4_recovered_copy.rs, script_services.rs
- F:\vinetwork\server\vn-egress\tests\economy_safely.rs (clippy)
- F:\vinetwork\core\vn-seclog\src\bridge.rs, chain.rs, catalogue.rs; tests\bridge.rs
- F:\vinetwork\tests\vn-it\tests\m2_primitives.rs, F:\vinetwork\tests\ci\exit-suites.sh (m2 lines)
- F:\vinetwork\instruction\handoff\wave4\H2-primitives-services.md (this report)

Root Cargo.toml was not edited by me this wave; vn-seclog and vn-receipt were already members.

## Verified (vn-build, Ubuntu 24.04, rustc 1.100.1, own target dir)

- `cargo test -p vn-seclog -p vn-receipt -p vn-services -p vn-kv -p vn-egress -p vn-runtime-core -p vn-runtime-luau`:
  **344 passed, 0 failed, 1 ignored**.
  - vn-egress 43, vn-kv 44 (+1 ignored redb timing test), vn-receipt 20, vn-runtime-core 76, vn-runtime-luau 86,
    vn-seclog 28, vn-services 47.
- P9 hostile resource, `cargo test -p vn-kv --test fairness -- --include-ignored --nocapture`: 3 passed.
  - mem engine, 20 hostile resources: polite KV ack p99 18.41 ms, checkpoint ack p99 22.22 ms.
  - redb with fsync: polite KV ack p99 87.28 ms, checkpoint ack p99 238.44 ms.
  - Batch model: polite wait p99 0 batches, checkpoint wait max 0.
- `cargo clippy --keep-going -p <the 7 crates> --all-targets -- -D warnings`: clean.
- `cargo fmt -p <the 7 crates> -- --check`: clean. `rustfmt --check tests/vn-it/tests/m2_primitives.rs`: clean.
- `shellcheck tests/ci/exit-suites.sh`: clean.
- vn-tsc: `node tools/vn-tsc/scripts/build.mjs` plus `node tools/vn-tsc/scripts/test.mjs` (own VN_TSC_HOME):
  all passed, 39 cases (node and luau).
- `node runtime/vn-runtime-luau/tests/ts/build.mjs --check`: up to date (sim and service fixtures).
- Downstream compile and m2_primitives: see the addendum below.
- Not run: release builds, fuzzing (no fuzz target touches my changes this wave), Windows, a workspace-wide test,
  any vn-server-level primitive test (blocked).

## Assumptions / Unknowns

- No game facts are used. These are [INVENTED] and documented in code:
  - Receipts: the audience `service:<resource>/<service>`, the envelope layout, SHA-256 payload digest, 2 s skew,
    the 1,000,000-entry replay cache, the `Minter::resuming` time-derived floor suggestion.
  - Leases: 2^21 grants per partition incarnation, 1,024 leases per resource, 64 queued mutations per key, the
    20,000-entry per-resource lease dedupe, the journal record layout.
  - Service scripts: the `services.json` layout, the 10 min / 100,000-entry service dedupe.
  - Security log: severities and quotas.
- Nothing was added to `04-open-questions.md`: nothing here depends on the game, and that file is not in my
  owned paths.

## Deviations

- Resource services use the receipt audience `service:<resource>/<service>` [INVENTED]. Contracts P6 defines only
  `plugin:` and `https://` attest audiences, and says "audience = the target service" for client->service events
  without giving a spelling.
- `holder_check` answers `Unavailable` unless one authority process serves all of its partitions. This matches
  §5.4 ("the single authority"). A sharded authority would need a fan-out client (documented on `AuthorityRecheck`).

## NEEDS

NEEDS: chief-architect (route to the vn-gateway owner, H1b/integrator) — mint P6 receipts. Create
`vn_receipt::Minter::resuming(world, own NodeId, receipt seed from the secrets dir, high-water)` once per gateway
process, with a fresh key per daily rotation. For each validated `client->*` event whose
`vn_runtime_core::schema::EventSchema::attest == Some(audience)`, and only after the §5.11 attest cap, call
`minter.mint(&MintRequest { session, player, event_type: <schema id>, audience,
record: &vn_runtime_core::wire::encode_value(&payload, 768)?, tick, now_wall_ms: <fresh wall read>,
lifetime_ms: 30_000 })`. The record must be exactly those canonical script-wire bytes: verifiers hash them and
`receipt-bind` decodes them. Carry the envelope with the routed event so vn-server's sim sets `EntryContext.receipt`
(scripts/sim.rs passes `None` today). Publish the public key and validity window to auth.

NEEDS: chief-architect (route to the vn-auth owner) — sign the receipt key set:
`vn_receipt::KeySet { version (strictly increasing), keys: [GatewayKey { gateway, key, not_before_ms, not_after_ms }] }`
via `KeySet::sign_message(&attestation_root_signing_key)`. Broadcast bus `ReceiptKeySet` 0x2105 on every rotation
and at least every 60 s. Serve `KeySet::sign` bytes over HTTPS for owner backends. This replaces auth keys.rs
"TODO(M2): P6 receipt key-set signing".

NEEDS: chief-architect (route to the vn-cell-manager owner) — host the P4 authority. Grant all `vn.leases/authority`
partitions (P from config, default 1024) to the cm process and run `vn_services::fence::LeaseAuthority` there.
Implement `fence_host::JournalSink` over the ConsensusLog as a conditional append on (partition, partition lease
epoch), with `records(p)` for re-grants. Feed `placer_moved(entities, to, now)` from whole-component placer moves.
Call `tick` about once per second. `Now.world_ms` comes from the tick-derived world clock, never the wall clock.

NEEDS: chief-architect (route to the vn-bus owner) — remote lease access. The bus has `FenceCheck` 0x200A
(admission) but nothing for `leases.acquire/renew/release/view` or the recovered-copy holder check. Also,
`FenceCheck.space` is a `SpaceId` with no kind, and `FenceCheckResult` cannot say WrongSpace, NotMember or
Unavailable. Proposed: `LeaseMutate{Mutation}` → `LeaseAnswer`, `LeaseView`, `LeaseHolderCheck{entity, space}` →
`HolderCheck`, from sim, services, store, egress and plugin-host to the cm. Confirm that `SCRIPT_HOSTS` includes
store and egress, the receiving hosts of KV and HTTP fences.

NEEDS: chief-architect (route to server-engineer, the vn-server integrator) — wire the primitives:
- **Sim executors**: a `fence_host::LeasesHost` for `vn:leases`, with an `ActorBinding` from the cell worker (the
  TD5 actor entity and Space, attachment groups, scene members present in the caller's Space). Call
  `set_lease_recheck(AuthorityRecheck)` and `arrive_recovered` for every checkpoint-restored entity: despawn on
  `Stale`; keep RECOVERING and retry on `Unavailable`.
- **vn-kv and vn-egress**: give them a `FenceAdmission` over `fence_host::admit_fenced`, using
  `KvPrincipal::acting` and `Caller::acting`.
- **Services child**: run `vn_services::script::ScriptServices` beside a `Side::Service` executor with
  `LuauFactory`. It needs partition leases from the cm, `install_keyset`, `set_sessions` (a `SessionDirectory` fed
  by `SessionRecord`, T12), `set_authority`, and `services.json` from the bundle.
- **Security log**: install `vn_seclog::SecLogLayer` in every child (`SecLog::open(SecLogConfig::new(world, child,
  role), Sink::File(inherited fd) | Sink::Dir, SystemClock)`). Run `prune_world` from the supervisor, and copy the
  audit families to the store's audit log.
- Then QA turns m2_primitives into binary-level tests.

NEEDS: runtime-architect (with the vn-idl owner) — ratify the resource-service receipt audience
`service:<resource>/<service>` in ADR-0006 and contracts P6, and accept it in `tools/vn-idl/src/lint.rs`
`valid_audience`, which today accepts only `plugin:` and `https://`. Also have `vn build` emit each service's
method declarations (callers, mutating, fenced, `receipt=`, `receipt-bind`) into the bundle, replacing the interim
[INVENTED] `services.json`.

NEEDS: security-engineer — extend threat model §9 with the 24 types the framework emits that are not in the table
(catalogued as extensions in `core/vn-seclog/src/catalogue.rs`, each with its emitter):
- auth.quarantine
- bus.assignment_denied, bus.bad_response, bus.body_mismatch, bus.cert_invalid, bus.domain_denied,
  bus.kind_violation, bus.misrouted, bus.role_denied, bus.session_denied, bus.version_regression
- flt.child_abort, flt.quarantine_kick, flt.ring_refused (§9 spells the catalogue type ring_reject)
- lane.malformed
- mgmt.reload (§9 has config_reload)
- node.clock_drift, node.denied_heartbeat, node.unknown_heartbeat
- sup.child_not_reading, sup.control_flood, sup.control_malformed, sup.control_violation
- val.kick

Also please review H2-1 to H2-6 and the vn-receipt verifier, and decide whether audit-family records may be
aggregated or rate-dropped in the per-child file (they are today; the store's audit log is the authoritative copy).

NEEDS: tooling-engineer — `node runtime/vn-runtime-luau/tests/ts/build.mjs --check` now also checks the service
fixture (`tests/ts/out-service/`). exit-suites m2 runs it (`m2-ts-fixtures`) along with
`cargo test -p vn-runtime-luau --test ts_runtime --test embedding` (`m2-service-turns`); please mirror both in CI.

## README notes (for the orchestrator; I did not edit README.md)

- M2 primitives: P4 fenced leases, P6 receipts, service-scope scripts (Luau and TypeScript `async` handlers) and the
  security-event writer exist and pass crate-level conformance. They are not yet wired into vn-server, so the
  end-to-end P4/P6 criteria stay BLOCKED.
- A service call cut off at its 20 s deadline now really stops: nothing the handler would do afterwards takes effect.

## Addendum: final verification runs (2026-12-01, after all edits)

- Downstream compile: `cargo check -p vn-server -p vn-gateway -p vn-cli -p vn-client-core -p vn-mock-client
  --all-targets`. Finished with no errors or warnings. These crates consume the changed runtime-core API
  (`RecheckVerdict::Unavailable`, `RecoveredArrival::Unavailable`, `ReplyTo::is_abandoned`).
- `cargo test -p vn-it --test m2_primitives`: compiles, 3 ignored.
- `cargo test -p vn-it --test m2_primitives -- --ignored`: the 3 end-to-end criteria fail with `BLOCKED:` and the
  missing piece, as intended: P4 split holder, P4 stale copy, P6 receipts.
- Final clippy, after touching every crate so all 7 re-lint (`Checking` lines for each):
  `cargo clippy --keep-going ... --all-targets -- -D warnings` is clean. fmt is clean.
- Disk: /mnt/c had 38 GB free at the end, so `cargo clean` was not needed. My target dir and
  ~/.cache/vinetwork/vn-tsc-H2 stay in place.
