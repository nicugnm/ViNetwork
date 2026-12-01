# R1-idl-sdk — final report (scripting-engineer, wave 5, 2026-12-01)

Status: DONE for items 1-5 and PHASE 2 step 1. PHASE 2 step 2 (train 0.2.0) NOT DONE: it needs edits outside my
paths (exact list below). Build env: vn-build, `CARGO_TARGET_DIR=~/.cache/vinetwork/target/R1-idl-sdk`,
`VN_TSC_HOME=~/.cache/vinetwork/vn-tsc-R1`. C: had 23 GB free at the end.

## Result

Per item (routed ids from `handoff/wave4/integration-needs.md` and the task):

| Item | Status | Regression tests |
|---|---|---|
| 1. AL003: role crate `vn-plugin-host` depended on the `vn-idl` tool | DONE (wave 5, R1-idl-sdk) | arch-lint 0 violations; unchanged vn-idl/vn-plugin*/vn-plugin-host suites + freshness tests pass |
| 2. `valid_audience` accepts `service:<resource>/<service>` | DONE (wave 5, R1-idl-sdk); ratified in ADR-0006 rev 4.2 (landed), not pending | `lint::tests::helpers`, `tests/lint.rs::attest_and_reach`, `tests/lint.rs::keyed_service_receipts_bind_the_key` |
| 3. `vn build` emits service declarations (RA ruling: `schema.json`, not `services.json`) | DONE (wave 5, R1-idl-sdk); vn-services reader already being switched by I1 on my API | `tools/vn-idl/tests/bundle.rs` (4), `vn_idl_ir::bundle::tests` (2), vn-cli `schema::tests::{schema_json_carries_the_service_declarations, service_sides_must_match_their_declarations}` |
| 4. TS receipt verifier for Node owner backends (H2 limit) | DONE (wave 5, R1-idl-sdk) | `sdk/receipt/test/verify.test.ts` (52), `cargo test -p vn-receipt-vectors` (2) |
| 5. `vn.time.now()` docs/typings (ADR-0012 F11, ADR-0004 rev 4.2 SR9 verbatim) | DONE (wave 5, R1-idl-sdk) | generated-file freshness (`golden.rs`, `checked_in_framework_artifacts_are_fresh`, `vn-idl gen --check`) |
| PHASE 2 step 1: deprecate `vn:mgmt` commands, new home in `vn:runtime` | DONE (as train 0.1.1) | `vn-idl diff` 11 allowed / 0 forbidden; full consumer suites green |
| PHASE 2 step 2: train 0.2.0, remove `vn:mgmt` from `sdk/api`, examples `api = "0.2"` | NOT DONE: blocked by out-of-path edits (NEEDS) | — |

### What was built

1. **`runtime/vn-idl-ir`** (new runtime crate, no wit-parser): `ir`, `tags`, `names`, `validate` moved verbatim from
   vn-idl; `constraints` (`Constraints`, `effective`, formerly `codegen::model`); `plugin` (`interface_hash`,
   `service_functions`, `collect`, `visit`, `MAX_UNIT_TYPES`); `bundle` (item 3); `IrError` with the exact Display text
   of `IdlError::{Resolve, Limit}`; `sha256_tag`. vn-idl re-exports `pub use vn_idl_ir::{bundle, ir, names, tags,
   validate}`, `codegen::model` re-exports `Constraints, effective`, `codegen::plugin::{interface_hash, Unit::functions,
   MAX_UNIT_TYPES}` delegate, `diff::sha256_tag` delegates; `impl From<IrError> for IdlError`. vn-plugin (`schema`
   feature) and vn-plugin-host (Linux deps) depend on `vn-idl-ir`; `vn-idl` remains a **dev**-dependency of both
   (their tests load WIT; arch-lint excludes dev edges by default). vn-plugin-sdk needed no change.
2. **Lint** (`tools/vn-idl/src/lint.rs`): audiences `plugin:<kebab>/<kebab>`, `service:<name>/<name>`
   (`[a-z][a-z0-9_-]*` ≤64 each, the ResourceId/manifest-service rule) and `https://<host>`, whole audience ≤128 B (the
   receipt's `BoundedString<128>`; previously an over-long `https://` audience linted clean but could never be minted).
   New rule `receipt-bind-key`: a `receipt=` method of a `placement=keyed` service must bind `$key`; `$key` (left only,
   keyed services only, type = the `key=` type) and `$player` (right only, type `vn:types/core.player-id`) are reserved
   and type-checked.
3. **`schema.json`** (ADR-0006 rev 4.2): `vn_idl_ir::bundle::SchemaFile { format "vn-schema/1", package, schema_hash,
   ordinals, api }` where `api` is the package's IR fragment (own package complete + exactly the dependency types it
   reaches, as `external` packages; validates like the full API — tested on the whole boundary corpus). Reader side:
   `SchemaFile::parse` (4 MiB cap, format/IR-version/own-package checks, panic-free), `services()` →
   `ServiceDecl { name, interface, placement, methods: [MethodDecl { name, path, callers, mutating, fenced, receipt,
   receipt_bind }] }`. Writer: `vn_idl::schema_file(api, package)` (fragment + lock entry). `vn build`
   (`tools/vn-cli/src/schema.rs`, `bundle.rs`) writes `schema.json` next to `events.json`, listed with its SHA-256 in
   `bundle.json` `files` (covered by the operator signature), and **refuses** a build whose `[sides.service.<name>]`
   tables and `@vn service` interfaces differ (missing/extra service, placement, key kind `string`/`safe-int`).
4. **`sdk/receipt`** (`@vinetwork/receipt`, TypeScript run directly by Node ≥22.18, no dependencies): `ReceiptVerifier`
   (`installKeySet` with no-rollback, `verify(envelope, expect, nowWallMs)` in the reference order: envelope, world, key
   set, signer window ±2 s + 30 s grace, strict Ed25519, bound gateway, audience, event, player, `exp`+2 s, lifetime
   ≤30 s+2 s, digest), `decodeEnvelope`, `verifyKeySet`, `Verified.spendKey`/`spendUntilMs`. `src/ed25519.ts` adds
   dalek's `verify_strict` checks (weak keys, small-order R) on top of `crypto.verify`. **Finding:** Node 22 / OpenSSL
   3.5.4 accepts `R = identity, s = 0` for the identity public key and ANY message (probed; pinned by test
   `plain Node Ed25519 accepts the weak-key forgery; the verifier does not`). README documents what the backend must do:
   durable single use per `spendKey` until `spendUntilMs`, eviction watermark, the "issued before start" rule for
   non-durable stores, one fresh clock reading per call, key-set refresh ≤60 s, pinned root, bound-argument check.
   Vectors: new test-only crate `sdk/receipt/vectors` (`vn-receipt-vectors`) mints with `vn_receipt::Minter`, crafts
   hostile cases, and records `vn_receipt::Verifier`'s verdict (fresh verifier, `persistent_replay = true`) for 33
   receipts and 12 key sets plus ed25519-dalek's decode/weak verdict for 15 points → `sdk/receipt/test/vectors.json`
   (34 KB); its test fails if the file is stale and asserts every stateless verdict is covered.
5. **Time docs**: `sdk/api/runtime.wit` `time` interface (full text), `now` (paragraphs 1-2), `wall` (paragraph 3) carry
   ADR-0004 rev 4.2's text verbatim; `tick`, `types.wit` `time-ms`/`tick` corrected (no more `floor((t - t0) * 30)`).
   Regenerated `.d.ts`/`.d.luau`/docs/`vn_api.rs`/ABI headers (doc-only diffs). Guide `sdk/guides/time.md`.
6. **PHASE 2 step 1**: the gates require a release for a deprecation (`vn-idl diff`: `forbidden[deprecated-in-past]` for
   `@deprecated(0.1.0)`; lint `gate-version` above the package version) and an existing `replaced-by` target, so the
   train moved **0.1.0 → 0.1.1** (patch; manifests keep `api = "0.1"`): `vn:runtime/commands` and
   `vn:runtime/commands-dispatch` added unchanged under `@unstable(feature = vn-runtime-commands)` and not yet imported by
   any world; `vn:mgmt/commands*` `@deprecated(version = 0.1.1)` with `@vn replaced-by=vn:runtime/...` (interface level
   only, so the generated Rust has no `#[deprecated]` fns that would break `-D warnings` in client core / runtime-luau).
   Generator fix: `codegen::model::framework_interfaces` keeps unbound unstable interfaces out of the shared typings
   modules; without it TS declared `CommandsCommandName` twice and TS/Luau renamed the public `CommandName`,
   `CommandOpts`, `Invocation` types. Typings diff vs HEAD is comments only.

## Changed (absolute paths)

- New: F:\vinetwork\runtime\vn-idl-ir\ (Cargo.toml, src\lib.rs, ir.rs, tags.rs, names.rs, validate.rs, constraints.rs,
  plugin.rs, bundle.rs); F:\vinetwork\tools\vn-idl\tests\bundle.rs; F:\vinetwork\sdk\receipt\ (package.json,
  tsconfig.json, README.md, src\index.ts, src\ed25519.ts, test\verify.test.ts, test\vectors.json, vectors\Cargo.toml,
  vectors\src\lib.rs, vectors\tests\vectors.rs); F:\vinetwork\sdk\guides\time.md;
  F:\vinetwork\sdk\types\docs\vn\runtime\commands.md, commands-dispatch.md (generated).
- Removed (moved): F:\vinetwork\tools\vn-idl\src\ir.rs, tags.rs, names.rs, validate.rs.
- Edited: F:\vinetwork\Cargo.toml (members `runtime/vn-idl-ir`, `sdk/receipt/vectors`; workspace dep `vn-idl-ir`),
  Cargo.lock (cargo); F:\vinetwork\tools\vn-idl\Cargo.toml, src\lib.rs, src\diff.rs, src\lint.rs,
  src\codegen\model.rs, src\codegen\ts.rs, src\codegen\luau.rs, src\codegen\plugin\mod.rs, tests\lint.rs,
  tests\generated_rust.rs, tests\fixtures\acme\acme-shop.wit, tests\golden\acme\digests.json, docs\index.md;
  F:\vinetwork\runtime\vn-plugin\Cargo.toml, src\schema.rs, src\lib.rs; F:\vinetwork\server\vn-plugin-host\Cargo.toml,
  src\host.rs (use lines only); F:\vinetwork\tools\vn-cli\src\schema.rs, src\bundle.rs (no main.rs change needed);
  F:\vinetwork\sdk\api\*.wit (train 0.1.1, time docs, commands move), sdk\api\api.lock.json, sdk\api\README.md;
  F:\vinetwork\sdk\examples\freeroam-luau\schema.wit, freeroam-ts\schema.wit (`vn:types/core@0.1.1`);
  generated: F:\vinetwork\sdk\types\** , F:\vinetwork\abi\vn_plugin.h, F:\vinetwork\abi\vn_plugin.hpp,
  F:\vinetwork\runtime\vn-plugin-sdk\src\connect.rs.

## Verified (vn-build, real output)

- `python3 tools/ci/arch-lint.py --offline`: 42 workspace crates, **0 violation(s)**, 8 warnings (W-AL005, new:
  `vn-idl-ir`, `vn-receipt-vectors`). Before: AL003 vn-plugin-host → vn-idl.
- `cargo test --no-fail-fast -p vn-idl-ir -p vn-idl -p vn-api -p vn-runtime-core -p vn-runtime-luau -p vn-plugin
  -p vn-plugin-sdk -p vn-plugin-host -p acme-garage-plugin -p vn-client-core -p vn-mock-client -p vn-cli -p vn-services
  -p vn-receipt-vectors --all-features` (VN_REQUIRE_TSC=1): 59 test binaries, **592 passed, 0 failed, 1 ignored**
  (the minutes-long plugin-projects test), no TS case skipped. Re-run after the last edits (vn-idl-ir, vn-idl, vn-cli,
  vn-receipt-vectors): 18 binaries, 230 passed, 0 failed, 1 ignored.
- `cargo clippy -p vn-idl-ir -p vn-idl -p vn-plugin -p vn-plugin-sdk -p vn-plugin-host -p vn-cli -p vn-receipt-vectors
  --all-targets --all-features -- -D warnings`: clean. `cargo fmt -p <same> -- --check`: clean.
- `python3 tools/ci/spdx-check.py`: 907 files, 0 violations.
- vn-idl gates: `lint sdk/api` ok (20 packages); `diff --lock sdk/api/api.lock.json`: 0 changes after relock;
  `gen ... --check`: 0; `plugin sdk/api --abi-root . --check`: 0.
- vn-tsc: `node tools/vn-tsc/scripts/build.mjs && node tools/vn-tsc/scripts/test.mjs`: all passed;
  `node runtime/vn-runtime-luau/tests/ts/build.mjs --check`: up to date; `VN_REQUIRE_TSC=1 cargo test -p vn-cli --test
  roundtrip`: 11 passed, 1 ignored (every template and example builds/checks/verifies with `schema.json`).
- `sdk/receipt`: `node --test test/verify.test.ts` (Node 22.21.1): 52 passed; `tsc -p tsconfig.json` (TypeScript 6.0.2
  from the vn-tsc stage, `--typeRoots` its `@types`): 0 errors.
- Not run: release builds, fuzzing, Windows, a workspace-wide test, vn-it. During the work `core/vn-repl` was briefly
  uncompilable (another stream's in-flight edit, E0308 in checkpoint.rs); it compiled again before the final runs.

## Assumptions / Unknowns

No game facts used. `[INVENTED]` here: `schema.json` format `vn-schema/1` and its 4 MiB cap; resource-package ordinals
1-based in declaration order (no resource lock exists); the service-name charset in `service:` audiences. Nothing added
to `04-open-questions.md` (no game dependency).

## Deviations

- Item 3 emits `schema.json` (RA ruling) instead of the task's `services.json` wording; `services.json` is not emitted.
- PHASE 2 step 1 required the 0.1.1 patch release (gates) and lands the new interfaces `@unstable` and world-less.
- `vn build` now fails a resource whose service sides lack `@vn service` declarations (they could not be served).
- New sdk directories `sdk/receipt/` and `sdk/guides/` are not in contracts §4.1's `sdk/` row.

## NEEDS

NEEDS: chief-architect (route to the vn-runtime-core receipt owner / I1) — `vn_runtime_core::receipt::parse_binds`
rejects `$` segments, so every keyed service written to the new lint rule (`receipt-bind($key = $player|<field>)`,
ADR-0006 rev 4.2) is refused by `vn_services::script::declarations_from_schema`. Accept `$key` on the left only and
`$player` on the right only (receipt.rs `path`/`segment_ok`), and in `check_binds` compare `$key` with the call's key
(its canonical encoding) and `$player` with the verified receipt's PlayerId. Add a test with a keyed `schema.json`.
NEEDS: chief-architect (route to I1, vn-services) — `callers_of_wit` treats `dependents` and `granted` as any resource;
ADR-0006 §2 needs `dependents` = callers whose manifest depends on this resource and `granted` = holders of the
`svc:<resource>/<service>` grant. The rest of the reader switch to `vn_idl_ir::bundle::SchemaFile` is already in I1's
working tree (`declarations_from_schema`, `validate_call_args`).
NEEDS: chief-architect (route to client-engineer, I1/server-engineer and the runtime crate owner) — PHASE 2 step 2
(train 0.2.0) is blocked only by these out-of-path edits; with them I can do the sdk/ side in one change
(`@0.1.1` → `@0.2.0`, remove `sdk/api/mgmt.wit`, promote `vn:runtime/commands*` to `@since(version = 0.2.0)`, worlds
import `vn:runtime/commands@0.2.0` / export `vn:runtime/commands-dispatch@0.2.0`, examples `api = "0.2"`, relock):
(a) `client/core/vn-client-core/src/script/mod.rs:683` `vn_api::mgmt::commands_dispatch` → `vn_api::runtime::commands_dispatch`
(and the doc at :26); (b) `runtime/vn-runtime-luau/tests/embedding.rs:198` same path, `:260` host key
`"vn:mgmt/commands#register"` → `"vn:runtime/commands#register"`; (c) `api = "0.1"` → `"0.2"` in
`runtime/vn-runtime-core/src/manifest.rs:1039` (`the_host_api_is_the_generated_sdk_train`),
`client/core/vn-client-core/tests/fixtures/ts-client/vn-resource.toml:7`,
`client/host/vn-mock-client/tests/fixtures/hello-client/vn-resource.toml:6`, `server/vn-services/tests/p4_recovered_copy.rs:36`,
`server/vn-services/tests/script_services.rs:50`. The `sdk/mgmt/` catalogue (own train and lock, `@vn mgmt` tag, lint
refusing `vn:mgmt` in script worlds) is a separate tooling deliverable with ADR-0007 slice A.
NEEDS: chief-architect — add `vn-idl-ir` (runtime, M2) to contracts §4.1 and `sdk/receipt/` (TS verifier + vector
crate `vn-receipt-vectors`) and `sdk/guides/` to the `sdk/` row; tooling-engineer: the same names in
`tools/ci/arch-lint.toml` `[canonical]` (clears W-AL005), and CI steps `cd sdk/receipt && node --test
test/verify.test.ts` (Node ≥22.18).
NEEDS: security-engineer — review `sdk/receipt/src/ed25519.ts` (strict checks over OpenSSL) and the backend guidance in
`sdk/receipt/README.md`; note the OpenSSL weak-key acceptance for any other Node/OpenSSL Ed25519 verifier in the repo.

## README notes (for the orchestrator)

- Gate: AL003 closed (`runtime/vn-idl-ir`); arch-lint 0 violations.
- `vn build` bundles carry `schema.json` (service declarations + argument types); `services.json` retired.
- SDK: `sdk/receipt` (Node owner-backend receipt verifier, shared vectors with Rust), `sdk/guides/time.md`.
- API train 0.1.1: `vn:mgmt/commands` deprecated in favour of `vn:runtime/commands` (unstable until 0.2.0);
  `vn.time.now()` documented as world time (ADR-0012 D12).

## Follow-up (J3 deferral; PHASE 2 step 2) — 2026-12-01

### Result

| Item | Status | Regression tests |
|---|---|---|
| J3: live `pending-join` handle into `vn:connect/hooks#on-request` + `defer`/`update` host functions (ADR-0004 rev 4.2 §d.4.1) | DONE (runtime + codegen); vn-server wiring is I1's (trait below) | `runtime/vn-runtime-luau/tests/join_deferral.rs` (8, Luau), `tests/ts_runtime.rs::a_typescript_connection_hook_defers_through_the_live_handle_and_decides_later` (TS via vn-tsc), `vn_runtime_core::join::tests` (2) |
| Spurious "function values cannot cross a VM boundary" error for every TS `async` dispatch handler (service turns, hooks) | FIXED (`runtime/vn-runtime-luau/src/vm.rs`: an async dispatch answers through its reply; its immediate return value is no longer marshalled) | the TS hook test above (its `assert_clean` failed before the fix) |
| PHASE 2 step 2: API train 0.2.0 | NOT DONE, pending: I1's "Next pass" section exists, but the bump needs ~11 out-of-path edits beyond the 9 authorized, and vn-server does not compile right now (I1 mid-edit) | — |

**How J3 works now.**
- *Codegen* (`tools/vn-idl`): `rust_bind.rs` encodes `own<R>`/`borrow<R>` delivery arguments as the handle's representation instead of `nil`. `luau.rs` adds `Prelude.resource` and `Prelude.wrapHandler`, and wraps every registration whose dispatch function takes a resource handle, entirely from the IR. The generated `connection.onRequest` glue therefore hands the handler a frozen object with `defer`, `update` and no-op `close`/`dispose`. TS `join.defer(m)` compiles to `join:defer(m)` and works unchanged. Regenerated `sdk/types`; golden `prelude.luau` blessed.
- *runtime-core* (`src/join.rs`, `executor.rs`): a per-executor handle table (`MAX_LIVE_JOINS` = 4,096 [INVENTED]) and `Executor::deliver_join_request`. The handle is live until the answer future resolves or is dropped; calls after that are ignored, written to the resource log, and reported once to the host.
- *runtime-luau* (`binding.rs`): adds `host["vn:connect/hooks#pending-join.defer|update"]`, installed only for service VMs granted `connection.hook`. These functions never raise. Undecodable messages reach the host as `None`. A panicking host taints the VM.
- *Semantics covered by the tests:*
  - The handle is never nil.
  - `defer`/`update` reach the host in call order.
  - A 30 s wait is allowed: no 20 s call deadline applies to hook entries.
  - Two deferred joins run concurrently.
  - Calls after the decision or after a failure are ignored and reported once.
  - Dropping the answer (the embedder's 20 s / 5 min deadline) ends the handle, and the task never resumes.
  - An ungranted resource gets nothing.
- *Unchanged:* the 20 s / 5 min deadlines, message validation (≤512 B text, cards refused until the schema ships) and the fail policy stay in `vn_auth::hook` (`run_connection_hook`, `PendingJoin::defer`). Releasing the reservation on deferral and re-running capacity on accept are `auth`'s job (ADR-0004 §d.4.1).

### Host trait for I1-integration (vn-server/vn-auth)

```rust
// vn_runtime_core::join
pub trait PendingJoinHost: Send + Sync {
    fn defer(&self, message: Option<Message>);   // None: not a `message` -> show the default text, log it
    fn update(&self, message: Option<Message>);  // same effect, newest wins
    fn ignored(&self, method: JoinMethod) {}     // once per handle: a call after it died -> log auth.hook_error (J3)
}
pub use vn_api::connect::hooks::{Decision, Message};
// vn_runtime_core::executor::Executor (call on the service executor's thread; the future is Send)
pub fn deliver_join_request(&self, player: vn_types::PlayerId, claims: Vec<(String, String)>, build: String,
                            join: Arc<dyn PendingJoinHost>) -> HostFuture<Option<Decision>>;
pub fn live_joins(&self) -> usize;
```

To wire it in `server/vn-server/src/hooks.rs`:
1. Carry `vn_auth::hook::PendingJoin` in `Call::Request`.
2. Implement `PendingJoinHost` for a wrapper around it: `defer`/`update` → `PendingJoin::defer/update` with `None` mapped to `Message::Text(String::new())`, so auth substitutes `DEFAULT_DEFER_MESSAGE` and logs it. `ignored` → `tracing::warn!(target: "vn::security", type = "auth.hook_error", rule = "J3", …)`.
3. In `HookHost::serve`, replace `exec.deliver().on_request(…, &Handle { rep: 0 })` with `exec.deliver_join_request(player, claims, build, Arc::new(wrapper))`.

Until then the old bridge keeps working, but scripts' `join:defer` reach no host: `rep 0` is "not a live handle", so the call is ignored and logged.

### Changed (this follow-up)

`F:\vinetwork\tools\vn-idl\src\codegen\rust_bind.rs`, `luau.rs`;
`F:\vinetwork\runtime\vn-runtime-core\src\join.rs` (new), `src\lib.rs`, `src\executor.rs`;
`F:\vinetwork\runtime\vn-runtime-luau\src\binding.rs`, `src\vm.rs`, `tests\join_deferral.rs` (new),
`tests\ts_runtime.rs`, `tests\ts\src\service\gate.ts` (new), `tests\ts\build.mjs`, `tests\ts\out-service\**` (regenerated);
`F:\vinetwork\sdk\types\**` (regenerated); `F:\vinetwork\tools\vn-idl\tests\golden\acme\` (luau\prelude.luau,
digests.json, docs\index.md).

### Verified (vn-build, real output)

- `cargo test -p vn-runtime-luau --test join_deferral`: 8 passed. `--test ts_runtime`: 5 passed. `--test embedding`: 6 passed. Full `vn-runtime-luau`: all binaries ok.
- `cargo test -p vn-runtime-core --lib`: 79 passed. `-p vn-idl --lib`: 10 passed. `--test golden`: 6 passed.
- Downstream, with `VN_REQUIRE_TSC=1`: `vn-runtime-luau`, `vn-client-core`, `vn-mock-client`, `vn-services`, `vn-plugin`, `vn-plugin-host`, `vn-cli` ran 37 binaries: **433 passed, 0 failed, 1 ignored**, no TS case skipped.
- `cargo check -p vn-server -p vn-client-core -p vn-services -p vn-mock-client --all-targets` was clean before I1's current edit.
- `cargo test -p vn-server --lib hooks`: **not run**. vn-server does not compile at the moment: I1 is adding `ChildKind::Plugins/PluginWorker` (E0004), unrelated to this change.
- `cargo clippy -p vn-idl -p vn-idl-ir -p vn-runtime-core -p vn-runtime-luau --all-targets --all-features -- -D warnings`: clean. `cargo fmt --check` on the same: clean. All rustfmt hunks were in my own additions.
- `vn-idl gen … --check`: 0. `vn-idl plugin … --check`: 0. `node runtime/vn-runtime-luau/tests/ts/build.mjs --check`: up to date. The vn-tsc suite is unaffected (no `.d.ts` change in this follow-up).
- `spdx-check`: 919 files, 0 violations. `arch-lint`: 42 crates, 0 violations, 0 warnings.

### PHASE 2 step 2 (0.2.0): why it is still pending

With train 0.2.0, `HOST_API` becomes 0.2 and refuses every `api = "0.1"` resource, because in 0.x a minor bump is breaking. Beyond the 9 authorized edits listed in `integration-needs.md`, these out-of-path pins also break:
- `client/core/vn-client-core/tests/common/mod.rs:50`, `tests/c_abi.rs:410` and `:577`
- `server/vn-server/src/hooks.rs:272` and `src/resources.rs:510`
- `server/vn-services/tests/schema_declarations.rs:27`
- `tests/vn-it/fixtures/prim/vn-resource.toml:7`
- `tools/vn-cli/src/verify.rs:540` and `src/resource.rs:231` (T1)
- `tools/vn-cli/tests/roundtrip.rs:885`, which asserts `api = "0.2"` is refused and must become `"0.3"` (T1)
- doc `client/core/vn-client-core/src/script/mod.rs:72`

On my side, the bump also changes `tools/vn-cli/src/schema.rs:392`, the three example manifests, the `@0.1.1` inline WIT in vn-idl/vn-cli tests, `generated_rust.rs` (TRAIN) and the sdk/api WIT. With those owners' consent (or the files added to my allowed list), the bump is mechanical and I can do it in one change.

### NEEDS

NEEDS: chief-architect (route to I1) — wire `vn_runtime_core::join::PendingJoinHost` and `Executor::deliver_join_request` into `server/vn-server/src/hooks.rs` as described above. Add the M2 tests that need `auth`:
- defer then accept after 30 s admits;
- the deferral releases the reservation, and an accept in a full world with a wait-list hook re-enters it with the original `since`;
- defer then silence hits the 5 min deadline under both fail policies.

The `$key`/`$player` NEEDS from my first report is already handled in `runtime/vn-runtime-core/src/receipt.rs` by another stream.

NEEDS: chief-architect — authorize the extra 0.2.0 pins listed above (client-engineer, I1/server-engineer, qa, T1 files) or have their owners apply them. I then run the bump once vn-server compiles again.
