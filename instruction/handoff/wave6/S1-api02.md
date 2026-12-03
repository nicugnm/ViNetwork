# S1-api02 — running report (scripting-engineer, wave 6, T2)

Status: FINAL (2026-12-02). Source edits complete; part of the verification PENDING (C: had 382-391 MB free after the
01:16 disk incident, below the 1 GB build limit). Target dir was `S1-api02` (deleted by the orchestrator).

## Task
1. SDK API train 0.1.1 -> 0.2.0 (ADR-0006 rev 4.2 §11 / RA-rulings item 3): script commands live in `vn:runtime`
   only, `vn:mgmt` leaves `sdk/api`, every manifest/pin moves to `api = "0.2"`; regenerate typings/bindings; vn-idl
   lock/diff gates, vn-tsc suite and TS fixtures stay green. Authorised for all out-of-path pins listed by R1
   (handoff/wave5/R1-idl-sdk.md "Follow-up") and the 9 lines of handoff/wave4/integration-needs.md. Not touching
   vn-cell-manager, vn-cell-worker, vn-repl, vn-bus, vn-gateway (A3-authority).
2. freeroam-luau / freeroam-ts client sides wait for `vn.entities.localPed()` before emitting events (Q2 finding).

## State found
- HEAD 69956f9 (wave 5 checkpoint), working tree clean apart from instruction/ files.
- vn-build: C: 9.0 GB free (VHDX 82.6 GB, 43 GB used inside, so builds mostly reuse freed blocks), load 0.00.

## Plan
1. Inventory every `0.1.1` / `api = "0.1"` / `vn:mgmt` / `vn_api::mgmt` reference.
2. sdk/api WIT: `@0.1.1` -> `@0.2.0`, remove `mgmt.wit`, promote `vn:runtime/commands*` to `@since(0.2.0)`, worlds
   import/export them; relock; regenerate sdk/types, ABI headers, vn_api.rs, plugin-sdk bindings.
3. Out-of-path pins and the vn-cli "0.2 refused" -> "0.3" test.
4. freeroam client wait-for-ped.
5. Verify (crate suites, clippy, fmt, vn-idl gates, vn-tsc, vn-it m2_examples/m2_demo), `cargo clean`.

## Progress log
- (start) documents read; report created. vn-idl built in `S1-api02` (C: 8.9 GB free after).
- Inventory: besides R1's list, `api = "0.1"` pins also in `server/vn-server/src/hooks.rs` (3: lines ~381, 598, 600),
  `server/vn-server/tests/front_join.rs:284`, `tools/vn-cli/src/schema.rs:392`, `tests/vn-it/fixtures/plug`;
  `vn:types/core@0.1.1` inline WIT in vn-idl tests (lint.rs, acme fixture), vn-cli `schema.rs`, vn-services
  `schema_declarations.rs`; `tools/vn-cli/src/sdk.rs` asserts the checkout's API is "0.1".
- WIT done: `sdk/api/*.wit` `@0.1.1` -> `@0.2.0`; `sdk/api/mgmt.wit` deleted (plain `rm`, no git index op);
  `vn:runtime/commands*` `@unstable(vn-runtime-commands)` -> `@since(0.2.0)`; the three side worlds import
  `vn:runtime/commands@0.2.0` / export `vn:runtime/commands-dispatch@0.2.0` (`@since(0.2.0)`). `vn-idl lint sdk/api`:
  ok (19 packages).
- `vn-idl diff` against the 0.1.1 lock: 20 changes, **7 forbidden**: `vn:mgmt` package removed (only the two
  interfaces carry `@deprecated(0.1.1)`, their members do not) and the 6 world entries naming them. Root cause in
  `tools/vn-idl/src/diff.rs`: deprecation was not inherited by an interface's members or by the world
  imports/exports that name it, so a deprecated interface could never be removed at a breaking bump. Fixing that
  (effective deprecation) with a regression test instead of `vn-idl lock --force`.
- diff.rs fixed (`deprecated_paths`: direct, parent interface/world, world entry of a deprecated interface). Diff vs
  the 0.1.1 lock: **20 changes, 0 forbidden** (7 `removed-at-major`, 6 `added`, 7 `stabilized`). Relocked; `gen`
  and `plugin --abi-root .` regenerated sdk/types, abi/vn_plugin.h(.hpp), vn-plugin-sdk connect.rs; stale
  `sdk/types/docs/vn/mgmt/` removed by hand (gen does not delete stale files). Public TS/Luau type names unchanged.
- New lint rule `world-mgmt` (tools/vn-idl/src/lint.rs, `MGMT_PACKAGE`): a world outside `vn:mgmt` that imports or
  exports a `vn:mgmt` interface (also implicitly via `use`) is refused.
- All pins bumped (list in the final report); `HOST_API` 0.2; client core / embedding test use
  `vn_api::runtime::commands_dispatch`; vn-cli roundtrip refuses "0.3" and "0.1" on a 0.2 SDK.
- vn-idl golden blessed (acme digests/docs). `cargo test -p vn-idl -p vn-idl-ir`: all 13 binaries ok (diff 11, lint
  17, golden 6, generated_rust 11, ...).
- Task 2 written: freeroam-luau / freeroam-ts client `whenPlaced` hold (poll 100 ms, 1 s spacing, max 8 held);
  Luau README bullet.
- `VN_REQUIRE_TSC=1 cargo test --no-fail-fast -p vn-runtime-core -p vn-runtime-luau -p vn-client-core -p
  vn-mock-client -p vn-services -p vn-cli -p vn-api -p vn-plugin -p vn-plugin-sdk` (VN_TSC_HOME=vn-tsc-S1, built
  fresh): **39 binaries, 486 passed, 0 failed, 1 ignored** (the minutes-long plugin-projects roundtrip test); vn-cli
  roundtrip 11 passed (every template and both freeroam examples build/check/verify, incl. the TS client change).
- vn-tsc `scripts/test.mjs`: all passed; `runtime/vn-runtime-luau/tests/ts/build.mjs --check`: up to date.
- Mutation checks: with the old removal rule `a_deprecated_interface_leaves_with_its_members_and_world_entries_at_a_
  breaking_bump` FAILS; with `world-mgmt` disabled `no_script_world_reaches_the_management_catalogue` FAILS; both
  pass again after restoring (diff 11/11, lint 17/17).
- 01:11-01:14 vn-server/vn-cli/vn-mock-client/vn-adapter-mock build ok; `cargo test -p vn-server --lib -- hooks
  resources`: 8 passed; `--test front_join`: 4 passed (123 s).
- rustfmt: my hunks in `tools/vn-idl/tests/{diff,lint}.rs` and the import order in
  `runtime/vn-runtime-luau/tests/embedding.rs` reformatted (the generated `runtime/vn-plugin-sdk/src/connect.rs` is
  not rustfmt-clean when checked as a loose file, unchanged from HEAD in that respect).
- **01:16 disk incident (C: hit 0 GB, not caused by this stream).** The vn-it m2_examples/m2_demo run started at
  ~01:15 died with SIGSEGV (exit 139): INVALID, no result. The orchestrator deleted the `S1-api02` target dir. From
  here on: `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/gate` (shared, warm), no release builds, `df -h /mnt/c`
  before every build (stop building below 1 GB). Results above taken before 01:15 stand; anything touched after is
  re-run on `gate`.
- 06:03 C: 391 MB free (< 1 GB): no build. Source-level checks only: the files rustfmt wrote at ~01:16 are intact
  (complete, diffs as intended); no `@0.1.1`, `api = "0.1"` (except root README.md:178 and the deliberate roundtrip
  refusal case), `vn_api::mgmt` or `vn:mgmt/` import left in code; no CRLF in any touched file; SPDX present.
  Cleanup: `~/.cache/vinetwork/vn-tsc-S1` and my /tmp logs removed (C: 382 MB free after).

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (S1-api02, scripting-engineer, wave 6)

## Result

| Item | Status | Regression tests / proof |
|---|---|---|
| Task 1: API train 0.1.1 -> 0.2.0 (ADR-0006 rev 4.2 §11, RA-rulings item 3) | DONE (wave 6, S1-api02); verification partly PENDING | `vn-idl diff` vs the 0.1.1 lock: 20 changes, 0 forbidden; relocked (`diff` 0/0); `vn-idl` 13 binaries green |
| R1's 9 integration-needs lines (client core :683/:26, embedding :198/:260, manifest.rs :1039, 2 client fixtures, vn-services p4_recovered_copy/script_services) | DONE (wave 6, S1-api02) | suites below |
| R1's extra pins (client-core common/mod.rs, c_abi.rs x2, vn-server hooks.rs + resources.rs, vn-services schema_declarations, vn-it prim + plug, vn-cli verify.rs/resource.rs, roundtrip "0.3", doc mod.rs:72) | DONE (wave 6, S1-api02) | suites below |
| Pins R1 did not list | DONE | `server/vn-server/src/hooks.rs` had 3 (not 1), `server/vn-server/tests/front_join.rs:284`, `tools/vn-cli/src/schema.rs:392`, `tools/vn-cli/src/sdk.rs:146`, `template.rs:45` fallback, vn-idl `lint.rs` `fw()` / `one_version_train` train literals |
| vn-idl diff gate could not remove a deprecated interface (found during the bump) | FIXED | `tests/diff.rs::a_deprecated_interface_leaves_with_its_members_and_world_entries_at_a_breaking_bump` (FAILS with the old rule: mutation check), `removing_a_world_imported_interface_still_needs_its_deprecation_and_a_breaking_bump` |
| "`vn:mgmt` never importable by scripts" | DONE (lint rule `world-mgmt`) | `tests/lint.rs::no_script_world_reaches_the_management_catalogue` (FAILS with the rule disabled: mutation check) |
| Task 2: freeroam clients wait for `localPed()` before emitting (Q2 finding) | DONE (wave 6, S1-api02); live run PENDING | vn-cli roundtrip builds/checks/verifies both examples (pre-incident); m2_examples/m2_demo pending |

## What changed

- **WIT (`sdk/api`)**: every `@0.1.1` -> `@0.2.0`; `mgmt.wit` deleted; `vn:runtime/commands` and
  `commands-dispatch` `@since(version = 0.2.0)` (unchanged shapes, script surface `commands.register` unchanged); the
  three side worlds import `vn:runtime/commands@0.2.0` and export `vn:runtime/commands-dispatch@0.2.0`. Relocked
  `api.lock.json` (train 0.2.0). Regenerated `sdk/types/**` (TS/Luau public type names unchanged: `CommandName`,
  `CommandOpts`, `Invocation`), `abi/vn_plugin.h/.hpp`, `runtime/vn-plugin-sdk/src/connect.rs`; stale
  `sdk/types/docs/vn/mgmt/` deleted (vn-idl gen does not delete stale files). README of sdk/api updated.
- **vn-idl diff** (`tools/vn-idl/src/diff.rs`): `deprecated_paths(old lock)`. An item counts as deprecated when it is
  marked itself, when its interface or world is deprecated, or when it is a world import/export of a deprecated
  interface. Only at a breaking bump may such an item, or a package whose items all count as deprecated, be removed.
  Before, the members of `vn:mgmt/commands` (which carry no gate of their own) and the 6 world entries were
  `forbidden[removed]`, so the ADR's step 2 could only pass with `vn-idl lock --force`.
- **vn-idl lint** (`tools/vn-idl/src/lint.rs`): `MGMT_PACKAGE = "vn:mgmt"`, rule `world-mgmt`. It refuses any world
  outside `vn:mgmt` that imports or exports a `vn:mgmt` interface, including implicit imports through a `use`.
- **Runtime/hosts**: `vn_runtime_core::HOST_API` = 0.2 (0.x: a host serves exactly its minor, so `api = "0.1"`
  resources are refused); client core and the embedding test use `vn_api::runtime::commands_dispatch`.
- **Manifests**: all three examples, both client fixtures, both vn-it fixtures and all inline test manifests ->
  `api = "0.2"`; inline `vn:types/core@0.2.0` in vn-idl/vn-cli/vn-services tests and both freeroam schemas.
- **vn-cli roundtrip**: refuses `api = "0.3"` and (new case) `api = "0.1"` on the 0.2 SDK.
- **Examples**: `sdk/examples/freeroam-{luau,ts}/src/client/main.*` `whenPlaced(send)`: sends at once when the ped
  exists and nothing is held. Otherwise it holds the event (at most 8) and polls every 100 ms. Once `localPed()`
  exists it sends the held events in order, 1 s apart (the schema's 1/s rates), and keeps the timer handle alive
  (a dropped subscription cancels). freeroam-luau README bullet "Send after placement".

## Verified (vn-build, real output; all before the 01:16 disk incident)

- `vn-idl lint sdk/api`: ok (19 packages). `vn-idl diff --lock` (0.1.1 lock): 20 changes, 0 forbidden (7
  removed-at-major, 6 added, 7 stabilized). After `lock`: 0 changes. `gen` + `plugin --abi-root .` written;
  `VN_IDL_BLESS=1 --test golden` re-blessed the acme fixture (digests, docs index).
- `cargo test -p vn-idl -p vn-idl-ir`: 13 binaries, all ok (diff 11, lint 17, golden 6, generated_rust 11, bundle 4,
  luau 6, robustness 7, validate 7, lib 10, vn-idl-ir 12).
- Mutation checks: both new vn-idl tests FAIL without their fix, pass with it (diff 11/11, lint 17/17).
- `VN_REQUIRE_TSC=1 cargo test --no-fail-fast -p vn-runtime-core -p vn-runtime-luau -p vn-client-core -p
  vn-mock-client -p vn-services -p vn-cli -p vn-api -p vn-plugin -p vn-plugin-sdk` (finished 01:07:08): **39 binaries,
  486 passed, 0 failed, 1 ignored** (the minutes-long plugin-projects roundtrip test); roundtrip 11 passed with every
  template and example (incl. the changed TS client) built, checked and verified.
- vn-tsc (fresh `VN_TSC_HOME`): `scripts/build.mjs` ok, `scripts/test.mjs` all passed;
  `runtime/vn-runtime-luau/tests/ts/build.mjs --check`: up to date.
- `cargo build -p vn-cli -p vn-server -p vn-mock-client -p vn-adapter-mock`: ok. `cargo test -p vn-server --lib --
  hooks resources`: 8 passed. `cargo test -p vn-server --test front_join`: 4 passed (finished 01:14:40).
- rustfmt (`--edition 2024`) on every touched hand-written Rust file: my hunks reformatted (3 files), rest clean.

## PENDING (not run; C: < 1 GB, orchestrator rule)

- `cargo test -p vn-it --test m2_examples --test m2_demo -- --ignored --test-threads 1`: the 01:15 run died in the
  disk incident (SIGSEGV, exit 139), so no result and no load figure. Load was 1.5-2.5 before it started.
- `cargo clippy --all-targets -- -D warnings` on vn-idl, vn-runtime-core, vn-runtime-luau, vn-client-core,
  vn-services, vn-cli, vn-server: never run.
- `cargo fmt -p <same> -- --check`: only direct rustfmt was run (above).
- A re-run of `vn-idl --test diff --test lint` and `vn-runtime-luau --test embedding` after the format-only rustfmt
  edits (they passed before them).
- Suggested command once C: has room (gate target dir):
  `CARGO_TARGET_DIR=$HOME/.cache/vinetwork/target/gate VN_TSC_HOME=<dir> VN_REQUIRE_TSC=1 cargo test -p vn-idl -p
  vn-idl-ir -p vn-runtime-core -p vn-runtime-luau -p vn-client-core -p vn-mock-client -p vn-services -p vn-cli`, the
  same `cargo clippy ... --all-targets -- -D warnings` and `cargo fmt ... -- --check`, then build vn-cli, vn-server,
  vn-mock-client and vn-adapter-mock, and run the vn-it line above.

## Deviations

- Fixed the vn-idl diff rule instead of `vn-idl lock --force`, so the 0.2.0 relock passed a 0-forbidden diff.
- Added the `world-mgmt` lint rule (ADR §11 says lint refuses script worlds that reach `vn:mgmt`). The `sdk/mgmt`
  catalogue itself (own train/lock, `@vn mgmt` tag, OpenAPI/TS generators, "`@vn mgmt` outside sdk/mgmt" lint) is NOT
  built: ADR-0007 slice A deliverable.
- `mgmt-notify` (ADR-0006 §11, script train, `vn:runtime`) is NOT added; not part of this bump.
- `tests/vn-it/tests/m2_demo.rs` (qa) still says "The examples' client sides emit on the command without waiting for
  their ped" (comment above `wait_placement_cell`); now stale. Left untouched (not in my authorised list); its
  test-side guard stays valid.
- No game facts used ([INVENTED]: the hold limits 100 ms / 1 s / 8 in the examples). Nothing for 04-open-questions.

## NEEDS

NEEDS: orchestrator — run the PENDING verification above once C: has >= 1 GB free (gate target dir).
NEEDS: orchestrator — README.md:178 still shows `api = "0.1"` in the manifest example -> `"0.2"`; README notes below.
NEEDS: qa-engineer — update the stale comment in `tests/vn-it/tests/m2_demo.rs` (~line 168-174): the freeroam
examples now hold client events until `localPed()` exists, like the `prim` fixture.
NEEDS: chief-architect — record in ADR-0006 §4 the diff rule as implemented. A deprecation covers the interface or
world members and the world entries that name a deprecated interface. At a breaking bump they leave with it. Also
record the lint rule `world-mgmt`. tooling-engineer / ADR-0007 slice A: the `sdk/mgmt` catalogue itself.

## README notes (for the orchestrator)

- SDK API train **0.2.0**: resources declare `api = "0.2"`; a 0.1 resource is refused (0.x minors are breaking).
  Script commands (`commands.register`, unchanged for scripts) live in `vn:runtime`; `vn:mgmt` is gone from `sdk/api`
  and reserved for the management catalogue (`sdk/mgmt`, not yet written); `vn-idl lint` rule `world-mgmt` keeps it
  out of script worlds.
- freeroam examples hold client events until the player's ped exists (no silent drop at the gateway on slow placement).
