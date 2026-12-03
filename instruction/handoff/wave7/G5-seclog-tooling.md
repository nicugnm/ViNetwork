# G5-seclog-tooling — wave 7 running report (tooling-engineer, T2→T3)

Status: IN PROGRESS (started 2026-12-02). Target dir: `server` (shared with G3).

Findings: W6secu-5, W6secu-6, W6code-21, W6secu-13, W6secu-14, W6code-14, W6code-15, S1 pending verification.

## Plan (where each fix lands)

| Finding | Fix location | Regression test |
|---|---|---|
| W6secu-5 | `core/vn-seclog/src/catalogue.rs` (threat model §9 rev 4.2 extension), plugin host 8 emissions -> `vn::security` + catalogue types | `core/vn-seclog/tests/catalogue_scan.rs` (source scan of the workspace) |
| W6secu-6 | `core/vn-seclog/src/writer.rs` (rule in the aggregation key; audit/high reserve) + one line `server/vn-services/src/script.rs` (~1141) | `core/vn-seclog/tests/writer.rs`; carried-receipt test in `tests/vn-it` |
| W6code-21 | `security_lines` in `server/vn-server/tests/common/mod.rs` (named in the task) | unit test beside it |
| W6secu-13 | `tools/vn-cli/src/doctor/secrets.rs`, `doctor.rs` env check, client bundle scan | unit tests in the doctor modules |
| W6secu-14 | `runtime/vn-runtime-luau/src/vm.rs` wall backstop | `budget_tests` |
| W6code-14 | `.github/workflows/nightly.yml`, `tools/ci` docs | shellcheck/yaml review |
| W6code-15 | `check_no_loss` lives in `server/vn-cell-worker/src/testkit.rs` (G1's path): bounded oracle in `tests/vn-it/src`, NEEDS to G1 for the switch | vn-it test with a stuck handoff |

## Log

- Read wave7 README, fix plan, R1/R2 findings, S1 report, threat model §9 rev 4.2. Code read.
- Found while reading (not mine to fix, reported as NEEDS): `server/vn-server/src/edge/mod.rs:607,925` emit vn-net
  transport events and gateway aggregates on target `security` WITHOUT a type (the bridge refuses them: every
  `net.*` event from the edge and every gateway aggregate is lost); `server/vn-ca/src/service.rs:316` the same
  (issuance-log append failure).
- W6secu-5/6 code done (catalogue rev 4.2 types; writer: rule in key, action for high, audit never aggregated,
  reserve 50/s + 256 MiB with an audit floor; plugin host 8 events -> `vn::security` + types; source-scan test
  `core/vn-seclog/tests/catalogue_scan.rs`). `cargo test -p vn-seclog`: 10+4+3+19 passed. Mutation proofs: scan over a
  `git archive HEAD` tree -> 8 problems (plugin host `vn_security`); catalogue without the 3 types -> 3 problems;
  writer with the old key/classes -> 5 new tests fail. Files restored (cmp OK), suite green again.
- vn-services one line (W6secu-6) changed early, per coordinator: `script.rs` ~1141, honest forwarded receipts at
  non-`receipt=` methods raise no event (WrongAudience, Replayed, Expired, IssuedBeforeStart, ForeignGateway,
  NoKeySet, ReplayCacheFull, WrongEvent); others still do.
- Written, not yet run: vm.rs backstop (16x), doctor (W6secu-13 + R0-5 `connection.hook`/`resources.grants`),
  security_lines (W6code-21), nightly.yml + VN_REQUIRE_TSC in ci.yml (W6code-14), vn-it loss oracle (W6code-15).
- 22:5x: G4 had core/vn-bus mid-edit (did not compile) for a few minutes; retried after.
- 22:2x-22:3x: vm.rs `budget_tests` 4/4 + watchdog ok (lib 18 passed); doctor tests 52 passed. Mutation proofs:
  vm.rs without the backstop -> both new tests fail; secrets.rs with old name order / old references / no new value
  rules / shell-only env -> 5 new tests fail. Restored (cmp OK), green again.
- R0-5 doctor checks added (`connection.hook`, `resources.grants`, `tools/vn-cli/src/doctor/connection.rs`), 3 tests.
- W6secu-6 vn-services regression test written in vn-it (`tests/vn-it/tests/m2_carried_receipt.rs`, crate level).
- 22:36 BLOCKED by G4's in-flight edit: vn-services does not compile against the new vn-receipt (`Expect` gone,
  `install_keyset_message` takes 2 args) -> vn-server, vn-it cannot build. Waiting; meanwhile fmt/clippy/S1 crate checks.
- shellcheck 0.9.0 (exit-suites.sh, run-all.sh, sim-stress.sh): clean; `sh -n` ok; both workflows parse (PyYAML).
- 22:37 S1 crate checks: `vn-idl --test diff` 11 passed, `--test lint` 17 passed, `vn-runtime-luau --test embedding`
  6 passed (load 1.48). fmt: S1's vn-idl, vn-client-core, vn-cli clean; vn-runtime-core `src/schema.rs:549` and many
  vn-server files differ (others' in-flight edits, not S1's).
- clippy: fixed my two hits (`from_reserve` -> `take_reserve`; needless `as_bytes`). vn-plugin-host tests 27 passed.
- 22:4x: vn-cli also mid-edit by G3 (`backup.rs` DEV_WORLD_FILE) for a while. Background job waits (<= 90 min) for
  vn-services / vn-cli / vn-server to compile, then runs clippy, vn-it (loss oracle, carried receipt), vn-server
  security_lines, vn-services, S1's m2_examples + m2_demo.
- spdx-check 936 files 0 violations; arch-lint 42 crates 0 violations.
- 22:58 the tree compiled again; my clippy step then failed on G4's in-flight `server/vn-store/src/idem.rs:490`
  (clippy lints path deps). Disk inside vn-build: 31 GB at 22:58, 32 GB at 23:0x (target/core 11G, target/server 15G;
  other agents building) -> OVER the 30 GB stop rule: I stopped my build job and started no new cargo build.
- After the stop: `cargo clippy --no-deps -p vn-seclog -p vn-cli -p vn-runtime-luau -p vn-plugin-host --all-targets
  -- -D warnings` (incremental, check artifacts existed): clean. rustfmt --check on every file I touched: clean (other
  diffs in vn-plugin-host host.rs:87, vn-services script.rs, vn-runtime-core schema.rs are G4's code).
- G4 reworked the vn-services receipt branch (contracts P6 rev 4.4: evidence-only at non-`receipt=` methods, forgeries
  `P6.evidence`); my one-line change no longer exists there, its intent is kept. `m2_carried_receipt.rs` updated to
  those semantics and to `ServiceCall.idem`; NOT compiled (disk rule).
- security_lines verified without cargo: `rustc --test` of the function + test in the scratchpad: new version 1/1
  passed; HEAD's version FAILED the same test.
- S1 follow-up done: stale comment in `tests/vn-it/tests/m2_demo.rs` (examples now hold events until `localPed()`).

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (G5-seclog-tooling, tooling-engineer, wave 7)

## Result

| Finding | Status | Regression test (fails before the fix: shown by a mutation/HEAD run) |
|---|---|---|
| W6secu-5 catalogue + plugin host + source scan | FIXED | `core/vn-seclog/tests/catalogue_scan.rs` (scan over a HEAD archive: 8 problems; catalogue without the 3 types: 3 problems); `the_scan_refuses_the_plugin_hosts_old_emissions`; catalogue unit test pins the §9 rev 4.2 table |
| W6secu-6 rule in key; audit/high reserve | FIXED (writer) | 5 new tests in `core/vn-seclog/tests/writer.rs`, all FAIL with the old key/classes |
| W6secu-6 honest carried receipts (vn-services line) | changed early as asked; since SUPERSEDED by G4's evidence-only rework (same intent) | `tests/vn-it/tests/m2_carried_receipt.rs` written, NOT compiled/run (disk rule) |
| W6code-21 `security_lines` | FIXED | `common::security_lines_keep_clock_and_heartbeat_events_and_drop_only_restart_audit`: run standalone (rustc --test): new passes, HEAD fails; not run in the vn-server binary (disk rule) |
| W6secu-13 doctor heuristics, env, client bundles | FIXED | 5 new tests in `doctor/secrets.rs`, all FAIL under the old rules (mutation run) |
| R0-5 doctor `connection.hook` / `resources.grants` (added by coordinator) | DONE | 3 tests in `tools/vn-cli/src/doctor/connection.rs` (one fixture per refused case) |
| W6secu-14 wall-clock backstop | FIXED (16 x deadline) | `an_entry_off_the_cpu_is_killed_at_the_wall_clock_backstop`, `remaining_time_is_capped_by_the_backstop`: both FAIL without the backstop |
| W6code-14 exit suites in a gate | DONE | `.github/workflows/nightly.yml` (`m1 m2 plugins` + roundtrip with VN_REQUIRE_TSC=1); ci.yml sets VN_REQUIRE_TSC=1 and builds vn-tsc before the gate; documented in exit-suites.sh, run-all.sh, the workflow |
| W6code-15 loss oracle | DONE in vn-it (`vn_it::loss`); switch of `Sim::check_no_loss` and its callers is G1's (NEEDS) | `tests/vn-it/tests/m1_loss_oracle.rs` written, NOT compiled/run (disk rule) |
| S1 pending verification | PARTIAL | vn-idl diff 11 + lint 17, runtime-luau embedding 6: passed; fmt clean on vn-idl/vn-client-core/vn-cli; clippy on S1's crates and m2_examples/m2_demo NOT run (blocked: G4 tree breakage, then disk rule) |

## NEEDS (summary; details in the final message)
- orchestrator: disk > 30 GB; pending commands listed in the final message.
- server-engineer (edge/mod.rs owner): typeless `security` events at `server/vn-server/src/edge/mod.rs:607,925`.
- server-engineer (G3): typeless `vn-ca/src/service.rs:316`; emit `log.chain_broken` at supervisor.rs:704.
- server-engineer (G1): bounded loss rule in `Sim::check_no_loss` / its callers.
- G4: keep `tests/vn-it/tests/m2_carried_receipt.rs` compiling.
- security-engineer: review plugin-host type mapping and the [INVENTED] audit floor.

## Addendum after the coordinator's 23:0x message (supersedes the table rows above where they differ)

- Orchestrator ruling applied: `[connection] hook = "none"` while a resource requests `connection.hook` is a WARNING
  in `vn doctor` (vn-server admits joins, J3); a missing hook key with a requester, a hook naming a missing / unloaded /
  serviceless / unapproved resource or an unapproved plugin, a bad `fail`, and invalid grant keys stay FAIL. Doctor
  tests 52 passed, `clippy --no-deps -p vn-cli` clean.
- Minimal builds in `server` (allowed by the coordinator): `cargo test --no-fail-fast -p vn-it --test m1_loss_oracle
  --test m2_carried_receipt` -> 2 + 1 passed (23:02-23:03, load 1.19-1.53, disk 32 GB). The stuck-handoff test prints
  "24 stuck handoff(s); Sim::check_no_loss added 0 violation(s)" (W6code-15 shown on the real simulator).
  Mutation: oracle with the instant rule -> `an_entity_stuck_in_a_handoff_fails_the_oracle` FAILS; restored (cmp OK).
  The carried-receipt test passes against G4's evidence-only code; its pre-fix failure is by reading (HEAD's branch
  called `refuse_receipt` for every error), not run.
- `cargo clippy --no-deps -p vn-it --all-targets -D warnings`: clean; `cargo fmt --check` vn-it/vn-cli/vn-seclog/
  vn-runtime-luau: clean. S1: `clippy --no-deps -p vn-idl -p vn-runtime-core -p vn-client-core`: clean.
- Still NOT run: S1's `vn-it --test m2_examples --test m2_demo -- --ignored` (binaries absent from `server`, disk 33 GB);
  clippy on vn-services / vn-server (in flux under G3/G4; their gates); the `security_lines` test inside the vn-server
  `children` binary (verified standalone with rustc --test instead); nightly.yml never executed on GitHub.
