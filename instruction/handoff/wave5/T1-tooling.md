# T1-tooling — wave 5 running report (tooling-engineer)

Status: DONE (2026-12-01 10:50) — final report at the end

Owned paths: tools/vn-bot, tools/vn-cli (except `vn build`, R1-idl-sdk; C1-client's one config line in vn-bot),
tools/ci/**, tests/ci/**, .github/**. Target dir: `$HOME/.cache/vinetwork/target/t1-tooling` (vn-build WSL).

## Plan

1. vn-bot gwsim: `WallClock::Simulated` + mint tokens at the virtual time of each connect; regression test.
2. `vn restore` → `vn-server restore --data-dir <world> --from <archive>`; check `vn backup` end to end; test.
3. `vn new` vs plugin templates (decide; document).
4. `vn doctor` inline-secret checks of config files and argv (contracts §5.7); fixtures.
5. CI: deploy-validation step, five validators in install-tools.sh, ci.yml m2 mirrors.
6. vn-cli Windows: `vn-mgmt` as cfg(unix) target dependency; warning-free Windows `cargo check`.

## Progress

(updated per milestone)

### Item 1 — vn-bot gwsim clock and tokens: DONE (wave 5, T1-tooling)

- `tools/vn-bot/src/gwsim.rs`: `scfg.wall_clock = WallClock::Simulated`; `GatewayHost::mint_token(session, now_us, rng)`
  mints at `unix_at(now_us)` = start second + whole virtual seconds (one second ahead of the gateway's simulated wall,
  whose start reading is start − 1; the 2 s skew allowance covers the ceiling); new `GatewayHost::wall_source()`.
- `tools/vn-bot/src/vnnet.rs`: the runner mints at virtual 0 (every bot connects on the first frame).
- Regression tests (`tools/vn-bot/tests/gateway_seam.rs`):
  - `the_gateway_reads_token_expiry_on_the_virtual_clock` — FAILS with the old `Detect` (resolved to System, the
    stale token connects), passes with `Simulated`.
  - `a_bot_connecting_after_30_virtual_seconds_joins_with_a_fresh_token` — FAILS when tokens are minted at the start
    second (with `Simulated`), passes with per-connect minting.
- `cargo test -p vn-bot --test gateway_seam`: 7 passed, 0 failed (both reverts checked: 6 passed / 1 failed each).

### Item 2 — `vn restore` / `vn backup`: DONE (wave 5, T1-tooling)

- `tools/vn-cli/src/backup.rs`: `vn restore` now checks (archive is a regular file; world stopped = mgmt socket
  does not answer; `--from-live` is a directory; `world.toml` exists; `data/` is fresh = only empty directories plus
  `data/backups/`) and then runs `vn-server restore --data-dir <world> --from <archive> [--profile <p>]` (binary found
  like `vn dev`: `--server-bin`, `$VN_SERVER_BIN`, next to `vn`, `$PATH`); vn-server's log goes to stderr, its summary
  line is printed; exit 2 → usage error, other → failure (with "move the partial data dir aside"). `--from-live` passes
  its checks and is then TODO(M2) (exit 3): `vn-server restore` has no flag for an old data directory's marks.
- `vn backup`: messages updated (vn-mgmt serves `backup` since wave 4b); a `bad_args` refusal mentioning plaintext gets
  a `--plaintext` hint; on Windows the transport message is reported (was the generic TODO).
- New flags: `vn restore --profile`, `--server-bin`.
- Unit tests (backup.rs): `restore_runs_vn_server_restore_with_the_world_and_the_archive`,
  `fresh_data_holds_only_empty_directories_and_backups`, `restore_refuses_a_running_world_and_checks_its_inputs`,
  `restore_refuses_a_data_directory_that_is_not_fresh_without_running_vn_server`,
  `restore_runs_vn_server_restore_on_a_stopped_world_and_reports_its_summary` (fake vn-server script records argv),
  `restore_without_a_vn_server_binary_is_a_clear_failure`, `backup_against_a_world_that_does_not_serve_backup_is_a_todo`,
  `backup_copies_the_archive_the_world_wrote_after_checking_its_digest` (real vn-mgmt server, fake store backend that
  writes the archive; `--out`, no overwrite, plaintext refusal hint, digest mismatch).
- `cargo test -p vn-cli --bin vn -- backup admin`: 19 passed, 0 failed.
- `vn backup --out` now creates the copy 0600 (it was 0644 under umask 022 while the store writes 0600; the archive holds personal data); asserted in `backup_copies_the_archive_the_world_wrote_after_checking_its_digest`.
- End to end against a real dev world (debug `vn` + `vn-server`, vn-build): `vn world init e2e --profile dev` →
  `vn-server run --profile dev` → `vn backup` (refused: `bad_args ... pass plaintext` + hint, exit 1) →
  `vn backup --plaintext --out copy.vnbak` (27,136-byte signed archive, digest checked, copy identical, exit 0) →
  `vn restore` on the running world (refused, exit 1) → SIGTERM (exit 0) → `vn restore` into the old data dir (refused:
  not fresh, exit 1) → data moved aside, archive kept in `data/backups/` → `vn restore ... --profile dev`
  (`restored: 64 cells, snapshot … ms, SessionId floor 3456040000`, exit 0) → second `vn restore` refused (not fresh) →
  restored world starts, `vn admin status` tick 5,443,525 (ADR-0012 F8 advance), SIGTERM exit 0.

### Item 3 — `vn new` and the plugin templates: DONE (wave 5, T1-tooling) — decision: plugin-aware `vn new`

- Decision: `vn new plugin-rust|plugin-cpp` writes a **standalone project built against the located SDK**
  (`--sdk`, `$VN_SDK_DIR`, the checkout `vn` was built from) rather than hiding the plugin templates: it leaves a
  working project for an owner outside the repo, needs no change in `sdk/templates` (not my path), and keeps the
  generated files byte-equal to the WIT. `tools/vn-cli/src/template.rs` `adapt_plugin`: the in-repo relative SDK paths
  (`Cargo.toml` vn-plugin-sdk and vn-idl, `build.rs` `../../api`, `fuzz/Cargo.toml` vn-plugin-sdk, `CMakeLists.txt`
  `VN_ABI_DIR`) are rewritten to absolute SDK paths (each must match exactly once, else `vn new` fails: template
  drift is caught, never half-adapted); the Rust crate gets an empty `[workspace]` (standalone even under another
  workspace) and the SDK's `Cargo.lock` (tested versions, offline builds); no placeholder pass on plugin templates;
  without SDK sources `vn new` refuses and writes nothing. Next-step hints per kind; the copy stays the `acme-garage`
  example (renaming = rename the WIT package and regenerate, printed).
- No SDK version placeholders: the SDK crates are `publish = false`, so path dependencies to the SDK checkout are
  the only resolvable form until the M5 SDK channel ships packages.
- Tests: unit `plugin_templates_point_at_the_sdk_by_absolute_path`,
  `a_drifted_plugin_template_is_refused_instead_of_copied_half_adapted`, `plugin_templates_need_the_sdk_sources`;
  roundtrip `plugin_templates_become_standalone_projects_through_vn_new` (replaces `plugin_templates_copy_through_vn_new`)
  and ignored `plugin_projects_from_vn_new_build_and_test_outside_the_repository` (cargo test + cmake/ctest of both
  copies in a temp dir; new `tests/ci/exit-suites.sh plugins` step).
- `vn plugin fuzz`: not built (stays TODO(M3)); the copies carry the generated cargo-fuzz / libFuzzer targets.

### Item 4 — `vn doctor` inline secrets in config files and argv: DONE (wave 5, T1-tooling)

- New `tools/vn-cli/src/doctor/secrets.rs` (one rule set for config, environment and argv, `[INVENTED]` heuristics):
  key material = a PEM block other than certificates/public keys, an age secret key, a URL with a password, or a
  literal under a secret name (strong names — password, passphrase, private_key, secret_key, client_secret, api_key,
  access/auth/refresh/bearer token, signing_key, `secret` — any literal; weak words — key(s), token(s), secret(s),
  credential(s), seed, psk, hmac — an opaque literal ≥ 16 bytes). References pass (paths, `file:`/`secret:`/`env:`,
  `$VAR`, file names); descriptive names pass (`*_file`, `*_path`, `*_id`, `*_secs`, `public_*`, `*fingerprint*`, ...).
  Reports name file + key path / variable + line / pid + flag; never a value.
- Checks: `config.secrets` (TOML and `.env` files of the world dir outside `secrets/`, `data/`, `run/`, `offline/`,
  depth ≤ 3, ≤ 1 MiB; unparseable TOML scanned line by line) and `argv.secrets` (Linux: `/proc/<pid>/cmdline` of this
  world's vn-server processes and of this uid's vn-server processes without a world on the command line; `--flag=v`,
  `--flag v` for secret-named flags, `NAME=value` args, positional PEM/URL). Both FAIL (contracts §5.7 "vn doctor
  refuses them"). `env.secrets` now uses the same classifier (adds short `*PASSWORD*` values; certificates no longer
  count).
- Tests: `doctor::tests::inline_secrets_in_config_files_and_on_the_command_line_fail_and_are_never_printed` (real
  `vn world init` world + fixture `/proc`; passed `vn doctor` before this wave), `secrets::tests::*` (7: word split, name
  classes, references vs values, TOML key paths, `.env` + unparseable, argv flags, `shipped_config_files_scan_clean`
  over every TOML in deploy/ and sdk/), the fresh-world test now also requires `config.secrets` ok.
- `cargo test -p vn-cli --bin vn -- doctor`: 43 passed, 0 failed (before the shipped-files test was added).
- Not done here: `vn deploy lint` does not yet flag inline secrets in rendered compose/k8s/systemd files (possible
  DL rule reusing `secrets::classify`).

### Item 5 — CI: deploy validation, validators, m2 mirrors (in progress: final run pending)

- `tools/ci/install-tools.sh`: new `deploy-validators` (and each alone: `docker`, `docker-compose`, `hadolint`,
  `kustomize`, `kubeconform`), x86_64 Linux, SHA-256 pinned: Docker CLI 29.10.1 static tgz (`docker` only)
  `0616420…9962`, Compose v5.8.1 plugin `cf27133…d359`, hadolint 2.15.1 `c7187db…c507`, kustomize v5.8.3 tgz
  `cb9e311…cd61`, kubeconform v0.8.0 tgz `9bc2bff…7883` (the versions deploy/README.md was validated with). Sources:
  GitHub release API `digest` + the project's checksum file (compose/kustomize/kubeconform), docker's `.tgz.sha256`
  + my own download; hadolint has no published .sha256 for the asset: API digest + H5's installed binary (identical).
  Installs to `${VN_TOOLS_BIN:-~/.local/bin}` and `${DOCKER_CONFIG:-~/.docker}/cli-plugins`; version probe of the
  installed file; PATH-order note; no fallback off x86_64 Linux.
  Tested in vn-build: fresh install into scratch dirs (5 verified downloads; installed binaries byte-identical to H5's),
  second run "already installed", a tampered pin aborts with nothing installed, unknown tool refused (exit 1).
- `tools/ci/run-all.sh`: new step `deploy-validation` after arch-lint (both modes): `cargo build -p vn-cli -p
  vn-server` then `deploy/check.sh --strict --vn <target>/debug/vn --server <target>/debug/vn-server`. Missing
  validators (hadolint, docker, compose plugin, kustomize, kubeconform, shellcheck, systemd-analyze + stock units) →
  SKIPPED with a stderr WARNING (and `::warning` in Actions), or FAILED with `VN_CI_REQUIRE_DEPLOY=1`.
  shellcheck 0.9.0 (installed) and 0.11.0 (latest release, digest-verified download) clean over tools/ci/*.sh,
  tests/ci/*.sh and deploy/check.sh; 0.10.0's release assets carry no published digest, so that binary was not run.
- `.github/workflows/ci.yml` (tier0-linux): `~/.local/bin` on `GITHUB_PATH`; installs `deploy-validators`;
  `VN_CI_REQUIRE_DEPLOY=1`; `actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0` (tag → commit
  checked via two API endpoints) with Node 22.21.1 (vn-build's); steps `m2-service-turns` (`cargo test --locked -p
  vn-runtime-luau --test ts_runtime --test embedding`) and `m2-ts-fixtures` (vn-tsc build, then `build.mjs --check`),
  both `if: !cancelled()`; timeout 60 → 75 min. Parsed with PyYAML. Not run on GitHub (no push).
- `tests/ci/exit-suites.sh`: new `plugins` step (the ignored `vn new` plugin build test), in `all`.

### Item 6 — vn-cli on Windows (in progress)

- `vn-mgmt` moved to `[target.'cfg(unix)'.dependencies]` (all uses are cfg(unix)); `IO_TIMEOUT`, `to_value` are
  cfg(unix); `AdminError` allows dead code off Unix (only Usage/Unsupported are constructed there).
- Native Windows `cargo check -p vn-cli` (`C:/vncache/target/t1-win`): first run after the Cargo.toml change: the
  vn-mgmt warning gone, 3 dead-code warnings left (fixed above); re-check blocked by another agent's in-flight vn-bus
  edit (`missing field key in ServiceCall`, core/vn-bus/src/testing.rs:764) — retry pending.

### Status 10:30 — waiting on other agents' in-flight edits

- Since ~10:20 the workspace does not compile because of other streams' in-flight edits (vn-repl `OfferHeader.attempt`,
  then vn-bus initialisers; earlier vn-idl clippy `collapsible_match` in tools/vn-idl/src/lint.rs:1326). My final full
  `cargo test -p vn-bot -p vn-cli`, the Windows re-check and `run-all.sh --quick` wait for a green tree.
- Verified meanwhile: deploy/check.sh --strict with this build's vn + vn-server: 0 failed, 0 skipped (hadolint,
  shellcheck, compose config ×3, kustomize + kubeconform ×4, systemd-analyze ×2, vn deploy lint ×2, render ×3).
  m2 mirrors locally: `ts fixture: up to date`; `vn-runtime-luau` embedding 6 passed, ts_runtime 4 passed.
- Incident (mine, fixed): `wsl -- bash -lc '...'` expands `$VAR`/`$(...)` in an outer shell first, so a scratch
  download meant for /tmp landed in the repo root (`docker.tgz` 78 MB + `x/docker/docker`, verified by digest to be
  my download) — both deleted, plus two empty /tmp scratch dirs; no other file was touched (a `cp` into `/bin` was
  refused). All later WSL commands use script files.

## Draft: NEEDS, deviations, README notes (finalised in the final report)

- NEEDS: server-engineer — `vn-server restore --from-live <old data dir>` (feed `RestorePlan.live`), so
  `vn restore --from-live` (checked, then TODO(M2) today) can run.
- NEEDS: security-engineer — review `tools/vn-cli/src/doctor/secrets.rs` (name/value heuristics, `[INVENTED]`; Fail
  severity for config/argv; env rule now shared) and the `vn backup --out` 0600 change.
- NEEDS: scripting-engineer (sdk/templates owner) — `sdk/templates/README.md` lists only the three resource templates;
  plugin template READMEs give in-repo commands only; `plugin-rust/build.rs` comment "(default: this repository's
  sdk/api)" is rewritten to an absolute path by `vn new` (the comment stays): mention `vn new plugin-*` there.
- Follow-up (tooling, later wave): `vn deploy lint` rule for inline secrets in rendered compose/k8s/systemd files
  (reuse `doctor::secrets::classify`).
- README notes: `vn restore <archive>` now restores (stopped world, fresh `data/`; runs `vn-server restore`);
  `vn backup --plaintext [--out f]` works against a running world (copy 0600); `vn new plugin-rust|plugin-cpp
  <name>` writes a standalone plugin project against the local SDK checkout; `vn doctor` refuses inline secrets in
  config files and on vn-server command lines; CI runs `deploy/check.sh --strict` and the m2 TS-fixture/service-turn
  checks; `sh tools/ci/install-tools.sh deploy-validators`; `sh tests/ci/exit-suites.sh plugins`.

### Coordinator items (routed from R1-idl-sdk): DONE (wave 5, T1-tooling)

1. arch-lint W-AL005: `tools/ci/arch-lint.toml` `[canonical]`: `vn-storage` added to `packages` (it IS in contracts
   §4.1 core/; the list was stale); new `pending_contracts = [vn-idl-ir, vn-receipt, vn-seclog]` (shipping crates
   ahead of §4.1: accepted, and `arch-lint.py` names them on every run as "pending a contracts §4.1 entry (owner
   chief-architect)"); new `test_packages = [vn-it, vn-plugin-host-fixture, vn-receipt-vectors, vn-tsc-runner]`
   (test-only, exempt from the name check). The lint did not distinguish test/fixture crates before; now it also
   warns (W-AL005) when a shipping crate links a test-only crate through a normal or build edge (checked by injecting
   vn-cli → vn-it into real metadata: 1 warning; real tree: 42 crates, 0 violations, 0 warnings; `--self-test` PASS).
2. `tools/ci/run-all.sh` step `receipt-ts`: `node --test test/verify.test.ts` in sdk/receipt when Node ≥ 22.18 is on
   PATH (sdk/receipt engines); otherwise SKIPPED + stderr WARNING (+ `::warning`), or FAILED with
   `VN_CI_REQUIRE_NODE=1`; skipped entirely if sdk/receipt is absent. ci.yml: `VN_CI_REQUIRE_NODE=1` (setup-node
   22.21.1 runs before the gate). Local: 52 tests, 52 pass. shellcheck 0.9.0 and 0.11.0 clean; ci.yml parses.
- Incident (mine): a cleanup `rm -f /tmp/tmp*.json` in vn-build was broader than my one temp file; it could have
  removed another process's Python temp JSON in /tmp (transient files; nothing known to be affected).

### Late results (10:30+)

- Tree green again at 10:29. `cargo test -p vn-bot -p vn-cli`: vn-bot lib 36, gateway_seam 7, harness 7 passed;
  vn-cli unit 129 passed, roundtrip 11 passed + 1 ignored (the plugin build test, run separately: passed, ~29 s).
- Windows (native cargo, `C:/vncache/target/t1-win`): `cargo check -p vn-cli` and `--all-targets`: 0 warnings,
  after also gating `use std::time::Duration` on unix; target dir deleted (331 MB).
- `vn doctor` real binary (copy of the debug `vn`): fresh dev world → env/config/argv.secrets ok; inline
  `db_password` in world.toml → `FAIL config.secrets ... world.toml: plugins.acme-garage.db_password`, exit 1; a
  process `vn-server run --data-dir <w> --vn-token-key=<hex>` → `FAIL argv.secrets ... pid N (vn-server):
  --vn-token-key`; no value printed.

### `sh tools/ci/run-all.sh --quick` (10:35–10:36, target t1-tooling)

- passed: environment, toolchain-pin, ci-scripts, lint-selftests (arch-lint self-test PASS), spdx, d3dx9-include,
  receipt-ts (52 pass, 0 fail), cargo-deny, arch-lint (42 crates, 0 violations, 0 warnings: **AL003 is gone**;
  pending §4.1: vn-idl-ir, vn-receipt, vn-seclog). skipped: release-build, dyn-deps (--quick).
- FAILED: fmt (25 files of other streams' in-flight work: core/vn-bus, core/vn-repl, server/vn-ca, vn-cell-manager
  tests, vn-cell-worker, vn-gateway tests, vn-server, vn-services, tests/vn-it m2_primitives — none in my paths;
  `cargo fmt -p vn-cli -p vn-bot -- --check` clean), clippy / tests / deploy-validation (all stop on
  `vn-cell-manager` not compiling: `CellLeaseToken` vs `CellId` in server/vn-cell-manager/src/bus.rs, another stream's
  in-flight authority-protocol change). deploy/check.sh --strict itself passed earlier with this stream's binaries.
- A re-run is queued for when the workspace compiles again.

### `run-all.sh --quick` re-run on a compiling tree (10:45–10:48)

- passed: environment, toolchain-pin, ci-scripts, lint-selftests, spdx, d3dx9-include, receipt-ts (52/52),
  cargo-deny, arch-lint (0 violations, 0 warnings), **deploy-validation (deploy/check.sh: 0 failed, 0 skipped)**.
- FAILED, all outside my paths (other streams' in-flight work): fmt (20 files in server/vn-ca, vn-gateway tests,
  vn-server, vn-services, tests/vn-it m2_primitives); clippy (vn-server: `collapsible_if` roles/services.rs:761,
  `too_many_arguments` scripts/sim.rs:843); tests: nextest 291/1982 run, 290 passed, 1 failed
  (`vn-bus::proptest_codec samples_cover_the_catalogue`: catalogue type 0x2106 has no codec sample), then
  fail-fast cancelled the rest. My crates' full suites ran separately (all pass, above).

## FINAL REPORT (T1-tooling, wave 5)

| Item | State | Regression / verification tests |
|---|---|---|
| 1 gwsim clock + per-connect tokens | DONE (wave 5, T1-tooling) | `the_gateway_reads_token_expiry_on_the_virtual_clock`, `a_bot_connecting_after_30_virtual_seconds_joins_with_a_fresh_token` (each fails without its fix) |
| 2 `vn restore` → `vn-server restore`; `vn backup` e2e | DONE (wave 5, T1-tooling) | backup.rs 10 tests; real dev-world e2e (backup, refusals, restore, restart at tick 5,443,525) |
| 3 `vn new` plugin templates | DONE (wave 5, T1-tooling): plugin-aware `vn new` (standalone project against the SDK) | `plugin_templates_become_standalone_projects_through_vn_new`, `plugin_projects_from_vn_new_build_and_test_outside_the_repository` (ignored; passed), 3 unit tests; `vn plugin fuzz` NOT DONE (not cheap; stays TODO(M3)) |
| 4 `vn doctor` config/argv secrets | DONE (wave 5, T1-tooling) | `inline_secrets_in_config_files_and_on_the_command_line_fail_and_are_never_printed`, 7 `secrets::tests`, real-binary run |
| 5 CI deploy validation, validators, m2 mirrors | DONE (wave 5, T1-tooling); ci.yml not run on GitHub (no push) | install-tools fresh/idempotent/tamper runs; deploy-validation passed inside run-all; mirrors pass locally; shellcheck 0.9.0 + 0.11.0 clean |
| 6 vn-cli on Windows | DONE (wave 5, T1-tooling) | native `cargo check -p vn-cli` (+ `--all-targets`): 0 warnings |
| + arch-lint W-AL005 lists | DONE | 0 violations, 0 warnings; injected-edge check |
| + receipt-ts CI step | DONE | 52/52 in run-all |
