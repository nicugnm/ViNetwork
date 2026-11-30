# H5-deploy-doctor — running report (tooling-engineer, wave 4b)

Status: IN PROGRESS (2026-12-01). This file is updated after each milestone.

## State found (start of wave 4b)

- Untracked WIP from the dead wave-4 attempt: `deploy/` (container, compose, k8s, systemd, windows-service, examples,
  hosting), `docs/runbooks/` (README, restore, key-rotation, ca-compromise, incident-response, rolling-upgrade),
  `tools/vn-cli/src/{deploy.rs,deploy/{lint,render,topology}.rs,doctor/{cert,dns,exposure,host,hosting}.rs}`;
  modified `tools/vn-cli/src/{doctor.rs,main.rs}`.
- Milestone 1 (Linux build of the WIP as found): `cargo build -p vn-cli --all-targets` clean; `cargo test -p vn-cli`
  unit tests 108 passed (53 of them doctor/deploy); `cargo fmt --check` fails on all 10 of my files; clippy
  (`--no-deps`) 4 errors in my files (redundant guard, 2x manual is_multiple_of, complex type).
- Not mine but seen: `tests/roundtrip.rs every_template_and_example_has_a_round_trip` fails because
  `sdk/templates/plugin-cpp` and `plugin-rust` (another wave-4 workstream) have no round trip; vn-idl (in progress
  elsewhere) fails clippy, so vn-cli clippy runs with `--no-deps`.
- Windows: the `#[cfg(not(unix))] Admin` stub in `tools/vn-cli/src/admin.rs` lacks `reload` (not my path).

## Validators installed in user space (vn-build, checksums verified)

docker CLI 29.10.1 (static), docker compose v5.8.1, hadolint 2.15.1 (GPL-3.0, external dev tool only, like
shellcheck), kustomize v5.8.3, kubeconform v0.8.0 in `~/.local/bin` and `~/.docker/cli-plugins`. No daemon is used
(`DOCKER_HOST` points at a nonexistent socket in every run). The Docker Desktop shim on the Windows PATH is not used.

## Plan / progress

1. [done] Build, review each doctor/deploy module against vn-server (front cert paths, grants shape, self-test JSON,
   issuance log name, security event names, VN_DATA_DIR/VN_LOG).
2. [in progress] Fixes: clippy findings; `std::env::vars()` panics on non-UTF-8 environment (doctor); a non-default
   `--uid` for compose/k8s needs a matching image build; Unix-only helpers gated for non-Unix builds.
3. Validate: hadolint, shellcheck, `docker compose config`, kustomize + kubeconform (base and rendered overlay),
   `systemd-analyze verify`/`security --offline`, container-layout self-test (`selftest-rootfs.sh`).
4. Update READMEs' verification sections with today's real results; runbooks consistency.
5. fmt, clippy -D warnings, tests; final report.
