# H5-deploy-doctor — final report (tooling-engineer, wave 4b, 2026-12-01)

Status: DONE. The hosting and operations tooling works and is verified on Linux. Not done: the container image was
never built or run (no daemon), and nothing was started under systemd or Kubernetes (no such host).

## Result

- **`vn doctor --hosting`**: checks the world's uid (fails for root, warns on a login shell), privileged groups,
  other tenants (B10: a second world under the same uid fails), a filesystem that ignores Unix modes and writable
  parents, exact secret modes (0700 dirs, 0600/0400 files), Yama `ptrace_scope >= 1`, seccomp, and cgroup v2
  memory/pids limits. The Landlock ABI check (`sandbox.landlock`) and the vn-server self-test run on every
  `vn doctor`.
- **`vn doctor --exposure`**: checks the front (port 80 fails; a production front needs a certificate), the running
  world's listeners beyond loopback, relay pools (web pool must be disjoint from the game pools; no off-site relay
  warns), direct egress paths (RES-9), DNS (game relays and site addresses must not appear) and CAA (accounturi plus
  dns-01). DNS and CAA are read offline from the zone exports named in `<world>/deploy.toml`.
- **`vn deploy render <systemd|compose|k8s>`** writes a world's overlay from its `world.toml`. **`vn deploy lint`**
  flags settings that break the sandbox. Bare `vn deploy` (the resource rollout) stays `TODO(M3)`.
- **`deploy/`**: a `FROM scratch` OCI image, Compose, Kubernetes base plus self-test Job, a systemd template plus a
  Yama sysctl, Windows notes, the hosting guide and an example topology. New: **`deploy/check.sh`** runs every offline
  validator (`--strict` for CI).
- **Runbooks** in `docs/runbooks/`: restore, key rotation, CA compromise, incident response, rolling upgrade.
  Re-checked against today's tree; every step is marked "works today" or "gap".
- **The sandbox in the container:** the staged image root filesystem runs `vn-server self-test` with every child
  sandboxed (see Verified). `deploy/container/README.md` lists exactly which syscalls, profile settings, kernel
  settings and uid/filesystem rules the runtime must allow.

## Fixes in wave 4b (on top of the dead attempt's work)

| Fix | Regression test |
|---|---|
| `vn doctor` panicked when any environment variable was not UTF-8 (`std::env::vars()`); it now reads `vars_os()` and reports names lossily | `doctor::tests::doctor_runs_with_a_non_utf8_variable_in_its_environment` (re-runs the test binary with a non-UTF-8 variable; it fails with the old call, panic in `std/src/env.rs`) and `a_non_utf8_environment_is_read_not_a_panic` |
| `hosting.seccomp` always warned inside containers; it is now ok when the self-test passed under the same outer filter in the same run | extended `hosting::tests::seccomp_without_errno_fails_and_an_outer_filter_warns` |
| `vn deploy render compose/k8s --uid` other than 10001 silently produced a world whose volume and passwd/group entries belong to another uid; it now warns that a matching `--build-arg VN_UID` image is needed | extended `render::tests::k8s_overlay_patches_ports_image_uid_and_front` |
| `selftest-rootfs.sh` printed a staging line ahead of its JSON on stdout | verified by parsing its stdout as JSON |
| hadolint DL3008 (unpinned apt in the build stage) | suppressed with the reason written next to it; hadolint clean |
| k8s README claimed `vn doctor` sees the pod's `podPidsLimit` (it cannot: parent cgroup); compose README used `run` instead of `exec` for the doctor | docs |
| 4 clippy errors, rustfmt drift in all 10 files; Unix-only helpers gated for non-Unix builds; systemd render tests gated to Unix | clippy and fmt clean |

T4secu-13 (vn-cli half): `root-key` check present and tested (`a_fresh_dev_world_reports_the_root_key_and_a_production_world_fails_on_it`).
W3secu-8: the dev `--lan` warning is present and tested (`a_dev_world_beyond_loopback_warns_that_one_process_has_no_barrier`).

## Changed

- `tools/vn-cli/src/doctor.rs`, `tools/vn-cli/src/doctor/{cert,dns,exposure,host,hosting}.rs`,
  `tools/vn-cli/src/deploy.rs`, `tools/vn-cli/src/deploy/{lint,render,topology}.rs`. `tools/vn-cli/src/main.rs` keeps
  the dead attempt's registration of `deploy` and the `doctor` flags; I did not change it in 4b. The coordinator's
  WIP commit `7d57d97` already contains these vn-cli files.
- Uncommitted: `deploy/check.sh` (new), `deploy/README.md`, `deploy/container/{Dockerfile,README.md,selftest-rootfs.sh}`,
  `deploy/compose/README.md`, `deploy/k8s/README.md`, `deploy/systemd/README.md`, `deploy/hosting/README.md`,
  `deploy/windows-service/README.md`, `docs/runbooks/{README,incident-response,key-rotation,restore,rolling-upgrade}.md`.

## Verified (vn-build, final pass at 05:0x on 2026-12-01; real output)

- `cargo fmt -p vn-cli --check`: exit 0.
- `cargo clippy -p vn-cli --no-deps --all-targets -- -D warnings`: exit 0. `--no-deps` because vn-idl (another
  workstream, in progress) fails clippy as a dependency.
- `cargo test -p vn-cli`: the `vn` unit tests pass 110/110 (55 of them doctor/deploy). `tests/roundtrip.rs`: 9 pass,
  **1 fails**: `every_template_and_example_has_a_round_trip`, because `sdk/templates/plugin-cpp` and `plugin-rust`
  (not mine) have no round trip. The TypeScript round trips are skipped (vn-tsc not built in this target dir).
- `python3 tools/ci/spdx-check.py`: 882 files, 0 violations.
- `deploy/check.sh --strict --vn ... --server ...`: 0 failed, 0 skipped, using hadolint 2.15.1, ShellCheck 0.9.0,
  docker compose v5.8.1 (no daemon contacted), kustomize v5.8.3, kubeconform v0.8.0 and systemd-analyze 255:
  - Dockerfile: hadolint clean.
  - Both scripts: ShellCheck clean.
  - `compose config` accepts compose.yaml, compose.yaml + front, and a rendered `.env`.
  - kustomize + `kubeconform -strict`: base 4/4 valid, Job 1/1 valid, rendered overlay 5/5 valid (port 47123, front
    47443, uid 20001, 2G, digest).
  - `systemd-analyze verify` passes for the template and a rendered drop-in; `security --offline` rates both 2.8 OK.
  - `vn deploy lint`: 0 findings in deploy/ and in the rendered files.
- `deploy/container/selftest-rootfs.sh` with debug builds: exit 0, `"public_refused": null`. The staged image root
  filesystem had 9 files and no shell. Children `ca`, `cm`, `store`, `auth`, `mgmt`, `edge`, `sim-0` had 0 failed
  checks, all with Landlock ABI 7 and seccomp with the arch guard; edge and sim also had the default-deny filter.
- Live `vn doctor --hosting --exposure` (self-test included):
  - On a public production scratch world on this host: the self-test passes (7 children).
  - `hosting.tenants` correctly **fails**: another wave-4 agent's world (H1a-clock) runs under the same uid `vn`.
  - `exposure.front` correctly fails: no front certificate.
  - Inside the staged image root filesystem the doctor runs with no shell or host libraries.
  - Against a running loopback world: `exposure.listeners` and `hosting.cgroup` read the live processes (WSL has no
    cgroup limits, so it warns).
- **Not run:**
  - `docker build` or `docker run` of the image: no daemon, and none was started.
  - `kubectl apply` or the self-test Job on a cluster.
  - The unit started as a system service, or `vn-server self-test` under the unit's hardening: the build host has no
    systemd.
  - Any Windows build.

## Assumptions / Unknowns (not game facts; nothing added to 04-open-questions.md, which is not my path)

- [ASSUMED] the `rust:1.100.1-slim-trixie` builder tag exists. [ASSUMED] containerd/CRI-O `RuntimeDefault` allows
  `landlock_*`, `seccomp` and `prctl` (the self-test Job is the proof). [ASSUMED] the init-shim names and the
  distribution group names used by `hosting.*`.
- [UNKNOWN] whether the self-test passes under the systemd unit's full option set; an earlier attempt saw 5 of 7
  children start before its disk failed.
- [INVENTED] the `deploy.toml` format 1 and the default limits (8G memory, 4096 tasks), as already labelled in the
  files.
- Gaps found and **not** closed:
  - Contracts §5.7 says `vn doctor` refuses secrets inline in config and argv; only the environment is checked
    (`env.secrets`).
  - §3.2 `isolation.scripts = "in-process"` has no config key in vn-server, so the doctor cannot report it.

## Tools installed in user space (vn-build, checksums verified, each download in its own directory)

`~/.local/bin/{docker,hadolint,kustomize,kubeconform}` and `~/.docker/cli-plugins/docker-compose`. hadolint is
GPL-3.0: it is an external dev tool only, like the already-installed shellcheck, and is never vendored or linked.
The Docker Desktop shim on the Windows PATH was not used. Scratch data is in `~/.cache/vinetwork/h5-validate`, and the
target dir is `~/.cache/vinetwork/target/H5-deploy-doctor`. C: has 42 GB free.

## User-facing notes for README.md (orchestrator)

- M3 hosting tooling is **partial**:
  - Done: `vn doctor --hosting/--exposure`, `vn deploy render systemd|compose|k8s`, `vn deploy lint`, `deploy/`
    artefacts, `deploy/check.sh` and the five runbooks.
  - Not run: the image build and run, a cluster, a systemd host.
  - Not implemented: bare `vn deploy` (resource rollout, M3) and the intermediate-CA renewal command.
- Quickstart line: `vn --data-dir <world> doctor --hosting --exposure`; `deploy/check.sh --strict --vn <vn> --server <vn-server>`.

## NEEDS

NEEDS: chief-architect — route to the owner of `tools/vn-cli/src/admin.rs`: the `#[cfg(not(unix))]` `Admin` stub lacks `reload` (should return `AdminError::Unsupported(Self::MSG)` like the others), so `vn` does not build on Windows; my doctor/deploy code is cfg-gated, but no Windows build has been run.
NEEDS: chief-architect — route to the plugin-host workstream: `sdk/templates/plugin-cpp` and `plugin-rust` need entries in `TEMPLATES` and round trips in `tools/vn-cli/tests/roundtrip.rs` (`every_template_and_example_has_a_round_trip` fails).
NEEDS: chief-architect — CI owner: run `deploy/check.sh --strict --vn <vn> --server <vn-server>` from `tools/ci/run-all.sh` and install the five validators in CI (versions above).
NEEDS: chief-architect — a host with a container daemon, a Kubernetes node and a systemd host (human or infra) for the `docker build` + `docker run ... self-test --json` proof, the self-test Job and the unit-level self-test.
NEEDS: chief-architect — tooling-engineer follow-up: `config.secrets`/`argv.secrets` checks in `vn doctor` (contracts §5.7); server-engineer: the §3.2 `isolation.scripts` key and `--no-supervisor`/SCM support; network-architect: replace the [INVENTED] `[[relay]]` part of `deploy.toml` with the M3 relay pool configuration.
