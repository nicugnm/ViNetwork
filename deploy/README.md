<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# deploy/: hosting artefacts (contracts §4.1, §5.15; ADR-0001 rev 4 §8)

Generic, provider-free (D3) ways to run a world. Start with the hosting guide.

| Path | What | Verified (2026-12-01, Linux build host, no container daemon) |
|---|---|---|
| `hosting/README.md` | the hosting guide: shapes, the public-exposure checklist, `deploy.toml`, many worlds on one host | n/a |
| `container/` | OCI image (`FROM scratch` plus the ELF closure), its runtime requirements, a container-layout self-test | hadolint clean; `selftest-rootfs.sh` passes (every child sandboxed, `"public_refused": null`); `vn doctor` runs inside the staged root filesystem. **`docker build` and `docker run` not run** (no daemon) |
| `compose/` | one world under Compose | `docker compose config` accepts the files and a rendered `.env`; `up` not run |
| `k8s/` | single-replica StatefulSet, Services, NetworkPolicy, self-test Job, kustomization | `kustomize build` plus `kubeconform -strict` accept the base, the Job and a rendered overlay; not applied to a cluster |
| `systemd/` | `vn-world@.service` template, Yama sysctl | `systemd-analyze verify` passes for the template and a rendered drop-in; `security --offline` rates 2.8 OK; not started as a service (no systemd on the build host) |
| `windows-service/` | notes: a Windows world is never public yet; no SCM support in vn-server | not run |
| `examples/` | example topologies (`deploy.toml` plus zone export) | checked by vn-cli tests |
| `check.sh` | runs every offline check above (`--strict` for CI, `--vn`/`--server` for the rendered overlays) | passes with hadolint 2.15.1, ShellCheck 0.9.0, Compose 5.8.1, kustomize 5.8.3, kubeconform 0.8.0, systemd 255 |

```sh
deploy/check.sh --strict --vn target/debug/vn --server target/debug/vn-server
```

Tools:
- `vn doctor --hosting --exposure`: checks the host and the topology (`tools/vn-cli/src/doctor/`).
- `vn deploy render <systemd|compose|k8s>`: writes a world's overlay for these manifests from its `world.toml`.
- `vn deploy lint [path...]`: flags settings in these files, or in your copies of them, that break the sandbox or
  the TD4 assumptions.
- Runbooks: `../docs/runbooks/`.
