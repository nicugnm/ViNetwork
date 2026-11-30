<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# deploy/: hosting artefacts (contracts §4.1, §5.15; ADR-0001 rev 4 §8)

Generic, provider-free (D3) ways to run a world. Start with the hosting guide.

| Path | What | Verified (2026-11-30) |
|---|---|---|
| `hosting/README.md` | the hosting guide: shapes, the public-exposure checklist, `deploy.toml`, many worlds on one host | n/a |
| `container/` | OCI image (`FROM scratch` plus the ELF closure), its runtime requirements, a container-layout self-test | layout self-test (`selftest-rootfs.sh`) reported passing by an earlier, interrupted run of this task, not re-run since; `docker build` not run (Docker daemon stopped, starting it needs root) |
| `compose/` | one world under Compose | `docker compose config` accepts it; `up` not run |
| `k8s/` | single-replica StatefulSet, Services, NetworkPolicy, self-test Job, kustomization | `kubectl kustomize` builds it and `kubectl create --dry-run=client` accepts the StatefulSet and the Job; not applied to a cluster |
| `systemd/` | `vn-world@.service` template, Yama sysctl | `systemd-analyze verify` passes, `security --offline` rates 2.8 OK; self-test under its hardening partly run (see its README) |
| `windows-service/` | notes: a Windows world is never public yet; no SCM support in vn-server | not run |
| `examples/` | example topologies (`deploy.toml` plus zone export) | checked by vn-cli tests |

The "Verified" column records what an earlier run of this task observed. The wave-4 run that followed could not
re-run any of it: the build host's Linux disk was read-only and returned I/O errors for the whole session. No
`cargo test`, `docker`, `kubectl` or `systemd-analyze` result here is newer than that earlier run.

Tools:
- `vn doctor --hosting --exposure`: checks the host and the topology (`tools/vn-cli/src/doctor/`).
- `vn deploy render <systemd|compose|k8s>`: writes a world's overlay for these manifests from its `world.toml`.
- `vn deploy lint [path...]`: flags settings in these files, or in your copies of them, that break the sandbox or
  the TD4 assumptions.
- Runbooks: `../docs/runbooks/`.
