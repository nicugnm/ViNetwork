<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Hosting guide

How to run ViNetwork worlds on any host: one PC, bare metal, a VM, containers, Kubernetes (D3: host-agnostic, no
provider recommendations). The framework runs worlds; what a world does, which database it uses and how it is
administered are the owner's decisions (D11).

> **Readiness (2026-12-01).** Do not expose a world to the internet yet. The wave-3 security review left open
> findings that matter for public worlds (instruction/handoff/wave3.md: W3secu-1 session lifecycle at `/join`,
> W3code-1 and W3code-2 clock handling). Wave 4 is working on them, but its fixes have not been reviewed yet (see
> `instruction/handoff/` for the current state). Off-site relays, the web pool and the network management API
> (ADR-0007, required before any public M3 world, contracts §5.18) do not exist yet. Everything below already
> applies to LAN and staging worlds, and `vn doctor` checks it.

## 1. Pick a shape

| Shape | Use | Artefacts |
|---|---|---|
| One PC, loopback | development (`vn dev`) | `../examples/single-pc/` |
| One host, systemd | a cluster of one on bare metal or a VM | `../systemd/` |
| One host, container | the same in Docker or another OCI runtime | `../container/`, `../compose/` |
| Kubernetes | the same as a single-replica StatefulSet | `../k8s/` |
| Many worlds on one host | hosting providers, communities | section 4 |
| Distributed world | `vn-server run --roles ... --join ...` | not packaged yet (needs `vn cluster enroll`, M3) |

A world is always one site and one supervisor per host (contracts §3.2). Never run two copies of one world directory.

## 2. Before a world goes public

A world is **public** as soon as the internet reaches it by any path: a non-loopback listener, a relay link or a port
forward (contracts TD4). vn-server opens public listeners only after every edge and script child has passed its
sandbox self-test. These are the things to get right first; `vn doctor --hosting --exposure` checks each one.

| # | Requirement | Check |
|---|---|---|
| 1 | Linux with Landlock ABI ≥ 3 (Linux ≥ 6.2, `landlock` in `lsm=`), or distinct uids per child | `sandbox.landlock`, `sandbox.self-test` |
| 2 | `kernel.yama.ptrace_scope` ≥ 1 (`../systemd/90-vinetwork.conf`) | `hosting.ptrace` |
| 3 | Seccomp filter mode in the kernel; a container profile that allows `seccomp`, `prctl` and `landlock_*` | `hosting.seccomp`, `sandbox.self-test` |
| 4 | One unprivileged OS user per world: no login shell, no `sudo`/`wheel`/`docker`/`lxd`/`disk` membership, running nothing else | `hosting.uid`, `hosting.groups`, `hosting.tenants` |
| 5 | The world directory on a native Linux filesystem (not a Windows drive, FAT, NTFS or SMB); parents not writable by others | `hosting.fs`, `world.dir` |
| 6 | `secrets/` directories 0700 and files 0600; no private key elsewhere in the world directory; the root CA key offline | `hosting.secrets`, `perm.*`, `root-key` |
| 7 | No key material in the environment, config or argv (contracts §5.7) | `env.secrets` |
| 8 | Its own cgroup with memory and pids limits (contracts B10) | `hosting.cgroup` |
| 9 | Only the configured listeners beyond loopback; metrics and management stay local (contracts §5.18) | `exposure.listeners`, `exposure.bind` |
| 10 | `front` certificates from the operator's PKI or ACME DNS-01 only; never port 80 | `exposure.front` |
| 11 | CAA on the front's name: `issue "<ca>; accounturi=<account>; validationmethods=dns-01"` (RFC 8657) | `exposure.caa` |
| 12 | Game relays never in DNS; the site's own address never in DNS; web relays disjoint from game pools | `exposure.dns`, `exposure.relays` |
| 13 | Direct egress paths known and, where possible, routed through a relay (RES-9) | `exposure.egress` |

`vn doctor` exits 1 when any check fails. Warnings are judgement calls the operator should read. Run it as the world's
user, on the host or in the container the world runs in:

```sh
sudo -u vn-a vn --data-dir /srv/vinetwork/a doctor --hosting --exposure
```

## 3. Describe the topology: `<world>/deploy.toml`

`vn doctor --exposure` needs facts that a world's own configuration does not hold: which addresses are the site's, where
the relays are, which DNS name serves `/join`, how its certificate is obtained. `deploy.toml` in the world directory
records them, and the checks read the DNS zone exports it names offline: no lookups, no network. vn-server never
reads this file. Schema (format 1, [INVENTED]; the M3 relay configuration will replace the `[[relay]]` part):

| Key | Meaning |
|---|---|
| `format = 1` | required |
| `[site] addresses` | addresses at which the internet reaches the site's own hosts (the host, or the NAT in front of it) |
| `[front] domain` | the HTTPS name of `/join` |
| `[front] certificates` | `"acme-dns-01"` (CAA must pin account and method) or `"operator-pki"` (CAA should forbid public CAs: `issue ";"`) |
| `[front] acme_account_uri` | the ACME account URI CAA must name |
| `[egress] via_relay` | outbound HTTP leaves through a relay instead of the site address (M3) |
| `[dns] zone_files` | RFC 1035 zone exports, relative to the world directory; `$INCLUDE` is refused |
| `[[relay]] id, address, pool` | each relay; `pool` is `main`, `probation`, `reserve` (game, contracts T6) or `web` (TCP 443, T11) |

A complete example with its zone file is in `../examples/one-host-public/`.

## 4. Many worlds on one host (contracts B9, B10)

Worlds of different operators never share a process, a cell manager, a CA or a bus. On one host, each world gets:

- **its own OS user** (`vn-<world>`, no login shell, no privileged group), or its own container or VM;
- **its own directory** (`/srv/vinetwork/<world>`, 0700), data, secrets and caches; nothing shared between worlds
  (no shared Luau or bundle caches, no shared `/tmp`: `PrivateTmp=yes` or a container tmpfs);
- **its own cgroup** with `MemoryMax` and `TasksMax` (`vn-world@<world>.service`) or container limits;
- **its own ports**; a world's edge is one UDP port, its front one TCP port.

`hosting.tenants` fails when one uid runs two worlds and warns when it runs anything else. `hosting.groups` fails for
root-equivalent groups. The host's own administrators are outside this model: whoever is root on the host controls
every world on it (threat model A9).

## 5. Keys, certificates and backups

- **Root CA key:** created by `vn world init --root-key-out <offline path>` and needed only to issue a new
  intermediate (every 90 days by default [INVENTED]). Keep it offline; `vn doctor` fails a production world that
  holds a private key outside `secrets/`. Procedures: `../../docs/runbooks/`.
- **Front certificates:** `secrets/front/chain.pem` and `key.pem` (0600). A production front without them does not
  start (contracts T11).
- **Backups:** `vn backup` and `vn restore` wait for the server-side API (`../../docs/runbooks/restore.md`).

## 6. Container and Kubernetes specifics

`../container/README.md` lists exactly what the runtime must allow for the sandbox to work, and the self-test command
that proves it on a given runtime. In short: host kernel with Landlock, the default seccomp profile (never
`unconfined`), no capabilities, non-root, read-only root plus a tmpfs `/tmp`, memory and pids limits.
`vn deploy lint` flags settings that break this (`privileged`, `seccomp=unconfined`, added capabilities, host
namespaces, a root user, writable root filesystem).

Run `vn doctor --hosting --exposure` inside the world's running container (`docker compose exec`, `kubectl exec`),
with its self-test (the default). Under the runtime's seccomp profile, `hosting.seccomp` reports an outer filter; a
passing `sandbox.self-test` in the same run proves that filter lets the children sandbox themselves, and the check
is `ok`. Without that pass it stays a warning.

`../check.sh` runs the offline checks of every file in `deploy/`: hadolint, ShellCheck, `docker compose config`,
kustomize with kubeconform, and `systemd-analyze verify`. With `--vn`, it also checks the overlays `vn deploy render`
writes.
