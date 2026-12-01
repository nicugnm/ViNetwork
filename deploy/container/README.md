<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Container image: `vn-server` with its sandbox working

`Dockerfile` builds an OCI image that holds `vn-server` and `vn` on an empty root filesystem: only their ELF
dependency closure (glibc, libm, libgcc_s, libstdc++ and the loader), `/etc/passwd` and `/etc/group` with the world
user `vinetwork` (uid 10001, no login shell), and `/tmp`. There is no shell and no package manager. The build fails if
a binary needs any library outside the D10 allow-list (`tools/ci/dyn-deps.py`, ADR-0001 rev 4 §11).

The image runs one world: the supervisor plus its sandboxed children (ADR-0001 rev 4 §4 I5). The world directory is
the volume `/var/lib/vinetwork/world` (`$VN_DATA_DIR`).

## What the runtime must allow

The children sandbox themselves: Landlock, seccomp-bpf, no-new-privs, non-dumpable, parent-death signal. A container
cannot add any of these; the host kernel and the runtime's profile must let vn-server apply them. If any is missing,
the world fails closed: it stays on loopback and refuses public exposure (contracts TD4). It is never public without
them.

| Requirement | Why | Docker default | Kubernetes |
|---|---|---|---|
| Host kernel with Landlock enabled, ABI ≥ 3 (Linux ≥ 6.2, `landlock` in the `lsm=` list) | The TD4 barrier: Landlock or distinct uids. In a container all children share one uid, so Landlock is the barrier. Below ABI 3, `truncate(2)` is not mediated and vn-server refuses public exposure. | n/a (host) | n/a (node) |
| Syscalls `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` | the children's rulesets | allowed [CONFIRMED V34] | `RuntimeDefault`: containerd/CRI-O profile [ASSUMED: allowed; run the self-test Job] |
| `seccomp(2)` with `SECCOMP_FILTER_FLAG_TSYNC`, `prctl` (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE`, `PR_SET_PDEATHSIG`, `PR_SET_NAME`) | each child installs its own filter on every thread | allowed [ASSUMED] | same |
| `clone`/`fork`, `execve`, `setsid`, `socketpair`, `AF_UNIX`, `AF_INET`/`AF_INET6` | the supervisor re-executes itself per child over inherited Unix sockets; the edge serves UDP | allowed; `clone3` returns `ENOSYS` and glibc falls back to `clone` [CONFIRMED V34] | same |
| No added capabilities: `--cap-drop ALL` | vn-server needs none: Landlock and seccomp are unprivileged under no-new-privs | 14 default capabilities; drop them | `capabilities.drop: [ALL]` |
| `no-new-privileges` | allowed and harmless: vn-server sets it itself | `--security-opt no-new-privileges:true` | `allowPrivilegeEscalation: false` |
| Non-root user | contracts B10: one unprivileged OS user per world. vn-server does not need root. | image default `10001:10001` | `runAsNonRoot: true`, `runAsUser: 10001` |
| Read-only root filesystem plus a writable `/tmp` (tmpfs, mode 1777) | `self-test` and the children's scratch use `$TMPDIR` (default `/tmp`) | `--read-only --tmpfs /tmp:mode=1777` | `readOnlyRootFilesystem: true` plus `emptyDir: {medium: Memory}` at `/tmp` |
| A writable world volume owned by uid 10001, mode 0700 | `secrets/` 0700/0600, `data/`, `run/` (management socket) | named volume (inherits the image's directory) or a host directory prepared with `install -d -o 10001 -g 10001 -m 0700` | see `../k8s/README.md` (`fsGroupChangePolicy: OnRootMismatch`) |
| Memory and pids limits | B10: its own cgroup; one world cannot starve its neighbours | `--memory`, `--pids-limit` | `resources.limits.memory`; pids via the kubelet's `podPidsLimit` |
| Host Yama `kernel.yama.ptrace_scope ≥ 1` | S-YAMA (ptrace between same-uid processes); vn-server's children are also non-dumpable | n/a (host sysctl, not namespaced) | n/a (node) |

**Another uid** than 10001 needs its own image: `docker build --build-arg VN_UID=<uid> ...`. The build argument
sets the image's `/etc/passwd` and `/etc/group` entries and the owner of `/var/lib/vinetwork/world`, which a named
volume copies on first use. `vn deploy render compose|k8s --uid <uid>` warns about this.

**Never** run the world with `--privileged`, `--security-opt seccomp=unconfined`, `--cap-add SYS_ADMIN` or
`SYS_PTRACE`, `--pid host`, or a Docker socket mounted. Unconfined seccomp does not break vn-server's own sandbox, but
it removes the outer filter around the supervisor, which runs no seccomp filter of its own. `vn deploy lint` flags
these settings.

[ASSUMED] What else can make the self-test fail, and therefore keep the world off the internet:
- gVisor (`runsc`): Landlock is not implemented in its syscall layer.
- Kata or Firecracker: the guest kernel needs Landlock enabled.
- Rootless Docker or Podman: Landlock is unprivileged and should work; `deploy/container/selftest-rootfs.sh`
  exercises that shape (an unprivileged user namespace, no capabilities).

### PID 1

Run with an init (`docker run --init`, compose `init: true`), so that a minimal reaper is PID 1 and forwards
`SIGTERM`. vn-server as PID 1 also works [ASSUMED, not run]: it handles `SIGTERM`, reaps its own children, and the
children's parent-death check compares against the supervisor's pid whatever its number.

## Creating the world

The world is created once with `vn world init`. In production the offline root CA key must leave the host
(T4secu-13), so write it to removable or offline media, never into the volume:

```sh
docker volume create vn-world-a
docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v vn-world-a:/var/lib/vinetwork/world -v /media/offline:/offline \
  --entrypoint /usr/local/bin/vn vinetwork/vn-server:dev \
  world init a --profile production --root-key-out /offline/vn-world-a-root-ca.key.pem
```

Then edit `world.toml` in the volume, for example from an operator shell with the volume mounted. For players to
reach the world from outside the container, `[edge] bind` must be `0.0.0.0:47000` and `public = true`. That makes the
world public under TD4, which is exactly when the self-test gate applies. Once the world runs, run
`vn doctor --hosting --exposure` inside its container: `docker exec <container> /usr/local/bin/vn doctor --hosting
--exposure`. A separate `docker run` sees the volume but not the world's processes, cgroup or network sockets, so its
`hosting.cgroup`, `hosting.tenants` and `exposure.listeners` results say nothing about the running world.

## Proof

The self-test, with the same flags and runtime as the world, is the only proof that counts:

```sh
docker run --rm --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL \
  --security-opt no-new-privileges:true vinetwork/vn-server:dev self-test --json
```

It must exit 0, and its JSON must have `"public_refused": null`. Any other answer names the missing barrier.

## Verification status (2026-12-01)

Run on the Linux build host (WSL2 kernel 6.18, Landlock ABI 7, Yama 1) with debug builds of this tree:

- `docker build` and `docker run` have **not been run**: no container daemon is available to this task, and none was
  started. The image itself, the `rust:1.100.1-slim-trixie` tag [ASSUMED] and the runtime proof below are therefore
  unverified.
- `selftest-rootfs.sh` **passes**: it staged this image's root filesystem (9 files: the two binaries, glibc, libm,
  libgcc_s, libstdc++, the loader, passwd, group; no shell) and ran `vn-server self-test --json` chrooted into it as
  an unprivileged user in new user, mount and PID namespaces. Exit 0, `"public_refused": null`, children `ca`, `cm`,
  `store`, `auth`, `mgmt`, `edge`, `sim-0` with no failed check; every child had Landlock ABI 7 and seccomp with the
  arch guard, and edge and sim had the default-deny filter plus Landlock net and scope rules. That proves the layout,
  not a runtime's seccomp or AppArmor profile.
- `vn doctor --hosting --exposure` runs inside the same staged root filesystem (no shell, no host libraries) and its
  self-test passes there.
- hadolint 2.15.1 reports nothing (DL3008 is suppressed in the build stage with the reason written next to it);
  ShellCheck 0.9.0 reports nothing for both scripts; `vn deploy lint` (DL001-DL004) reports nothing.
- `../check.sh` repeats all of the static checks above.

Under a container's seccomp profile, `hosting.seccomp` in `vn doctor --hosting` warns that the process already runs
under an outer filter. In the same run, a passing `sandbox.self-test` (run as the doctor's child, under the same
filter) turns that into `ok`. So run the doctor with the self-test (the default) inside the world's container.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | multi-stage build: Rust builder, then `FROM scratch` |
| `Dockerfile.dockerignore` | the build context (`.git`, `target/`, `node_modules/` and fuzz outputs excluded) |
| `stage-rootfs.sh` | copies the binaries, their ELF closure, passwd/group and `/tmp` into the root filesystem |
| `selftest-rootfs.sh` | the container-layout smoke test without a container runtime |
