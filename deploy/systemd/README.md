<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# systemd (bare metal, VMs, a single PC)

`vn-world@.service` runs one world per instance: `vn-world@a.service` is the world `a` in `/srv/vinetwork/a`, as the
user `vn-a`. The supervisor runs under systemd, which restarts the world if the supervisor dies (ADR-0001 rev 4 §4
I5). The supervisor restarts its own children.

## Install one world

```sh
# Once per host: binaries, the Yama setting, and the parent directory.
install -m 0755 vn-server vn /usr/local/bin/
install -m 0644 deploy/systemd/90-vinetwork.conf /etc/sysctl.d/ && sysctl --system
install -m 0644 deploy/systemd/vn-world@.service /etc/systemd/system/
install -d -m 0755 -o root -g root /srv/vinetwork

# Once per world: its own system user with no login shell, and its directory (contracts B10).
useradd --system --user-group --no-create-home --home-dir /srv/vinetwork/a --shell /usr/sbin/nologin vn-a
install -d -m 0700 -o vn-a -g vn-a /srv/vinetwork/a
# The root CA key goes to offline media, never into the world directory (production requires --root-key-out).
sudo -u vn-a vn world init a --dir /srv/vinetwork/a --root-key-out /media/offline/vn-a-root-ca.key.pem
sudo -u vn-a vn --data-dir /srv/vinetwork/a doctor --hosting --exposure
systemctl daemon-reload && systemctl enable --now vn-world@a.service
```

`vn --data-dir /srv/vinetwork/a deploy render systemd --out .` writes a drop-in
(`vn-world@a.service.d/10-world.conf`) with this world's memory and task limits. Copy it to `/etc/systemd/system/`.

## What the unit does and does not do

- **Kept for vn-server's sandbox:** no `SystemCallFilter=`. The children install default-deny allow-lists
  themselves; a unit filter would also have to allow `seccomp`, `prctl` and `landlock_*`, or the self-test refuses
  public exposure. `NoNewPrivileges=yes` and `RestrictNamespaces=yes` are compatible: vn-server sets the first itself
  and its children must not create namespaces anyway.
- **Outer layer:** an empty capability set, `ProtectSystem=strict` with only the world directory writable,
  `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible` (other users' processes are hidden), native syscall
  architecture only, `UMask=0077`.
- **Limits:** `MemoryMax=8G`, `TasksMax=4096` [INVENTED defaults]. The world gets its own cgroup under
  `system-vn\x2dworld.slice`; `vn doctor --hosting` reports the effective limits of the running world.
- **Kernel:** Landlock must be enabled at boot (`landlock` in `lsm=`; check `/sys/kernel/security/lsm`), at ABI 3 or
  later for public exposure. Without it the world stays on loopback.

## Verification status (2026-11-30)

- `systemd-analyze verify` (systemd 255) passes for `vn-world@a.service` when `ExecStart` names an existing
  `vn-server`. `systemd-analyze security --offline=yes` rates it 2.8 "OK".
- `vn-server self-test --json` was run under the unit's settings through the user manager (`systemd-run --user`
  with the `[Service]` options above except `User=`, `SecureBits=` and `ReadWritePaths=`, and with
  `ProtectHome=read-only` so the binary in a home directory stays reachable). `ca`, `cm`, `store`, `auth` and `mgmt`
  started with every barrier and `selftest_failed=[]`. The run did **not** finish: the build host's root filesystem
  went read-only (an I/O error from its virtual disk) while the edge was starting. So the edge and `sim-N` under these
  settings, and the final `"public_refused": null`, are **not verified**.
- The unit has **not** been started as a system service on a host.
- The wave-4 run could not finish the interrupted self-test either: the build host's disk stayed read-only.

The proof on a real host, as root:
`systemd-run --wait --pipe -p User=vn-a -p NoNewPrivileges=yes -p RestrictNamespaces=yes ... vn-server self-test --json`
with the remaining `[Service]` options of the unit.
