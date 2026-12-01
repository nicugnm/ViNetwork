<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Windows service notes

**Status (2026-12-01): a Windows world is never public, and vn-server cannot yet run as a Windows service.**

- The I5 sandbox on Windows (an AppContainer or restricted token per child, job objects; ADR-0001 rev 4 §4 I5
  *Windows*) is `TODO(M2)`. On Windows, vn-server's self-test fails closed and the world refuses public exposure
  (contracts TD4). Use Windows for development and LAN tests only; host public worlds on Linux.
- vn-server does not implement the Service Control Manager protocol (`StartServiceCtrlDispatcher`, `SERVICE_RUNNING`,
  stop requests). The SCM stops a program that never reports `SERVICE_RUNNING` [ASSUMED: after its start timeout, 30 s
  by default]. Contracts §3.2 lets a core or edge node run "under systemd or the Windows SCM with `--no-supervisor`";
  neither that flag nor SCM support exists yet (NEEDS server-engineer).
- None of this has been run on Windows in this change; every Windows fact below is [ASSUMED] from the platform's
  documented behaviour and must be re-checked once vn-server builds and runs there.

## Intended shape (for when SCM support lands)

| Concern | Plan |
|---|---|
| Identity | One virtual service account per world, `NT SERVICE\vn-world-<world>` (contracts B10: one OS identity per world); never LocalSystem. |
| World directory | `C:\ProgramData\ViNetwork\<world>` with inheritance removed: full control for the service SID and Administrators only. `secrets\<child>\` later grants only that child's AppContainer SID (contracts §5.7). |
| Management | `vn admin` over the named pipe that admits the world account and Administrators (contracts §5.18; the pipe transport is TODO(M2) in vn-cli). |
| Recovery | Restart on failure (the supervisor's job object kills every child when it dies, ADR-0001 I5). |
| Limits | A job object per child with a memory limit (vn-server); the host-level limit is the operator's. |
| Firewall | Inbound UDP for the edge port only; never TCP 80 (contracts T11). |

Sketch of the commands [ASSUMED syntax, not run]:

```bat
sc.exe create vn-world-a binPath= "C:\Program Files\ViNetwork\vn-server.exe run --data-dir C:\ProgramData\ViNetwork\a" obj= "NT SERVICE\vn-world-a" start= auto
sc.exe failure vn-world-a reset= 600 actions= restart/5000/restart/5000/restart/60000
icacls C:\ProgramData\ViNetwork\a /inheritance:r /grant:r "NT SERVICE\vn-world-a:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

`vn doctor` on Windows is meant to skip the permission and hosting checks (`TODO(M2)`: Windows ACL checks, contracts
§5.7), and the doctor and deploy modules gate their Unix-only parts for that. But `vn` itself does not build on
Windows today (2026-12-01): the non-Unix stand-in of the management client in `tools/vn-cli/src/admin.rs` lacks the
`reload` method that `vn admin reload` calls. No Windows build was run for this change.
