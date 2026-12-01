<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Operations runbooks

Procedures for operators of ViNetwork worlds (contracts §5.19, threat model §11). Each runbook marks every step as
either **works today** or **gap** (a step the framework cannot do yet, with the stopgap to use until it can). As of
2026-12-01 (re-checked against the tree in wave 4b), several tools these runbooks need do not exist. Each runbook
lists them in its "Gaps" section, so nobody discovers them during an incident.

| Runbook | When |
|---|---|
| [incident-response.md](incident-response.md) | something is wrong: triage, containment, evidence, notification |
| [key-rotation.md](key-rotation.md) | scheduled rotation, or one key is suspected |
| [ca-compromise.md](ca-compromise.md) | the world's intermediate CA or offline root key is exposed |
| [restore.md](restore.md) | a world's data is lost or corrupted |
| [rolling-upgrade.md](rolling-upgrade.md) | a new `vn-server` version, or new resource versions |

Conventions: `W` is the world directory (`/srv/vinetwork/<world>` with `deploy/systemd`, the volume in containers);
`U` is the world's OS user. Run `vn` as `U` (`sudo -u U vn --data-dir W ...`), never as root: `vn doctor` fails a
root run on purpose. In a container, run it inside the world's running container, which already runs as `U` with
`W` as `$VN_DATA_DIR`: `docker compose exec world /usr/local/bin/vn ...` or
`kubectl exec <world>-vn-world-0 -- /usr/local/bin/vn ...`. A separate `docker run` sees the volume, but not the
world's processes, cgroup or network sockets.

Not written yet (threat model §11 lists them for M3): DDoS (needs the M3 relays and attack mode), resource backdoor
in depth, GDPR 72-hour breach notification template. `incident-response.md` covers their first steps.
