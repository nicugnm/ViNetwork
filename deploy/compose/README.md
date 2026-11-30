<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Docker Compose

`compose.yaml` runs one world from the image in `../container/`, with the settings that keep vn-server's sandbox
working: non-root, read-only root filesystem, tmpfs `/tmp`, every capability dropped, `no-new-privileges`, the
runtime's default seccomp profile, memory and pids limits, and an init as PID 1.

```sh
vn --data-dir /path/to/world deploy render compose --out .   # writes .env from world.toml (ports, name, uid)
docker compose --env-file .env up -d
docker compose logs -f world
```

| Variable | Default | Meaning |
|---|---|---|
| `VN_WORLD` | `world` | project and volume name (`vn-<world>`, `vn-<world>-data`) |
| `VN_IMAGE` | `vinetwork/vn-server:dev` | image reference; pin a digest in production |
| `VN_UID` | `10001` | the world's uid (must own the volume) |
| `VN_EDGE_PORT`, `VN_EDGE_PUBLISH` | `47000` | the edge UDP port inside the container, and on the host |
| `VN_MEMORY`, `VN_PIDS` | `8g`, `4096` | cgroup limits of the world (contracts B10) [INVENTED defaults] |
| `VN_LOG` | `info` | log filter |

Before the first start, create the world in the volume (see `../container/README.md`, "Creating the world"). Then
check it from inside the container:

```sh
docker compose run --rm --entrypoint /usr/local/bin/vn world doctor --hosting --exposure
docker compose run --rm world self-test --json
```

A second world is a second project: its own `.env`, `VN_WORLD`, volume and `VN_UID` (contracts B9, B10: worlds never
share a process, a user or caches).

Status (2026-11-30): `docker compose config` (Compose v5.2.0, which needs no daemon) accepts `compose.yaml` alone and
with `compose.front.yaml`. `docker compose up` has **not been run**: the Docker daemon on the build host is stopped,
and starting it needs root. `vn deploy lint deploy/` checks this file's security settings.
