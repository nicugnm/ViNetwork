<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Docker Compose

`compose.yaml` runs one world from the image in `../container/`, with the settings that keep vn-server's sandbox
working: non-root, read-only root filesystem, tmpfs `/tmp`, every capability dropped, `no-new-privileges`, the
runtime's default seccomp profile, memory and pids limits, and an init as PID 1.

```sh
vn --data-dir /path/to/world deploy render compose --out .   # writes .env from world.toml (ports, name, uid)
docker compose --env-file .env run --rm world self-test --json   # the runtime proof: "public_refused": null
docker compose --env-file .env up -d
docker compose logs -f world
```

| Variable | Default | Meaning |
|---|---|---|
| `VN_WORLD` | `world` | project and volume name (`vn-<world>`, `vn-<world>-data`) |
| `VN_IMAGE` | `vinetwork/vn-server:dev` | image reference; pin a digest in production |
| `VN_UID` | `10001` | the world's uid; another value needs an image built with `--build-arg VN_UID=<uid>` (`../container/README.md`) |
| `VN_EDGE_PORT`, `VN_EDGE_PUBLISH` | `47000` | the edge UDP port inside the container, and on the host |
| `VN_FRONT_PORT`, `VN_FRONT_PUBLISH` | `47443`, `443` | the HTTPS front (`compose.front.yaml` only) inside the container, and on the host |
| `VN_MEMORY`, `VN_PIDS` | `8g`, `4096` | cgroup limits of the world (contracts B10) [INVENTED defaults] |
| `VN_LOG` | `info` | log filter |

Before the first start, create the world in the volume (see `../container/README.md`, "Creating the world"). Once
it runs, check it from inside its own container. A separate `docker compose run` container sees the volume, but not
the world's processes, cgroup or sockets:

```sh
docker compose --env-file .env exec world /usr/local/bin/vn doctor --hosting --exposure
```

A second world is a second project: its own `.env`, `VN_WORLD`, volume and `VN_UID` (contracts B9, B10: worlds never
share a process, a user or caches).

Status (2026-12-01): `docker compose config` (Compose v5.8.1, no daemon contacted) accepts `compose.yaml` alone, with
`compose.front.yaml`, and with a `.env` written by `vn deploy render compose`. `docker compose up` has **not been
run**: no container daemon is available to this task. `vn deploy lint` and `../check.sh` check this file.
