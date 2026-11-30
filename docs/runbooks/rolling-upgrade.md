<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Upgrades: vn-server and resources

**Status (2026-11-30): there is no rolling upgrade yet.** Every upgrade of a world today is **stop, replace, start**.
Every player is disconnected for the length of the restart. This runbook describes that procedure so it is safe and
reversible. It also lists what a real rolling upgrade needs and which parts exist.

## Why it is a restart today

- **Contracts §3.2:** a cluster of one has no zero-downtime core upgrade; that needs at least 2 hosts and 3 voters. The
  distributed mode (`vn cluster enroll`, `vn cluster voters`) is M3 and not implemented (`vn` answers `TODO(M3)`).
- **Contracts §5.6:** production resource changes go through a cluster deploy: signature checks on every node, a
  schema diff, then a rolling switch (mixed versions at most 30 s, readers accept N and N−1) or an epoch switch at a tick
  barrier with `migrate()`. vn-server has no deploy API yet, and `vn deploy` without a subcommand answers
  `TODO(M3)`. Production worlds refuse `vn admin reload`, so a resource change is a restart as well.
- **Data format compatibility between two vn-server versions is [UNKNOWN].** There are no releases and no
  compatibility promise before 1.0. The framework store needs no database migration across sizes (contracts §3.2), but
  nothing yet guarantees that version N+1 reads what version N wrote, or the reverse. That is why every upgrade below
  starts with a cold copy.
- **Client compatibility:** protocol changes bump the protocol version (`instruction/spec/net.md`). If the version
  changed between the two builds, players need the matching client. The TUF client floor that would enforce this
  (threat model §11) is M5.

## Before the upgrade

1. **Read the changes** between the running build and the new one: protocol version bumps, `world.toml` keys,
   `deploy/` manifests, open findings (`instruction/handoff/`).
2. **Build or obtain the new binaries reproducibly:** `cargo build --release --locked -p vn-server -p vn-cli` from a
   tagged tree, or the image from `deploy/container/Dockerfile` built with `--build-arg CARGO_FLAGS=--locked` and
   `SOURCE_DATE_EPOCH`. Pin the image by digest.
3. **Prove the new binary on the target host or runtime before the switch.** `self-test` uses a scratch world in
   `$TMPDIR` and does not touch `W`:
   - systemd host: `sudo -u U /opt/vinetwork/<new>/vn-server self-test --json`. Better, run it under the unit's settings
     with `systemd-run` (`deploy/systemd/README.md`);
   - container: `docker run --rm --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges:true <image@digest> self-test --json`;
   - Kubernetes: the self-test Job with the new image (`deploy/k8s/README.md`).

   It must exit 0 with `"public_refused": null`. If it does not, the new build would keep the world off the internet
   (TD4), so stop here.
4. **Lint the new manifests** if they changed: `vn deploy lint <your deployment files>`.
5. **Announce the downtime** to players and the world's owner.

## The switch (works today)

1. **Stop the world:** `systemctl stop vn-world@<world>`, `docker compose stop world`, or for Kubernetes go on to
   step 3 (the StatefulSet replaces the pod). Wait until no `vn-server` of `U` remains (`pgrep -u U vn-server`).
2. **Take a cold copy** of `W` (`restore.md`, "Taking a cold copy"). This is the rollback point.
3. **Replace the binary or the image:**
   - **systemd:** never overwrite `/usr/local/bin/vn-server` while any world on the host runs. The supervisor
     re-executes its own binary for every child it starts or restarts (`server/vn-server/src/supervisor.rs`). Whether
     a later restart picks up a replaced file is [UNKNOWN], and a supervisor and child of different versions are not
     supported. Install each version in its own directory, `install -D -m 0755 vn-server vn
     /opt/vinetwork/<version>/`, and point the world at it with a drop-in:
     ```ini
     # /etc/systemd/system/vn-world@<world>.service.d/20-version.conf
     [Service]
     ExecStart=
     ExecStart=/opt/vinetwork/<version>/vn-server run --data-dir /srv/vinetwork/%i
     ```
     Then run `systemctl daemon-reload`. This upgrades one world at a time; the others keep their version. If the
     world's `10-world.conf` (from `vn deploy render systemd`) has its own `ExecStart=` because the world lives
     outside `/srv/vinetwork`, use the same `--data-dir` here: the later drop-in replaces the earlier `ExecStart=`.
   - **Compose:** set `VN_IMAGE=<registry>/vn-server@sha256:<digest>` in `.env`.
   - **Kubernetes:** set the digest in the overlay (`vn deploy render k8s --image ... --force`, or edit `images:` in
     `kustomization.yaml`), then `kubectl apply -k overlay`. One replica: the pod is stopped, then started on the new
     image.
4. **Start:** `systemctl start vn-world@<world>` or `docker compose up -d`.
5. **Verify:**
   - the supervisor log shows `child ready ... selftest_failed=[]` for every child and no `public exposure refused`;
   - `sudo -u U vn --data-dir W doctor --hosting --exposure` passes (`exposure.listeners` shows the public edge when
     the world is public);
   - `vn admin status` lists every child; a test client joins and plays.

## Rollback

- **Before players joined the new version:** stop it, point the world back at the old binary or digest, and start it.
  If the new version changed files in `W`, restore the cold copy first.
- **After players joined the new version:** restoring the cold copy brings back ids and lease epochs from before the
  upgrade. Owner systems that saw newer ids, fencing tokens or receipts may then refuse or misapply the world's writes
  (`restore.md`, "Why a cold copy is not a restore"). Running the old binary on the newer data is [UNKNOWN]: it may
  refuse to start or misread it. Prefer rolling forward with a fix. If you must roll back, follow `restore.md` and
  tell the owners which point in time the world returned to.

## Resource upgrades (works today, as a restart)

1. Build and sign: `vn build --key <operator key>` per resource; `vn verify` for prebuilt third-party TypeScript
   bundles.
2. Copy the new bundles into `W/resources/` while the world is stopped, or stage them beside it and swap the directory.
3. Restart the world. A capability the new version adds needs a matching grant in `world.toml`
   (`[resources.grants]`). Client-side capability escalations will need the players' re-approval (contracts §5.6).

## What a rolling upgrade needs (gaps)

| Piece | Spec | State |
|---|---|---|
| Resource rollout: signature and attestation checks on every node, schema diff, rolling (N/N−1, ≤30 s) or epoch switch with `migrate()` | contracts §5.6 | **gap:** no deploy API in vn-server; `vn deploy` is `TODO(M3)` |
| Clients prefetch the new version and switch on a signal; the previous version stays prepared 15 min | contracts §5.6 | **gap** |
| Core upgrade without downtime: ≥2 hosts, ≥3 voters, `transfer_leader`, planned `auth`/`store` failover | contracts §3.2 | **gap:** distributed mode is M3 |
| Bus readers accept schema versions N and N−1 | contracts B1 | specified; not verified for this runbook and not exercised by any upgrade test |
| A data-format compatibility promise and an upgrade test (N writes, N+1 reads; and back) | — | **gap**, NEEDS a decision on the compatibility window |
| Server and client floors (TUF) | threat model §11 | M5 |
| `vn backup` / `vn restore` instead of cold copies | contracts §3.6 S6 | **gap** (`restore.md`) |
