<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Restore a world

**Status (2026-11-30): `vn backup` and `vn restore` are not functional yet.** They check their preconditions and then
exit 3 with `TODO(M2)`: vn-mgmt has no `backup` command, and vn-store has no `vnbak/1` writer or reader and no restore
rebuild (tools/vn-cli/src/backup.rs). Until they land, the only backup is a **cold copy of a stopped world**. This
runbook says exactly what that does and does not give you.

## Why a cold copy is not a restore

Contracts §3.6 S6: `vn restore` runs on a stopped world and **advances every id high-water mark and fenced-lease epoch
past anything issued since the snapshot**, so ids and epochs never go backwards. A cold copy of an older world
directory does not do that. After a cold-copy restore:

- entity and other ids issued after the copy can be issued **again**;
- lease epochs and fencing tokens restart below values that owner services may already have seen. An owner backend
  that checks fencing tokens (contracts P4) will refuse the world's writes, or worse, accept stale ones if it does not
  check monotonicity.

So a cold-copy restore is safe only when **no owner system outside the world holds ids, fencing tokens or receipts
from after the copy**. That is true for a world whose resources keep all state in the framework (KV) and none in an
owner database, or when the owner resets those systems to the same point.

## Taking a cold copy (works today)

1. Stop the world and wait for it to exit: `systemctl stop vn-world@<world>`, or `docker compose stop`. Check that
   no `vn-server` of `U` remains (`pgrep -u U vn-server`).
2. Copy the whole world directory with owners, modes and sparse files preserved, as `U` or root:
   `tar --numeric-owner -cpf <dest>/W-<date>.tar -C <parent of W> <world>`.
3. Start the world again.
4. Protect the copy like the world itself. It contains `secrets/`: every key of the world except the offline root.
   Encrypt it at rest, keep it off the world's host (§5.19: off-site copies), restrict who can read it. `vn backup`
   will exclude secrets unless `--secrets` and encrypt them to an operator key; a cold copy does neither.

## Restoring a cold copy (works today, with the limits above)

1. Stop the world. Move the damaged directory aside (do not delete it: it is evidence if the cause is unknown).
2. Unpack the copy to the same path, as root with `--numeric-owner`, so `U` owns everything.
3. `sudo -u U vn --data-dir W doctor --hosting`: `world.dir`, `perm.*` and `hosting.secrets` must pass (0700 / 0600).
4. Start the world, then check `vn admin status` and the supervisor log for every child's
   `selftest_failed=[]`.
5. Tell owners which point in time the world returned to, so they can reconcile their own systems.

## Gaps

- **Gap:** `vn backup` (online, consistent, without secrets unless `--secrets`) and `vn restore` (epoch and
  high-water advancement). Owner: server-engineer (vn-store, vn-mgmt). Until then, use the cold copy above.
- **Gap:** a tested restore gates M3 (contracts §3.6 S6). No restore drill exists yet.
- **Gap:** `vn restore --from-live` (recovering from a damaged live directory) has no server side.
