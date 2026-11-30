<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# CA compromise

Each world has its own PKI (contracts B6, §5.7): an **offline root** (key kept by the operator), an **intermediate**
held by the `ca` child in `W/secrets/ca/`, and per-spawn child certificates (≤24 h) for every bus link (mTLS). Worlds
never share a CA (B9), so a compromise is contained to one world.

## What an attacker can do

| Exposed | Impact | Bound |
|---|---|---|
| A child certificate and key | act on the bus as that child, with its role and domain, until it exits | the child's lifetime; on exit the cell manager deny-lists its NodeId (B11) |
| The intermediate key (`secrets/ca/intermediate.key.pem`) | mint certificates for **any role and domain** of this world: a fake `cm`, `store` or `auth` on a bus it can reach | until the intermediate expires (≤90 days) or the world gets a new one. Reaching the bus needs a foothold on the host or in the cluster network, since children use inherited Unix sockets |
| The offline root key | mint new intermediates: everything above, indefinitely (10-year root) | only a new world PKI ends it |

## Immediate steps (works today)

1. **Contain.** Stop the world: `systemctl stop vn-world@<world>` (or stop the container). A running world keeps
   trusting the compromised CA.
2. **Preserve evidence** before changing anything: copy `W/secrets/ca/issuance-*.jsonl` (the issuance log, hash-chained
   per `ca` start: W3code-9 notes the chain restarts at each start), `W/logs/`, and the supervisor log (the journal or
   the container log: the supervisor relays every child's output there). See `incident-response.md`.
3. **Find the path in.** An intermediate leak means something read `W/secrets/ca/`: a root shell, the world user `U`,
   a backup or cold copy, or a sandbox escape from a child. Under the I5 layout only the `ca` child may read it
   (Landlock). Run `vn doctor --hosting` and check who else could read the directory, the backups and the host.
4. **Assume every per-boot key is exposed too** if the host was compromised as `U` or root: the `auth`, `front` and
   store secrets live beside the CA. Follow `key-rotation.md` for each.

## Replacing the PKI

- **Intermediate only, root still offline and trusted** (**gap**): issue a new intermediate from the offline root
  and replace `secrets/ca/intermediate.*`. There is no `vn` command for this yet. vn-ca has the primitive
  (`RootCa::issue_intermediate`), but no operator tool loads the offline root and writes the result. Until one
  exists, treat an intermediate compromise like a root compromise (below), because the intermediate cannot be
  replaced by supported means.
- **Root compromised, or no renewal tool** (works today, disruptive): create a new world PKI with
  `vn world init <name> --dir <new W> --root-key-out <offline media>`, move `world.toml` settings and the resources
  over, keep the new root key offline, and start the new world. The new world has a **new WorldId**: clients'
  WorldId-bound proofs, resume tickets and dev tokens of the old world are void. PlayerIds change unless `k_pid` is
  carried over, which needs a security-engineer decision ([UNKNOWN] whether that is safe after a host compromise).
  Owners must be told: their services keyed on PlayerIds, and any receipt or attestation verifiers pinned to the old
  world's attestation root, need the new values.

## Afterwards

- Destroy the old intermediate key, and the old root key if it was exposed. Remove them from backups too: cold
  copies contain `secrets/` (`restore.md`).
- Re-run `vn doctor --hosting --exposure` and `vn-server self-test --json` before the world goes public again.
- If the cause was a framework defect (a sandbox escape, a CA bug), report it privately per `SECURITY.md`.

## Gaps

- **Gap:** `vn` command to renew or replace the intermediate from the offline root (NEEDS, owner tooling-engineer
  with server-engineer).
- **Gap:** a world-wide revocation of a compromised intermediate's issued certificates beyond the per-NodeId deny-list.
- **Gap:** the issuance log's hash chain does not span `ca` restarts (W3code-9), so a removed log file is not detected.
