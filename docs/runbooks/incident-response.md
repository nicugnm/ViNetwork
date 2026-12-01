<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Incident response

Use this when something is wrong with a world and the cause is not yet known: unexplained crashes or restarts, security
events, a suspected key leak, a hostile resource, data loss, or players reporting things that should be impossible. It
covers triage, containment, evidence, recovery and notification, and points to the specific runbooks.

The framework runs the world; the operator owns the host, the world's data and the decision to take it offline (D11,
contracts §5.8: the operator is the controller of the data the world processes). `W` is the world directory and `U` the
world's OS user (see `README.md`).

## 1. Triage (first 15 minutes)

Collect before you change anything. Each source below works today unless marked.

| Source | Command | What to look for |
|---|---|---|
| World status | `sudo -u U vn --data-dir W admin status` (and `--json`) | children, their states, pids and restart counts; `public` |
| Load | `sudo -u U vn --data-dir W admin top --iterations 5` | a child with runaway CPU or memory, tick p99 |
| Sessions | `sudo -u U vn --data-dir W admin sessions list --limit 10000` | an account or build with many sessions |
| Supervisor log | `journalctl -u vn-world@<world> --since -2h`, `docker compose logs world`, or `kubectl logs <world>-vn-world-0` | every child's lines, relayed with a `[child]` prefix; `recovered child=...`, safe-mode messages, `selftest_failed=[...]` that is not empty |
| Security events | the same log, lines with target `vn::security` | their `type=` field, e.g. `val.move_reject`, `val.ownership_revoked`, `val.kick`, `auth.quarantine`, `sup.control_violation`, `sup.control_flood`, `sup.child_not_reading`, `repl.stale_lease`, `node.enroll` |
| Host and exposure | `sudo -u U vn --data-dir W doctor --hosting --exposure` | anything that changed since the last good run: a new listener, loosened modes, a key outside `secrets/`, a second world on the uid |
| Sandbox | `vn-server self-test --json` (same binary, same host or runtime) | `"public_refused": null`; anything else names the barrier that is missing |

**Known defects that look like attacks** (open findings after wave 3, `instruction/handoff/wave3.md`). Check these
before you assume hostility. A later release may fix them, so check its notes:
- After a worker restart, `checkpoint batch refused ... batch tick in the future` repeats for the replacement and
  `repl.stale_lease` events follow, on hosts whose wall clock steps against the monotonic clock (W3code-1).
- New players stop getting in about a minute after the world starts (`hello_timeout` on the client, nothing in the
  server log), on the same kind of host (W3code-2).
- Killing or crashing `cm`, `store` or `auth` disconnects every player; after an `auth` restart avatars are replaced
  (W3code-3).
- An idle client standing next to a vehicle a script spawned for it gets `val.ownership_revoked` / `D9.owner_only`
  repeatedly (W3code-4).
- `vn admin status` shows `sessions: 0` and `tick: 0` in the production child layout even with players connected
  (W3code-10). Use `sessions list` and the log instead.

## 2. Classify

| Signal | Likely class | Go to |
|---|---|---|
| Traffic floods, many connection attempts, players timing out world-wide | DoS | section 3, then **gap**: the DDoS runbook needs the M3 relays and attack mode. Today: upstream filtering of your choice; a public cluster of one has no off-site relay (RES-11) |
| A key, certificate, token or backup is exposed or may be | key compromise | `key-rotation.md`; for `secrets/ca/` or the offline root, `ca-compromise.md` |
| A child keeps crashing, `sup.control_violation` / `sup.control_flood`, a child fails its self-test after a restart, an unknown listener or process of `U` | child or host compromise | section 3, then section 5 "Child or host compromise" |
| A resource does something its source review would not explain (unexpected `http` calls, kicks, data changes) | resource backdoor | section 5 "Hostile resource" |
| Lost or corrupted world data | data loss | `restore.md` |
| Player personal data may have left the world or the operator's systems | personal data breach | section 6 |

## 3. Contain

- **Take the world off the internet: stop it.** `systemctl stop vn-world@<world>`, `docker compose stop world`, or
  `kubectl scale statefulset <world>-vn-world --replicas=0`. The supervisor stops its children in order and kills what
  is left after the grace period. `vn admin stop` exists in `vn` but the world does not serve it yet (**gap**).
- **Keep it running privately** for investigation instead: set `[edge] bind = "127.0.0.1:<port>"`, bind `[front]` to
  loopback or remove it, and restart. A world with only loopback listeners is not public (TD4).
  There is no live "go private" command (**gap**).
- **One player:** `vn admin sessions kick <session> --reason "<text>"` (audited). Bans are the owner's policy: refuse
  the account in the world's `connection.request` hook (contracts J3, J5).
- **One resource:** remove it from `W/resources/` and restart (production refuses hot reload, contracts §5.6).
- **Do not** loosen the sandbox to investigate on a live host (`--privileged`, `seccomp=unconfined`, `SYS_PTRACE`, a
  debugger attached to children). Children are non-dumpable on purpose. Investigate a copy instead.

## 4. Preserve evidence

Do this before rotating keys, rebuilding or restoring. Record times in UTC, note the host's time source and offset
(`timedatectl`, `chronyc tracking`): log timestamps come from the wall clock, which can step.

1. **Logs:** `journalctl -u vn-world@<world> -o export > vn-<world>-journal.export` (or the container runtime's log
   export). The supervisor log holds every child's relayed lines and every `vn::security` event. vn-server writes
   no per-child security event files yet (**gap**, threat model §9). The writer for them (`core/vn-seclog`) exists as
   a library since wave 4, but vn-server does not use it yet. If a later build does, also collect
   `security-<child>.jsonl` and its `.chain` files.
2. **CA issuance log:** `W/secrets/ca/issuance-*.jsonl` (append-only, hash-chained within one `ca` run; the chain does
   not span `ca` restarts, W3code-9).
3. **Configuration and code:** `W/world.toml`, `W/deploy.toml` if present, and `W/resources/` (the bundles, their
   signatures and any `resources.lock` attestations).
4. **The world directory:** a cold copy of the stopped world (`restore.md`, "Taking a cold copy"). It contains
   `secrets/`: encrypt it and restrict access.
5. Hash every artefact (`sha256sum`) and keep the hashes apart from the artefacts.

Network captures: `vn-capture` is M3 (**gap**). Contracts §5.8: captures per incident only, at most 14 days, never voice
or keys.

## 5. Eradicate and recover

### Child or host compromise

- If `U` or root on the host may be compromised: rebuild the host from known-good media. Treat every key in
  `W/secrets/` as exposed: follow `ca-compromise.md` (new world PKI) and `key-rotation.md`. Restoring a cold copy brings
  the same keys back, so it is not enough on its own.
- If one child was compromised but the sandbox held (the self-test passes, nothing else of `U` changed): restart the
  world, which issues fresh child certificates and per-boot token, resume and route keys (`key-rotation.md`). Report
  the defect privately per `SECURITY.md` when the cause is a framework bug.
- Before the world goes public again: `vn doctor --hosting --exposure` passes, `vn-server self-test --json` reports
  `"public_refused": null`, and the supervisor log shows `selftest_failed=[]` for every child.

### Hostile resource

1. Stop the world, or remove the resource and restart.
2. Find what it could reach: its manifest's capabilities, `[resources.grants]` in `world.toml` (for example `http`
   and `plugin:` grants), and the owner services it called. `vn doctor --exposure` (`exposure.egress`) lists the
   resources with direct egress.
3. Rebuild from reviewed source with `vn build --key <operator key>`; for third-party prebuilt TypeScript bundles,
   `vn verify` recompiles and must match byte for byte. Production loads only bundles signed with the operator key.
4. Tell the owner's backend teams, so they can check the receipts, idempotency keys and fencing tokens the resource
   used (contracts §5.3).

The resource-backdoor runbook in depth (threat model §11) is not written yet (**gap**).

## 6. Notify

- **The world's owner and staff**, as soon as containment starts.
- **Players**, when the incident affects them (an outage, a forced re-join, data).
- **The project**, privately, when a framework defect is involved (`SECURITY.md`). Do not open a public issue for a
  vulnerability.
- **Personal data breach.** The operator is the controller (contracts §5.8). Under the GDPR a notifiable breach goes
  to the supervisory authority within 72 hours of becoming aware of it. This runbook is not legal advice. Record
  from the start: when it was discovered, what happened, which data categories and roughly how many people, likely
  consequences, and what was done. Framework-held data is pseudonymous per world (PlayerIds, session metadata), plus
  client IP addresses in logs. vn-server writes its log to stdout and stderr, so the journal or the container runtime
  decides how long IPs are kept. Contracts §5.8 sets IP truncation after 30 days as the target default [INVENTED], but
  vn-server does not enforce it yet. Accounts, inventories, money and similar data live in the owner's systems and
  are the owner's to assess. The privacy/DPA template and the 72-hour breach template
  (contracts §5.8) are not written yet (**gap**).

## 7. Afterwards

- Write down the timeline, root cause, what worked and what did not, and which gaps below slowed you down.
- Re-run `vn doctor --hosting --exposure` on every world of the host.
- Keep the evidence for as long as your retention policy says. A legal hold is a recorded justification for keeping
  data longer (contracts §5.8).

## Gaps (2026-12-01)

- **Gap:** the world does not serve `vn admin stop` and `vn admin logs` yet (vn-mgmt TODO(M2)). Use the service
  manager and the journal.
- **Gap:** no per-child security event files, aggregation, quotas or `log.dropped` (threat model §9). Security events
  are log lines with target `vn::security` only.
- **Gap:** no live command to take a running world off the internet; restart with loopback binds.
- **Gap:** the DDoS runbook (needs M3 relays, attack mode and the web pool), the resource-backdoor runbook in depth, the
  GDPR breach and DPA templates, erasure tooling for framework-held data (contracts §5.8).
- **Gap:** `vn-capture` (M3) for per-incident network captures.
- **Gap:** the network management API with audited accounts (ADR-0007) does not exist; all actions here are local
  commands on the host.
