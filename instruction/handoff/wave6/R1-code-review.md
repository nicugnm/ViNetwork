# R1 code review — wave 6 (T4, label R1-code-review-w6)

Status: **FINAL, with a truncated runtime part** (2026-12-02 06:13 EET). The read review is complete for the areas
listed; the runtime part stopped at 01:15 EET on the disk incident (runs D, G, E2 have no result; no exit suite was
re-run). Every limit is listed under "Limits of this review" — read that section before relying on the verdict.

## Scope and method

- Range: `git log 8d4af0a..69956f9` (wave 4b `9fc6326`/`6aaea1d` + wave 5 `69956f9`; `7d57d97` and `f5e0c4f` are WIP
  snapshots inside the range). 611 files, +102,176 / −2,725.
- Reviewed state: the **committed** tree `69956f9`, read from a `git archive` snapshot outside the repo (the live tree
  is being edited by A3-authority and S1-api02). No repo file edited except this report.
- Binaries for runtime checks: `vn-server`, `vn-bot`, `vn`, `vn-mock-client`, `vn-plugin-worker`, `vn-tsc-run` copied
  from the shared `gate` target dir to `~/r1/bin` in `vn-build` at 2026-12-01 23:11, after `cargo build` reported the
  gate dir up to date and `git status` showed no source change against `69956f9` before and after the build
  (vn-server sha256 `cf9ffa75…7dba`). No extra target dir, no release build.
- Pause: the review stopped 2026-12-01 23:13 on the account usage limit (all parallel area reviews died within minutes
  of starting) and resumed 2026-12-02 01:01.

## Verdict

**Neither M1 nor M2 is at exit at `69956f9`.** The committed state matches the README's own wording ("working,
hardening in progress" / "working", "0 duplicate / 0 lost is not claimed yet"); nothing found contradicts that table.
It is not more than that: this review adds 16 MAJOR findings (W6code-1…16) and 10 MINOR ones read or run by me, plus
33 area-review items I did not re-read.

- Held at runtime, before the 01:15 cutoff: kill -9 of every child kind recovers (worker twice with the same 24
  ids, cm, store, auth, edge), sessions end and avatars go when clients leave, the over-limit ladder revokes, re-grants
  and kicks without `D9.owner_only`, `vn admin status` reports sessions and tick, backup and restore into fresh
  directories bring the checkpointed entities back.
- Stands against an M1 exit: W6code-1, -2, -3 (planned migration and the authority walk), W6code-10 (two children dying
  together), W6code-16 (a store refusal against an honest Cell in a fault-free run, unexplained), W6code-14/-15 (the
  exit suites are in no automated gate and the loss oracle cannot see a stuck handoff), and the known open half of
  ADR-0003 rev 4.3.
- Stands against an M2 exit: W6code-4/-5 (restore), W6code-6…9 (session table, `/join` service, PlayerId, connect-token
  keys), W6code-11/-12 (P3 idempotency table, P4 lease journal). W6code-13 concerns the M3 plugin path.
- Previous findings, 26 rows: 14 fixed (6 of them with a stated residual or limit), 9 partial, 2 not fixed, 1 not
  reviewed (table below). No wave-3 finding reported fixed was seen failing again in my runs.

Confidence: the MAJOR findings are logic read in the committed code by me; only W6code-4 and W6code-16 have runtime
evidence, and both carry a caveat stated in their entries. W6code-3 and W6code-6 state a consequence I did not
reproduce.

## New findings

Paths are relative to `69956f9`. "Read" = I read the cited lines myself. "Run" = observed in a run of the table
below. "Not reproduced" = the failure follows from the code as read, but I did not see it happen.

### MAJOR

- **W6code-1 — a Cell in a planned drain still accepts spawns, despawns and ownership grants; what happens between
  the final checkpoint and its acknowledgement is lost.** `server/vn-cell-worker/src/worker.rs:155-178, 255-259`;
  `cell.rs:545-571, 577-592, 1774-1776, 1934`; `server/vn-server/src/roles/worker.rs:762`.
  `Worker::spawn` and `Cell::spawn` check `phase() == Active` only; `edit_record` is the one call that checks
  `is_draining()` (`worker.rs:276`). The final batch is built once (`drain_stamp = Some(..)`), its ack sets `drained`,
  the worker drops the Cell and surrenders it as settled, and the successor restores that checkpoint without a sweep.
  `drain_stamp` is reset only in `on_sweep` (`cell.rs:1688`) and on a refused write (`:1823`). A player placed or a
  script spawn in that window disappears with no error; a despawn there is resurrected; a grant is rolled back. The
  window is one store round trip per drained Cell. Read; not reproduced.
  Fix: refuse or defer these calls while draining, or reopen the final checkpoint when the entity set changes.
- **W6code-2 — a lost or refused lease surrender leaves the Cell granted to a worker that no longer hosts it.**
  `server/vn-cell-worker/src/worker.rs:620-632`, `bus_binding.rs:1328-1347`; `server/vn-cell-manager/src/bus.rs:1169-1193,
  1785-1791`. The worker drops the drained Cell and sends one one-way `CellLeaseRelease`. The cm returns silently when
  `inflight.try_acquire_owned()` fails and ignores a failed `release_cell[_migrated]` (`if … .is_ok()`). After 10 s it
  logs "migration not completed in time; the holder keeps the Cell", which is then false. I found no path that
  compares a worker's hosted Cells with the cm's leases. Result: no simulation and no checkpoint for that Cell until
  the worker dies. Read; not reproduced. Fix: keep the Cell until the cm confirms, or fence held Cells a heartbeat
  does not list.
- **W6code-3 — the authority walk fails for ever once its start node answers `Unknown` (liveness).**
  `server/vn-cell-manager/src/bus.rs:2146-2162, 2186-2190, 2262-2268, 2293-2295`. A walk that starts at the Resolve hint
  or at the receiver's anchor has `moved_to = None`; an `Unknown` answer then calls `corroborate(f, None, ..)`, which
  returns `Broken` on its first line. Forwarding entries live 60 s (`vn-cell-worker/src/config.rs:71`) and the Resolve
  hint is never updated when the entity moves on. A2's fix covers the first hop only. Expected effect: an entity whose
  holder moved to another node more than 60 s ago cannot be verified by a Cell that never saw it, and loops
  Offer/Refused at that border. Read; **reachability in a live world not shown** (no stuck entity in runs A-C, each
  about 5 minutes or shorter). Confirm by extending `unanchored_fetch_finds_a_resolve_restored_entity` with a second hop to
  another worker and `forwarding_ttl` 1 s.
- **W6code-4 — `vn-server restore` changes the store before it checks the cell manager, and leaves no marker.**
  `server/vn-server/src/backup.rs:359-411`; `server/vn-cell-manager/src/manager.rs:600-605`. Order: store restore
  (committed), store shutdown, cm open, `restore_image` (its "fresh" check is here), session floor, then
  `let _ = remove_file(sessions.snap)`. A failure after the first step leaves a world that a re-run refuses to restore
  ("fresh data directory only") and that `run` starts without complaint. Read, and run F2 part 3: restore exits 1
  after the store half, the world starts, the store refuses all 64 Cells (`repl.stale_lease`), every Cell self-fences,
  4/4 bots are "in session" with `entities=0`. Caveat: that part ended 34 s before the first crash of the disk
  incident. Fix: check store and cm before the first write; a `RESTORE_INCOMPLETE` marker that `run` refuses.
- **W6code-5 — the only binary restore test would pass on a world that can never checkpoint again (test gap).**
  `server/vn-server/tests/children.rs:839-915` asserts the restored id set within 30 s and `avatars_spawned == 0`, then
  stops. No checkpoint interval is waited, no refused batch counted, no bot joins, the fleet result is dropped
  (`let _ = bots.join()`, `:875`). Read. W6code-4's broken state passes every assertion but the id set.
- **W6code-6 — `auth` restores `sessions.snap` on every start, also a new world boot, with ACTIVE rows on gateways
  that no longer exist.** `server/vn-server/src/child.rs:829-836`; `roles/auth.rs:557-589, 770-784, 224-237`;
  `supervisor.rs:568` (`denied` starts empty per boot). The snapshot carries no boot id. After an unclean stop with
  clients connected, those rows come back ACTIVE on a NodeId no gateway has; only gateways in `denied` are lingered.
  Expected: such sessions never end, their restored avatars stay, and a client that binds the same SessionId through
  the new edge is `Refused` (`!same && Active && !old_dead`). Read; **consequence not reproduced** (the run was
  planned and could not be made). A clean stop was not traced. Fix: boot id in the snapshot; another boot restores
  every session as LINGER.
- **W6code-7 — an `auth` restart keeps the bus session table but rebuilds `JoinService` empty.**
  `server/vn-server/src/front.rs:548-602`. `join_service` builds a new in-memory service on each start. For sessions
  alive across the restart: capacity and the per-account cap count zero, `/resume` finds no session, the directory is
  empty. The README sentence "cm/store/auth kills keep connected sessions and avatars" holds for the bus table only
  (run B: auth kill, sessions and avatars kept). Read. `front_join.rs` does not resume a pre-kill session.
- **W6code-8 — PlayerIds are not stable: the account directory uses a random key per `auth` process.**
  `server/vn-server/src/front.rs:584-587` (`MemoryDirectory::ephemeral`); `server/vn-auth/src/secrets.rs:20` defines
  the persisted `k_pid` file, and `server/vn-server/src` never references `PlayerIdKey` or `k_pid` (0 matches). The
  same identity gets another PlayerId after every `auth` restart and world start, in both profiles. Owner data keyed
  by PlayerId stops matching. Read. Fix: load `k_pid` through `AuthSecrets`.
- **W6code-9 — connect-token keys: a `[front]` world stops admitting `/join` players after 24 h, and the documented
  restart picks the wrong key.** `server/vn-server/src/edge/mod.rs:399-406`; `server/vn-auth/src/keys.rs:407-412,
  466-470`; `front.rs:604-640`. Rotation is daily with a 60 s lead and 5 min overlap; the edge cannot change keys at
  run time (known deviation, H1b). New: the edge takes `keys.last()` as "the newest", but `accepting()` orders current,
  prepared, previous, so `last()` is the previous key during the overlap and the prepared one during the lead. The
  per-boot key file holds only the boot key, so a restarted `auth` seals with it again. Read; I did not trace that the
  lane delivers the set in `accepting()` order. Fix until vn-net can swap keys: no rotation in vn-server, or
  `keys.first()`.
- **W6code-10 — two children dying together can end in safe mode or a world stop, although each death alone
  recovers.** `server/vn-server/src/supervisor.rs:2220-2225, 2082-2116, 1716-1719, 1840`. Queued exits are handled
  strictly in order. Restarting a dependent needs `alloc_node` from a ready cm; if the cm's own exit is still queued,
  all 5 attempts fail with "no cell manager". A Core child (auth, store) then sets `fatal`; a script child (sim,
  services, plugins) enters scoped safe mode, and the cm cascade that follows skips every kind in safe mode
  (`:1840`), so the world returns with no workers. Read; not reproduced. Fix: restart dead dependencies first; do not
  count a start that failed on a missing cm or ca.
- **W6code-11 — every service call burns a key of one world-wide 262,144-key table for 25 h.**
  `server/vn-server/src/roles/services.rs:703-717`; `server/vn-store/src/idem.rs:31-33`; `scripts/calls.rs:181, 219`.
  Each first attempt is claimed durably under a fresh random CallId; `opts.idem` is not carried (`idem: None`).
  262,144 keys over 25 h is 2.9 calls/s on average for the whole world; above that the table is full and every new
  service call of every resource is refused until keys expire. Read (arithmetic), not run. The durable owner-key
  semantics of ADR-0004 rev 4.2 P3(b) are not what this implements.
- **W6code-12 — P4 lease expiry is never journaled.** `server/vn-services/src/fence.rs:285-320, 493-532, 809-829,
  926-939, 1191-1197`; `server/vn-cell-manager/src/state.rs:52, 1767-1771`. `JournalRecord` has Granted, Released and
  Moved only; `expire` changes memory only; `compact` drops a key only after a Released record. So (a) each key
  acquired and left to expire costs one record for ever, and at 16,384 records per partition an append is refused
  with `Capacity`, which `journaled(.., false)` treats as "partition lost" (`drop_partition`); (b) a replay reinstalls
  every unreleased grant with a full new TTL ("assume one just happened"), so expired leases come back after a cm
  restart. Read; not run.
- **W6code-13 — the first receipt-gated plugin call of each audience is refused after every plugins-node start.**
  `server/vn-server/src/plugins.rs:793-803`; `runtime/vn-receipt/src/verify.rs:52, 372-387`. The verifier is created at
  first use with `Instant::now()` as its start; with the in-memory replay cache (the default and only config used) a
  receipt issued before the start is refused `IssuedBeforeStart`, and a receipt is always issued before the call that
  carries it. Read; no fixture function has `receipt=`, so no test reaches it (area review, not re-read).
- **W6code-14 — the exit suites are in no automated gate (W3code-7 parts 3 and 4 still open).**
  `.github/workflows/ci.yml:78` names `exit-suites.sh` in a comment only; `tools/ci/run-all.sh` has no reference;
  `VN_REQUIRE_TSC` is read at `tools/vn-cli/tests/roundtrip.rs:213` and set by nothing. Every binary-level M1/M2/M3
  exit test is `#[ignore]` (44 in vn-it by the area review's count, not recounted) and runs only by hand. Read.
- **W6code-15 — the loss oracle accepts an entity stuck in a handoff.**
  `server/vn-cell-worker/src/testkit.rs:1519-1545`: after settling, an entity "exists" if no Cell holds it ACTIVE and
  any Cell holds it in another state (OFFERING or ARRIVING). No test asserts "after settle every committed entity is
  ACTIVE at exactly one Cell". Read. Per the area review `sim_chaos.rs` moved from `active_entities()` to
  `present_entities()` in this range, and the binary census counts ARRIVING as present (not re-read).
- **W6code-16 — the store refused two checkpoint batches of an honest Cell in a fault-free run (`C6: invalid offer
  copy`). Cause not established.** Run E. The check is `core/vn-repl/src/checkpoint.rs:459-487`: the copy must be this
  Cell's own Offer, verify against the lease history, lie within the Cell's bounds dilated by 2 x 32 m
  (`server/vn-store/src/checkpoint/validate.rs:223-231`, `roles/cm.rs:71`), and be carried or proven by its inbound
  link. I could not tell which condition failed: the reproduction (E2) died in the disk incident and the raw log is
  gone. Seen once, with 4 over-limit `fly` clients in the world. A refused batch is a `repl.pair_violation` security
  event against an honest node and a checkpoint interval without durability. MAJOR until explained.

### MINOR

- **W6code-17** — run A: 9 `val.move_reject D8.single` against honest walkers 0.5 s after a worker kill, and 12
  `repl.resolve_fail` (A3.resolve) on healthy Cells (the second is the README's known issue). The exit tests open
  their security window one checkpoint interval after recovery, so neither is seen (area review, not re-read).
- **W6code-18** — `vn restore` refuses a world without `world.toml` (`tools/vn-cli/src/backup.rs:273-279`); a dev
  world made by `vn-server run --profile dev` has none, while `vn backup` serves it. Run F and read.
  `vn-server restore` works on it (run F2).
- **W6code-19** — ARRIVING entities are checkpointed and acknowledged with `ArrivalCheckpointed`
  (`server/vn-cell-worker/src/cell.rs:1779-1804, 1896-1899`); the brief forbids that before the Commit. Read.
- **W6code-20** — the edge accepts a Commit naming any earlier target lease of the holder's Cell
  (`server/vn-server/src/edge/stream.rs:147-171`, `h.target.lease_epoch <= ch.holder.lease_epoch`). Read.
- **W6code-21** — `security_lines` drops every `type="node.` line, including the clock and heartbeat events the
  recovery tests are about (`server/vn-server/tests/common/mod.rs:177-186`). Read.
- **W6code-22** — a missing issuance log starts a new chain silently (`server/vn-server/src/child.rs:1766-1771`,
  `NotFound => Ok(None)`); residual of W3code-9. Read.
- **W6code-23** — `observe_horizon(Tick::MAX)` replaces a known horizon by "none known"
  (`core/vn-types/src/time.rs:774-781`); reachable with a v1 `HeartbeatAck` only. Read.
- **W6code-24** — `vn admin kick` returns `Unsupported` (`server/vn-server/src/roles/mgmt.rs:307-314`). Read.
- **W6code-25** — the plugins child reports ready before `serve` loaded anything and stays ready if it fails
  (`server/vn-server/src/child.rs:1245-1252`). Read.
- **W6code-26** — bus ALPN is still `vn-bus/1` (`core/vn-bus/src/tls.rs:34`) although the frame header changed in this
  range (header size per the area review). Read for the ALPN only.

### Area-review items I did not re-read (unverified input, kept so they are not lost)

One line each; severity is the area review's. The raw notes are in the scratchpad named at the end of this report,
which a temp cleanup can delete.

- Authority: `cell.rs:970-988` attempt watermark eviction ignores the map (MINOR); `vn-cell-manager/src/state.rs:1564-1576`
  every grant starts a new continuity, also a resume (MINOR, latent); `cell.rs:577-591` an arrival despawned before its
  first checkpoint leaves an out-entry that never expires (MINOR); vn-repl framed types stay at wire version 1 although
  Offer and AuthorityChanged changed (MINOR).
- Clock, store, backup: the P3 idempotency table is not in the backup (`vn-store/src/idem.rs`, MINOR); restore trusts
  only `secrets/store/backup.key` and `--from-live` is not wired (`backup.rs:339-346, 378`, MINOR); the ">100 s" wait
  of W3code-6 is 45 s (`tests/vn-it/tests/m1_process.rs:72`, MINOR).
- Sessions, front, supervisor: quarantine never tells `JoinService` (`roles/auth.rs:950-976`, MINOR); `/resume`
  publishes its effects on a 50 ms tick, a fast client is refused as Duplicate or lingered (`roles/auth.rs:1068-1076`,
  MINOR); a plugin host can make the supervisor kill and respawn a worker in a loop, no rate limit
  (`supervisor.rs:1253-1316`, MINOR); `JoinService` liveness runs on the wall clock, a forward step of 30 s lingers
  every `/join` session (`vn-auth/src/join.rs:187`, MINOR).
- P3, P4, P6: a Stale verdict removes the entity from `unverified` before the despawn succeeded
  (`scripts/sim.rs:1030-1037`, MINOR, latent); a forwarded receipt is spent by any method of the audience service
  (`vn-services/src/script.rs:1091-1150`, MINOR); a restarted `auth` broadcasts an empty receipt key set
  (`receipts.rs:163-180, 300-312`, MINOR); three liveness holes of the claim path (`roles/services.rs:646, 721-760`,
  MINOR).
- Plugin host: `shutdown` hook never called (`vn-plugin-host/src/host.rs:1176-1178`); `next_boot_frame` has no overall
  deadline (`host.rs:1065-1084`); host calls run on the group's reader thread (`host.rs:1121-1141`, latent); host-call
  arguments of a function missing from the schema are not validated (`host.rs:802-807`); a receipt is spent before the
  in-flight cap refuses the call (`host.rs:1941-1974`); the sandbox grants the data and secrets directories whether
  declared or not (`plugins.rs:281-285`); the `exited` pid set is never pruned (`plugins.rs:506-512`); the sim re-sends
  a slow plugin call every 2 s with no dedupe (`scripts/calls.rs:262-281`); no wall-clock bound on a Luau entry on
  Linux (`vn-runtime-luau/src/vm.rs:242-275`); hang 15 s x 5 exceeds the 60 s crash window, so a hanging plugin never
  becomes Faulted (`vn-plugin-host/src/config.rs:262-276`); no fuzz target for the host-side decoders. All MINOR.
- Tests: `m3_plugins.rs:9, 300` claims a receipt-verified player but no function carries `receipt=`; fence and receipt
  admission in the plugin host have no test; `m2_primitives.rs:193, 277` never asserts the server exit code; the
  `edge_kill` test kills the edge after its clients left (`children.rs:421`); `routes.forwarded` is never bounded
  (`tests/vn-it/src/cluster.rs:1250`); the fz04 reproducer only fails with `VN_FUZZ_STRICT_LIVE=1`, which nothing
  sets; `cargo test -p vn-cell-worker` alone compiles the testkit suites to 0 tests.

## Previous findings status

Source of each row: **Run** = my run (valid, before 01:15), **Read** = read by me, **Area** = area review by reading,
not re-read by me.

| Id | Status | Evidence |
|---|---|---|
| W3code-1 / T4code-22 | fixed (Area) | No tick is anchored to the wall clock; harness tests inject steps with a failing control. Runs A and B: 0 refused checkpoints after 2 worker kills and a cm and a store kill, but the host made no wall step today, so the runs do not exercise it; run D (injected steps) never ran |
| W3code-2 | fixed (Area) | Expiry against the current wall reading; vn-net tests with injected steps. The binary step case was not exercised (no step on the host) |
| W3code-3 | partial (Run, Area) | Run B: cm and store kills restart cm, store and both sims together (1.24 s), same 16 ids, no client kicked; auth kill keeps sessions and avatars. Open: the cascade itself, W6code-6, W6code-7 |
| W3code-4 | fixed (Area) | Gateway mirror prune and `cells_heard`; exit tests assert no event against honest clients |
| W3code-5 / T4secu-2 / T4code-10 | partial (Run, Area) | Run E: 20 revocations, 21 re-grants, rejects continue after re-grants, 4/4 over-limit clients kicked, 0 `D9.owner_only`. The honest half (trip once, then behave) has no test; the binary test passes with one of four sessions |
| W3code-6 / T4code-17 | fixed except the wait (Run, Area) | Run A: two consecutive kills restore the same 24 ids, 0 refused. First kill after 45 s, not >100 s; W6code-21 |
| W3code-7 | parts 1-2 fixed (Area), parts 3-4 open (Read) | W6code-14 |
| W3code-8 | stale-lease half fixed, outage half partial (Area) | Settled drains migrate without a sweep. W6code-1 and W6code-2 are on this path |
| W3code-9 / T4secu-14 | fixed, residual (Area, Read) | One `issuance.jsonl` verified from genesis; W6code-22 |
| W3code-10 / T4code-19 | fixed (Run) | Smoke run: `vn admin status` shows `sessions: 8`, `tick: 398` |
| W3secu-1 | fixed for the tested paths (Area) | Effects published, live report, Evict mapped; one-process test only. Gaps: W6code-7, W6code-9 |
| W3secu-2 | **not reviewed** | The area review did not reach it |
| W3secu-3 | fixed (Area) | Bounded lines, line budget, child killed after 8 malformed control messages |
| W3secu-4 | fixed (Area) | Edge and front are killed after the grace period before the listener counts as closed |
| W3secu-5 | not fixed (Area, known) | The edge still reads the whole `resources/` tree |
| W3secu-6 | not fixed (Read) | `SECURITY.md` has no change in `8d4af0a..69956f9` |
| W3secu-7 | fixed (Area) | Reproducers replayed before fuzzing; residual: the fz04 reproducer needs a variable nothing sets |
| W3secu-8 | fixed, interim (Area) | LAN address rule fails closed; awaits the chief-architect ruling |
| T4code-7 | partial (Area) | Core children still use the seccomp deny-list |
| T4code-20 | partial (Area) | Edge starts before the sims, documented |
| T4code-21 / T4secu-4 | fixed for a live gateway (Run, Area) | Run C: avatars gone 33 s after the clients left. Residual: W6code-6 |
| T4code-24 | partial (Area) | No string or buffer cap found; no overrun hook wired |
| T4secu-8 | fixed (Area) | Security aggregator with separate pre-auth budget |
| T4secu-9 | fixed (Area) | Candidate address handling plus a fuzz reproducer |
| T4secu-11 | partial (Area) | vn-assets unchanged in range |
| T4secu-13 | partial (Area) | No check of the offline root key in vn-server |

## M1 / M2 exit status

I did not re-run `tools/ci/run-all.sh` or `tests/ci/exit-suites.sh`: the review was read-only on a shared build host,
and nothing built or tested after 01:15 would count. The gate figures in the README (2,041 of 2,042, the intermittent
`uds_chaos_ttl_crash`) are the previous agents' and are not confirmed here.

**M1 — not at exit.**

- Shown by my runs: recovery from a kill of each child kind with the same entity ids, two consecutive worker kills,
  late joins after each recovery, session end, the ownership ladder, `vn admin status`.
- Not shown: wall-clock steps at runtime (run D not made), and anything longer than about 5 minutes.
- Open defects: W6code-1, -2, -3, -10, -16; false security events against honest clients and Cells right after a
  recovery (W6code-17).
- Open design work, as the README says: the rest of ADR-0003 rev 4.3. By the area review H6-3, H6-5, H6-7 to H6-10
  and H6-12b and §9.1 to §9.6 are not in code, and H6-4 covers the walk start only.
- The evidence chain is weaker than the test names suggest: W6code-14, W6code-15, W6code-21.

**M2 — not at exit.**

- Shown by my runs: `vn backup` over the management socket, `vn-server restore` into fresh directories, the restored
  world running with new players (run F2 parts 1 and 2).
- Not run by me: the M2 demo, the examples, the P4/P6 primitive suites, hot reload, the TypeScript path.
- Open defects: W6code-4 to -9, -11, -12, -18.
- Stated open in the README and unchanged: KV and egress hosting in the live server (P9), the P4 split-holder and
  stale-copy cases, the P6 foreign-gateway case.

## Limits of this review

- **Runtime part truncated.** Valid runs: smoke, A, B, C, E, F, F2 (01:04-01:15 EET). E2 is invalid, D and G never
  started. F2 part 3 is borderline against the cutoff. Each run was made once.
- **The raw run logs no longer exist** (`~/r1` is gone from vn-build), so the run table cannot be re-inspected, and
  W6code-16 cannot be analysed further without a new run.
- **No exit suite, no gate script and no build was run by me** beyond the 3.5 s up-to-date check at the start.
- **Six area reviews by reading supplied the input.** I re-read the code for every W6code entry; the 33 items under
  "not re-read" and every status row marked Area are theirs alone.
- Not reviewed at all, as the area reviews state: W3secu-2 (client ABI 1.3 flag), sweep and `recovery.rs` internals,
  `cold_start.rs`, the child-layout backup path over the control channel, `hooks.rs`, `seclog.rs`, the gateway
  mirror change behind W3code-4/-5, the fuzz targets' content.
- The range is 611 files and +102,176 lines; a read review of this size samples, it does not prove absence.

## Commands run and real results

- `cargo build -p vn-server -p vn-bot -p vn-cli -p vn-mock-client -p vn-plugin-host` (live tree == 69956f9, shared
  `gate` dir): finished in 3.5 s, nothing rebuilt beyond vn-bot.

### Runtime experiments (committed-state debug binaries, vn-build, load 0.2-1.9, 2026-12-02 01:04-01:15 EET)

Host note: CLOCK_REALTIME - CLOCK_MONOTONIC stayed constant over every run (probe every 2 s), so the wall-clock
steps of 2026-11-30 do not occur today; W3code-1/-2 were not exercised by the plain runs (see run D for injected steps).

| Run | Scenario | Result |
|---|---|---|
| smoke | child layout, 8 walkers, 12 s, `vn admin status` | 8/8 in session; status `sessions: 8`, `tick: 398` (W3code-10 fixed) |
| A | child layout, 24 walkers; kill -9 the busier worker at t=110 s and its replacement at t=150 s; 4 late joins at t=185 s | recovered 36 ms / 33 ms (process), census back to the same 24 ids in < 2 s both times, 0 `checkpoint batch refused`, 24/24 in session at end, late join 4/4. 12 `repl.resolve_fail` (A3.resolve) on healthy Cells during the two re-balances, 9 `val.move_reject D8.single` on honest clients 0.5 s after kill 1 |
| B | child layout, 16 walkers; kill -9 cm (t=100), store (150), auth (200), edge (250); 2 late joins after each | cm and store: cascade cm+store+both sims, 1.24 s, same 16 ids afterwards, no client kicked; auth: 25 ms, sessions and avatars kept; edge: 32 ms, clients time out (by design), avatars gone after the 30 s linger; late joins 2/2 each time; 0 refused checkpoints |
| C | one process; 12 walkers leave at t=30 s; late joins at t=100 / 150 s | avatars despawned 33 s after the clients left (T4code-21 fixed here); late joins 4/4 and 4/4 |
| E | child layout, 4 over-limit `fly` clients + 4 walkers, 70 s | 20 revocations, 21 re-grants, rejects continue after re-grants, 4/4 over-limit clients kicked, 0 `D9.owner_only`, walkers untouched (W3code-5 symptom gone). **New:** the store refused 2 checkpoint batches of an honest Cell (`C6: invalid offer copy`) in this fault-free run |
| F | child layout, 12 walkers, `vn backup --plaintext` at t=30 s, stop, `vn restore` | backup ok (43,008 B, 0600); `vn restore` refused: "not a world directory (no world.toml)" on the dev world that `vn backup` had just served |

| F2 | `vn restore` of the run-F backup: (1) over the existing data dir, (2) into fresh data dirs, then start + 4 walkers, (3) with only `data/store` deleted and `data/raft` kept | (1) refused, rc=1: "restore runs into a fresh data directory only". (2) rc=0: 64 cells, floors advanced, 12 sessions dropped, every Cell fenced for recovery; world starts, the 12 backed-up avatars are back (census 12), 4 new walkers join 4/4, the 12 ownerless avatars are gone 45-70 s later. (3) rc=1 "cell manager restore: refused: world already initialized" — **after** the store half had already been restored; the world then starts, the store refuses all 64 Cells' checkpoints (`repl.stale_lease`, lease epoch below the fence floor), all 64 Cells self-fence and are dropped, 4/4 bots sit "in session" with census `entities=0` until the end. Part (3) ran 01:14:56-01:15:41 EET, i.e. it ends 34 s before the first crash of the disk incident below: its output shows no I/O error and the server exited 0, but it is **borderline** against the 01:15 cutoff and is cited only together with the code reading |

**Not run / invalid:**

- **E2** (honest fast walkers with debug logs, to reproduce the `C6: invalid offer copy` refusals of run E): started
  01:15, killed by the disk incident (SIGBUS in vn-server and vn-bot at 01:16, `server.log` unreadable). **Invalid, no
  result.** The run-E observation is therefore a single occurrence; see the finding for what the code reading adds.
- **D** (injected wall-clock steps, W3code-1/-2) and **G**: never started. **Not verified at runtime.**

### Disk incident 2026-12-02 01:15-01:20 EET (affects every agent's results, not a code finding)

- 01:14:47 `/mnt/c` 8.8 GB free. ~01:15 a 32 GB copy of the vn-build rootfs was written to `~/r2` (not by this review;
  per the coordinator). 01:16:15 first crash dump; from then on processes in vn-build died with SIGSEGV/SIGBUS
  (`uptime`, `cat`, `python3`, `vn-bot`, `vn-server`, test binaries from the `S1-api02` target dir). C: had 52 MB free
  at ~01:20. `%TEMP%\wsl-crashes` holds the dumps.
- **Every build or test result produced in vn-build after ~01:15 EET is invalid**, whoever produced it.
- State at 06:03 EET: the coordinator removed `~/r2`, the `S1-api02` target dir, `gate/release` and the TLC dirs;
  vn-build uses 39 GB of a 92 GB image and responds normally; **C: has 391 MB free**.
- Rule from the coordinator for the rest of this review: runtime runs only if `df -h /mnt/c` shows >= 2 GB free and only
  in the shared `gate` dir. 391 MB < 2 GB, so **no runtime run was made after 01:15**; the rest of this report is by
  reading the committed tree (`git show 69956f9:<path>`).
- 06:06 EET: C: at **0 MB** again; tool output was cut short ("No space left on device"). vn-build was idle and its
  image unchanged (85.67 GiB, which is the "92 GB" figure in decimal). What grows is
  `%TEMP%\DiagOutputDir\RdClientAutoTrace` (2,660 MB, 86 files): WSLg writes a trace of 8-9 MB at every WSL VM start,
  and the VM stops after about 60 s idle, so each `wsl` call from idle costs C: space. `C:\hiberfil.sys` is 52.3 GB.
  I deleted nothing there; freeing either is the human's decision. From 06:06 on I made no `wsl` call (coordinator's
  rule) and read the committed tree from a `git archive` extract under `F:\vinetwork\.git\r1w6-snap`, removed when
  this report became final.
- `~/r1` (the copied committed-state binaries and all raw run logs) no longer exists in vn-build at 06:03. The tables
  above and the driver scripts (`...\scratchpad\r1w6\scripts\`) are what is left of runs smoke/A/B/C/E/F/F2; the raw
  logs cannot be re-inspected, and a re-run needs the binaries rebuilt from `69956f9`.

### Area reviews (read-only, committed snapshot) — state

All six finished (authority protocol; clock/store/backup; sessions/front/net/supervisor; P3/P4/P6/services/seclog;
plugin host + runtime; test honesty + gate scripts). Their notes are **unverified** input: a finding enters "New
findings" only after I read the cited code myself.
Raw notes (unverified): `C:\Users\Nicu\AppData\Local\Temp\claude\e02aa1505ba52b89\80b27321-cc13-4aa3-aa6d-f95d002a9017\scratchpad\r1w6\fork{A,B1,B2,C,D,E}.md`.
