# H1b-sessions-front — report (server-engineer, T3)

Status: FINAL (2026-12-01). The orchestrator committed the WIP as 7d57d97 during the usage
pause; everything below is measured on the tree after that commit plus this session's changes.

## Result

Session lifecycle, the cascade policy and the join front work end to end in the live server, verified against the
real binary on Linux (vn-build). Root causes found and fixed this session:

- **W3code-4 / W3code-5 (one root cause, vn-gateway):** the gateway pruned idle entities of *live* Cells from its
  mirror after 5 s and dropped their verified authority holder after 2 s, although a Cell's delta omits unchanged
  entities. An idle (or ladder-frozen) client's own ped vanished: `owns` failed (`D9.owner_only`), its view froze
  (no grants for anything new) and a ladder re-grant was refused as "not the holder". Fixed with per-Cell liveness in
  the mirror and in the authority view (a frame of the verified holder under the verified lease counts as an
  update). Also: the sim host ignored `vn.entities.spawn{owner}`; it now grants ownership through the authority Cell.
- **W3code-3:** the cascade no longer restarts the edge; the edge follows `auth`/`cm` by role (and waits up to 3 s
  for a restarting `auth` instead of refusing binds); `auth` snapshots its table and restores it after a restart.
  Once sessions survived a cm/store kill a second gateway bug showed: owner records buffered during the authority gap
  were flushed as a burst that the recovered entity's fresh send clock flagged (`D8.rate`); buffered owner records
  now collapse to the newest per entity.
- **Session end / W3secu-1:** gateway → auth lanes carry session ends and live reports; `JoinService` effects
  (records, evictions) are published; supersede, resume and kick close the old connection; slots free after the
  linger.
- **Also:** the front as a production child; J3/J4 hooks bound to a service executor's scripts (adapter + queue);
  `vn admin backup` over mgmt (both layouts) and offline `vn-server restore` (ADR-0012 F8 tick advance, auth
  SessionId floor); W3code-6/9(partial)/10; W3secu-3/4/8; W3code-2's edge half (explicit system wall clock, exported
  counters, late-join test).

## Findings

| Id | State | Regression test(s) |
|---|---|---|
| W3code-3 | FIXED | vn-it `binary_{cm,store}_kill_keeps_every_connected_session`, `binary_auth_kill_keeps_every_connected_session_and_its_avatar`; children.rs `cm_kill_restores_every_entity_within_rto_and_keeps_every_session`, `store_kill_restores_every_entity_and_keeps_every_session`, `auth_kill_keeps_every_session_and_its_avatar`; gateway `owner_records_buffered_in_a_gap_collapse_to_the_newest_one_per_entity`; plan `no_core_death_restarts_the_edge_so_connected_clients_stay_connected` |
| Session end | FIXED | vn-it `binary_disconnected_clients_end_their_sessions_and_lose_their_avatars_in_the_{child,dev}_layout` |
| W3secu-1 | FIXED | `front_join::join_sessions_follow_the_gateway_supersede_resume_and_disconnect` |
| Front as child | DONE | `front_join::the_front_child_serves_join_and_survives_auth_and_front_kills` |
| J3/J4 hooks | PARTIAL | `hooks::tests::connection_and_waitlist_hooks_reach_the_scripts_handlers` (see Remaining) |
| W3code-4 | FIXED | gateway `an_idle_entity_of_a_live_cell_stays_mirrored_and_its_owner_records_are_accepted` (failed before), authority `an_idle_entity_of_a_streaming_holder_is_no_gap_but_a_silent_or_relet_holder_is`; vn-it m2_demo asserts `owned >= 3` (was `owned=1`) and no security event against honest sessions |
| W3code-5 | FIXED (re-grant reaches the client, kick at 10) | vn-it `binary_ladder_regrant_reaches_the_client_and_repeat_offenders_are_kicked_in_the_{child,dev}_layout` |
| W3code-6 | FIXED (test) | children.rs `worker_kills_restore_the_same_entities_twice_and_the_recovered_world_stays_durable` |
| W3code-7 | DONE (WIP, verified) | m2_demo / m2_examples: a changed welcome line reaches a client joining after the reload |
| W3code-9 | PARTIAL | test helper recomputes every hash; chaining across ca restarts needs a vn-ca API (NEEDS) |
| W3code-10 | FIXED | children.rs worker test asserts `status.sessions == 12 && tick > 0` in the child layout |
| W3secu-3 | FIXED | `an_endless_line_is_read_in_bounded_memory_and_floods_are_dropped`, `a_child_sending_unreadable_control_messages_is_killed` |
| W3secu-4 | FIXED | `a_failed_script_self_test_closes_the_public_listener_and_the_edge_stays_down` asserts an edge ignoring Stop is killed |
| W3secu-5 | NOT FIXED | see Remaining |
| W3secu-8 | FIXED (interim) | `config::tests::dev_refuses_public_binds_without_lan_and_production_needs_a_world` |
| W3code-2 (edge half) | DONE | vn-it `binary_a_client_joining_95_s_after_the_edge_started_is_admitted_in_the_{child,dev}_layout` |
| backup/restore | DONE | children.rs `backup_over_mgmt_and_restore_bring_back_every_checkpointed_entity_in_the_{child,dev}_layout`; `backup::tests::*` |

## Implemented vs remaining

Implemented (all in owned paths):
- `server/vn-gateway`: per-Cell liveness in mirror and authority view; gap-buffer coalescing of owner records;
  `Gateway::evict`, `bound_sessions`, `CloseReason::{Evicted,Resumed}` (WIP, verified).
- `server/vn-server`: `lane.rs` (auth lanes), `front_child.rs` (front child), `roles/auth.rs` (table snapshot,
  end/live reconciliation, JoinService effects), `edge/mod.rs` (lanes, Evict, peers by role, bounded wait for a
  restarting auth, explicit `WallClock::System`, transport counters), `plan.rs` (cascade without the edge),
  `scripts/sim.rs` (`spawn{owner}`), `hooks.rs` (J3/J4 binding), `backup.rs` (+ `restore` subcommand in `cli.rs`,
  backup relay in `supervisor.rs`/`child.rs`/`control.rs`), W3code-10 `Msg::Load`, W3secu-3/4/8.
- `server/vn-mgmt`: `backup` command (audited `mgmt.backup`), `BackupRequest`/`BackupOutcome` (vn-cli's shapes),
  `BackendError::Refused`.
- `server/vn-auth`: WIP changes kept (serde on `[identity]`, `JoinService::with_connect_token_key`). No new API was
  needed for the restore SessionId floor: `JoinDeps::session_floor` exists; vn-server sets it from
  `secrets/auth/session-floor`.
- tests: `server/vn-server/tests/{children,front_join,common}.rs`; vn-it `m1_process.rs` (ladder, late join, session
  end fixes), `m2_demo.rs` (`owned >= 3`), `server.rs` (`VN_IT_SERVER_LOG`), `m2_toolchains.rs` (fz24 listed).

Remaining (not done, with reasons):
- **J3/J4 in a running world:** the binding is done and tested against a real Luau service executor, but vn-server
  starts no service executor yet (the service-scripts integration is another agent's job), so `JoinService` is still
  built without hooks. `defer{message}` from a script needs the runtime to pass the `pending-join` handle (the
  generated dispatcher passes `nil`) and the `pending-join.defer/update` host functions (NEEDS).
- **Peer updates instead of the cm/store cascade (coordinator item 3):** not done. The cascade now restarts
  cm+store+workers only (never the edge), sessions and avatars are kept and entities are back in ~2.7 s; moving to
  `CmBus::set_store` / `WorkerBinding::set_store` needs a `Peer` control message into the worker thread and a CmCmd,
  plus kill tests; left for the next pass.
- **W3secu-5:** not fixed. Per-directory Landlock rules break hot reload (rules are inode-bound and `vn build`
  replaces directories) and the bundle reader verifies every listed file, sim/service sources included. Fix plan:
  the supervisor stages client trees + manifests + events.json per generation into an edge-readable directory and
  the edge reads only that; the reader verifies only the sides present.
- **W3code-9:** chaining across ca restarts needs a vn-ca constructor taking a resumed `IssuanceLog` (NEEDS).
- **W3code-5 honest half:** a client that trips the ladder once and then behaves needs a client scenario (NEEDS).
- **W3code-8:** vn-cell-manager (not mine).
- Not run: release builds and perf gates, the 200-bot binary run, fuzz (m2_toolchains), Windows/macOS.

## Deviations

- Auth lanes (`[INVENTED]`, SOCK_SEQPACKET pairs from the supervisor; in-memory in one process) carry session ends,
  live reports, connect-token keys and front → auth calls instead of bus catalogue types (none exist yet).
- `auth` keeps its session table in `secrets/auth/sessions.snap` (its only writable directory); ADR-0008 §D1 wants
  session metadata in the store.
- The edge cannot take new connect-token keys at run time (vn-net), so `auth` keeps one connect-token key per world
  boot in `secrets/auth/`; after a daily rotation, new tokens fail until the edge restarts (logged once).
- `--lan` in one process now refuses unspecified and public binds (interim for W3secu-8 until the chief-architect
  rules; `vn dev --lan` with the default loopback bind or a private address still works).
- A restore resumes the cluster timeline at `max(cm, store tick) + 63 × (age_s + 86 400)` ticks (ADR-0012 D4/F8).
- The worker-kill test no longer requires a census line showing the loss: the survivor now takes a dead worker's
  Cells within one census interval; the restored set is looked for after the supervisor's recovery line.

## Commands run (vn-build, CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1b-sessions-front, debug builds)

Final runs on the last tree (after the shared tree compiled again; binaries rebuilt first):
- `cargo test -p vn-it --test m1_process -- --ignored --skip known_failure --skip binary_dev_200 --test-threads 2`:
  **20 passed, 0 failed** (614 s): worker kill and two worker kills (0 refused checkpoint batches after the first
  kill, set back in 1.26 s and 1.67 s), cm/store/auth kills keep every connected session (auth RTO 33-40 ms; cm
  entities back in 2.4-3.5 s; store in 2.2 s), session end both layouts, ladder both layouts, late join both
  layouts, restarts, power cuts, supervisor kill, child abort.
- `cargo test -p vn-it --test m2_demo --test m2_examples -- --ignored --test-threads 1`: **4 passed, 0 failed**
  (scripted client `owned=3` in both layouts; reload 60 ms one process / 37 ms child layout, debug).
- `cargo test -p vn-server -- --test-threads 3`: lib 90 passed; children.rs 15 passed (incl. two-kill durability,
  cm/store/auth/edge kills, backup/restore both layouts); dev_cluster 1 passed; front_join 3 passed (the front-child
  test failed once on a bind racing the restarted auth's link; fixed in the edge and re-run green, together with
  the backup tests after the ADR-0012 F8 change: 3 passed).
- `cargo test -p vn-gateway -p vn-auth -p vn-front -p vn-mgmt`: all passed, 0 failed (vn-gateway lib 73 + 3 + 1;
  vn-auth lib 69 + integration; vn-front lib 13 + integration; vn-mgmt lib 11 + integration).
- `cargo clippy -p vn-server -p vn-gateway -p vn-auth -p vn-front -p vn-mgmt -p vn-it --all-targets -- -D warnings`:
  clean. `cargo fmt --check` on the same crates: clean.
- Host note: in the final runs this host's wall clock did **not** step (the tests print "wall clock drift over the
  run 0 ms"), so the wall-step part of the late-join and durability tests was not exercised in that run; earlier in
  the session the same tests ran on the same code paths. The W3code-4 unit test failed before the fix
  (`70 passed; 1 failed`).
- Not run: release builds and perf gates, the 200-bot binary run, fuzz (m2_toolchains), m2_i5_escape/m2_runtime
  (not touched), Windows/macOS.

## Assumptions / Unknowns

No game facts are involved. Every new number or name is `[INVENTED]` and marked in the code: the lane bounds
(128 KiB messages, 1024 queued, 16 malformed), `RECONCILE_GRACE` 10 s, `LIVE_REPORT_EVERY` 2 s, `END_CONFIRM_WAIT` 6 s,
the edge's 3 s wait for a restarting auth, `secrets/auth/sessions.snap`, `secrets/auth/session-floor`,
`secrets/store/backup.key` (H1a's path), `data/backups/vnbak-<world>-<ms>.vnbak`, `MAX_CM_PART` 240 KiB,
`BACKUP_WAIT` 25 s, two backups in flight, `HOOK_QUEUE` 256, `MAX_MALFORMED_CTL` 8, 200 relayed lines/s. Nothing added
to 04-open-questions.md (not my path).

## For README (user-facing)

- Connected clients now survive `auth`, `store` and `cm` restarts (the edge is never restarted with them); clients
  that disconnect end their session: their avatar is removed after the 30 s linger.
- `[front] bind` in the child layout starts a `front` child (edge domain) serving `/join` and `/resume` over HTTPS;
  the dev certificate's CA and the origin are in `run/front/`.
- `vn.entities.spawn(kind, pos, { owner = player })` gives that player's client simulation ownership of the entity.
- `vn admin backup` (management command `backup` with `plaintext = true`; `secrets` is refused until archives are
  encrypted) writes a signed `vnbak/1` archive to `<world>/data/backups/`; `vn-server restore --data-dir <world>
  --from <archive> [--profile dev]` restores it into a stopped world whose `data/` is empty, then start the world.
- `vn admin status` in the child layout reports sessions and the world tick.
- `--lan` without `--children` accepts private (LAN) addresses only.
- The one-process `--stats-out` summary has a `transport` section (token-time refusals, wall-clock steps, replayed
  REBINDs, aggregated security events); the edge logs the same counters when it stops.

## NEEDS

NEEDS: network-architect — bus catalogue types for what the [INVENTED] auth lanes carry (gateway → auth session end and live-session report; auth → gateway connect-token key set; front → auth join/poll/resume/nonce calls and replies), and a vn-net `Server` API to replace its accepted connect-token keys at run time (today a daily key rotation strands new `/join` tokens until the edge restarts).
NEEDS: runtime-architect (with scripting-engineer) — pass the `pending-join` handle to `vn:connect/hooks#on-request` (the generated dispatcher passes `nil`) and implement `pending-join.defer/update`, so a script can defer a join (J3); the binding in server/vn-server/src/hooks.rs then forwards it to `vn_auth::hook::PendingJoin`.
NEEDS: chief-architect (route to the service-scripts integrator) — start the service executor in vn-server and serve `crate::hooks::HookHost` from its loop, then build `JoinService` with `ScriptHooks::owner_hooks()` (one process: `crate::dev`; child layout: `auth` needs a lane to the services child).
NEEDS: vn-ca owner — a `Ca` constructor that continues the issuance log from the last durable record (`IssuanceLog::resume` exists; `Ca::new` always starts at seq 0), so the hash chain spans ca restarts and a missing predecessor fails closed (W3code-9).
NEEDS: tooling-engineer — `vn restore` should run `vn-server restore --data-dir <world> --from <archive>` after its preconditions; `vn backup`'s request/outcome shapes are served as-is by the `backup` command.
NEEDS: qa-engineer (vn-mockworld/vn-bot owner) — a client scenario that exceeds the movement class once and then behaves, for the honest half of W3code-5 (re-granted client accepted and never kicked).
NEEDS: chief-architect — rule on `--lan` (W3secu-8; interim: private addresses only in one process), and on session metadata in `secrets/auth/sessions.snap` until the store holds it (ADR-0008 §D1).
NEEDS: security-engineer or server-engineer next pass — W3secu-5 (stage the edge's view of resources; plan above).
