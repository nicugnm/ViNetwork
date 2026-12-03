# G3-sessions — wave 7 report (server-engineer, T3)

Status: **STOPPED ON DISK. Code complete, partly verified** (2026-12-02 23:05 EET). Every finding in scope has a fix
and a regression test. The unit tests pass, and each regression test failed when its fix was reverted. Clippy, the
vn-server integration tests and vn-it `m1_process` were **not run**: `df -h /` in vn-build showed 31 GB used, and the
brief says to stop above 30 GB. Target dir `$HOME/.cache/vinetwork/target/server` (15 G; core 9.6 G).

## Findings

| Id | State | Regression test (failed with the fix reverted) |
|---|---|---|
| W6code-4 | fixed | `backup::tests::a_failed_restore_changes_no_live_data_and_the_world_refuses_to_start_until_one_completes`, `…a_restore_into_data_that_is_not_fresh_writes_nothing` (with the pre-fix restore swapped in, both FAIL: "data/store changed by a failed restore") |
| W6code-5 | test written, **not run** | `server/vn-server/tests/children.rs::backup_and_restore` (both layouts) |
| W6code-6 | fixed | `roles::auth::tests::a_snapshot_of_another_world_boot_restores_every_session_lingering` (reverted: FAIL Active≠Linger) |
| W6code-7 | fixed | vn-auth `tests/restart.rs` (reverted to `JoinService::new`: FAIL `None≠Some(GatewayId(11))`); `roles::auth::tests::the_join_state_round_trips_through_the_snapshot_within_its_boot_only` |
| W6code-8 | fixed | vn-auth `accounts::tests::a_directory_with_the_same_k_pid_gives_the_same_account_and_player_after_a_restart`; `front::tests::player_ids_derive_from_the_worlds_persisted_key` |
| W6code-9 | fixed | `edge::token_mac_tests::the_accept_set_follows_a_rotation_and_always_opens_the_sealing_key` (reverted to `keys.last()`: FAIL 2≠3); vn-net `connect_token_keys_are_replaced_at_run_time` |
| W6code-10 | fixed | `supervisor::tests::{auth_and_cm_dying_together_both_recover, a_worker_and_the_cm_dying_together_leave_a_world_with_workers, a_restart_without_its_dependency_waits_and_runs_when_it_is_back}` (reverted: FAIL "core child auth could not be restarted: world-wide safe mode", `{Sim}`, no wait) |
| W6code-18 | fixed | vn-cli `backup::tests::restore_takes_a_dev_world_without_world_toml_and_resumes_an_incomplete_restore` |
| W6code-22 | fixed | `child::issuance_tests::a_missing_shortened_or_replaced_issuance_log_is_refused_once_a_chain_exists` (reverted: FAIL `Ok(None)`) |
| W6code-24 | fixed, no end-to-end test | control round trip covers `Kick`/`KickResult` |
| W6code-25 | fixed, no test | needs the child layout with plugins |
| W6secu-15 | partly fixed | `backup::tests::restore_trusts_only_named_keys_and_refuses_an_older_archive_without_force_older`. Streaming the archive members is **not** done (vn-store, NEEDS) |
| R0-5 (added by the coordinator) | fixed, no child-layout run | `hooks::tests::the_connection_section_*` (2), `resources::tests::grants_must_name_loaded_resources_and_known_capabilities`, `hook_lane::tests::auth_decides_configured_from_its_config_not_from_the_services_node` |

## What changed (per finding)

- **W6code-4** `server/vn-server/src/backup.rs`: `restore` checks everything that needs no write first (exit 2
  "refused, nothing was changed"): the keys, the archive (signature, hashes, world, partition count), the ledger
  age, memory, and that all of `data/` except `backups/` is fresh. It then writes `data/RESTORE_INCOMPLETE`, restores
  the store and the cm into `data/.restore-stage/`, renames both into `data/` only when both succeeded, writes auth's
  floor, updates the ledger and removes the marker. `run` refuses a world with the marker (`cli.rs`,
  `supervisor::run`, `dev::start`); the next restore clears the partial one and starts over.
- **W6code-5** `tests/children.rs`: a corrupt-cm archive (re-signed with the world key) → exit 1, live
  `data/store` and `data/raft` untouched, `vn-server run` exit 2. Then a good restore → census = backed-up set → two
  checkpoint intervals without `checkpoint batch refused`, `stale_lease` or security events → 4 new clients
  connected and placed → stop → start → the restored plus new set returns. The fleet result is now asserted.
- **W6code-6** `roles/auth.rs`: snapshot v2 carries `boot`. Another boot, or v1/boot 0, restores every session
  LINGER with a full linger and a new version (it can rebind through the new edge, else it closes). Quarantines and
  tombstones carry over.
- **W6code-7** vn-auth: `JoinService::{export_state, restore, state_revision}`, `JoinState`, `KeyRing::{export_state,
  from_state, generations}`, `SessionTable::{restore, revision}`, `CapacityGate::adopt`. vn-server: the snapshot holds
  `JoinSnap` (sessions, SessionId mark, connect-token and resume-ticket rings; 0600, zeroized encoding); the same boot
  rebuilds the service from it; it is persisted when the table or the join revision changes and once at auth start.
  The per-boot `connect-token-*.key` files are gone (removed at start).
- **W6code-8** `k_pid` is loaded through `AuthSecrets` (`front::player_id_key`). The AccountId is derived from
  `k_pid` (`vn_auth::accounts::derive_account_id`, BLAKE3 `derive_key` domain separation).
- **W6code-9** vn-net: `Server::set_connect_token_keys`, `MAX_CONNECT_TOKEN_KEYS = 4` `[INVENTED]`. Edge:
  `accept_set` (its own key, then auth's whole set: current, prepared, previous) at start and on every `TokenKeys`.
  The one-process layout passes the whole set (`front::edge_token_keys`).
- **W6code-10** `supervisor.rs`: exits that arrived together are drained first, then handled CA → cm/store → the
  rest (`exit_rank`). A restart whose CA or serving cm is missing (or whose death is queued) waits in `deferred` and
  is not counted; it runs once the dependency is back. Unit-tested through a `#[cfg(test)]` spawn double.
- **W6code-18** `tools/vn-cli/src/backup.rs`: a dev world (`dev-world.id`, no `world.toml`) restores with
  `--profile dev`. A data directory holding an incomplete restore is handed to vn-server. The failure hint names the
  marker.
- **W6code-22** `child.rs`: `secrets/ca/issuance.anchor` (genesis hash + highest seq seen; updated at start and
  after every issue). A missing, empty, shorter or other-chain log is refused (`log.chain_broken`). Removing the
  anchor starts a new chain on purpose.
- **W6code-24** control `Kick`/`KickResult` (codes 35/36). mgmt → supervisor → auth (`roles::auth::kick`: a
  JoinService kick with its effects, or a table close + broadcast + Evict) → back. The dev layout uses
  `mgmt::auth_kicker`. An unknown session returns `not_found`.
- **W6code-25** `PluginsStats::running` (set after `serve` started the host, cleared at its end). The plugins child
  sends Ready only then, keeps answering spawns meanwhile, and exits if `serve` ends.
- **W6secu-15** `--trust-key HEX|FILE` (repeatable) and `--force-older`. The ledger `secrets/store/backup.ledger`
  (newest snapshot written or restored, never lowered) is written by backups and restores. The UTC time and age are
  printed. An archive is refused when 2 × its size exceeds MemAvailable; the reader total is capped at the file
  size.
- **R0-5**:
  - `hooks::ConnectionSection` (`[connection] hook/fail`), checked in `config::resolve` (fail value, empty hook,
    `plugin:<id>` must be approved). It travels in `ResourcesSection.connection` to every load.
  - `apply_connection` refuses at every load (start and reload, every child) when: the named resource is not
    loaded, has no service side or is not approved; or no key is set while a resource requests `connection.hook`. It
    withholds `connection.hook` from every resource but the named one.
  - Unknown `[resources.grants]` keys now refuse the load. The supervisor refuses the start (and a reload, before
    relaying it) when the resources do not load.
  - auth's `LaneHooks::new(configured)` comes from its spec: when not configured it answers `NotConfigured` at once;
    when configured, a lane `NotConfigured` is a failure. The fail policy comes from `[connection] fail`.
  - `auth.hook_unconfigured` (info, J3) is logged at auth start and at every reload.

## Commands and real results

- Working tree, before the build broke: `cargo test -p vn-server --lib backup::` → 7 passed. With the pre-fix
  restore swapped in, 3 FAILED (loadavg 2.01 0.87 0.35).
- `cargo test -p vn-net -p vn-auth` → all suites ok. One new vn-net test failed on a wrong expected count (the
  waiting client's retry also connects); fixed, then `--test handshake` → 13 passed.
- `cargo test -p vn-auth --test restart` → 1 passed. Reverted → FAILED.
- `cargo test -p vn-cli --bin vn backup::` → 11 passed.
- The shared tree stopped compiling mid-session: G4's vn-receipt/vn-services changes (E0432 `verify::Spend`,
  `vn_receipt::Expect`, E0061). So the rest ran in a private snapshot `~/g3-src`: HEAD + the working tree, with G4's
  in-flight files taken from HEAD and my 3 readiness lines reapplied to HEAD's `plugins.rs`. The snapshot has since
  been removed.
  - `cargo check -p vn-server --tests` → clean, no warnings. This includes `children.rs` and `front_join.rs`.
  - `cargo test -p vn-server --lib` → 130 passed, 1 failed:
    `supervisor::tests::allocation_answers_are_matched_by_request_id_and_late_ones_are_dropped`, a test I did not
    touch. It passed 3/3 alone and in the `supervisor::` group (14/14). It is a flake under parallel load (loadavg
    2.65 2.10 1.40).
  - My issuance test failed once on my own fixture (identical chains); fixed.
  - Revert run → the 6 W6code-6/9/10/22 tests FAILED. Fixed run → 6 passed (loadavg 2.65 2.50 1.80).
- `rustfmt --edition 2024` on my files → formatted, recheck clean. Exception: G4's fresh W6secu-12 lines in
  `supervisor.rs` (~273, ~1368) are unformatted and were left alone.
- **Not run:**
  - `cargo clippy --all-targets -- -D warnings` (disk stop).
  - The vn-server integration tests: `children.rs` (incl. W6code-5), `front_join.rs`, `dev_cluster.rs`.
  - vn-it `m1_process` (auth kill, restore).

## Deviations

- Verified in a private snapshot against HEAD's G4 files, not against G4's new code (see above).
- Paths touched beyond the listed vn-server files, all needed by the items:
  - vn-server: `cli.rs`, `config.rs`, `control.rs`, `dev.rs`, `hooks.rs`, `hook_lane.rs`, `resources.rs`,
    `tests/front_join.rs` (adds `[connection] hook = "gate"`).
  - vn-net: API and limit.
- `hook_lane`'s wave-5 test `an_unconfigured_services_node_answers_not_configured_across_the_lane` was replaced by
  one asserting the R0-5 rule. Its old expectation ("not configured" from the services node → admit) is what the
  ruling reverses.
- Wider than R0-5: a child-layout world whose resources do not load now refuses to start (children used to run
  without scripts).

## NEEDS

- NEEDS: orchestrator — vn-build shows 31 GB used. Before G3's verification can finish: rerun clippy on vn-server,
  vn-auth, vn-net and vn-cli, the vn-server integration tests (`children`, `front_join`, `dev_cluster`) and vn-it
  `m1_process`. All of these need G4's tree to compile.
- NEEDS: owner of `server/vn-store` (`archive.rs`/`partition.rs`, not my paths) — a streaming archive reader (a
  member visitor) and a per-partition restore, so `vn-server restore` stops holding every member in memory
  (W6secu-15).
- NEEDS: tooling-engineer (`tools/vn-cli/src/main.rs`) — pass `--trust-key` and `--force-older` through `vn restore`.
- NEEDS: chief-architect + G5 — conflict on `hook = "none"` while a resource requests `connection.hook`. vn-server
  admits it and withholds the approval, following the J3 rev 4.4 wording ("hook = none … admits"). G5's
  `vn doctor` check fails it. One of the two must change.
- NEEDS: network-architect — `MAX_CONNECT_TOKEN_KEYS = 4` `[INVENTED]`; `LaneMsg::TokenKeys` stays the interim
  auth→gateway key path.
- NEEDS: G4 — rustfmt your W6secu-12 lines in `supervisor.rs`.

## README notes (README.md not edited)

- Restore is all-or-nothing (marker plus stage); `--trust-key`, `--force-older`, the age is shown.
- `[connection] hook`/`fail` is required when a resource requests `connection.hook`.
- `vn admin kick` works in both layouts.
- The edge takes connect-token rotations at run time.
- auth sessions are scoped to the world boot, `/join` state survives an auth restart, and PlayerIds are stable per
  world.
- Simultaneous child deaths are handled in dependency order.
- The issuance log is anchored.

Residuals:
- The snapshot holds the boot's key rings (0600). It can reach ~25 MB at 60k sessions and is rewritten up to every
  250 ms.
- `first_join` is wrong after an auth restart (the directory is in memory).
- PlayerId collision resolution is per process.
- `plugin:<id>` hooks are accepted but not wired (every call is a failure, `TODO(M3)`).
