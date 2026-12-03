# F2-followups — wave 7 running report (server-engineer, T3)

Status: IN PROGRESS (started 2026-12-02). Target dir: `$HOME/.cache/vinetwork/target/server` (shared, warm).
Disk stop rule for this task: `df -h /` in vn-build > 40 GB. Start: 33 GB used (core 11 G, server 15 G), load 0.32.

Items (from G3/G4/G5 follow-ups):
1. Typeless `security` events (edge/mod.rs, vn-ca service.rs), `KNOWN_TYPELESS` → 0, `log.chain_broken` in supervisor.
2. CertDenyList → receipt-key revocation seam (roles/auth.rs).
3. Idempotency durability: backup allow-list + export/import; `[resources.<r>] idem_keys/idem_horizon_h` config.
4. m3 plugins `receipt=` garage WIT, regenerated artifacts; R0-1 m2 attack test; m3 forged-envelope negative test.
5. W6secu-12 remainder: plugins child reads manifests only; post-load PROT_EXEC seal.
6. `vn restore --trust-key/--force-older` passthrough.

## Log

- Read wave7 README, G3/G4/G5 reports, integration-needs wave-7 section.
- Item 1 (code + tests written, not yet run): edge `trace_net_event` / `trace_gateway_window` (typed, action, rule,
  subject, src; a gateway window of 1 is not repeated); vn-ca refusal: one typed `node.enroll` event with
  `issuance_logged`, the I/O error off the security target; supervisor `open_child_seclog` raises
  `log.chain_broken` (audit). catalogue_scan: `KNOWN_TYPELESS` = [] and edge/mod.rs listed in DYNAMIC.
  Tests: `edge::security_trace_tests::transport_events_and_gateway_windows_reach_the_security_log_with_their_type`,
  `supervisor::tests::a_broken_child_audit_chain_is_raised_as_log_chain_broken`, catalogue scan.
- Item 2 (written): `roles::auth::deny_listed` (join gateways lost, lanes, revoke, linger) + `send_keysets` at once.
  Test `a_deny_listed_gateways_receipt_key_is_absent_from_the_next_signed_set`.
- Item 6 (written): `vn restore --trust-key (repeatable) --force-older` → `restore_server_args_with`. Deviation:
  `tools/vn-cli/src/backup.rs` (RestoreOptions fields + arg builder) besides main.rs. Tests: main.rs
  `restore_trust_key_and_force_older_flags`, backup.rs `restore_passes_trust_keys_and_force_older_to_vn_server`.
- Item 3 (written): vn-store `archive::is_extra_member` accepts `idem`; `idem::export_dir` (read-only log replay, size
  cap) and `idem::check_backup`; vn-server `backup::write` adds the member (read after the cut; unreadable table
  fails the backup), `check_restore` validates it, `stage_restore` imports it into `<stage>/store/idem`.
  `[resources.<r>] idem_keys / idem_horizon_h`: `ResourcesSection.limits` (flatten, `ResourceLimits`
  deny_unknown_fields), `check_limits` (config::resolve + every load; names must be loaded), `idem_per_resource`;
  services node `script_config` sets `ScriptConfig.idem.per_resource`. Deviations (needed for the plumbing):
  `resources.rs`, `scripts/mod.rs` (`ResourceHub::section`), `roles/services.rs`.
  Tests: backup `owner_idempotency_keys_survive_a_backup_and_restore`, vn-store
  `export_dir_reads_the_live_claims_while_the_table_is_open`, `extra_member_names_are_an_allow_list` (idem), resources
  `per_resource_owner_key_limits_parse_and_are_checked`, services `the_worlds_per_resource_owner_key_limits_reach_the_services_runtime`.
- Coordinator request (A4): `offering` in the child-layout census line: `Msg::TickStats.offering` (control.rs wire,
  appended u64), child.rs `tick_stats`, supervisor census sums it over the counted workers. Test: control
  `round_trip_every_message` (offering: 12). Deviation: control.rs, child.rs.
- 2026-12-03: first verification batch started (seclog scan, vn-store, vn-ca, vn-cli restore, vn-server selected).
- Batch 1 (2026-12-03, load 0.40→2.19, disk 34→35 GB): vn-store idem/archive 11 passed; vn-ca 32 passed; vn-cli
  restore 8 passed; vn-server selected 6 passed, 1 FAILED (my auth test read `due()`; `revoke` re-signs at once and
  `pass` sends it via `current()`: test fixed to read `current()`). catalogue_scan: 1 problem, NOT mine
  (`server/vn-cell-worker/tests/authority_n1.rs:508` `"repl.sweep_stalled"` not catalogued: G1/A5 in flight); no
  typeless site reported.
- Item 4 (written): plugin host `receipt-bind` check (`plugins::check_plugin_binds`, after the spend; was fail-closed
  `P6.bind_unsupported`). Template WIT: new `wit/acme-parking.wit` (events `park-request`/`take-request`, attest
  audience `plugin:acme-garage/garage`); `park` `receipt=acme:parking/types.park-request receipt-bind(v.plate =
  plate)`, `take` `receipt=…take-request receipt-bind(plate = plate)`, `vehicle.model`/`fuel` `@vn unbound` (a scalar
  parameter cannot be `unbound`: tag table is Field-only, so `take`'s plate is bound). Regenerated with `vn-idl plugin`
  (C/C++ headers changed; Rust fuzz files identical). m3 fixture is now resource `acme-parking` (park/take/list
  requests; `g 4` = forged-envelope cases). m2: new fixture `fixtures/evil` (`test-evil`, look-alike deposit with the
  vault's audience), vault `put` callers `self-sim,dependents`, tests `p6_a_look_alike_event_…_{one_process,child_layout}`.
- Batch 2: `vn-idl lint` template WIT ok (21 packages); vn-idl codegen::plugin 5 passed (incl.
  `plugin_templates_are_fresh`); acme-garage-plugin 4 passed; vn-server plugins+auth 8 passed, 1 FAILED (my bind test
  minted 50 ms after the gate start: receipts within the 2 s start skew are refused; now sleeps 2.5 s like W6code-13's).
- Coordinator: clippy items fixed: edge/mod.rs:1648 (let-and-return, my test), vn-store idem.rs:521
  (`is_multiple_of`), hooks.rs:152, resources.rs:721 (`expect_err`).
- Batch 3: rustfmt --check on every file I touched: clean (after formatting my regions); clippy `--no-deps -p
  vn-server -p vn-store -p vn-ca -p vn-cli -p vn-seclog -p acme-garage-plugin -p vn-it --all-targets -D warnings`:
  clean; bind test passed. (Two of my perl edits with a `|` delimiter had inserted text at the top of
  `edge/mod.rs` and `m3_plugins.rs`; both found by the build/diff and restored, `git diff` checked.)
- Item 5 assessed, NOT implemented (design below; not contained: 4 crates incl. a new IPC frame and a seccomp change).
- 2026-12-03: long run started (binaries, vn-server lib + children/front_join/dev_cluster, crate tests, vn-it m3, m2).
- Long run so far: clippy exit 0 (confirmed "Finished"); binaries built; `cargo test -p vn-server --lib` 146 passed
  (03:05, load 0.74). C++ template with the regenerated headers: cmake (g++-14) configure ok, build ok, ctest 4/4
  passed (smoke + 3 fuzz replays; load 3.86; build dir removed).
- Long run (03:06-03:09): children 14 passed, 2 FAILED, both test-side (cargo stopped there, so front_join and
  dev_cluster did not run): (a) `backup_over_mgmt_…_dev_layout` (G3's never-run W6code-5 test) asserted
  `no_safe_mode` on the one-process summary, which has no `safe_mode` key (`left: None`); every restore check before
  it passed (restored set, new clients placed). Fixed: the check runs for the child layout only. (b)
  `auth_kill_keeps_every_session_and_its_avatar`: the only "security event against honest clients" was
  `auth.hook_unconfigured` (info, J3), which R0-5 logs at every auth start; `security_lines` now drops it like the
  restart audit records (`START_NOTICE`; the W6code-21 unit test gained that line). Both re-run from the built binary:
  failures reproduced alone and explained; the fixed tests are not re-run yet (tree does not compile, below).
  Crate tests in the same run: vn-store 32, vn-ca 3+13+3, vn-cli 140, vn-seclog lib 10 + bridge 4 passed;
  catalogue_scan FAILED only on `server/vn-cell-worker/tests/authority_n1.rs:508` (`repl.sweep_stalled`, not mine).
- 03:09-03:13: BLOCKED: the shared tree stopped compiling (A5-authority in flight: `vn_bus::msg::CheckpointLatest`
  gained `lease_epoch`/`fenced`; vn-store and vn-cell-manager not updated yet). vn-it m3/m2 did not build. Waiting.
- 03:23 the tree compiled for ~1 min, then broke again (A5: `MAX_SWEEP_OPEN` in vn-cell-manager). Started a
  retrying runner (`build all binaries + --no-run` in one window, then run the compiled executables directly so A5's
  next edit cannot interrupt the test phase), up to 60 min.
- 03:27 the runner built in a compiling window. vn-it m3 (both layouts) FAILED at line 304: honest `park` refused
  `receipt-rejected`, `vehicles` `no-player`; the forged cases behaved as intended (`forged-read ok 0104000000`,
  `forged-park refused receipt-rejected`, 2/2 each), `invalid` refused 2/2. Server log: `rule="P6.bound_gateway"` at
  the plugins node: auth's `receives_records` (hand-kept list) left out `plugin-host`, although the bus rule lets it
  receive `SessionRecord`: the plugins node never knew a session's gateway, so every honest receipt failed (the cause
  of the m3 `no-player` G4 reported). FIXED in roles/auth.rs: `receives_records` = the bus rule's receivers; test
  `session_records_reach_every_receiver_of_the_bus_rule_including_the_plugin_host`. m3 to be re-run after the rebuild.
- Runner results (built 03:27, load 1.0-2.0, disk 38 GB): vn-it m2_primitives: 6 passed (p6 both layouts, p4 both,
  NEW look-alike both: 2/2 `refused receipt-rejected`, security rules `["P6.event","P6.event"]`, vault never ran),
  4 failed = the deliberate `BLOCKED` stubs (panic by design under `--ignored`). children: 15 passed incl. my two
  fixed tests; 1 FAILED, not mine: `worker_kills_restore_…_stays_durable` round 2 saw `repl.resolve_fail`
  (`A3.resolve`) from sim-0 after the recovery (authority code, A5 in flight; it passed in the 03:06 build).
  front_join 5 passed; dev_cluster 2 passed (incl. the updated `security_lines` unit test).
- 03:37: runner 2 started: phase 1 rebuild with the `receives_records` fix and re-run m3 (both layouts) + auth tests,
  fmt/clippy of the new edits; phase 2 the fail-first reverts (files reverted only for one compile, then restored).
- Runner 2 phase 1 (03:38-03:40, load 1.5-2.4, disk 38 GB): vn-it m3_plugins 2 passed (both layouts): `park ok 00`,
  `vehicles` lists VN1 for the receipt-verified player (2/2), `invalid refused invalid-arguments` 2/2,
  `forged-read ok 0104000000` 2/2 (no acting player), `forged-park refused receipt-rejected` 2/2; after SIGKILL of
  the worker the new worker answers empty then lists VN2; child layout: no other process restarted. vn-server
  `roles::auth::` 11 passed. clippy `--no-deps -p vn-server --all-targets -D warnings`: clean. rustfmt: one diff in
  my new auth test, formatted, recheck clean. Phase 2 failed to start (`--lib` twice in one cargo call; files
  restored and verified); re-run as runner 3.
- Runner 3 (03:41-03:42): fail-first: with each fix reverted (files reverted only for one compile, restored before
  running, `cmp` ok for all 8), every regression test FAILED: vn-server 7/7 (edge trace, chain_broken, deny-list,
  receivers, per-resource limits, backup/restore keys, receipt-bind), vn-store allow-list, vn-cli passthrough. The
  scan reads sources at run time, so it was run separately on a `git archive HEAD` tree: 10 problems incl.
  `edge/mod.rs: 2` and `vn-ca/src/service.rs: 1` typeless; the working tree: only the G1/A5 literal. Temp trees
  removed; disk 38 GB at the end.

## Final report (2026-12-03)

| Item | State | Regression test (fails with the fix reverted: shown 03:42 unless noted) |
|---|---|---|
| 1 typeless security events | FIXED: edge `trace_net_event` / `trace_gateway_window` (type, action, rule, subject, src, count), vn-ca one typed refusal event with `issuance_logged` (I/O error off the security target), supervisor `log.chain_broken` (audit); `KNOWN_TYPELESS` = [] | `edge::security_trace_tests::transport_events_and_gateway_windows_reach_the_security_log_with_their_type`, `supervisor::tests::a_broken_child_audit_chain_is_raised_as_log_chain_broken`, catalogue_scan on HEAD sources (edge 2 + vn-ca 1 reported) |
| 2 deny-list → receipt-key revocation | FIXED: `roles::auth::deny_listed` revokes, `send_keysets` at once | `a_deny_listed_gateways_receipt_key_is_absent_from_the_next_signed_set` |
| 3 idempotency durability | FIXED: `idem` archive member (read after the cut, unreadable table fails the backup), checked before the restore writes, imported into the stage; `[resources.<r>] idem_keys/idem_horizon_h` → `ScriptConfig.idem.per_resource` | `backup::tests::owner_idempotency_keys_survive_a_backup_and_restore`, `archive::tests::extra_member_names_are_an_allow_list`, `roles::services::tests::the_worlds_per_resource_owner_key_limits_reach_the_services_runtime`; plus `resources::tests::per_resource_owner_key_limits_parse_and_are_checked`, `idem::tests::export_dir_reads_the_live_claims_while_the_table_is_open` (new behaviour, no pre-fix equivalent) |
| 4 m3 `receipt=` + R0-1 + negative | DONE: template WIT `receipt=` + `receipt-bind` + `unbound`, `wit/acme-parking.wit`, regenerated (vn-idl), plugin-host bind check (was fail-closed), fixture = `acme-parking`; R0-1 m2 attack test; m3 forged-envelope test. FOUND+FIXED: auth never sent `SessionRecord` to the plugin host (all honest plugin receipts failed `P6.bound_gateway`) | `plugins::linux::tests::receipt_bind_admits_only_arguments_equal_to_the_attested_event`, `session_records_reach_every_receiver_of_the_bus_rule_including_the_plugin_host`; vn-it m3 (both layouts) and m2 look-alike (both layouts) pass; m3 failed before the receivers fix (03:29 run) |
| 5 W6secu-12 remainder | NOT DONE (design in the final message): not contained (vn-plugin IPC frame, vn-plugin-host worker+host, sandbox seccomp, child hook; manifest-only loader + per-file Landlock) | — |
| 6 `vn restore --trust-key/--force-older` | FIXED | `tests::restore_trust_key_and_force_older_flags`, `backup::tests::restore_passes_trust_keys_and_force_older_to_vn_server` |
| coordinator: census `offering` (child layout) | DONE (`TickStats.offering`) | `control::tests::round_trip_every_message` |
| coordinator: clippy items | DONE (edge 1648, idem 521, hooks 152, resources 721) | clippy clean |
| found: children tests (G3/G5, never run) | FIXED test-side: dev summary has no `safe_mode`; `auth.hook_unconfigured` is a start notice | both reproduced alone, pass after |
