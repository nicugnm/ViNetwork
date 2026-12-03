# G4-receipts — wave 7 running report (server-engineer, T3)

Status: IN PROGRESS (started 2026-12-02). Target dir: `$HOME/.cache/vinetwork/target/svc` (own dir, as tasked).

Findings in scope: R0-1 (W6secu-3), R0-2 (W6secu-1, W6code-11), R0-3 (W6secu-2), R0-4 (W6secu-7), R0-6 (W6secu-9),
R0-8 (W6secu-11), W6secu-4, W6secu-12, W6code-13.

## Log

- Read wave7 README, fix-plan step-0 rulings, R2 (W6secu-1..4, 7, 9, 11, 12), R1 (W6code-11, -13).
- Orchestrator note: follow `spec/net.md` N-A1 rev 4.4 rows (codes 16 DUPLICATE / 17 IDEM_UNAVAILABLE, PluginHost
  out of `ServiceCall.from`, `receipt.resource == item resource` in `check_client_batch`, `idem` = CallId text or
  empty refused at decode). Listed for chief-architect ratification below.
- vn-bus: `Receipt` v2 (`resource`, event_type ≤160, domain `vn-bus/receipt/v2\0`, `RECEIPT_RECORD_MAX` 512);
  `ServiceCall` v3 hand-written `Versioned` (no v1/v2 reader, cap 1 MiB + 2,048, `idem`, decode refuses empty /
  CallId-text idem), `PluginHost` removed from senders; `check_caller` B12 side table + no `idem` from gateways;
  `check_client_batch` receipt.resource == item resource; `ClientBatch v2 breaking` (one token in `session.rs`,
  outside the listed G4 lines, needed by R0-1); `idem: None` added to the two `ServiceCall` literals in
  `core/vn-bus/tests/{authz,rpc}.rs` (compile only). Tests in `msg/service.rs`.
- vn-runtime-core: `schema::{package_name_resource, package_resource, check_event_id, check_world_events,
  check_schema_json_package}` (+ unit test); attest max-bytes 768→512; `declared.rs` refuses `-` in field names;
  `receipt.rs` bind paths canonicalised to camelCase at parse, no fallback lookup.
- vn-receipt: envelope v2, `MintRequest.resource`, `Spend` (event mandatory) replaces `Expect`, `Verifier::evidence`,
  `WrongResource`/`KeySetStale`, `is_forgery`, key-set `check_fresh` (10 min, ≤1 h), install takes `now_wall_ms`.
- gateway registry drops foreign-package/duplicated events; mint passes the registry key. vn-services: one spelling,
  canonical args to the handler, spend vs evidence, owner-key claim stage (last, after fence), claim-rate bucket,
  release on not-run, `Duplicate`/`IdemUnavailable`. vn-store idem.rs rewritten (per-resource quota/horizon, release
  records, group commit, export/import). idem_lane batching; lane.rs idem variants (out of path, 2 variants).
  services node: CallId durable claim removed, codes 16/17. calls.rs carries `idem`. plugins.rs gate: spend with
  `receipt=` event, node-start verifier instant (W6code-13), evidence; plugin host strips player/session unless
  verified. receipts.rs: revoke, liveness 45 s, weak keys, window cap, announce/new-key rate limits. Node verifier v2 +
  vectors regenerated. sdk/api `duplicate` appended + relocked (vn-idl golden bless). Templates split acting player.
  supervisor: PluginSpawn per-group rate limit.
- Switched to shared target `server` (coordinator, disk); deleted `svc`.
- Stopped building at 31 GB used in vn-build (README stop rule; `core` 9.7 GB, `server` 15 GB). rustfmt applied to
  every touched file (per-file `rustfmt --edition 2024 --check`: clean). clippy, vn-server lib tests, fail-first
  revert runs and vn-it NOT run (see final report).

## Final report (2026-12-02)

| Item | State | Regression tests (all new; fail-first revert run NOT done: builds stopped on disk) |
|---|---|---|
| R0-1 / W6secu-3 | fixed (code); m2 end-to-end attack test not written | vn-receipt `a_receipt_whose_resource_differs_from_its_package_is_refused`, `a_look_alike_event_of_another_resource_fails_the_event_check`, `a_version_1_envelope_is_malformed`; envelope `the_worst_case_envelope_fits_1024_bytes` (1,020 B), `a_version_1_envelope_is_refused`; runtime-core `the_package_rule_names_the_declaring_resource`; gateway `foreign_package_and_duplicated_events_are_dropped`; vn-server `an_event_declared_outside_its_resources_package_refuses_the_world` (not run); vectors `foreign_package`, `version_1_envelope`; Node `verify without an event type ...` |
| R0-2 / W6secu-1 / W6code-11 | fixed in services node, store table, lane; per-resource Q/H config, backups and KV not wired (NEEDS) | vn-store idem `a_full_resource_refuses_only_its_own_new_keys`, `a_released_key_can_be_claimed_again_also_after_a_restart`, `a_batch_decides_in_order_and_commits_once`, `claims_survive_a_backup_and_restore_round_trip`; idem_lane `claims_sent_together_are_group_committed` (not run); bus `version_3_carries_the_owner_key_and_older_bodies_are_refused`. Not written: 300,000-CallId test, claim-order tests through `ScriptServices` |
| R0-3 / W6secu-2 | fixed (verifier, services runtime, plugin host, plugins gate, templates); m3 fixture `receipt=` not done | vn-receipt `evidence_proves_the_player_without_spending`; plugin host `the_acting_player_reaches_a_plugin_only_with_verified_evidence`; plugins.rs `evidence_sets_the_player_only_from_a_verified_receipt` (not run); template `mutating_methods_act_only_for_the_attested_player`; C++ smoke (not run) |
| R0-4 / W6secu-7 | fixed (services validator, events.json names, bind paths) | `only_the_camel_case_spelling_passes_and_the_handler_gets_the_validated_value`; receipt.rs bind spelling asserts |
| R0-6 / W6secu-9 | fixed in `check_caller` (rule string is `TD5`: NEEDS G1) | `b12_the_asserted_side_follows_the_senders_roles` |
| R0-8 / W6secu-11 | fixed (verifier, Node, auth re-sign ≤30 s) | `stale_key_sets_are_refused_at_install_and_at_verification`; receipts.rs `the_set_is_re_signed_with_its_signing_instant_at_least_every_minute` (not run); Node minVersion test |
| W6secu-4 | fixed in `KeySetAuthority` (revoke, 45 s liveness, weak keys, window cap, rate limits); deny-list call site NEEDS G3 | receipts.rs `deny_listed_and_silent_gateways_lose_their_keys`, `weak_keys_long_windows_and_floods_are_refused` (not run) |
| W6secu-12 | partial: PluginSpawn rate limit only | supervisor `plugin_worker_spawns_are_rate_limited_per_group` (not run) |
| W6code-13 | fixed (gate verifiers start at node start) | plugins.rs `the_first_receipt_of_an_audience_after_a_node_start_is_accepted` (not run) |

- Crate tests (server target, load 3.55): vn-bus, vn-receipt (27), vn-receipt-vectors (2), vn-runtime-core (80),
  vn-services (56), vn-store, vn-gateway (80), vn-plugin-host (28), vn-egress all PASS; Node 68/68 PASS. vn-server
  lib blocked: vn-cell-worker (G2 in flight, `resend_surrenders`) does not compile; a stale vn-bus rlib in the shared
  target (race with another build) was refreshed by touching my sources.
