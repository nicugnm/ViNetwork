# A1-authority — running report (server-engineer, wave 5, T3)

Status: FINAL (2026-12-01), plus "Part 2 (continued)" at the end. Part 1 done; Part 2 (ADR-0003 rev 4.2
brief) steps 1–2 partly done, steps 3–6 not started. The final report is at the end of this file.

## State found
- Working tree clean in my owned paths at start (HEAD 6aaea1d). `instruction/spec/net.md` does not exist yet.
- B2 / arch-lint AL002+AL003: vn-cell-manager (core domain, role cell-manager) may not depend on vn-services (script
  domain, role services). So `vn_services::fence::LeaseAuthority` cannot be linked by vn-cell-manager; the cm
  *process* composition (vn-server, the only all-roles crate) must plug it in. Plan below avoids violating B2.

## Plan (Part 1)
1. vn-bus wire: FenceCheck v2 (full SpaceRef, 5-way verdict, v1 readable), lease mutate/lookup/holder-check messages,
   authz (senders below → cell-manager).
2. vn-cell-manager: fence journal on the ConsensusLog (conditional append on (partition, partition lease epoch)),
   self-grant of all `vn.leases/authority` partitions, CmBus dispatch of the lease messages to a pluggable
   authority host, placer_moved hook, 1 s tick, journal compaction.
3. Client API for I1 (milestone 1, below).
4. W3code-8 root fix; HeartbeatAck v2 in spec/net.md; QA stress of sim_basic/sim_chaos and vn-bus parity.

## Milestone 1 — client API for I1-integration (published; wire layout final, code landing now)

B2 / arch-lint forbids vn-cell-manager → vn-services (AL002 trust domains, AL003 roles). So the lease authority is
*hosted* by the cm through a trait object, and the two thin vn-services ↔ wire adapters live in vn-server (the only
crate that may combine roles). I write both adapters as tested reference code in
`server/vn-cell-manager/tests/common/fence_bridge.rs` (a dev-dependency on vn-services, allowed for tests); I1 copies
them into vn-server (suggested `server/vn-server/src/fence.rs`). Nothing else is needed from I1 on the cm side.

### Bus messages (vn-bus `msg::control`; all `plane: Control`, `delivery: Rpc`, receiver `cell-manager`)

| Type | Name | Senders | Body (wire order) | Answer |
|---|---|---|---|---|
| 0x200A v2 | `FenceCheck` | services, plugin-host, store, egress | `lease: FencedLease, actor: EntityId, space: SpaceRef` | `FenceCheckResult` |
| 0x200B v2 | `FenceCheckResult` | cell-manager | `verdict: FenceVerdict {Admitted=0, Stale=1, NotMember=2, WrongSpace=3, Unavailable=4}` | — |
| 0x2011 | `LeaseMutate` | cell-worker, services | `call: CallId (UUIDv7), key: ScopedLeaseKey{resource, key}, actor: EntityId, space: SpaceRef, op: LeaseOp` | `LeaseAnswer` |
| 0x2012 | `LeaseAnswer` | cell-manager | `call: CallId, outcome: LeaseOutcome` | — |
| 0x2013 | `LeaseLookup` | cell-worker, services | `key: ScopedLeaseKey` | `LeaseLookupResult` |
| 0x2014 | `LeaseLookupResult` | cell-manager | `outcome: LeaseLookupOutcome` | — |
| 0x2015 | `LeaseHolderCheck` | cell-worker | `entity: EntityId, space: SpaceRef` | `LeaseHolderCheckResult` |
| 0x2016 | `LeaseHolderCheckResult` | cell-manager | `verdict: HolderVerdict {NoLease=0, Live=1, Stale=2, Unavailable=3}` | — |

- `LeaseOp` = `Acquire{holder: HolderComponent, ttl_ms: u64, cooldown_ms: u64}` | `Renew{epoch: FenceEpoch}` |
  `Release{epoch: FenceEpoch}`; `HolderComponent` = `Entity{anchor: EntityId, group: BoundedVec<EntityId, 64>}` |
  `Scene{members: BoundedVec<EntityId, 64>}`.
- `LeaseOutcome` = `Granted{lease: FencedLease}` | `Renewed` | `Released` | `Denied{retry_after_ms: u64}` | `Stale` |
  `Refused` | `Quota` | `Unavailable` | `Busy` (1:1 with `vn_services::fence::Answer`).
- `LeaseLookupOutcome` = `Vacant` | `Held{lease, active_space, expires_in_ms: u64, holder: HolderComponent}` |
  `Unavailable`.
- Authorization (receiver side, cm): the role sets above; `LeaseMutate` and `LeaseLookup` also require that the sender
  **hosts `key.resource`** in the cm's `AssignmentView` (TD5). So I1 must fill the cm's `vn_cell_manager::Assignments`
  with `(script child NodeId, resource)` for every sim/services child and every resource it hosts; otherwise every
  lease call is denied (`bus.assignment_denied`). `FenceCheck` and `LeaseHolderCheck` carry no resource binding.
- Store and egress MAY send `FenceCheck` (new role set `FENCE_ADMITTERS`); cell-worker may not (it receives no fenced
  operation). v1 `FenceCheck` bodies decode only for an acting *entity* in the *base* Space (v1 had no kind); a v1
  `FenceCheckResult` decodes `admitted` as Admitted/Stale.

### Client side (what I1 wires)
- `AuthorityClient` over the bus (sim and services executors; vn-kv / vn-egress / plugin-host fence checks):
  `BusAuthorityClient { bus: vn_bus::Bus, cm: NodeId }` in fence_bridge.rs. `mutate` uses
  `bus.call_at_least_once(cm, &LeaseMutate{..}, meta, 20 s, 2 s)` (the CallId dedupe makes retries safe, P3); `view`,
  `admit` and `holder_check` use one request with a 2 s timeout and map any transport failure to `Unavailable` (fail
  closed). Then: `LeasesHost::new(client, binding, system_wall())` per executor,
  `executor.set_lease_recheck(AuthorityRecheck(client))`, and `admit_fenced(&*client, lease, entity, space)` for
  `vn_kv::FenceAdmission` / `vn_egress::FenceAdmission` / the plugin host's gatekeeper.
- cm side: `CmBus::install_fence(Box<dyn vn_cell_manager::fence::FenceAuthority>)` before `run`, with
  `CmFence(LeaseAuthority::new(AuthorityConfig::default()))` from fence_bridge.rs. The cm then grants itself all P
  authority partitions (P = `FenceAuthority::partition_count`, default 1024), journals through the ConsensusLog
  (conditional on the partition lease epoch), re-grants a lost partition, calls `tick` every 1 s and compacts the
  journal. `CmBus::placer_moved(entities, to)` is the hook for the M4 placer (no placer exists yet, so no Space moves
  before M4).

## Progress log
- Part 1 milestone 2 (code landed, tests green): vn-bus wire types (control.rs), mod.rs registration + TD5 body
  check, vn-cell-manager `fence.rs` (trait), `state.rs` (journal, format 3), `manager.rs` (fence API, restore),
  `bus.rs` (hosting, dispatch, upkeep, compaction, `placer_moved`), `tests/fence.rs` (10 end-to-end tests) and the
  reference adapters `tests/common/fence_bridge.rs`. `instruction/spec/net.md` created with the entries.
- Name change against the first publication: the wire holder type is `HolderComponent` (not `LeaseHolder`, which
  collides with `vn_bus::authz::LeaseHolder`).
- PART 2 go received (brief `instruction/handoff/wave4/authority-amendments.md`); starting after Part 1 wrap-up.
- Part 1 W3code-8 fixed (2 causes, both at the root): a draining Cell kept publishing ghosts and stream deltas until it
  surrendered, and a receiving Cell reported every frame of a Cell its map no longer listed (released by the planned
  migration, or a lease not learned yet) as `repl.stale_lease A3.lease`. Now a draining Cell publishes nothing and the
  Cell-level check raises the event only for a lease the receiver's map has definitely superseded (same rule as
  `vn_repl::AuthorityView`). Regression test `vn-cell-manager tests/cluster_seam.rs`
  `inproc_/uds_planned_migration_raises_no_stale_lease_on_honest_workers`: without the fix 3/3 runs FAIL (6 events
  each, sender `CellLeaseToken{cell 2, lease 1}` = the migrating Cell); with it both pass.
- QA (vn-cell-worker sim crash): REPRODUCED, not a flake on this host. With `--features testkit`, the sim_chaos test
  binary died with SIGSEGV in 27 of 30 whole-binary runs and sim_basic in several (60 runs, test-threads 1/2/3/4/16);
  every sim_chaos test crashes also alone with `--test-threads=1`; `RUST_MIN_STACK=64MiB` changes nothing (5/5
  crash), so it is not a stack overflow. dmesg: `segfault at 8 ip 0000000000000008` (jump through a null vtable) and
  `segfault at 8 ... error 4` in `alloc::vec::Vec<vn_types::id::CellId>::dedup` (addr2line of `0x33544c`; the Vec's
  data pointer is null = heap/stack corruption), `traps: ... invalid opcode` too. Crashes spread over 21 CPU
  threads/12 cores and only in the sim test processes (dmesg since boot: 46 sim_chaos, 10 sim_basic; no rustc/cargo),
  so it is not a single bad core. Safe code cannot do this: the cause is in unsafe code of a dependency or in a
  miscompilation. Not yet attributed (no gdb/valgrind in vn-build); next step an ASan build (nightly
  `-Zsanitizer=address`). vn-bus `parity`: 60/60 passed, flake not reproduced.
- Part 2 (rev 4.2 brief) in progress, steps 1–2 partly landed and green at crate level:
  - H6-1 attempt ids: DONE in the Cell (`attempt` in the signed header, per-source-lease highest-attempt-seen makes a
    refusal final, answers act only on the outstanding attempt, Refused window 240 ticks, Queries repeat). Tests
    `vn-cell-worker tests/authority_h6.rs` `h6_1_stale_refused_after_retry` (trace t1), `..._slow_retry`
    (retry 20 ticks, second Refused +8), `h6_1_late_refused_ignored`.
  - H6-6 lease addressing: PARTIAL (receiver token in the answer bodies + `header.target` token, enforced in
    `Cell::handle` for every path; no 57-byte frame header yet). Test `h6_6_replacement_drops_predecessor_query` (c1).
  - H6-2 Commit / ARRIVING / Cancelled: PARTIAL (Cell machine done; third parties still take the signed Offer link;
    gateway shim not replaced). Tests `h6_2_commit_lost`, `h6_2_cancelled_arrival_is_discarded`.
  - Mutation check: removing the attempt check in `on_refused` and the `to` check in `Cell::handle` makes
    `h6_1_stale_refused_after_retry`, `..._slow_retry` and `h6_6_replacement_drops_predecessor_query` FAIL (3/6).

---------------------------------------------------------------------------------------------------------------------

# FINAL REPORT (A1-authority, server-engineer, wave 5)

## Result

- **PART 1 done** (one QA item localised but not attributed). The P4 lease authority is hosted by the cell manager:
  a ConsensusLog journal with the conditional append on (partition, partition lease epoch), self-grant of all
  `vn.leases/authority` partitions, re-grant of a lost partition, 1 s `tick`, journal compaction, backup/restore of the
  journal, a `placer_moved` hook, and the bus surface (FenceCheck v2 with the full Space and a five-way verdict; lease
  mutate / lookup / holder-check). B2 forbids vn-cell-manager → vn-services, so the authority plugs in through the
  object-safe `vn_cell_manager::fence::FenceAuthority`; the tested reference adapters (cm side, and the bus
  `AuthorityClient`) are in `server/vn-cell-manager/tests/common/fence_bridge.rs` for I1 to copy into vn-server
  (milestone 1 above). W3code-8 is fixed at the root with a regression test that fails without the fix. `HeartbeatAck`
  v2 is recorded in `instruction/spec/net.md` (new file) and reviewed.
- **QA:** vn-bus `parity` 60/60 (flake not reproduced). The vn-cell-worker sim crash is **reproducible** on this host
  (sim_chaos SIGSEGV in ~90 % of runs, also single-threaded; not stack size; faults inside std `Vec::dedup` with a null
  data pointer, i.e. memory corruption); see Verified for the AddressSanitizer result.
- **PART 2 partly done** (brief steps 1–2): H6-1 attempt ids done; H6-6 receiver-lease addressing done in the Cell
  (body field, not yet the 57-byte frame header); H6-2 Commit/ARRIVING/Cancelled done in the Cell, but third parties
  still take the signed Offer as the link. Six trace-replay tests (t1 twice, late Refused, Commit lost, Cancelled,
  c1); three of them fail when the new checks are removed. Steps 3–6 (committed links for third parties and the
  gateway, cm walk/fetch proofs, recovery/relay/dead leases/store gate, equivocation, decisions) are **not done**.

## Items (integration-needs and task list)

| Item | State | Regression / evidence |
|---|---|---|
| P4 lease authority in the cm (H2): LeaseAuthority with all partitions, JournalSink over the ConsensusLog (conditional), `placer_moved`, `tick` | DONE (wave 5, A1); the vn-services adapter itself must live in vn-server (B2), reference in tests | `vn-cell-manager tests/fence.rs` (10 tests), `state::tests::the_fence_journal_appends_only_under_the_current_partition_epoch` (FAILS with the epoch condition removed, checked), `fence_journal_snapshots_restore_old_formats_and_refuse_unreachable_journals`, `state_props` (fence commands added to the generator) |
| Bus messages for lease acquire/renew/release/view and the recovered-copy check; FenceCheck with the SpaceRef kind; WrongSpace/NotMember/Unavailable; store and egress may send it | DONE (wave 5, A1) | `msg::control::tests::{fence_check_v2_round_trips_and_reads_what_v1_could_express, lease_messages_round_trip_at_their_largest, fence_and_lease_senders_are_the_p4_hosts}`; `tests/fence.rs::lease_calls_are_bound_to_the_resources_the_sender_hosts` |
| Client API for I1 (sim `vn:leases` host, kv/egress fence check over the bus) | DONE (wave 5, A1): milestone 1 above; `BusAuthorityClient` tested end to end over the in-process bus | every test in `tests/fence.rs` uses it |
| W3code-8 (stale-lease events on planned migration) | DONE (wave 5, A1) | `cluster_seam.rs::inproc_/uds_planned_migration_raises_no_stale_lease_on_honest_workers` (3/3 FAIL without the fix) |
| HeartbeatAck v2 in spec/net.md; review of H1a's vn-bus edit | DONE (wave 5, A1): entry written, edit reviewed, no change needed; ratification stays with network-architect | `heartbeat_ack_v2_round_trips_and_reads_v1_bodies` |
| QA: stress sim_basic / sim_chaos | Investigated, NOT FIXED: reproduced and localised (Verified); root cause not fixed | scratchpad scripts `stress.sh`, `segv*.sh`, `asan.sh` |
| QA: vn-bus parity flake | NOT REPRODUCED: 60/60 | — |
| PART 2 H6-1 attempt ids | DONE in the Cell machine | `authority_h6.rs::h6_1_stale_refused_after_retry`, `..._slow_retry`, `h6_1_late_refused_ignored` |
| H6-6 lease addressing and target lease in the digest | PARTIAL: digest v2 with the target token; answers carry a `to` token checked by every receiving Cell; 57-byte frame header and the bus `addressed` rule NOT DONE; Forwarded/ArrivalCheckpointed/Ghost/GhostDrop still CellId | `h6_6_replacement_drops_predecessor_query` (trace c1) |
| H6-2 Commit / ARRIVING / Cancelled | PARTIAL: Cell machine done; `AuthorityLink::Committed`, the third-party rule (§3.2 item 6), the gateway on `vn_repl::AuthorityView` (item 7) and target-side escalation NOT DONE; b1/b2 tests not written | `h6_2_commit_lost`, `h6_2_cancelled_arrival_is_discarded` |
| H6-3, H6-4, H6-5, H6-7, H6-8, H6-9, H6-10, H6-11, H6-12 | NOT DONE (brief steps 3–6; out of time) | — |

## Implemented vs remaining

Implemented (wave 5):
- vn-bus: `FenceCheck`/`FenceCheckResult` v2 (explicit v1 decoders), `FENCE_ADMITTERS`, `LEASE_CALLERS`,
  `LeaseMutate`/`LeaseAnswer`/`LeaseLookup`/`LeaseLookupResult`/`LeaseHolderCheck`/`LeaseHolderCheckResult`
  (0x2011–0x2016), a TD5 body check (the sender hosts `key.resource`); `bus_message!(T v2 breaking {..})`;
  Accept/Have/Refused/Query/Defer at schema 2 with `attempt` and `to: CellLeaseToken`; `Commit` 0x1013, `Cancelled`
  0x1014.
- vn-repl: `OfferHeader{target: CellLeaseToken, attempt}`, digest domain v2, `commit_digest`, `OfferHeader::commit`,
  `CommittedLink`, `AuthorityContext::verify_commit` (fails closed by default), `check_offer` compares the whole token.
- vn-cell-manager: `fence` module (trait, `FenceNow`, `FenceWrite`); `state` format 3 journal, commands 19–22, caps,
  `check_reachable` journal invariants, backup marks; `manager` fence API, journal restore, `mono_now`; `bus` hosting
  (`install_fence`, `fence_ready`, `placer_moved`, dispatch, parked mutations ≤4096, upkeep, compaction, stats,
  `CmBusConfig::{fence_upkeep, fence_compact_every}`).
- vn-cell-worker: W3code-8; `EntityState::Arriving`, per-lease attempt counter and highest-attempt-seen table (bounded
  4096), answers per attempt, Refused window, repeating Queries, Accept repeat, Commit signing and re-send, Cancelled,
  `TransferCounters`, `verify_commit` against the lease history; testkit fault hook (`Fault::{Deliver, Drop, Delay,
  Replace}`) and `SimConfig::tweak`.
- vn-proto: registry Offer digest domain v2.

Remaining (Part 2, in brief order): the 57-byte frame header with the `addressed` column and the bus drop counter
(§2.2), with the answers' `to` moved there and Forwarded/ArrivalCheckpointed/Ghost/GhostDrop addressed by token;
`Proof`/`LinkSig` replacing `InboundLink`, committed lineage with `made` and the 24 s age, batch schema 2,
`OfferCopy.commit` (§2.1, §2.3); `AuthorityLink::{Committed, Resolve}`, the third-party rule, keyframes, and the gateway
moved onto `vn_repl::AuthorityView` (step 3); walk answers with proofs and the fetch claim (step 4); `recovery.rs`
`valid`/`supersedes`, verified reports, relay, `continuity_epoch` dead links, C4 scope, the complete-report rule, CAS
actions with `SweepAck`, the store `CheckpointOpen`/`SweepClosed` gate and the equivocation index P1–P3 (step 5);
decision binding (step 6); FZ-7/FZ-27 targets and corpus (they construct `OfferHeader` and will not build until
updated).

## Changed

Owned paths: `core/vn-bus/src/msg/{control,authority,common,mod (registration lines + body checks)}.rs`,
`core/vn-repl/src/{authority,checkpoint,recovery,wire,lib}.rs`, `core/vn-repl/tests/authority_a3.rs`,
`server/vn-cell-manager/{Cargo.toml (dev-dep vn-services), src/{fence (new),state,manager,bus,lib}.rs,
tests/{fence.rs (new), common/fence_bridge.rs (new), cluster_seam.rs, state_props.rs}, benches/cell_manager.rs}`,
`server/vn-cell-worker/{src/{cell,msg,rtj,bus_binding,worker,ctx,config,testkit,lib}.rs,
tests/{authority_h6.rs (new), sim_behaviour.rs, sim_chaos.rs}, benches/worker.rs}`,
`server/vn-store/tests/checkpoint.rs`, `instruction/spec/net.md` (new), this report.

Outside the listed paths (consequential, mechanical; each one needed to keep the workspace compiling after my type
changes, or named by the brief): `core/vn-bus/src/msg/macros.rs` (the `v2 breaking` form the brief asks for),
`core/vn-bus/src/testing.rs` (samples of the new and changed types), `core/vn-bus/tests/{authz,malformed,parity,
proptest_codec,rpc}.rs` and `benches/bus.rs` (fixtures), `core/vn-proto/src/registry.rs` (Offer digest domain v2) and
`core/vn-proto/tests/registry_vn_repl.rs`, `server/vn-server/src/edge/stream.rs` (2 lines: `target.cell` and a test
fixture), `tests/vn-it/tests/m1_rtj_chaos_sim.rs` (`tweak: None`). No change to authz.rs, frame.rs or
vn-gateway (allowed, not reached).

## Verified (vn-build, rustc 1.100.1, `CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1a-clock`, debug)

- `cargo test -p vn-types -p vn-bus -p vn-repl -p vn-cell-manager -p vn-store -p vn-proto --no-fail-fast` and
  `cargo test -p vn-cell-worker --features testkit --lib --test sim_basic --test sim_behaviour --test authority_h6`:
  **433 passed, 1 failed** (42 test binaries). The failure is `vn-bus proptest_codec::samples_cover_the_catalogue`:
  type 0x2106 (I1's new type in `msg/session.rs`) has no sample in `testing.rs` (NEEDS below).
- After the last change (ARRIVING promotion on `CellFenced`, census fix): `cargo test -p vn-cell-worker --features
  testkit --no-fail-fast`: lib 18, authority_h6 6, sim_basic 1, sim_behaviour 8, sim_chaos 4 — all passed;
  `cargo test -p vn-cell-manager --test cluster_seam --test fence`: 20 + 10 passed (the Commit protocol over the real
  in-process and UDS mTLS buses, migrations, kills, restores).
- `cargo test -p vn-it --test m1_rtj_chaos_sim` (qa's RTJ chaos on the testkit, with the Commit protocol): 2 passed (105.6 s).
- `cargo clippy -p vn-types -p vn-bus -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-proto
  --features vn-cell-worker/testkit --all-targets -- -D warnings`: clean (re-run for vn-cell-worker after the last
  change: clean).
- `cargo fmt -p vn-types -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-proto -- --check`: clean;
  `rustfmt --check` on every vn-bus file I changed and on the foreign files I touched: clean.
- `cargo check --workspace --all-targets`: the only errors are I1's in-flight `ChildKind::Services` matches in
  vn-server (child.rs, plan.rs, sandbox.rs).
- Mutation checks (temporary edits, restored): removing the attempt check in `on_refused` and the `to` check in
  `Cell::handle` → 3 of 6 `authority_h6` tests FAIL; removing the journal's epoch condition →
  `the_fence_journal_appends_only_under_the_current_partition_epoch` FAILS; reverting W3code-8 → both migration
  tests FAIL 3/3.
- Sim crash investigation:
  - Part-1 binaries (built with `--features testkit` before the Part-2 changes), whole binaries, test-threads
    1/2/3/4/16: sim_basic + sim_chaos 60 runs → 23 passed, 37 SIGSEGV; every sim_chaos test crashed also alone at
    `--test-threads=1`; `RUST_MIN_STACK=64MiB`: 5/5 still crashed (not a stack overflow). dmesg: `segfault at 8 ip
    0000000000000008`; `segfault at 8 ... error 4` at file offset 0x33544c = `alloc::vec::Vec<vn_types::id::CellId>::
    dedup` (addr2line; null data pointer); `traps: ... invalid opcode`; 56 crashes on 21 CPU threads, only in sim test
    processes (none in rustc/cargo), i.e. not one bad core.
  - The current tree: AddressSanitizer (nightly `-Zsanitizer=address`, sim_chaos, 3 full runs): **no ASan report,
    no crash**; normal debug build: 3 full runs + 1 full crate run, no crash. So the crash is not reproducible on the
    current tree and ASan found no memory error. Not attributed: a layout-dependent fault (miscompilation, or unsafe
    code in a dependency whose fault ASan does not instrument, e.g. assembly) stays possible. vn-bus `parity`: 60/60.
  - The ASan run did find a **real regression of my Part-2 change**, fixed before this report: the crash test's final
    census counted only ACTIVE entities, and with the Commit hop an entity can be ARRIVING at the census instant
    (diagnosed: ARRIVING at tick 1954, Commit sent at 1953, ACTIVE one tick later). The census now counts present
    entities (`Sim::present_entities`); `check_no_loss` already proved each exists exactly once. Separately an honest
    source crash between Accept and Commit could leave an arrival ARRIVING for ever (no sweep action for it yet):
    `Cell::source_fenced` now makes such an arrival ACTIVE when `CellFenced` names its source lease (the
    pre-amendment behaviour the current sweep rules decide on) until step 5 lands.

- Not run: `cargo nextest`, a `bus.serialize = always` child-layout run, `fuzz/run-smoke.sh` (fz07/fz27 need the header update first), release builds, Windows, the vn-server binary (I1's in-flight errors block it).

## Deviations

- B2/AL002/AL003: the authority is hosted through a trait in vn-cell-manager; the vn-services adapter lives in
  vn-server (reference in cm tests). Recommended follow-up: move the sans-I/O `vn_services::fence` module to a core
  crate so the cm links it directly (NEEDS).
- `FenceCheck` v1 decodes only for an acting entity in the base Space (v1 cannot name a Space kind); v2 no longer
  returns the key's current epoch (information minimisation).
- `LeaseHolderCheckResult` carries the verdict only (anchored leases may belong to other resources).
- Lease calls need the cm's `Assignments` filled (fail closed): every lease call is denied until I1 records
  `(script child NodeId, resource)` pairs.
- Rev 4.2: the receiver token travels in the message body (`to`), not in the 57-byte frame header; third parties
  still accept the signed Offer link (announcements are made only after the Commit); ARRIVING entities are reported to
  sweeps as Active and promoted on `CellFenced` of their source (interim until `LiveState::Arriving` and
  `SweepAction::Discard`).
- `sim_chaos::single_worker_crash_recovers_every_committed_entity` now counts present entities instead of ACTIVE
  ones (reason above; not a weakening: its invariant is C5 "no lost entity", which in-flight transfers satisfy).
- `[INVENTED]` values: journal caps (1 MiB per partition, 128 MiB total, 16,384 records, trim ≤4096), compaction soft
  sizes (256 records / 64 KiB) and periods (1 s upkeep, 10 s compaction), 4096 parked lease calls, 64 re-grants per
  pass, 4096 remembered source leases per Cell, `offer_refuse_window` 240 ticks and `accept_repeat` 8 ticks (both from
  the brief).

## Assumptions / Unknowns

No game facts involved. Nothing added to `04-open-questions.md` (not my file). The cm cannot verify that a lease
call's acting entity is held by the sending worker (no entity table in the cm): the actor is the sending host's TD5
binding, as contracts P4 states ("the receiving host binds the actor") — for security-engineer review.

## README notes (for the orchestrator)

- P4 fenced leases are now served by the cell manager over the bus (acquire/renew/release/view, fenced admission for
  store/egress/plugin host, the recovered-copy re-check), journaled in the ConsensusLog, surviving cell-manager
  restarts and backups. Wiring in vn-server (adapter + `install_fence` + clients) is I1's step.
- Planned Cell migrations no longer raise false `repl.stale_lease` security events.
- Authority transfer protocol: attempt ids, receiver-lease addressing and the Commit step (ADR-0003 rev 4.2 steps 1–2,
  partial) are in the Cell; the rest of rev 4.2 (third-party committed links, cm proofs, recovery, equivocation) is
  open. Wire clean break: dev stores must be re-created (`vn world init`).

## NEEDS

- NEEDS: I1-integration — wire P4 in vn-server: copy `server/vn-cell-manager/tests/common/fence_bridge.rs` into
  vn-server (e.g. `src/fence.rs`); in the cm child `cm_bus.install_fence(Box::new(CmFence::new(AuthorityConfig::
  default())))` before `CmBus::run`; fill the cm's `vn_cell_manager::Assignments` with `(script child NodeId,
  resource)` for every sim/services child (lease calls are denied otherwise); give sim/services executors
  `LeasesHost::new(Arc<BusAuthorityClient>, binding, system_wall())`, `set_lease_recheck(AuthorityRecheck(..))` and
  `arrive_recovered`; give vn-kv / vn-egress / the plugin-host gatekeeper `admit_fenced(&*client, ..)`; link
  store, egress and plugin-host children to the cm (they send `FenceCheck`).
- NEEDS: I1-integration — add a `testing.rs` sample for your new type 0x2106 (`vn-bus
  proptest_codec::samples_cover_the_catalogue` fails without it).
- NEEDS: chief-architect (route to the vn-services owner) — move the sans-I/O `vn_services::fence` module (and
  `partition_of`) into a core crate, so the cell manager links the authority directly and the vn-server adapter
  disappears (B2/AL002 forbid the direct edge today).
- NEEDS: chief-architect — the rest of ADR-0003 rev 4.2 (brief steps 3–6; H6-2 third-party half, H6-3…H6-12) is not
  implemented; re-dispatch it (T3/T4). Ready ground: attempts, Commit/ARRIVING/Cancelled, `CommittedLink`,
  `verify_commit`, testkit fault hook and trace-replay harness (`tests/authority_h6.rs`).
- NEEDS: security-engineer / fuzz owner — `fuzz/fuzz_targets/fz07_authority.rs` and `fz27_checkpoint.rs` construct
  `OfferHeader` and must take `target: CellLeaseToken` and `attempt`; refresh the FZ-7/FZ-27 corpora (digest v2).
  Review: the lease-call TD5 binding at the cm (actor entity asserted by the sending host), and the sim crash
  (Verified): not reproducible on the current tree and ASan-clean, but unexplained on the earlier build.
- NEEDS: network-architect — ratify the new `instruction/spec/net.md` entries (HeartbeatAck v2 review, FenceCheck v2,
  0x2011–0x2016, the rev 4.2 answer/Commit/Cancelled layouts, the body-`to` interim) and the ConsensusLog format 3.
- NEEDS: qa-engineer — keep the sim stress (`stress.sh` pattern: `--features testkit`, 30× per binary, test-threads
  1/2/3/4/16) in the nightly set; it reproduced the crash 27/30 on the earlier build.

---------------------------------------------------------------------------------------------------------------------

# Part 2 (continued) — A1-authority, wave 5

## Result

- **Priority regression (I1: `D9.owner_only` after hand-offs) — attributed and fixed.** The cause was my Part-2
  Commit step (H6-2), not W3code-8 and not the gateway or edge. With the Commit hop, the source removes the
  entity, and publishes that removal in its stream, when it receives the Accept. The target announces the entity
  only after the Commit arrives, one hop later. In that gap the gateway applied the source's removal, dropped the
  entity from its mirror and refused the owner's next input as `D9.owner_only`. Fix in the Cell: a handed-off entity
  is published as removed only after `departure_grace` (16 ticks). Until then, owner input still reaches the source,
  which forwards it to the target.
  - The second I1 symptom (the two-worker-kill census one entity short) has the same origin. The vn-server census
    counted only ACTIVE entities, so an entity in its ARRIVING hop counted nowhere. The census and the orphan check
    in `vn-server/src/roles/worker.rs` now use the new `Hosted::is_held()` (ACTIVE or ARRIVING). That restores the
    pre-H6-2 counting: only an Offer in flight is uncounted.
  - W3code-8's guarantee is kept: draining Cells still publish nothing, and the planned-migration tests are green.
- **H6-6 finished at the wire level:** the 57-byte frame header with the receiving Cell's `(to_cell, to_lease_epoch)`,
  the `ADDRESSED` flag and the rule column `addressed: required`. The answers, Commit, Cancelled, Offer,
  ForwardedOwner, ArrivalCheckpointed, Ghost and GhostDrop no longer carry `to` in their bodies (schema 2, no v1
  reader). Both buses refuse a missing or unexpected receiver token. The cell-worker binding drops, and counts
  (`BindingStats::stale_addressed`), a frame addressed to another lease of a Cell it holds; the Cell re-checks
  transfer answers when it processes them. An Offer must be addressed to exactly its signed `header.target`.
- **0x2106 codec sample:** already added by I1 (`ReceiptKeyAnnounce` in `testing.rs`); nothing to do.
- **Not done:** the third-party half of H6-2 (committed links, the gateway on `vn_repl::AuthorityView`), H6-3, H6-4,
  H6-5, H6-7, H6-8 and H6-9…H6-12 (brief steps 3–6). The priority regression and the frame header took this
  session; the reasons and the plan are under Remaining.

## Regression attribution (evidence)

| Step | Result |
|---|---|
| Reproduce, before any fix: `m1_process ... ladder ... dev_layout` | FAILED: "2 gateway D9.owner_only refusals" (assert at m1_process.rs:1431) |
| Hypothesis | the Commit hop (H6-2). The source removes e from its stream at the Accept (`removed`), and the target announces only after the Commit. The gateway applies `despawns` while its authority view still names the source as holder (`gateway.rs` despawn loop), so the mirror drops e and the next owner record is refused (`gateway.rs:1364`). W3code-8 (a draining Cell is silent) is not on this path: the drained Cell's entities come back through the sweep/Recover grant with the owner in their records. |
| In-crate proof: `vn-cell-worker tests/authority_h6.rs::h6_2_handoff_is_announced_before_the_source_removes_the_entity` | with `departure_grace = 0`: FAILS, "the source removed e (tick 276) before the target announced it (tick 277)"; with the fix: passes |
| After the fix (W3code-8 left in place): ladder test, dev layout | passed, "0 gateway D9.owner_only refusals" |
| Ladder test, child layout | passed, 0 refusals |
| `m2_demo`, child layout | passed (6 bots + mock client, reload 69 ms) |
| `m2_demo`, one process (1 run) | FAILED: the mock client saw 3 of ≥4 script events. The server log shows `script entry overran its deadline beyond enforcement: VM restarted ... example-freeroam-luau cpu_ms=17 deadline_ms=4` at the time of `/respawn`, in a debug build on a loaded host (my test jobs ran in parallel). That is the A6 VM restart losing the reply, not authority. I1's "1/6 a TS client misses its respawn reply" is probably the same; not attributed to my changes. |
| Two-worker-kill, first run (before the census fix) | FAILED: end census 11, not 12 |
| Census fix (`is_held`) applied, prebuilt test binary rerun twice against the new vn-server | run 1 **passed**; run 2 FAILED with end census 11, the **same** xor as the first failure |
| Two-kill run 2 log | the vn-server census reads 12 until 13:30:22.1, then **11 for 6 s until shutdown**, while the cm rebalances one Cell every 2 s (cells 47…35 drained from sim-1 to sim-0, every sweep `reports=0`). An entity went missing at the migration of Cell 37: a real loss, or an entity stuck in a state the census does not count (OFFERING). **NOT attributed.** Candidate from my Part-2 slice: H6-6 addressing drops a source's Query or the target's Accept repeat across a *planned* migration of the target or the source. The brief keeps continuity there (`continuity_epoch`: "a link naming target (X, L) serves holder (X, L') of the same continuity"), and continuity is not implemented yet (step 5). Next step: a cluster_seam test that offers into a Cell while it migrates, and log `stale_addressed` per worker. |

The ladder runs fixed by this change are also the evidence that W3code-8 is not the cause. W3code-8's guarantee is still
tested by `cluster_seam.rs::inproc_/uds_planned_migration_raises_no_stale_lease_on_honest_workers`.

## Also fixed (found by the full test run)

- `vn-cell-manager tests/leases.rs::partition_map_is_published_and_its_version_never_goes_back` flaked 3 of 6 runs. Root
  cause (pre-existing, made visible by timing): vn-storage sends a command's response before `after_apply` publishes
  the partition map, so `CellManager::partition_map()` read right after `open` (the restart's `FenceAll`) could be
  stale. Fix: `CellManager::propose` waits (≤1 s) until the published map version reaches the applied state's.
  After the fix: 8 of 8 runs passed.

## Changed (this session)

- `core/vn-bus/src/frame.rs`: `HEADER_LEN` 57; `FrameHeader.to`; flag `ADDRESSED` (0x08);
  `FrameError::AddressFieldsWithoutFlag`; `SendMeta::to` and `with_to`; tests.
- `core/vn-bus/src/authz.rs`: `Rule::addressed`; `Denial::{MissingAddress, UnexpectedAddress}`; `check_addressed`.
- `core/vn-bus/src/link.rs`: the address check on send and on receive (2 calls, 1 import).
- `core/vn-bus/src/msg/{macros.rs, authority.rs, entity.rs, mod.rs}`: the `addressed` column; bodies without `to`;
  Ghost, GhostDrop, ForwardedOwner and ArrivalCheckpointed at schema 2 breaking; Offer `to == header.target`.
- `core/vn-bus/{src/testing.rs, tests/*.rs, benches/bus.rs}`: fixtures.
- `server/vn-cell-worker/src/{bus_binding.rs, cell.rs, config.rs}`: header addressing in and out; binding-level
  `stale_addressed`; `departed` and `departure_grace`; `Hosted::is_held`.
- `server/vn-cell-worker/tests/{authority_h6.rs (+1 test), sim_behaviour.rs}`.
- `server/vn-cell-manager/src/manager.rs`: `await_published`.
- `server/vn-server/src/roles/worker.rs` (I1's file, two lines): census and orphan check use `is_held()`.

## Verified (vn-build; `CARGO_TARGET_DIR=~/.cache/vinetwork/target/H1a-clock`; debug)

- `cargo test -p vn-types -p vn-bus -p vn-repl -p vn-cell-manager -p vn-store -p vn-proto --no-fail-fast` and
  `cargo test -p vn-cell-worker --features testkit --no-fail-fast`: **440 passed, 0 failed** (44 test binaries;
  cluster_seam runs every transfer over the real in-process and UDS mTLS buses with the 57-byte header).
- `cargo clippy -p vn-types -p vn-bus -p vn-repl -p vn-cell-worker -p vn-cell-manager -p vn-store -p vn-proto
  --features vn-cell-worker/testkit --all-targets -- -D warnings`: clean. `cargo fmt --check` on those crates and
  `rustfmt --check` on every vn-bus and vn-server file I touched: clean. (`rustfmt core/vn-bus/src/msg/mod.rs` also
  formats its submodules, which include I1's `service.rs` and `session.rs`; formatting only.)
- vn-it (binaries built from this tree): ladder dev layout before the fix FAILED (2 refusals), after it passed
  (0); ladder child layout passed (0); two-worker-kill 1 pass and 2 fails (the census finding above); m2_demo child
  layout passed, one-process failed once (VM deadline restart).
- `cargo check --workspace --all-targets` cannot complete right now: another agent's in-flight vn-server edit
  (`ChildKind::{Plugins, PluginWorker}` not covered in `sandbox.rs`) does not compile. Before that edit appeared, the
  workspace checked clean with all my changes (frame header included).
- Not run: fuzz (fz07/fz27 still need the header update), release, Windows, `bus.serialize = always`.

## Remaining (Part 2, honest)

| Item | State |
|---|---|
| H6-6 | Frame header DONE. Continuity across a planned migration (`continuity_epoch`, accept an earlier lease of the same continuity) NOT DONE. It is the candidate cause of the two-kill census loss. |
| H6-2 third-party half | NOT DONE: `AuthorityLink::{Committed, Resolve}`; the vn-repl third-party rule (§3.2 item 6); keyframes carrying committed links; the edge (`vn-server/src/edge/{stream,verify}.rs`) verifying commit digests; the gateway moved onto `vn_repl::AuthorityView` (the shim in `vn-gateway/src/authority.rs` has its own types, a v1 offer digest and Instant-based staleness; the edge pre-verifies links with vn-repl, which is why the v1 digest in the shim did not break the binaries). Tests b1/b2 not written. |
| H6-3, H6-4, H6-5, H6-7, H6-8, H6-9, H6-10, H6-11, H6-12 | NOT DONE (brief steps 4–6). |

## NEEDS

- NEEDS: chief-architect — re-dispatch brief steps 3–6 to a fresh engineer (T3/T4, one per step, in brief order).
  Start from this tree: attempts, Commit/ARRIVING/Cancelled, the 57-byte header and the trace-replay harness
  (`tests/authority_h6.rs` + the testkit fault hook) are in place. First item: `continuity_epoch`, before planned
  migrations run under load.
- NEEDS: qa-engineer — keep `binary_two_worker_kills_restore_every_entity_and_checkpoints_stay_accepted` red until
  the census loss above is explained; add a census-over-time assertion (the drop must recover within the
  rebalance interval). In m2_demo, separate VM-restart losses (A6) from protocol losses.
- NEEDS: the vn-server owner (whoever owns `ChildKind::Plugins`) — finish the match arms in `sandbox.rs`; until then
  no vn-it test can be rebuilt.
