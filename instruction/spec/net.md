# spec/net.md — protocol layouts and version log

Owner: network-architect (03-protocol.md: "Protocol changes bump version + note in `instruction/spec/net.md`").
Engineers append the entries for the types they change; network-architect ratifies. Sections are per message family;
every entry names the type id, schema version, body layout in wire order, size cap, senders/receivers and the
compatibility rule. Encoding: `vn_types::codec` (little-endian fixed-width integers, varint lengths, strict
decoders, no trailing bytes). B1: readers accept N and N−1 unless an entry states a clean break.

Status legend: **implemented** (code and tests on `main`'s working tree) / **ratified** (network-architect accepted).

## Bus control plane (`0x20xx`, `core/vn-bus/src/msg/control.rs`)

⟨ADR-0012 delta 11, network-architect 2026-12-03⟩ Cluster-time messages: `HeartbeatAck` v2 (implemented, ratified
below), `NodeHeartbeat` v2 and `TimeProbe`/`TimeProbeAck` (ratified layouts, not implemented: M3, ADR-0012 F5/F6).
Relays send none of them (B11: no control-plane RPCs, no cluster clock; ADR-0012 §D6).

### 0x2001 `NodeHeartbeat` — schema 2 (ADR-0012 §D6, F5/F6) — ratified, not implemented (M3; the code sends v1)

| Field | Type | Since | Meaning |
|---|---|---|---|
| `seq` | u64 | v1 | heartbeat sequence |
| `tick` | Tick (u64) | v1 | the node's tick (diagnostics; never adopted by the cm, ADR-0012 §D10) |
| `wall` | UnixMillis (u64) | v1 | the node's wall clock (diagnostics and `node_wall_skew_ms` only, ADR-0012 §D9) |
| `tick_offset_us` | i32 | v1 | n1: the node's timeline when it sent, as the offset the v1 cm already reads |
| `mono_us` | u64 | v2 | m(t1): raw local monotonic µs, arbitrary per-process origin (drift, §D7) |
| `prev_ack_rx_us` | i64 | v2 | n4 of the previous ack (the node's timeline when it received ack `prev_seq`); `i64::MIN` = none |
| `prev_seq` | u64 | v2 | the ack `prev_ack_rx_us` belongs to |
| `sync` | u8 | v2 | §D6 state: `0 ANCHORED`, `1 UNSYNCED`, `2 QUALIFIED`, `3 DEGRADED`, `4 HELD`; other values refused |

- Size: v1 body 28 B (cap 32); v2 body 53 B, **cap 32 → 64**. Request (`HeartbeatAck`), control plane, `NON_RELAY` →
  cell-manager, `lease: none`, Rpc. One per node per second renews all its leases (contracts §5.4).
- Compatibility (B1): append-only, so a v2 cm reads a v1 body as a prefix (no `mono_us`: the cm keeps its one-way
  estimate for that node and the node cannot qualify cross-host). **Rollout order: the cm first**; a node sends v2 only
  after it received a v2 `HeartbeatAck` (a v1 cm would refuse a v2 body with `UnsupportedVersion`). v3 refused.
- The cm computes θ and δ from (n1, w2, w3, n4) itself; it never trusts `sync` for the qualification gate (§D6), which
  uses its own `|θ| + E`. `sync` is reported for `vn doctor` and metrics.

### 0x2017 `TimeProbe` / 0x2018 `TimeProbeAck` — schema 1, new (ADR-0012 §D6, F6) — ratified, not implemented (M3)

| Id | Type | Kind | Body | Cap | Senders → receiver |
|---|---|---|---|---|---|
| 0x2017 | `TimeProbe` | request (`TimeProbeAck`) | `probe_id u64 ‖ mono_us u64` | 16 | `NON_RELAY` → cell-manager |
| 0x2018 | `TimeProbeAck` | response | `probe_id u64 ‖ world_rx_us i64 ‖ world_tx_us i64 ‖ horizon Tick (u64)` | 32 | cell-manager → `NON_RELAY` |

- Control plane, `lease: none`, Rpc, not monotonic. **Renews nothing** (a probe never keeps a lease alive).
- Use: a probe burst of ≤ 8 probes in ≤ 1 s on entering UNSYNCED (other host) or before asking for qualification;
  HELD processes probe on local monotonic time (§D5); the store, which holds no lease, follows the horizon through its
  heartbeat until `TimeProbe` exists (ratified). The minimum-δ answer feeds the same filter as heartbeat samples.
- Limits [INVENTED, ADR-0012 tunables]: ≤ 16/s per node (excess answered by nothing, counter
  `clock.probe_dropped`, no security event) and ≤ 2,000/s at the reference in total (oldest-first drop). Ids are the
  next free ones of the `0x20xx` family (0x2011-0x2016 are the P4 lease calls).

### 0x2002 `HeartbeatAck` — schema 2 (ADR-0012 F1, D5/D6) — implemented (H1a, wave 4b); reviewed by A1 (wave 5); ratified (network-architect, 2026-12-03)

| Field | Type | Since | Meaning |
|---|---|---|---|
| `seq` | u64 | v1 | the acknowledged `NodeHeartbeat.seq` |
| `tick` | Tick (u64) | v1 | the cell manager's tick when it answered |
| `renewed` | u32 | v1 | leases renewed |
| `world_rx_us` | i64 | v2 | the reference's world time when the heartbeat arrived, µs on the cluster timeline; `i64::MIN` = unknown |
| `world_tx_us` | i64 | v2 | the reference's world time when it answered, µs; `i64::MIN` = unknown |
| `horizon` | Tick (u64) | v2 | the committed clock mark: no process reads or stamps a tick at or beyond it; `Tick::MAX` = none known (no clamp) |

- Size: v2 body 44 B; cap 48 B. Response to `NodeHeartbeat` (0x2001), control plane, cm → every non-relay role.
- Compatibility: a v1 body (`seq, tick, renewed`, 20 B) decodes with both world times `i64::MIN` and horizon
  `Tick::MAX`; a v1 body read as v2 is short and refused; v3 is refused. Test:
  `vn-bus msg::control::tests::heartbeat_ack_v2_round_trips_and_reads_v1_bodies`.
- Review notes (A1, wave 5): the edit matches ADR-0012 D6; field order is append-only, so the v1 decoder is a prefix
  read. A zero `horizon` is ignored by receivers (vn-types `ClusterClock::observe_horizon`), so "no horizon known" is
  `Tick::MAX` and never 0. No change requested. Ratification of the edit and of ADR-0012 D5 ("HELD processes probe
  on local monotonic time"; "the store heartbeats for the horizon until `TimeProbe`") stays with network-architect.
- Ratified (network-architect, 2026-12-03, ADR-0012 delta 11): layout, sizes and the v1 prefix rule as above; both D5
  statements hold (see `TimeProbe` above). The `tick` field stays for v1 readers only; no receiver adopts it (§D10).

### 0x200A `FenceCheck` — schema 2 (P4 receiving-host admission) — implemented (A1, wave 5)

| Field | Type | Meaning |
|---|---|---|
| `lease` | FencedLease (`resource: ResourceId ≤64 B, key: LeaseKey ≤128 B, epoch: u64`) | the presented lease |
| `actor` | EntityId (u64) | the TD5-bound acting entity (a player acts through its avatar entity) |
| `space` | SpaceRef (`id: SpaceId, kind: u8`) | the actor's Space now, with its kind |

- Cap 256 B. Request, control plane. Senders `FENCE_ADMITTERS` = services, plugin-host, store, egress (contracts P4:
  the receiving host requests admission); receiver cell-manager. Cell workers may not send it (they receive no
  fenced operation).
- v1 (`lease, actor: Actor{0 Player | 1 Entity}, space: SpaceId`) decodes **only** for an acting entity in the base
  Space (→ `SpaceRef::BASE`); a v1 player actor or a non-base v1 Space is refused at decode (v1 cannot express it
  unambiguously). No v1 sender ever existed (the authority was not wired before wave 5).
- Test: `msg::control::tests::fence_check_v2_round_trips_and_reads_what_v1_could_express`.

### 0x200B `FenceCheckResult` — schema 2 — implemented (A1, wave 5)

- Body: `verdict: FenceVerdict` u8 — `Admitted = 0`, `Stale = 1`, `NotMember = 2`, `WrongSpace = 3`,
  `Unavailable = 4` (never read as admitted; retry later). Cap 16 B. cm → `FENCE_ADMITTERS`.
- v1 (`admitted: bool, current: Option<FenceEpoch>`) decodes as `Admitted` / `Stale`. v2 no longer discloses the key's
  current epoch.

### 0x2011–0x2016 lease authority calls (P4, `vn:leases`) — new, schema 1 — implemented (A1, wave 5)

Shared value types:

- `ScopedLeaseKey` = `resource: ResourceId, key: LeaseKey`.
- `HolderComponent` = u8 tag: `0 Entity{anchor: EntityId, group: BoundedVec<EntityId, 64>}` |
  `1 Scene{members: BoundedVec<EntityId, 64>}` (the authority validates: non-empty, unique, anchor in group).
- `LeaseOp` = u8 tag: `0 Acquire{holder: HolderComponent, ttl_ms: u64, cooldown_ms: u64}` |
  `1 Renew{epoch: u64}` | `2 Release{epoch: u64}`.
- `LeaseOutcome` = u8 tag: `0 Granted{lease: FencedLease}`, `1 Renewed`, `2 Released`, `3 Denied{retry_after_ms: u64}`,
  `4 Stale`, `5 Refused`, `6 Quota`, `7 Unavailable`, `8 Busy`.
- `LeaseLookupOutcome` = u8 tag: `0 Vacant`, `1 Held{lease: FencedLease, active_space: SpaceRef, expires_in_ms: u64,
  holder: HolderComponent}`, `2 Unavailable`.
- `HolderVerdict` u8: `NoLease = 0`, `Live = 1`, `Stale = 2`, `Unavailable = 3`.

| Id | Type | Kind | Body | Cap | Senders → receiver |
|---|---|---|---|---|---|
| 0x2011 | `LeaseMutate` | request (`LeaseAnswer`) | `call: CallId (UUIDv7, 16 B), key: ScopedLeaseKey, actor: EntityId, space: SpaceRef, op: LeaseOp` | 1024 | cell-worker, services → cell-manager |
| 0x2012 | `LeaseAnswer` | response | `call: CallId, outcome: LeaseOutcome` | 320 | cm → cell-worker, services |
| 0x2013 | `LeaseLookup` | request (`LeaseLookupResult`) | `key: ScopedLeaseKey` | 256 | cell-worker, services → cm |
| 0x2014 | `LeaseLookupResult` | response | `outcome: LeaseLookupOutcome` | 1024 | cm → cell-worker, services |
| 0x2015 | `LeaseHolderCheck` | request (`LeaseHolderCheckResult`) | `entity: EntityId, space: SpaceRef` | 32 | cell-worker → cm |
| 0x2016 | `LeaseHolderCheckResult` | response | `verdict: HolderVerdict` (the anchored leases are not disclosed: they may belong to other resources) | 8 | cm → cell-worker |

- All control plane, `delivery: Rpc`, no lease rule, not monotonic.
- Body authorization at the cm (B4/TD5): `LeaseMutate` and `LeaseLookup` require that the sender hosts
  `key.resource` in the cm's assignment view (`bus.assignment_denied` otherwise). `FenceCheck` and `LeaseHolderCheck`
  carry no resource binding. The acting entity and its Space are the sending host's TD5 binding; the cm cannot verify
  entity residency (it keeps no entity table) — security-engineer review item.
- Semantics: `LeaseMutate` is at-least-once (P3): senders re-send the same CallId (`Bus::call_at_least_once`); the
  authority answers a retry from its per-resource dedupe table and refuses one behind its eviction watermark. Grants,
  releases and placer moves are journaled in the ConsensusLog before they are answered or take effect; renewals are
  not (§5.4). Durations are "from the answer"; callers convert to UTC with one fresh wall-clock reading.
- Tests: `msg::control::tests::lease_messages_round_trip_at_their_largest`,
  `fence_and_lease_senders_are_the_p4_hosts`; end to end `vn-cell-manager tests/fence.rs` (10 tests).

## Client protocol VNP (`core/vn-proto`, ADR-0002 §D5) — draft v1 change log

VNP v1 is a draft until the first public release (ADR-0002 §D8): a layout change needs no version bump but is logged
here, and client and server builds of one tree must agree.

### 0x07 TIMESYNC S→C gains `flags u8` (ADR-0012 §D6 / delta 11; ADR-0002 rev 4.3) — ratified, not implemented (M3)

- S→C body: `client_time_us u32 ‖ server_tick u32 ‖ tick_phase u16 ‖ path_token u32 ‖ flags u8` — **14 → 15 B**
  (`TIMESYNC_S2C_BYTES`); C→S unchanged (15 B). `flags` b0 **`resync`**: the gateway's timeline was rebased (ADR-0012
  §D6: ahead of the reference by > `FENCE_AHEAD`, logged `clock.rebase_back`), so `server_tick` may be below earlier
  values. b1-b7 are sent as 0 and ignored on receipt (future flags must be safe to ignore).
- Gateway: after a rebase it sets `resync` on every S→C TIMESYNC until the client's C→S TIMESYNC echoes a
  `server_tick` at or above the first post-rebase tick (TIMESYNC is unreliable; ≥ 2/s), and its next SNAPSHOT to that
  client carries no delta against a pre-rebase baseline (`baseline_age` 0 for every entity).
- Client: on `resync` it flushes its interpolation and extrapolation buffers and its clock filter, re-anchors on this
  TIMESYNC and drops delta baselines older than it. A `resync` repeated for the same rebase is idempotent.
- Until M3 the flag is always 0 (one host: the anchor is exact, no rebase). The size change lands with ADR-0012 F6, and
  in any case before the first public release (after it, it would need a VNP minor version and a Hello feature bit).

### CONTROL `Welcome` — pending ADR-0007 delta 14 (server build); not changed yet

`Welcome` (schema 1: `proto_minor, features, tick, down_bps_div16, up_hz, route_ticket, profile`) gains the server
build only after ADR-0007 is accepted (layout proposed in ADR-0007's network-architect review note, 2026-12-03).

## ConsensusLog entries (`server/vn-cell-manager/src/state.rs`; not a bus type, recorded here as a durable format)

- ⟨wave 7, A5; rev 4.3 §9.2 item 7⟩ Snapshot format 5 appends the open sweep leases after the journal:
  `seq_len(≤65,536) × (cell u32, lease_epoch u32)`; formats 1-4 restore with none. Commands 25 `SweepFenced{cell,
  lease_epoch}` (a sweep read the fenced lease's batch: kept at the store until closed) and 26 `SweepClosed{cell,
  lease_epoch}` (the store acknowledged `SweepClosed`). At start the cm sweeps every open lease again.

- Snapshot format 3 (wave 5) appends the fenced-lease journal after `clock_mark`: `seq_len(P ≤ 4096)`, then per
  partition `lease_epoch u32, next_seq u64, seq_len(≤16,384) × (seq u64, bytes ≤2048)`. Formats 1 and 2 restore with
  an empty journal.
- Commands 19 `FenceGrant{partitions u16, only Option<u16>}`, 20 `FenceAppend{partition u16, lease_epoch u32,
  record bytes ≤2048}` (committed only at the partition's current lease epoch), 21 `FenceTrim{partition, lease_epoch,
  drop: seq_len ≤4096 × u64}`, 22 `FenceRestore{partitions, partition, record}`; response 8 `FenceSeq(u64)`.
  Caps `[INVENTED]`: 1 MiB per partition, 128 MiB in total.
- Fenced-lease journal records (the `record` bytes of `FenceAppend`; `vn_services::fence::JournalRecord`, tag u8
  first): 0 `Granted{key, epoch u64, holder, active_space, ttl_ms u64, cooldown_ms u64, at_world_ms u64, call}`, 1
  `Released{key, epoch u64, at_world_ms u64}`, 2 `Moved{key, epoch u64, to}`, ⟨wave 7, W6code-12⟩ **3
  `Expired{key, epoch u64, at_world_ms u64}`**: the lease at `epoch` passed its deadline unrenewed; journaled like a
  release at the first operation that touches the key (or the authority's next `tick`), so a reload replays the
  expiry and its cooldown and never brings an expired lease back. `at_world_ms` is tick-derived world time (never
  the wall clock), so a cooldown survives an authority failover. An older reader has no tag 3: no world is deployed,
  the journal is re-created with the world.
- Compaction (`FenceTrim` from the authority's `compact`): drops every record of a key that is **released or
  expired and whose cooldown is over** (both end states alike); a key that is live, moved or still cooling down keeps
  its records. When an append is refused for capacity, the cell manager compacts that partition once and retries
  the append under the same partition lease epoch (a full journal is not a lost partition).

## Authority transfer (`0x10xx`, `core/vn-bus/src/msg/authority.rs`) — ADR-0003 revision 4.2 clean break

Status: partly implemented (A1, wave 5; steps 1–2 of the brief `instruction/handoff/wave4/authority-amendments.md`).
Changed types go to schema 2 with **no version-1 reader** (`bus_message!(T v2 breaking {..})`: a v1 body is refused
with `UnsupportedVersion`), a stated exception to B1 until the first release.

- **Offer digest v2** (`vn_repl::OfferHeader`, shared by vn-bus/vn-proto): SHA-256 over `"vn-bus/offer-digest/v2\0"` ‖
  entity u64 ‖ *k* u32 ‖ source (cell u32, lease_epoch u32) ‖ **target (cell u32, lease_epoch u32)** ‖ decision
  (tag u8 [, u64]) ‖ **attempt u32**, little-endian (33 or 41 header bytes). `attempt` counts from 1 per source
  (cell, lease_epoch), +1 for every signed Offer (H6-1); `target` names the lease the source saw (H6-6).
- **Commit digest** (H6-2): SHA-256 over `"vn-bus/offer-commit/v1\0"` ‖ the same header encoding, signed by the
  source's certificate key once it receives Accept/Have for that attempt. `CommittedLink = {header, signer: u32,
  commit: 64 B}` (`vn_repl::CommittedLink`, 101 or 109 B encoded).
- Answers, schema 2 (each ≤ 64 B; `to` = the receiving Cell's token, which must be the receiver's current lease or the
  frame is dropped and counted (`TransferCounters::stale_addressed`), no security event):

  | Id | Type | Body |
  |---|---|---|
  | 0x1002 | `Accept` | `entity u64, epoch (k+1) u32, attempt u32, to (cell u32, lease_epoch u32)` |
  | 0x1003 | `Have` | `entity, epoch (k+1), attempt, to` |
  | 0x1004 | `Refused` | `entity, epoch (k), attempt, reason u8, to` |
  | 0x1005 | `Query` | `entity, epoch (k), attempt, to` |
  | 0x1006 | `Defer` | `entity, epoch (k), attempt, retry_after_ms u16, to` |
  | 0x1013 | `Commit` (new) | `entity, epoch (k), attempt, commit: Signature64, to` — cap 112 |
  | 0x1014 | `Cancelled` (new) | `entity, epoch (k), attempt, to` — cap 48 |

  All: data plane, cell-worker → cell-worker, lease required, at-most-once; body check `to.cell ≠ sender's cell`.
- Semantics: a target refuses (finally) every attempt not above the highest attempt it saw from that source lease in
  an Offer or a Query; the source acts on Accept/Have/Refused only for its outstanding attempt, and on Refused only
  within `offer_refuse_window` (240 ticks); Queries repeat every `offer_query_after`. An accepting target is ARRIVING
  (checkpointed, not published, not announced, not handed on) and repeats `Accept` every `accept_repeat` (8 ticks)
  until `Commit` (→ ACTIVE, announce) or `Cancelled` (→ discard, no tombstone).
- Deviation from the brief, recorded: the receiver token travels in the **body** (`to`) for now; the 57-byte frame
  header (`to_cell, to_lease_epoch`, rule column `addressed`) is not implemented yet. `Forwarded`, `ArrivalCheckpointed`,
  `Ghost` and `GhostDrop` still carry `to: CellId`. `AuthorityChanged` still carries the signed Offer as its link
  (made only after the Commit); `AuthorityLink::Committed` is step 3.
- Tests: `vn-bus msg::control/authority` round trips via `proptest_codec` samples; `tests/malformed.rs` "version 1 of
  a clean-break type"; `vn-repl tests/authority_a3.rs::offer_digest_matches_the_bus_definition` (v2 and commit
  digests byte by byte); `vn-cell-worker tests/authority_h6.rs`.

## Authority protocol as ruled (ADR-0003 revision 4.2) — normative layout, rules and version log

Owner: network-architect (N1-tla2, wave 5). Status: **ratified** as the target layout. Sources, which win over this
section if they differ: ADR-0003 §D3/§D7 and "Revision 4.2", contracts §2.6/§3.3 (B1, B7)/§3.4 (A3, A4)/§3.5
(C3-C6), ADR-0002 §D9, ADR-0008 §D4; the implementation brief `instruction/handoff/wave4/authority-amendments.md` §2.
Model: `spec/tla/Authority.tla` (switch per rule: `spec/tla/README.md`). The implementation entries in the section
above ("Authority transfer (`0x10xx`)", A1) record what has landed; where they differ from this section the delta is
listed in N-A9 and is to be closed before the M1 exit unless stated otherwise.

Encoding as everywhere in this file: `vn_types::codec`, little-endian fixed-width integers, `Option<T>` = tag u8
(0 none, 1 some) then T, enums = tag u8 then the variant's fields in the order listed, `BoundedVec<T, N>` = varint
length ≤ N then the elements, strict decoders (unknown tags and trailing bytes refused). Sizes below are encoded
bytes [computed]. `CellLeaseToken` = `cell u32 ‖ lease_epoch u32` (8 B). `Sig64` = Ed25519 signature (64 B).

### N-A1 Versions and the clean break

| Item | Before | Revision 4.2 | Old peers / old data |
|---|---|---|---|
| Bus link (TLS ALPN) | `vn-bus/1`, 49-byte header | **`vn-bus/2`**, 57-byte header (N-A2) | a `vn-bus/1` peer fails the TLS handshake (ALPN mismatch); never a mis-parsed header |
| Changed bus types (N-A4/N-A5, column "v") | schema 1 | **schema 2, no version-1 reader** | a v1 body is refused with `UnsupportedVersion` (B1 exception until the first release) |
| Offer digest domain | `vn-bus/offer-digest/v1\0` | `vn-bus/offer-digest/v2\0` | v1 signatures never verify under v2 |
| Commit digest domain | — | `vn-bus/offer-commit/v1\0` | new |
| Checkpoint batch schema (ADR-0008 §D4) | 1 | 2 (N-A7) | dev stores are re-created (`vn world init`); no migration |
| `CellLeaseGrant`, partition-map lease entries | — | `+ continuity_epoch u32` | part of the schema-2 break of those control types |
| ⟨rev 4.3⟩ `CheckpointWriteResult` 0x1302 (N-A7) | schema 1, `WriteOutcome::Applied` without payload, max 300 B | **schema 2, no version-1 reader**: `Applied{skipped BoundedVec<EntityId, 4096>}` (varint count, then u64 ids), other outcomes unchanged, max 33,100 B | a v1 body is refused with `UnsupportedVersion` |
| ⟨rev 4.3⟩ `SweepResult` 0x1010, `SweepAck` 0x1015 (N-A4, N-A6 "Results always end") | step-5 types, no `seq` | `+ seq u32` per (cell, lease_epoch) after the `cell` token, echoed by `SweepAck` | part of the schema-2 break (`SweepResult`) and the new type (`SweepAck`); no older reader |
| VNP `protocol_id` (client ↔ edge) | — | unchanged | the client protocol is not affected |
| ⟨rev 4.4⟩ Receipt (bus `vn_bus::msg::Receipt`, inside `ClientBatch` `Event` items and `ServiceCall`) | no `resource`, `event_type` ≤64 B, domain `vn-bus/receipt/v1\0` | **v2**: `+ resource ResourceId` after `player`, `event_type` ≤160 B, domain **`vn-bus/receipt/v2\0`** (layout below; R0-1) | v1 signatures never verify under v2; there is no v1 reader anywhere (bus, `vn-receipt`, Node) |
| ⟨rev 4.4⟩ Receipt envelope (`runtime/vn-receipt`, owner backends, `vn:types/core.receipt`) | version byte 1, record ≤16 KiB | **version byte 2**, record ≤ **512 B** (`MAX_RECORD`), whole envelope ≤ **1,024 B** | a version-1 envelope is `P6.malformed`; Node vectors regenerated |
| ⟨rev 4.4⟩ `ClientBatch` 0x1201 | schema 1 | **schema 2, no version-1 reader** (carries Receipt v2) | a v1 body is refused with `UnsupportedVersion` |
| ⟨rev 4.4⟩ `ServiceCall` 0x1401 | schema 2 (`key`, `attempt`) | **schema 3, no version-2 or version-1 reader**: Receipt v2, `attested_record` ≤512 B, `+ idem Option<IdemKey ≤64 B>` (R0-2) | a v1/v2 body is refused with `UnsupportedVersion`; the wave-5 v1 reader (`service_call_v1`) is deleted |
| ⟨rev 4.4⟩ `ServiceReply` 0x1402 | codes 1–15 | schema 1 unchanged; **codes 16 `DUPLICATE`, 17 `IDEM_UNAVAILABLE`** added (both final) | a reader maps an unknown code to `OTHER` (15), final |
| ⟨rev 4.4⟩ Caller side (contracts B12, `check_caller`) | `side` asserted freely by script hosts | **side bound to the sender certificate's roles** (no layout change; R0-6) | a side no role gives → `bus.assignment_denied` rule `B12` |
| ⟨rev 4.4⟩ Bus link ALPN | `vn-bus/1` in code (N-A9) | `vn-bus/2` confirmed as a clean break with no fallback (R0-10, G1) | as the first row |
| ⟨wave 7-8, A4/A6⟩ `AuthorityAnswer` 0x100C (N-A4) | schema 2 = the wave-7 interim (`Moved{epoch, to, link SignedOffer, commit Option<Sig64>}`, `Holder`/`HolderVia`; ratified as interim, CA-rulings wave 8) | **schema 3, no version-2 reader**: the H6-4 form of N-A4 (proofs in `Holder`/`Offering`, `Moved{link CommittedLink}`), max 512 | a v2 body is refused with `UnsupportedVersion`, never misread |
| ⟨rev 4.2, built wave 8 (A6)⟩ `AuthorityFetch` 0x1009 (N-A4) | schema 1 `{entity, anchor, request}` | **schema 2, no version-1 reader**: `+ claim Option<AuthorityClaim>`, max 256 | a v1 body is refused |
| ⟨wave 7, A5⟩ `CheckpointLatest` 0x1305 (N-A7) | schema 1 `{cell}` (the Cell's newest batch) | **schema 2, no version-1 reader**: `{cell, lease_epoch u32, fenced bool}` (newest committed batch at a lease ≤ `lease_epoch`; `fenced` pins it and closes the gate first), max 16, sender cell-manager only | a v1 body is refused |
| ⟨wave 7, A5⟩ `CheckpointWriteResult` 0x1302 (N-A7) | schema 2 as the rev 4.3 row | same schema 2 plus `WriteOutcome` tag 5 `Recovering` (the lease is not open yet; transient, the writer retries next interval); max **33,042 B** as built (`4 + 8 + 1 + 5 + 4,096 × 8 + 256`; the rev 4.3 row's 33,100 B was the estimate) | part of the schema-2 break; no older reader |
| ⟨wave 7, A4/A5⟩ new types `AuthorityRelay` 0x1016 (N-A4), `CheckpointOpen` 0x1307, `SweepClosed` 0x1308, `CheckpointControlAck` 0x1309 (N-A7) | — | schema 1, control plane; 0x1016 cm → cell-worker (oneway, at-most-once, max 96); 0x1307/0x1308 cm → store (Rpc, max 16) answered by 0x1309 store → cm (max 16) | no older reader; ids ratified 2026-12-03 (network-architect, against `core/vn-bus/src/msg/{authority,store}.rs`) |

Retired encodings are never reused: tags 0 (bare signed Offer) and 1 (bare decision id) of `AuthorityLink`, tag 4
(`HolderVia`) of `AuthorityAnswer`, `InboundLink::Decision` (tag 2 still decodes for old fuzz corpora but proves
nothing anywhere; never produced), the body field `to: CellId` of `ForwardedOwner`,
`ArrivalCheckpointed`, `Ghost`, `GhostDrop`. ⟨rev 4.4⟩ Also: receipt domain `vn-bus/receipt/v1\0`, receipt envelope
version byte 1, `ServiceCall` schemas 1–2. ⟨wave 8⟩ Also: `AuthorityAnswer` schema 2 (the wave-7 interim).

**⟨rev 4.4⟩ Receipt v2, `ServiceCall` v3 and B12 — normative layout** (network-architect, wave 7 N3; sources that win
if they differ: contracts revision 4.4 B1/B12/P3/P6, ADR-0004 revision 4.3 item 1, ADR-0006 revision 4.3 "Receipt
envelope v2", `handoff/wave6/fix-plan.md` R0-1/R0-2/R0-6). Owners: G4 (`msg/common.rs` `Receipt`, `msg/service.rs`,
`check_caller`), G1 (ALPN, frame). Every number is [INVENTED] (Q-047) unless marked [computed].

```
Receipt v2 (bus; the same field order is the envelope's `receipt`)
  world WorldId u64 ‖ gateway NodeId u32 ‖ session SessionId u64 ‖ player PlayerId u64 ‖
  resource ResourceId (varint ‖ ≤64 B) ‖ event_type (varint ‖ ≤160 B, schema id <ns>:<name>/<interface>.<record>) ‖
  audience (varint ‖ ≤128 B) ‖ payload_digest [32] ‖ attest_seq u64 ‖ tick u64 ‖ exp UnixMillis u64 ‖ sig [64]
  max 505 B [computed: 28 + 65 + 162 + 130 + 32 + 24 + 64]
  sig = Ed25519 by the gateway's receipt key over "vn-bus/receipt/v2\0" ‖ every field above except sig, in order

Envelope v2 = version u8 (= 2) ‖ Receipt v2 ‖ record (varint ‖ ≤512 B)
  max 1,020 B [computed: 1 + 505 + 2 + 512] ≤ 1,024 B cap (unit test on the worst case)

ServiceCall 0x1401 schema 3 (append-only order; no older reader)
  call_id CallId [16] ‖ target ResourceId ‖ service ≤64 B ‖ method ≤64 B ‖ ctx CallerContext ‖
  receipt Option<Receipt v2> ‖ attested_record Option<bytes ≤512> ‖ fence Option<FencedLease> ‖
  args bytes ≤1 MiB ‖ key Option<bytes ≤256> ‖ attempt u32 ‖ idem Option<IdemKey = string ≤64 B>
  cap = 1 MiB + 2,048 [INVENTED; was 1 MiB + 16,384 + 2,048 + 264]
```

- **Receipt `resource`.** The gateway fills it with the resource under which its event registry found the event (the
  registry key), never by parsing `event_type`; a registry entry outside its resource's package is dropped at load
  and never minted for (R0-1 (b)). Bus body check (B4, `check_client_batch`, in addition to gateway/session/world):
  an `Event` item's receipt has `resource` = the item's `resource`, else `ClientBatch.items.receipt` mismatch. The bus
  does not parse schema ids; `resource` = package of `event_type` (`P6.resource`) is the verifier's check.
  `ClientItem::Event.event` keeps its 64-byte cap (the event's name within the resource, not the schema id).
- **`attested_record` ≤512 B** = `MAX_RECORD`: the record a receipt digests is the record the envelope carries, so the
  bus and the envelope share one bound (the old 16 KiB slot is gone; `vn idl lint` refuses `attest` events whose
  `max-bytes` exceeds 512).
- **`idem`.** Present only for an owner key (`opts.idem` / `vn.durableKey`) that differs from the CallId; a sender MUST
  omit it otherwise, and a body whose `idem` is empty or equals the CallId's canonical text form is refused at decode
  (one spelling per key). Absent → CallId semantics (in-memory outcome ≥10 min, no durable claim; unknown retry
  `BEHIND_WATERMARK`). Present → the services node claims `(calling resource = ctx.resource, target service, idem)`
  last, immediately before the turn (P3 order); `ctx.resource` is `None` only for a gateway-relayed client call, which
  never carries `idem` (refused at the body check: a client cannot choose an owner key). KV and lease hosts that do
  not implement owner keys answer an owner `idem` with `invalid-arguments` (`INVALID_ARGUMENTS` 10).
- **New `ServiceReply` codes.** 16 `DUPLICATE`: the owner key was claimed within its horizon (`svc.idem_replay`);
  scripts see `call-error.duplicate` (`@vn open`, appended in the 0.2.0 train). 17 `IDEM_UNAVAILABLE`: the calling
  resource is over its claim rate (answered at once) or its table is full (`svc.idem_full`, ≤1 per resource per
  minute); scripts see `unavailable`. Both are **final** (`code::retryable` stays `NOT_HOLDER | STALE_LEASE |
  OVERLOADED | FAULTED`). A claimed call answered "not run" (queue deadline, partition lost) sends its release to the
  store before the answer; a partition lost before a queued CallId call started answers `NOT_HOLDER` (retry, same
  attempt).
- **B12 side table** (`check_caller`, after the TD5 resource check; denial `bus.assignment_denied` rule `B12`):

  | Sender certificate roles | Sides it may assert in `CallerContext.side` |
  |---|---|
  | `cell-worker` | `Sim` |
  | `services` (incl. a dedicated child running a service executor) | `Service` |
  | both `cell-worker` and `services` (cluster of one, one process) | `Sim` or `Service` |
  | `gateway` (edge domain) | `Client` only, with a receipt (unchanged) |
  | `plugin-host`, core roles, other edge roles | none: every `ServiceCall` is refused |

  Consequence: `PluginHost` leaves `ServiceCall.from` (it only receives; no plugin → service call path exists, and
  one would need a ruled `Plugin` side first). `callers=self-sim|self-service` and P6's service-child rule read the
  bound side, never the asserted one. Tests: R0-6 list in `fix-plan.md`.
- **Not a bus type yet.** The services ↔ store owner-key claim/release travels on the supervisor's idem lane
  (`server/vn-server/src/idem_lane.rs`, cluster of one). Catalogue types `IdemClaim`/`IdemRelease` (control plane,
  services → store, group-committed) are due with the TD5 replacement before any multi-host script role (N-A9 row
  "owner-key claim lane").
- **Size and rate check** [computed]: at the ≤2/s attest cap per session (contracts §5.11) and 50k players, receipts
  add ≤2 × 505 B × 50,000 ≈ 50 MB/s on gateway → cell/services links only if every player attests at the cap; the
  expected rate (attested events are rare: purchases, transfers) is two orders lower. N2 measures (benchmark request,
  not an assumption).

### N-A2 Bus frame header (57 bytes, ADR-0002 §D9, contracts B7)

| Offset | Field | Type | Rule |
|---|---|---|---|
| 0 | `len` | u32 | bytes after this field (frame = 4 + `len`) |
| 4 | `type` | u16 | message type id |
| 6 | `ver` | u8 | body schema version |
| 7 | `flags` | u8 | `AUTHORITY 0x01`, `REQUEST 0x02`, `RESPONSE 0x04`; unknown bits and REQUEST + RESPONSE refused |
| 8 | `tick` | u64 | sender tick |
| 16 | `cell` | u32 | **sender's** Cell (with `AUTHORITY`), else 0 |
| 20 | `lease_epoch` | u32 | sender's lease epoch (with `AUTHORITY`), else 0 |
| 24 | `to_cell` | u32 | **receiver's** Cell on an `addressed: required` type, else 0 |
| 28 | `to_lease_epoch` | u32 | receiver's lease epoch on an `addressed: required` type, else 0 |
| 32 | `traceparent` | 25 B | W3C binary trace context; all zero = none |
| 57 | `[rpc]` | 12 / 8 B | request `corr u64 ‖ deadline_ms u32`, response `corr u64` |

- `bus_message!` gains the rule column `addressed: required | none`. On a `required` type a receiver that does not
  hold exactly `(to_cell, to_lease_epoch)` **now** drops the frame: counter `bus.stale_addressed`, no security
  event (a replacement never receives its predecessor's frames; H6-6). Non-zero `to_*` on a `none` type, or a zero
  `to_*` on a `required` type, is a malformed frame (refused at decode, counted as malformed). The in-process bus
  and test harnesses apply the same rule.
- Where the sender takes the receiver token from: an Offer — the target's lease from the partition map (and it
  writes the same token into the Offer header); Query, Commit, Cancelled and `ForwardedOwner` — the Offer header's
  `target`; Accept, Have, Refused, Defer — the `(cell, lease_epoch)` of the frame being answered (for a repeated
  Accept: the Offer header's `source`).
- Cost: +8 B on every bus frame (≈220 k frames/s ≈ 1.8 MB/s at 50 k players, ≈0.02 % of the ≈6 Gbit/s bus)
  [computed, ADR-0003 rev 4.2; N2 measures].

### N-A3 Signed artefacts and shared value types

**Offer header and digest.** `OfferHeader` = `entity u64 ‖ k u32 ‖ source CellLeaseToken ‖ target CellLeaseToken ‖
decision Option<u64> ‖ attempt u32` (33 B, or 41 B with a decision id). `attempt` counts from 1 per source
(cell, lease_epoch), +1 for every Offer that Cell signs, never reused under one lease (contracts §2.6).
Offer digest = SHA-256(`"vn-bus/offer-digest/v2\0"` ‖ header encoding); the Offer signature is Ed25519 by the
source node's child-certificate key over that digest. `SignedOffer` = `header ‖ signature Sig64` (97 / 105 B).

**Commit.** Commit digest = SHA-256(`"vn-bus/offer-commit/v1\0"` ‖ the same header encoding); the source signs it
only while OFFERING that attempt, on its Accept or Have, at most once per (entity, k, source lease), always for its
highest attempt there. `CommittedLink` = `header ‖ signer NodeId u32 ‖ commit Sig64` (101 / 109 B). It verifies iff
the signer's certificate held `header.source` (lease history) and the Commit signature verifies; it replaces "the
previous holder's signed Offer" everywhere a third party, the store or the cm checks a transfer. One verification
per check (the Commit signature covers the header).

**Proof** (what established an entity's epoch in its Cell):

| Tag | Variant | Body | Size |
|---|---|---|---|
| 0 | `Fresh` | — (epoch 0, id from the holder node's block) | 1 |
| 1 | `Offer` | `header ‖ signer u32 ‖ sig LinkSig` | 103 / 111 |
| 2 | `Resolve` | `Resolve` (cm-signed) | per `ResolveBody` + 64 |

`LinkSig` = tag u8 `0 Offer(Sig64)` (ARRIVING: only the source's Offer signature yet) | `1 Commit(Sig64)`. A proof is
**dead** when it is an Offer proof whose `header.source.lease_epoch` is below the source Cell's `continuity_epoch`
(N-A6). `InboundLink::Decision` is removed: a decision id is valid only inside a header that its decision record
binds.

**Lineage** = `BoundedVec<LineageEntry, 16>`, `LineageEntry` = `link CommittedLink ‖ made u64` (tick at which its
target received the Commit; unsigned and advisory). Every entry is committed; an entry is dropped 24 s
(`lineage_max_age`) after `made`.

**AuthorityLink** (in `AuthorityChanged`, RESYNC keyframes and claims) = tag u8 `2 Resolve(Resolve)` |
`3 Committed(CommittedLink)`; tags 0 and 1 are retired (N-A1).

**Decision record** (signed decision stream, M2) = `{id u64, kind u8, entity u64, k u32, source CellLeaseToken,
target CellId}`. It authorizes exactly one transfer: the one whose Offer header carries `id` and matches entity, k,
source and target cell. A decision whose k has passed is void.

**AuthorityClaim** = `holder CellLeaseToken ‖ epoch u32 ‖ link AuthorityLink` (≈130 B): the announcement that caused
a receiver's gap.

### N-A4 Messages (`0x10xx`, `core/vn-bus/src/msg/authority.rs`)

All cell-worker ↔ cell-worker types below are data plane, `lease: required`, `delivery: AtMostOnce`. "v" = body
schema version; "addr" = the N-A2 rule column.

| Id | Type | v | addr | Body (wire order) | Max |
|---|---|---|---|---|---|
| 0x1001 | `Offer` | 2 | required | `SignedOffer` (header v2) ‖ the transferred state (unit, state@n, owner, ownership_epoch, owner_seq, components, timers, links, attach: unchanged order) ‖ `proof Proof` (the source's proof for k) ‖ `lineage Lineage` | as before + ≈110 B + lineage |
| 0x1002 | `Accept` | 2 | required | `entity u64 ‖ epoch u32 (k+1) ‖ attempt u32` | 32 |
| 0x1003 | `Have` | 2 | required | `entity ‖ epoch (k+1) ‖ attempt` | 32 |
| 0x1004 | `Refused` | 2 | required | `entity ‖ epoch (k) ‖ attempt ‖ reason u8` (`0 NotAdmissible`, `1 PairCheck`, `2 Unavailable`) | 32 |
| 0x1005 | `Query` | 2 | required | `entity ‖ epoch (k) ‖ attempt` | 32 |
| 0x1006 | `Defer` | 2 | required | `entity ‖ epoch (k) ‖ attempt ‖ retry_after_ms u16` | 32 |
| 0x1013 | `Commit` (new) | 1 | required | `entity ‖ epoch (k) ‖ attempt ‖ commit Sig64` | 96 |
| 0x1014 | `Cancelled` (new) | 1 | required | `entity ‖ epoch (k) ‖ attempt` | 32 |
| 0x1007 | `AuthorityChanged` | 2 | none | `entity ‖ epoch ‖ holder CellLeaseToken ‖ previous Option<CellId> ‖ position Vec3 ‖ tick u64 ‖ link AuthorityLink` | 256 |
| 0x1009 | `AuthorityFetch` | 2 | none | `entity ‖ anchor Option<(epoch u32, CellId)> ‖ request FetchId ‖ claim Option<AuthorityClaim>` | 256 |
| 0x100B | `AuthorityQuery` | 1 | none | `entity` (cm → cell-worker only, B11) | 16 |
| 0x100C | `AuthorityAnswer` | 3 (wave 8; 2 = the ratified interim, retired) | none | `entity ‖ answer` : `0 Holder{epoch, proof Proof}` \| `1 Moved{link CommittedLink}` \| `2 Unknown` \| `3 Offering{epoch, offer SignedOffer, proof Proof}`; tag 4 retired | 512 |
| 0x100D | `CellFenced` | 1 | none | `cell ‖ lease_epoch ‖ named` (unchanged; receivers apply N-A6 on receipt) | as before |
| 0x100E | `RtjReturn` | 2 | none | `fenced CellLeaseToken ‖ reports [LiveReport]`; `LiveState` = `0 Active{epoch, proof, record, lineage}` \| `1 Offering{offer, record, proof, lineage}` \| `2 AcceptedCopy(OfferCopy)` \| `3 Passed{link CommittedLink, lineage}` \| `4 Arriving{offer SignedOffer, record}` | 8 MiB |
| 0x100F | `AuthorityEscalate` | 2 | none | `offer SignedOffer ‖ side u8` (`0 Source`, `1 Target`) | 160 |
| 0x1010 | `SweepResult` | 2 | none | `cell CellLeaseToken ‖ seq u32 (rev 4.3, per (cell, lease_epoch); N1-5) ‖ actions [SweepAction]`; every action carries `was ReportedState`; `Drop` gains `cancel bool`; new `Discard{entity, attempt}` | 8 MiB |
| 0x1015 | `SweepAck` (new) | 1 | none | `cell CellLeaseToken ‖ seq u32 (echo of the result's) ‖ nacks [LiveReport]` (cell-worker → cm, control, at-most-once) | 8 MiB |
| 0x1016 | `AuthorityRelay` (new, wave 7 A4; ratified 2026-12-03) | 1 | none | `cell CellLeaseToken (receiver) ‖ entity ‖ epoch (k) ‖ attempt u32 ‖ verdict` : `0 Have` \| `1 Refused` \| `2 Commit{commit Sig64}` \| `3 Discard` (cm → cell-worker, control, at-most-once; the relay of N-A6; the Cell acts only if it still OFFERS (Have, Refused) or is ARRIVING on (Commit, Discard) exactly that attempt) | 96 |
| 0x1011, 0x1012, `ArrivalCheckpointed`, `Ghost`, `GhostDrop` | — | 2 | required | body field `to` removed (the header carries the receiver) | — |

Implementation status (wave 7, A4-authority): 0x1010 v2 with `seq`, 0x1015, 0x1016, 0x100F v2 with `side`, `LiveState`
tags 3 (`Passed{link CommittedLink, lineage}`) and 4 (`Arriving{offer, record, lineage}` — the implementation also
carries the arrival's lineage) and the `ReportedState`/`SweepAction` encodings are built. The per-entity proof is
`InboundLink` with a new tag 4 `Committed(CommittedLink)` (= `Proof::Offer` with `LinkSig::Commit`; tag 1 `Offer` =
`LinkSig::Offer`).

Implementation status (wave 8, A6-authority): 0x100C is built in the H6-4 form above at **schema 3** (max 512; the
wave-7 interim schema 2 `Moved{epoch, to, link SignedOffer, commit Option<Sig64>}` / `HolderVia`, ratified as interim,
is retired and refused, never misread; `Proof` = `InboundLink`). An
ARRIVING Cell answers `Holder{k+1, proof Offer}`; `Moved` is sent only with the Commit. 0x1009 is built at v2 with
`claim Option<AuthorityClaim{holder CellLeaseToken, epoch u32, link AuthorityLink}>` after `request` (max 256); a
receiver sends the claim that caused its gap. The cm walk counts a holder only with the proof of its epoch for its
lease (`vn_repl::walk::check_proof`: Fresh, a committed live link, the cm's Resolve; an uncommitted Offer only with
the Commit of that header, from a `Moved` answer or the source asked once) and refutes a stale holder with a verified
Commit it signed at or above its epoch (from the claim, a proof, a `Moved` link or the cm's equivocation index) or a
Resolve above it naming another winner. H6-3: `InboundLink` tag 2 `Decision` still decodes (fuzz corpora) but proves
nothing anywhere; a decision id counts only inside a committed link's header whose decision record binds (entity, k,
source lease, target Cell) (`decision_binds`; M1 has no decision stream, so it fails closed).

`ReportedState` = `kind u8 ‖ epoch u32 ‖ attempt u32` as the Cell reported it (kind: `0 Absent`, `1 Arriving`,
`2 Active`, `3 Offering`). `OfferCopy` gains `commit Option<Sig64>` (set once the source signed it).

### N-A5 Transfer machine (per entity and Cell; ADR-0003 §D7 revisions 4.2 and 4.3)

```
 states: ABSENT | GHOST | ARRIVING | ACTIVE | OFFERING | RECOVERING
 source A (ACTIVE @k, proof alive and committed)           target B (ABSENT)
   OFFERING, n = ++attempt, RTJ_out(copy)        [rev 4.3: never for a proof that is dead or lacks its Commit]
   ── Offer{hdr(e,k,A:La,B:Lb,dec,n), sig, state, proof_A, lineage} ─► frame to (B, Lb) only; admit iff view says
                                                                      A@La holds e at k, proof_A valid + not dead,
                                                                      n > highest attempt seen from (A, La)
                                      ◄── Refused{e,k,n} / Defer ──── not admissible (final for n)
   ACTIVE @k   (only for attempt n, only within 8 s of the Offer)
                                      ◄── Accept{e,k+1,n} ─────────── ARRIVING @k+1 (provisional: checkpointed as a
                                                                      record with LinkSig::Offer; no announcement,
                                                                      no publish, no script, no onward Offer);
                                                                      Accept repeated every 8 ticks
   on Accept/Have for n while OFFERING n: sign Commit;
   ABSENT/GHOST, forwarding entry + RTJ copy keep the Commit
   ── Commit{e,k,n,sig} ─────────────────────────────────────────►    ACTIVE @k+1, proof = CommittedLink, lineage += link;
                                                                      AuthorityChanged{k+1, B, prev A, Committed} next delta
   repeated Accept for n, committed  ── Commit again
   repeated Accept for n, not outstanding/committed, A holds e ── Cancelled{e,k,n} ─► ARRIVING n → ABSENT (no tombstone);
                                                                                    ACTIVE ignores it
 timers: no answer 500 ms → Query{e,k,n} (repeated); B answers Have if it holds e with that Offer as proof or RTJ_in has it,
         else Refused; a RECOVERING Cell answers nothing. Source silent 1 s → AuthorityEscalate{Source}; target ARRIVING
         1 s → AuthorityEscalate{Target}. The cm relays (N-A6); it never decides a live pair from reports.
 rev 4.3: ARRIVING ends only by  Commit ─► ACTIVE | sweep Activate{Resolve} ─► ACTIVE (proof = Resolve)
                                 Cancelled | relay Discard | sweep Discard or Drop ─► ABSENT, RTJ_in entry forgotten
          CellFenced{A, ≥La} changes nothing by itself: B stops repeating Accept and escalating, stays unpublished and
          reports LiveState::Arriving in its C4 answer (no promotion to ACTIVE, ever).
```

Revision 4.3 rules for the machine (ADR-0003 §D7 "No promotion", "Timeouts"; brief §9.2-§9.4):

- **No promotion.** An arrival becomes ACTIVE only by its Commit or by a sweep's `Activate` under a Resolve. The
  promotion on the source's `CellFenced` that the wave-5 code ran (`Cell::source_fenced`, N-A10) is rejected: with a
  Byzantine source that signs two bare Offers and stops, both honest targets would be ACTIVE with no proof P1-P3
  (`spec/tla` config `p1_promote_equivocation`, 8 states); with the report builder as coded, honest Cells alone lose
  the entity (`p2_promote_keeprin`, 15 states).
- **RTJ_in on discard.** `Cancelled`, the relay's `Discard`, a sweep `Discard` and a sweep `Drop` forget the entity's
  incoming RTJ entry (`rtj.forget_incoming`), and an ARRIVING Cell activated by a Resolve never held its arrival's
  Commit: a `LiveState::Passed` is built only for an incoming entry whose Commit the Cell held. Model rule
  `ForgetIncoming`; with it off and the promotion on, `p2_promote_keeprin` loses the entity.
- **No onward Offer from a dead or uncommitted proof.** `start_offer` refuses an entity whose proof is dead (its
  signing lease is below that Cell's `continuity_epoch`) or has no Commit; the entity waits for its Resolve.
- **The 8 s window (N1-4).** `offer_refuse_window` applies to the target's own `Refused` and `Defer` frames only.
  The relay's answer ("the target does not know that attempt") returns the source to ACTIVE whenever it is still
  OFFERING exactly that attempt, however old the Offer is; a late Offer frame the target then accepts gets
  `Cancelled` on its repeated Accept (or `Discard` on its escalation).

Third parties accept `AuthorityChanged` without a fetch only if epoch = last + 1, `previous` = last holder, bounds and
reachability pass, and the link is `Committed`, verifies, its header names (entity, last holder and the lease the
receiver knows, last epoch) and the sender's token or an earlier lease of the same continuity, and is not dead;
anything else is a gap: keep the last record, fetch with the claim. ⟨rev 4.3, re-binding⟩ A receiver whose verified
record names holder X under lease L follows X to a later lease L′ of the same continuity (`continuity_epoch(X) ≤ L
< L′`, read from its partition-map mirror: planned migration, intact resume) without a gap, wherever
`AuthorityView` is used (Cells, gateways, the edge); never across a fence: after `CellFenced{X, L}` the record keeps
L and the next frame from (X, L + 1) is a gap and a fetch. Model: rule `Rebind` (`q2`, `q3` pass; mutant
`m18_rebind_across_fence` fails `ObserversAcceptOnlyLegitimate`). Security events only for wrong signatures,
mismatching headers (`repl.pair_violation`), failed Resolves and equivocation proofs; dead links, stale answers and
frames for another lease are counters.

### N-A6 Fencing, continuity, walk, sweep and relay (cell manager)

- **Continuity.** `continuity_epoch` = the lease epoch since which a Cell's state is continuous: set by the first
  grant and by every grant after a fence; kept by a planned migration and an intact resume. `CellFenced{X, L}`
  raises X's continuity to L + 1 in every receiver's map at once. A link naming target (X, L) serves holder
  (X, L′) iff `continuity_epoch(X) ≤ L ≤ L′`.
- **Walk answers** count only with a proof of the stated epoch that names the answering lease or the same
  continuity and is not dead; an `Offer` proof needs its Commit (from the predecessor's `Moved` or one
  `AuthorityQuery` to `proof.header.source.cell`). The walk starts at the winner of the cm's latest Resolve when that
  is newer than the anchor, ⟨rev 4.3⟩ or when the fetch has no anchor, and never certifies below it. The Resolve
  index is a cache: on a miss the cm takes the Resolve from the fetch's claim (when its link is a Resolve, verified
  with the cm's own key) or from the logged decision stream; the cap is a configuration value sized from the world's
  entity capacity (default 2^20 [INVENTED]), evicting the oldest Resolve (`repl.resolve_index_evicted`), never the
  lowest id. A receiver that fetches because of an Offer or a Ghost for an entity it does not know sends the sender's
  proof as the claim. A `Holder{k}` of x is refuted by a Commit of x's lease (or
  the same continuity) at ≥ k, or by a Resolve above k naming another winner, found in the claim, another answer or
  the cm's records; the walk then continues along the refuting link. A bare Offer refutes nothing.
- **Sweep.** Reports (C4) are verified like batches; decide only when every live worker reported (a silent worker is
  asked once more after `report_wait`, fenced into the sweep after 2 × `report_wait`). A worker reports its RTJ
  entries naming the fenced Cell and every entity it holds (ARRIVING, ACTIVE, OFFERING) that a fenced batch names or
  whose proof or lineage names the fenced lease. An uncommitted arrival counts
  only with one end fenced and the source's own evidence showing exactly that attempt; with both ends live it is
  pending (neither candidate nor loser) and the relay settles it. ⟨rev 4.3⟩ The absence of evidence never counts
  for an arrival (a fenced source that left nothing proves nothing: it may have committed e elsewhere; model:
  `sc1_arrival_fallback_scope`), and a "passed on" report counts only with the Commit of the link it shows. Order
  inside a contest (by kind, then lowest CellId): ACTIVE with a complete proof, ARRIVING, OFFERING, record, copy;
  within a kind, evidence at or above the cm's latest Resolve for e first; a contest lost only by batches kept from
  an earlier decision raises no operator alert. Every winner whose proof is dead and every
  ARRIVING winner gets `Resolve{max verified + 2}` (the cm's own Resolves count as verified). Actions are
  compare-and-set on `was`; a mismatch returns a
  fresh report in `SweepAck.nacks` and the cm decides that entity again; `Activate` only after every live loser
  acknowledged its `Drop` or was fenced; `Drop{cancel}` and an `Activate` that ends an outstanding Offer make the Cell
  send `Cancelled`.
- **Results always end (rev 4.3, N1-5).** `SweepResult` carries `seq u32` per (cell, lease_epoch) and `SweepAck`
  echoes it (both types are introduced by brief step 5; N-A1 and N-A4 list the field). The cm
  re-sends a result every `report_wait` until its ack; a Cell answers a repeated `seq` with the same ack and applies
  nothing twice (it keeps the last applied `seq`). A Cell without an ack after 4 × `report_wait` is fenced into the
  sweep like a silent reporter (`repl.sweep_stalled`, warning, no security event). Re-decisions are counted per
  (sweep, entity, nacking Cell); above `sweep_redecide_max` = 3 [INVENTED] the cm raises `repl.sweep_stalled` and,
  from M3 on (workers no longer trusted), fences that Cell into the sweep; until M3 it only warns. Liveness: not
  model-checked (the model has no fairness; Q-039).
- **Settled before closed (rev 4.3, N1-2, N1-3).** The cm keeps `unsettled: EntityId → {need, watch, kept}`:
  every sweep decision writes an entry (except an entity decided dead by a tombstone). `need` = the Resolve's epoch,
  else the kept holder's reported epoch, else (no holder: e in transit) the highest verified epoch. `watch` = the
  Cell the decision leaves holding e; with no holder, the live Cells whose evidence superseded the batches and both
  ends of every pending pair ("no holder" is never a reason to close). `kept` = every fenced (cell, lease_epoch) whose
  batch the sweep read and that names e (record or Offer copy), plus the `kept` of the entry it replaces. Every
  checkpoint interval the cm reads `CheckpointLatest{cell, current lease}` once per watched Cell and removes each
  entry whose entity that batch shows at an epoch ≥ `need` as a record with a complete proof (committed link or
  Resolve — never `LinkSig::Offer`), as that Cell's own Offer copy, or as a tombstone. `SweepClosed{cell,
  lease_epoch}` goes to the store when no entry's `kept` contains that lease (leases whose batch named nothing
  unsettled close with the decision). The next sweep, whatever it fences, decides every unsettled entity again:
  it joins `named` of the `CellFenced`, the kept batches are added to the evidence and their Cells count as fenced
  for it; an `Activate` for it that was not acknowledged is withdrawn. A cold start is such a sweep (N-A7). After a
  cm restart every fenced lease without `SweepClosed` (ConsensusLog, N-A7) is swept again. Gauges
  `repl.sweep_unsettled`, `repl.sweep_unsettled_age_max` (warning above 60 s [INVENTED]). Model: rules
  `ReopenSweep`, `EagerClose` (close the moment the condition holds), `HolderNeed` (this `need`); k3 passes
  complete, k5/k6 within 26 states; the rejected weaker rules fail (`m15`: close when every result is applied;
  `m16`: an ARRIVING record settles). The model settles on any Cell's batch, a superset of the watched Cells'
  closings; a watched source that handed e on settles through its own Offer copy, which C3 keeps in its batches
  until a checkpoint ≥ C after the target's acknowledging one.
- **Relay.** Source escalation: the cm asks the target with `AuthorityQuery`; an arrival of that attempt → the
  source gets Have; `Unknown` → the source gets the equivalent of Refused for that attempt. Target escalation: the cm
  asks the source; `Moved` with that Commit → the Commit to the target; `Offering` of that attempt → nothing (the
  repeated Accept reaches it); anything else → `Discard` to the target. A target whose lease was superseded is left
  to that lease's sweep.
- **Equivocation.** P1 two Commits for one (entity, k, source lease) with different digests; P2 a Commit for
  attempt n and a signed Offer of the same (entity, k, source lease) with a higher attempt; P3 two signed Offers or
  Commits with one (source lease, attempt) and different digests. Two bare Offers for one (entity, k) are not a
  proof. On a proof: `repl.equivocation` (critical), deny-list the signer (B11), fence its Cells, sweep.

### N-A7 Store (ADR-0008 §D4, contracts C6)

- Batch schema 2: `entities[]{EntityId, authority_epoch, position, proof Proof, lineage Lineage, components}`,
  `offer_copies[]{offer SignedOffer, record, proof Proof, lineage, commit Option<Sig64>}`, tombstones unchanged.
- `CheckpointLatest{cell, lease_epoch, fenced}` (0x1305 v2, cm → store only) returns the newest committed batch **at a
  lease ≤ `lease_epoch`** (the fenced lease's own batch, or its predecessor's when the fenced lease wrote none). With
  `fenced = true` (ADR-0003 rev 4.4, wave 8 A7), one replicated `Fence{cell, lease_epoch}` command raises `floor[cell]`
  to `max(floor, lease_epoch + 1)` (refusing late writes at ≤ `lease_epoch` from a live fenced holder), pins that batch
  until `SweepClosed{cell, lease_epoch}` (0x1308, cm → store), and gates writes under later leases with
  `WriteOutcome::Recovering` until `CheckpointOpen{cell, lease_epoch}` (0x1307, cm → store; sent with that Cell's sweep
  result; as built a lease above no fence is open from its grant: first grant, planned migration, intact resume — see
  "As built" below). Ids 0x1307 / 0x1308 are answered by 0x1309 `CheckpointControlAck` (N-A1).
- ⟨rev 4.3⟩ **Kept batches.** The store keeps fenced-lease batches per (cell, lease_epoch) until that lease's
  `SweepClosed`, which the cm sends only when every entity the batch names is settled (N-A6); a Cell fenced again
  before its first decision closed keeps both batches; a successor's writes never replace them.
- C6 for an entity new to the batch: the proof at exactly k + 1 names the writer's lease or an earlier lease of the
  same continuity, has its Commit once the Cell holds it, has a binding decision record if it carries a decision
  id, and is **not dead**. ⟨rev 4.3, N1-1⟩ "New" = its (entity, authority_epoch) is not in the writer's previous
  batch (as a record, or as that Cell's own Offer copy at that epoch); a carried record is never re-checked. The check
  runs in two steps: everything except liveness first (signature, target lease or continuity, epoch k + 1, decision
  binding, Commit if present, lineage) — a failure is `WriteOutcome::Invalid` (batch refused, `repl` security event)
  as before; then liveness: a record, or an Offer copy new to the batch, whose proof comes from a dead lease is
  **skipped** — the store applies the rest of the batch without it (deterministically, inside the Raft command) and
  answers `Applied{skipped}`; counter `store.checkpoint_dead_proof_skipped`, no security event, the cm is not told.
  More than 4,096 [INVENTED] skips → `Unavailable` and nothing stored (the Cell writes again at its next interval).
  The Cell removes a skipped id from the in-flight batch's `entities` and `copies` before anything else (no
  `ArrivalCheckpointed` to its source, not in `committed`, so a despawn writes no tombstone the store would refuse)
  and writes it again once its Resolve replaced the proof; it may also leave such entities out itself after
  `CellFenced` (optional; the store rule is the guarantee). Model: rules `SkipDeadProof` and `CarriedByEpoch`; the
  rev 4.2 refusal fails `NoHonestBatchRefused` in `h1_dead_proof_batch_design`.
- ⟨rev 4.3⟩ **Write answer, schema 2** (`CheckpointWriteResult` 0x1302, clean break as N-A1; no version-1 reader):
  `WriteOutcome` tag 0 `Applied{skipped BoundedVec<EntityId, 4096>}` (varint count, then u64 ids; ≤ 32,771 B),
  tags 1 `Fenced{floor}`, 2 `Invalid{reason}`, 3 `Stale{stored}`, 4 `Unavailable` unchanged. The message `max`
  grows from 300 B to 33,100 B [computed: 300 + 32,771 + margin]. Listed in N-A1's version table.
- ⟨wave 7, A5⟩ **As built.** `CheckpointWriteResult` 0x1302 v2 (tag 0 `Applied{skipped}`, new tag 5 `Recovering`,
  max `4 + 8 + 1 + 5 + 4096 × 8 + 256` = 33,042 B); `CheckpointLatest` 0x1305 **v2 breaking** `{cell, lease_epoch u32,
  fenced bool}` (max 16): the newest committed batch at a lease ≤ `lease_epoch`; with `fenced` the store first
  applies one replicated `Fence{cell, lease}` command — the lease is pinned (the newest batch at ≤ it is kept when a
  later lease's write replaces it) and writes under every later lease answer `Recovering` until
  `CheckpointOpen` names a lease above it. New, cm → store, control, Rpc, max 16: **0x1307 `CheckpointOpen{cell,
  lease_epoch}`**, **0x1308 `SweepClosed{cell, lease_epoch}`**, both answered by **0x1309 `CheckpointControlAck{cell,
  lease_epoch}`** (store → cm, after the replicated command applied; the cm retries until acknowledged). Deviation
  (recorded in A5's report; ratified ADR-0003 rev 4.4, wave 8 A7): a lease above no fence is open from its grant
  (first grant, planned migration, intact resume), so the cm sends `CheckpointOpen` only with a fenced Cell's sweep
  result; the gate exists exactly where H6-12b needs it. Rev 4.4 conditions (wave 8 A7): `Fence{L}` also raises
  `floor[cell]` to `max(floor, L + 1)` (refusing late writes at ≤ L from a live fenced holder), `grant(Recover)`
  checks that the store acknowledged `Fence{L}` and enforces the 6 s `REASSIGN_AFTER` floor after any live-holder
  fence (migration escalation, silent sweep reporter, stalled sweep result), and cell workers drop a Cell immediately
  when their map mirror shows the lease ended and self-fence on a mirror gap > 4 s (`SELF_FENCE_AFTER`). Store state
  format 3 per Cell: `gate Option<u32>`, `pinned seq ≤16 × u32`, `kept seq ≤8 × (lease u32, writer, index u64, batch)`
  [INVENTED caps; a write that would keep a ninth batch answers `Recovering`, fail closed]; formats 1-2 restore.
  Commands `Fence` 6, `Open` 7, `Close` 8; response `Recovering` 8.
- ⟨rev 4.3⟩ **Planned migration (N-A10).** A drain is settled only when no entity is OFFERING or ARRIVING **and the
  final checkpoint skipped nothing**; a final batch with skips is written again after the sweep result; if
  `drain_settle_max` passes first the drain is released as `Released` (sweep path), never as `Migrated`.
- ⟨rev 4.3⟩ **Deferred tombstone** (ADR-0008 §D4, contracts C3): `despawn` of an entity that `committed` does not
  list keeps its last record, proof and lineage for the next batch and pushes the tombstone when that batch
  committed; a tombstone names only an entity the Cell's previous batch held. An ARRIVING entity is never
  despawned (no script runs on it). Not model-checked (no despawn in the model; Q-039).
- ⟨rev 4.3⟩ **Cold start** reads, besides every Cell's latest batch, the kept batches of the unclosed fenced leases
  in the cm's log (`cold_start.rs`): without them a whole-world crash with an open decision loses the entity
  (model: `w5_world_crash_open_design` fails `NoLostEntity` in 17 states; rule `ColdKeeps`, `w6` passes).
- ⟨rev 4.3⟩ **ConsensusLog** (cell manager; format recorded here, numbers assigned by server-engineer at
  implementation): one command when a lease is fenced with a batch that names an unsettled entity
  (`FencedKept{cell u32, lease_epoch u32}`), one when it is closed (`FencedClosed{cell u32, lease_epoch u32}`); the
  snapshot format + 1 appends the set of unclosed fenced leases (`seq_len(≤4096 [INVENTED]) × (cell u32, lease_epoch
  u32)`). The `unsettled` table itself is not logged: after a restart the cm sweeps each unclosed lease again (its
  batch, fresh reports) and intact holders answer with their Resolve proofs.

### N-A8 Model findings and their rulings (waves 5 and 5b; ADR-0003 "Revision 4.3")

Every open point of wave 5 is ruled (ADR-0003 "Revision 4.3", brief `handoff/wave4/authority-amendments.md` §9) and
folded into N-A5…N-A7 and N-A10. `spec/tla` keeps each finding as a `_design` configuration that still fails, and
each rule as a switch that is TRUE in every default configuration (`spec/tla/README.md`).

| Id | Finding (model trace) | Ruling (rev 4.3) | Where now | Model status (N2-tla3) |
|---|---|---|---|---|
| N1-1 | an honest batch refused for a dead proof (`h1_dead_proof_batch_design`, 6 states) | H1-a with changes: skip, name the ids in the write answer, no event | N-A7 (C6 two-step, `Applied{skipped}`), N-A10 (migration) | rule `SkipDeadProof` (+ reading `CarriedByEpoch`) in every default |
| N1-2 | a sweep's winner dies before a batch of it holds e (`k1_crash_in_sweep_design`, 16 states) | ReopenSweep restated: settled before closed, per entity | N-A6 "Settled before closed", N-A7 kept batches | k3 complete; k5, k6 within 26 states; weaker closings fail (m15, m16) |
| N1-3 | chained handoff, lost Commit, two crashes (`k4_chain_two_crashes_3cells_design`, 24 states) | the same rule; ArrivalFallback **rejected** | N-A6 ("absence of evidence never counts") | ArrivalFallback counterexample **run**: `sc1_arrival_fallback_scope`, 19 states (below) |
| — | arrival promoted on its source's `CellFenced` (code, N-A10) | **rejected** | N-A5 "No promotion" | `p1_promote_equivocation` 8 states, `p2_promote_keeprin` 15 states |
| N1-4 | the 8 s window versus the relay | confirmed: window for the target's own frames only | N-A5 | liveness: not model-checked |
| N1-5 | a loser that never acknowledges; a Cell that nacks for ever | confirmed: `seq`, re-send, fence after 4 × `report_wait`, cap 3 | N-A6 "Results always end" | liveness: not model-checked |
| zW0 | open decision + whole-world crash loses e (found while ruling) | cold start reads the kept batches | N-A7 "Cold start" | `w5_world_crash_open_design` 17 states; rule `ColdKeeps`, `w6` passes |
| — | re-binding to a later lease of the same continuity (code, N-A10) | accepted, never across a fence | N-A5, N-A10 | rule `Rebind`; q2, q3 pass; m18 fails in 4 states |

**ArrivalFallback, the run the ruling could not make** (`spec/tla` `sc1_arrival_fallback_scope`, reading
`ReportScope` = C4's scope with lineage ageing and RTJ_in expiry; guided search, every behaviour found is a real
one): Byzantine creator Z offers e@0 to B (attempt 2) and commits it; B hands e on to C (Commit in flight); B's
incoming entry for Z's Offer expires (12 s) and the Z link in C's lineage ages out (24 s); Z then offers e@0 to A
(attempt 1; A's view was stale), writes a batch without e and dies. In the sweep A reports its arrival (its proof
names Z's dead lease); B and C are out of C4's scope and report nothing about e; with ArrivalFallback A's arrival
counts (Z left no evidence), A is activated under Resolve@3, then C receives B's Commit: **A and C both ACTIVE,
no proof P1-P3** among everything Z signed (Commit for attempt 2, bare Offer for attempt 1). Under the ruled rule
the arrival is no evidence and A gets Discard (`sc2_scope_ruled` passes); with every holder reporting, as in the
wave-5 model, C's claim joins the contest and one of the two is dropped (`sc0_arrival_fallback_allreport` passes) —
which is why k7 and the ruling's scratch runs could not show it.

**Not yet model-checked** (Q-039): despawn, tombstones and the deferred tombstone (no rule says how a tombstone
competes with other evidence in a sweep), a cm restart that sweeps unclosed leases again, several entities against
the per-entity table, liveness of the relay and of sweep results under fairness, the rev 4.3 contest order (the model
lets any candidate of the best kind win: a superset of the ruled order).

### N-A9 Implementation deltas (A1 entries above vs this section, 2026-12-01)

| Delta | Required by | Action |
|---|---|---|
| Receiver token in the answer **body** (`to`, +8 B per answer; caps 64/112/48) instead of the frame header; ALPN still `vn-bus/1` | N-A1, N-A2 | move to the 57-byte header with the `addressed` column and ALPN `vn-bus/2` before the M1 exit; until then the body `to` must be checked with the same drop rule (it is) |
| `AuthorityLink` still `Offer`/`Decision`/`Resolve` (tags 0/1/2); `AuthorityAnswer` still `Holder{epoch}`/`HolderVia` | N-A3, N-A4 | A1 brief steps 3-4. Done: `AuthorityLink` = `Resolve`/`Committed` (tags 2/3, wave 6-7); `AuthorityAnswer` H6-4 form (wave 8) |
| `Forwarded`, `ArrivalCheckpointed`, `Ghost`, `GhostDrop` still carry `to: CellId` | N-A4 | with the header change |
| `Defer.retry_after_ms` width | N-A4 | u16 ms ratified as implemented |

Revision 4.3 deltas, as the brief (`handoff/wave4/authority-amendments.md` §9) describes the code on 2026-12-01 (not
re-read against the tree for this section; brief §9.10 gives the order):

| Delta (code today, per the brief) | Required by | Action |
|---|---|---|
| `Cell::source_fenced` promotes an ARRIVING entity to ACTIVE; `live_reports` reports it as `Active` | N-A5 "No promotion" | report `LiveState::Arriving`; remove the promotion together with brief step 5 (not allowed in the M1 exit run) |
| `SweepAction::Drop` keeps the incoming RTJ entry; `Passed` built without checking the Commit | N-A5 "RTJ_in on discard" | `forget_incoming` on Drop and Discard; `Passed{link: CommittedLink}` only |
| `validate_batch` refuses a batch whose new record has a dead proof (`BatchError::Link`, security event) | N-A7 (C6 two-step) | skip the record, `WriteOutcome::Applied{skipped}` (schema 2 of 0x1302); Cell drops skipped ids from the in-flight batch |
| a sweep closes with its decision; the store may drop fenced batches then; cold start reads latest batches only | N-A6 "Settled before closed", N-A7 | `unsettled` table, `settle_open`, `SweepClosed` on settling, kept batches per (cell, lease), two ConsensusLog commands, cold start reads kept batches |
| `SweepResult` / `SweepAck` without `seq`; no re-send, no stall fence, no re-decision cap | N-A6 "Results always end" | with brief step 5 |
| `MAX_RESOLVED = 65,536`, evicting the lowest entity id, then walking from the creator | N-A6 walk start | configurable cap (2^20 default), oldest-first eviction, miss → claim or decision stream, before the M1 exit |

⟨rev 4.4⟩ Deltas against N-A1's revision 4.4 rows, from the code on 2026-12-02 (`core/vn-bus/src/msg/{common,service,
session,mod}.rs` read by N3; G4 is changing these files now):

| Delta (code today) | Required by | Action |
|---|---|---|
| `Receipt` v1: no `resource`, `event_type` ≤64 B, domain `vn-bus/receipt/v1\0` | N-A1 Receipt v2 | G4 (R0-1) |
| `ServiceCall` schema 2 with a v1 reader; `attested_record` ≤16,384 B; no `idem`; `PluginHost` in `from` | N-A1 `ServiceCall` v3 | G4 (R0-1, R0-2, R0-6) |
| `ClientBatch` schema 1; `check_client_batch` does not compare the receipt's `resource` with the item's | N-A1 `ClientBatch` v2 | G4 (R0-1) |
| `check_caller` lets a script host assert `Sim` or `Service` whatever its roles | N-A1 B12 | G4 (R0-6) |
| owner-key claim lane: services ↔ store over a supervisor lane (`idem_lane.rs`), not a catalogue type | N-A1 "Not a bus type yet" | network-architect specifies `IdemClaim`/`IdemRelease` with the TD5 replacement bus type, before any multi-host script role (at the latest the M3 exit) |

### N-A10 Continuity and committed links as implemented (A2, wave 5, 2026-12-01)

- **Control plane (schema 2, clean break):** `CellLeaseGrant` 0x2003 gains `continuity_epoch u32` after
  `lease_epoch` (max 64 B unchanged; 62 B used); `PartitionMapDelta` 0x2007 `MapChange::CellLease` gains
  `continuity_epoch u32` after `lease_epoch`, a value above `lease_epoch` does not decode. `GrantMode::Migrate = 3`
  (planned migration at the same continuity, no sweep). `CellLeaseRelease` 0x2005 `ReleaseReason::Migrated = 2`
  (a drain released with every transfer settled; additive value, schema 1 kept).
- **Receivers:** `MapMirror::remove` (the `CellFenced` path) raises the Cell's continuity to the fenced lease + 1 at
  once and keeps that floor across later deltas; `MapMirror::continuity(cell)`. Workers drop a Cell-addressed frame
  unless `same_continuity(continuity(X), to, held)` (`vn_repl::same_continuity`).
- **Planned migration (ADR-0003 §D3):** revoke → drain: no new Offers in or out, no owner input; the final
  checkpoint waits ≤ `drain_settle_max` (2 s `[INVENTED]`) until no entity is OFFERING or ARRIVING. Settled →
  `ReleaseReason::Migrated` → cm `ReleaseMigrated` (state `Migrated`) → `GrantMigrated` (continuity kept) →
  `CellLeaseGrant{mode: Migrate}`; the successor reads the final batch (`CheckpointRecover`, retried every 1 s) and
  restores it as it is: entities ACTIVE with their proofs and lineages, Offer copies as accepted RTJ out entries
  with their (verified) Commits, incoming entries for Offer-proven arrivals, tombstones. No `CellFenced`, no sweep,
  no Resolve. Unsettled → `Released` → the sweep path as before (continuity raised by the next grant).
- **ConsensusLog:** snapshot format 4 appends `continuity_epoch u32` to each Cell record (formats 1-3 restore with
  continuity = lease epoch); `LeaseState::Migrated = 5`; commands 23 `ReleaseMigrated{cell, lease_epoch, tick}`,
  24 `GrantMigrated{cell, node, expect, tick}` (refused unless `Migrated`; keeps continuity). Every other grant sets
  continuity = the new epoch. A cm restart sweeps `Migrated` Cells like `Released` ones.
- **Batch schema 2:** `OfferCopy` gains `commit: Option<Signature64>` (after `lineage`); `CheckpointWrite` 0x1301,
  `CheckpointRecovered` 0x1304, `CheckpointLatestResult` 0x1306 and `RtjReturn` 0x100E are schema 2 breaking.
  C6 does not verify the Commit yet (step 5); a successor uses a copy's Commit only after `verify_commit`.
- **`AuthorityLink` (N-A3):** tags 2 `Resolve`, 3 `Committed(CommittedLink)`; tags 0/1 (bare Offer, bare decision)
  do not decode. Third-party rule as N-A5/§3.2 item 6, with continuity: the source lease must be the verified
  holder's or of its continuity and not dead, the target lease the sender's or an earlier one of its continuity;
  a verified holder is re-bound to a later lease of its continuity without a gap (ghosts, keyframes,
  announcements) — **ratified in revision 4.3** (N-A5; never across a fence); a Resolve's winner may be an earlier
  lease of the sender's continuity. Cells announce only with a committed link (`Hosted::authority_link`). The wave-5
  code also promoted an arrival on its source's `CellFenced` (`Cell::source_fenced`; it announced nothing and third
  parties fetched): **rejected in revision 4.3** (N-A5 "No promotion"), the stopgap leaves with brief step 5 and
  must not be in the M1 exit run. The edge (`vn-server/src/edge/stream.rs`) verifies the Commit over
  `OfferHeader::commit_digest` and passes `vn_repl::AuthorityChanged` / `AuthorityRecord` directly to `vn-gateway`,
  which now runs on `vn_repl::AuthorityView` (wave 8 A7.1: single A3/H6-2/H6-3/H6-5/H6-11/QA7 implementation).
- **Planned migration and skipped records (rev 4.3):** a drain is `Migrated` only if its final checkpoint skipped
  nothing (N-A7); otherwise it is written again after the sweep result, or released as `Released` when
  `drain_settle_max` passes.

> **Ruled — ADR-0003 "Revision 4.3"** (chief-architect, 2026-12-01). Re-binding to a later lease of the same
> continuity: accepted (model: rule `Rebind`, `q2_resume_observers` and `q3_resume_byzantine` pass; mutant
> `m18_rebind_across_fence` — re-binding across a fence — fails `ObserversAcceptOnlyLegitimate` in 4 states).
> Promotion of an arrival on its source's `CellFenced`: rejected (`p1_promote_equivocation` fails
> `NoDuplicateWithoutAnyProof` in 8 states: two honest ACTIVE Cells, no proof P1-P3; `p2_promote_keeprin` fails
> `NoLostEntity` in 15 states). An arrival stays ARRIVING until its Commit, `Cancelled`, the relay's Discard or the
> sweep's Activate (Resolve) or Discard (brief §9.3).
