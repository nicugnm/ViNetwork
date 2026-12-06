// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cell-manager and CA control plane (contracts §3.3 B11, §5.4; ADR-0002 §D9 row 8 and "Control plane";
//! ADR-0003 §D3).
//!
//! Role table (B11): cell leases only to `cell-worker`, partitions only to `services`, `Resolve`, `AuthorityRecord`
//! and `AuthorityQuery` only from `cell-manager`, signing only via `ca`. Relays have **no** control-plane RPCs: no
//! type in this module lists `relay` as a sender (a unit test enforces it for every control-plane type).

use vn_types::{
    AuthSpaceId, BoundedBytes, BoundedVec, CellId, Decode, DecodeError, Encode, EncodeError,
    EntityId, EntityIdBlock, FenceEpoch, FencedLease, InteriorId, LayerGroupId, LayerIndex,
    LeaseEpoch, LeaseKey, NodeId, Reader, RegionId, ResourceId, Role, RoleSet, SpaceId, SpaceRef,
    Tick, UnixMillis, Writer,
};

use super::common::{Aabb, Actor, CallId, DecisionId, Signature, signing_input};
use crate::authz::{CA, CELL_MANAGER, CELL_WORKER, NON_RELAY, SERVICES};

wire_struct! {
    /// The 1 s node heartbeat that renews all of a node's leases (§5.4; B8 tick offset).
    pub struct NodeHeartbeat {
        /// Heartbeat sequence.
        pub seq: u64,
        /// The node's tick.
        pub tick: Tick,
        /// The node's wall clock.
        pub wall: UnixMillis,
        /// Measured tick offset in µs (B8: warn at 5 ms).
        pub tick_offset_us: i32,
    }
}
bus_message!(NodeHeartbeat {
    ty: 0x2001,
    max: 32,
    plane: Control,
    kind: request(HeartbeatAck),
    from: NON_RELAY,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "contracts §5.4 node sessions; B8; B11 relays have no control-plane RPCs",
});

wire_struct! {
    /// The acknowledgement that renews the node's leases (a node unacknowledged for 4 s fences itself).
    ///
    /// Schema version 2 (ADR-0012 §D5, §D6 table) adds the reference's world time at receipt and at answer (µs on
    /// the cluster timeline; consumed by the M3 four-timestamp exchange) and the **horizon**: the committed clock
    /// mark, beyond which no process ticks. Version-1 bodies decode with both world times `i64::MIN` (unknown) and
    /// horizon `Tick::MAX` (none known: no clamp).
    pub struct HeartbeatAck {
        /// The acknowledged sequence.
        pub seq: u64,
        /// Cell-manager tick.
        pub tick: Tick,
        /// Leases renewed.
        pub renewed: u32,
        /// The reference's world time when the heartbeat arrived (µs; `i64::MIN` unknown). v2.
        pub world_rx_us: i64,
        /// The reference's world time when it answered (µs; `i64::MIN` unknown). v2.
        pub world_tx_us: i64,
        /// The committed clock mark: no tick at or beyond it may be read or stamped (`Tick::MAX`: none known). v2.
        pub horizon: Tick,
    }
}

/// Decodes a version-1 [`HeartbeatAck`] body (`seq`, `tick`, `renewed`; B1 N−1 window).
fn heartbeat_ack_v1(r: &mut Reader<'_>) -> Result<HeartbeatAck, DecodeError> {
    Ok(HeartbeatAck {
        seq: r.read_u64()?,
        tick: Tick::decode(r)?,
        renewed: r.read_u32()?,
        world_rx_us: i64::MIN,
        world_tx_us: i64::MIN,
        horizon: Tick::MAX,
    })
}

bus_message!(HeartbeatAck v2(heartbeat_ack_v1) {
    ty: 0x2002,
    max: 48,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "contracts §5.4; ADR-0002 §D9 row 8",
});

wire_struct! {
    /// Four-timestamp cluster-time probe (ADR-0012 §D6): used for startup burst qualification and periodic remote-host
    /// offset tracking without bloating the 1 s heartbeat loop.
    pub struct TimeProbe {
        /// Monotonic probe sequence chosen by the sender.
        pub seq: u64,
        /// Sender's raw monotonic clock at transmit (µs; t1).
        pub t1_mono_us: u64,
    }
}
bus_message!(TimeProbe {
    ty: 0x2017,
    max: 24,
    plane: Control,
    kind: request(TimeProbeAck),
    from: NON_RELAY,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0012 §D6 four-timestamp exchange; B11 relays have no control-plane RPCs",
});

wire_struct! {
    /// Reference answer to [`TimeProbe`] (ADR-0012 §D6).
    pub struct TimeProbeAck {
        /// Echoed probe sequence.
        pub seq: u64,
        /// Echoed sender transmit timestamp (µs; t1).
        pub t1_mono_us: u64,
        /// Reference world time at probe receipt (µs; t2).
        pub t2_world_us: i64,
        /// Reference world time at answer transmit (µs; t3).
        pub t3_world_us: i64,
        /// Committed clock horizon: no process ticks at or beyond it (`Tick::MAX` if unknown).
        pub horizon: Tick,
    }
}
bus_message!(TimeProbeAck {
    ty: 0x2018,
    max: 48,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0012 §D6 four-timestamp exchange",
});

wire_struct! {
    /// Live per-Cell load sample reported by a cell worker (`sim-*`) for M4 auto-split/merge and layer pressure.
    pub struct CellLoadEntry {
        /// Hosted Cell.
        pub cell: CellId,
        /// Active entity count in `cell`.
        pub entities: u32,
        /// Measured tick p99 in microseconds.
        pub tick_p99_us: u32,
    }
}

wire_struct! {
    /// Periodic per-Cell load report sent by a `cell-worker` to `cell-manager` (M4 dynamic splits & layers).
    pub struct CellLoadReport {
        /// Load samples for Cells currently held by the sending worker (capped at 256).
        pub entries: BoundedVec<CellLoadEntry, 256>,
    }
}
bus_message!(CellLoadReport {
    ty: 0x2019,
    max: 4096,
    plane: Control,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "M4 live AutoSplitController and LayerManager pressure telemetry from cell workers",
});

wire_enum_u8! {
    /// How a cell lease is granted (ADR-0003 §D3, §D7, §D13).
    pub enum GrantMode {
        /// A new Cell with no state (first start of a static Cell).
        Fresh = 0,
        /// A replacement after fencing or a cold start: `CheckpointRecover`, then RECOVERING until the sweep.
        Recover = 1,
        /// A re-grant to the same holder whose fenced state is intact (A4 after a cm restart): resume.
        Resume = 2,
        /// A planned migration (ADR-0003 §D3 rev 4.2): the previous holder drained with every transfer settled and
        /// wrote a final checkpoint; the new holder restores it as it is (proofs, lineages, Offer copies) with **no
        /// sweep**, at the next lease epoch of the **same continuity** (`continuity_epoch` unchanged).
        Migrate = 3,
    }
}

wire_struct! {
    /// A cell lease `{CellId, AuthSpaceId, interior, bounds, holder NodeId, lease_epoch, continuity_epoch}` (ADR-0003
    /// §D3 rev 4.2). Only to `cell-worker` (B11); `holder` MUST be the receiving node (checked by the bus). Schema 2: the
    /// `continuity_epoch` field (clean break, no version-1 reader).
    pub struct CellLeaseGrant {
        /// The Cell.
        pub cell: CellId,
        /// Its authority space.
        pub auth_space: AuthSpaceId,
        /// Per-layer interior, if any.
        pub interior: Option<InteriorId>,
        /// Leased bounds.
        pub bounds: Aabb,
        /// The holder (the receiver).
        pub holder: NodeId,
        /// The granted epoch.
        pub lease_epoch: LeaseEpoch,
        /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2): equal to `lease_epoch`
        /// after a first grant or a fence, unchanged by a planned migration (`GrantMode::Migrate`) and a resume.
        pub continuity_epoch: LeaseEpoch,
        /// Partition-map version of the grant.
        pub map_version: u64,
        /// Grant mode.
        pub mode: GrantMode,
    }
}
bus_message!(CellLeaseGrant v2 breaking {
    ty: 0x2003,
    max: 64,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "B11 cell leases only to cell-worker; A5; ADR-0003 §D3",
});

wire_enum_u8! {
    /// Why a lease is revoked.
    pub enum RevokeReason {
        /// Planned migration (ADR-0003 §D3).
        Migration = 0,
        /// Drain.
        Drain = 1,
        /// Fenced (expired heartbeats).
        Fenced = 2,
    }
}

wire_struct! {
    /// Revokes a cell lease.
    pub struct CellLeaseRevoke {
        /// The Cell.
        pub cell: CellId,
        /// The revoked epoch.
        pub lease_epoch: LeaseEpoch,
        /// Why.
        pub reason: RevokeReason,
    }
}
bus_message!(CellLeaseRevoke {
    ty: 0x2004,
    max: 16,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "B11; A5; ADR-0003 §D3",
});

wire_enum_u8! {
    /// Why a worker gives a lease back.
    pub enum ReleaseReason {
        /// Released after a revoke or when empty (G5: 60 s empty).
        Released = 0,
        /// A FAULTED Cell surrenders its lease at once (ADR-0001 I1, ADR-0003 §D7).
        Faulted = 1,
        /// A planned drain finished with **every transfer settled** (no Offer outstanding, no arrival without its
        /// Commit) and its final checkpoint durable: the cell manager grants the Cell on with `GrantMode::Migrate` at
        /// the same continuity and runs no sweep (ADR-0003 §D3 rev 4.2). An unsettled drain releases as `Released`.
        Migrated = 2,
    }
}

wire_struct! {
    /// A worker releases or surrenders a lease it holds; `(cell, lease_epoch)` MUST equal the header token.
    pub struct CellLeaseRelease {
        /// The Cell.
        pub cell: CellId,
        /// The released epoch.
        pub lease_epoch: LeaseEpoch,
        /// Why.
        pub reason: ReleaseReason,
    }
}
bus_message!(CellLeaseRelease {
    ty: 0x2005,
    max: 16,
    plane: Control,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0001 I1 Cell FAULTED; ADR-0003 §D3",
});

wire_struct! {
    /// A keyed-service partition lease (§5.4). Only to `services` (B11); `holder` MUST be the receiving node.
    pub struct PartitionLeaseGrant {
        /// Partition (hash(key) mod P, P = 1024 `[INVENTED]`).
        pub partition: u16,
        /// The holder (the receiver).
        pub holder: NodeId,
        /// The granted epoch.
        pub lease_epoch: LeaseEpoch,
        /// Partition-map version.
        pub map_version: u64,
    }
}
bus_message!(PartitionLeaseGrant {
    ty: 0x2006,
    max: 32,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: SERVICES,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "B11 partitions only to services; §5.4",
});

/// One change in the replicated partition map (ADR-0003 §D3).
#[derive(Debug, Clone, PartialEq)]
pub enum MapChange {
    /// A cell lease (new or re-granted).
    CellLease {
        /// The Cell.
        cell: CellId,
        /// Its authority space.
        auth_space: AuthSpaceId,
        /// Per-layer interior, if any.
        interior: Option<InteriorId>,
        /// Bounds.
        bounds: Aabb,
        /// Holder.
        holder: NodeId,
        /// Epoch.
        lease_epoch: LeaseEpoch,
        /// The lease epoch since which the Cell's state is continuous (ADR-0003 §D3 rev 4.2; schema 2 of the delta).
        continuity_epoch: LeaseEpoch,
    },
    /// A Cell left the map.
    CellRemoved {
        /// The Cell.
        cell: CellId,
    },
    /// A partition lease.
    Partition {
        /// Partition.
        partition: u16,
        /// Holder.
        holder: NodeId,
        /// Epoch.
        lease_epoch: LeaseEpoch,
    },
}

impl Encode for MapChange {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            MapChange::CellLease {
                cell,
                auth_space,
                interior,
                bounds,
                holder,
                lease_epoch,
                continuity_epoch,
            } => {
                w.write_u8(0)?;
                cell.encode(w)?;
                auth_space.encode(w)?;
                interior.encode(w)?;
                bounds.encode(w)?;
                holder.encode(w)?;
                lease_epoch.encode(w)?;
                continuity_epoch.encode(w)
            }
            MapChange::CellRemoved { cell } => {
                w.write_u8(1)?;
                cell.encode(w)
            }
            MapChange::Partition {
                partition,
                holder,
                lease_epoch,
            } => {
                w.write_u8(2)?;
                partition.encode(w)?;
                holder.encode(w)?;
                lease_epoch.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for MapChange {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => {
                let c = MapChange::CellLease {
                    cell: CellId::decode(r)?,
                    auth_space: AuthSpaceId::decode(r)?,
                    interior: Option::<InteriorId>::decode(r)?,
                    bounds: Aabb::decode(r)?,
                    holder: NodeId::decode(r)?,
                    lease_epoch: LeaseEpoch::decode(r)?,
                    continuity_epoch: LeaseEpoch::decode(r)?,
                };
                // A continuity above the lease it dates is meaningless (no lease has state from its future).
                if let MapChange::CellLease {
                    lease_epoch,
                    continuity_epoch,
                    ..
                } = &c
                    && continuity_epoch > lease_epoch
                {
                    return Err(DecodeError::InvalidValue {
                        what: "MapChange.continuity_epoch",
                    });
                }
                Ok(c)
            }
            1 => Ok(MapChange::CellRemoved {
                cell: CellId::decode(r)?,
            }),
            2 => Ok(MapChange::Partition {
                partition: u16::decode(r)?,
                holder: NodeId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue { what: "MapChange" }),
        }
    }
}

/// Changes per map delta: ≤4,096 `[INVENTED]`.
pub const MAP_DELTA_MAX_CHANGES: usize = 4096;

wire_struct! {
    /// A versioned partition-map delta (ADR-0003 §D3). `version` strictly increases per receiver (B11 "monotonic
    /// version", enforced by the bus). Receivers apply it to their [`crate::authz::LeaseView`] and then call
    /// `Bus::lease_view_changed` so frames waiting for a newer lease are re-checked.
    pub struct PartitionMapDelta {
        /// The new map version.
        pub version: u64,
        /// The version this delta applies to.
        pub base_version: u64,
        /// Changes.
        pub changes: BoundedVec<MapChange, MAP_DELTA_MAX_CHANGES>,
    }
}
bus_message!(PartitionMapDelta v2 breaking {
    ty: 0x2007,
    max: 1024 * 1024,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 8; ADR-0003 §D3",
});

wire_enum_u8! {
    /// A layer's state (L7).
    pub enum LayerState {
        /// Accepting arrivals.
        Open = 0,
        /// Draining (no arrivals).
        Draining = 1,
    }
}

wire_struct! {
    /// One Region-layer of a layer.
    pub struct RegionLayer {
        /// The Region.
        pub region: RegionId,
        /// Its authority space for this layer.
        pub auth_space: AuthSpaceId,
    }
}

wire_struct! {
    /// One layer of a group.
    pub struct LayerEntry {
        /// Layer index (0 = base).
        pub index: LayerIndex,
        /// Its Space.
        pub space: SpaceId,
        /// State.
        pub state: LayerState,
        /// Region-layers.
        pub regions: BoundedVec<RegionLayer, 256>,
    }
}

wire_struct! {
    /// One layer group's layers.
    pub struct LayerGroupEntry {
        /// The group.
        pub group: LayerGroupId,
        /// Its layers.
        pub layers: BoundedVec<LayerEntry, 32>,
    }
}

wire_struct! {
    /// The layer table `{LayerGroupId → [(layer i, SpaceId, OPEN | DRAINING, [(RegionId, AuthSpaceId)])]}`
    /// (ADR-0003 §D3). M1 has only the base Space; layers are M4.
    pub struct LayerTableDelta {
        /// Monotonic version.
        pub version: u64,
        /// Changed groups (full entries).
        pub groups: BoundedVec<LayerGroupEntry, 256>,
    }
}
bus_message!(LayerTableDelta {
    ty: 0x2008,
    max: 1024 * 1024,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 8; ADR-0003 §D3; L3",
});

wire_struct! {
    /// The signed part of a placer decision.
    pub struct PlaceDecisionBody {
        /// Decision id (A3 decision link).
        pub decision: DecisionId,
        /// The component moved as a whole (L11).
        pub entities: BoundedVec<EntityId, 64>,
        /// Target Space.
        pub target: SpaceRef,
        /// Cause code (contracts §5.5 `entity.spaceChanged` causes).
        pub cause: u8,
        /// Tick of the decision.
        pub tick: Tick,
    }
}

impl PlaceDecisionBody {
    /// The bytes the cell manager signs.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        signing_input("place-decision", self, 1024)
    }
}

wire_struct! {
    /// A placer decision from the signed decision stream (L3; ADR-0003 §D3).
    // TODO(M4): placer semantics, layers and group-edge attachments (contracts L0-L12, ADR-0003 §D5).
    pub struct PlaceDecision {
        /// Signed body.
        pub body: PlaceDecisionBody,
        /// Cell-manager signature.
        pub sig: Signature,
    }
}
bus_message!(PlaceDecision {
    ty: 0x2009,
    max: 1024,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 8; L3",
});

// ---------------------------------------------------------------------------------------------------------------
// P4 fenced leases at the lease authority (contracts §5.3 P4, §5.4; ADR-0004 §d.2). The authority runs in the
// cell-manager process (§5.4 "the single authority"); every type below is a request to it or its answer.
// ---------------------------------------------------------------------------------------------------------------

/// The receiving hosts that request a fenced operation's admission (contracts P4: "`store` for KV, the plugin host
/// or service runtime for calls, `egress` for HTTP"). Cell workers receive no fenced operation.
pub const FENCE_ADMITTERS: RoleSet =
    RoleSet::of(&[Role::Services, Role::PluginHost, Role::Store, Role::Egress]);
/// The executors that host `vn:leases` (sim executors in cell workers, service executors).
pub const LEASE_CALLERS: RoleSet = RoleSet::of(&[Role::CellWorker, Role::Services]);
/// Members of a lease holder component (scene or attachment group; WIT `@vn max-len=64`).
pub const LEASE_HOLDER_MAX_MEMBERS: usize = 64;

wire_enum_u8! {
    /// The lease authority's verdict on a fenced operation (contracts P4; one linearization point per key).
    pub enum FenceVerdict {
        /// (key, epoch) is current, the actor is a member of the holder and in the active Space.
        Admitted = 0,
        /// The epoch is not current (moved on, released or expired).
        Stale = 1,
        /// The actor is not a member of the holder component.
        NotMember = 2,
        /// The actor is a member but not in the lease's active Space (the other half of a split holder, a stale copy).
        WrongSpace = 3,
        /// The authority cannot decide now (its partition is being re-granted, or it is not running): retry later;
        /// never read as admitted.
        Unavailable = 4,
    }
}

wire_struct! {
    /// A fenced-operation admission check at the lease authority (P4). The **receiving host** binds the actor (TD5):
    /// the acting entity (a player acts through its avatar entity) and that entity's Space, never values the
    /// caller's runtime asserted for itself.
    ///
    /// Schema version 2: the actor is the bound acting entity and the Space carries its kind (`SpaceRef`), so the
    /// authority compares the exact active Space. Version 1 (`lease, actor: Actor, space: SpaceId`) is read only for an
    /// acting entity in the base Space: a v1 body cannot name the kind of any other Space, and a player is not a bound
    /// acting entity.
    pub struct FenceCheck {
        /// The presented lease.
        pub lease: FencedLease,
        /// The acting entity (a member of the holder component if admitted).
        pub actor: EntityId,
        /// The actor's Space now.
        pub space: SpaceRef,
    }
}

/// Decodes a version-1 [`FenceCheck`] body (B1 N−1 window; see the type's docs for what it can express).
fn fence_check_v1(r: &mut Reader<'_>) -> Result<FenceCheck, DecodeError> {
    let lease = FencedLease::decode(r)?;
    let actor = match Actor::decode(r)? {
        Actor::Entity(e) => e,
        Actor::Player(_) => {
            return Err(DecodeError::InvalidValue {
                what: "FenceCheck v1 actor (a player is not a bound acting entity)",
            });
        }
    };
    let id = SpaceId::decode(r)?;
    if !id.is_base() {
        return Err(DecodeError::InvalidValue {
            what: "FenceCheck v1 space (no kind for a non-base Space)",
        });
    }
    Ok(FenceCheck {
        lease,
        actor,
        space: SpaceRef::BASE,
    })
}

bus_message!(FenceCheck v2(fence_check_v1) {
    ty: 0x200A,
    max: 256,
    plane: Control,
    kind: request(FenceCheckResult),
    from: FENCE_ADMITTERS,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4 receiving-host admission; §5.4 fenced checks are linearizable reads",
});

wire_struct! {
    /// The answer to a [`FenceCheck`]. Schema version 2 carries the full verdict; a version-1 body (`admitted: bool,
    /// current: Option<FenceEpoch>`) reads as `Admitted` or `Stale` (v1 could say nothing else). v2 no longer
    /// discloses the key's current epoch.
    pub struct FenceCheckResult {
        /// The verdict.
        pub verdict: FenceVerdict,
    }
}

/// Decodes a version-1 [`FenceCheckResult`] body.
fn fence_check_result_v1(r: &mut Reader<'_>) -> Result<FenceCheckResult, DecodeError> {
    let admitted = r.read_bool()?;
    let _current = Option::<FenceEpoch>::decode(r)?;
    Ok(FenceCheckResult {
        verdict: if admitted {
            FenceVerdict::Admitted
        } else {
            FenceVerdict::Stale
        },
    })
}

bus_message!(FenceCheckResult v2(fence_check_result_v1) {
    ty: 0x200B,
    max: 16,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: FENCE_ADMITTERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4",
});

wire_struct! {
    /// A lease key in its resource's namespace.
    pub struct ScopedLeaseKey {
        /// The resource whose namespace the key lives in (the sender must host it, TD5).
        pub resource: ResourceId,
        /// The key.
        pub key: LeaseKey,
    }
}

/// A lease holder: an engagement component (contracts P4). The sending host resolves it (an entity with its
/// attachment group; the scene members present in the caller's Space); the authority validates it (non-empty, no
/// duplicates, the anchor in its group, the actor a member).
#[derive(Debug, Clone, PartialEq)]
pub enum HolderComponent {
    /// One entity with its attachment group (anchor included).
    Entity {
        /// The entity the script named.
        anchor: EntityId,
        /// Its attachment group at acquire, anchor included.
        group: BoundedVec<EntityId, LEASE_HOLDER_MAX_MEMBERS>,
    },
    /// A scene: the members present in the caller's Space at acquire.
    Scene {
        /// The members.
        members: BoundedVec<EntityId, LEASE_HOLDER_MAX_MEMBERS>,
    },
}

impl Encode for HolderComponent {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            HolderComponent::Entity { anchor, group } => {
                w.write_u8(0)?;
                anchor.encode(w)?;
                group.encode(w)
            }
            HolderComponent::Scene { members } => {
                w.write_u8(1)?;
                members.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for HolderComponent {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(HolderComponent::Entity {
                anchor: EntityId::decode(r)?,
                group: BoundedVec::decode(r)?,
            }),
            1 => Ok(HolderComponent::Scene {
                members: BoundedVec::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "HolderComponent",
            }),
        }
    }
}

/// What a [`LeaseMutate`] does (`vn:leases`: `leases.acquire`, `lease.renew`, `lease.release`).
#[derive(Debug, Clone, PartialEq)]
pub enum LeaseOp {
    /// `leases.acquire(key, {holder, ttlS, cooldownS})`; the authority checks the ranges (TTL 1 s..24 h, cooldown
    /// ≤7 d).
    Acquire {
        /// The holder component.
        holder: HolderComponent,
        /// TTL in ms.
        ttl_ms: u64,
        /// World-scoped cooldown after release or expiry, in ms.
        cooldown_ms: u64,
    },
    /// `lease.renew()` (fenced).
    Renew {
        /// The presented epoch.
        epoch: FenceEpoch,
    },
    /// `lease.release()` (fenced, idempotent).
    Release {
        /// The presented epoch.
        epoch: FenceEpoch,
    },
}

impl Encode for LeaseOp {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            LeaseOp::Acquire {
                holder,
                ttl_ms,
                cooldown_ms,
            } => {
                w.write_u8(0)?;
                holder.encode(w)?;
                w.write_u64(*ttl_ms)?;
                w.write_u64(*cooldown_ms)
            }
            LeaseOp::Renew { epoch } => {
                w.write_u8(1)?;
                epoch.encode(w)
            }
            LeaseOp::Release { epoch } => {
                w.write_u8(2)?;
                epoch.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for LeaseOp {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(LeaseOp::Acquire {
                holder: HolderComponent::decode(r)?,
                ttl_ms: r.read_u64()?,
                cooldown_ms: r.read_u64()?,
            }),
            1 => Ok(LeaseOp::Renew {
                epoch: FenceEpoch::decode(r)?,
            }),
            2 => Ok(LeaseOp::Release {
                epoch: FenceEpoch::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue { what: "LeaseOp" }),
        }
    }
}

wire_struct! {
    /// A lease mutation for a script's `vn:leases` call (P4). At-least-once (P3): senders retry with the **same**
    /// CallId; the authority answers a retry from its dedupe table and refuses one behind its eviction watermark,
    /// never applying it twice. The sending executor binds the actor (TD5): the acting entity and its Space.
    pub struct LeaseMutate {
        /// The script call's CallId (UUIDv7).
        pub call: CallId,
        /// The key.
        pub key: ScopedLeaseKey,
        /// The acting entity.
        pub actor: EntityId,
        /// Its Space now (the active Space of a new grant).
        pub space: SpaceRef,
        /// What to do.
        pub op: LeaseOp,
    }
}
bus_message!(LeaseMutate {
    ty: 0x2011,
    max: 1024,
    plane: Control,
    kind: request(LeaseAnswer),
    from: LEASE_CALLERS,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4 leases.acquire/renew/release; P3 CallId dedupe; §5.4 grants are logged, renewals never",
});

/// The outcome of a [`LeaseMutate`] (one-to-one with the authority's answers).
#[derive(Debug, Clone, PartialEq)]
pub enum LeaseOutcome {
    /// Acquired: the fencing token.
    Granted {
        /// The lease.
        lease: FencedLease,
    },
    /// Renewed.
    Renewed,
    /// Released (or already released).
    Released,
    /// Held or cooling down (`Denied{until}`; the sender converts to UTC with one fresh wall-clock reading).
    Denied {
        /// Time until the key may be acquired, from the answer, in ms.
        retry_after_ms: u64,
    },
    /// The presented epoch is not current, the lease expired, the actor is not a member or not in the active Space
    /// (`stale-lease`).
    Stale,
    /// Malformed holder, out-of-range TTL or cooldown, the actor not a member of the holder it asks for, or the call
    /// behind the dedupe watermark (`other`).
    Refused,
    /// The resource holds its maximum of live leases (`quota`).
    Quota,
    /// The authority does not serve the key's partition now (failover, start): retry.
    Unavailable,
    /// Too many mutations wait on this key: retry.
    Busy,
}

impl Encode for LeaseOutcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            LeaseOutcome::Granted { lease } => {
                w.write_u8(0)?;
                lease.encode(w)
            }
            LeaseOutcome::Renewed => w.write_u8(1),
            LeaseOutcome::Released => w.write_u8(2),
            LeaseOutcome::Denied { retry_after_ms } => {
                w.write_u8(3)?;
                w.write_u64(*retry_after_ms)
            }
            LeaseOutcome::Stale => w.write_u8(4),
            LeaseOutcome::Refused => w.write_u8(5),
            LeaseOutcome::Quota => w.write_u8(6),
            LeaseOutcome::Unavailable => w.write_u8(7),
            LeaseOutcome::Busy => w.write_u8(8),
        }
    }
}
impl<'de> Decode<'de> for LeaseOutcome {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(match r.read_u8()? {
            0 => LeaseOutcome::Granted {
                lease: FencedLease::decode(r)?,
            },
            1 => LeaseOutcome::Renewed,
            2 => LeaseOutcome::Released,
            3 => LeaseOutcome::Denied {
                retry_after_ms: r.read_u64()?,
            },
            4 => LeaseOutcome::Stale,
            5 => LeaseOutcome::Refused,
            6 => LeaseOutcome::Quota,
            7 => LeaseOutcome::Unavailable,
            8 => LeaseOutcome::Busy,
            _ => {
                return Err(DecodeError::InvalidValue {
                    what: "LeaseOutcome",
                });
            }
        })
    }
}

wire_struct! {
    /// The answer to a [`LeaseMutate`].
    pub struct LeaseAnswer {
        /// The CallId answered.
        pub call: CallId,
        /// The outcome.
        pub outcome: LeaseOutcome,
    }
}
bus_message!(LeaseAnswer {
    ty: 0x2012,
    max: 320,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: LEASE_CALLERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4",
});

wire_struct! {
    /// `leases.view(key)`: the key's current grant (a linearizable read of committed state, §5.4).
    pub struct LeaseLookup {
        /// The key.
        pub key: ScopedLeaseKey,
    }
}
bus_message!(LeaseLookup {
    ty: 0x2013,
    max: 256,
    plane: Control,
    kind: request(LeaseLookupResult),
    from: LEASE_CALLERS,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4 leases.view; §5.4 linearizable reads",
});

/// The outcome of a [`LeaseLookup`].
#[derive(Debug, Clone, PartialEq)]
pub enum LeaseLookupOutcome {
    /// No live grant.
    Vacant,
    /// The live grant.
    Held {
        /// The fencing token.
        lease: FencedLease,
        /// The active Space.
        active_space: SpaceRef,
        /// Time to expiry from the answer, in ms.
        expires_in_ms: u64,
        /// The holder component.
        holder: HolderComponent,
    },
    /// The authority does not serve the key's partition now.
    Unavailable,
}

impl Encode for LeaseLookupOutcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            LeaseLookupOutcome::Vacant => w.write_u8(0),
            LeaseLookupOutcome::Held {
                lease,
                active_space,
                expires_in_ms,
                holder,
            } => {
                w.write_u8(1)?;
                lease.encode(w)?;
                active_space.encode(w)?;
                w.write_u64(*expires_in_ms)?;
                holder.encode(w)
            }
            LeaseLookupOutcome::Unavailable => w.write_u8(2),
        }
    }
}
impl<'de> Decode<'de> for LeaseLookupOutcome {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(match r.read_u8()? {
            0 => LeaseLookupOutcome::Vacant,
            1 => LeaseLookupOutcome::Held {
                lease: FencedLease::decode(r)?,
                active_space: SpaceRef::decode(r)?,
                expires_in_ms: r.read_u64()?,
                holder: HolderComponent::decode(r)?,
            },
            2 => LeaseLookupOutcome::Unavailable,
            _ => {
                return Err(DecodeError::InvalidValue {
                    what: "LeaseLookupOutcome",
                });
            }
        })
    }
}

wire_struct! {
    /// The answer to a [`LeaseLookup`].
    pub struct LeaseLookupResult {
        /// The outcome.
        pub outcome: LeaseLookupOutcome,
    }
}
bus_message!(LeaseLookupResult {
    ty: 0x2014,
    max: 1024,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: LEASE_CALLERS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4",
});

wire_struct! {
    /// The P4 re-check of a recovered entity copy before scripts run ("a stale entity copy never acts"): is a live
    /// entity lease anchored on `entity` active in another Space than `space`?
    pub struct LeaseHolderCheck {
        /// The recovered entity.
        pub entity: EntityId,
        /// The Space of this copy.
        pub space: SpaceRef,
    }
}
bus_message!(LeaseHolderCheck {
    ty: 0x2015,
    max: 32,
    plane: Control,
    kind: request(LeaseHolderCheckResult),
    from: CELL_WORKER,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4 entity.arrived{recovered} re-check",
});

wire_enum_u8! {
    /// The authority's verdict on a recovered entity copy.
    pub enum HolderVerdict {
        /// No live entity lease is anchored on the entity: the copy may run.
        NoLease = 0,
        /// Every live entity lease anchored on it is active in this copy's Space: the copy may run.
        Live = 1,
        /// A live entity lease anchored on it is active in another Space: this copy is stale (despawn it).
        Stale = 2,
        /// The authority cannot see every lease now: keep the copy recovering and ask again (fail closed).
        Unavailable = 3,
    }
}

wire_struct! {
    /// The answer to a [`LeaseHolderCheck`] (the verdict only: the anchored leases may belong to other resources).
    pub struct LeaseHolderCheckResult {
        /// The verdict.
        pub verdict: HolderVerdict,
    }
}
bus_message!(LeaseHolderCheckResult {
    ty: 0x2016,
    max: 8,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4",
});

wire_struct! {
    /// A fenced-lease record (grant, renewal or expiry) for script hosts and the store (P4).
    // TODO(M2): P4 semantics.
    pub struct FencedLeaseRecord {
        /// The lease.
        pub lease: FencedLease,
        /// The holder component's anchor entity.
        pub holder: EntityId,
        /// The lease's active Space.
        pub active_space: SpaceId,
        /// Expiry.
        pub expires: UnixMillis,
        /// Record version.
        pub version: u64,
    }
}
bus_message!(FencedLeaseRecord {
    ty: 0x200C,
    max: 256,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: RoleSet::of(&[
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
        Role::Store
    ]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 8; P4",
});

wire_struct! {
    /// Asks for a fresh EntityId block (§2.5).
    pub struct EntityIdBlockRequest {}
}
bus_message!(EntityIdBlockRequest {
    ty: 0x200D,
    max: 0,
    plane: Control,
    kind: request(EntityIdBlockGrant),
    from: RoleSet::of(&[Role::CellWorker, Role::Services]),
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "§2.5 id blocks; A5",
});

wire_struct! {
    /// A time-scoped EntityId block (§2.5); `block.node` MUST be the receiving node (checked by the bus).
    pub struct EntityIdBlockGrant {
        /// The block.
        pub block: EntityIdBlock,
    }
}
bus_message!(EntityIdBlockGrant {
    ty: 0x200E,
    max: 32,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: RoleSet::of(&[Role::CellWorker, Role::Services]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "§2.5; A5 only the cell manager issues id blocks",
});

wire_struct! {
    /// Every EntityId block grant, broadcast to every cell worker, gateway and the store: receivers need other
    /// nodes' grants for the unseen-id check (A3) and the fresh-id check (C6). Unlike [`EntityIdBlockGrant`] it is
    /// not addressed to the block's node.
    pub struct EntityIdBlockNotice {
        /// The block.
        pub block: EntityIdBlock,
    }
}
bus_message!(EntityIdBlockNotice {
    ty: 0x2010,
    max: 32,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: RoleSet::of(&[Role::CellWorker, Role::Gateway, Role::Store, Role::Services]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "§2.5; A3 unseen-id rule; C6 fresh ids",
});

/// NodeIds per deny-list delta: ≤4,096 `[INVENTED]`.
pub const DENY_LIST_MAX: usize = 4096;

wire_struct! {
    /// Certificate deny-list delta (B11: on child exit the cell manager deny-lists the NodeId everywhere). The bus
    /// applies it itself and closes links to the listed nodes.
    pub struct CertDenyList {
        /// Monotonic version.
        pub version: u64,
        /// Newly deny-listed nodes.
        pub nodes: BoundedVec<NodeId, DENY_LIST_MAX>,
    }
}
bus_message!(CertDenyList {
    ty: 0x200F,
    max: DENY_LIST_MAX * 4 + 32,
    plane: Control,
    kind: oneway,
    from: CELL_MANAGER,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "B11; ADR-0002 §D9 row 8",
});

/// Maximum DER size of one certificate or CSR on the bus: 8 KiB `[INVENTED]`.
pub const CERT_DER_MAX: usize = 8 * 1024;

wire_struct! {
    /// Renewal of a node certificate (≤24 h) over an existing mTLS link; roles and domain never change across
    /// renewals (B11). First enrollment uses a single-use token on an inherited descriptor (ADR-0001 I5), not this.
    pub struct CertRenewRequest {
        /// PKCS#10 CSR (DER).
        pub csr: BoundedBytes<CERT_DER_MAX>,
    }
}
bus_message!(CertRenewRequest {
    ty: 0x2201,
    max: CERT_DER_MAX + 8,
    plane: Control,
    kind: request(CertIssued),
    from: NON_RELAY,
    to: CA,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "B11 signing only via ca enrollment; ADR-0002 §D2.2 relays never reach ca",
});

wire_struct! {
    /// The issued chain (leaf first).
    pub struct CertIssued {
        /// DER certificates.
        pub chain: BoundedVec<BoundedBytes<CERT_DER_MAX>, 4>,
    }
}
bus_message!(CertIssued {
    ty: 0x2202,
    max: CERT_DER_MAX * 4 + 32,
    plane: Control,
    kind: response,
    from: CA,
    to: NON_RELAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "B11",
});

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use vn_types::codec::{decode_versioned, encode_versioned};
    use vn_types::{SchemaVersion, Versioned};

    use super::*;

    /// ADR-0012 F1: `HeartbeatAck` v2 carries the reference's world times and the horizon; a v1 body (B1 N−1) still
    /// decodes, with unknown world times and no horizon, and a v3 body is refused.
    #[test]
    fn heartbeat_ack_v2_round_trips_and_reads_v1_bodies() {
        let ack = HeartbeatAck {
            seq: 9,
            tick: Tick::new(1_000),
            renewed: 3,
            world_rx_us: 33_333_000,
            world_tx_us: 33_333_020,
            horizon: Tick::new(2_800),
        };
        assert_eq!(HeartbeatAck::VERSION, SchemaVersion::new(2));
        let body = encode_versioned(&ack).unwrap();
        assert!(body.len() <= HeartbeatAck::MAX_ENCODED_LEN);
        assert_eq!(
            decode_versioned::<HeartbeatAck>(SchemaVersion::new(2), &body).unwrap(),
            ack
        );
        let mut w = Writer::new(32);
        w.write_u64(9).unwrap();
        Tick::new(1_000).encode(&mut w).unwrap();
        w.write_u32(3).unwrap();
        let v1 = w.into_vec();
        let old = decode_versioned::<HeartbeatAck>(SchemaVersion::new(1), &v1).unwrap();
        assert_eq!((old.seq, old.tick, old.renewed), (9, Tick::new(1_000), 3));
        assert_eq!(
            (old.world_rx_us, old.world_tx_us, old.horizon),
            (i64::MIN, i64::MIN, Tick::MAX)
        );
        assert!(decode_versioned::<HeartbeatAck>(SchemaVersion::new(3), &body).is_err());
        // A v1 body read as v2 is short: refused, never misread.
        assert!(decode_versioned::<HeartbeatAck>(SchemaVersion::new(2), &v1).is_err());
    }

    fn worst_lease() -> FencedLease {
        FencedLease {
            resource: ResourceId::new(&"r".repeat(ResourceId::MAX_LEN)).unwrap(),
            key: LeaseKey::new(&"k".repeat(LeaseKey::MAX_LEN)).unwrap(),
            epoch: FenceEpoch::new(u64::MAX),
        }
    }

    fn worst_members() -> BoundedVec<EntityId, LEASE_HOLDER_MAX_MEMBERS> {
        BoundedVec::new(
            (0..LEASE_HOLDER_MAX_MEMBERS)
                .map(|i| EntityId::new((1u64 << 52) + i as u64).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn instance(id: u64) -> SpaceRef {
        SpaceRef::new(SpaceId::new(id).unwrap(), vn_types::SpaceKind::Instance).unwrap()
    }

    fn round_trip<M: Versioned + PartialEq + core::fmt::Debug>(m: &M) {
        let body = encode_versioned(m).unwrap();
        assert!(
            body.len() <= M::MAX_ENCODED_LEN,
            "{} B > {}",
            body.len(),
            M::MAX_ENCODED_LEN
        );
        assert_eq!(&decode_versioned::<M>(M::VERSION, &body).unwrap(), m);
        for cut in 0..body.len() {
            assert!(decode_versioned::<M>(M::VERSION, &body[..cut]).is_err());
        }
    }

    /// FenceCheck v2 (wave 5, H2 NEEDS): the full Space with its kind and a five-way verdict; v1 bodies still decode
    /// where they can say what they mean, and a v1 body that cannot is refused, never misread.
    #[test]
    fn fence_check_v2_round_trips_and_reads_what_v1_could_express() {
        let check = FenceCheck {
            lease: worst_lease(),
            actor: EntityId::new(7).unwrap(),
            space: instance(u64::from(u32::MAX)),
        };
        assert_eq!(FenceCheck::VERSION, SchemaVersion::new(2));
        round_trip(&check);
        for verdict in FenceVerdict::ALL {
            round_trip(&FenceCheckResult { verdict: *verdict });
        }
        // v1: lease, Actor::Entity, SpaceId::BASE → the base SpaceRef.
        let v1 = |actor: Actor, space: SpaceId| {
            let mut w = Writer::new(512);
            check.lease.encode(&mut w).unwrap();
            actor.encode(&mut w).unwrap();
            space.encode(&mut w).unwrap();
            w.into_vec()
        };
        let base = v1(Actor::Entity(EntityId::new(7).unwrap()), SpaceId::BASE);
        let old = decode_versioned::<FenceCheck>(SchemaVersion::new(1), &base).unwrap();
        assert_eq!(
            (old.actor, old.space),
            (EntityId::new(7).unwrap(), SpaceRef::BASE)
        );
        // A non-base v1 Space has no kind; a v1 player actor is not a bound entity: both refused.
        let layer = v1(
            Actor::Entity(EntityId::new(7).unwrap()),
            SpaceId::new(9).unwrap(),
        );
        assert!(decode_versioned::<FenceCheck>(SchemaVersion::new(1), &layer).is_err());
        let player = v1(
            Actor::Player(vn_types::PlayerId::new(3).unwrap()),
            SpaceId::BASE,
        );
        assert!(decode_versioned::<FenceCheck>(SchemaVersion::new(1), &player).is_err());
        assert!(decode_versioned::<FenceCheck>(SchemaVersion::new(3), &base).is_err());
        // v1 results: admitted → Admitted, else Stale.
        for (admitted, current, want) in [
            (true, Some(FenceEpoch::new(4)), FenceVerdict::Admitted),
            (false, None, FenceVerdict::Stale),
        ] {
            let mut w = Writer::new(16);
            w.write_bool(admitted).unwrap();
            current.encode(&mut w).unwrap();
            let r =
                decode_versioned::<FenceCheckResult>(SchemaVersion::new(1), &w.into_vec()).unwrap();
            assert_eq!(r.verdict, want);
        }
        assert!(
            decode_versioned::<FenceCheckResult>(SchemaVersion::new(2), &[5]).is_err(),
            "unknown verdicts are refused"
        );
    }

    /// The lease messages at their worst-case sizes fit their caps and refuse every truncation.
    #[test]
    fn lease_messages_round_trip_at_their_largest() {
        let key = ScopedLeaseKey {
            resource: worst_lease().resource,
            key: worst_lease().key,
        };
        let call = CallId::from_parts(1_800_000_000_000, [0xA5; 10]);
        let holders = [
            HolderComponent::Entity {
                anchor: EntityId::new(1u64 << 52).unwrap(),
                group: worst_members(),
            },
            HolderComponent::Scene {
                members: worst_members(),
            },
        ];
        for holder in &holders {
            round_trip(&LeaseMutate {
                call,
                key: key.clone(),
                actor: EntityId::new(1u64 << 52).unwrap(),
                space: instance(u64::from(u32::MAX)),
                op: LeaseOp::Acquire {
                    holder: holder.clone(),
                    ttl_ms: u64::MAX,
                    cooldown_ms: u64::MAX,
                },
            });
            round_trip(&LeaseLookupResult {
                outcome: LeaseLookupOutcome::Held {
                    lease: worst_lease(),
                    active_space: instance(u64::from(u32::MAX)),
                    expires_in_ms: u64::MAX,
                    holder: holder.clone(),
                },
            });
        }
        for op in [
            LeaseOp::Renew {
                epoch: FenceEpoch::new(3),
            },
            LeaseOp::Release {
                epoch: FenceEpoch::new(u64::MAX),
            },
        ] {
            round_trip(&LeaseMutate {
                call,
                key: key.clone(),
                actor: EntityId::new(9).unwrap(),
                space: SpaceRef::BASE,
                op,
            });
        }
        for outcome in [
            LeaseOutcome::Granted {
                lease: worst_lease(),
            },
            LeaseOutcome::Renewed,
            LeaseOutcome::Released,
            LeaseOutcome::Denied {
                retry_after_ms: u64::MAX,
            },
            LeaseOutcome::Stale,
            LeaseOutcome::Refused,
            LeaseOutcome::Quota,
            LeaseOutcome::Unavailable,
            LeaseOutcome::Busy,
        ] {
            round_trip(&LeaseAnswer { call, outcome });
        }
        round_trip(&LeaseLookup { key });
        for outcome in [LeaseLookupOutcome::Vacant, LeaseLookupOutcome::Unavailable] {
            round_trip(&LeaseLookupResult { outcome });
        }
        round_trip(&LeaseHolderCheck {
            entity: EntityId::new(1u64 << 52).unwrap(),
            space: instance(u64::from(u32::MAX)),
        });
        for verdict in HolderVerdict::ALL {
            round_trip(&LeaseHolderCheckResult { verdict: *verdict });
        }
        // A holder with 65 members is refused at decode (bounded, never allocated past the cap).
        let mut w = Writer::new(2048);
        w.write_u8(1).unwrap();
        w.write_seq_len(LEASE_HOLDER_MAX_MEMBERS + 1, usize::MAX)
            .unwrap();
        assert!(vn_types::codec::decode_exact::<HolderComponent>(&w.into_vec()).is_err());
    }

    /// Who may send what (P4: the receiving host requests admission; B11: relays have no control-plane RPCs).
    #[test]
    fn fence_and_lease_senders_are_the_p4_hosts() {
        use crate::authz::Routed;
        for r in [Role::Services, Role::PluginHost, Role::Store, Role::Egress] {
            assert!(FenceCheck::RULE.senders.contains(r), "{r:?}");
        }
        for r in [Role::CellWorker, Role::Gateway, Role::Relay, Role::Auth] {
            assert!(!FenceCheck::RULE.senders.contains(r), "{r:?}");
        }
        assert_eq!(LeaseMutate::RULE.senders, LEASE_CALLERS);
        assert_eq!(LeaseLookup::RULE.senders, LEASE_CALLERS);
        assert_eq!(LeaseHolderCheck::RULE.senders, CELL_WORKER);
        for rule in [
            &FenceCheck::RULE,
            &LeaseMutate::RULE,
            &LeaseLookup::RULE,
            &LeaseHolderCheck::RULE,
        ] {
            assert_eq!(rule.receivers, CELL_MANAGER, "{}", rule.name);
        }
    }
}
