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
    LeaseEpoch, NodeId, Reader, RegionId, Role, RoleSet, SpaceId, SpaceRef, Tick, UnixMillis,
    Writer,
};

use super::common::{Aabb, Actor, DecisionId, Signature, signing_input};
use crate::authz::{CA, CELL_MANAGER, CELL_WORKER, NON_RELAY, SCRIPT_HOSTS, SERVICES};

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

wire_enum_u8! {
    /// How a cell lease is granted (ADR-0003 §D3, §D7, §D13).
    pub enum GrantMode {
        /// A new Cell with no state (first start of a static Cell).
        Fresh = 0,
        /// A replacement after fencing or a cold start: `CheckpointRecover`, then RECOVERING until the sweep.
        Recover = 1,
        /// A re-grant to the same holder whose fenced state is intact (A4 after a cm restart): resume.
        Resume = 2,
    }
}

wire_struct! {
    /// A cell lease `{CellId, AuthSpaceId, interior, bounds, holder NodeId, lease_epoch}` (ADR-0003 §D3). Only to
    /// `cell-worker` (B11); `holder` MUST be the receiving node (checked by the bus).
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
        /// Partition-map version of the grant.
        pub map_version: u64,
        /// Grant mode.
        pub mode: GrantMode,
    }
}
bus_message!(CellLeaseGrant {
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
            } => {
                w.write_u8(0)?;
                cell.encode(w)?;
                auth_space.encode(w)?;
                interior.encode(w)?;
                bounds.encode(w)?;
                holder.encode(w)?;
                lease_epoch.encode(w)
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
            0 => Ok(MapChange::CellLease {
                cell: CellId::decode(r)?,
                auth_space: AuthSpaceId::decode(r)?,
                interior: Option::<InteriorId>::decode(r)?,
                bounds: Aabb::decode(r)?,
                holder: NodeId::decode(r)?,
                lease_epoch: LeaseEpoch::decode(r)?,
            }),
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
bus_message!(PartitionMapDelta {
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

wire_struct! {
    /// A fenced-operation admission check at the lease authority (P4).
    // TODO(M2): fenced leases and their linearizable check are an M2 primitive (contracts P4, §5.4).
    pub struct FenceCheck {
        /// The presented lease.
        pub lease: FencedLease,
        /// The acting member of the holder component.
        pub actor: Actor,
        /// The actor's Space.
        pub space: SpaceId,
    }
}
bus_message!(FenceCheck {
    ty: 0x200A,
    max: 256,
    plane: Control,
    kind: request(FenceCheckResult),
    from: SCRIPT_HOSTS,
    to: CELL_MANAGER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P4; §5.4 fenced checks",
});

wire_struct! {
    /// The answer to a `FenceCheck`.
    pub struct FenceCheckResult {
        /// Admitted?
        pub admitted: bool,
        /// The current epoch of the key, if any.
        pub current: Option<FenceEpoch>,
    }
}
bus_message!(FenceCheckResult {
    ty: 0x200B,
    max: 16,
    plane: Control,
    kind: response,
    from: CELL_MANAGER,
    to: SCRIPT_HOSTS,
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
}
