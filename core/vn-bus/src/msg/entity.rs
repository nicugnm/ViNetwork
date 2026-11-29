// SPDX-License-Identifier: MIT OR Apache-2.0
//! Entity streams between Cells and from Cells to gateways (ADR-0002 §D9 rows 3, 4, 6; ADR-0003 §D2, §D7, §D8;
//! contracts §5.2 entity messages).

use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedString, BoundedVec, CellId, EntityId, ResourceId, Role,
    RoleSet, Tick, Vec3,
};

use super::authority::AuthorityChanged;
use crate::authz::CELL_WORKER;

/// Opaque per-entity state in Spawn/Ghost (`vn-repl` encodes it): ≤16 KiB `[INVENTED]`.
pub const ENTITY_STATE_MAX: usize = 16 * 1024;
/// Opaque delta records per `CellDelta`: ≤1 MiB `[INVENTED]` (ADR-0003 §D12 sizes the stream).
pub const DELTA_RECORDS_MAX: usize = 1024 * 1024;
/// Authority changes per `CellDelta`: ≤1,024 `[INVENTED]`.
pub const DELTA_AUTHORITY_MAX: usize = 1024;
/// Keyframe entries per RESYNC: ≤8,192 `[INVENTED]`.
pub const RESYNC_ENTRIES_MAX: usize = 8192;
/// Opaque keyframe records per RESYNC: ≤4 MiB `[INVENTED]`.
pub const RESYNC_RECORDS_MAX: usize = 4 * 1024 * 1024;
/// Cells per subscribe/unsubscribe message: ≤1,024 `[INVENTED]`.
pub const SUBSCRIBE_CELLS_MAX: usize = 1024;

wire_struct! {
    /// A new entity or one first shown to the receiver (A3 unseen-id rule: id from a block granted to the sender's
    /// node within its issue window + 2 s, position inside the sender's bounds; checked by `vn-repl`).
    pub struct Spawn {
        /// The entity.
        pub entity: EntityId,
        /// Its authority epoch.
        pub epoch: AuthorityEpoch,
        /// Position.
        pub position: Vec3,
        /// Archetype id (adapter-defined; opaque to the bus).
        pub archetype: u32,
        /// Initial state (opaque).
        pub state: BoundedBytes<ENTITY_STATE_MAX>,
    }
}
bus_message!(Spawn {
    ty: 0x1101,
    max: ENTITY_STATE_MAX + 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 6; A3 unseen Spawn",
});

wire_struct! {
    /// A ghost (read-only copy near a border) of an entity the sender holds (ADR-0003 §D4).
    pub struct Ghost {
        /// The entity.
        pub entity: EntityId,
        /// Its authority epoch.
        pub epoch: AuthorityEpoch,
        /// Tick of the state.
        pub tick: Tick,
        /// Position.
        pub position: Vec3,
        /// Server-derived velocity.
        pub velocity: Vec3,
        /// State (opaque).
        pub state: BoundedBytes<ENTITY_STATE_MAX>,
    }
}
bus_message!(Ghost {
    ty: 0x1102,
    max: ENTITY_STATE_MAX + 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 rows 3, 6",
});

wire_enum_u8! {
    /// Why an entity was despawned.
    pub enum DespawnReason {
        /// Script or gameplay removal.
        Removed = 0,
        /// It left the receiver's interest or Space (L10: Space changes are despawn/spawn).
        OutOfScope = 1,
        /// A stale copy found by the P4 re-check on recovery.
        StaleCopy = 2,
    }
}

wire_struct! {
    /// The sender removed an entity it holds.
    pub struct Despawn {
        /// The entity.
        pub entity: EntityId,
        /// Its authority epoch at removal (tombstone, C3).
        pub epoch: AuthorityEpoch,
        /// Why.
        pub reason: DespawnReason,
    }
}
bus_message!(Despawn {
    ty: 0x1103,
    max: 32,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9; C3 tombstones",
});

wire_struct! {
    /// One message per (cell, subscriber, tick) (ADR-0002 §D9): delta records plus the tick's authority changes
    /// (ADR-0003 §D7 "AuthorityChanged in delta(n+1)"). A subscriber more than 3 ticks behind gets a [`Resync`]
    /// instead (the bus drops its queued deltas).
    pub struct CellDelta {
        /// The tick this delta describes.
        pub tick: Tick,
        /// Entity records (opaque, `vn-repl`).
        pub records: BoundedBytes<DELTA_RECORDS_MAX>,
        /// Authority changes; every `holder` MUST be the sender's leased Cell.
        pub authority: BoundedVec<AuthorityChanged, DELTA_AUTHORITY_MAX>,
    }
}
bus_message!(CellDelta {
    ty: 0x1104,
    max: DELTA_RECORDS_MAX + DELTA_AUTHORITY_MAX * 512 + 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    lease: required,
    stream: TickDelta,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 data plane, RESYNC; B3",
});

wire_struct! {
    /// The RESYNC keyframe (ADR-0002 §D9): entries carry the same fields as `AuthorityChanged` (A3), plus the full
    /// records for the Cell's entities.
    pub struct Resync {
        /// The tick of the keyframe.
        pub tick: Tick,
        /// `(entity, epoch, holder, previous, link)` for every entity the Cell holds.
        pub entries: BoundedVec<AuthorityChanged, RESYNC_ENTRIES_MAX>,
        /// Full records (opaque).
        pub records: BoundedBytes<RESYNC_RECORDS_MAX>,
    }
}
bus_message!(Resync {
    ty: 0x1105,
    max: 8 * 1024 * 1024,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    lease: required,
    stream: Keyframe,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 RESYNC; A3 keyframe entries; B3",
});

wire_struct! {
    /// Subscribe to Cells' tick streams (gateways follow the partition map; neighbour Cells follow ghosts).
    pub struct CellSubscribe {
        /// The Cells.
        pub cells: BoundedVec<CellId, SUBSCRIBE_CELLS_MAX>,
        /// The first tick wanted (the publisher answers with a RESYNC keyframe).
        pub from_tick: Tick,
    }
}
bus_message!(CellSubscribe {
    ty: 0x1106,
    max: SUBSCRIBE_CELLS_MAX * 4 + 32,
    plane: Data,
    kind: oneway,
    from: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D3 map update makes gateways resubscribe",
});

wire_struct! {
    /// Unsubscribe from Cells' tick streams.
    pub struct CellUnsubscribe {
        /// The Cells.
        pub cells: BoundedVec<CellId, SUBSCRIBE_CELLS_MAX>,
    }
}
bus_message!(CellUnsubscribe {
    ty: 0x1107,
    max: SUBSCRIBE_CELLS_MAX * 4 + 16,
    plane: Data,
    kind: oneway,
    from: RoleSet::of(&[Role::Gateway, Role::CellWorker]),
    to: CELL_WORKER,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D3",
});

wire_struct! {
    /// Server-validated damage from an entity the sender holds to one another Cell holds (ADR-0003 §D8). Values are
    /// finite (decoder); their meaning is gamemode data.
    pub struct DamageIntent {
        /// Source entity (the sender's).
        pub source: EntityId,
        /// Target entity.
        pub target: EntityId,
        /// Tick of the hit.
        pub tick: Tick,
        /// Damage kind (data-defined).
        pub kind: u16,
        /// Magnitude.
        pub magnitude: f32,
        /// Hit point.
        pub point: Vec3,
    }
}
bus_message!(DamageIntent {
    ty: 0x1108,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 3; V5",
});

wire_struct! {
    /// An area effect; receivers apply the source's visibility (V5).
    pub struct AreaDamageIntent {
        /// Source entity.
        pub source: EntityId,
        /// Tick.
        pub tick: Tick,
        /// Centre.
        pub center: Vec3,
        /// Radius in metres.
        pub radius: f32,
        /// Damage kind.
        pub kind: u16,
        /// Magnitude.
        pub magnitude: f32,
    }
}
bus_message!(AreaDamageIntent {
    ty: 0x1109,
    max: 64,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 3; V5",
});

wire_struct! {
    /// A cross-Cell claim check (hit, reach, interaction; V5, ADR-0003 §D8).
    pub struct ClaimQuery {
        /// Claim id chosen by the querying Cell.
        pub claim: u64,
        /// The claiming entity (the sender's).
        pub source: EntityId,
        /// The target entity.
        pub target: EntityId,
        /// Claim kind.
        pub kind: u8,
        /// The claim's view tick.
        pub view_tick: Tick,
        /// Claim data (opaque).
        pub data: BoundedBytes<512>,
    }
}
bus_message!(ClaimQuery {
    ty: 0x110A,
    max: 600,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 3; V5",
});

wire_struct! {
    /// The target Cell's answer to a `ClaimQuery`.
    pub struct ClaimAnswer {
        /// The claim id.
        pub claim: u64,
        /// Accepted?
        pub accepted: bool,
        /// Answer data (opaque).
        pub data: BoundedBytes<512>,
    }
}
bus_message!(ClaimAnswer {
    ty: 0x110B,
    max: 600,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D8",
});

wire_struct! {
    /// `e.send`: an entity message, at-most-once, FIFO per (sender, target) through handoffs (contracts §5.2). The
    /// sending resource must be hosted by the sender (TD5, checked by the bus).
    // TODO(M2): script-facing semantics and handoff forwarding live in vn-runtime-core (contracts §5.2, ADR-0004).
    pub struct EntityMessage {
        /// Sending entity, if any.
        pub from: Option<EntityId>,
        /// Target entity.
        pub to: EntityId,
        /// The sending resource.
        pub resource: ResourceId,
        /// Message kind.
        pub kind: BoundedString<64>,
        /// Payload (opaque, IDL-validated by the runtime).
        pub payload: BoundedBytes<16384>,
    }
}
bus_message!(EntityMessage {
    ty: 0x110C,
    max: 16384 + 256,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: CELL_WORKER,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "contracts §5.2 e.send; TD5",
});
