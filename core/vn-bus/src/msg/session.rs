// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway traffic and `auth` session control (ADR-0002 §D3, §D9 rows 1 and 9; contracts T4, T12, P6, §5.11).

use vn_repl::Kinematics;
use vn_types::{
    BoundedBytes, BoundedString, BoundedVec, Decode, DecodeError, Encode, EncodeError, EntityId,
    NodeId, OwnershipEpoch, PlayerId, Reader, ResourceId, Role, RoleSet, SessionId, Tick,
    UnixMillis, Writer,
};

use super::common::{Digest32, Receipt, Signature};
use crate::authz::{AUTH, CELL_WORKER, GATEWAY};

/// Items per `ClientBatch`: ≤256 `[INVENTED]`.
pub const CLIENT_BATCH_MAX_ITEMS: usize = 256;
/// Encoded `ClientBatch` cap: 64 KiB `[INVENTED]` (per-client inbound caps, contracts §5.11, are far lower).
pub const CLIENT_BATCH_MAX_LEN: usize = 64 * 1024;
/// Reliable client message cap (contracts §5.11: ≤16 KB).
pub const CLIENT_EVENT_MAX: usize = 16 * 1024;

/// One validated client input, relayed by the session's gateway (P1 validation happens at the gateway).
#[derive(Debug, Clone, PartialEq)]
pub enum ClientItem {
    /// An OWNER update for an entity the session simulates (ADR-0002 §D5 0x05); the Cell checks ownership.
    OwnerUpdate {
        /// Entity (gateways translate wire ids back to EntityIds).
        entity: EntityId,
        /// Ownership epoch the client used.
        ownership_epoch: OwnershipEpoch,
        /// Owner sequence.
        owner_seq: u16,
        /// The owner record (opaque).
        record: BoundedBytes<512>,
    },
    /// A CLAIMS item (ShotFired, HitClaim, Interact, Promote; ADR-0002 §D5).
    Claim {
        /// Claim kind.
        kind: u8,
        /// Claim body (opaque).
        payload: BoundedBytes<1024>,
    },
    /// A client → server script event (contracts §5.2), with a receipt where the IDL requires one (P6).
    Event {
        /// The target resource.
        resource: ResourceId,
        /// Event name.
        event: BoundedString<64>,
        /// Payload (IDL-validated by the gateway).
        payload: BoundedBytes<CLIENT_EVENT_MAX>,
        /// The gateway's receipt (boxed: it is large and rare).
        receipt: Option<Box<Receipt>>,
    },
    /// INPUT (ADR-0002 §D5 0x06).
    Input {
        /// Input body (opaque).
        payload: BoundedBytes<64>,
    },
}

impl Encode for ClientItem {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            ClientItem::OwnerUpdate {
                entity,
                ownership_epoch,
                owner_seq,
                record,
            } => {
                w.write_u8(0)?;
                entity.encode(w)?;
                ownership_epoch.encode(w)?;
                owner_seq.encode(w)?;
                record.encode(w)
            }
            ClientItem::Claim { kind, payload } => {
                w.write_u8(1)?;
                kind.encode(w)?;
                payload.encode(w)
            }
            ClientItem::Event {
                resource,
                event,
                payload,
                receipt,
            } => {
                w.write_u8(2)?;
                resource.encode(w)?;
                event.encode(w)?;
                payload.encode(w)?;
                receipt.as_deref().encode(w)
            }
            ClientItem::Input { payload } => {
                w.write_u8(3)?;
                payload.encode(w)
            }
        }
    }
}

impl<'de> Decode<'de> for ClientItem {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(ClientItem::OwnerUpdate {
                entity: EntityId::decode(r)?,
                ownership_epoch: OwnershipEpoch::decode(r)?,
                owner_seq: u16::decode(r)?,
                record: BoundedBytes::decode(r)?,
            }),
            1 => Ok(ClientItem::Claim {
                kind: u8::decode(r)?,
                payload: BoundedBytes::decode(r)?,
            }),
            2 => Ok(ClientItem::Event {
                resource: ResourceId::decode(r)?,
                event: BoundedString::decode(r)?,
                payload: BoundedBytes::decode(r)?,
                receipt: Option::<Receipt>::decode(r)?.map(Box::new),
            }),
            3 => Ok(ClientItem::Input {
                payload: BoundedBytes::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue { what: "ClientItem" }),
        }
    }
}

wire_struct! {
    /// `ClientBatch` (ADR-0002 §D9 row 1): one session's validated inputs. The session MUST be bound to the sending
    /// gateway (T12, checked by the bus); owner updates only for entities the session owns (checked by the Cell).
    pub struct ClientBatch {
        /// The session.
        pub session: SessionId,
        /// Gateway tick.
        pub tick: Tick,
        /// The items.
        pub items: BoundedVec<ClientItem, CLIENT_BATCH_MAX_ITEMS>,
    }
}
// Schema 2, no version-1 reader (contracts revision 4.4, `spec/net.md` N-A1): `Event` items carry Receipt v2.
bus_message!(ClientBatch v2 breaking {
    ty: 0x1201,
    max: CLIENT_BATCH_MAX_LEN,
    plane: Data,
    kind: oneway,
    from: GATEWAY,
    to: RoleSet::of(&[Role::CellWorker, Role::Services]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 1; T12; contracts §5.2 client→server",
});

wire_enum_u8! {
    /// A client channel (ADR-0002 §D6).
    pub enum ClientChannel {
        /// 0 CONTROL.
        Control = 0,
        /// 1 STATE.
        State = 1,
        /// 2 EVENTS.
        Events = 2,
        /// 3 SNAPSHOT.
        Snapshot = 3,
        /// 4 OWNER/INPUT (client → server only; refused here by the gateway).
        OwnerInput = 4,
        /// 5 BULK.
        Bulk = 5,
        /// 6 CHAT/UI.
        ChatUi = 6,
        /// 7 CLAIMS (client → server only).
        Claims = 7,
    }
}

wire_struct! {
    /// Server → client payloads for sessions on the receiving gateway (contracts §5.2: reliable within a session).
    pub struct ClientDelivery {
        /// Target sessions.
        pub sessions: BoundedVec<SessionId, 1024>,
        /// Channel.
        pub channel: ClientChannel,
        /// Originating resource, for script events.
        pub resource: Option<ResourceId>,
        /// Payload (opaque; the gateway translates EntityIds to wire ids).
        pub payload: BoundedBytes<65536>,
    }
}
bus_message!(ClientDelivery {
    ty: 0x1202,
    max: 65536 + 1024 * 8 + 128,
    plane: Data,
    kind: oneway,
    from: RoleSet::of(&[Role::CellWorker, Role::Services]),
    to: GATEWAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "contracts §5.2 server→client",
});

// ---- Cell → gateway session control (ADR-0003 §D8 ladder, ADR-0002 §D5 CONTROL) ---------------------------------
//
// The authority Cell of an owned entity tells the session's bound gateway what the client must apply: a Correction
// after a refused movement update, an ownership grant or revocation, or a kick. The header carries the sending
// Cell's lease (B7), and the gateway acts only if that Cell is the entity's verified holder (A3) and the session is
// bound to it; it re-encodes each one as the client's CONTROL message (`vn_proto::replctl`, `vn_proto::control`).

wire_struct! {
    /// `Correction{session, entity, ownership_epoch, owner_seq, kin}`: the authority refused the client's movement
    /// (ADR-0003 §D8) and pins the owned entity to `kin` (the last accepted position, the server-derived velocity).
    pub struct Correction {
        /// The owning session.
        pub session: SessionId,
        /// The entity.
        pub entity: EntityId,
        /// The ownership epoch the correction applies to.
        pub ownership_epoch: OwnershipEpoch,
        /// The last owner sequence the authority applied (the client rebases what it sent after it).
        pub owner_seq: u16,
        /// The authoritative state.
        pub kin: Kinematics,
    }
}
bus_message!(Correction {
    ty: 0x1203,
    max: 96,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: GATEWAY,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D8 Correction; ADR-0002 §D5 CONTROL 0x0105; the sender is the entity's holder (A3)",
});

wire_struct! {
    /// `OwnershipGrant{session, entity, epoch}`: the session simulates the entity from `epoch` on (A5: only the
    /// authority Cell grants).
    pub struct OwnershipGrant {
        /// The new owner.
        pub session: SessionId,
        /// The entity.
        pub entity: EntityId,
        /// The new ownership epoch.
        pub epoch: OwnershipEpoch,
    }
}
bus_message!(OwnershipGrant {
    ty: 0x1204,
    max: 32,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: GATEWAY,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D8; A5; ADR-0002 §D5 CONTROL 0x0103",
});

wire_struct! {
    /// `OwnershipRevoke{session, entity, epoch}`: the session stops simulating the entity; `epoch` is the new
    /// ownership epoch (records of older epochs are refused).
    pub struct OwnershipRevoke {
        /// The previous owner.
        pub session: SessionId,
        /// The entity.
        pub entity: EntityId,
        /// The ownership epoch after the revocation.
        pub epoch: OwnershipEpoch,
    }
}
bus_message!(OwnershipRevoke {
    ty: 0x1205,
    max: 32,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: GATEWAY,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D8 ladder (5 failures / 60 s); ADR-0002 §D5 CONTROL 0x0104",
});

wire_struct! {
    /// `Kick{session, reason}`: the gateway disconnects the session (ladder: 10 failures / 60 s; Q2 quarantine).
    pub struct Kick {
        /// The session.
        pub session: SessionId,
        /// The rule that caused it (`validation.toml` rule name or `quarantine`).
        pub reason: BoundedString<32>,
    }
}
bus_message!(Kick {
    ty: 0x1206,
    max: 48,
    plane: Data,
    kind: oneway,
    from: CELL_WORKER,
    to: GATEWAY,
    lease: required,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0003 §D8 ladder; contracts §5.11; threat model §6",
});

wire_struct! {
    /// `SessionBind{session_id, token_hmac}` plus the client's `Hello` fields, checked against the `/join` record
    /// (T4, ADR-0002 §D3).
    pub struct SessionBind {
        /// The session.
        pub session: SessionId,
        /// HMAC of the connect token.
        pub token_hmac: Digest32,
        /// Protocol minor version.
        pub proto_minor: u16,
        /// Feature set.
        pub features: u64,
        /// Client build.
        pub build: BoundedString<64>,
        /// Adapter id.
        pub adapter: BoundedString<64>,
        /// Adapter version.
        pub adapter_version: BoundedString<32>,
        /// Component schema hash.
        pub schema_hash: Digest32,
    }
}
bus_message!(SessionBind {
    ty: 0x2101,
    max: 256,
    plane: Control,
    kind: request(SessionBindResult),
    from: GATEWAY,
    to: AUTH,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0002 §D3; T4; T12",
});

/// The outcome of a `SessionBind`.
#[derive(Debug, Clone, PartialEq)]
pub enum BindOutcome {
    /// Bound to the sending gateway.
    Bound {
        /// The session's player.
        player: PlayerId,
    },
    /// Already bound elsewhere (T12): refused **without** a security event; the gateway frees the slot.
    Refused,
    /// Invalid (token or Hello mismatch): refused with a security event.
    Invalid {
        /// Reason code.
        reason: u8,
    },
    /// The client build is below the floor (`DENIED{update_required}`, ADR-0002 §D8).
    UpdateRequired,
}

impl Encode for BindOutcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            BindOutcome::Bound { player } => {
                w.write_u8(0)?;
                player.encode(w)
            }
            BindOutcome::Refused => w.write_u8(1),
            BindOutcome::Invalid { reason } => {
                w.write_u8(2)?;
                w.write_u8(*reason)
            }
            BindOutcome::UpdateRequired => w.write_u8(3),
        }
    }
}
impl<'de> Decode<'de> for BindOutcome {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(BindOutcome::Bound {
                player: PlayerId::decode(r)?,
            }),
            1 => Ok(BindOutcome::Refused),
            2 => Ok(BindOutcome::Invalid {
                reason: r.read_u8()?,
            }),
            3 => Ok(BindOutcome::UpdateRequired),
            _ => Err(DecodeError::InvalidValue {
                what: "BindOutcome",
            }),
        }
    }
}

wire_struct! {
    /// `auth`'s answer to a `SessionBind`.
    pub struct SessionBindResult {
        /// The session.
        pub session: SessionId,
        /// The outcome.
        pub outcome: BindOutcome,
    }
}
bus_message!(SessionBindResult {
    ty: 0x2102,
    max: 32,
    plane: Control,
    kind: response,
    from: AUTH,
    to: GATEWAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "ADR-0002 §D9 row 9; T12",
});

wire_enum_u8! {
    /// Why `auth` evicts a session.
    pub enum EvictReason {
        /// Management kick (§5.18).
        Kick = 0,
        /// Quarantine (Q2).
        Quarantine = 1,
        /// Resumed elsewhere.
        Resumed = 2,
        /// Expired.
        Expired = 3,
    }
}

wire_struct! {
    /// `Evict`: the gateway drops the session.
    pub struct Evict {
        /// The session.
        pub session: SessionId,
        /// Why.
        pub reason: EvictReason,
    }
}
bus_message!(Evict {
    ty: 0x2103,
    max: 16,
    plane: Control,
    kind: oneway,
    from: AUTH,
    to: GATEWAY,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 9",
});

wire_enum_u8! {
    /// A session's lifecycle state (ADR-0002 §D3).
    pub enum SessionState {
        /// Bound and active.
        Active = 0,
        /// Disconnected, lingering (resume possible).
        Linger = 1,
        /// Closed.
        Closed = 2,
    }
}

wire_struct! {
    /// Session metadata for receivers that bind sessions to gateways (T12) and players (TD5). Keys never travel.
    pub struct SessionRecord {
        /// The session.
        pub session: SessionId,
        /// Its player.
        pub player: PlayerId,
        /// Its bound gateway.
        pub gateway: NodeId,
        /// State.
        pub state: SessionState,
        /// Per-session record version (receivers keep the highest).
        pub version: u64,
    }
}
bus_message!(SessionRecord {
    ty: 0x2104,
    max: 48,
    plane: Control,
    kind: oneway,
    from: AUTH,
    to: RoleSet::of(&[
        Role::Gateway,
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
        Role::Store,
    ]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 9; S2",
});

wire_struct! {
    /// One gateway's receipt public key.
    pub struct ReceiptKey {
        /// The gateway.
        pub gateway: NodeId,
        /// Ed25519 public key.
        pub public_key: [u8; 32],
        /// Valid from.
        pub not_before: UnixMillis,
        /// Valid until.
        pub not_after: UnixMillis,
    }
}

wire_struct! {
    /// The receipt key set, signed by `auth` under the per-world attestation root (P6).
    pub struct ReceiptKeySet {
        /// Monotonic version.
        pub version: u64,
        /// Keys.
        pub keys: BoundedVec<ReceiptKey, 1024>,
        /// Signature under the attestation root over [`ReceiptKeySet::signing_input`].
        pub sig: Signature,
    }
}

impl ReceiptKeySet {
    /// The signed bytes: version and keys.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new(1024 * 64 + 128);
        w.write_raw(b"vn-bus/receipt-key-set/v1\0")?;
        self.version.encode(&mut w)?;
        self.keys.encode(&mut w)?;
        Ok(w.into_vec())
    }
}

bus_message!(ReceiptKeySet {
    ty: 0x2105,
    max: 1024 * 64 + 128,
    plane: Control,
    kind: oneway,
    from: AUTH,
    to: RoleSet::of(&[
        Role::Gateway,
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
    ]),
    lease: none,
    stream: None,
    monotonic: true,
    delivery: AtMostOnce,
    clause: "ADR-0002 §D9 row 9; P6",
});

wire_struct! {
    /// A gateway announces its own receipt public key to `auth` (P6; contracts §3.1 "each gateway has its own receipt
    /// key"). The gateway is the authenticated sender (its certificate NodeId), never a body field, so a gateway can
    /// announce keys only for itself; `auth` puts them into the signed [`ReceiptKeySet`]. Sent at start, on every
    /// key rotation, and again while `auth` has not confirmed it in a broadcast key set.
    pub struct ReceiptKeyAnnounce {
        /// Ed25519 public key (the private key never leaves the gateway).
        pub public_key: [u8; 32],
        /// Valid from.
        pub not_before: UnixMillis,
        /// Valid until.
        pub not_after: UnixMillis,
    }
}
bus_message!(ReceiptKeyAnnounce {
    ty: 0x2106,
    max: 64,
    plane: Control,
    kind: oneway,
    from: GATEWAY,
    to: AUTH,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtMostOnce,
    clause: "P6; contracts §3.1 (per-gateway receipt key); [INVENTED] wave 5, NEEDS network-architect ratification",
});
