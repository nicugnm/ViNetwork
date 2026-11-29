// SPDX-License-Identifier: MIT OR Apache-2.0
//! Value types shared by several catalogue messages.

use core::fmt;

use sha2::{Digest as _, Sha256};
use vn_types::{
    AuthorityEpoch, BoundedString, CellId, CellLeaseToken, Decode, DecodeError, Encode,
    EncodeError, EntityId, LeaseEpoch, NodeId, PlayerId, Reader, ResourceId, SessionId, SpaceRef,
    Tick, UnixMillis, Vec3, WorldId, Writer,
};

use super::authority::Resolve;

macro_rules! fixed_bytes {
    ($(#[$m:meta])* $name:ident, $n:literal) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $n]);

        impl $name {
            /// All zero (a placeholder; never a valid signature or digest).
            pub const ZERO: $name = $name([0; $n]);
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                for b in self.0.iter().take(8) {
                    write!(f, "{b:02x}")?;
                }
                f.write_str("…)")
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.write_raw(&self.0)
            }
        }

        impl<'de> Decode<'de> for $name {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
                Ok(Self(r.read_array()?))
            }
        }
    };
}

fixed_bytes!(
    /// An Ed25519 signature (64 bytes): Offer signatures by the source's child-certificate key (A3), cell-manager
    /// signatures on Resolve, AuthorityRecord and the decision stream, gateway receipt signatures (P6).
    Signature,
    64
);
fixed_bytes!(
    /// A SHA-256 digest.
    Digest32,
    32
);

/// A cell-manager decision id from its signed decision stream (PlaceDecision, teleport epochs, Resolves; A3 link).
///
/// `[INVENTED]` width u64; NEEDS: hoist into `vn-types` with the other ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecisionId(u64);

impl DecisionId {
    /// Wraps a raw id.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }
    /// The raw id.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl Encode for DecisionId {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u64(self.0)
    }
}
impl<'de> Decode<'de> for DecisionId {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(r.read_u64()?))
    }
}

/// A call id: UUIDv7 (contracts §2.5 `[INVENTED]`), stable across retries of one at-least-once call (P3).
///
/// Decoding refuses anything that is not an RFC 9562 version-7 UUID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallId([u8; 16]);

impl CallId {
    /// Validates a UUIDv7 (version nibble 7, variant `10`).
    pub const fn new(bytes: [u8; 16]) -> Option<Self> {
        if bytes[6] >> 4 != 7 || bytes[8] >> 6 != 0b10 {
            return None;
        }
        Some(Self(bytes))
    }
    /// Builds a UUIDv7 from a millisecond timestamp and 74 random bits (the caller supplies randomness).
    pub const fn from_parts(unix_ms: u64, rand: [u8; 10]) -> Self {
        let ts = unix_ms.to_be_bytes();
        Self([
            ts[2],
            ts[3],
            ts[4],
            ts[5],
            ts[6],
            ts[7],
            0x70 | (rand[0] & 0x0F),
            rand[1],
            0x80 | (rand[2] & 0x3F),
            rand[3],
            rand[4],
            rand[5],
            rand[6],
            rand[7],
            rand[8],
            rand[9],
        ])
    }
    /// The bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for CallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl Encode for CallId {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_raw(&self.0)
    }
}
impl<'de> Decode<'de> for CallId {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Self::new(r.read_array()?).ok_or(DecodeError::InvalidValue { what: "CallId" })
    }
}

/// An axis-aligned box (cell lease bounds). Decoding refuses `min > max` on any axis.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aabb {
    min: Vec3,
    max: Vec3,
}

impl Aabb {
    /// A box; `None` if `min > max` on an axis or a component is not finite.
    pub fn new(min: Vec3, max: Vec3) -> Option<Self> {
        if !min.is_finite() || !max.is_finite() || min.x > max.x || min.y > max.y || min.z > max.z {
            return None;
        }
        Some(Self { min, max })
    }
    /// Lower corner.
    pub const fn min(&self) -> Vec3 {
        self.min
    }
    /// Upper corner.
    pub const fn max(&self) -> Vec3 {
        self.max
    }
    /// True if `p` lies inside (inclusive).
    pub fn contains(&self, p: Vec3) -> bool {
        p.x >= self.min.x
            && p.x <= self.max.x
            && p.y >= self.min.y
            && p.y <= self.max.y
            && p.z >= self.min.z
            && p.z <= self.max.z
    }
}

impl Encode for Aabb {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.min.encode(w)?;
        self.max.encode(w)
    }
}
impl<'de> Decode<'de> for Aabb {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let min = Vec3::decode(r)?;
        let max = Vec3::decode(r)?;
        Self::new(min, max).ok_or(DecodeError::InvalidValue { what: "Aabb" })
    }
}

/// An acting player or entity (P6 caller context).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Actor {
    /// A player.
    Player(PlayerId),
    /// An entity.
    Entity(EntityId),
}

impl Encode for Actor {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Actor::Player(p) => {
                w.write_u8(0)?;
                p.encode(w)
            }
            Actor::Entity(e) => {
                w.write_u8(1)?;
                e.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for Actor {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(Actor::Player(PlayerId::decode(r)?)),
            1 => Ok(Actor::Entity(EntityId::decode(r)?)),
            _ => Err(DecodeError::InvalidValue { what: "Actor" }),
        }
    }
}

wire_enum_u8! {
    /// The side a caller runs on (contracts §5.1).
    pub enum ScriptSide {
        /// A cell worker's sim executor.
        Sim = 0,
        /// A service executor.
        Service = 1,
        /// A client (only via the session's gateway, with a receipt, P6).
        Client = 2,
    }
}

wire_struct! {
    /// Asserted caller context (P6). The calling **node** is never in the body: it is the sender certificate. The
    /// trace is in the frame header.
    pub struct CallerContext {
        /// The calling resource (`None` for client-originated calls relayed by a gateway).
        pub resource: Option<ResourceId>,
        /// The caller's side.
        pub side: ScriptSide,
        /// Acting player or entity.
        pub actor: Option<Actor>,
        /// The caller's Space.
        pub space: Option<SpaceRef>,
    }
}

wire_struct! {
    /// A gateway receipt (P6, ADR-0002 §D3): signed by the session's bound gateway with its own Ed25519 receipt key.
    /// Verification (key set, audience, expiry, single use, bound arguments) is the callee's job; the bus only checks
    /// that a receipt relayed by a gateway names that gateway and a session bound to it.
    pub struct Receipt {
        /// World.
        pub world: WorldId,
        /// Signing gateway node.
        pub gateway: NodeId,
        /// Session.
        pub session: SessionId,
        /// Player.
        pub player: PlayerId,
        /// Event type.
        pub event_type: BoundedString<64>,
        /// Audience (`plugin:<p>/<svc>` or `https://<host>`).
        pub audience: BoundedString<128>,
        /// SHA-256 of the attested payload.
        pub payload_digest: Digest32,
        /// Gateway counter per session.
        pub attest_seq: u64,
        /// Tick of issue.
        pub tick: Tick,
        /// UTC expiry (≤30 s after issue).
        pub exp: UnixMillis,
        /// Gateway signature over [`Receipt::signing_input`].
        pub sig: Signature,
    }
}

impl Receipt {
    /// The bytes the gateway signs: every field except `sig`, domain-separated.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new(512);
        w.write_raw(b"vn-bus/receipt/v1\0")?;
        self.world.encode(&mut w)?;
        self.gateway.encode(&mut w)?;
        self.session.encode(&mut w)?;
        self.player.encode(&mut w)?;
        self.event_type.encode(&mut w)?;
        self.audience.encode(&mut w)?;
        self.payload_digest.encode(&mut w)?;
        self.attest_seq.encode(&mut w)?;
        self.tick.encode(&mut w)?;
        self.exp.encode(&mut w)?;
        Ok(w.into_vec())
    }
}

wire_struct! {
    /// The previous holder's signed Offer, as a decision link (A3 (ii)). Together with the `AuthorityChanged` that
    /// carries it, it gives every input of [`offer_digest`]: entity, *k* = epoch − 1, source = `previous`,
    /// target = `holder`.
    pub struct OfferLink {
        /// The source's lease epoch when it offered.
        pub source_lease_epoch: LeaseEpoch,
        /// The cell-manager decision the Offer executed, if any.
        pub decision: Option<DecisionId>,
        /// The source's signature over the Offer digest.
        pub sig: Signature,
    }
}

/// The decision link of an `AuthorityChanged` (A3 (ii)).
#[derive(Debug, Clone, PartialEq)]
pub enum AuthorityLink {
    /// The previous holder's signed Offer digest naming the sender.
    Offer(OfferLink),
    /// A cell-manager decision id (discontinuous moves: Space changes, teleports, interiors, Instances).
    Decision(DecisionId),
    /// A cell-manager `Resolve` naming the sender as winner (A3 "carried with the winner's next AuthorityChanged").
    Resolve(Resolve),
}

impl Encode for AuthorityLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            AuthorityLink::Offer(l) => {
                w.write_u8(0)?;
                l.encode(w)
            }
            AuthorityLink::Decision(d) => {
                w.write_u8(1)?;
                d.encode(w)
            }
            AuthorityLink::Resolve(r) => {
                w.write_u8(2)?;
                r.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for AuthorityLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(AuthorityLink::Offer(OfferLink::decode(r)?)),
            1 => Ok(AuthorityLink::Decision(DecisionId::decode(r)?)),
            2 => Ok(AuthorityLink::Resolve(Resolve::decode(r)?)),
            _ => Err(DecodeError::InvalidValue {
                what: "AuthorityLink",
            }),
        }
    }
}

/// How an entity new to a Cell got there, as recorded in a checkpoint (contracts C6, ADR-0008 §D4).
#[derive(Debug, Clone, PartialEq)]
pub enum InboundLink {
    /// The predecessor's signed Offer at *k*.
    Offer {
        /// The source's fencing token at the Offer.
        source: CellLeaseToken,
        /// The decision the Offer executed, if any.
        decision: Option<DecisionId>,
        /// The source's signature over the Offer digest.
        sig: Signature,
    },
    /// A cell-manager decision id.
    Decision(DecisionId),
    /// A cell-manager Resolve.
    Resolve(Resolve),
    /// A fresh id from a block granted to the writer's node.
    FreshId,
}

impl Encode for InboundLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            InboundLink::Offer {
                source,
                decision,
                sig,
            } => {
                w.write_u8(0)?;
                source.encode(w)?;
                decision.encode(w)?;
                sig.encode(w)
            }
            InboundLink::Decision(d) => {
                w.write_u8(1)?;
                d.encode(w)
            }
            InboundLink::Resolve(r) => {
                w.write_u8(2)?;
                r.encode(w)
            }
            InboundLink::FreshId => w.write_u8(3),
        }
    }
}
impl<'de> Decode<'de> for InboundLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(InboundLink::Offer {
                source: CellLeaseToken::decode(r)?,
                decision: Option::<DecisionId>::decode(r)?,
                sig: Signature::decode(r)?,
            }),
            1 => Ok(InboundLink::Decision(DecisionId::decode(r)?)),
            2 => Ok(InboundLink::Resolve(Resolve::decode(r)?)),
            3 => Ok(InboundLink::FreshId),
            _ => Err(DecodeError::InvalidValue {
                what: "InboundLink",
            }),
        }
    }
}

/// The Offer digest the source signs (contracts A3 pair continuity): SHA-256 over a domain-separated encoding of
/// (entity, *k*, source cell and lease_epoch, target cell, decision id).
pub fn offer_digest(
    entity: EntityId,
    epoch: AuthorityEpoch,
    source: CellLeaseToken,
    target: CellId,
    decision: Option<DecisionId>,
) -> Digest32 {
    let mut h = Sha256::new();
    h.update(b"vn-bus/offer-digest/v1\0");
    h.update(entity.get().to_le_bytes());
    h.update(epoch.get().to_le_bytes());
    h.update(source.cell.get().to_le_bytes());
    h.update(source.lease_epoch.get().to_le_bytes());
    h.update(target.get().to_le_bytes());
    match decision {
        None => h.update([0u8]),
        Some(d) => {
            h.update([1u8]);
            h.update(d.get().to_le_bytes());
        }
    }
    Digest32(h.finalize().into())
}

/// Domain-separated signing input for a signed body: `"vn-bus/<domain>/v1\0" ‖ canonical encoding`.
pub(crate) fn signing_input<T: Encode>(
    domain: &str,
    body: &T,
    max: usize,
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new(max);
    w.write_raw(b"vn-bus/")?;
    w.write_raw(domain.as_bytes())?;
    w.write_raw(b"/v1\0")?;
    body.encode(&mut w)?;
    Ok(w.into_vec())
}
