// SPDX-License-Identifier: MIT OR Apache-2.0
//! Value types shared by several catalogue messages.

use core::fmt;

use vn_types::{
    AuthorityEpoch, BoundedString, CellLeaseToken, Decode, DecodeError, Encode, EncodeError,
    EntityId, NodeId, PlayerId, Reader, ResourceId, SessionId, SpaceRef, Tick, UnixMillis, Vec3,
    WorldId, Writer,
};

// One definition (wave-2 reconciliation): the signature, digest and decision-id types, the A3 decision link and
// the checkpoint inbound link are `vn-repl`'s; the bus re-exports them under its historical names.
/// An Ed25519 signature (64 bytes); `vn_repl::Signature64` under its bus name.
pub use vn_repl::authority::Signature64 as Signature;
pub use vn_repl::authority::{
    AuthorityLink, DecisionId, Digest32, OFFER_DIGEST_DOMAIN, OfferHeader, SignedOffer,
};
pub use vn_repl::checkpoint::InboundLink;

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

/// Longest receipt event type: the event's schema id `<ns>:<name>/<interface>.<record>` (receipt v2, ADR-0006
/// revision 4.3, `[INVENTED]`).
pub const RECEIPT_EVENT_TYPE_MAX: usize = 160;
/// Longest receipt audience (`plugin:<p>/<svc>`, `service:<resource>/<service>` or `https://<host>`).
pub const RECEIPT_AUDIENCE_MAX: usize = 128;
/// Longest attested event record a receipt digests and a spending call carries (ADR-0006 revision 4.3: `@vn attest`
/// events are ≤512 B, `[INVENTED]`; was 768).
pub const RECEIPT_RECORD_MAX: usize = 512;
/// The domain separator of the receipt signing input (receipt v2; no version-1 reader remains: the B1 clean break of
/// contracts revision 4.4).
pub const RECEIPT_DOMAIN: &[u8] = b"vn-bus/receipt/v2\0";

wire_struct! {
    /// A gateway receipt, version 2 (P6, ADR-0002 §D3, ADR-0006 revision 4.3): signed by the session's bound gateway
    /// with its own Ed25519 receipt key over every field but `sig` ([`Receipt::signing_input`]). Version 2 adds the
    /// **declaring resource**: the resource under which the gateway's event registry found the event (its routing
    /// key, never parsed from the id), which every verifier checks against the package of `event_type` (W6secu-3).
    /// Verification (key set, resource, audience, event, expiry, single use, bound arguments) is the callee's job;
    /// the bus only checks that a receipt relayed by a gateway names that gateway and a session bound to it.
    pub struct Receipt {
        /// World.
        pub world: WorldId,
        /// Signing gateway node.
        pub gateway: NodeId,
        /// Session.
        pub session: SessionId,
        /// Player.
        pub player: PlayerId,
        /// The declaring resource: the gateway registry's key for the event (receipt v2).
        pub resource: ResourceId,
        /// Event type: the event's schema id `<ns>:<name>/<interface>.<record>` (≤160 B).
        pub event_type: BoundedString<RECEIPT_EVENT_TYPE_MAX>,
        /// Audience (`plugin:<p>/<svc>`, `service:<resource>/<service>` or `https://<host>`).
        pub audience: BoundedString<RECEIPT_AUDIENCE_MAX>,
        /// SHA-256 of the attested payload.
        pub payload_digest: Digest32,
        /// The signing gateway's counter (one per gateway, never repeated).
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
    /// The bytes the gateway signs: [`RECEIPT_DOMAIN`] ‖ every field except `sig`, in wire order.
    pub fn signing_input(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new(640);
        w.write_raw(RECEIPT_DOMAIN)?;
        self.world.encode(&mut w)?;
        self.gateway.encode(&mut w)?;
        self.session.encode(&mut w)?;
        self.player.encode(&mut w)?;
        self.resource.encode(&mut w)?;
        self.event_type.encode(&mut w)?;
        self.audience.encode(&mut w)?;
        self.payload_digest.encode(&mut w)?;
        self.attest_seq.encode(&mut w)?;
        self.tick.encode(&mut w)?;
        self.exp.encode(&mut w)?;
        Ok(w.into_vec())
    }
}

/// The Offer digest the source signs (contracts A3 pair continuity; ADR-0003 rev 4.2): SHA-256 over
/// `"vn-bus/offer-digest/v2\0"` ‖ entity u64 ‖ *k* u32 ‖ source (cell u32, lease_epoch u32) ‖ target (cell u32,
/// lease_epoch u32) ‖ decision (tag u8 [, u64]) ‖ attempt u32, little-endian. The one implementation is
/// [`OfferHeader::digest`].
pub fn offer_digest(
    entity: EntityId,
    epoch: AuthorityEpoch,
    source: CellLeaseToken,
    target: CellLeaseToken,
    decision: Option<DecisionId>,
    attempt: u32,
) -> Digest32 {
    OfferHeader {
        entity,
        epoch,
        source,
        target,
        decision,
        attempt,
    }
    .digest()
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
