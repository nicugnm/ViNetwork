// SPDX-License-Identifier: MIT OR Apache-2.0
//! A3 authority rules for receivers: pair continuity, the third-party +1 rule, the gap rule, Resolve and
//! `AuthorityRecord` (contracts §3.4 A3/A4, rev 3 r4.1; ADR-0002 §D9 receiver table; ADR-0003 §D7).
//!
//! Every receiver of authority-bearing messages (gateways, neighbour Cells, the target of an Offer) keeps an
//! [`AuthorityView`]: its last **verified** `(epoch, holder)` per entity. The view never applies "highest epoch wins":
//!
//! - `AuthorityChanged{entity, epoch, holder, previous, link}` (and RESYNC keyframe entries) is accepted without a fetch
//!   only if `epoch = last + 1`, `previous = last holder`, the claimed position is inside the sender's dilated lease
//!   bounds and reachable from the last verified position (`≤ v_max × elapsed × 1.1 + H`), **and** `link` verifies:
//!   the previous holder's **committed link** (its Commit over the Offer header, ADR-0003 rev 4.2 H6-2) whose header
//!   continues the verified record and names the sender's lease or an earlier one of its continuity, from a source
//!   lease that is not dead (H6-11); a header with a cm decision id is bound to that transfer and skips
//!   reachability (H6-3). A bare signed Offer or a bare decision id is no link.
//! - Anything else is a **gap**: the entity becomes unknown, the last verified record is kept, and an
//!   [`AuthorityFetch`] goes to the cell manager, which answers with a signed [`AuthorityRecord`]. Fetches are
//!   coalesced per entity and rate-limited per receiver. **Gaps never raise a security event.**
//! - [`Resolve`] (cm-signed, carried in the winner's next `AuthorityChanged`) needs: entity match, winner = sender
//!   (or an earlier lease of its continuity), winner lease_epoch current, `epoch > last`, an unseen decision id.
//! - Security events ([`ReplEventKind`]) only for pair-rule violations, invalid links, records that refute a claim,
//!   failed Resolves, stale leases and unseen-id spawns (threat model §9 `repl` family).
//!
//! Cryptography is behind traits ([`OfferSigner`], [`AuthorityContext::verify_offer`], [`AuthorityContext::verify_cm`])
//! so the bus layer binds keys to certificates; the `ed25519` feature provides Ed25519 implementations.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use sha2::{Digest, Sha256};
use vn_types::{
    AuthorityEpoch, BoundedBytes, BoundedVec, CellId, CellLeaseToken, Decode, DecodeError, Encode,
    EncodeError, EntityId, EpochRelation, LeaseEpoch, NodeId, Reader, TICK_HZ, Tick, TickSpan,
    Vec3, Writer,
};

use crate::record::EntityRecord;

/// A decision id from the cell manager's signed decision stream (PlaceDecision ids, teleport epochs, Resolves).
///
/// The one definition used by `vn-bus`, the cell manager and every receiver (wave-2 reconciliation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecisionId(pub u64);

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

/// A receiver-chosen fetch request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FetchId(pub u64);

/// A SHA-256 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest32(pub [u8; 32]);

impl Digest32 {
    /// All zero (a placeholder; never a valid digest of anything).
    pub const ZERO: Digest32 = Digest32([0; 32]);
}

/// A 64-byte signature (Ed25519 in production): Offer signatures by the source's child-certificate key (A3),
/// cell-manager signatures on Resolve, AuthorityRecord and the decision stream, gateway receipt signatures (P6).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature64(pub [u8; 64]);

impl Signature64 {
    /// All zero (a placeholder; never a valid signature).
    pub const ZERO: Signature64 = Signature64([0; 64]);
}

impl core::fmt::Debug for Signature64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let head = self.0.get(..4).unwrap_or(&[]);
        write!(f, "Signature64({head:02x?}…)")
    }
}

macro_rules! codec_newtype {
    ($t:ident, $inner:ty, $w:ident, $r:ident) => {
        impl Encode for $t {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.$w(self.0)
            }
        }
        impl<'de> Decode<'de> for $t {
            fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
                Ok(Self(r.$r()?))
            }
        }
    };
}
codec_newtype!(DecisionId, u64, write_u64, read_u64);
codec_newtype!(FetchId, u64, write_u64, read_u64);

impl Encode for Digest32 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.0.encode(w)
    }
}
impl<'de> Decode<'de> for Digest32 {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(<[u8; 32]>::decode(r)?))
    }
}
impl Encode for Signature64 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.0.encode(w)
    }
}
impl<'de> Decode<'de> for Signature64 {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self(<[u8; 64]>::decode(r)?))
    }
}

/// Domain-separated SHA-256 over a codec encoding.
fn digest_of(domain: &[u8], body: &impl Encode) -> Digest32 {
    let mut w = Writer::new(512);
    // Encoding our own fixed-size values cannot exceed 512 bytes; on the impossible error the digest covers the
    // prefix only and every verifier fails closed because the signer used the full encoding.
    let _ = body.encode(&mut w);
    let mut h = Sha256::new();
    h.update(domain);
    h.update(w.as_slice());
    Digest32(h.finalize().into())
}

/// Domain tag of the Offer digest (shared with `vn-bus`). Version 2 (ADR-0003 rev 4.2, H6-1/H6-6): the header names
/// the target's lease and carries the attempt id.
pub const OFFER_DIGEST_DOMAIN: &[u8] = b"vn-bus/offer-digest/v2\0";
/// Domain tag of the source's Commit over an Offer header (ADR-0003 rev 4.2, H6-2).
pub const OFFER_COMMIT_DOMAIN: &[u8] = b"vn-bus/offer-commit/v1\0";

/// Signs Offer digests with the local node's certificate key (A3 pair continuity).
pub trait OfferSigner {
    /// The signing node.
    fn node(&self) -> NodeId;
    /// Signs `digest`.
    fn sign(&self, digest: &Digest32) -> Signature64;
}

// ---------------------------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------------------------

/// The signed part of an Offer (A3: entity, *k*, source cell and lease_epoch, target cell and lease_epoch, decision
/// id, attempt; ADR-0003 rev 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OfferHeader {
    /// The entity.
    pub entity: EntityId,
    /// The entity's authority epoch *k* at the source.
    pub epoch: AuthorityEpoch,
    /// The source Cell and its lease epoch.
    pub source: CellLeaseToken,
    /// The target Cell and the lease epoch the source saw it under (H6-6: a link serves only that lease or a later
    /// one of the same continuity).
    pub target: CellLeaseToken,
    /// The cm decision behind the transfer, if any (Space changes, teleports); `None` for internal handoffs.
    pub decision: Option<DecisionId>,
    /// The attempt id (H6-1): a counter per source (cell, lease_epoch), from 1, +1 for every Offer the Cell signs.
    /// Every answer names it, so an answer to an earlier attempt never acts on a later one.
    pub attempt: u32,
}

impl Encode for OfferHeader {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.source.encode(w)?;
        self.target.encode(w)?;
        self.decision.encode(w)?;
        w.write_u32(self.attempt)
    }
}
impl<'de> Decode<'de> for OfferHeader {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            source: CellLeaseToken::decode(r)?,
            target: CellLeaseToken::decode(r)?,
            decision: Option::<DecisionId>::decode(r)?,
            attempt: r.read_u32()?,
        })
    }
}

impl OfferHeader {
    /// The Offer digest the source signs: SHA-256 over `"vn-bus/offer-digest/v2\0"` ‖ entity u64 ‖ *k* u32 ‖ source
    /// (cell u32, lease_epoch u32) ‖ target (cell u32, lease_epoch u32) ‖ decision (tag u8 [, u64]) ‖ attempt u32, all
    /// little-endian (33 or 41 header bytes). Byte-identical to `vn_bus::msg::common::offer_digest`.
    pub fn digest(&self) -> Digest32 {
        digest_of(OFFER_DIGEST_DOMAIN, self)
    }
    /// The digest of the source's **Commit** (H6-2): SHA-256 over `"vn-bus/offer-commit/v1\0"` ‖ the same header
    /// encoding. The source signs it once, when it receives Accept or Have for this attempt.
    pub fn commit_digest(&self) -> Digest32 {
        digest_of(OFFER_COMMIT_DOMAIN, self)
    }
    /// Signs the Commit of this header with the source's certificate key.
    pub fn commit(self, signer: &(impl OfferSigner + ?Sized)) -> CommittedLink {
        CommittedLink {
            header: self,
            signer: signer.node(),
            commit: signer.sign(&self.commit_digest()),
        }
    }
    /// Signs the header.
    pub fn sign(self, signer: &(impl OfferSigner + ?Sized)) -> SignedOffer {
        let signature = signer.sign(&self.digest());
        SignedOffer {
            header: self,
            signer: signer.node(),
            signature,
        }
    }
}

/// An Offer header with the source's signature: the **link** a target keeps as the entity's inbound evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignedOffer {
    /// The signed fields.
    pub header: OfferHeader,
    /// The node whose certificate key signed (must hold `header.source` in the lease table).
    pub signer: NodeId,
    /// The signature over [`OfferHeader::digest`].
    pub signature: Signature64,
}

impl Encode for SignedOffer {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.header.encode(w)?;
        self.signer.encode(w)?;
        self.signature.encode(w)
    }
}
impl<'de> Decode<'de> for SignedOffer {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: OfferHeader::decode(r)?,
            signer: NodeId::decode(r)?,
            signature: Signature64::decode(r)?,
        })
    }
}

/// A **committed link** (ADR-0003 rev 4.2, H6-2): an Offer header with the source's Commit signature over
/// [`OfferHeader::commit_digest`]. The source signs it only after the target accepted that attempt, so a target that
/// refused (or never answered) can never present one: this, not the bare signed Offer, is the "+1" link third
/// parties, the store and the cell manager accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommittedLink {
    /// The Offer header the Commit covers.
    pub header: OfferHeader,
    /// The node whose certificate key signed (must have held `header.source`).
    pub signer: NodeId,
    /// The Commit signature.
    pub commit: Signature64,
}

impl Encode for CommittedLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.header.encode(w)?;
        self.signer.encode(w)?;
        self.commit.encode(w)
    }
}
impl<'de> Decode<'de> for CommittedLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: OfferHeader::decode(r)?,
            signer: NodeId::decode(r)?,
            commit: Signature64::decode(r)?,
        })
    }
}

/// Most derived-velocity samples an Offer carries (the estimator keeps ≤4; `[INVENTED]` cap 8).
pub const OFFER_V_WINDOW_MAX: usize = 8;
/// Entities that move with the transferred one (its attachment group): ≤64 `[INVENTED]`.
pub const OFFER_UNIT_MAX: usize = 64;
/// Opaque entity timers in an Offer: ≤16 KiB `[INVENTED]` (`TODO(M2)`: P5 timers).
pub const OFFER_TIMERS_MAX: usize = 16 * 1024;
/// Opaque engagement links in an Offer: ≤8 KiB `[INVENTED]` (`TODO(M2)`: L11 links).
pub const OFFER_LINKS_MAX: usize = 8 * 1024;
/// Opaque attachment layers in an Offer: ≤1 KiB `[INVENTED]` (`TODO(M4)`: V2 attachment vectors).
pub const OFFER_ATTACH_MAX: usize = 1024;

/// One derived-velocity sample `(position, server receive tick)` carried in an Offer (V8 estimator continuity).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VSample {
    /// The accepted position.
    pub pos: Vec3,
    /// The server receive tick of that update.
    pub tick: Tick,
}

impl Encode for VSample {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.pos.encode(w)?;
        self.tick.encode(w)
    }
}
impl<'de> Decode<'de> for VSample {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let pos = Vec3::decode(r)?;
        if !pos.is_finite() {
            return Err(DecodeError::InvalidValue {
                what: "VSample.pos",
            });
        }
        Ok(Self {
            pos,
            tick: Tick::decode(r)?,
        })
    }
}

/// `Offer{e, k, unit, state@n, owner, ownership_epoch, owner_seq, components, timers, links, attach, decision_id,
/// sig_A}` (ADR-0003 §D7): the signed header plus the entity's state, sent by the source Cell to the target on their
/// ordered link. This is the **one** Offer definition: `vn-bus` carries it as catalogue type `0x1001`, the cell
/// worker builds and consumes it, checkpoints keep its [`SignedOffer`] as the inbound link.
///
/// Owner, ownership epoch, owner_seq and components are in [`Offer::record`].
#[derive(Debug, Clone, PartialEq)]
pub struct Offer {
    /// The signed Offer (the target's inbound link; its digest is the A3 pair-continuity evidence).
    pub offer: SignedOffer,
    /// The entity state at the Offer (`state@n`).
    pub record: EntityRecord,
    /// The source's server-derived velocity (V8), so validation continues without a cold start.
    pub v_d: Vec3,
    /// The server receive tick of the source's last accepted owner update (the movement clock continues from it).
    pub state_tick: Tick,
    /// The source's derived-velocity sample window, oldest first.
    pub v_window: BoundedVec<VSample, OFFER_V_WINDOW_MAX>,
    /// The source's lineage (≤16 signed Offers of pair evidence that travel with the entity).
    pub lineage: crate::checkpoint::Lineage,
    /// Entities that move with it (`TODO(M4)`: attachment groups; empty in M1).
    pub unit: BoundedVec<EntityId, OFFER_UNIT_MAX>,
    /// Entity timers (opaque, `TODO(M2)`; empty in M1).
    pub timers: BoundedBytes<OFFER_TIMERS_MAX>,
    /// Engagement links (opaque, `TODO(M2)`; empty in M1).
    pub links: BoundedBytes<OFFER_LINKS_MAX>,
    /// Attachment layers per other group (opaque, `TODO(M4)`; empty in M1).
    pub attach: BoundedBytes<OFFER_ATTACH_MAX>,
}

impl Offer {
    /// An Offer with empty M2/M4 sections; `window` keeps its newest [`OFFER_V_WINDOW_MAX`] samples.
    pub fn new(
        offer: SignedOffer,
        record: EntityRecord,
        v_d: Vec3,
        state_tick: Tick,
        window: &[(Vec3, Tick)],
        lineage: crate::checkpoint::Lineage,
    ) -> Self {
        let skip = window.len().saturating_sub(OFFER_V_WINDOW_MAX);
        let samples: Vec<VSample> = window
            .iter()
            .skip(skip)
            .map(|(pos, tick)| VSample {
                pos: *pos,
                tick: *tick,
            })
            .collect();
        Self {
            offer,
            record,
            v_d,
            state_tick,
            v_window: BoundedVec::new(samples).unwrap_or_default(),
            lineage,
            unit: BoundedVec::empty(),
            timers: BoundedBytes::empty(),
            links: BoundedBytes::empty(),
            attach: BoundedBytes::empty(),
        }
    }
    /// The derived-velocity window as `(position, tick)` points.
    pub fn window_points(&self) -> Vec<(Vec3, Tick)> {
        self.v_window.iter().map(|s| (s.pos, s.tick)).collect()
    }
    /// The digest the source signed (A3).
    pub fn digest(&self) -> Digest32 {
        self.offer.header.digest()
    }
}

impl Encode for Offer {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.offer.encode(w)?;
        self.record.encode(w)?;
        self.v_d.encode(w)?;
        self.state_tick.encode(w)?;
        self.v_window.encode(w)?;
        self.lineage.encode(w)?;
        self.unit.encode(w)?;
        self.timers.encode(w)?;
        self.links.encode(w)?;
        self.attach.encode(w)
    }
}
impl<'de> Decode<'de> for Offer {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let offer = SignedOffer::decode(r)?;
        let record = EntityRecord::decode(r)?;
        if record.id != offer.header.entity || record.authority_epoch != offer.header.epoch {
            return Err(DecodeError::InvalidValue {
                what: "Offer.record",
            });
        }
        let v_d = Vec3::decode(r)?;
        if !v_d.is_finite() {
            return Err(DecodeError::InvalidValue { what: "Offer.v_d" });
        }
        Ok(Self {
            offer,
            record,
            v_d,
            state_tick: Tick::decode(r)?,
            v_window: BoundedVec::decode(r)?,
            lineage: crate::checkpoint::Lineage::decode(r)?,
            unit: BoundedVec::decode(r)?,
            timers: BoundedBytes::decode(r)?,
            links: BoundedBytes::decode(r)?,
            attach: BoundedBytes::decode(r)?,
        })
    }
}

/// The signed fields of a Resolve (A4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolveBody {
    /// The entity.
    pub entity: EntityId,
    /// The new epoch (`max verified + 2`).
    pub epoch: AuthorityEpoch,
    /// The winner Cell and its lease epoch.
    pub winner: CellLeaseToken,
    /// The decision id (unique in the cm's decision stream).
    pub decision: DecisionId,
}

impl Encode for ResolveBody {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.winner.encode(w)?;
        self.decision.encode(w)
    }
}
impl<'de> Decode<'de> for ResolveBody {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            winner: CellLeaseToken::decode(r)?,
            decision: DecisionId::decode(r)?,
        })
    }
}

impl ResolveBody {
    /// The digest the cell manager signs.
    pub fn digest(&self) -> Digest32 {
        digest_of(b"vinetwork/a4/resolve/v1\0", self)
    }
}

/// A cm-signed Resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Resolve {
    /// The signed body.
    pub body: ResolveBody,
    /// The cm signature.
    pub signature: Signature64,
}

impl Encode for Resolve {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.body.encode(w)?;
        self.signature.encode(w)
    }
}
impl<'de> Decode<'de> for Resolve {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            body: ResolveBody::decode(r)?,
            signature: Signature64::decode(r)?,
        })
    }
}

/// The evidence an `AuthorityChanged` carries (A3; ADR-0003 rev 4.2 §2.1, H6-2/H6-3).
///
/// Only two kinds exist: the previous holder's **committed link** (its Commit over the Offer header, signed once the
/// target accepted that attempt; a transfer under a cm decision is a committed link whose header carries the decision
/// id) and a cm **Resolve**. The bare signed Offer (H6-2: a target that refused could present it) and the bare
/// decision id (H6-3: not bound to the transfer) are gone; their wire tags 0 and 1 do not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityLink {
    /// The previous holder's committed link naming the sender (or an earlier lease of the sender's continuity).
    Committed(CommittedLink),
    /// A cm Resolve (A4).
    Resolve(Resolve),
}

impl Encode for AuthorityLink {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            AuthorityLink::Resolve(r) => {
                w.write_u8(2)?;
                r.encode(w)
            }
            AuthorityLink::Committed(l) => {
                w.write_u8(3)?;
                l.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for AuthorityLink {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            2 => Ok(AuthorityLink::Resolve(Resolve::decode(r)?)),
            3 => Ok(AuthorityLink::Committed(CommittedLink::decode(r)?)),
            // 0 (bare signed Offer) and 1 (bare decision id) were removed by ADR-0003 rev 4.2 (H6-2, H6-3).
            _ => Err(DecodeError::InvalidValue {
                what: "AuthorityLink",
            }),
        }
    }
}

/// `AuthorityChanged{entity, epoch, holder, previous, link}` (A3), plus the claimed position and its tick for the
/// bounds and reachability checks (the delta it rides in carries them).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AuthorityChanged {
    /// The entity.
    pub entity: EntityId,
    /// The new epoch.
    pub epoch: AuthorityEpoch,
    /// The new holder (must equal the sender).
    pub holder: CellLeaseToken,
    /// The previous holder Cell.
    pub previous: Option<CellId>,
    /// The position at the transfer.
    pub position: Vec3,
    /// The sender's tick of that position.
    pub tick: Tick,
    /// The evidence.
    pub link: AuthorityLink,
}

impl Encode for AuthorityChanged {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.holder.encode(w)?;
        self.previous.encode(w)?;
        self.position.encode(w)?;
        self.tick.encode(w)?;
        self.link.encode(w)
    }
}
impl<'de> Decode<'de> for AuthorityChanged {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            holder: CellLeaseToken::decode(r)?,
            previous: Option::<CellId>::decode(r)?,
            position: Vec3::decode(r)?,
            tick: Tick::decode(r)?,
            link: AuthorityLink::decode(r)?,
        })
    }
}

/// The claim that caused a receiver's gap (ADR-0003 rev 4.2 §3.5, H6-5): the announcing holder's token, the epoch it
/// claimed and the link it presented. The cell manager uses a verified committed link in it to refute a stale
/// `Holder` answer of that link's source, and a verified Resolve to refute a holder below it; an unverified claim is
/// ignored (it is never evidence for the claimant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityClaim {
    /// The claimant (the announcing sender's token).
    pub holder: CellLeaseToken,
    /// The epoch it claimed.
    pub epoch: AuthorityEpoch,
    /// The link it presented.
    pub link: AuthorityLink,
}

impl Encode for AuthorityClaim {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.holder.encode(w)?;
        self.epoch.encode(w)?;
        self.link.encode(w)
    }
}
impl<'de> Decode<'de> for AuthorityClaim {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            holder: CellLeaseToken::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            link: AuthorityLink::decode(r)?,
        })
    }
}

/// `AuthorityFetch{entity, anchor, claim}` from a receiver to the cell manager (A3 gap rule; the claim since ADR-0003
/// rev 4.2 §3.5, schema 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityFetch {
    /// The entity.
    pub entity: EntityId,
    /// The receiver's last verified `(epoch, holder)`, where the cm starts the chain walk.
    pub anchor: Option<(AuthorityEpoch, CellId)>,
    /// Request id echoed by the record.
    pub request: FetchId,
    /// The claim that caused the gap, when it carried a link (H6-5).
    pub claim: Option<AuthorityClaim>,
}

impl Encode for AuthorityFetch {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        match &self.anchor {
            None => w.write_u8(0)?,
            Some((e, c)) => {
                w.write_u8(1)?;
                e.encode(w)?;
                c.encode(w)?;
            }
        }
        self.request.encode(w)?;
        self.claim.encode(w)
    }
}
impl<'de> Decode<'de> for AuthorityFetch {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let entity = EntityId::decode(r)?;
        let anchor = match r.read_u8()? {
            0 => None,
            1 => Some((AuthorityEpoch::decode(r)?, CellId::decode(r)?)),
            t => return Err(DecodeError::InvalidOptionTag(t)),
        };
        Ok(Self {
            entity,
            anchor,
            request: FetchId::decode(r)?,
            claim: Option::<AuthorityClaim>::decode(r)?,
        })
    }
}

/// The signed fields of `AuthorityRecord{entity, epoch, holder, holder lease_epoch, decision id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityRecordBody {
    /// The entity.
    pub entity: EntityId,
    /// The verified epoch.
    pub epoch: AuthorityEpoch,
    /// The verified holder and its lease epoch.
    pub holder: CellLeaseToken,
    /// The decision id.
    pub decision: DecisionId,
    /// The fetch this answers.
    pub request: FetchId,
}

impl Encode for AuthorityRecordBody {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.holder.encode(w)?;
        self.decision.encode(w)?;
        self.request.encode(w)
    }
}
impl<'de> Decode<'de> for AuthorityRecordBody {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            holder: CellLeaseToken::decode(r)?,
            decision: DecisionId::decode(r)?,
            request: FetchId::decode(r)?,
        })
    }
}

impl AuthorityRecordBody {
    /// The digest the cell manager signs.
    pub fn digest(&self) -> Digest32 {
        digest_of(b"vinetwork/a3/authority-record/v1\0", self)
    }
}

/// A cm-signed authority record (answer to an [`AuthorityFetch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityRecord {
    /// The signed body.
    pub body: AuthorityRecordBody,
    /// The cm signature.
    pub signature: Signature64,
}

impl Encode for AuthorityRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.body.encode(w)?;
        self.signature.encode(w)
    }
}
impl<'de> Decode<'de> for AuthorityRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            body: AuthorityRecordBody::decode(r)?,
            signature: Signature64::decode(r)?,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Security events
// ---------------------------------------------------------------------------------------------------------------

/// The `repl` security event types (threat model §9). Gaps and fetches never produce one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplEventKind {
    /// A pair-rule violation or an invalid link (bad signature, wrong target, inconsistent header), or a claim an
    /// `AuthorityRecord` refutes.
    PairViolation,
    /// A position outside the writer's dilated bounds where no gap path exists (checkpoint validation, C6).
    BoundsFail,
    /// A Resolve (or record) that fails its checks.
    ResolveFail,
    /// A Spawn of an unseen entity whose id is not from the sender's block window.
    UnseenIdReject,
    /// An authority-bearing message under a superseded lease epoch.
    StaleLease,
}

impl ReplEventKind {
    /// The catalogue type string.
    pub const fn as_type(self) -> &'static str {
        match self {
            ReplEventKind::PairViolation => "repl.pair_violation",
            ReplEventKind::BoundsFail => "repl.bounds_fail",
            ReplEventKind::ResolveFail => "repl.resolve_fail",
            ReplEventKind::UnseenIdReject => "repl.unseen_id_reject",
            ReplEventKind::StaleLease => "repl.stale_lease",
        }
    }
    /// The kind with catalogue type string `ty`, if any.
    pub fn from_type(ty: &str) -> Option<Self> {
        [
            ReplEventKind::PairViolation,
            ReplEventKind::BoundsFail,
            ReplEventKind::ResolveFail,
            ReplEventKind::UnseenIdReject,
            ReplEventKind::StaleLease,
        ]
        .into_iter()
        .find(|k| k.as_type() == ty)
    }
}

/// One `repl` security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplEvent {
    /// The type.
    pub kind: ReplEventKind,
    /// The entity concerned.
    pub entity: EntityId,
    /// The sender, if known.
    pub sender: Option<CellLeaseToken>,
    /// The rule clause (`A3.pair`, `A3.link`, …).
    pub rule: &'static str,
}

// ---------------------------------------------------------------------------------------------------------------
// Receiver view
// ---------------------------------------------------------------------------------------------------------------

/// What a receiver consults to check authority messages (partition map, lease table, signed membership, cm keys,
/// id-block grants). Implemented by the bus/gateway/cell-worker layers; test doubles in tests.
pub trait AuthorityContext {
    /// The current lease epoch of `cell` in the receiver's map, if leased.
    fn current_lease(&self, cell: CellId) -> Option<LeaseEpoch>;
    /// The node holding `cell`'s current lease.
    fn lease_holder(&self, cell: CellId) -> Option<NodeId>;
    /// True if `pos` lies in `cell`'s leased bounds dilated by `margin` metres.
    fn in_bounds(&self, cell: CellId, pos: Vec3, margin: f32) -> bool;
    /// Verifies the Offer signature against the certificate key of `offer.signer`, which must be the node that held
    /// `offer.header.source` at that lease epoch.
    fn verify_offer(&self, offer: &SignedOffer) -> bool;
    /// Superseded by [`Self::decision_binds`] (ADR-0003 rev 4.2 §3.3, H6-3: a decision bound to (entity, holder) only
    /// can be replayed for another transfer). Never consulted by [`AuthorityView`]; kept with a failing default so
    /// existing implementations (fuzz harnesses) still compile until they move to `decision_binds`.
    fn verify_decision(&self, decision: DecisionId, entity: EntityId, holder: CellId) -> bool {
        let _ = (decision, entity, holder);
        false
    }
    /// H6-3: true only if the cell manager's decision record `decision` (signed decision stream) binds exactly
    /// `header.entity`, `header.epoch`, `header.source` (cell and lease) and `header.target.cell`. A transfer under a
    /// decision is a committed link whose header carries the id; a decision id alone is never a link. Fails closed by
    /// default (M1 has no decision stream).
    fn decision_binds(&self, decision: DecisionId, header: &OfferHeader) -> bool {
        let _ = (decision, header);
        false
    }
    /// Verifies a cell-manager signature.
    fn verify_cm(&self, digest: &Digest32, signature: &Signature64) -> bool;
    /// Verifies a Commit (H6-2): `link.signer` held `link.header.source` at that lease epoch and the Commit signature
    /// over [`OfferHeader::commit_digest`] verifies with its certificate key. Fails closed by default.
    fn verify_commit(&self, link: &CommittedLink) -> bool {
        let _ = link;
        false
    }
    /// Unseen Spawn rule: `entity` is from a block granted to `node` that admits it at `now` (window + 2 s).
    fn id_block_admits(&self, entity: EntityId, node: NodeId, now: Tick) -> bool;
    /// The `continuity_epoch` of `cell` in the receiver's map (ADR-0003 §D3 rev 4.2, H6-11): the lease epoch since
    /// which the Cell's state is continuous. A planned migration and an intact resume keep it; a grant after a fence
    /// raises it, and a receiver raises it itself on `CellFenced` (to the fenced lease + 1). `None`: the receiver knows
    /// no continuity for the Cell, so only exact tokens serve and only the current lease counts as alive
    /// ([`serves`], [`link_alive`]).
    fn continuity_epoch(&self, cell: CellId) -> Option<LeaseEpoch> {
        let _ = cell;
        None
    }
}

/// True if a link or an addressed frame naming `named` serves the holder `holder` (ADR-0003 §D3 rev 4.2, H6-6): the
/// same token, or an earlier lease of the same Cell **of the same continuity** (`continuity ≤ named < holder`: a
/// planned migration or an intact resume in between). A lease from before a fence never serves its successor.
pub fn same_continuity(
    continuity: Option<LeaseEpoch>,
    named: CellLeaseToken,
    holder: CellLeaseToken,
) -> bool {
    named == holder
        || (named.cell == holder.cell
            && named.lease_epoch < holder.lease_epoch
            && continuity.is_some_and(|c| c <= named.lease_epoch))
}

/// [`same_continuity`] with the continuity from `ctx`.
pub fn serves(
    ctx: &(impl AuthorityContext + ?Sized),
    named: CellLeaseToken,
    holder: CellLeaseToken,
) -> bool {
    same_continuity(ctx.continuity_epoch(holder.cell), named, holder)
}

/// True if a signature made under `signer` is **dead** (ADR-0003 §D7 rev 4.2, H6-11): its lease epoch is below the
/// Cell's `continuity_epoch` (the lease was fenced, so only the sweep carries what it signed forward). With no
/// continuity known, a lease below the Cell's current one counts as dead too (fail closed: a gap, never an accepted
/// link).
pub fn is_dead(ctx: &(impl AuthorityContext + ?Sized), signer: CellLeaseToken) -> bool {
    match ctx.continuity_epoch(signer.cell) {
        Some(c) => signer.lease_epoch < c,
        None => ctx
            .current_lease(signer.cell)
            .is_some_and(|cur| signer.lease_epoch < cur),
    }
}

/// The negation of [`is_dead`].
pub fn link_alive(ctx: &(impl AuthorityContext + ?Sized), signer: CellLeaseToken) -> bool {
    !is_dead(ctx, signer)
}

/// Receiver parameters (`[INVENTED]` defaults from contracts A3, ADR-0003 §D6, ADR-0002 §D9).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewConfig {
    /// Largest speed any entity class may have, for reachability (m/s). 250 m/s: ADR-0003's aircraft class.
    pub v_max: f32,
    /// Reachability factor (1.1).
    pub reach_factor: f32,
    /// Minimum hysteresis H (32 m).
    pub h_min: f32,
    /// Hysteresis per unit of speed (0.5 s).
    pub h_lead_s: f32,
    /// No update for longer than this makes a +1 a gap (2 s).
    pub stale_after: TickSpan,
    /// Retry an unanswered fetch after this long (1 s).
    pub fetch_retry: TickSpan,
    /// Fetches per second per receiver.
    pub fetch_budget_per_s: u32,
    /// Most entities tracked (memory bound; new entities beyond it are ignored).
    pub max_entities: usize,
    /// Resolve decision ids remembered for replay protection.
    pub max_decisions: usize,
}

impl Default for ViewConfig {
    fn default() -> Self {
        Self {
            v_max: 250.0,
            reach_factor: 1.1,
            h_min: 32.0,
            h_lead_s: 0.5,
            stale_after: TickSpan::from_secs(2),
            fetch_retry: TickSpan::from_secs(1),
            fetch_budget_per_s: 200,
            max_entities: 1 << 17,
            max_decisions: 4096,
        }
    }
}

impl ViewConfig {
    /// Hysteresis H for speed `v` (m/s).
    pub fn hysteresis(&self, v: f32) -> f32 {
        let v = if v.is_finite() && v > 0.0 {
            v.min(self.v_max)
        } else {
            0.0
        };
        self.h_min.max(self.h_lead_s * v)
    }
}

/// The receiver's last verified authority record of one entity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VerifiedRecord {
    /// Epoch.
    pub epoch: AuthorityEpoch,
    /// Holder Cell and lease epoch.
    pub holder: CellLeaseToken,
    /// Last verified position, if any.
    pub position: Option<Vec3>,
    /// Sender tick of that position.
    pub position_tick: Tick,
    /// Last known speed (m/s) from the holder's stream.
    pub speed: f32,
    /// Receiver tick of the last update from the holder.
    pub updated: Tick,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct PendingFetch {
    request: FetchId,
    sent: Tick,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Claim {
    epoch: AuthorityEpoch,
    /// The claimant's token (the sender of the message that caused the gap).
    holder: CellLeaseToken,
    /// The link it presented, sent with the fetch (H6-5).
    link: Option<AuthorityLink>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Entry {
    last: Option<VerifiedRecord>,
    unknown: bool,
    fetch: Option<PendingFetch>,
    claim: Option<Claim>,
    /// Records older than the claim that caused the gap, answered since it (refetched, no event).
    stale_records: u8,
}

/// Records older than the pending claim that are treated as stale (refetched without an event) before such a record
/// counts as refuting the claim `[INVENTED]`. A record can race an honest handoff (the cm walked the chain before the
/// source saw the Accept), so the first stale answer is retried; a Byzantine claimant is still refuted after that.
const STALE_RECORD_RETRIES: u8 = 1;

/// The outcome of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The message changed the verified view.
    Accepted,
    /// The message restated the verified view (or was older); nothing changed.
    Unchanged,
    /// The message was not for us or over a bound; nothing changed.
    Ignored,
    /// A gap: the entity is unknown until the cell manager answers.
    Gap,
    /// The sender's lease is newer than our map; retry after the map delta (≤1 s).
    WaitForMap,
}

/// The verdict on one message: an outcome, an optional security event and an optional fetch to send.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Verdict {
    /// What happened.
    pub outcome: Outcome,
    /// A security event to log, if any.
    pub event: Option<ReplEvent>,
    /// A fetch to send to the cell manager, if one is due (coalesced and rate-limited).
    pub fetch: Option<AuthorityFetch>,
}

impl Verdict {
    const fn of(outcome: Outcome) -> Self {
        Self {
            outcome,
            event: None,
            fetch: None,
        }
    }
}

/// Why the target of an Offer refuses it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OfferRefusal {
    /// The target's view does not show the sender as the current holder at *k*: a gap (fetch, no event).
    NotVerified(Option<AuthorityFetch>),
    /// The sender's lease is not current in the target's map.
    Lease(Outcome, Option<ReplEvent>),
    /// The Offer itself is invalid (bad signature, wrong target or source): a pair violation.
    Invalid(ReplEvent),
}

/// A receiver's verified view of entity authority (one per gateway or Cell).
#[derive(Debug, Clone)]
pub struct AuthorityView {
    cfg: ViewConfig,
    entries: HashMap<EntityId, Entry>,
    unknown: BTreeSet<EntityId>,
    decisions: HashSet<DecisionId>,
    decision_order: VecDeque<DecisionId>,
    next_fetch: u64,
    fetch_window: Tick,
    fetch_count: u32,
}

fn ticks_to_secs(span: TickSpan) -> f32 {
    span.get() as f32 / TICK_HZ as f32
}

impl AuthorityView {
    /// An empty view.
    pub fn new(cfg: ViewConfig) -> Self {
        Self {
            cfg,
            entries: HashMap::new(),
            unknown: BTreeSet::new(),
            decisions: HashSet::new(),
            decision_order: VecDeque::new(),
            next_fetch: 1,
            fetch_window: Tick::ZERO,
            fetch_count: 0,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &ViewConfig {
        &self.cfg
    }

    /// The verified record, if the entity is currently verified (not unknown).
    pub fn verified(&self, entity: EntityId) -> Option<&VerifiedRecord> {
        self.entries
            .get(&entity)
            .filter(|e| !e.unknown)
            .and_then(|e| e.last.as_ref())
    }

    /// The last verified record even while the entity is unknown (A3: "keeps its last verified record").
    pub fn last_verified(&self, entity: EntityId) -> Option<&VerifiedRecord> {
        self.entries.get(&entity).and_then(|e| e.last.as_ref())
    }

    /// True if the entity is tracked but unknown (a fetch is outstanding or due).
    pub fn is_unknown(&self, entity: EntityId) -> bool {
        self.entries.get(&entity).is_some_and(|e| e.unknown)
    }

    /// True if a fetch for `entity` is currently outstanding.
    pub fn fetch_pending(&self, entity: EntityId) -> bool {
        self.entries.get(&entity).is_some_and(|e| e.fetch.is_some())
    }

    /// The outstanding fetch request id for `entity`, if any.
    pub fn pending_request(&self, entity: EntityId) -> Option<FetchId> {
        self.entries
            .get(&entity)
            .and_then(|e| e.fetch)
            .map(|f| f.request)
    }

    /// Clears the pending-fetch marker of `entity` (used by gateways that defer fetching uninterested entities until
    /// they become routing-relevant).
    pub fn clear_pending_fetch(&mut self, entity: EntityId) {
        if let Some(e) = self.entries.get_mut(&entity) {
            e.fetch = None;
        }
    }

    /// Requests a fetch for an unknown `entity` now (subject to `fetch_retry` and the per-second budget), carrying
    /// its last verified anchor and pending H6-5 claim.
    pub fn request_fetch(&mut self, entity: EntityId, now: Tick) -> Option<AuthorityFetch> {
        if !self.unknown.contains(&entity) {
            return None;
        }
        self.maybe_fetch(entity, now)
    }

    /// Marks `entity` unknown (for example after > 2 s without hearing from its verified holder), preserving its last
    /// verified record as the fetch anchor. Does not emit a fetch immediately; callers pull one via
    /// [`Self::request_fetch`] or [`Self::due_fetches`].
    pub fn mark_gap(&mut self, entity: EntityId) {
        if let Some(e) = self.entries.get_mut(&entity) {
            e.unknown = true;
            e.fetch = None;
            self.unknown.insert(entity);
        }
    }

    /// Refreshes liveness (`updated = now`) for every verified entity currently held by `sender` (W3code-4: a Cell's
    /// delta omits unchanged entities, so any frame from the current holder keeps its idle entities alive).
    pub fn heard_from(&mut self, sender: CellLeaseToken, now: Tick) {
        for e in self.entries.values_mut() {
            if !e.unknown
                && let Some(l) = e.last.as_mut()
                && l.holder == sender
            {
                l.updated = now;
            }
        }
    }

    /// Number of tracked entities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Stops tracking an entity (despawned or out of every subscription).
    pub fn forget(&mut self, entity: EntityId) {
        self.entries.remove(&entity);
        self.unknown.remove(&entity);
    }

    /// Records authority the receiver itself established (it accepted an Offer, won a Resolve, or spawned the
    /// entity). Only the receiver's own transfer machine calls this.
    pub fn record_local(&mut self, entity: EntityId, rec: VerifiedRecord) {
        self.unknown.remove(&entity);
        let e = self.entries.entry(entity).or_insert(Entry {
            last: None,
            unknown: false,
            fetch: None,
            claim: None,
            stale_records: 0,
        });
        e.last = Some(rec);
        e.unknown = false;
        e.fetch = None;
        e.claim = None;
        e.stale_records = 0;
    }

    /// A kinematic update from `sender` (delta, ghost): refreshes the verified record if `sender` is its holder.
    ///
    /// `epoch` is the authority epoch the holder's stream states for the entity, when the message carries one
    /// (ghosts and keyframes do). A different epoch from the verified holder means transfers were missed (the entity
    /// left and came back: A→B→A); like a non-holder sender, that is a gap, never an accepted claim.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        entity: EntityId,
        sender: CellLeaseToken,
        epoch: Option<AuthorityEpoch>,
        pos: Vec3,
        speed: f32,
        sender_tick: Tick,
        now: Tick,
    ) -> Verdict {
        if !pos.is_finite() {
            return Verdict::of(Outcome::Ignored);
        }
        match self.entries.get_mut(&entity) {
            Some(e) if !e.unknown => {
                if let Some(last) = e.last.as_mut()
                    && last.holder == sender
                    && epoch.is_none_or(|k| k == last.epoch)
                {
                    last.position = Some(pos);
                    last.position_tick = sender_tick;
                    last.speed = if speed.is_finite() {
                        speed.clamp(0.0, self.cfg.v_max)
                    } else {
                        0.0
                    };
                    last.updated = now;
                    return Verdict::of(Outcome::Unchanged);
                }
                self.gap(entity, None, now)
            }
            Some(_) => Verdict::of(Outcome::Gap),
            None => self.gap(entity, None, now),
        }
    }

    // The verdict may carry a fetch with its H6-5 claim (≈200 B); this is the refusal path, not the hot path.
    #[allow(clippy::result_large_err)]
    fn lease_check(
        &self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        entity: EntityId,
    ) -> Result<(), Verdict> {
        match ctx.current_lease(sender.cell) {
            Some(cur) if cur == sender.lease_epoch => Ok(()),
            Some(cur) if cur > sender.lease_epoch => Err(Verdict {
                outcome: Outcome::Ignored,
                event: Some(ReplEvent {
                    kind: ReplEventKind::StaleLease,
                    entity,
                    sender: Some(sender),
                    rule: "A3.lease",
                }),
                fetch: None,
            }),
            _ => Err(Verdict::of(Outcome::WaitForMap)),
        }
    }

    /// A planned migration (same continuity, ADR-0003 §D3 rev 4.2) moved the verified holder to a later lease of its
    /// Cell: the record follows it without a gap or a fetch. A later lease of another continuity (after a fence) is
    /// not followed: the replacement proves its holdings with a Resolve.
    fn rebind_continuous(
        &mut self,
        ctx: &(impl AuthorityContext + ?Sized),
        entity: EntityId,
        sender: CellLeaseToken,
    ) {
        if let Some(e) = self.entries.get_mut(&entity)
            && !e.unknown
            && let Some(last) = e.last.as_mut()
            && last.holder.cell == sender.cell
            && last.holder.lease_epoch < sender.lease_epoch
            && serves(ctx, last.holder, sender)
        {
            last.holder = sender;
        }
    }

    /// Marks `entity` unknown (keeping its last verified record) and returns a fetch if one is due.
    fn gap(&mut self, entity: EntityId, claim: Option<Claim>, now: Tick) -> Verdict {
        if !self.entries.contains_key(&entity) && self.entries.len() >= self.cfg.max_entities {
            return Verdict::of(Outcome::Ignored);
        }
        let entry = self.entries.entry(entity).or_insert(Entry {
            last: None,
            unknown: true,
            fetch: None,
            claim: None,
            stale_records: 0,
        });
        entry.unknown = true;
        if claim.is_some() {
            entry.claim = claim;
        }
        self.unknown.insert(entity);
        let fetch = self.maybe_fetch(entity, now);
        Verdict {
            outcome: Outcome::Gap,
            event: None,
            fetch,
        }
    }

    fn maybe_fetch(&mut self, entity: EntityId, now: Tick) -> Option<AuthorityFetch> {
        let retry = self.cfg.fetch_retry;
        let entry = self.entries.get(&entity)?;
        if let Some(p) = entry.fetch
            && now.checked_since(p.sent).is_none_or(|age| age < retry)
        {
            return None;
        }
        // Per-receiver budget over 1 s windows.
        if now
            .checked_since(self.fetch_window)
            .is_none_or(|d| d >= TickSpan::from_secs(1))
        {
            self.fetch_window = now;
            self.fetch_count = 0;
        }
        if self.fetch_count >= self.cfg.fetch_budget_per_s {
            return None;
        }
        self.fetch_count = self.fetch_count.saturating_add(1);
        let request = FetchId(self.next_fetch);
        self.next_fetch = self.next_fetch.saturating_add(1);
        let anchor = entry.last.map(|l| (l.epoch, l.holder.cell));
        // H6-5: the claim that caused the gap travels with the fetch (the cm refutes a stale holder with it).
        let claim = entry.claim.and_then(|c| {
            c.link.map(|link| AuthorityClaim {
                holder: c.holder,
                epoch: c.epoch,
                link,
            })
        });
        if let Some(e) = self.entries.get_mut(&entity) {
            e.fetch = Some(PendingFetch { request, sent: now });
        }
        Some(AuthorityFetch {
            entity,
            anchor,
            request,
            claim,
        })
    }

    /// Fetches that are due again (unanswered for `fetch_retry`, or deferred by the budget). Call once per tick.
    pub fn due_fetches(&mut self, now: Tick, out: &mut Vec<AuthorityFetch>) {
        let ids: Vec<EntityId> = self.unknown.iter().copied().collect();
        for id in ids {
            if let Some(f) = self.maybe_fetch(id, now) {
                out.push(f);
            }
        }
    }

    fn violation(
        &mut self,
        kind: ReplEventKind,
        rule: &'static str,
        entity: EntityId,
        sender: CellLeaseToken,
        now: Tick,
    ) -> Verdict {
        let mut v = self.gap(entity, None, now);
        v.event = Some(ReplEvent {
            kind,
            entity,
            sender: Some(sender),
            rule,
        });
        v
    }

    /// A3 third-party rule for `AuthorityChanged` from `sender` (the bus frame's authenticated `(cell, lease_epoch)`).
    pub fn on_authority_changed(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        msg: &AuthorityChanged,
        now: Tick,
    ) -> Verdict {
        if let Err(v) = self.lease_check(ctx, sender, msg.entity) {
            return v;
        }
        self.rebind_continuous(ctx, msg.entity, sender);
        if msg.holder != sender {
            return self.violation(
                ReplEventKind::PairViolation,
                "A3.holder",
                msg.entity,
                sender,
                now,
            );
        }
        if !msg.position.is_finite() {
            return Verdict::of(Outcome::Ignored);
        }
        if let AuthorityLink::Resolve(res) = &msg.link {
            return self.on_resolve(ctx, sender, msg, res, now);
        }
        let claim = Claim {
            epoch: msg.epoch,
            holder: sender,
            link: Some(msg.link),
        };
        let last = match self.entries.get(&msg.entity) {
            Some(e) if !e.unknown => match e.last {
                Some(l) => l,
                None => return self.gap(msg.entity, Some(claim), now),
            },
            _ => return self.gap(msg.entity, Some(claim), now),
        };
        match msg.epoch.relation_to(last.epoch) {
            EpochRelation::Older => return Verdict::of(Outcome::Unchanged),
            EpochRelation::Duplicate => {
                return if last.holder == sender {
                    Verdict::of(Outcome::Unchanged)
                } else {
                    self.gap(msg.entity, Some(claim), now)
                };
            }
            EpochRelation::Ahead { .. } => return self.gap(msg.entity, Some(claim), now),
            EpochRelation::Successor => {}
        }
        if now
            .checked_since(last.updated)
            .is_none_or(|d| d > self.cfg.stale_after)
        {
            return self.gap(msg.entity, Some(claim), now);
        }
        if msg.previous != Some(last.holder.cell) {
            return self.gap(msg.entity, Some(claim), now);
        }
        let h = self.cfg.hysteresis(last.speed);
        // ADR-0003 rev 4.2 §3.2 item 6 (H6-2): the link must be the previous holder's **committed** link.
        let AuthorityLink::Committed(link) = &msg.link else {
            // (A Resolve returned above.)
            return self.gap(msg.entity, Some(claim), now);
        };
        if !ctx.verify_commit(link) {
            // The Offer signature in the Commit slot, a random signature, or a signer that did not hold the source
            // lease: a refuser or a forger presenting a transfer that was never committed.
            return self.violation(
                ReplEventKind::PairViolation,
                "A3.link_sig",
                msg.entity,
                sender,
                now,
            );
        }
        let hd = &link.header;
        // The committed header must continue exactly the last verified record: same entity, k, source Cell, and a
        // target that is the sender's Cell.
        if hd.entity != msg.entity
            || hd.epoch != last.epoch
            || hd.source.cell != last.holder.cell
            || hd.target.cell != sender.cell
        {
            return self.violation(
                ReplEventKind::PairViolation,
                "A3.link",
                msg.entity,
                sender,
                now,
            );
        }
        // The source lease: the one we verified, or the same continuity (a planned migration of the previous holder
        // in between). Another lease (re-granted after a fence) or a dead lease (H6-11): unknown to us, a gap.
        let (older, newer) = if hd.source.lease_epoch <= last.holder.lease_epoch {
            (hd.source, last.holder)
        } else {
            (last.holder, hd.source)
        };
        if !serves(ctx, older, newer) || is_dead(ctx, hd.source) {
            return self.gap(msg.entity, Some(claim), now);
        }
        // The target lease: the sender's, or an earlier one of its continuity (keyframes after a migration restate
        // the link). A predecessor from before a fence (a replacement replaying its predecessor's link, H6-12a) or
        // a later lease: a gap, never an accepted claim.
        if !serves(ctx, hd.target, sender) {
            return self.gap(msg.entity, Some(claim), now);
        }
        // H6-3: a transfer under a cm decision is a committed link bound to exactly that transfer; it skips
        // reachability (discontinuous move), bounds still apply.
        let continuous = match hd.decision {
            None => true,
            Some(d) => {
                if !ctx.decision_binds(d, hd) {
                    return self.violation(
                        ReplEventKind::PairViolation,
                        "A3.decision",
                        msg.entity,
                        sender,
                        now,
                    );
                }
                false
            }
        };
        if !ctx.in_bounds(sender.cell, msg.position, h) {
            return self.gap(msg.entity, Some(claim), now);
        }
        if continuous {
            let Some(last_pos) = last.position else {
                return self.gap(msg.entity, Some(claim), now);
            };
            let elapsed = msg
                .tick
                .checked_since(last.position_tick)
                .unwrap_or(TickSpan::ZERO);
            let reach = self.cfg.v_max * ticks_to_secs(elapsed) * self.cfg.reach_factor + h;
            if msg.position.distance_squared(last_pos) > reach * reach {
                return self.gap(msg.entity, Some(claim), now);
            }
        }
        self.record_local(
            msg.entity,
            VerifiedRecord {
                epoch: msg.epoch,
                holder: sender,
                position: Some(msg.position),
                position_tick: msg.tick,
                speed: last.speed,
                updated: now,
            },
        );
        Verdict::of(Outcome::Accepted)
    }

    fn remember_decision(&mut self, d: DecisionId) -> bool {
        if self.decisions.contains(&d) {
            return false;
        }
        if self.decision_order.len() >= self.cfg.max_decisions
            && let Some(old) = self.decision_order.pop_front()
        {
            self.decisions.remove(&old);
        }
        self.decisions.insert(d);
        self.decision_order.push_back(d);
        true
    }

    fn on_resolve(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        msg: &AuthorityChanged,
        res: &Resolve,
        now: Tick,
    ) -> Verdict {
        let b = &res.body;
        let entry = self.entries.get(&msg.entity).copied();
        let last = entry.and_then(|e| e.last);
        // QA7 product failure 1 (wave 8): whether the decision was seen is **not** part of genuineness. The winner
        // restates its Resolve in every announcement for as long as it is its proof (a Ghost to a new receiver lease,
        // a keyframe, and the first Ghosts of the next lease after a planned migration), so an applied decision
        // presented again by its winner's continuity is a restatement or stale, never a failed Resolve; the decision
        // memory only keeps it from being applied twice (below).
        let genuine = b.entity == msg.entity
            && serves(ctx, b.winner, sender)
            && b.epoch == msg.epoch
            && ctx.verify_cm(&b.digest(), &res.signature);
        if !genuine {
            return self.violation(
                ReplEventKind::ResolveFail,
                "A3.resolve",
                msg.entity,
                sender,
                now,
            );
        }
        // QA5 P2 (wave 7): a genuine Resolve this view has not applied, at or below the epoch it already verified, is
        // a restatement or a stale message, never a failed Resolve: an honest receiver learns the winner's epoch from
        // the cm's `AuthorityRecord` (its fetch raced the winner's announcement in a ghost), or a later transfer
        // overtook the announcement. Nothing changes and no event is raised (contracts A3: "stale answers never
        // raise one"); the Resolve is still accepted only above the last known epoch.
        if let Some(l) = last
            && b.epoch <= l.epoch
        {
            self.remember_decision(b.decision);
            if b.epoch < l.epoch {
                return Verdict::of(Outcome::Unchanged);
            }
            if l.holder != sender {
                // The same epoch at another holder: two verified claims disagree; the cell manager decides.
                return self.gap(
                    msg.entity,
                    Some(Claim {
                        epoch: msg.epoch,
                        holder: sender,
                        link: Some(AuthorityLink::Resolve(*res)),
                    }),
                    now,
                );
            }
            if entry.is_some_and(|e| e.unknown) {
                return Verdict::of(Outcome::Unchanged);
            }
            return self.observe(
                msg.entity,
                sender,
                Some(msg.epoch),
                msg.position,
                l.speed,
                msg.tick,
                now,
            );
        }
        if self.decisions.contains(&b.decision) {
            // An applied decision above what the view holds now (it forgot the entity: a despawn, an unsubscription):
            // replay protection — never applied twice. The cell manager decides; no event (the Resolve is genuine).
            return self.gap(
                msg.entity,
                Some(Claim {
                    epoch: msg.epoch,
                    holder: sender,
                    link: Some(AuthorityLink::Resolve(*res)),
                }),
                now,
            );
        }
        if !self.entries.contains_key(&msg.entity) && self.entries.len() >= self.cfg.max_entities {
            return Verdict::of(Outcome::Ignored);
        }
        self.remember_decision(b.decision);
        let speed = self
            .entries
            .get(&msg.entity)
            .and_then(|e| e.last)
            .map_or(0.0, |l| l.speed);
        self.record_local(
            msg.entity,
            VerifiedRecord {
                epoch: b.epoch,
                holder: sender,
                position: Some(msg.position),
                position_tick: msg.tick,
                speed,
                updated: now,
            },
        );
        Verdict::of(Outcome::Accepted)
    }

    /// A RESYNC keyframe entry: the same fields as `AuthorityChanged`; restating the verified view is fine (also from a
    /// later lease of the holder's continuity: a planned migration).
    pub fn on_keyframe_entry(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        msg: &AuthorityChanged,
        now: Tick,
    ) -> Verdict {
        self.rebind_continuous(ctx, msg.entity, sender);
        if let Some(last) = self.verified(msg.entity).copied()
            && last.epoch == msg.epoch
            && last.holder == sender
            && msg.holder == sender
        {
            return self.observe(
                msg.entity,
                sender,
                Some(msg.epoch),
                msg.position,
                last.speed,
                msg.tick,
                now,
            );
        }
        self.on_authority_changed(ctx, sender, msg, now)
    }

    /// A Ghost of `entity` from `sender` (neighbour Cells). A seen entity counts only from its verified holder at the
    /// stated epoch; an **unseen** one is admitted directly only with a fresh id from the sender node's block inside
    /// the sender's bounds (A3), otherwise it is a gap (an old entity approaching a border for the first time is
    /// honest traffic, so no event).
    #[allow(clippy::too_many_arguments)]
    pub fn on_ghost(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        entity: EntityId,
        epoch: AuthorityEpoch,
        pos: Vec3,
        speed: f32,
        sender_tick: Tick,
        now: Tick,
    ) -> Verdict {
        if let Err(v) = self.lease_check(ctx, sender, entity) {
            return v;
        }
        self.rebind_continuous(ctx, entity, sender);
        if self.entries.contains_key(&entity) {
            return self.observe(entity, sender, Some(epoch), pos, speed, sender_tick, now);
        }
        let fresh = epoch == AuthorityEpoch::ZERO
            && pos.is_finite()
            && ctx
                .lease_holder(sender.cell)
                .is_some_and(|node| ctx.id_block_admits(entity, node, now))
            && ctx.in_bounds(sender.cell, pos, self.cfg.h_min);
        if !fresh {
            return self.gap(entity, None, now);
        }
        if self.entries.len() >= self.cfg.max_entities {
            return Verdict::of(Outcome::Ignored);
        }
        self.record_local(
            entity,
            VerifiedRecord {
                epoch,
                holder: sender,
                position: Some(pos),
                position_tick: sender_tick,
                speed: if speed.is_finite() {
                    speed.clamp(0.0, self.cfg.v_max)
                } else {
                    0.0
                },
                updated: now,
            },
        );
        Verdict::of(Outcome::Accepted)
    }

    /// A `Spawn` of an entity from `sender`: unseen entities need a fresh id from the sender node's block and a
    /// position inside the sender's bounds (A3).
    pub fn on_spawn(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        entity: EntityId,
        pos: Vec3,
        now: Tick,
    ) -> Verdict {
        if let Err(v) = self.lease_check(ctx, sender, entity) {
            return v;
        }
        if let Some(e) = self.entries.get(&entity) {
            let same = !e.unknown
                && e.last
                    .is_some_and(|l| l.holder == sender && l.epoch == AuthorityEpoch::ZERO);
            return if same {
                Verdict::of(Outcome::Unchanged)
            } else {
                self.gap(entity, None, now)
            };
        }
        let fresh = pos.is_finite()
            && ctx
                .lease_holder(sender.cell)
                .is_some_and(|node| ctx.id_block_admits(entity, node, now))
            && ctx.in_bounds(sender.cell, pos, self.cfg.h_min);
        if !fresh {
            return self.violation(
                ReplEventKind::UnseenIdReject,
                "A3.unseen",
                entity,
                sender,
                now,
            );
        }
        if self.entries.len() >= self.cfg.max_entities {
            return Verdict::of(Outcome::Ignored);
        }
        self.record_local(
            entity,
            VerifiedRecord {
                epoch: AuthorityEpoch::ZERO,
                holder: sender,
                position: Some(pos),
                position_tick: now,
                speed: 0.0,
                updated: now,
            },
        );
        Verdict::of(Outcome::Accepted)
    }

    /// A cm `AuthorityRecord`: accepted only as the answer to this receiver's own outstanding fetch, with the
    /// holder's lease current. A record that refutes the claim that caused the gap raises `pair_violation`.
    pub fn on_record(
        &mut self,
        ctx: &impl AuthorityContext,
        rec: &AuthorityRecord,
        now: Tick,
    ) -> Verdict {
        let b = rec.body;
        let Some(entry) = self.entries.get(&b.entity).copied() else {
            return Verdict::of(Outcome::Ignored);
        };
        if entry.fetch.map(|f| f.request) != Some(b.request) {
            return Verdict::of(Outcome::Ignored);
        }
        if !ctx.verify_cm(&b.digest(), &rec.signature) {
            return Verdict {
                outcome: Outcome::Ignored,
                event: Some(ReplEvent {
                    kind: ReplEventKind::ResolveFail,
                    entity: b.entity,
                    sender: None,
                    rule: "A3.record_sig",
                }),
                fetch: None,
            };
        }
        match ctx.current_lease(b.holder.cell) {
            Some(cur) if cur == b.holder.lease_epoch => {}
            Some(cur) if cur > b.holder.lease_epoch => {
                // Stale answer: the holder moved on; ask again later.
                if let Some(e) = self.entries.get_mut(&b.entity) {
                    e.fetch = None;
                }
                return Verdict::of(Outcome::Gap);
            }
            _ => return Verdict::of(Outcome::WaitForMap),
        }
        if entry.last.is_some_and(|l| b.epoch < l.epoch) {
            if let Some(e) = self.entries.get_mut(&b.entity) {
                e.fetch = None;
            }
            return Verdict::of(Outcome::Gap);
        }
        // T4code-9: a record older than the claim may have raced an honest handoff (the chain walk reached the
        // source before its Accept): stale, so refetch without an event, a bounded number of times.
        if let Some(c) = entry.claim
            && c.epoch > b.epoch
            && entry.stale_records < STALE_RECORD_RETRIES
        {
            if let Some(e) = self.entries.get_mut(&b.entity) {
                e.fetch = None;
                e.stale_records = e.stale_records.saturating_add(1);
            }
            let fetch = self.maybe_fetch(b.entity, now);
            return Verdict {
                outcome: Outcome::Gap,
                event: None,
                fetch,
            };
        }
        let event = entry.claim.and_then(|c| {
            let refuted =
                c.epoch > b.epoch || (c.epoch == b.epoch && c.holder.cell != b.holder.cell);
            refuted.then_some(ReplEvent {
                kind: ReplEventKind::PairViolation,
                entity: b.entity,
                sender: None,
                rule: "A3.refuted",
            })
        });
        let speed = entry.last.map_or(0.0, |l| l.speed);
        self.record_local(
            b.entity,
            VerifiedRecord {
                epoch: b.epoch,
                holder: b.holder,
                // The record carries no position; reachability resumes after the holder's next update.
                position: None,
                position_tick: now,
                speed,
                updated: now,
            },
        );
        Verdict {
            outcome: Outcome::Accepted,
            event,
            fetch: None,
        }
    }

    /// Target-side pair check of an Offer (A3: Offers count only from the current authority in the verified view).
    // A refusal may carry a fetch with its H6-5 claim (≈200 B); returned only when the Offer is refused.
    #[allow(clippy::result_large_err)]
    pub fn check_offer(
        &mut self,
        ctx: &impl AuthorityContext,
        sender: CellLeaseToken,
        offer: &SignedOffer,
        me: CellLeaseToken,
        now: Tick,
    ) -> Result<(), OfferRefusal> {
        let entity = offer.header.entity;
        if let Err(v) = self.lease_check(ctx, sender, entity) {
            return Err(OfferRefusal::Lease(v.outcome, v.event));
        }
        // H6-6: the Offer names this Cell's lease, or an earlier lease of the same continuity (a planned migration
        // between the source's map read and the delivery); a predecessor from before a fence is never served.
        if !serves(ctx, offer.header.target, me)
            || offer.header.source != sender
            || !ctx.verify_offer(offer)
        {
            return Err(OfferRefusal::Invalid(ReplEvent {
                kind: ReplEventKind::PairViolation,
                entity,
                sender: Some(sender),
                rule: "A3.offer",
            }));
        }
        match self.verified(entity) {
            Some(l) if l.holder == sender && l.epoch == offer.header.epoch => Ok(()),
            _ => {
                let v = self.gap(entity, None, now);
                Err(OfferRefusal::NotVerified(v.fetch))
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Ed25519 (feature `ed25519`)
// ---------------------------------------------------------------------------------------------------------------

/// Ed25519 signer and verification helper (contracts A3: Offers are signed with the source's certificate key).
#[cfg(feature = "ed25519")]
pub mod ed25519 {
    use super::{Digest32, OfferSigner, Signature64};
    use ed25519_dalek::Signer;
    use vn_types::NodeId;

    /// Signs with an Ed25519 key.
    pub struct Ed25519Signer {
        node: NodeId,
        key: ed25519_dalek::SigningKey,
    }

    impl Ed25519Signer {
        /// A signer for `node` from a 32-byte secret.
        pub fn from_secret(node: NodeId, secret: [u8; 32]) -> Self {
            Self {
                node,
                key: ed25519_dalek::SigningKey::from_bytes(&secret),
            }
        }
        /// The public key bytes.
        pub fn public(&self) -> [u8; 32] {
            self.key.verifying_key().to_bytes()
        }
    }

    impl OfferSigner for Ed25519Signer {
        fn node(&self) -> NodeId {
            self.node
        }
        fn sign(&self, digest: &Digest32) -> Signature64 {
            Signature64(self.key.sign(&digest.0).to_bytes())
        }
    }

    /// Verifies `sig` over `digest` with a 32-byte public key; any malformed key or signature fails closed.
    pub fn verify(public: &[u8; 32], digest: &Digest32, sig: &Signature64) -> bool {
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(public) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(&sig.0);
        vk.verify_strict(&digest.0, &sig).is_ok()
    }
}
