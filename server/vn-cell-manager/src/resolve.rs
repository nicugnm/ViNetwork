// SPDX-License-Identifier: MIT OR Apache-2.0
//! `Resolve` and `AuthorityRecord` decisions (contracts §3.4 A3, A4; ADR-0003 §D7).
//!
//! - **A4 arbitration.** The cell manager picks one winner of a disputed transfer and sends
//!   `Resolve{entity, epoch = max verified + 2, winner, winner lease_epoch, decision id}`; *verified* means committed
//!   checkpoints, signed Offer digests or its own records, never a bare report ([`arbitrate`]).
//! - **Signature.** Ed25519 by the cell manager's key over a domain-separated canonical encoding bound to the
//!   world, so a Resolve of one world never verifies in another (B9).
//! - **A3 acceptance tuple** ([`ResolveVerifier::accept`]): accepted only if the entity matches, winner = sender,
//!   winner lease_epoch = the sender's current lease epoch, epoch > last_known and the decision id is unseen.
//!   Failures raise `repl/resolve_fail`. "Highest epoch wins" is never a rule.
//!
//! Provisional home (reported): receivers (gateways, neighbour Cells) live in `vn-repl`, which cannot depend on a
//! role crate; the message schema and [`ResolveVerifier`] should move to `vn-proto`/`vn-repl` (NEEDS).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use vn_types::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{AuthorityEpoch, CellId, EntityId, EpochError, LeaseEpoch, NodeId, Tick, WorldId};

use crate::security;

const RESOLVE_DOMAIN: &[u8] = b"vinetwork/cm/resolve/v1\0";
const RECORD_DOMAIN: &[u8] = b"vinetwork/cm/authority-record/v1\0";
/// Default capacity of a receiver's seen-decision cache `[INVENTED]`.
pub const DEFAULT_SEEN_CAPACITY: usize = 65_536;

/// A cell-manager `Resolve` (A3/A4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Resolve {
    /// The entity.
    pub entity: EntityId,
    /// The resolved epoch (max verified + 2).
    pub epoch: AuthorityEpoch,
    /// The winning Cell.
    pub winner: CellId,
    /// The winner's lease epoch at the decision.
    pub winner_lease_epoch: LeaseEpoch,
    /// The decision id (unique, from the ConsensusLog).
    pub decision_id: u64,
}

impl Encode for Resolve {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.winner.encode(w)?;
        self.winner_lease_epoch.encode(w)?;
        w.write_u64(self.decision_id)
    }
}
impl<'de> Decode<'de> for Resolve {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            winner: CellId::decode(r)?,
            winner_lease_epoch: LeaseEpoch::decode(r)?,
            decision_id: r.read_u64()?,
        })
    }
}

/// A signed `AuthorityRecord{entity, epoch, holder, holder lease_epoch, decision id}` (A3 gap answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityRecord {
    /// The entity.
    pub entity: EntityId,
    /// Its verified epoch.
    pub epoch: AuthorityEpoch,
    /// Its verified holder Cell.
    pub holder: CellId,
    /// The holder's lease epoch.
    pub holder_lease_epoch: LeaseEpoch,
    /// The decision id the record answers under.
    pub decision_id: u64,
}

impl Encode for AuthorityRecord {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.holder.encode(w)?;
        self.holder_lease_epoch.encode(w)?;
        w.write_u64(self.decision_id)
    }
}
impl<'de> Decode<'de> for AuthorityRecord {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            entity: EntityId::decode(r)?,
            epoch: AuthorityEpoch::decode(r)?,
            holder: CellId::decode(r)?,
            holder_lease_epoch: LeaseEpoch::decode(r)?,
            decision_id: r.read_u64()?,
        })
    }
}

fn signing_bytes<T: Encode>(
    domain: &[u8],
    world: WorldId,
    body: &T,
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new(256);
    w.write_raw(domain)?;
    world.encode(&mut w)?;
    body.encode(&mut w)?;
    Ok(w.into_vec())
}

/// A [`Resolve`] with the cell manager's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignedResolve {
    /// The decision.
    pub resolve: Resolve,
    /// Ed25519 signature.
    pub signature: [u8; 64],
}

impl Encode for SignedResolve {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.resolve.encode(w)?;
        self.signature.encode(w)
    }
}
impl<'de> Decode<'de> for SignedResolve {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            resolve: Resolve::decode(r)?,
            signature: <[u8; 64]>::decode(r)?,
        })
    }
}

/// An [`AuthorityRecord`] with the cell manager's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignedAuthorityRecord {
    /// The record.
    pub record: AuthorityRecord,
    /// Ed25519 signature.
    pub signature: [u8; 64],
}

/// The cell manager's decision signer (key from `secrets/cell-manager/`, loaded by the supervisor).
pub struct DecisionSigner {
    key: SigningKey,
    world: WorldId,
}

impl std::fmt::Debug for DecisionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionSigner")
            .field("world", &self.world)
            .field("public", &self.key.verifying_key().to_bytes())
            .finish_non_exhaustive()
    }
}

impl DecisionSigner {
    /// A signer for `world` from a 32-byte Ed25519 secret.
    pub fn from_secret(secret: &[u8; 32], world: WorldId) -> Self {
        Self {
            key: SigningKey::from_bytes(secret),
            world,
        }
    }
    /// The public key receivers pin.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
    /// The world.
    pub fn world(&self) -> WorldId {
        self.world
    }
    /// Signs a Resolve.
    pub fn sign_resolve(&self, resolve: Resolve) -> Result<SignedResolve, EncodeError> {
        let msg = signing_bytes(RESOLVE_DOMAIN, self.world, &resolve)?;
        Ok(SignedResolve {
            resolve,
            signature: self.key.sign(&msg).to_bytes(),
        })
    }
    /// Signs an AuthorityRecord.
    pub fn sign_record(
        &self,
        record: AuthorityRecord,
    ) -> Result<SignedAuthorityRecord, EncodeError> {
        let msg = signing_bytes(RECORD_DOMAIN, self.world, &record)?;
        Ok(SignedAuthorityRecord {
            record,
            signature: self.key.sign(&msg).to_bytes(),
        })
    }
}

/// Why a Resolve was not accepted (every variant raises `repl/resolve_fail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResolveRejection {
    /// The signature does not verify under the pinned cell-manager key for this world.
    #[error("bad signature")]
    BadSignature,
    /// The Resolve names another entity.
    #[error("entity mismatch")]
    EntityMismatch,
    /// The winner is not the sender.
    #[error("winner is not the sender")]
    WinnerNotSender,
    /// The winner lease epoch is not the sender's current lease epoch.
    #[error("winner lease epoch is not current")]
    LeaseNotCurrent,
    /// The epoch does not exceed the last known one.
    #[error("epoch not above the last known epoch")]
    EpochNotAhead,
    /// The decision id was seen already (replay).
    #[error("decision id already seen")]
    DecisionSeen,
}

/// A bounded replay cache of decision ids: ids at or below the watermark count as seen.
#[derive(Debug, Clone)]
pub struct SeenDecisions {
    ids: BTreeSet<u64>,
    watermark: u64,
    capacity: usize,
}

impl SeenDecisions {
    /// A cache keeping at most `capacity` ids above the watermark.
    pub fn new(capacity: usize) -> Self {
        Self {
            ids: BTreeSet::new(),
            watermark: 0,
            capacity: capacity.max(1),
        }
    }
    /// True if `id` counts as seen.
    pub fn contains(&self, id: u64) -> bool {
        id <= self.watermark || self.ids.contains(&id)
    }
    /// Marks `id` seen; evicting raises the watermark (evicted ids stay "seen").
    pub fn insert(&mut self, id: u64) {
        if self.contains(id) {
            return;
        }
        self.ids.insert(id);
        while self.ids.len() > self.capacity {
            if let Some(lowest) = self.ids.pop_first() {
                self.watermark = self.watermark.max(lowest);
            }
        }
    }
    /// The watermark.
    pub fn watermark(&self) -> u64 {
        self.watermark
    }
}

/// Receiver-side Resolve checks (A3), with the pinned cell-manager key of one world.
#[derive(Debug, Clone)]
pub struct ResolveVerifier {
    key: VerifyingKey,
    world: WorldId,
    seen: SeenDecisions,
}

impl ResolveVerifier {
    /// A verifier for `world` pinning `key`.
    pub fn new(key: VerifyingKey, world: WorldId) -> Self {
        Self {
            key,
            world,
            seen: SeenDecisions::new(DEFAULT_SEEN_CAPACITY),
        }
    }

    /// Verifies the cell manager's signature only.
    pub fn signature_ok(&self, msg: &SignedResolve) -> bool {
        match signing_bytes(RESOLVE_DOMAIN, self.world, &msg.resolve) {
            Ok(bytes) => self
                .key
                .verify_strict(&bytes, &Signature::from_bytes(&msg.signature))
                .is_ok(),
            Err(_) => false,
        }
    }

    /// Verifies an AuthorityRecord's signature (accepted "like a Resolve", only as the answer to the receiver's own
    /// fetch and with the holder's lease epoch current; the fetch bookkeeping is the receiver's).
    pub fn record_signature_ok(&self, msg: &SignedAuthorityRecord) -> bool {
        match signing_bytes(RECORD_DOMAIN, self.world, &msg.record) {
            Ok(bytes) => self
                .key
                .verify_strict(&bytes, &Signature::from_bytes(&msg.signature))
                .is_ok(),
            Err(_) => false,
        }
    }

    /// The A3 acceptance tuple. `sender` is the Cell whose `AuthorityChanged` carried the Resolve and
    /// `sender_lease_epoch` its current lease epoch in the receiver's verified view (partition map);
    /// `last_known` is the receiver's last verified epoch of the entity (`None`: unseen).
    /// On success the decision id is marked seen and the accepted epoch returned.
    pub fn accept(
        &mut self,
        msg: &SignedResolve,
        entity: EntityId,
        sender: CellId,
        sender_lease_epoch: LeaseEpoch,
        last_known: Option<AuthorityEpoch>,
    ) -> Result<AuthorityEpoch, ResolveRejection> {
        let r = &msg.resolve;
        let verdict = if !self.signature_ok(msg) {
            Err(ResolveRejection::BadSignature)
        } else if r.entity != entity {
            Err(ResolveRejection::EntityMismatch)
        } else if r.winner != sender {
            Err(ResolveRejection::WinnerNotSender)
        } else if r.winner_lease_epoch != sender_lease_epoch {
            Err(ResolveRejection::LeaseNotCurrent)
        } else if last_known.is_some_and(|k| r.epoch <= k) {
            Err(ResolveRejection::EpochNotAhead)
        } else if self.seen.contains(r.decision_id) {
            Err(ResolveRejection::DecisionSeen)
        } else {
            Ok(r.epoch)
        };
        match verdict {
            Ok(epoch) => {
                self.seen.insert(r.decision_id);
                Ok(epoch)
            }
            Err(why) => {
                security::event("repl", "resolve_fail", None, &format_args!("{why}: {r:?}"));
                Err(why)
            }
        }
    }
}

/// A claim the cell manager verified (committed checkpoint, signed Offer digest or its own record; never a bare
/// report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedClaim {
    /// The claiming Cell.
    pub cell: CellId,
    /// Its holder node.
    pub node: NodeId,
    /// The verified epoch.
    pub epoch: AuthorityEpoch,
    /// Tick of the evidence (newest committed checkpoint wins, ADR-0003 §D7 rule (d)).
    pub evidence_tick: Tick,
}

/// The A4 arbitration of one entity: the winner (newest evidence; ties by lowest CellId, deterministic) and the
/// Resolve epoch `max verified + 2`. `None` without claims.
pub fn arbitrate(
    claims: &[VerifiedClaim],
) -> Option<Result<(VerifiedClaim, AuthorityEpoch), EpochError>> {
    let winner = claims.iter().max_by(|a, b| {
        a.evidence_tick
            .cmp(&b.evidence_tick)
            .then(b.cell.cmp(&a.cell))
    })?;
    let max_epoch = claims.iter().map(|c| c.epoch).max()?;
    Some(AuthorityEpoch::resolve_after(max_epoch).map(|e| (*winner, e)))
}
