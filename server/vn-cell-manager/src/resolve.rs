// SPDX-License-Identifier: MIT OR Apache-2.0
//! `Resolve` and `AuthorityRecord` decisions (contracts §3.4 A3, A4; ADR-0003 §D7).
//!
//! - **A4 arbitration.** The cell manager picks one winner of a disputed transfer and sends
//!   `Resolve{entity, epoch = max verified + 2, winner, winner lease_epoch, decision id}`; *verified* means committed
//!   checkpoints, signed Offer digests or its own records, never a bare report ([`arbitrate`]).
//! - **One definition, one signing scheme (wave 2).** The wire form of a Resolve is `vn_repl::Resolve` and of a
//!   record `vn_repl::AuthorityRecord`; [`SignedResolve`] is the cell manager's typed view of the same bytes
//!   (its codec is byte-identical, [`SignedResolve::to_repl`] is lossless). Signatures are Ed25519 by the cell
//!   manager's **certificate key** over the SHA-256 digests `vn_repl::ResolveBody::digest` and
//!   `vn_repl::AuthorityRecordBody::digest`, so every receiver checks them with the key the cm authenticated with
//!   on its bus link. World separation (B9) comes from the key: each world has its own CA and cell-manager key.
//! - **A3 acceptance tuple** ([`ResolveVerifier::accept`]): accepted only if the entity matches, winner = sender,
//!   winner lease_epoch = the sender's current lease epoch, epoch > last_known and the decision id is unseen.
//!   Failures raise `repl/resolve_fail`. "Highest epoch wins" is never a rule.
//!
//! Receivers (gateways, neighbour Cells) use `vn_repl::AuthorityView`; [`ResolveVerifier`] is the same A3 tuple for
//! the cell manager's own tests and tools.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use vn_types::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use vn_types::{AuthorityEpoch, CellId, EntityId, EpochError, LeaseEpoch, NodeId, Tick, WorldId};

use crate::security;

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

impl Resolve {
    /// The wire body (`vn_repl::ResolveBody`): the same fields, the winner as its lease token.
    pub fn body(&self) -> vn_repl::ResolveBody {
        vn_repl::ResolveBody {
            entity: self.entity,
            epoch: self.epoch,
            winner: vn_types::CellLeaseToken {
                cell: self.winner,
                lease_epoch: self.winner_lease_epoch,
            },
            decision: vn_repl::DecisionId(self.decision_id),
        }
    }
    /// The cm's view of a wire body.
    pub fn from_body(b: &vn_repl::ResolveBody) -> Self {
        Self {
            entity: b.entity,
            epoch: b.epoch,
            winner: b.winner.cell,
            winner_lease_epoch: b.winner.lease_epoch,
            decision_id: b.decision.0,
        }
    }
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

impl SignedResolve {
    /// The wire Resolve (`vn_repl::Resolve`, bus type `0x1008`) carrying the same signature.
    pub fn to_repl(&self) -> vn_repl::Resolve {
        vn_repl::Resolve {
            body: self.resolve.body(),
            signature: vn_repl::Signature64(self.signature),
        }
    }
    /// The cm's view of a wire Resolve.
    pub fn from_repl(r: &vn_repl::Resolve) -> Self {
        Self {
            resolve: Resolve::from_body(&r.body),
            signature: r.signature.0,
        }
    }
}

impl From<SignedResolve> for vn_repl::Resolve {
    fn from(s: SignedResolve) -> Self {
        s.to_repl()
    }
}

/// A signed `AuthorityRecord` (A3 gap answer): the wire type, one definition.
pub type SignedAuthorityRecord = vn_repl::AuthorityRecord;

/// The cell manager's decision signer. Its key is the cell manager's **certificate key** (the supervisor loads the
/// child's PKCS#8 key and passes its seed), so receivers verify decisions with the key the cm's bus link carries.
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
    /// The 32-byte public key (what the cm's certificate carries).
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
    /// Signs a Resolve: Ed25519 over `vn_repl::ResolveBody::digest`.
    pub fn sign_resolve(&self, resolve: Resolve) -> Result<SignedResolve, EncodeError> {
        let digest = resolve.body().digest();
        Ok(SignedResolve {
            resolve,
            signature: self.key.sign(&digest.0).to_bytes(),
        })
    }
    /// Signs an AuthorityRecord: Ed25519 over `vn_repl::AuthorityRecordBody::digest`.
    pub fn sign_record(&self, body: vn_repl::AuthorityRecordBody) -> SignedAuthorityRecord {
        let digest = body.digest();
        vn_repl::AuthorityRecord {
            body,
            signature: vn_repl::Signature64(self.key.sign(&digest.0).to_bytes()),
        }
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

    /// The world this verifier pins its key for.
    pub fn world(&self) -> WorldId {
        self.world
    }

    /// Verifies the cell manager's signature only.
    pub fn signature_ok(&self, msg: &SignedResolve) -> bool {
        let digest = msg.resolve.body().digest();
        self.key
            .verify_strict(&digest.0, &Signature::from_bytes(&msg.signature))
            .is_ok()
    }

    /// Verifies an AuthorityRecord's signature (accepted "like a Resolve", only as the answer to the receiver's own
    /// fetch and with the holder's lease epoch current; the fetch bookkeeping is the receiver's).
    pub fn record_signature_ok(&self, msg: &SignedAuthorityRecord) -> bool {
        let digest = msg.body.digest();
        self.key
            .verify_strict(&digest.0, &Signature::from_bytes(&msg.signature.0))
            .is_ok()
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
