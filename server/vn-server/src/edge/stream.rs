// SPDX-License-Identifier: MIT OR Apache-2.0
//! The edge's Cell-stream decoder: `vn-repl` frames from the bus into the gateway's decoded input
//! ([`vn_gateway::mirror::CellDeltaIn`]), with every authority link verified by `vn-repl`'s single signing scheme.
//!
//! - One [`vn_repl::StreamMirror`] per subscribed Cell reconstructs full kinematics from masked deltas and reports
//!   discontinuities (the caller re-subscribes, which makes the Cell send a keyframe: ADR-0002 §D9 RESYNC).
//! - An upsert of an entity new to the mirror is a `SpawnIn`; others are `UpdateIn`. Archetype, owner, ownership
//!   and authority epochs and the controlling session come from the Cell's metadata component
//!   ([`vn_cell_worker::meta`]).
//! - `AuthorityChanged` links (signed Offers, Resolves) are checked here against the bus's certificate keys and the
//!   cell manager's key; only verified links are handed to the gateway, whose verifier accepts exactly those
//!   ([`super::verify::Accepted`]). A link that fails is dropped, so the gateway sees a gap and fetches (A3: gaps
//!   never raise events; an invalid link is counted and traced as a security event).
//! - An Offer link counts only if its signer **held** the Offer's source `(cell, lease_epoch)` (T4code-4): the edge
//!   keeps a bounded [`LeaseHistory`] of the holders it saw in partition-map deltas, the same rule the cell worker's
//!   `ClusterView` and the cell manager apply. A link signed by any other bus peer (for example the claimant itself,
//!   the "+1 with correct previous" capture) is refused with a security event; a source lease the edge never saw is
//!   dropped without one (a gap: the gateway fetches the signed record).

use std::collections::{HashMap, VecDeque};

use vn_bus::PeerKeys;
use vn_cell_worker::meta::EntityMeta;
use vn_gateway::authority::{
    AuthorityChanged as GwChanged, AuthorityLink as GwLink, DecisionId as GwDecision, OfferLink,
    ResolveClaim,
};
use vn_gateway::mirror::{CellDeltaIn, EntityFlags, SpawnIn, UpdateIn};
use vn_repl::authority::{AuthorityChanged, AuthorityLink, CommittedLink, Resolve};
use vn_repl::stream::MirrorError;
use vn_repl::{CellDelta, Keyframe, KinematicQuant, Kinematics, StreamMirror};
use vn_types::{CellId, CellLeaseToken, EntityId, LeaseEpoch, NodeId};

use super::verify::Accepted;

/// Entities per mirrored Cell (`[INVENTED]`, the stream's own frame bound).
pub const MAX_MIRROR_ENTITIES: usize = vn_repl::stream::MAX_FRAME_ENTITIES;

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStats {
    /// Deltas applied.
    pub deltas: u64,
    /// Keyframes applied.
    pub keyframes: u64,
    /// Frames that needed a RESYNC.
    pub resyncs: u64,
    /// Frames for an unknown Cell, another lease or from a node that does not hold the Cell.
    pub foreign: u64,
    /// Authority links that failed verification (dropped: the gateway fetches).
    pub bad_links: u64,
    /// Offer links under a source lease this edge never saw (dropped without an event: the gateway fetches).
    pub unknown_leases: u64,
    /// Committed links whose target lease does not serve the announcing holder (dropped without an event: the gateway
    /// fetches; W6code-20).
    pub stale_targets: u64,
    /// Upserts without decodable metadata (kept as updates of mirrored entities, else dropped).
    pub no_meta: u64,
}

/// The frame needs a RESYNC (re-subscribe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedResync(pub CellId);

/// Per-edge decoder of every subscribed Cell's stream.
#[derive(Debug)]
pub struct StreamDecoder {
    quant: KinematicQuant,
    mirrors: HashMap<CellId, StreamMirror>,
    stats: StreamStats,
}

fn heading_of(yaw: f32) -> u8 {
    let t = yaw.rem_euclid(core::f32::consts::TAU) / core::f32::consts::TAU * 256.0;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let h = t as u32;
    u8::try_from(h & 0xFF).unwrap_or(0)
}

/// Lease epochs remembered per Cell (`[INVENTED]`, as the cell manager's lease history).
pub const LEASE_HISTORY: usize = 16;
/// Most Cells whose lease history is kept (`[INVENTED]`; the map has ≤ 4,096 entries per publication).
pub const MAX_HISTORY_CELLS: usize = 65_536;

/// `(cell, lease_epoch) → (holder, continuity_epoch)` for the leases the edge saw in partition-map deltas (T4code-4;
/// continuity: ADR-0003 §D3 rev 4.2, W6code-20). Bounded: [`LEASE_HISTORY`] epochs per Cell, [`MAX_HISTORY_CELLS`]
/// Cells.
#[derive(Debug, Default, Clone)]
pub struct LeaseHistory {
    cells: HashMap<CellId, VecDeque<(LeaseEpoch, NodeId, LeaseEpoch)>>,
}

impl LeaseHistory {
    /// An empty history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `holder` holds `cell` at `lease_epoch`, whose `continuity_epoch` is `continuity` (a map delta or
    /// the map mirror; a continuity above the lease is clamped to it).
    pub fn note(
        &mut self,
        cell: CellId,
        lease_epoch: LeaseEpoch,
        holder: NodeId,
        continuity: LeaseEpoch,
    ) {
        if !self.cells.contains_key(&cell) && self.cells.len() >= MAX_HISTORY_CELLS {
            return;
        }
        let h = self.cells.entry(cell).or_default();
        if h.iter().any(|(e, _, _)| *e == lease_epoch) {
            // A lease epoch has one holder for ever (the cell manager never reissues one): the first wins.
            return;
        }
        if h.len() >= LEASE_HISTORY {
            h.pop_front();
        }
        h.push_back((lease_epoch, holder, continuity.min(lease_epoch)));
    }

    /// The node that held `cell` at `lease_epoch`, if the edge saw that lease.
    pub fn holder_at(&self, cell: CellId, lease_epoch: LeaseEpoch) -> Option<NodeId> {
        self.cells
            .get(&cell)?
            .iter()
            .find(|(e, _, _)| *e == lease_epoch)
            .map(|(_, n, _)| *n)
    }

    /// True if a link naming `target` serves `holder` (W6code-20; the rule of `vn_repl::serves`): the same lease, or
    /// an earlier lease of the same continuity (planned migrations in between, never a fence). A holder lease this
    /// edge never saw serves only itself.
    pub fn serves(&self, target: CellLeaseToken, holder: CellLeaseToken) -> bool {
        if target.cell != holder.cell || target.lease_epoch > holder.lease_epoch {
            return false;
        }
        if target.lease_epoch == holder.lease_epoch {
            return true;
        }
        self.cells.get(&holder.cell).is_some_and(|h| {
            h.iter()
                .any(|(e, _, c)| *e == holder.lease_epoch && *c <= target.lease_epoch)
        })
    }
}

/// What the verifier needs to check links: the bus's certificate keys, the cell manager's node and the lease
/// holders seen in the partition map.
#[derive(Debug, Clone, Copy)]
pub struct LinkKeys<'a> {
    /// Peer certificate keys (Offer signers).
    pub peers: &'a PeerKeys,
    /// The cell manager (Resolve signer).
    pub cm: NodeId,
    /// Lease holders (an Offer's signer must have held its source lease).
    pub leases: &'a LeaseHistory,
}

/// The verdict on one Offer link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferCheck {
    /// Verified: the source lease's holder signed it.
    Valid,
    /// The edge never saw the source lease: unknown, not an attack (a gap, no event).
    UnknownLease,
    /// Inconsistent, signed by a node that did not hold the source lease, or a bad signature.
    Invalid,
    /// Verified, but its target lease does not serve the announcing holder (a lease of another continuity, after a
    /// fence): not this holder's link, a gap without an event (W6code-20; `vn_repl` third-party rule).
    StaleTarget,
}

impl LinkKeys<'_> {
    /// ADR-0003 rev 4.2 §3.2 items 6-7: the edge verifies the **Commit** (the source's second signature, over
    /// `OfferHeader::commit_digest`), never a bare Offer signature, so a target that refused can present nothing.
    fn offer_check(&self, o: &CommittedLink, ch: &AuthorityChanged) -> OfferCheck {
        let h = &o.header;
        let shaped = h.entity == ch.entity
            && h.epoch.get().checked_add(1) == Some(ch.epoch.get())
            && h.target.cell == ch.holder.cell
            && h.target.lease_epoch <= ch.holder.lease_epoch
            && ch.previous == Some(h.source.cell);
        if !shaped {
            return OfferCheck::Invalid;
        }
        let verified = match self.leases.holder_at(h.source.cell, h.source.lease_epoch) {
            None => return OfferCheck::UnknownLease,
            Some(holder) if holder != o.signer => false,
            Some(_) => self.peers.get(o.signer).is_some_and(|k| {
                vn_repl::authority::ed25519::verify(&k, &h.commit_digest(), &o.commit)
            }),
        };
        if !verified {
            return OfferCheck::Invalid;
        }
        // W6code-20: the Commit names the holder's lease or an earlier lease of the **same continuity** (keyframes
        // after a planned migration restate the link); an earlier lease from before a fence is another holder's.
        if self.leases.serves(h.target, ch.holder) {
            OfferCheck::Valid
        } else {
            OfferCheck::StaleTarget
        }
    }

    fn resolve_ok(&self, r: &Resolve, entity: EntityId, holder: CellLeaseToken) -> bool {
        // The winner lease: the holder's, or an earlier one of its continuity (brief §3.2 item 6, as for links).
        r.body.entity == entity
            && self.leases.serves(r.body.winner, holder)
            && self.peers.get(self.cm).is_some_and(|k| {
                vn_repl::authority::ed25519::verify(&k, &r.body.digest(), &r.signature)
            })
    }
}

impl StreamDecoder {
    /// A decoder using the workers' quantisation.
    pub fn new(quant: KinematicQuant) -> Self {
        Self {
            quant,
            mirrors: HashMap::new(),
            stats: StreamStats::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> StreamStats {
        self.stats
    }

    /// Forgets a Cell's stream (unsubscribed, lease changed).
    pub fn forget(&mut self, cell: CellId) {
        self.mirrors.remove(&cell);
    }

    /// Cells with a mirror.
    pub fn cells(&self) -> impl Iterator<Item = &CellId> {
        self.mirrors.keys()
    }

    fn kin(&self, q: &vn_repl::QuantKin) -> Kinematics {
        self.quant.dequantize(q)
    }

    /// Verifies and converts one authority change; `None` (counted) if its link does not verify.
    fn change(
        &mut self,
        ch: &AuthorityChanged,
        keys: &LinkKeys<'_>,
        accepted: &mut Accepted,
    ) -> Option<GwChanged> {
        if let AuthorityLink::Committed(o) = &ch.link {
            match keys.offer_check(o, ch) {
                OfferCheck::UnknownLease => {
                    // Not verifiable here (the source lease predates what this edge saw): dropped silently, so the
                    // gateway sees a gap and fetches the signed record.
                    self.stats.unknown_leases = self.stats.unknown_leases.saturating_add(1);
                    return None;
                }
                OfferCheck::StaleTarget => {
                    // W6code-20: a real Commit, but for an earlier holder of this Cell (another continuity): a gap.
                    self.stats.stale_targets = self.stats.stale_targets.saturating_add(1);
                    return None;
                }
                OfferCheck::Valid | OfferCheck::Invalid => {}
            }
        }
        let link = match &ch.link {
            AuthorityLink::Committed(o) if keys.offer_check(o, ch) == OfferCheck::Valid => {
                // The gateway shim's Offer link carries the verified Commit signature (one signing scheme).
                accepted.offer(ch.entity, ch.epoch, o.commit.0);
                GwLink::Offer(OfferLink {
                    source_lease_epoch: o.header.source.lease_epoch,
                    decision: o.header.decision.map(|d| GwDecision(d.get())),
                    sig: o.commit.0,
                })
            }
            AuthorityLink::Resolve(r) if keys.resolve_ok(r, ch.entity, ch.holder) => {
                accepted.resolve(r.signature.0);
                GwLink::Resolve(ResolveClaim {
                    entity: r.body.entity,
                    epoch: r.body.epoch,
                    winner: r.body.winner.cell,
                    winner_lease_epoch: r.body.winner.lease_epoch,
                    decision: GwDecision(r.body.decision.get()),
                    sig: r.signature.0,
                })
            }
            // Decision links need the signed decision stream (TODO(M2), none in M1); a failing link is dropped.
            _ => {
                self.stats.bad_links = self.stats.bad_links.saturating_add(1);
                tracing::warn!(target: "security", r#type = "repl.pair_violation", action = "drop", entity = ch.entity.get(), "authority link failed verification at the edge");
                return None;
            }
        };
        Some(GwChanged {
            entity: ch.entity,
            epoch: ch.epoch,
            holder: ch.holder.cell,
            previous: ch.previous.unwrap_or(ch.holder.cell),
            position: ch.position,
            tick: ch.tick,
            link,
        })
    }

    fn mirror_for(&mut self, cell: CellId, lease: LeaseEpoch) -> &mut StreamMirror {
        self.mirrors
            .entry(cell)
            .or_insert_with(|| StreamMirror::new(cell, lease, MAX_MIRROR_ENTITIES))
    }

    /// Applies one delta from `sender` (the node holding the Cell, by its certificate).
    pub fn on_delta(
        &mut self,
        d: &CellDelta,
        sender: NodeId,
        keys: &LinkKeys<'_>,
        accepted: &mut Accepted,
    ) -> Result<CellDeltaIn, NeedResync> {
        let m = self.mirror_for(d.cell, d.lease_epoch);
        // Note what was known before the frame (new entities become spawns, metadata changes become updates).
        let mut before: Vec<(EntityId, Option<Option<EntityMeta>>)> =
            Vec::with_capacity(d.upserts.len());
        for u in d.upserts.iter() {
            let prev = m
                .entities()
                .get(&u.entity)
                .map(|e| EntityMeta::find(&e.components));
            before.push((u.entity, prev));
        }
        match m.apply_delta(d) {
            Ok(_) => {}
            Err(MirrorError::WrongStream) => {
                // Another lease than the mirror's (the Cell moved): start over from a keyframe.
                self.stats.foreign = self.stats.foreign.saturating_add(1);
                self.mirrors.remove(&d.cell);
                return Err(NeedResync(d.cell));
            }
            Err(_) => {
                self.stats.resyncs = self.stats.resyncs.saturating_add(1);
                return Err(NeedResync(d.cell));
            }
        }
        self.stats.deltas = self.stats.deltas.saturating_add(1);
        let mut authority = Vec::with_capacity(d.authority.len());
        for ch in d.authority.iter() {
            if let Some(c) = self.change(ch, keys, accepted) {
                authority.push(c);
            }
        }
        let mut spawns = Vec::new();
        let mut updates = Vec::with_capacity(d.upserts.len());
        let Some(m) = self.mirrors.get(&d.cell) else {
            return Err(NeedResync(d.cell));
        };
        let mut no_meta = 0u64;
        for (entity, prev) in before {
            let Some(cur) = m.entities().get(&entity) else {
                continue;
            };
            let k = self.quant.dequantize(&cur.kin);
            let meta = EntityMeta::find(&cur.components);
            match (prev, meta) {
                (None, Some(meta)) => {
                    let epoch = d
                        .authority
                        .iter()
                        .find(|c| c.entity == entity)
                        .map_or(meta.authority_epoch, |c| c.epoch);
                    spawns.push(spawn_in(entity, epoch, &meta, &k));
                }
                (None, None) => no_meta = no_meta.saturating_add(1),
                (Some(prev), meta) => {
                    let (owner, ownership_epoch) = match (prev, meta) {
                        (Some(p), Some(n)) => (
                            (p.owner != n.owner).then_some(n.owner),
                            (p.ownership_epoch != n.ownership_epoch).then_some(n.ownership_epoch),
                        ),
                        (None, Some(n)) => (Some(n.owner), Some(n.ownership_epoch)),
                        _ => (None, None),
                    };
                    if owner.is_some() || ownership_epoch.is_some() {
                        tracing::debug!(entity = %entity, cell = %d.cell, prev = ?prev, now = ?meta, "edge: ownership metadata changed");
                    }
                    updates.push(UpdateIn {
                        entity,
                        position: k.pos,
                        velocity: k.vel,
                        heading: heading_of(k.yaw),
                        owner,
                        ownership_epoch,
                    });
                }
            }
        }
        self.stats.no_meta = self.stats.no_meta.saturating_add(no_meta);
        Ok(CellDeltaIn {
            sender: CellLeaseToken {
                cell: d.cell,
                lease_epoch: d.lease_epoch,
            },
            sender_node: sender,
            tick: d.tick,
            spawns,
            updates,
            despawns: d.removed.as_slice().to_vec(),
            authority,
        })
    }

    /// Applies a keyframe (RESYNC): every entry is (re-)spawned, entities no longer present are despawned.
    pub fn on_keyframe(
        &mut self,
        k: &Keyframe,
        sender: NodeId,
        keys: &LinkKeys<'_>,
        accepted: &mut Accepted,
    ) -> Result<CellDeltaIn, NeedResync> {
        let m = self.mirror_for(k.cell, k.lease_epoch);
        let old: Vec<EntityId> = m.entities().keys().copied().collect();
        if m.apply_keyframe(k).is_err() {
            self.stats.foreign = self.stats.foreign.saturating_add(1);
            self.mirrors.remove(&k.cell);
            return Err(NeedResync(k.cell));
        }
        self.stats.keyframes = self.stats.keyframes.saturating_add(1);
        let holder = CellLeaseToken {
            cell: k.cell,
            lease_epoch: k.lease_epoch,
        };
        let mut authority = Vec::new();
        for e in k.entries.iter() {
            if let (Some(_), Some(link)) = (e.previous, e.link) {
                let ch = AuthorityChanged {
                    entity: e.entity,
                    epoch: e.epoch,
                    holder,
                    previous: e.previous,
                    position: self.kin(&e.kin).pos,
                    tick: k.tick,
                    link,
                };
                if let Some(c) = self.change(&ch, keys, accepted) {
                    authority.push(c);
                }
            }
        }
        let Some(m) = self.mirrors.get(&k.cell) else {
            return Err(NeedResync(k.cell));
        };
        let mut spawns = Vec::with_capacity(k.entries.len());
        let mut no_meta = 0u64;
        for e in k.entries.iter() {
            let Some(cur) = m.entities().get(&e.entity) else {
                continue;
            };
            let kin = self.quant.dequantize(&cur.kin);
            match EntityMeta::find(&cur.components) {
                Some(meta) => spawns.push(spawn_in(e.entity, e.epoch, &meta, &kin)),
                None => no_meta = no_meta.saturating_add(1),
            }
        }
        self.stats.no_meta = self.stats.no_meta.saturating_add(no_meta);
        let despawns = old
            .into_iter()
            .filter(|e| !m.entities().contains_key(e))
            .collect();
        Ok(CellDeltaIn {
            sender: holder,
            sender_node: sender,
            tick: k.tick,
            spawns,
            updates: Vec::new(),
            despawns,
            authority,
        })
    }
}

fn spawn_in(
    entity: EntityId,
    epoch: vn_types::AuthorityEpoch,
    meta: &EntityMeta,
    k: &Kinematics,
) -> SpawnIn {
    SpawnIn {
        entity,
        epoch,
        archetype: meta.archetype,
        position: k.pos,
        velocity: k.vel,
        heading: heading_of(k.yaw),
        flags: EntityFlags {
            player: meta.controller.is_some(),
            ..EntityFlags::default()
        },
        controller: meta.controller,
        owner: meta.owner,
        ownership_epoch: meta.ownership_epoch,
    }
}

/// The gateway's OWNER record (its wire quantisation, `GatewayConfig::kin_quant`) as the bus `Kinematics` bytes
/// `ClientItem::OwnerUpdate.record` carries (`vn_types::codec`), or `None` if it does not decode (untrusted input:
/// the gateway validated the envelope, the Cell validates the motion).
pub fn owner_record_to_bus(gateway_quant: &KinematicQuant, record: &[u8]) -> Option<Vec<u8>> {
    let mut r = vn_repl::bits::BitReader::new(record);
    let q = vn_repl::delta::decode_kin_delta(&mut r, gateway_quant, None).ok()?;
    r.finish().ok()?;
    let k = gateway_quant.dequantize(&q);
    if !k.is_finite() {
        return None;
    }
    vn_types::codec::encode_to_vec(&k, 64).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_repl::authority::OfferHeader;
    use vn_repl::authority::ed25519::Ed25519Signer;
    use vn_repl::stream::KeyframeEntry;
    use vn_types::{AuthorityEpoch, BoundedVec, Tick, Vec3};

    const X: CellId = CellId::new(1);
    const Y: CellId = CellId::new(2);
    const NODE_X: NodeId = NodeId::new(11);
    const NODE_Y: NodeId = NodeId::new(12);

    fn lease(cell: CellId) -> CellLeaseToken {
        CellLeaseToken {
            cell,
            lease_epoch: LeaseEpoch::new(1),
        }
    }

    /// Y's keyframe carrying `e` at epoch 2 with a committed link `{source X@1, target Y}` committed by `signer`.
    fn keyframe(quant: &KinematicQuant, e: EntityId, signer: &Ed25519Signer) -> Keyframe {
        keyframe_with(quant, e, |h| h.commit(signer))
    }

    fn keyframe_with(
        quant: &KinematicQuant,
        e: EntityId,
        link: impl Fn(OfferHeader) -> vn_repl::CommittedLink,
    ) -> Keyframe {
        let header = OfferHeader {
            entity: e,
            epoch: AuthorityEpoch::new(1),
            source: lease(X),
            target: lease(Y),
            decision: None,
            attempt: 1,
        };
        let offer = link(header);
        let kin = Kinematics {
            pos: Vec3::new(10.0, 10.0, 0.0),
            vel: Vec3::ZERO,
            yaw: 0.0,
            flags: 0,
        };
        Keyframe {
            cell: Y,
            lease_epoch: LeaseEpoch::new(1),
            tick: Tick::new(5),
            entries: BoundedVec::new(vec![KeyframeEntry {
                entity: e,
                epoch: AuthorityEpoch::new(2),
                previous: Some(X),
                link: Some(AuthorityLink::Committed(offer)),
                kin: quant.quantize(&kin).unwrap(),
                components: BoundedVec::default(),
            }])
            .unwrap(),
        }
    }

    /// T4code-4 regression: a Byzantine worker Y adjacent to X publishes `AuthorityChanged{e, k+1, holder=Y,
    /// previous=X}` with an Offer `{source=X, target=Y}` signed by **Y's own** certificate key. Before the fix the edge
    /// verified the signature against whatever node the Offer named as signer and handed the link to the gateway as
    /// valid; now only the holder of the source lease X@1 can sign it.
    #[test]
    fn a_self_signed_offer_link_is_refused_at_the_edge() {
        let quant = KinematicQuant::standard(0.0, 0.0).unwrap();
        let peers = PeerKeys::new();
        let x = Ed25519Signer::from_secret(NODE_X, [1; 32]);
        let y = Ed25519Signer::from_secret(NODE_Y, [2; 32]);
        assert!(peers.insert(NODE_X, x.public()));
        assert!(peers.insert(NODE_Y, y.public()));
        let mut leases = LeaseHistory::new();
        leases.note(X, LeaseEpoch::new(1), NODE_X, LeaseEpoch::new(1));
        leases.note(Y, LeaseEpoch::new(1), NODE_Y, LeaseEpoch::new(1));
        let keys = LinkKeys {
            peers: &peers,
            cm: NodeId::new(1),
            leases: &leases,
        };
        let e = EntityId::new(42).unwrap();

        // The forged link: a bus peer's valid signature, but not the source lease's holder.
        let mut dec = StreamDecoder::new(quant);
        let mut acc = Accepted::default();
        let out = dec
            .on_keyframe(&keyframe(&quant, e, &y), NODE_Y, &keys, &mut acc)
            .unwrap();
        assert!(
            out.authority.is_empty(),
            "the self-signed link reaches the gateway"
        );
        assert_eq!(dec.stats().bad_links, 1);

        // The honest link: signed by X's holder.
        let mut dec = StreamDecoder::new(quant);
        let mut acc = Accepted::default();
        let out = dec
            .on_keyframe(&keyframe(&quant, e, &x), NODE_Y, &keys, &mut acc)
            .unwrap();
        assert_eq!(out.authority.len(), 1, "the honest link is handed on");
        assert_eq!(dec.stats().bad_links, 0);

        // A source lease this edge never saw: dropped without a security event (the gateway fetches).
        let empty = LeaseHistory::new();
        let keys = LinkKeys {
            leases: &empty,
            ..keys
        };
        let mut dec = StreamDecoder::new(quant);
        let mut acc = Accepted::default();
        let out = dec
            .on_keyframe(&keyframe(&quant, e, &x), NODE_Y, &keys, &mut acc)
            .unwrap();
        assert!(out.authority.is_empty());
        assert_eq!((dec.stats().bad_links, dec.stats().unknown_leases), (0, 1));
    }

    /// ADR-0003 rev 4.2 §3.2 items 6-7 (trace b1 at the edge): a target that refused X's Offer holds only the Offer
    /// signature. Put in the Commit slot, or replaced by a random signature, it never verifies as a Commit (other
    /// domain), so the edge hands nothing to the gateway and counts a bad link; only X's real Commit passes.
    #[test]
    fn an_offer_signature_in_the_commit_slot_is_refused_at_the_edge() {
        let quant = KinematicQuant::standard(0.0, 0.0).unwrap();
        let peers = PeerKeys::new();
        let x = Ed25519Signer::from_secret(NODE_X, [1; 32]);
        assert!(peers.insert(NODE_X, x.public()));
        let mut leases = LeaseHistory::new();
        leases.note(X, LeaseEpoch::new(1), NODE_X, LeaseEpoch::new(1));
        leases.note(Y, LeaseEpoch::new(1), NODE_Y, LeaseEpoch::new(1));
        let keys = LinkKeys {
            peers: &peers,
            cm: NodeId::new(1),
            leases: &leases,
        };
        let e = EntityId::new(42).unwrap();
        let forged: [&dyn Fn(OfferHeader) -> vn_repl::CommittedLink; 2] = [
            &|h: OfferHeader| {
                let o = h.sign(&x);
                vn_repl::CommittedLink {
                    header: h,
                    signer: o.signer,
                    commit: o.signature,
                }
            },
            &|h: OfferHeader| vn_repl::CommittedLink {
                header: h,
                signer: NODE_X,
                commit: vn_repl::Signature64([7; 64]),
            },
        ];
        for f in forged {
            let mut dec = StreamDecoder::new(quant);
            let mut acc = Accepted::default();
            let out = dec
                .on_keyframe(&keyframe_with(&quant, e, f), NODE_Y, &keys, &mut acc)
                .unwrap();
            assert!(
                out.authority.is_empty(),
                "an uncommitted link reached the gateway"
            );
            assert_eq!(dec.stats().bad_links, 1);
        }
        let mut dec = StreamDecoder::new(quant);
        let mut acc = Accepted::default();
        let out = dec
            .on_keyframe(&keyframe(&quant, e, &x), NODE_Y, &keys, &mut acc)
            .unwrap();
        assert_eq!(out.authority.len(), 1, "the real Commit is handed on");
    }

    /// W6code-20: the edge took a Commit naming **any** earlier target lease of the holder's Cell. Now the target lease
    /// must serve the announcing holder: the same lease, or an earlier one of the same continuity (a planned migration;
    /// keyframes restate the link). Y re-granted at lease 2 after a fence (continuity 2) restating X's Commit to Y@1:
    /// another holder's link, dropped without an event (a gap: the gateway fetches). Y at lease 2 after a planned
    /// migration (continuity 1): the same link is handed on.
    #[test]
    fn a_commit_for_an_earlier_holder_of_the_cell_is_not_accepted_at_the_edge() {
        let quant = KinematicQuant::standard(0.0, 0.0).unwrap();
        let peers = PeerKeys::new();
        let x = Ed25519Signer::from_secret(NODE_X, [1; 32]);
        assert!(peers.insert(NODE_X, x.public()));
        let e = EntityId::new(42).unwrap();
        // The keyframe of Y at lease 2, restating X's committed link to Y@1.
        let mut k = keyframe(&quant, e, &x);
        k.lease_epoch = LeaseEpoch::new(2);
        for (continuity, handed_on) in [(2, false), (1, true)] {
            let mut leases = LeaseHistory::new();
            leases.note(X, LeaseEpoch::new(1), NODE_X, LeaseEpoch::new(1));
            leases.note(Y, LeaseEpoch::new(1), NODE_Y, LeaseEpoch::new(1));
            leases.note(Y, LeaseEpoch::new(2), NODE_Y, LeaseEpoch::new(continuity));
            let keys = LinkKeys {
                peers: &peers,
                cm: NodeId::new(1),
                leases: &leases,
            };
            let mut dec = StreamDecoder::new(quant);
            let mut acc = Accepted::default();
            let out = dec.on_keyframe(&k, NODE_Y, &keys, &mut acc).unwrap();
            assert_eq!(
                out.authority.len(),
                usize::from(handed_on),
                "continuity {continuity}"
            );
            let s = dec.stats();
            assert_eq!(
                s.bad_links, 0,
                "no security event (continuity {continuity})"
            );
            assert_eq!(s.stale_targets, u64::from(!handed_on));
        }
    }

    #[test]
    fn lease_history_is_bounded_and_first_holder_wins() {
        let mut h = LeaseHistory::new();
        for e in 1..=(LEASE_HISTORY as u32 + 4) {
            h.note(X, LeaseEpoch::new(e), NodeId::new(e), LeaseEpoch::new(e));
        }
        assert_eq!(h.holder_at(X, LeaseEpoch::new(1)), None, "oldest evicted");
        let last = LeaseEpoch::new(LEASE_HISTORY as u32 + 4);
        assert_eq!(
            h.holder_at(X, last),
            Some(NodeId::new(LEASE_HISTORY as u32 + 4))
        );
        h.note(X, last, NodeId::new(99), last);
        assert_eq!(
            h.holder_at(X, last),
            Some(NodeId::new(LEASE_HISTORY as u32 + 4))
        );
        assert_eq!(h.holder_at(Y, last), None);
    }

    #[test]
    fn owner_records_keep_position_and_velocity() {
        let q = vn_gateway::GatewayConfig::new(NodeId::new(1), vn_types::WorldId::new(1)).kin_quant;
        let k = Kinematics {
            pos: Vec3::new(1234.5, -2048.25, 31.0),
            vel: Vec3::new(25.0, -3.5, 0.25),
            yaw: 1.0,
            flags: 0,
        };
        let qk = q.quantize(&k).unwrap();
        let rec = vn_gateway::encode::canonical_record(&q, &qk);
        let bus = owner_record_to_bus(&q, &rec).unwrap();
        let back: Kinematics = vn_types::codec::decode_exact(&bus).unwrap();
        assert!((back.pos.x - k.pos.x).abs() < 0.1 && (back.pos.y - k.pos.y).abs() < 0.1);
        assert!((back.vel.x - k.vel.x).abs() < 0.5, "vel {:?}", back.vel);
        assert!((back.vel.y - k.vel.y).abs() < 0.5, "vel {:?}", back.vel);
        assert!(owner_record_to_bus(&q, &rec[..rec.len() - 1]).is_none());
        assert!(owner_record_to_bus(&q, &[]).is_none());
    }
}
