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

use std::collections::HashMap;

use vn_bus::PeerKeys;
use vn_cell_worker::meta::EntityMeta;
use vn_gateway::authority::{
    AuthorityChanged as GwChanged, AuthorityLink as GwLink, DecisionId as GwDecision, OfferLink,
    ResolveClaim,
};
use vn_gateway::mirror::{CellDeltaIn, EntityFlags, SpawnIn, UpdateIn};
use vn_repl::authority::{AuthorityChanged, AuthorityLink, Resolve, SignedOffer};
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

/// What the verifier needs to check links: the bus's certificate keys and the cell manager's node.
#[derive(Debug, Clone, Copy)]
pub struct LinkKeys<'a> {
    /// Peer certificate keys (Offer signers).
    pub peers: &'a PeerKeys,
    /// The cell manager (Resolve signer).
    pub cm: NodeId,
}

impl LinkKeys<'_> {
    fn offer_ok(&self, o: &SignedOffer, ch: &AuthorityChanged) -> bool {
        let h = &o.header;
        h.entity == ch.entity
            && h.epoch.get().checked_add(1) == Some(ch.epoch.get())
            && h.target == ch.holder.cell
            && ch.previous == Some(h.source.cell)
            && self
                .peers
                .get(o.signer)
                .is_some_and(|k| vn_repl::authority::ed25519::verify(&k, &h.digest(), &o.signature))
    }

    fn resolve_ok(&self, r: &Resolve, entity: EntityId, holder: CellLeaseToken) -> bool {
        r.body.entity == entity
            && r.body.winner == holder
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
        let link = match &ch.link {
            AuthorityLink::Offer(o) if keys.offer_ok(o, ch) => {
                accepted.offer(ch.entity, ch.epoch, o.signature.0);
                GwLink::Offer(OfferLink {
                    source_lease_epoch: o.header.source.lease_epoch,
                    decision: o.header.decision.map(|d| GwDecision(d.get())),
                    sig: o.signature.0,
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
    use vn_types::Vec3;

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
