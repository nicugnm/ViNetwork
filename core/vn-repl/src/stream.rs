// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Cell → subscriber stream: one delta per (cell, tick), keyframes and RESYNC (ADR-0002 §D9, contracts B3).
//!
//! The bus link is per-pair FIFO and at-most-once on link failure, with bounded queues (B3). A Cell publishes one
//! [`CellDelta`] per tick to each subscriber (gateways, neighbour Cells). A subscriber more than **3 ticks** behind
//! (its outbound queue holds more than 3 undelivered deltas) gets **RESYNC**: the queue is dropped and the next frame
//! is a [`Keyframe`] of the Cell's current state, whose entries carry `(entity, epoch, holder, previous, link)` so the
//! receiver re-checks authority with the A3 rules ([`crate::authority::AuthorityView::on_keyframe_entry`]).
//!
//! - [`StreamOutbox`] is the publisher side for one subscriber.
//! - [`StreamMirror`] is the subscriber side: it applies frames in order and reports [`MirrorError::NeedResync`] on
//!   any discontinuity, so a lost frame is never silently papered over.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use vn_types::{
    AuthorityEpoch, BoundedVec, CellId, Decode, DecodeError, Encode, EncodeError, EntityId,
    LeaseEpoch, Reader, Tick, Writer,
};

use crate::authority::{AuthorityChanged, AuthorityLink};
use crate::record::ComponentValue;
use crate::schema::{KIN_FIELDS, MAX_COMPONENTS, QuantKin};

/// Most entity entries in one frame. `[INVENTED]` bound (a hot Cell at 600 player-equivalents stays far below).
pub const MAX_FRAME_ENTITIES: usize = 8192;
/// Most `AuthorityChanged` entries per delta. `[INVENTED]`.
pub const MAX_FRAME_AUTHORITY: usize = 1024;
/// Hard cap on one encoded frame (bytes). `[INVENTED]` (ADR-0002 §D9 frames are large TCP batches).
pub const MAX_FRAME_BYTES: usize = 4 << 20;
/// Subscribers more than this many ticks behind are resynced (ADR-0002 §D9).
pub const RESYNC_LAG_TICKS: usize = 3;

/// A changed entity in a delta: the mask of kinematic fields present and their values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityUpdate {
    /// The entity.
    pub entity: EntityId,
    /// Fields present (bit *i* = [`crate::schema::KinField`] *i*); `0xFF` for an entity new to the stream.
    pub mask: u8,
    /// Field values (only masked fields are meaningful and encoded).
    pub kin: QuantKin,
    /// Changed components (full values, per-key version).
    pub components: BoundedVec<ComponentValue, MAX_COMPONENTS>,
}

impl Encode for EntityUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        w.write_u8(self.mask)?;
        for (i, v) in self.kin.0.iter().enumerate() {
            if self.mask & (1u8 << i) != 0 {
                w.write_varint_u64(u64::from(*v))?;
            }
        }
        self.components.encode(w)
    }
}
impl<'de> Decode<'de> for EntityUpdate {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let entity = EntityId::decode(r)?;
        let mask = r.read_u8()?;
        let mut kin = QuantKin::default();
        for (i, v) in kin.0.iter_mut().enumerate().take(KIN_FIELDS) {
            if mask & (1u8 << i) != 0 {
                *v = r.read_varint_u32()?;
            }
        }
        Ok(Self {
            entity,
            mask,
            kin,
            components: BoundedVec::decode(r)?,
        })
    }
}

/// One tick of one Cell's stream.
#[derive(Debug, Clone, PartialEq)]
pub struct CellDelta {
    /// The publishing Cell.
    pub cell: CellId,
    /// Its lease epoch (B7).
    pub lease_epoch: LeaseEpoch,
    /// This frame's tick.
    pub tick: Tick,
    /// The tick of the previous frame on this stream (the delta applies only on top of it).
    pub prev_tick: Tick,
    /// Changed or new entities.
    pub upserts: BoundedVec<EntityUpdate, MAX_FRAME_ENTITIES>,
    /// Entities that left the stream (handed off, despawned, out of the Cell).
    pub removed: BoundedVec<EntityId, MAX_FRAME_ENTITIES>,
    /// Authority changes this tick (A3).
    pub authority: BoundedVec<AuthorityChanged, MAX_FRAME_AUTHORITY>,
}

impl Encode for CellDelta {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.lease_epoch.encode(w)?;
        self.tick.encode(w)?;
        self.prev_tick.encode(w)?;
        self.upserts.encode(w)?;
        self.removed.encode(w)?;
        self.authority.encode(w)
    }
}
impl<'de> Decode<'de> for CellDelta {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode(r)?,
            lease_epoch: LeaseEpoch::decode(r)?,
            tick: Tick::decode(r)?,
            prev_tick: Tick::decode(r)?,
            upserts: BoundedVec::decode(r)?,
            removed: BoundedVec::decode(r)?,
            authority: BoundedVec::decode(r)?,
        })
    }
}

/// One entity in a keyframe: full state plus the authority fields of `AuthorityChanged` (A3).
#[derive(Debug, Clone, PartialEq)]
pub struct KeyframeEntry {
    /// The entity.
    pub entity: EntityId,
    /// Its authority epoch.
    pub epoch: AuthorityEpoch,
    /// The previous holder, if the entity arrived by transfer.
    pub previous: Option<CellId>,
    /// The inbound link, if any (needed by receivers that missed the transfer).
    pub link: Option<AuthorityLink>,
    /// Full kinematic state.
    pub kin: QuantKin,
    /// Full components.
    pub components: BoundedVec<ComponentValue, MAX_COMPONENTS>,
}

impl Encode for KeyframeEntry {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.entity.encode(w)?;
        self.epoch.encode(w)?;
        self.previous.encode(w)?;
        self.link.encode(w)?;
        for v in &self.kin.0 {
            w.write_varint_u64(u64::from(*v))?;
        }
        self.components.encode(w)
    }
}
impl<'de> Decode<'de> for KeyframeEntry {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let entity = EntityId::decode(r)?;
        let epoch = AuthorityEpoch::decode(r)?;
        let previous = Option::<CellId>::decode(r)?;
        let link = Option::<AuthorityLink>::decode(r)?;
        let mut kin = QuantKin::default();
        for v in kin.0.iter_mut() {
            *v = r.read_varint_u32()?;
        }
        Ok(Self {
            entity,
            epoch,
            previous,
            link,
            kin,
            components: BoundedVec::decode(r)?,
        })
    }
}

/// A full snapshot of one Cell's stream at `tick` (RESYNC).
#[derive(Debug, Clone, PartialEq)]
pub struct Keyframe {
    /// The publishing Cell.
    pub cell: CellId,
    /// Its lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// The tick the keyframe reflects; the next delta has `prev_tick == tick`.
    pub tick: Tick,
    /// Every entity on the stream.
    pub entries: BoundedVec<KeyframeEntry, MAX_FRAME_ENTITIES>,
}

impl Encode for Keyframe {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.cell.encode(w)?;
        self.lease_epoch.encode(w)?;
        self.tick.encode(w)?;
        self.entries.encode(w)
    }
}
impl<'de> Decode<'de> for Keyframe {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode(r)?,
            lease_epoch: LeaseEpoch::decode(r)?,
            tick: Tick::decode(r)?,
            entries: BoundedVec::decode(r)?,
        })
    }
}

/// A stream frame.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamFrame {
    /// A per-tick delta.
    Delta(Arc<CellDelta>),
    /// A keyframe.
    Keyframe(Arc<Keyframe>),
}

/// What the publisher should send next to one subscriber.
#[derive(Debug, Clone, PartialEq)]
pub enum Outgoing {
    /// The next queued delta.
    Delta(Arc<CellDelta>),
    /// The subscriber fell behind or asked: build and send a keyframe of the current state.
    Resync,
}

/// Publisher-side bounded queue for one subscriber.
#[derive(Debug, Clone, Default)]
pub struct StreamOutbox {
    queue: VecDeque<Arc<CellDelta>>,
    resync: bool,
    resyncs: u64,
}

impl StreamOutbox {
    /// A new outbox; the first frame is a keyframe.
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            resync: true,
            resyncs: 0,
        }
    }
    /// Queues this tick's delta. Returns `false` if the subscriber is (now) waiting for a keyframe instead.
    pub fn push(&mut self, d: Arc<CellDelta>) -> bool {
        if self.resync {
            return false;
        }
        self.queue.push_back(d);
        if self.queue.len() > RESYNC_LAG_TICKS {
            self.queue.clear();
            self.resync = true;
            self.resyncs = self.resyncs.saturating_add(1);
            return false;
        }
        true
    }
    /// The subscriber asked for a keyframe (it detected a discontinuity).
    pub fn request_resync(&mut self) {
        self.queue.clear();
        if !self.resync {
            self.resync = true;
            self.resyncs = self.resyncs.saturating_add(1);
        }
    }
    /// The next frame to send when the link is writable.
    pub fn pop(&mut self) -> Option<Outgoing> {
        if self.resync {
            self.resync = false;
            return Some(Outgoing::Resync);
        }
        self.queue.pop_front().map(Outgoing::Delta)
    }
    /// Undelivered deltas.
    pub fn lag(&self) -> usize {
        self.queue.len()
    }
    /// RESYNCs triggered so far (metric).
    pub fn resyncs(&self) -> u64 {
        self.resyncs
    }
    /// True if a keyframe is pending.
    pub fn resync_pending(&self) -> bool {
        self.resync
    }
}

/// A subscriber-side frame could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MirrorError {
    /// A discontinuity: request RESYNC from the publisher.
    #[error("stream discontinuity ({0}); RESYNC needed")]
    NeedResync(&'static str),
    /// The frame is for another Cell or an older lease.
    #[error("frame for another cell or lease")]
    WrongStream,
    /// Applying the frame would exceed the entity bound.
    #[error("mirror full")]
    Full,
}

/// One mirrored entity.
#[derive(Debug, Clone, PartialEq)]
pub struct MirrorEntity {
    /// Kinematic state.
    pub kin: QuantKin,
    /// Components by id.
    pub components: Vec<ComponentValue>,
}

/// Subscriber-side mirror of one Cell's stream (no authority: A2).
#[derive(Debug, Clone)]
pub struct StreamMirror {
    cell: CellId,
    lease_epoch: LeaseEpoch,
    last_tick: Option<Tick>,
    entities: HashMap<EntityId, MirrorEntity>,
    max_entities: usize,
}

impl StreamMirror {
    /// A mirror of `cell` at `lease_epoch` that holds at most `max_entities`.
    pub fn new(cell: CellId, lease_epoch: LeaseEpoch, max_entities: usize) -> Self {
        Self {
            cell,
            lease_epoch,
            last_tick: None,
            entities: HashMap::new(),
            max_entities,
        }
    }
    /// The mirrored entities.
    pub fn entities(&self) -> &HashMap<EntityId, MirrorEntity> {
        &self.entities
    }
    /// The last applied tick.
    pub fn last_tick(&self) -> Option<Tick> {
        self.last_tick
    }
    /// Re-targets the mirror after a lease change (the next frame must be a keyframe).
    pub fn rebind(&mut self, lease_epoch: LeaseEpoch) {
        self.lease_epoch = lease_epoch;
        self.last_tick = None;
        self.entities.clear();
    }

    /// Applies a delta. The authority entries are returned to the caller for the A3 checks.
    pub fn apply_delta<'a>(
        &mut self,
        d: &'a CellDelta,
    ) -> Result<&'a [AuthorityChanged], MirrorError> {
        if d.cell != self.cell || d.lease_epoch != self.lease_epoch {
            return Err(MirrorError::WrongStream);
        }
        match self.last_tick {
            Some(t) if t == d.prev_tick && d.tick > t => {}
            Some(_) => return Err(MirrorError::NeedResync("tick gap")),
            None => return Err(MirrorError::NeedResync("no keyframe yet")),
        }
        // Validate before mutating, so a refused frame leaves the mirror unchanged.
        let mut new = 0usize;
        for u in d.upserts.iter() {
            if !self.entities.contains_key(&u.entity) {
                if u.mask != u8::MAX {
                    return Err(MirrorError::NeedResync("partial update of unknown entity"));
                }
                new = new.saturating_add(1);
            }
        }
        if self.entities.len().saturating_add(new) > self.max_entities {
            return Err(MirrorError::Full);
        }
        for id in d.removed.iter() {
            self.entities.remove(id);
        }
        for u in d.upserts.iter() {
            let e = self
                .entities
                .entry(u.entity)
                .or_insert_with(|| MirrorEntity {
                    kin: QuantKin::default(),
                    components: Vec::new(),
                });
            for (i, (dst, src)) in e.kin.0.iter_mut().zip(u.kin.0.iter()).enumerate() {
                if u.mask & (1u8 << i) != 0 {
                    *dst = *src;
                }
            }
            for c in u.components.iter() {
                match e.components.binary_search_by_key(&c.id, |x| x.id) {
                    Ok(i) => {
                        if let Some(slot) = e.components.get_mut(i) {
                            *slot = c.clone();
                        }
                    }
                    Err(i) => {
                        if e.components.len() < MAX_COMPONENTS {
                            e.components.insert(i, c.clone());
                        }
                    }
                }
            }
        }
        self.last_tick = Some(d.tick);
        Ok(d.authority.as_slice())
    }

    /// Replaces the mirror with a keyframe.
    pub fn apply_keyframe(&mut self, k: &Keyframe) -> Result<(), MirrorError> {
        if k.cell != self.cell || k.lease_epoch < self.lease_epoch {
            return Err(MirrorError::WrongStream);
        }
        if k.entries.len() > self.max_entities {
            return Err(MirrorError::Full);
        }
        self.lease_epoch = k.lease_epoch;
        self.entities.clear();
        for e in k.entries.iter() {
            let mut components: Vec<ComponentValue> = e.components.as_slice().to_vec();
            components.sort_by_key(|c| c.id);
            components.dedup_by_key(|c| c.id);
            self.entities.insert(
                e.entity,
                MirrorEntity {
                    kin: e.kin,
                    components,
                },
            );
        }
        self.last_tick = Some(k.tick);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vn_types::codec::{decode_exact, encode_to_vec};

    fn eid(n: u64) -> EntityId {
        EntityId::new(n).unwrap()
    }

    fn delta(prev: u64, tick: u64, ups: Vec<EntityUpdate>, removed: Vec<EntityId>) -> CellDelta {
        CellDelta {
            cell: CellId::new(1),
            lease_epoch: LeaseEpoch::new(1),
            tick: Tick::new(tick),
            prev_tick: Tick::new(prev),
            upserts: BoundedVec::new(ups).unwrap(),
            removed: BoundedVec::new(removed).unwrap(),
            authority: BoundedVec::empty(),
        }
    }

    fn full(id: u64, x: u32) -> EntityUpdate {
        EntityUpdate {
            entity: eid(id),
            mask: 0xFF,
            kin: QuantKin([x, 1, 2, 3, 4, 5, 6, 7]),
            components: BoundedVec::empty(),
        }
    }

    #[test]
    fn outbox_resyncs_after_three_ticks_of_lag() {
        let mut o = StreamOutbox::new();
        assert_eq!(o.pop(), Some(Outgoing::Resync));
        for t in 1..=3 {
            assert!(o.push(Arc::new(delta(t - 1, t, vec![], vec![]))));
        }
        assert!(
            !o.push(Arc::new(delta(3, 4, vec![], vec![]))),
            "4th undelivered tick"
        );
        assert_eq!(o.lag(), 0);
        assert_eq!(o.pop(), Some(Outgoing::Resync));
        assert!(o.push(Arc::new(delta(4, 5, vec![], vec![]))));
        assert!(matches!(o.pop(), Some(Outgoing::Delta(_))));
        assert_eq!(o.resyncs(), 1);
    }

    #[test]
    fn mirror_detects_gaps_and_recovers_with_keyframe() {
        let mut m = StreamMirror::new(CellId::new(1), LeaseEpoch::new(1), 100);
        assert_eq!(
            m.apply_delta(&delta(0, 1, vec![], vec![])),
            Err(MirrorError::NeedResync("no keyframe yet"))
        );
        let k = Keyframe {
            cell: CellId::new(1),
            lease_epoch: LeaseEpoch::new(1),
            tick: Tick::new(10),
            entries: BoundedVec::new(vec![KeyframeEntry {
                entity: eid(1),
                epoch: AuthorityEpoch::new(3),
                previous: None,
                link: None,
                kin: QuantKin([9; 8]),
                components: BoundedVec::empty(),
            }])
            .unwrap(),
        };
        m.apply_keyframe(&k).unwrap();
        m.apply_delta(&delta(10, 11, vec![full(2, 5)], vec![]))
            .unwrap();
        let mut partial = full(1, 77);
        partial.mask = 0b1;
        m.apply_delta(&delta(11, 12, vec![partial], vec![eid(2)]))
            .unwrap();
        assert_eq!(m.entities()[&eid(1)].kin.0[0], 77);
        assert_eq!(m.entities()[&eid(1)].kin.0[1], 9);
        assert!(!m.entities().contains_key(&eid(2)));
        // A lost frame (12 → 14 skipped 13).
        assert!(matches!(
            m.apply_delta(&delta(13, 14, vec![], vec![])),
            Err(MirrorError::NeedResync(_))
        ));
        // Partial update of an entity the mirror never saw.
        let mut p = full(3, 1);
        p.mask = 1;
        assert!(matches!(
            m.apply_delta(&delta(12, 13, vec![p], vec![])),
            Err(MirrorError::NeedResync(_))
        ));
        assert_eq!(
            m.last_tick(),
            Some(Tick::new(12)),
            "refused frames change nothing"
        );
    }

    #[test]
    fn frames_round_trip() {
        let d = delta(1, 2, vec![full(1, 3)], vec![eid(9)]);
        let bytes = encode_to_vec(&d, MAX_FRAME_BYTES).unwrap();
        assert_eq!(decode_exact::<CellDelta>(&bytes).unwrap(), d);
    }

    proptest! {
        #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(0x49a71137), ..ProptestConfig::default() })]
        #[test]
        fn prop_decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_exact::<CellDelta>(&bytes);
            let _ = decode_exact::<Keyframe>(&bytes);
        }

        /// Whatever frames are lost, a mirror either applies in order or asks for RESYNC, and after a keyframe it
        /// equals the publisher's state.
        #[test]
        fn prop_mirror_converges(drops in proptest::collection::vec(any::<bool>(), 1..40)) {
            let mut publisher: HashMap<EntityId, QuantKin> = HashMap::new();
            let mut mirror = StreamMirror::new(CellId::new(1), LeaseEpoch::new(1), 1000);
            let mut out = StreamOutbox::new();
            let mut prev = 0u64;
            for (t, drop) in drops.iter().enumerate() {
                let tick = t as u64 + 1;
                let id = eid((t % 5) as u64 + 1);
                let new = !publisher.contains_key(&id);
                let kin = QuantKin([tick as u32; 8]);
                publisher.insert(id, kin);
                let mut u = full(id.get(), tick as u32);
                u.kin = kin;
                if !new { u.mask = 0b1111_1111; }
                out.push(Arc::new(delta(prev, tick, vec![u], vec![])));
                prev = tick;
                while let Some(f) = out.pop() {
                    match f {
                        Outgoing::Resync => {
                            let entries = publisher.iter().map(|(e, k)| KeyframeEntry {
                                entity: *e, epoch: AuthorityEpoch::ZERO, previous: None, link: None,
                                kin: *k, components: BoundedVec::empty() }).collect();
                            let k = Keyframe { cell: CellId::new(1), lease_epoch: LeaseEpoch::new(1),
                                tick: Tick::new(tick), entries: BoundedVec::new(entries).unwrap() };
                            mirror.apply_keyframe(&k).unwrap();
                        }
                        Outgoing::Delta(d) => {
                            if *drop { continue; }
                            if mirror.apply_delta(&d).is_err() { out.request_resync(); }
                        }
                    }
                }
            }
            out.request_resync();
            if let Some(Outgoing::Resync) = out.pop() {
                let entries = publisher.iter().map(|(e, k)| KeyframeEntry {
                    entity: *e, epoch: AuthorityEpoch::ZERO, previous: None, link: None,
                    kin: *k, components: BoundedVec::empty() }).collect();
                let k = Keyframe { cell: CellId::new(1), lease_epoch: LeaseEpoch::new(1),
                    tick: Tick::new(prev), entries: BoundedVec::new(entries).unwrap() };
                mirror.apply_keyframe(&k).unwrap();
            }
            for (e, k) in &publisher {
                prop_assert_eq!(&mirror.entities()[e].kin, k);
            }
        }
    }
}
