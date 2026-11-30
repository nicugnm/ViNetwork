// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wire encodings the gateway produces and consumes (ADR-0002 rev 4 §D5; ADR-0003 rev 4 §D12).
//!
//! - **SNAPSHOT** (S→C): a `vn-proto` SNAPSHOT chunk (`tick u32 ‖ n u8 ‖ records`, [`vn_proto::vnp::SnapshotChunk`])
//!   whose records are `vn-repl` kinematic records: `vn_repl::delta::RecordHeader` (slot 9b, gen 3b,
//!   baseline_age 5b) then `vn_repl::delta::encode_kin_delta` (mask 8b, fields). Each record is a **delta against
//!   the newest state this client acknowledged** within 31 ticks ([`vn_repl::delta::BaselineRing`]); a record
//!   without such a baseline is a keyframe (`baseline_age = 0`). A packet acknowledgement from `vn-net` (a tracked
//!   SNAPSHOT chunk reported `Delivered`) is what marks a baseline acknowledged ([`SnapshotEncoder::on_delivered`]).
//! - **OWNER** (C→S): `n u8` then `n` × (`vn-proto` OWNER header: slot 9b, gen 3b, ownership_epoch 16b,
//!   owner_seq 16b, then a `vn-repl` kinematic keyframe record), [`decode_owner_chunk`].
//! - **CONTROL** (S→C): `vn-proto` envelopes ([`control`]) of `Welcome`, `RouteTicket`, `Kick` and the replication
//!   CONTROL messages (`Spawn`, `Despawn`, …, [`vn_proto::replctl`]).
//!
//! Safety net `[INVENTED]`: every entity gets a keyframe at least every [`DEFAULT_KEYFRAME_TICKS`] ticks, so a client
//! that lost a baseline it had acknowledged (a decode failure on its side) recovers within ~2 s.

use std::collections::VecDeque;

use vn_net::SendToken;

use crate::idhash::EntityMap;
use vn_proto::control::seal_envelope;
use vn_repl::bits::{BitError, BitReader, BitWriter};
use vn_repl::delta::{BaselineRing, RecordHeader, decode_kin_delta, encode_kin_delta};
use vn_repl::schema::{KinematicQuant, Kinematics, QuantKin};
use vn_types::codec::Versioned;
use vn_types::{ClientSlot, EntityId, Tick, Vec3};

/// Largest SNAPSHOT chunk body (header included); never fragmented, fits one datagram with VNP and chunk framing
/// (`vn_proto::channel::MAX_UNRELIABLE_MESSAGE` = 1,150).
pub const MAX_SNAPSHOT_CHUNK: usize = 1100;
/// SNAPSHOT chunk header bytes (`tick u32 ‖ n u8`).
pub const SNAPSHOT_HEADER: usize = 5;
/// Keyframe at least this often per entity (60 ticks = 2 s at 30 Hz) `[INVENTED]`.
pub const DEFAULT_KEYFRAME_TICKS: u64 = 60;
/// Snapshot chunks awaiting a transport verdict per client `[INVENTED]` (vn-net tracks up to 1,024 packets).
pub const MAX_IN_FLIGHT: usize = 128;

/// The world's default kinematic quantization: 21-bit x/y at 1 cm centred on the origin (±10,485.76 m), the other
/// fields as `vn_repl::schema::KinematicQuant::standard` `[INVENTED]` (worlds pass their own from map data).
#[allow(clippy::expect_used)] // constant parameters (finite origin, positive steps), not input-driven; tested below
pub fn default_quant() -> KinematicQuant {
    KinematicQuant::standard(-10_485.76, -10_485.76)
        .expect("constant quantization parameters are valid")
}

/// The kinematic state of a mirrored entity (heading is in 1/256 turns on the mirror).
pub fn kinematics(position: Vec3, velocity: Vec3, heading: u8) -> Kinematics {
    Kinematics {
        pos: position,
        vel: velocity,
        yaw: f32::from(heading) * (core::f32::consts::TAU / 256.0),
        flags: 0,
    }
}

/// Encodes a CONTROL message with its `vn-proto` envelope. Our own messages are bounded by their schema, so
/// encoding cannot fail; an impossible failure yields an empty message (dropped by the frame builder).
pub fn control<T: Versioned>(msg: &T) -> Vec<u8> {
    seal_envelope(msg).unwrap_or_default()
}

/// One encoded record, not yet committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedRecord {
    bytes: Vec<u8>,
    bits: u64,
    state: QuantKin,
    baseline_age: u8,
}

impl EncodedRecord {
    /// Bits the record occupies.
    pub fn bits(&self) -> u64 {
        self.bits
    }

    /// `baseline_age` it was encoded with (0 = keyframe).
    pub fn baseline_age(&self) -> u8 {
        self.baseline_age
    }
}

#[derive(Debug, Clone)]
struct Baseline {
    slot: ClientSlot,
    ring: BaselineRing,
    last_keyframe: Option<Tick>,
}

#[derive(Debug, Clone)]
struct InFlight {
    id: u32,
    token: Option<SendToken>,
    tick: Tick,
    entities: Vec<EntityId>,
}

/// Per-client sender state of snapshot deltas: what was sent at which tick, and what the client acknowledged.
#[derive(Debug, Clone)]
pub struct SnapshotEncoder {
    quant: KinematicQuant,
    keyframe_ticks: u64,
    /// Keyed by framework-allocated ids: the fast hasher (`idhash`), not SipHash.
    entities: EntityMap<Baseline>,
    in_flight: VecDeque<InFlight>,
    next_id: u32,
    acked: u64,
}

impl SnapshotEncoder {
    /// An encoder with the world's quantization and the keyframe safety interval (ticks).
    pub fn new(quant: KinematicQuant, keyframe_ticks: u64) -> Self {
        Self {
            quant,
            keyframe_ticks: keyframe_ticks.max(1),
            entities: EntityMap::default(),
            in_flight: VecDeque::new(),
            next_id: 0,
            acked: 0,
        }
    }

    /// Snapshot chunks acknowledged so far.
    pub fn acked(&self) -> u64 {
        self.acked
    }

    /// Entities with sender history.
    pub fn tracked(&self) -> usize {
        self.entities.len()
    }

    /// Encodes `entity` at `slot` for the snapshot of `tick`: a delta against the newest acknowledged state, or a
    /// keyframe. Nothing is recorded until [`SnapshotEncoder::commit`]. `None` for a non-finite state.
    pub fn encode(
        &self,
        entity: EntityId,
        slot: ClientSlot,
        kin: &Kinematics,
        tick: Tick,
    ) -> Option<EncodedRecord> {
        let state = self.quant.quantize(kin).ok()?;
        let base = self.entities.get(&entity).filter(|b| b.slot == slot);
        let keyframe_due = base.is_none_or(|b| {
            b.last_keyframe.is_none_or(|k| {
                tick.checked_since(k)
                    .is_none_or(|d| d.get() >= self.keyframe_ticks)
            })
        });
        let picked = if keyframe_due {
            None
        } else {
            base.and_then(|b| b.ring.pick(tick))
        };
        let (age, base_state) = match picked {
            Some((age, s)) => (age, Some(s)),
            None => (0, None),
        };
        let mut w = BitWriter::new(64);
        RecordHeader {
            slot,
            baseline_age: age,
        }
        .encode(&mut w)
        .ok()?;
        encode_kin_delta(&mut w, &self.quant, base_state.as_ref(), &state).ok()?;
        Some(EncodedRecord {
            bits: w.bit_len(),
            bytes: w.into_bytes(),
            state,
            baseline_age: age,
        })
    }

    /// Encodes `entity` at `slot` for the snapshot of `tick` straight into `w` (the frame's chunk: no per-record
    /// buffer, no copy). On `Err` the caller rolls `w` back with [`BitWriter::truncate`]; nothing is recorded until
    /// [`SnapshotEncoder::commit_meta`].
    pub fn encode_into(
        &self,
        w: &mut BitWriter,
        entity: EntityId,
        slot: ClientSlot,
        kin: &Kinematics,
        tick: Tick,
    ) -> Result<RecordMeta, RecordError> {
        let state = self.quant.quantize(kin).map_err(|_| RecordError::Invalid)?;
        let base = self.entities.get(&entity).filter(|b| b.slot == slot);
        let keyframe_due = base.is_none_or(|b| {
            b.last_keyframe.is_none_or(|k| {
                tick.checked_since(k)
                    .is_none_or(|d| d.get() >= self.keyframe_ticks)
            })
        });
        let picked = if keyframe_due {
            None
        } else {
            base.and_then(|b| b.ring.pick(tick))
        };
        let (age, base_state) = match picked {
            Some((age, s)) => (age, Some(s)),
            None => (0, None),
        };
        let start = w.bit_len();
        RecordHeader {
            slot,
            baseline_age: age,
        }
        .encode(w)
        .map_err(|_| RecordError::Full)?;
        encode_kin_delta(w, &self.quant, base_state.as_ref(), &state)
            .map_err(|_| RecordError::Full)?;
        Ok(RecordMeta {
            bits: w.bit_len().saturating_sub(start),
            state,
            baseline_age: age,
        })
    }

    /// Records that a record encoded by [`SnapshotEncoder::encode_into`] went into the snapshot of `tick`.
    pub fn commit_meta(
        &mut self,
        entity: EntityId,
        slot: ClientSlot,
        tick: Tick,
        rec: &RecordMeta,
    ) {
        self.commit_state(entity, slot, tick, rec.state, rec.baseline_age);
    }

    /// Records that `rec` for `entity` went into the snapshot of `tick`.
    pub fn commit(&mut self, entity: EntityId, slot: ClientSlot, tick: Tick, rec: &EncodedRecord) {
        self.commit_state(entity, slot, tick, rec.state, rec.baseline_age);
    }

    fn commit_state(
        &mut self,
        entity: EntityId,
        slot: ClientSlot,
        tick: Tick,
        state: QuantKin,
        baseline_age: u8,
    ) {
        let b = self.entities.entry(entity).or_insert_with(|| Baseline {
            slot,
            ring: BaselineRing::new(),
            last_keyframe: None,
        });
        if b.slot != slot {
            // The entity came back in another slot (or generation): its old history means nothing to the client.
            b.slot = slot;
            b.ring.reset();
            b.last_keyframe = None;
        }
        b.ring.record_sent(tick, state);
        if baseline_age == 0 {
            b.last_keyframe = Some(tick);
        }
    }

    /// Registers a built chunk of `tick` holding `entities`; returns its id for [`SnapshotEncoder::on_sent`].
    pub fn chunk_built(&mut self, tick: Tick, entities: Vec<EntityId>) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.in_flight.len() >= MAX_IN_FLIGHT {
            // Oldest first: an unacknowledged chunk this old can no longer serve as a baseline anyway.
            self.in_flight.pop_front();
        }
        self.in_flight.push_back(InFlight {
            id,
            token: None,
            tick,
            entities,
        });
        id
    }

    /// The transport's tracking token for chunk `id` (`None`: not sent, forget it).
    pub fn on_sent(&mut self, id: u32, token: Option<SendToken>) {
        match token {
            Some(t) => {
                if let Some(f) = self.in_flight.iter_mut().find(|f| f.id == id) {
                    f.token = Some(t);
                }
            }
            None => self.in_flight.retain(|f| f.id != id),
        }
    }

    /// The chunk carried by `token` was acknowledged: its states become baselines. False if unknown.
    pub fn on_delivered(&mut self, token: SendToken) -> bool {
        let Some(i) = self.in_flight.iter().position(|f| f.token == Some(token)) else {
            return false;
        };
        let Some(f) = self.in_flight.remove(i) else {
            return false;
        };
        for e in &f.entities {
            if let Some(b) = self.entities.get_mut(e) {
                b.ring.ack(f.tick);
            }
        }
        self.acked = self.acked.saturating_add(1);
        true
    }

    /// The chunk carried by `token` was lost: nothing becomes a baseline. False if unknown.
    pub fn on_lost(&mut self, token: SendToken) -> bool {
        let before = self.in_flight.len();
        self.in_flight.retain(|f| f.token != Some(token));
        self.in_flight.len() != before
    }

    /// The entity left the client's view: drop its history (its slot will carry a new generation).
    pub fn forget(&mut self, entity: EntityId) {
        self.entities.remove(&entity);
    }
}

/// What [`SnapshotEncoder::encode_into`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordMeta {
    /// Bits the record occupies.
    pub bits: u64,
    state: QuantKin,
    baseline_age: u8,
}

impl RecordMeta {
    /// `baseline_age` it was encoded with (0 = keyframe).
    pub fn baseline_age(&self) -> u8 {
        self.baseline_age
    }
}

/// Why a record was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// A non-finite or out-of-range state: never sent.
    Invalid,
    /// It does not fit the chunk (byte cap or 255 records): start a new chunk.
    Full,
}

/// Packs records into one SNAPSHOT chunk body.
#[derive(Debug)]
pub struct ChunkBuilder {
    tick: Tick,
    w: BitWriter,
    max: usize,
    entities: Vec<EntityId>,
}

impl ChunkBuilder {
    /// An empty chunk for `tick` of at most `max` body bytes (header included).
    pub fn new(tick: Tick, max: usize) -> Self {
        let body = max.saturating_sub(SNAPSHOT_HEADER);
        Self {
            tick,
            w: BitWriter::with_capacity(body, body),
            max,
            entities: Vec::with_capacity(64),
        }
    }

    /// Encodes `entity`'s record straight into the chunk (no intermediate buffer). `Err(Full)` leaves the chunk
    /// unchanged; so does `Err(Invalid)`.
    pub fn push_encoded(
        &mut self,
        snap: &SnapshotEncoder,
        entity: EntityId,
        slot: ClientSlot,
        kin: &Kinematics,
    ) -> Result<RecordMeta, RecordError> {
        if self.entities.len() >= usize::from(u8::MAX) {
            return Err(RecordError::Full);
        }
        let mark = self.w.bit_len();
        match snap.encode_into(&mut self.w, entity, slot, kin, self.tick) {
            Ok(meta) => {
                self.entities.push(entity);
                Ok(meta)
            }
            Err(e) => {
                self.w.truncate(mark);
                Err(e)
            }
        }
    }

    /// Removes the record just pushed with [`ChunkBuilder::push_encoded`] (`meta` is what that returned): the frame
    /// had no budget left for it.
    pub fn pop_encoded(&mut self, meta: &RecordMeta) {
        if self.entities.pop().is_some() {
            let len = self.w.bit_len().saturating_sub(meta.bits);
            self.w.truncate(len);
        }
    }

    /// Records in the chunk.
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Body bytes so far.
    pub fn byte_len(&self) -> usize {
        self.byte_len_with(0)
    }

    /// Body bytes after adding `bits` more bits.
    pub fn byte_len_with(&self, bits: u64) -> usize {
        let total = self.w.bit_len().saturating_add(bits).div_ceil(8);
        SNAPSHOT_HEADER.saturating_add(usize::try_from(total).unwrap_or(usize::MAX))
    }

    /// True if one more record of `bits` fits (255 records, byte cap).
    pub fn fits(&self, bits: u64) -> bool {
        self.entities.len() < usize::from(u8::MAX) && self.byte_len_with(bits) <= self.max
    }

    /// Appends `rec` for `entity`; false (and nothing written) if it does not fit.
    pub fn push(&mut self, entity: EntityId, rec: &EncodedRecord) -> bool {
        if !self.fits(rec.bits) {
            return false;
        }
        if copy_bits(&mut self.w, &rec.bytes, rec.bits).is_err() {
            return false;
        }
        self.entities.push(entity);
        true
    }

    /// The tick.
    pub fn tick(&self) -> Tick {
        self.tick
    }

    /// `(count, records, entities)`.
    pub fn finish(self) -> (u8, Vec<u8>, Vec<EntityId>) {
        let n = u8::try_from(self.entities.len()).unwrap_or(u8::MAX);
        (n, self.w.into_bytes(), self.entities)
    }
}

fn copy_bits(w: &mut BitWriter, bytes: &[u8], bits: u64) -> Result<(), BitError> {
    let mut r = BitReader::new(bytes);
    let mut left = bits;
    while left > 0 {
        let n = u32::try_from(left.min(32)).unwrap_or(32);
        let v = r.read(n)?;
        w.write(v, n)?;
        left = left.saturating_sub(u64::from(n));
    }
    Ok(())
}

/// One decoded OWNER record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRecord {
    /// Slot in the client's view.
    pub slot: ClientSlot,
    /// Ownership epoch the client holds.
    pub ownership_epoch: u16,
    /// Owner sequence.
    pub owner_seq: u16,
    /// The reported state (range-checked by the decoder).
    pub state: QuantKin,
}

/// Why an OWNER chunk was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OwnerDecodeError {
    /// Empty body.
    #[error("empty OWNER chunk")]
    Empty,
    /// Truncated or out-of-range fields, non-zero padding or trailing bytes.
    #[error("malformed OWNER record")]
    Malformed,
    /// A record that is not a keyframe (OWNER records carry no baseline).
    #[error("OWNER record must be a keyframe")]
    NotKeyframe,
}

/// Decodes an OWNER chunk body (`n u8 ‖ records`). Every record must be a keyframe; padding must be zero.
pub fn decode_owner_chunk(
    body: &[u8],
    quant: &KinematicQuant,
) -> Result<Vec<OwnerRecord>, OwnerDecodeError> {
    let (&n, bits) = body.split_first().ok_or(OwnerDecodeError::Empty)?;
    let mut r = BitReader::new(bits);
    let mut out = Vec::with_capacity(usize::from(n));
    let bad = |_| OwnerDecodeError::Malformed;
    for _ in 0..n {
        let slot =
            u16::try_from(r.read(9).map_err(bad)?).map_err(|_| OwnerDecodeError::Malformed)?;
        let generation =
            u8::try_from(r.read(3).map_err(bad)?).map_err(|_| OwnerDecodeError::Malformed)?;
        let slot = ClientSlot::new(slot, generation).map_err(|_| OwnerDecodeError::Malformed)?;
        let ownership_epoch =
            u16::try_from(r.read(16).map_err(bad)?).map_err(|_| OwnerDecodeError::Malformed)?;
        let owner_seq =
            u16::try_from(r.read(16).map_err(bad)?).map_err(|_| OwnerDecodeError::Malformed)?;
        let state = decode_kin_delta(&mut r, quant, None).map_err(|e| match e {
            vn_repl::delta::DeltaError::PartialKeyframe => OwnerDecodeError::NotKeyframe,
            _ => OwnerDecodeError::Malformed,
        })?;
        out.push(OwnerRecord {
            slot,
            ownership_epoch,
            owner_seq,
            state,
        });
    }
    r.finish().map_err(|_| OwnerDecodeError::Malformed)?;
    Ok(out)
}

/// Encodes an OWNER chunk body (clients, bots, tests). `None` if a record does not fit `max` bytes.
pub fn encode_owner_chunk(
    records: &[OwnerRecord],
    quant: &KinematicQuant,
    max: usize,
) -> Option<Vec<u8>> {
    let n = u8::try_from(records.len()).ok()?;
    let mut w = BitWriter::new(max.saturating_sub(1));
    for rec in records {
        w.write(u64::from(rec.slot.slot()), 9).ok()?;
        w.write(u64::from(rec.slot.generation()), 3).ok()?;
        w.write(u64::from(rec.ownership_epoch), 16).ok()?;
        w.write(u64::from(rec.owner_seq), 16).ok()?;
        encode_kin_delta(&mut w, quant, None, &rec.state).ok()?;
    }
    let mut out = Vec::with_capacity(w.as_bytes().len().saturating_add(1));
    out.push(n);
    out.extend_from_slice(&w.into_bytes());
    Some(out)
}

/// The canonical byte form of a kinematic state forwarded to the authority Cell (a byte-padded `vn-repl` keyframe
/// record; the Cell decodes it with `vn_repl::delta::decode_kin_delta(.., None)`).
pub fn canonical_record(quant: &KinematicQuant, state: &QuantKin) -> Vec<u8> {
    let mut w = BitWriter::new(32);
    match encode_kin_delta(&mut w, quant, None, state) {
        Ok(_) => w.into_bytes(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use vn_proto::snapshot::{OwnerRecordHeader, SnapshotRecordHeader};
    use vn_repl::delta::ReceivedHistory;

    pub(crate) fn eid(i: u64) -> EntityId {
        EntityId::new(i).unwrap()
    }

    /// A client-side decoder of one SNAPSHOT chunk (the receiver loop the client core implements).
    pub(crate) fn decode_chunk(
        quant: &KinematicQuant,
        tick: Tick,
        count: u8,
        records: &[u8],
        hist: &mut HashMap<ClientSlot, ReceivedHistory>,
    ) -> Vec<(ClientSlot, u8, Kinematics)> {
        let mut r = BitReader::new(records);
        let mut out = Vec::new();
        for _ in 0..count {
            let h = RecordHeader::decode(&mut r).unwrap();
            let entry = hist.entry(h.slot).or_default();
            let base = entry.baseline(tick, h.baseline_age).unwrap();
            let q = decode_kin_delta(&mut r, quant, base.as_ref()).unwrap();
            entry.insert(tick, q);
            out.push((h.slot, h.baseline_age, quant.dequantize(&q)));
        }
        r.finish().unwrap();
        out
    }

    #[test]
    fn deltas_follow_acks_and_decode_on_the_client() {
        let q = default_quant();
        let mut enc = SnapshotEncoder::new(q, DEFAULT_KEYFRAME_TICKS);
        let mut hist = HashMap::new();
        let slot = ClientSlot::new(5, 1).unwrap();
        let e = eid(9);
        let mut sizes = Vec::new();
        for t in 1..=20u64 {
            let kin = kinematics(
                Vec3::new(100.0 + t as f32 * 0.3, -50.0, 2.0),
                Vec3::new(9.0, 0.0, 0.0),
                40,
            );
            let tick = Tick::new(t * 2);
            let rec = enc.encode(e, slot, &kin, tick).unwrap();
            let mut c = ChunkBuilder::new(tick, MAX_SNAPSHOT_CHUNK);
            assert!(c.push(e, &rec));
            enc.commit(e, slot, tick, &rec);
            let (n, bytes, ents) = c.finish();
            let id = enc.chunk_built(tick, ents);
            enc.on_sent(id, Some(SendToken(t)));
            // Every second chunk is lost; the rest are acknowledged.
            if t % 2 == 0 {
                assert!(enc.on_lost(SendToken(t)));
                continue;
            }
            let got = decode_chunk(&q, tick, n, &bytes, &mut hist);
            assert_eq!(got.len(), 1);
            let (s, age, k) = got[0];
            assert_eq!(s, slot);
            assert!(
                (k.pos.x - kin.pos.x).abs() <= 0.006,
                "{} vs {}",
                k.pos.x,
                kin.pos.x
            );
            assert!((k.vel.x - 9.0).abs() <= 0.06);
            if t == 1 {
                assert_eq!(age, 0, "first record is a keyframe");
            } else {
                assert_eq!(
                    u64::from(age),
                    4,
                    "delta against the last acked tick (2 lost in between)"
                );
            }
            sizes.push((age, rec.bits()));
            assert!(enc.on_delivered(SendToken(t)));
        }
        let key = sizes.iter().find(|(a, _)| *a == 0).unwrap().1;
        let delta = sizes.iter().find(|(a, _)| *a > 0).unwrap().1;
        assert!(delta * 2 < key, "delta {delta} bits vs keyframe {key} bits");
        assert_eq!(enc.acked(), 10);
    }

    #[test]
    fn keyframe_safety_interval_and_slot_reuse() {
        let q = default_quant();
        let mut enc = SnapshotEncoder::new(q, 10);
        let e = eid(1);
        let s1 = ClientSlot::new(1, 0).unwrap();
        let kin = kinematics(Vec3::new(1.0, 2.0, 3.0), Vec3::ZERO, 0);
        let mut ages = Vec::new();
        for t in 0..25u64 {
            let tick = Tick::new(t);
            let rec = enc.encode(e, s1, &kin, tick).unwrap();
            enc.commit(e, s1, tick, &rec);
            let id = enc.chunk_built(tick, vec![e]);
            enc.on_sent(id, Some(SendToken(t)));
            enc.on_delivered(SendToken(t));
            ages.push(rec.baseline_age());
        }
        assert_eq!(ages[0], 0);
        assert_eq!(ages[10], 0, "keyframe after 10 ticks");
        assert_eq!(ages[20], 0);
        assert!(ages[1..10].iter().all(|a| *a == 1));
        // The same entity in a new slot generation starts over with a keyframe.
        let s2 = s1.next_generation();
        let rec = enc.encode(e, s2, &kin, Tick::new(26)).unwrap();
        assert_eq!(rec.baseline_age(), 0);
        // Unknown tokens are ignored; in-flight is bounded.
        assert!(!enc.on_delivered(SendToken(999)));
        for i in 0..(MAX_IN_FLIGHT as u64 + 10) {
            enc.chunk_built(Tick::new(30 + i), vec![e]);
        }
        assert!(enc.in_flight.len() <= MAX_IN_FLIGHT);
    }

    #[test]
    fn chunk_respects_its_cap_and_vn_proto_reads_the_headers() {
        let q = default_quant();
        let enc = SnapshotEncoder::new(q, DEFAULT_KEYFRAME_TICKS);
        let mut c = ChunkBuilder::new(Tick::new(3), 200);
        let mut n = 0u64;
        loop {
            let slot = ClientSlot::new(u16::try_from(n % 512).unwrap(), 2).unwrap();
            let rec = enc
                .encode(
                    eid(n + 1),
                    slot,
                    &kinematics(Vec3::ZERO, Vec3::ZERO, 0),
                    Tick::new(3),
                )
                .unwrap();
            if !c.push(eid(n + 1), &rec) {
                break;
            }
            n += 1;
        }
        assert!(c.byte_len() <= 200);
        let (count, bytes, _) = c.finish();
        assert_eq!(u64::from(count), n);
        // vn-proto's 25-bit SNAPSHOT record header is the first 25 bits of a vn-repl record (same bit order).
        let mut r = vn_proto::bits::BitReader::new(&bytes);
        let h = SnapshotRecordHeader::read(&mut r).unwrap();
        assert_eq!(h.slot, ClientSlot::new(0, 2).unwrap());
        assert_eq!((h.baseline_age, h.mask), (0, 0xFF));
        // Non-finite states never encode.
        let nan = kinematics(Vec3::new(f32::NAN, 0.0, 0.0), Vec3::ZERO, 0);
        assert!(
            enc.encode(eid(1), ClientSlot::new(0, 0).unwrap(), &nan, Tick::new(1))
                .is_none()
        );
    }

    #[test]
    fn owner_chunks_round_trip_and_reject_garbage() {
        let q = default_quant();
        let state = q
            .quantize(&kinematics(
                Vec3::new(10.0, 20.0, 1.0),
                Vec3::new(1.0, 0.0, 0.0),
                7,
            ))
            .unwrap();
        let recs = [
            OwnerRecord {
                slot: ClientSlot::new(3, 1).unwrap(),
                ownership_epoch: 4,
                owner_seq: 900,
                state,
            },
            OwnerRecord {
                slot: ClientSlot::new(4, 0).unwrap(),
                ownership_epoch: 1,
                owner_seq: 1,
                state,
            },
        ];
        let body = encode_owner_chunk(&recs, &q, 1150).unwrap();
        assert_eq!(decode_owner_chunk(&body, &q).unwrap(), recs.to_vec());
        // vn-proto's 44-bit OWNER header reads the same fields.
        let mut r = vn_proto::bits::BitReader::new(&body[1..]);
        let h = OwnerRecordHeader::read(&mut r).unwrap();
        assert_eq!(
            (h.slot, h.ownership_epoch, h.owner_seq),
            (recs[0].slot, 4, 900)
        );
        assert_eq!(decode_owner_chunk(&[], &q), Err(OwnerDecodeError::Empty));
        let mut short = body.clone();
        short.pop();
        assert!(decode_owner_chunk(&short, &q).is_err());
        let mut more = body.clone();
        more.push(0);
        assert!(decode_owner_chunk(&more, &q).is_err(), "trailing bytes");
        let mut count = body.clone();
        count[0] = 3;
        assert!(decode_owner_chunk(&count, &q).is_err());
        assert_eq!(canonical_record(&q, &state).len(), 16);
    }

    proptest::proptest! {
        #[test]
        fn owner_decoder_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300)) {
            let _ = decode_owner_chunk(&bytes, &default_quant());
        }
    }
}
