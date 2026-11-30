// SPDX-License-Identifier: MIT OR Apache-2.0
//! 20 Hz frame building, decoupled from the 30 Hz tick (ADR-0002 rev 4 §D6, §D7; ADR-0003 rev 4 §D9, §D12).
//!
//! Every client gets one frame per 50 ms at its own pacing offset (`hash(session) mod 50 ms`, §D7), built from the
//! *latest* mirrored state whatever tick produced it: Cell deltas arrive at 30 Hz, frames leave at 20 Hz, and neither
//! clock waits for the other.
//!
//! **Budget** per frame = the client's downstream rate ÷ 20 (start at the 32 KB/s cap; ×0.75 each second with
//! loss above 5 % or srtt above 1.5 · min_rtt + 20 ms, floor 8 KB/s; ×1.10 after 5 s clean, §D7). **Fill order and
//! shares** (§D6): CONTROL (always served) → STATE (≤20 %) → SNAPSHOT (≥55 % reserved) → EVENTS (≤15 %) →
//! CHAT (≤5 %) → BULK (leftover). Overload shows as fewer records, never as queueing: snapshot records are chosen by the
//! priority accumulator each frame and anything not sent simply accrues priority for the next frame.
//!
//! Reliable channels carry whole messages with per-channel deficit counters, so a message larger than one frame's
//! share waits for credit and the long-run share holds; `vn-net` fragments and paces what a frame hands it.
//! CLAIMS acks and TIMESYNC are transport-level (`vn-net`) and not budgeted here.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use vn_types::{SessionId, Tick, WireTick};

use crate::encode::{
    ChunkBuilder, MAX_SNAPSHOT_CHUNK, RecordError, SNAPSHOT_HEADER, SnapshotEncoder, kinematics,
};
use crate::interest::ClientView;
use crate::mirror::Mirror;
use crate::types::ChannelId;

/// Frame rate.
pub const FRAME_HZ: u32 = 20;
/// Frame interval.
pub const FRAME_INTERVAL: Duration = Duration::from_millis(50);

/// Channel shares of a frame (ADR-0002 §D6).
#[derive(Debug, Clone, Copy)]
pub struct Shares {
    /// STATE cap.
    pub state: f32,
    /// SNAPSHOT reservation.
    pub snapshot_min: f32,
    /// EVENTS cap.
    pub events: f32,
    /// CHAT/UI cap.
    pub chat: f32,
}

impl Default for Shares {
    fn default() -> Self {
        Self {
            state: 0.20,
            snapshot_min: 0.55,
            events: 0.15,
            chat: 0.05,
        }
    }
}

/// The per-client downstream rate controller (§D7).
#[derive(Debug, Clone)]
pub struct DownBudget {
    bps: f64,
    cap: f64,
    floor: f64,
    last_adjust: Option<Instant>,
    clean_since: Option<Instant>,
}

impl DownBudget {
    /// Starts at `cap` bytes per second with a floor.
    pub fn new(cap: f64, floor: f64) -> Self {
        Self {
            bps: cap,
            cap,
            floor,
            last_adjust: None,
            clean_since: None,
        }
    }

    /// Current rate (bytes/s).
    pub fn bps(&self) -> f64 {
        self.bps
    }

    /// Bytes per frame.
    pub fn frame_bytes(&self) -> usize {
        let b = (self.bps / f64::from(FRAME_HZ)).floor();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let out = if b.is_finite() && b > 0.0 {
            b as usize
        } else {
            0
        };
        out
    }

    /// Transport statistics (once per second or more often; adjustments happen at most once per second).
    pub fn on_stats(&mut self, loss: f64, srtt: Duration, min_rtt: Duration, now: Instant) {
        if self
            .last_adjust
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.last_adjust = Some(now);
        let congested = loss > 0.05 || srtt.as_secs_f64() > 1.5 * min_rtt.as_secs_f64() + 0.020;
        if congested {
            self.bps = (self.bps * 0.75).max(self.floor);
            self.clean_since = None;
        } else {
            let since = *self.clean_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= Duration::from_secs(5) {
                self.bps = (self.bps * 1.10).min(self.cap);
                self.clean_since = Some(now);
            }
        }
    }
}

/// Bounded per-channel queues of outbound reliable messages.
#[derive(Debug, Clone)]
pub struct OutQueues {
    queues: [VecDeque<Vec<u8>>; 8],
    bytes: [usize; 8],
    credit: [usize; 8],
    cap_bytes: usize,
}

impl OutQueues {
    /// Queues holding at most `cap_bytes` per channel.
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            queues: Default::default(),
            bytes: [0; 8],
            credit: [0; 8],
            cap_bytes,
        }
    }

    /// Enqueues a message; false if the channel's queue is full (the caller decides: drop, or kick a client that
    /// cannot keep up).
    pub fn push(&mut self, ch: ChannelId, msg: Vec<u8>) -> bool {
        if msg.is_empty() {
            return true;
        }
        let i = ch.index();
        let Some(b) = self.bytes.get_mut(i) else {
            return false;
        };
        if b.saturating_add(msg.len()) > self.cap_bytes {
            return false;
        }
        *b = b.saturating_add(msg.len());
        if let Some(q) = self.queues.get_mut(i) {
            q.push_back(msg);
        }
        true
    }

    /// Queued bytes on `ch`.
    pub fn queued(&self, ch: ChannelId) -> usize {
        self.bytes.get(ch.index()).copied().unwrap_or(0)
    }

    /// Takes whole messages from `ch` within this frame's `allowance`. A message larger than the channel's
    /// `nominal` per-frame share waits while the deficit counter accumulates (carry capped at `nominal + 16 KB`) and
    /// then goes alone in a frame where the channel is not squeezed (`allowance ≥ nominal`): that is the only case in
    /// which a channel exceeds its share, by at most the message's excess. Returns the bytes taken.
    fn take(
        &mut self,
        ch: ChannelId,
        allowance: usize,
        nominal: usize,
        out: &mut Vec<(ChannelId, Vec<u8>)>,
    ) -> usize {
        let i = ch.index();
        let (Some(q), Some(b), Some(c)) = (
            self.queues.get_mut(i),
            self.bytes.get_mut(i),
            self.credit.get_mut(i),
        ) else {
            return 0;
        };
        if q.is_empty() {
            *c = 0; // no carry while idle
            return 0;
        }
        *c = c
            .saturating_add(allowance)
            .min(nominal.saturating_add(16 * 1024));
        let mut sent = 0usize;
        while let Some(front) = q.front() {
            let len = front.len();
            let within = sent.saturating_add(len) <= allowance;
            let oversize_alone = sent == 0 && len > nominal && allowance >= nominal && len <= *c;
            if !(within || oversize_alone) {
                break;
            }
            *c = c.saturating_sub(len);
            sent = sent.saturating_add(len);
            *b = b.saturating_sub(len);
            if let Some(m) = q.pop_front() {
                out.push((ch, m));
            }
        }
        sent
    }
}

/// One SNAPSHOT chunk of a frame (`vn_proto::vnp::SnapshotChunk` fields), with the id the host reports back with the
/// transport's tracking token ([`crate::Gateway::on_snapshot_sent`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOut {
    /// Encoder-local chunk id.
    pub id: u32,
    /// Snapshot tick (wire form).
    pub tick: u32,
    /// Records in it.
    pub count: u8,
    /// Bit-packed records (`vn-repl` kinematic records against acked baselines).
    pub records: Vec<u8>,
}

impl SnapshotOut {
    /// Encoded chunk body size (`tick u32 ‖ n u8 ‖ records`).
    pub fn body_len(&self) -> usize {
        SNAPSHOT_HEADER.saturating_add(self.records.len())
    }

    /// The `vn-proto` chunk to hand to the transport.
    pub fn chunk(&self) -> vn_proto::vnp::Chunk<'_> {
        vn_proto::vnp::Chunk::Snapshot(vn_proto::vnp::SnapshotChunk {
            tick: self.tick,
            count: self.count,
            records: &self.records,
        })
    }
}

/// One built frame for one client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frame {
    /// Tick of the newest mirrored state in it.
    pub tick: WireTick,
    /// Reliable messages, in fill order.
    pub messages: Vec<(ChannelId, Vec<u8>)>,
    /// SNAPSHOT chunks.
    pub snapshots: Vec<SnapshotOut>,
    /// Bytes per channel.
    pub bytes: [usize; 8],
    /// Snapshot records emitted.
    pub records: usize,
    /// Due records that did not fit.
    pub records_deferred: usize,
}

impl Frame {
    /// Total bytes.
    pub fn total(&self) -> usize {
        self.bytes.iter().fold(0usize, |a, b| a.saturating_add(*b))
    }

    /// Bytes on one channel.
    pub fn channel_bytes(&self, ch: ChannelId) -> usize {
        self.bytes.get(ch.index()).copied().unwrap_or(0)
    }
}

fn share(budget: usize, f: f32) -> usize {
    #[allow(clippy::cast_precision_loss)]
    let b = budget as f32 * f;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let out = if b.is_finite() && b > 0.0 {
        b.floor() as usize
    } else {
        0
    };
    out
}

/// Builds one frame for one client within `budget` bytes. Snapshot records are encoded against the client's acked
/// baselines by `snap`; with `tick = None` (no new world tick since this client's last snapshot) the frame carries
/// reliable traffic only, so every snapshot tick names exactly one state per entity (baselines stay unambiguous).
#[allow(clippy::too_many_arguments)]
pub fn build_frame(
    view: &mut ClientView,
    mirror: &Mirror,
    queues: &mut OutQueues,
    budget: usize,
    shares: &Shares,
    tick: Option<Tick>,
    snap: &mut SnapshotEncoder,
    now: Instant,
) -> Frame {
    let mut f = Frame {
        tick: tick.map(|t| t.to_wire()).unwrap_or_default(),
        ..Frame::default()
    };
    let set = |f: &mut Frame, ch: ChannelId, n: usize| {
        if let Some(b) = f.bytes.get_mut(ch.index()) {
            *b = b.saturating_add(n);
        }
    };
    // CONTROL: always served (whole budget available).
    let control = queues.take(ChannelId::Control, budget, budget, &mut f.messages);
    set(&mut f, ChannelId::Control, control);
    let mut remaining = budget.saturating_sub(control);
    let reserved = share(budget, shares.snapshot_min).min(remaining);
    // STATE ≤ 20 % of the frame, never into the snapshot reservation.
    let state_nominal = share(budget, shares.state);
    let state_allow = state_nominal.min(remaining.saturating_sub(reserved));
    let state = queues.take(
        ChannelId::State,
        state_allow,
        state_nominal,
        &mut f.messages,
    );
    set(&mut f, ChannelId::State, state);
    remaining = remaining.saturating_sub(state);

    // SNAPSHOT: accrue, then emit by descending priority (starving first) within what is left after the EVENTS and
    // CHAT caps are set aside (they may only use what they actually need).
    let events_cap = share(budget, shares.events);
    let chat_cap = share(budget, shares.chat);
    let events_need = queues.queued(ChannelId::Events).min(events_cap);
    let chat_need = queues.queued(ChannelId::ChatUi).min(chat_cap);
    let snap_allow = remaining
        .saturating_sub(events_need.saturating_add(chat_need))
        .max(reserved.min(remaining));
    let mut due: Vec<(bool, f32, vn_types::EntityId, vn_types::ClientSlot)> =
        Vec::with_capacity(view.len());
    for v in view.visible_mut() {
        v.acc.accrue(&v.inputs);
        if tick.is_some() && v.acc.due(now) {
            let (starving, p) = v.acc.sort_key(now);
            due.push((starving, p, v.entity, v.slot));
        }
    }
    due.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(b.1.total_cmp(&a.1)).then(a.2.cmp(&b.2)));
    let mut used = 0usize;
    let snap_tick = tick.unwrap_or(Tick::new(0));
    let wire_tick = snap_tick.to_wire().get();
    let mut chunk = ChunkBuilder::new(snap_tick, MAX_SNAPSHOT_CHUNK);
    let mut sent_entities: Vec<vn_types::EntityId> = Vec::with_capacity(due.len());
    let flush = |chunk: ChunkBuilder, snap: &mut SnapshotEncoder, f: &mut Frame| {
        let (count, records, entities) = chunk.finish();
        let id = snap.chunk_built(snap_tick, entities);
        f.snapshots.push(SnapshotOut {
            id,
            tick: wire_tick,
            count,
            records,
        });
    };
    for (_, _, e, slot) in &due {
        let Some(m) = mirror.get(*e) else {
            continue;
        };
        let kin = kinematics(m.position, m.velocity, m.heading);
        // Records are encoded straight into the chunk and rolled back if the frame has no room for them (no
        // per-record buffer and no bit copy: the frame-build cost, ADR-0003 §D12).
        let mut pushed = chunk.push_encoded(snap, *e, *slot, &kin);
        if pushed == Err(RecordError::Full) && !chunk.is_empty() {
            // The current chunk is full: the record would start a new one (a new header) if the budget allows.
            let mut next = ChunkBuilder::new(snap_tick, MAX_SNAPSHOT_CHUNK);
            match next.push_encoded(snap, *e, *slot, &kin) {
                Ok(meta)
                    if used
                        .saturating_add(chunk.byte_len())
                        .saturating_add(next.byte_len())
                        <= snap_allow =>
                {
                    let full = std::mem::replace(&mut chunk, next);
                    used = used.saturating_add(full.byte_len());
                    flush(full, snap, &mut f);
                    snap.commit_meta(*e, *slot, snap_tick, &meta);
                    sent_entities.push(*e);
                    f.records = f.records.saturating_add(1);
                    continue;
                }
                _ => pushed = Err(RecordError::Full),
            }
        }
        match pushed {
            Ok(meta) if used.saturating_add(chunk.byte_len()) <= snap_allow => {
                snap.commit_meta(*e, *slot, snap_tick, &meta);
                sent_entities.push(*e);
                f.records = f.records.saturating_add(1);
            }
            Ok(meta) => {
                chunk.pop_encoded(&meta);
                f.records_deferred = f.records_deferred.saturating_add(1);
            }
            Err(_) => f.records_deferred = f.records_deferred.saturating_add(1),
        }
    }
    if !chunk.is_empty() {
        used = used.saturating_add(chunk.byte_len());
        flush(chunk, snap, &mut f);
    }
    sent_entities.sort_unstable();
    for v in view.visible_mut() {
        if sent_entities.binary_search(&v.entity).is_ok() {
            v.acc.sent(now);
        }
    }
    set(&mut f, ChannelId::Snapshot, used);
    remaining = remaining.saturating_sub(used);
    // EVENTS ≤ 15 %, CHAT ≤ 5 %, BULK takes the rest.
    let events = queues.take(
        ChannelId::Events,
        events_cap.min(remaining),
        events_cap,
        &mut f.messages,
    );
    set(&mut f, ChannelId::Events, events);
    remaining = remaining.saturating_sub(events);
    let chat = queues.take(
        ChannelId::ChatUi,
        chat_cap.min(remaining),
        chat_cap,
        &mut f.messages,
    );
    set(&mut f, ChannelId::ChatUi, chat);
    remaining = remaining.saturating_sub(chat);
    // BULK's nominal share is what the snapshot reservation leaves (45 %); `vn-net` fragments BULK anyway.
    let bulk_nominal = budget.saturating_sub(share(budget, shares.snapshot_min));
    let bulk = queues.take(ChannelId::Bulk, remaining, bulk_nominal, &mut f.messages);
    set(&mut f, ChannelId::Bulk, bulk);
    f
}

/// Per-client pacing offset: `hash(session) mod 50 ms` (§D7).
pub fn pacing_offset(session: SessionId) -> Duration {
    // SplitMix64 finaliser: a fixed, platform-independent spread (not a secret).
    let mut z = session.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    Duration::from_micros(z % 50_000)
}

/// The next frame time strictly after `now` on the client's 50 ms grid anchored at `epoch + offset`.
pub fn next_frame_after(epoch: Instant, offset: Duration, now: Instant) -> Instant {
    let anchor = epoch.checked_add(offset).unwrap_or(epoch);
    if now < anchor {
        return anchor;
    }
    let since = now.saturating_duration_since(anchor).as_micros();
    let k = (since / 50_000).saturating_add(1);
    let micros = u64::try_from(k.saturating_mul(50_000)).unwrap_or(u64::MAX);
    anchor
        .checked_add(Duration::from_micros(micros))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{DEFAULT_KEYFRAME_TICKS, SnapshotEncoder, default_quant};
    use crate::interest::{Candidate, InterestConfig, Viewer};
    use crate::mirror::{EntityFlags, SpawnIn};
    use crate::partition::tests::grid;
    use std::collections::{HashMap, HashSet};
    use vn_types::{
        AuthorityEpoch, CellId, CellLeaseToken, EntityId, LeaseEpoch, SpaceId, Tick, Vec3,
    };

    /// A mirror with `n` entities spread over 400 m and a view selecting them (spawn budget unlimited).
    fn setup(n: u64) -> (Mirror, ClientView) {
        let p = grid(4, 256.0);
        let t = Instant::now();
        let mut m = Mirror::new(100_000);
        let mut cands = Vec::new();
        for i in 0..n {
            let a = i as f32 * 2.399_963;
            let r = 3.0 + i as f32 * (380.0 / n as f32);
            let pos = Vec3::new(512.0 + r * a.cos(), 512.0 + r * a.sin(), 0.0);
            let cell = p.cell_at(SpaceId::BASE, pos).unwrap().cell;
            let s = SpawnIn {
                entity: EntityId::new(i + 1).unwrap(),
                epoch: AuthorityEpoch::new(1),
                archetype: 1,
                position: pos,
                velocity: Vec3::new(1.0, 0.0, 0.0),
                heading: 0,
                flags: EntityFlags::default(),
                controller: None,
                owner: None,
                ownership_epoch: vn_types::OwnershipEpoch::ZERO,
            };
            assert!(m.spawn(
                &p,
                CellLeaseToken {
                    cell,
                    lease_epoch: LeaseEpoch::new(1)
                },
                Tick::new(1),
                &s,
                None,
                t
            ));
            cands.push(Candidate {
                entity: s.entity,
                space: SpaceId::BASE,
                position: pos,
                velocity: s.velocity,
                flags: s.flags,
            });
        }
        let cfg = InterestConfig {
            spawn_base: 1.0e6,
            spawn_max: 1.0e6,
            ..InterestConfig::default()
        };
        let mut view = ClientView::new();
        let viewer = Viewer {
            entity: None,
            space: SpaceId::BASE,
            position: Vec3::new(512.0, 512.0, 0.0),
            velocity: Vec3::ZERO,
            forward: None,
            capsule: false,
            k_class: 128,
            interacting: HashSet::new(),
        };
        let _ = view.update(&viewer, cands.into_iter(), &cfg, t);
        let _ = CellId::new(0);
        (m, view)
    }

    #[test]
    fn frame_stays_within_budget_and_shares() {
        let (mirror, mut view) = setup(400);
        let mut snap = SnapshotEncoder::new(default_quant(), DEFAULT_KEYFRAME_TICKS);
        assert_eq!(view.len(), 128);
        let budget = DownBudget::new(32.0 * 1024.0, 8.0 * 1024.0).frame_bytes();
        assert_eq!(budget, 1638);
        let shares = Shares::default();
        let mut q = OutQueues::new(256 * 1024);
        // Plenty of small reliable traffic on every channel.
        for i in 0..200u32 {
            assert!(q.push(ChannelId::Control, vec![1; 20]));
            assert!(q.push(ChannelId::State, vec![2; 40 + (i % 7) as usize]));
            assert!(q.push(ChannelId::Events, vec![3; 30]));
            assert!(q.push(ChannelId::ChatUi, vec![4; 25]));
            assert!(q.push(ChannelId::Bulk, vec![5; 200]));
        }
        let t0 = Instant::now();
        let mut totals = [0usize; 8];
        for frame_no in 0..60u64 {
            let now = t0 + Duration::from_millis(frame_no * 50);
            let f = build_frame(
                &mut view,
                &mirror,
                &mut q,
                budget,
                &shares,
                Some(Tick::new(frame_no + 1)),
                &mut snap,
                now,
            );
            assert!(
                f.total() <= budget,
                "frame {frame_no}: {} > {budget}",
                f.total()
            );
            assert!(
                f.channel_bytes(ChannelId::State) <= share(budget, 0.20),
                "state cap"
            );
            assert!(
                f.channel_bytes(ChannelId::Events) <= share(budget, 0.15),
                "events cap"
            );
            assert!(
                f.channel_bytes(ChannelId::ChatUi) <= share(budget, 0.05),
                "chat cap"
            );
            for s in &f.snapshots {
                assert!(s.body_len() <= MAX_SNAPSHOT_CHUNK);
            }
            for (i, b) in f.bytes.iter().enumerate() {
                totals[i] += b;
            }
        }
        // Control traffic was served first every frame; the snapshot reservation held whenever records were due.
        assert!(totals[ChannelId::Control.index()] > 0);
        assert!(totals[ChannelId::Snapshot.index()] >= share(budget * 60, 0.40));
    }

    #[test]
    fn tier_rates_and_no_starvation_at_full_budget() {
        let (mirror, mut view) = setup(400);
        let mut snap = SnapshotEncoder::new(default_quant(), DEFAULT_KEYFRAME_TICKS);
        let budget = 1638;
        let shares = Shares::default();
        let mut q = OutQueues::new(1024);
        let t0 = Instant::now();
        let mut sends: HashMap<EntityId, Vec<Instant>> = HashMap::new();
        for frame_no in 0..100u64 {
            let now = t0 + Duration::from_millis(frame_no * 50);
            let before: HashMap<EntityId, Option<Instant>> = view
                .visible()
                .map(|v| (v.entity, v.acc.last_sent()))
                .collect();
            let f = build_frame(
                &mut view,
                &mirror,
                &mut q,
                budget,
                &shares,
                Some(Tick::new(frame_no + 1)),
                &mut snap,
                now,
            );
            assert!(f.total() <= budget);
            // An ideal client acknowledges every chunk: later records are deltas.
            for (k, c) in f.snapshots.iter().enumerate() {
                let token = vn_net::SendToken(frame_no * 1000 + k as u64);
                snap.on_sent(c.id, Some(token));
                assert!(snap.on_delivered(token));
            }
            for v in view.visible() {
                if v.acc.last_sent() != before[&v.entity] {
                    sends.entry(v.entity).or_default().push(now);
                }
            }
        }
        // 128 visible at T0/T1/T2 rates need ≈ (24×20 + 40×10 + 64×4) × 16 B ≈ 18 KB/s < 55 % of 32 KB/s... the
        // spiral puts more entities in T2, so everything fits: no gap above 1 s.
        for v in view.visible() {
            let s = &sends[&v.entity];
            let max_gap = s.windows(2).map(|w| w[1] - w[0]).max().unwrap_or_default();
            assert!(
                max_gap <= Duration::from_millis(1000),
                "{:?} gap {max_gap:?}",
                v.entity
            );
            let hz = s.len() as f32 / 5.0;
            let expect = match v.tier {
                crate::priority::Tier::T0 => 20.0,
                crate::priority::Tier::T1 => 10.0,
                crate::priority::Tier::T2 => 4.0,
                crate::priority::Tier::T3 => 1.0,
            };
            assert!(hz >= expect * 0.9, "{:?} {:?} at {hz} Hz", v.entity, v.tier);
        }
    }

    #[test]
    fn small_budget_degrades_to_fewer_records_never_queueing() {
        let (mirror, mut view) = setup(400);
        let mut snap = SnapshotEncoder::new(default_quant(), DEFAULT_KEYFRAME_TICKS);
        let budget = 8 * 1024 / 20; // floor rate
        let shares = Shares::default();
        let mut q = OutQueues::new(1024);
        let t0 = Instant::now();
        let mut deferred = 0;
        for frame_no in 0..40u64 {
            let now = t0 + Duration::from_millis(frame_no * 50);
            let f = build_frame(
                &mut view,
                &mirror,
                &mut q,
                budget,
                &shares,
                Some(Tick::new(frame_no + 1)),
                &mut snap,
                now,
            );
            assert!(f.total() <= budget);
            deferred += f.records_deferred;
        }
        assert!(deferred > 0, "overload shows as deferred records");
        // Starving entries go first, so every entity is still sent within ~2 s at the floor budget.
        for v in view.visible() {
            assert!(v.acc.last_sent().is_some(), "{:?} never sent", v.entity);
        }
    }

    #[test]
    fn large_reliable_message_waits_for_credit() {
        let mut q = OutQueues::new(64 * 1024);
        assert!(q.push(ChannelId::Events, vec![0; 2000]));
        let mut out = Vec::new();
        let mut frames = 0;
        while q.take(ChannelId::Events, 245, 245, &mut out) == 0 {
            frames += 1;
            assert!(frames < 20);
        }
        assert_eq!(frames, 8); // 9 × 245 = 2205 ≥ 2000
        assert!(
            !q.push(ChannelId::Events, vec![0; 64 * 1024 + 1]),
            "bounded queue"
        );
    }

    #[test]
    fn down_budget_controller() {
        let t0 = Instant::now();
        let mut b = DownBudget::new(32_768.0, 8_192.0);
        b.on_stats(
            0.10,
            Duration::from_millis(50),
            Duration::from_millis(40),
            t0,
        );
        assert!((b.bps() - 24_576.0).abs() < 1e-6);
        b.on_stats(
            0.10,
            Duration::from_millis(50),
            Duration::from_millis(40),
            t0 + Duration::from_millis(500),
        );
        assert!(
            (b.bps() - 24_576.0).abs() < 1e-6,
            "≤1 adjustment per second"
        );
        for s in 1..20u64 {
            b.on_stats(
                0.20,
                Duration::from_millis(50),
                Duration::from_millis(40),
                t0 + Duration::from_secs(s),
            );
        }
        assert!((b.bps() - 8_192.0).abs() < 1e-6, "floor");
        let mut now = t0 + Duration::from_secs(30);
        for _ in 0..200 {
            now += Duration::from_secs(1);
            b.on_stats(
                0.0,
                Duration::from_millis(40),
                Duration::from_millis(40),
                now,
            );
        }
        assert!((b.bps() - 32_768.0).abs() < 1e-6, "cap");
    }

    #[test]
    fn pacing_spreads_clients_over_the_frame() {
        let mut buckets = [0u32; 10];
        for s in 1..=10_000u64 {
            let off = pacing_offset(SessionId::new(s).unwrap());
            assert!(off < FRAME_INTERVAL);
            buckets[(off.as_micros() / 5_000) as usize] += 1;
        }
        assert!(
            buckets.iter().all(|b| (800..=1200).contains(b)),
            "{buckets:?}"
        );
        let e = Instant::now();
        let off = Duration::from_millis(7);
        assert_eq!(next_frame_after(e, off, e), e + off);
        assert_eq!(next_frame_after(e, off, e + off), e + off + FRAME_INTERVAL);
        assert_eq!(
            next_frame_after(e, off, e + Duration::from_millis(60)),
            e + Duration::from_millis(107)
        );
    }
}
