// SPDX-License-Identifier: MIT OR Apache-2.0
//! Attributed quarantine through a current-input slot (contracts §5.14 Q1-Q4; ADR-0001 rev 4 §4 I1-I2).
//!
//! Each sim executor keeps an [`AttributionSlot`] outside the unwinding frames: before an owner update is applied it
//! records the input's session, its player and the entity; before an entity is processed it records the last-writer
//! sessions of the entity's components. When a Cell tick panics (`catch_unwind`), the slot says who to blame:
//!
//! - **Q1** the session of the input being applied, else the last writers of the entity being processed;
//! - **Q2** quarantine per session (disconnect + security event) with an exponential rejoin delay per *player*
//!   (1 → 4 → 16 min …, cap 4 h, decaying after 24 h clean); the level rises only on the **same normalised digest**
//!   (content without sequence or time fields);
//! - **Q3** unattributed faults quarantine nobody at first: a repeat with the same digest from ≤3 sessions sharing a
//!   session quarantines the shared ones; after 3 faults in one Cell within 10 min the sessions present in all three
//!   ticks are quarantined; more than 4 sessions at once need operator confirmation;
//! - **Q4** faults on one entity attributed to ≥2 sessions poison the *data* (entity frozen, alert) and reverse those
//!   sessions' escalation, so victims are not punished for a poisoned record.
//!
//! The book only decides; `auth` enforces rejoin delays and gateways disconnect (actions go out as messages).

use std::collections::{BTreeSet, HashMap, VecDeque};

use vn_repl::schema::Kinematics;
use vn_types::{CellId, EntityId, PlayerId, SessionId, Tick, TickSpan};

/// Most sessions remembered as present in one tick. `[INVENTED]`.
const MAX_TICK_SESSIONS: usize = 256;
/// Most last-writer sessions per attribution. `[INVENTED]`.
const MAX_WRITERS: usize = 16;
/// Q3 window (10 min).
const Q3_WINDOW: TickSpan = TickSpan::from_secs(600);
/// Q4 window. `[INVENTED]`: the Q3 window.
const Q4_WINDOW: TickSpan = TickSpan::from_secs(600);
/// Q2 decay: 24 h clean resets the level.
const Q2_DECAY: TickSpan = TickSpan::from_secs(86_400);
/// Q2 cap: 4 h.
const Q2_CAP_MIN: u64 = 240;
/// Sessions quarantined at once without operator confirmation (Q3).
const Q3_MAX_SESSIONS: usize = 4;
/// Bounds of the book's maps. `[INVENTED]`.
const MAX_PLAYERS: usize = 1 << 16;

/// FNV-1a 64 over bytes (digest equality only; not a security boundary).
fn fnv(bytes: impl IntoIterator<Item = u8>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The normalised digest of an owner update: entity and content, without sequence, epoch or time fields (Q2).
pub fn input_digest(entity: EntityId, kin: &Kinematics) -> u64 {
    let mut v: Vec<u8> = Vec::with_capacity(40);
    v.extend_from_slice(&entity.get().to_le_bytes());
    for f in [
        kin.pos.x, kin.pos.y, kin.pos.z, kin.vel.x, kin.vel.y, kin.vel.z, kin.yaw,
    ] {
        v.extend_from_slice(&f.to_bits().to_le_bytes());
    }
    v.push(kin.flags);
    fnv(v)
}

/// What the slot knows at the moment of a fault.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FaultContext {
    /// Sessions the fault is attributed to (Q1), with players where known.
    pub attributed: Vec<(SessionId, Option<PlayerId>)>,
    /// The entity being processed, if any.
    pub entity: Option<EntityId>,
    /// The normalised digest of the input or entity content.
    pub digest: u64,
    /// Sessions whose inputs were applied in the faulting tick (Q3).
    pub present: Vec<(SessionId, PlayerId)>,
}

/// The per-executor attribution slot.
#[derive(Debug, Clone, Default)]
pub struct AttributionSlot {
    input: Option<(SessionId, PlayerId)>,
    entity: Option<EntityId>,
    writers: Vec<SessionId>,
    digest: u64,
    present: Vec<(SessionId, PlayerId)>,
}

impl AttributionSlot {
    /// An empty slot.
    pub fn new() -> Self {
        Self::default()
    }
    /// Starts a Cell tick.
    pub fn begin_tick(&mut self) {
        self.input = None;
        self.entity = None;
        self.writers.clear();
        self.digest = 0;
        self.present.clear();
    }
    /// Before applying an owner update.
    pub fn begin_input(
        &mut self,
        session: SessionId,
        player: PlayerId,
        entity: EntityId,
        digest: u64,
    ) {
        self.input = Some((session, player));
        self.entity = Some(entity);
        self.digest = digest;
        if self.present.len() < MAX_TICK_SESSIONS
            && !self.present.iter().any(|(s, _)| *s == session)
        {
            self.present.push((session, player));
        }
    }
    /// Before processing an entity (post-input work: hooks, scripts from M2).
    pub fn begin_entity(&mut self, entity: EntityId, writers: &[SessionId], digest: u64) {
        self.input = None;
        self.entity = Some(entity);
        self.writers.clear();
        self.writers
            .extend(writers.iter().take(MAX_WRITERS).copied());
        self.digest = digest;
    }
    /// After an input or entity step completed.
    pub fn end_step(&mut self) {
        self.input = None;
        self.entity = None;
        self.writers.clear();
        self.digest = 0;
    }
    /// The context of a fault happening now.
    pub fn snapshot(&self) -> FaultContext {
        let attributed = match self.input {
            Some((s, p)) => vec![(s, Some(p))],
            None => self
                .writers
                .iter()
                .map(|s| {
                    let p = self.present.iter().find(|(x, _)| x == s).map(|(_, p)| *p);
                    (*s, p)
                })
                .collect(),
        };
        FaultContext {
            attributed,
            entity: self.entity,
            digest: self.digest,
            present: self.present.clone(),
        }
    }
}

/// A decision of the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineAction {
    /// Disconnect `session` and refuse its player's rejoin for `rejoin_delay` (Q2).
    Quarantine {
        /// The session.
        session: SessionId,
        /// Its player, when known.
        player: Option<PlayerId>,
        /// Rejoin delay.
        rejoin_delay: TickSpan,
        /// Escalation level (1 = first).
        level: u32,
        /// The normalised digest.
        digest: u64,
    },
    /// Reverse a quarantine (Q4: the data was poisoned, the sessions were victims).
    Lift {
        /// The session.
        session: SessionId,
        /// Its player, when known.
        player: Option<PlayerId>,
    },
    /// Freeze an entity whose faults are attributed to several sessions (Q4) and alert.
    Poison {
        /// The Cell.
        cell: CellId,
        /// The entity.
        entity: EntityId,
    },
    /// More than 4 sessions would be quarantined for one fault pattern: needs operator confirmation (Q3).
    NeedsOperator {
        /// The Cell.
        cell: CellId,
        /// The candidate sessions.
        sessions: Vec<SessionId>,
    },
}

#[derive(Debug, Clone, Copy)]
struct PlayerRecord {
    level: u32,
    digest: u64,
    last_fault: Tick,
}

#[derive(Debug, Clone)]
struct CellFault {
    tick: Tick,
    digest: u64,
    present: Vec<(SessionId, PlayerId)>,
}

/// The quarantine book of one executor.
#[derive(Debug, Clone, Default)]
pub struct QuarantineBook {
    players: HashMap<PlayerId, PlayerRecord>,
    cell_faults: HashMap<CellId, VecDeque<CellFault>>,
    entity_faults: HashMap<EntityId, VecDeque<(Tick, SessionId, Option<PlayerId>)>>,
    poisoned: BTreeSet<EntityId>,
}

/// Rejoin delay for a level: 1 min × 4^(level − 1), capped at 4 h.
pub fn rejoin_delay(level: u32) -> TickSpan {
    let exp = level.saturating_sub(1).min(8);
    let minutes = 4u64.saturating_pow(exp).min(Q2_CAP_MIN);
    TickSpan::from_secs(minutes.saturating_mul(60))
}

impl QuarantineBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// True if the entity is frozen as poison (Q4).
    pub fn is_poisoned(&self, e: EntityId) -> bool {
        self.poisoned.contains(&e)
    }

    fn quarantine(
        &mut self,
        session: SessionId,
        player: Option<PlayerId>,
        digest: u64,
        now: Tick,
    ) -> QuarantineAction {
        let level = match player {
            Some(p) => {
                if !self.players.contains_key(&p) && self.players.len() >= MAX_PLAYERS {
                    // Bounded: an unknown player beyond the bound starts at level 1 without being remembered.
                    1
                } else {
                    let rec = self.players.entry(p).or_insert(PlayerRecord {
                        level: 0,
                        digest,
                        last_fault: now,
                    });
                    if now
                        .checked_since(rec.last_fault)
                        .is_some_and(|d| d >= Q2_DECAY)
                    {
                        rec.level = 0;
                    }
                    rec.level = if rec.level == 0 || rec.digest == digest {
                        rec.level.saturating_add(1)
                    } else {
                        rec.level
                    };
                    rec.digest = digest;
                    rec.last_fault = now;
                    rec.level
                }
            }
            None => 1,
        };
        QuarantineAction::Quarantine {
            session,
            player,
            rejoin_delay: rejoin_delay(level),
            level,
            digest,
        }
    }

    /// Decides the response to a Cell fault in `cell` at `now`.
    pub fn on_fault(
        &mut self,
        cell: CellId,
        fc: &FaultContext,
        now: Tick,
    ) -> Vec<QuarantineAction> {
        let mut actions = Vec::new();
        if !fc.attributed.is_empty() {
            // Q4: the same entity faulting under different sessions is poison, not misbehaviour.
            if let Some(e) = fc.entity {
                let hist = self.entity_faults.entry(e).or_default();
                while hist
                    .front()
                    .is_some_and(|(t, _, _)| now.checked_since(*t).is_some_and(|d| d >= Q4_WINDOW))
                {
                    hist.pop_front();
                }
                for (s, p) in &fc.attributed {
                    if hist.len() < 64 {
                        hist.push_back((now, *s, *p));
                    }
                }
                let sessions: BTreeSet<SessionId> = hist.iter().map(|(_, s, _)| *s).collect();
                if sessions.len() >= 2 {
                    let victims: Vec<(SessionId, Option<PlayerId>)> = {
                        let mut v: Vec<_> = hist.iter().map(|(_, s, p)| (*s, *p)).collect();
                        v.sort_by_key(|(s, _)| *s);
                        v.dedup_by_key(|(s, _)| *s);
                        v
                    };
                    self.poisoned.insert(e);
                    actions.push(QuarantineAction::Poison { cell, entity: e });
                    for (s, p) in victims {
                        if let Some(p) = p
                            && let Some(rec) = self.players.get_mut(&p)
                        {
                            rec.level = rec.level.saturating_sub(1);
                        }
                        actions.push(QuarantineAction::Lift {
                            session: s,
                            player: p,
                        });
                    }
                    return actions;
                }
            }
            for (s, p) in &fc.attributed {
                actions.push(self.quarantine(*s, *p, fc.digest, now));
            }
            return actions;
        }

        // Q3: unattributed.
        let faults = self.cell_faults.entry(cell).or_default();
        while faults
            .front()
            .is_some_and(|f| now.checked_since(f.tick).is_some_and(|d| d >= Q3_WINDOW))
        {
            faults.pop_front();
        }
        let mut present = fc.present.clone();
        present.truncate(MAX_TICK_SESSIONS);
        let current = CellFault {
            tick: now,
            digest: fc.digest,
            present,
        };
        let mut candidates: BTreeSet<(SessionId, PlayerId)> = BTreeSet::new();
        // Repeat rule: same digest, both from ≤3 sessions, sharing a session.
        if current.present.len() <= 3 {
            for f in faults.iter() {
                if f.digest == current.digest && f.present.len() <= 3 {
                    for s in &current.present {
                        if f.present.iter().any(|x| x.0 == s.0) {
                            candidates.insert(*s);
                        }
                    }
                }
            }
        }
        if faults.len() >= 8 {
            faults.pop_front();
        }
        faults.push_back(current);
        // Three faults in one Cell within the window: sessions present in all three ticks.
        if faults.len() >= 3 {
            let last3: Vec<&CellFault> = faults.iter().rev().take(3).collect();
            if let Some(first) = last3.first() {
                for s in &first.present {
                    if last3.iter().all(|f| f.present.iter().any(|x| x.0 == s.0)) {
                        candidates.insert(*s);
                    }
                }
            }
        }
        if candidates.is_empty() {
            return actions;
        }
        if candidates.len() > Q3_MAX_SESSIONS {
            actions.push(QuarantineAction::NeedsOperator {
                cell,
                sessions: candidates.iter().map(|(s, _)| *s).collect(),
            });
            return actions;
        }
        for (s, p) in candidates {
            actions.push(self.quarantine(s, Some(p), fc.digest, now));
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> SessionId {
        SessionId::new(n).unwrap()
    }
    fn p(n: u64) -> PlayerId {
        PlayerId::new(n).unwrap()
    }
    fn e(n: u64) -> EntityId {
        EntityId::new(n).unwrap()
    }

    #[test]
    fn q1_q2_attributed_input_escalates_on_same_digest() {
        let mut book = QuarantineBook::new();
        let mut slot = AttributionSlot::new();
        slot.begin_tick();
        slot.begin_input(s(1), p(10), e(5), 0xAB);
        let fc = slot.snapshot();
        assert_eq!(fc.attributed, vec![(s(1), Some(p(10)))]);
        let a = book.on_fault(CellId::new(1), &fc, Tick::new(0));
        assert!(matches!(
            a[..],
            [QuarantineAction::Quarantine { level: 1, .. }]
        ));
        assert_eq!(rejoin_delay(1), TickSpan::from_secs(60));
        // Same player, new session, same digest (on another entity): level 2 → 4 min.
        slot.begin_input(s(2), p(10), e(6), 0xAB);
        let a = book.on_fault(CellId::new(1), &slot.snapshot(), Tick::new(100));
        assert!(matches!(
            a[..],
            [QuarantineAction::Quarantine { level: 2, .. }]
        ));
        assert_eq!(rejoin_delay(2), TickSpan::from_secs(240));
        // A different digest does not escalate.
        slot.begin_input(s(3), p(10), e(7), 0xCD);
        let a = book.on_fault(CellId::new(1), &slot.snapshot(), Tick::new(200));
        assert!(matches!(
            a[..],
            [QuarantineAction::Quarantine { level: 2, .. }]
        ));
        assert_eq!(rejoin_delay(20), TickSpan::from_secs(4 * 3600), "cap 4 h");
    }

    #[test]
    fn q1_post_input_faults_blame_last_writers() {
        let mut slot = AttributionSlot::new();
        slot.begin_tick();
        slot.begin_input(s(4), p(40), e(1), 1);
        slot.end_step();
        slot.begin_entity(e(1), &[s(4)], 2);
        let fc = slot.snapshot();
        assert_eq!(fc.attributed, vec![(s(4), Some(p(40)))]);
    }

    #[test]
    fn q3_unattributed_quarantines_nobody_at_first() {
        let mut book = QuarantineBook::new();
        let cell = CellId::new(1);
        let mut fc = FaultContext {
            digest: 9,
            present: vec![(s(1), p(1)), (s(2), p(2))],
            ..Default::default()
        };
        assert!(book.on_fault(cell, &fc, Tick::new(0)).is_empty());
        // Repeat with the same digest and a shared session: only the shared one.
        fc.present = vec![(s(2), p(2)), (s(3), p(3))];
        let a = book.on_fault(cell, &fc, Tick::new(10));
        assert_eq!(a.len(), 1);
        assert!(matches!(a[0], QuarantineAction::Quarantine { session, .. } if session == s(2)));
    }

    #[test]
    fn q3_three_faults_intersection_and_operator_cap() {
        let mut book = QuarantineBook::new();
        let cell = CellId::new(1);
        let crowd: Vec<_> = (1..=10).map(|i| (s(i), p(i))).collect();
        for (i, d) in [1u64, 2, 3].iter().enumerate() {
            let fc = FaultContext {
                digest: *d,
                present: crowd.clone(),
                ..Default::default()
            };
            let a = book.on_fault(cell, &fc, Tick::new(i as u64 * 100));
            if i < 2 {
                assert!(a.is_empty());
            } else {
                assert!(matches!(a[..], [QuarantineAction::NeedsOperator { .. }]));
            }
        }
    }

    #[test]
    fn q4_poisoned_entity_reverses_escalation() {
        let mut book = QuarantineBook::new();
        let cell = CellId::new(1);
        let mut slot = AttributionSlot::new();
        slot.begin_tick();
        slot.begin_input(s(1), p(1), e(9), 5);
        assert!(matches!(
            book.on_fault(cell, &slot.snapshot(), Tick::new(0))[..],
            [QuarantineAction::Quarantine { .. }]
        ));
        slot.begin_input(s(2), p(2), e(9), 6);
        let a = book.on_fault(cell, &slot.snapshot(), Tick::new(5));
        assert!(a.contains(&QuarantineAction::Poison { cell, entity: e(9) }));
        assert!(a.contains(&QuarantineAction::Lift {
            session: s(1),
            player: Some(p(1))
        }));
        assert!(a.contains(&QuarantineAction::Lift {
            session: s(2),
            player: Some(p(2))
        }));
        assert!(book.is_poisoned(e(9)));
    }
}
