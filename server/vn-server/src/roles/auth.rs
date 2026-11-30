// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `auth` role on the bus: `SessionBind` from gateways (T4, T12), `SessionRecord` to every receiver that binds
//! sessions (cell workers, services, the store and gateways; ADR-0002 §D9 row 9), the session lifecycle, and the
//! enforcement of quarantines (Q2: disconnect plus a per-player rejoin delay).
//!
//! **M1 scope.** `/join` needs `front` (HTTPS, `TODO(M2)`), so no client can obtain a `/join` token in M1, and
//! `vn_auth::JoinService::session_bind` cannot check one: the gateway does not have the token's private MAC
//! (`vn-net` does not surface it yet). This binder therefore accepts only **dev tokens** (loopback tokens minted with
//! the world's dev key, `run/dev/token.key`), in the dev profile or a non-public `--dev-tokens` world, and maps each
//! SessionId to a PlayerId of the same value `[INVENTED]`. Everything else is refused as `Invalid` (T4 security
//! event at the gateway).
//!
//! T12 holds: a session binds to exactly one gateway; a later bind from another *live* gateway is `Refused` without
//! a security event. The `SessionRecord` is broadcast **before** the bind is answered, so a Cell knows the session
//! (T12 session view) before the client can send its first owner update.
//!
//! **Lifecycle** (ADR-0003 "disconnected peds linger 30 s"): `Active` → `Linger` when the bound gateway is
//! deny-listed (its child exited: `CertDenyList` from `cm`) or reports the session ended → `Closed` after
//! [`LINGER`] unless the session binds again (through any live gateway; no new avatar). Closed sessions leave the
//! table, so it never fills up with dead sessions (T4code-21, T4secu-4). Receivers despawn a closed session's avatars.
//!
//! **Record versions** `[INVENTED]` (NEEDS network-architect: a field in `SessionRecord`): `version = seq << 2 |
//! tag`, where `seq` is monotonic across `auth` restarts (wall-clock microseconds, never below the previous value)
//! and the tag says what the record asks of receivers ([`tag`]): [`TAG_PLACE`] only on the broadcast of a fresh
//! bind, so exactly one placement happens per session; replays to new links (a restarted worker) and rebinds carry
//! [`TAG_REFRESH`] and never place a second avatar (T4code-14).
//!
//! **Quarantine** ([`quarantine`]): the session is closed at once (its avatars despawn), its gateway gets
//! `Evict{Quarantine}`, and its player's binds are refused for the Q2 rejoin delay (1 min × 4^(level−1), cap 4 h,
//! `vn_cell_worker::quarantine::rejoin_delay`; the level rises on a repeat within 24 h).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::msg::{
    BindOutcome, Evict, EvictReason, SessionBindResult, SessionRecord, SessionState,
};
use vn_bus::{Bus, BusMessage, Inbound, LinkId, SendMeta};
use vn_types::{NodeId, PlayerId, Role, SessionId};

/// Most live sessions (`[INVENTED]`, the gateway's own cap is 10,000 per gateway).
pub const MAX_SESSIONS: usize = 60_000;
/// How long a disconnected session lingers before it closes (ADR-0003 §D10: peds linger 30 s).
pub const LINGER: Duration = Duration::from_secs(30);
/// Most players under a rejoin delay (`[INVENTED]`).
const MAX_QUARANTINED: usize = 65_536;
/// Most gateways remembered as dead (`[INVENTED]`).
const MAX_DEAD_GATEWAYS: usize = 4096;
/// A repeat quarantine within this window raises the level (Q2 "decaying after 24 h clean").
const Q2_DECAY: Duration = Duration::from_secs(86_400);
/// Closed records replayed to new links for this long, so a worker restarted meanwhile still despawns the
/// avatar it restores from a checkpoint (`[INVENTED]`).
const TOMBSTONE_TTL: Duration = Duration::from_secs(120);
/// Most tombstones kept (`[INVENTED]`).
const MAX_TOMBSTONES: usize = 4096;

/// Version tag: a fresh bind; the placement Cell's holder spawns the avatar.
pub const TAG_PLACE: u64 = 0;
/// Version tag: the same session again (replay to a new link, rebind): never a placement.
pub const TAG_REFRESH: u64 = 1;
/// Version tag: lingering.
pub const TAG_LINGER: u64 = 2;
/// Version tag: closed.
pub const TAG_CLOSED: u64 = 3;

/// The tag of a record version.
pub const fn tag(version: u64) -> u64 {
    version & 3
}

/// True if a receiver should place an avatar for this record (a fresh bind, exactly once per session).
pub fn wants_placement(r: &SessionRecord) -> bool {
    r.state == SessionState::Active && tag(r.version) == TAG_PLACE
}

/// One bound session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The player.
    pub player: PlayerId,
    /// The gateway it is bound to.
    pub gateway: NodeId,
    /// Record version (of the last record sent).
    pub version: u64,
    /// When it was bound.
    pub since: Instant,
    /// `Active` or `Linger`.
    pub state: SessionState,
    /// When a lingering session closes.
    pub linger_until: Option<Instant>,
}

impl Bound {
    fn record(&self, session: SessionId) -> SessionRecord {
        SessionRecord {
            session,
            player: self.player,
            gateway: self.gateway,
            state: self.state,
            version: self.version,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Quarantined {
    until: Instant,
    level: u32,
    last: Instant,
}

/// `auth`'s tables (pure; driven by [`run`], unit-tested directly).
#[derive(Debug, Default)]
pub struct Table {
    sessions: HashMap<SessionId, Bound>,
    quarantined: HashMap<PlayerId, Quarantined>,
    dead_gateways: HashSet<NodeId>,
    tombstones: std::collections::VecDeque<(SessionRecord, Instant)>,
    seq: u64,
}

fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

impl Table {
    /// Next record version with `tag` (monotonic within and across restarts).
    fn version(&mut self, tag: u64) -> u64 {
        self.seq = self.seq.saturating_add(1).max(now_us()).min(u64::MAX >> 2);
        (self.seq << 2) | (tag & 3)
    }

    /// Bound sessions now.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    /// True if no session is bound.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
    /// The session, if bound.
    pub fn get(&self, s: SessionId) -> Option<&Bound> {
        self.sessions.get(&s)
    }
    /// True if `player`'s binds are refused now (Q2 rejoin delay).
    pub fn is_quarantined(&self, player: PlayerId, now: Instant) -> bool {
        self.quarantined.get(&player).is_some_and(|q| q.until > now)
    }

    /// The decision for one bind.
    pub fn bind(
        &mut self,
        spec: AuthSpec,
        session: SessionId,
        gateway: NodeId,
        now: Instant,
    ) -> (BindOutcome, Option<SessionRecord>) {
        if !spec.dev_tokens {
            // TODO(M2): /join records via front and the token MAC from vn-net (T4).
            return (BindOutcome::Invalid { reason: 1 }, None);
        }
        let Ok(player) = PlayerId::new(session.get()) else {
            return (BindOutcome::Invalid { reason: 2 }, None);
        };
        if self.is_quarantined(player, now) {
            tracing::info!(session = %session, player = %player, "auth: bind refused: the player is under a rejoin delay (Q2)");
            return (BindOutcome::Refused, None);
        }
        if let Some(b) = self.sessions.get(&session).copied() {
            let old_dead = self.dead_gateways.contains(&b.gateway);
            let same = b.gateway == gateway;
            if same && b.state == SessionState::Active {
                return (BindOutcome::Bound { player: b.player }, None);
            }
            if !same && b.state == SessionState::Active && !old_dead {
                // T12: bound to another live gateway.
                return (BindOutcome::Refused, None);
            }
            // Back from linger (or its gateway died): the same session, its avatar kept, no placement.
            self.tombstones.retain(|(r, _)| r.session != session);
            let version = self.version(TAG_REFRESH);
            let nb = Bound {
                gateway,
                version,
                state: SessionState::Active,
                linger_until: None,
                ..b
            };
            self.sessions.insert(session, nb);
            return (
                BindOutcome::Bound { player: b.player },
                Some(nb.record(session)),
            );
        }
        if self.sessions.len() >= MAX_SESSIONS || self.dead_gateways.contains(&gateway) {
            return (BindOutcome::Refused, None);
        }
        let version = self.version(TAG_PLACE);
        self.tombstones.retain(|(r, _)| r.session != session);
        let b = Bound {
            player,
            gateway,
            version,
            since: now,
            state: SessionState::Active,
            linger_until: None,
        };
        self.sessions.insert(session, b);
        (BindOutcome::Bound { player }, Some(b.record(session)))
    }

    fn linger(&mut self, session: SessionId, now: Instant) -> Option<SessionRecord> {
        let version = self.version(TAG_LINGER);
        let b = self.sessions.get_mut(&session)?;
        if b.state != SessionState::Active {
            return None;
        }
        b.state = SessionState::Linger;
        b.linger_until = Some(now + LINGER);
        b.version = version;
        Some(b.record(session))
    }

    /// The bound gateway reported the session ended: it lingers.
    pub fn ended(
        &mut self,
        session: SessionId,
        gateway: NodeId,
        now: Instant,
    ) -> Option<SessionRecord> {
        if self.sessions.get(&session)?.gateway != gateway {
            return None;
        }
        self.linger(session, now)
    }

    /// These gateways' children exited (deny-listed): their sessions linger and may bind again elsewhere.
    pub fn gateways_dead(&mut self, nodes: &[NodeId], now: Instant) -> Vec<SessionRecord> {
        let mut fresh = Vec::new();
        for n in nodes {
            if self.dead_gateways.len() < MAX_DEAD_GATEWAYS && self.dead_gateways.insert(*n) {
                fresh.push(*n);
            }
        }
        if fresh.is_empty() {
            return Vec::new();
        }
        let hit: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, b)| fresh.contains(&b.gateway))
            .map(|(s, _)| *s)
            .collect();
        hit.into_iter()
            .filter_map(|s| self.linger(s, now))
            .collect()
    }

    fn close(&mut self, session: SessionId) -> Option<(SessionRecord, NodeId)> {
        let version = self.version(TAG_CLOSED);
        let b = self.sessions.remove(&session)?;
        let rec = Bound {
            state: SessionState::Closed,
            version,
            ..b
        }
        .record(session);
        if self.tombstones.len() >= MAX_TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back((rec.clone(), Instant::now()));
        Some((rec, b.gateway))
    }

    /// Lingering sessions whose time is up close; expired rejoin delays are forgotten.
    pub fn expire(&mut self, now: Instant) -> Vec<SessionRecord> {
        let due: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, b)| b.linger_until.is_some_and(|t| t <= now))
            .map(|(s, _)| *s)
            .collect();
        self.quarantined
            .retain(|_, q| now.saturating_duration_since(q.last) < Q2_DECAY || q.until > now);
        while self
            .tombstones
            .front()
            .is_some_and(|(_, t)| now.saturating_duration_since(*t) >= TOMBSTONE_TTL)
        {
            self.tombstones.pop_front();
        }
        due.into_iter()
            .filter_map(|s| self.close(s).map(|(r, _)| r))
            .collect()
    }

    /// Q2: closes `session` at once and refuses its player's binds for the rejoin delay. Returns the closed record,
    /// the gateway to evict it from, and the delay.
    pub fn quarantine(
        &mut self,
        session: SessionId,
        now: Instant,
    ) -> Option<(SessionRecord, NodeId, Duration, u32)> {
        let player = self.sessions.get(&session)?.player;
        let (rec, gateway) = self.close(session)?;
        let level = match self.quarantined.get(&player) {
            Some(q) if now.saturating_duration_since(q.last) < Q2_DECAY => q.level.saturating_add(1),
            _ => 1,
        };
        let delay = vn_cell_worker::quarantine::rejoin_delay(level).as_duration();
        if self.quarantined.len() < MAX_QUARANTINED || self.quarantined.contains_key(&player) {
            self.quarantined.insert(
                player,
                Quarantined {
                    until: now + delay,
                    level,
                    last: now,
                },
            );
        }
        Some((rec, gateway, delay, level))
    }

    /// Every live session's current record (replays to new links carry [`TAG_REFRESH`]: never a placement), then
    /// the recently closed ones.
    fn replay(&self) -> Vec<SessionRecord> {
        let mut v: Vec<SessionRecord> = self
            .sessions
            .iter()
            .map(|(s, b)| {
                let mut r = b.record(*s);
                if tag(r.version) == TAG_PLACE {
                    r.version |= TAG_REFRESH;
                }
                r
            })
            .collect();
        v.extend(self.tombstones.iter().map(|(r, _)| r.clone()));
        v
    }
}

/// `auth`'s session table (shared with the management backend and the control channel).
#[derive(Debug, Default)]
pub struct AuthState {
    table: Mutex<Table>,
}

impl AuthState {
    fn with<R>(&self, f: impl FnOnce(&mut Table) -> R) -> R {
        f(&mut self.table.lock().unwrap_or_else(PoisonError::into_inner))
    }
    /// Bound sessions, newest first, at most `limit`.
    pub fn sessions(&self, limit: usize) -> Vec<(SessionId, Bound)> {
        self.with(|t| {
            let mut v: Vec<(SessionId, Bound)> = t.sessions.iter().map(|(s, b)| (*s, *b)).collect();
            v.sort_by_key(|(_, b)| core::cmp::Reverse(b.since));
            v.truncate(limit);
            v
        })
    }
    /// Live session count.
    pub fn len(&self) -> usize {
        self.with(|t| t.len())
    }
    /// True if no session is bound.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What `auth` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthSpec {
    /// Accept dev tokens (see the module docs).
    pub dev_tokens: bool,
}

fn receives_records(roles: vn_types::RoleSet) -> bool {
    [Role::CellWorker, Role::Services, Role::Store, Role::Gateway]
        .iter()
        .any(|r| roles.contains(*r))
}

fn broadcast(bus: &Bus, records: &[SessionRecord]) {
    if records.is_empty() {
        return;
    }
    for l in bus.links() {
        if receives_records(l.peer().roles()) {
            for r in records {
                let _ = l.try_send(r, SendMeta::default());
            }
        }
    }
}

/// Q2 enforcement (the cell manager's crash-ring attribution in the cluster of one, relayed by the supervisor):
/// closes the session (receivers despawn its avatars), evicts it from its gateway and starts its player's rejoin
/// delay. Returns false if the session is not bound.
pub fn quarantine(bus: &Bus, state: &AuthState, session: SessionId) -> bool {
    let Some((rec, gateway, delay, level)) = state.with(|t| t.quarantine(session, Instant::now()))
    else {
        tracing::info!(session = %session, "auth: quarantine of an unbound session ignored");
        return false;
    };
    tracing::warn!(target: "security", r#type = "auth.quarantine", action = "evict", session = %session, player = %rec.player, gateway = %gateway, level, rejoin_delay_s = delay.as_secs(), "session quarantined (Q2)");
    broadcast(bus, std::slice::from_ref(&rec));
    match bus.link_to(gateway) {
        Some(l) => {
            let ev = Evict {
                session,
                reason: EvictReason::Quarantine,
            };
            if let Err(e) = l.try_send(&ev, SendMeta::default()) {
                tracing::warn!(session = %session, error = %e, "auth: Evict not sent");
            }
        }
        None => tracing::warn!(session = %session, %gateway, "auth: no link to the session's gateway for Evict"),
    }
    true
}

/// Runs `auth` on `bus` until `stop`.
pub async fn run(spec: AuthSpec, bus: Bus, state: Arc<AuthState>, mut stop: watch::Receiver<bool>) {
    let Some(mut inbox) = bus.take_inbox() else {
        tracing::error!("auth: bus inbox already taken");
        return;
    };
    let mut known_links: HashSet<LinkId> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            m = inbox.recv() => match m {
                Some(inb) => on_inbound(&spec, &bus, &state, inb),
                None => break,
            },
            _ = tick.tick() => {
                let closed = state.with(|t| t.expire(Instant::now()));
                for r in &closed {
                    tracing::info!(session = %r.session, "auth: session closed after linger");
                }
                broadcast(&bus, &closed);
                // New links (a restarted child) learn every live session; a replay never places an avatar.
                let links = bus.links();
                let live: HashSet<LinkId> = links.iter().map(vn_bus::Link::id).collect();
                let mut replay: Option<Vec<SessionRecord>> = None;
                for l in &links {
                    if known_links.contains(&l.id()) || !receives_records(l.peer().roles()) {
                        continue;
                    }
                    let records = replay.get_or_insert_with(|| state.with(|t| t.replay()));
                    for r in records.iter() {
                        let _ = l.try_send(r, SendMeta::default());
                    }
                }
                known_links = live;
            }
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            break;
        }
    }
}

fn on_inbound(spec: &AuthSpec, bus: &Bus, state: &AuthState, mut inb: Inbound) {
    let peer = *inb.peer();
    match &inb.message {
        BusMessage::CertDenyList(d) if peer.has_role(Role::CellManager) => {
            let nodes: Vec<NodeId> = d.nodes.iter().copied().collect();
            let lingering = state.with(|t| t.gateways_dead(&nodes, Instant::now()));
            if !lingering.is_empty() {
                tracing::info!(sessions = lingering.len(), "auth: a gateway exited; its sessions linger");
            }
            broadcast(bus, &lingering);
            return;
        }
        BusMessage::SessionBind(_) => {}
        other => {
            tracing::trace!(ty = ?other.message_type(), "auth: inbound message not handled");
            return;
        }
    }
    let BusMessage::SessionBind(b) = &inb.message else {
        return;
    };
    if !peer.has_role(Role::Gateway) {
        return;
    }
    let gateway = peer.node();
    let (outcome, record) = state.with(|t| t.bind(*spec, b.session, gateway, Instant::now()));
    if let Some(r) = &record {
        broadcast(bus, std::slice::from_ref(r));
        tracing::info!(session = %r.session, player = %r.player, gateway = %gateway, placement = wants_placement(r), "auth: session bound (dev token)");
    } else if matches!(outcome, BindOutcome::Invalid { .. }) {
        tracing::warn!(target: "security", r#type = "auth.sessionbind_refused", action = "reject", session = %b.session, gateway = %gateway, "session bind refused");
    }
    let res = SessionBindResult {
        session: b.session,
        outcome,
    };
    if let Err(e) = inb.respond(&res, SendMeta::default()) {
        tracing::debug!(error = %e, "auth: SessionBind answer not sent");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: AuthSpec = AuthSpec { dev_tokens: true };

    fn sid(v: u64) -> SessionId {
        SessionId::new(v).unwrap()
    }

    #[test]
    fn t12_one_gateway_per_session_and_dev_only() {
        let mut t = Table::default();
        let s = sid(42);
        let (g1, g2) = (NodeId::new(5), NodeId::new(6));
        let now = Instant::now();
        let (o, r) = t.bind(DEV, s, g1, now);
        assert!(matches!(o, BindOutcome::Bound { .. }));
        let r = r.unwrap();
        assert_eq!((r.gateway, r.state), (g1, SessionState::Active));
        assert!(wants_placement(&r), "a fresh bind places the avatar");
        // Same gateway again: idempotent, no new record.
        let (o, r) = t.bind(DEV, s, g1, now);
        assert!(matches!(o, BindOutcome::Bound { .. }) && r.is_none());
        // Another live gateway: refused without a security event (T12).
        let (o, r) = t.bind(DEV, s, g2, now);
        assert_eq!(o, BindOutcome::Refused);
        assert!(r.is_none());
        // Without dev tokens nothing binds in M1.
        let (o, _) = Table::default().bind(AuthSpec { dev_tokens: false }, s, g1, now);
        assert!(matches!(o, BindOutcome::Invalid { .. }));
    }

    #[test]
    fn sessions_of_a_dead_gateway_linger_then_close_and_leave_the_table() {
        let mut t = Table::default();
        let (g1, g2) = (NodeId::new(5), NodeId::new(6));
        let now = Instant::now();
        for i in 1..=3 {
            t.bind(DEV, sid(i), g1, now);
        }
        t.bind(DEV, sid(9), g2, now);
        let lingering = t.gateways_dead(&[g1], now);
        assert_eq!(lingering.len(), 3);
        assert!(lingering.iter().all(|r| r.state == SessionState::Linger && !wants_placement(r)));
        // The same deny-list again changes nothing.
        assert!(t.gateways_dead(&[g1], now).is_empty());
        assert!(t.expire(now + Duration::from_secs(1)).is_empty(), "still lingering");
        let closed = t.expire(now + LINGER + Duration::from_millis(1));
        assert_eq!(closed.len(), 3);
        assert!(closed.iter().all(|r| r.state == SessionState::Closed));
        assert_eq!(t.len(), 1, "closed sessions leave the table (T4code-21)");
        // Versions only grow, so receivers apply every step.
        let v = |s| t.get(sid(s)).map(|b| b.version);
        assert!(v(9).is_some());
    }

    #[test]
    fn a_session_rebinds_through_a_new_gateway_after_its_gateway_died_without_a_new_avatar() {
        let mut t = Table::default();
        let (g1, g2) = (NodeId::new(5), NodeId::new(6));
        let now = Instant::now();
        let (_, first) = t.bind(DEV, sid(7), g1, now);
        let first = first.unwrap();
        t.gateways_dead(&[g1], now);
        let (o, r) = t.bind(DEV, sid(7), g2, now);
        assert!(matches!(o, BindOutcome::Bound { .. }));
        let r = r.unwrap();
        assert_eq!((r.gateway, r.state), (g2, SessionState::Active));
        assert!(!wants_placement(&r), "the lingering avatar is kept: no second placement");
        assert!(r.version > first.version);
        // A dead gateway binds nothing new.
        let (o, _) = t.bind(DEV, sid(8), g1, now);
        assert_eq!(o, BindOutcome::Refused);
    }

    #[test]
    fn recently_closed_sessions_are_replayed_so_a_restarted_worker_despawns_them() {
        let mut t = Table::default();
        let now = Instant::now();
        t.bind(DEV, sid(4), NodeId::new(5), now);
        t.bind(DEV, sid(5), NodeId::new(5), now);
        t.quarantine(sid(4), now).unwrap();
        let replay = t.replay();
        assert_eq!(replay.len(), 2);
        assert!(replay.iter().any(|r| r.session == sid(4) && r.state == SessionState::Closed));
        // A fresh bind of the same session clears its tombstone.
        let later = now + Duration::from_secs(61);
        t.bind(DEV, sid(4), NodeId::new(5), later);
        assert!(t.replay().iter().all(|r| r.state != SessionState::Closed));
    }

    #[test]
    fn replays_to_new_links_never_ask_for_a_placement() {
        let mut t = Table::default();
        let now = Instant::now();
        let (_, r) = t.bind(DEV, sid(3), NodeId::new(5), now);
        let r = r.unwrap();
        let replay = t.replay();
        assert_eq!(replay.len(), 1);
        assert!(!wants_placement(&replay[0]));
        assert!(replay[0].version > r.version, "receivers that saw the bind apply the replay too");
    }

    #[test]
    fn quarantine_closes_the_session_and_delays_the_players_rejoin_with_escalation() {
        let mut t = Table::default();
        let g = NodeId::new(5);
        let now = Instant::now();
        t.bind(DEV, sid(11), g, now);
        let (rec, gw, delay, level) = t.quarantine(sid(11), now).unwrap();
        assert_eq!((rec.state, gw, level), (SessionState::Closed, g, 1));
        assert_eq!(delay, Duration::from_secs(60));
        assert!(t.get(sid(11)).is_none());
        // The player cannot rejoin during the delay, with any session of the same player.
        let (o, _) = t.bind(DEV, sid(11), g, now + Duration::from_secs(30));
        assert_eq!(o, BindOutcome::Refused);
        // After the delay it can; a repeat within 24 h escalates.
        let later = now + Duration::from_secs(61);
        let (o, _) = t.bind(DEV, sid(11), g, later);
        assert!(matches!(o, BindOutcome::Bound { .. }));
        let (_, _, delay, level) = t.quarantine(sid(11), later).unwrap();
        assert_eq!((level, delay), (2, Duration::from_secs(240)));
        // Unbound sessions are not quarantined.
        assert!(t.quarantine(sid(999), later).is_none());
    }

    #[test]
    fn record_versions_are_monotonic_across_a_restart() {
        let mut a = Table::default();
        let now = Instant::now();
        let (_, r1) = a.bind(DEV, sid(1), NodeId::new(5), now);
        std::thread::sleep(Duration::from_millis(2));
        let mut b = Table::default(); // a restarted auth
        let (_, r2) = b.bind(DEV, sid(1), NodeId::new(6), now);
        assert!(r2.unwrap().version > r1.unwrap().version);
    }
}
