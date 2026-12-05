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
//! **Record versions** `[INVENTED]` (NEEDS network-architect: a field in `SessionRecord`): `version = seq << 3 |
//! tag`, where `seq` is monotonic across `auth` restarts (wall-clock microseconds, never below the previous value)
//! and the tag says what the record asks of receivers ([`tag`]): [`TAG_PLACE`] only on the broadcast of a fresh
//! bind, so exactly one placement happens per session; replays to new links (a restarted worker) and rebinds carry
//! [`TAG_REFRESH`] and never place a second avatar (T4code-14).
//!
//! **Quarantine** ([`quarantine`]): the session is closed at once with [`TAG_QUARANTINED`]; the worker hosting its
//! avatar kicks it at its gateway (the Cell's `Kick{reason = "quarantine"}`, which the gateway accepts from the
//! entity's verified holder) and despawns the avatar; the gateway also gets `Evict{Quarantine}` (TODO(edge): not
//! mapped by the edge yet); and the player's binds are refused for the Q2 rejoin delay (1 min × 4^(level−1), cap 4 h,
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
/// A session ACTIVE on a gateway but missing from that gateway's live report lingers only if it bound at least this
/// long ago (the report may have been built before the gateway learned of the bind; it travels on another channel
/// than `SessionBind`) `[INVENTED]`.
pub const RECONCILE_GRACE: Duration = Duration::from_secs(10);
/// How often a gateway reports its live sessions (`crate::edge`) `[INVENTED]`.
pub const LIVE_REPORT_EVERY: Duration = Duration::from_secs(2);
/// A reported end waits at most this long for the gateway's next live report before the session lingers anyway
/// `[INVENTED]` (a lost report must not keep a dead session active).
pub const END_CONFIRM_WAIT: Duration = Duration::from_secs(6);

/// Version tag: a fresh bind; the placement Cell's holder spawns the avatar.
pub const TAG_PLACE: u64 = 0;
/// Version tag: the same session again (replay to a new link, rebind): never a placement.
pub const TAG_REFRESH: u64 = 1;
/// Version tag: lingering.
pub const TAG_LINGER: u64 = 2;
/// Version tag: closed.
pub const TAG_CLOSED: u64 = 3;
/// Version tag: closed by a quarantine (Q2): the Cell hosting the session's avatar kicks the session at its gateway
/// before the avatar goes.
pub const TAG_QUARANTINED: u64 = 4;
/// Tag bits in a record version.
const TAG_BITS: u32 = 3;

/// The tag of a record version.
pub const fn tag(version: u64) -> u64 {
    version & ((1 << TAG_BITS) - 1)
}

/// True if this record closes the session because it was quarantined.
pub fn is_quarantine(r: &SessionRecord) -> bool {
    r.state == SessionState::Closed && tag(r.version) == TAG_QUARANTINED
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
    /// When it last bound (fresh or again): live reports younger than [`RECONCILE_GRACE`] cannot judge it.
    pub bound_at: Instant,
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
    /// Ends a gateway reported, waiting for its next live report (a reconnect of the same session may have raced
    /// the report: lane and bus are different channels).
    pending_ends: HashMap<SessionId, (NodeId, Instant)>,
    seq: u64,
    /// Changed since the last snapshot.
    dirty: bool,
    /// The world boot this table belongs to (the supervisor's per-run id; 0: not persisted).
    boot: u64,
}

fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

impl Table {
    /// Next record version with `tag` (monotonic within and across restarts).
    fn version(&mut self, tag: u64) -> u64 {
        self.seq = self
            .seq
            .saturating_add(1)
            .max(now_us())
            .min(u64::MAX >> TAG_BITS);
        (self.seq << TAG_BITS) | (tag & ((1 << TAG_BITS) - 1))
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

    /// The decision for one bind of a dev token (see the module docs).
    pub fn bind(
        &mut self,
        spec: AuthSpec,
        session: SessionId,
        gateway: NodeId,
        now: Instant,
    ) -> (BindOutcome, Option<SessionRecord>) {
        self.bind_as(spec, session, gateway, None, now)
    }

    /// The decision for one bind; `verified`: the PlayerId `vn_auth::JoinService` bound the session to after checking
    /// its token MAC and Hello build against the `/join` record (T4). Without it only dev tokens bind.
    pub fn bind_as(
        &mut self,
        spec: AuthSpec,
        session: SessionId,
        gateway: NodeId,
        verified: Option<PlayerId>,
        now: Instant,
    ) -> (BindOutcome, Option<SessionRecord>) {
        let player = match verified {
            Some(p) => p,
            None if !spec.dev_tokens => return (BindOutcome::Invalid { reason: 1 }, None),
            None => match PlayerId::new(session.get()) {
                Ok(p) => p,
                Err(_) => return (BindOutcome::Invalid { reason: 2 }, None),
            },
        };
        if self.is_quarantined(player, now) {
            tracing::info!(session = %session, player = %player, "auth: bind refused: the player is under a rejoin delay (Q2)");
            return (BindOutcome::Refused, None);
        }
        if let Some(b) = self.sessions.get(&session).copied() {
            if b.player != player {
                // A SessionId another player holds (a dev token naming a `/join` session's id, or the reverse).
                return (BindOutcome::Refused, None);
            }
            let old_dead = self.dead_gateways.contains(&b.gateway);
            let same = b.gateway == gateway;
            if same && b.state == SessionState::Active {
                // A bind proves the session is live here again: a reported end of an earlier connection is void.
                self.pending_ends.remove(&session);
                if let Some(x) = self.sessions.get_mut(&session) {
                    x.bound_at = now;
                }
                return (BindOutcome::Bound { player: b.player }, None);
            }
            if !same && b.state == SessionState::Active && !old_dead {
                // T12: bound to another live gateway.
                return (BindOutcome::Refused, None);
            }
            // Back from linger (or its gateway died): the same session, its avatar kept, no placement.
            self.tombstones.retain(|(r, _)| r.session != session);
            self.pending_ends.remove(&session);
            let version = self.version(TAG_REFRESH);
            let nb = Bound {
                gateway,
                version,
                state: SessionState::Active,
                linger_until: None,
                bound_at: now,
                ..b
            };
            self.sessions.insert(session, nb);
            self.dirty = true;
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
            bound_at: now,
        };
        self.sessions.insert(session, b);
        self.dirty = true;
        (BindOutcome::Bound { player }, Some(b.record(session)))
    }

    fn linger(&mut self, session: SessionId, now: Instant) -> Option<SessionRecord> {
        if self.sessions.get(&session)?.state != SessionState::Active {
            return None;
        }
        let version = self.version(TAG_LINGER);
        let b = self.sessions.get_mut(&session)?;
        b.state = SessionState::Linger;
        // `/join` sessions end when `JoinService` closes them (its own linger, resumes); this is the backstop.
        let linger = if session.get() >= crate::front::SESSION_FLOOR {
            LINGER + Duration::from_secs(5)
        } else {
            LINGER
        };
        b.linger_until = Some(now + linger);
        b.version = version;
        self.pending_ends.remove(&session);
        self.dirty = true;
        Some(b.record(session))
    }

    /// The bound gateway reported the session ended: it lingers at once (tests, and closes `JoinService` decided).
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

    /// The bound gateway reported that the session's connection closed (`crate::lane::LaneMsg::Ended`). The end
    /// waits for that gateway's next live report: the client may already have reconnected through the same gateway
    /// (the report then lists the session and the end is void), and a later bind of the session voids it too.
    pub fn end_reported(&mut self, session: SessionId, gateway: NodeId, now: Instant) {
        let ok = self
            .sessions
            .get(&session)
            .is_some_and(|b| b.gateway == gateway && b.state == SessionState::Active);
        if ok
            && (self.pending_ends.len() < MAX_SESSIONS || self.pending_ends.contains_key(&session))
        {
            self.pending_ends.insert(session, (gateway, now));
        }
    }

    /// A gateway's complete live report (`Bound` sessions there now). Pending ends of that gateway are decided (a
    /// listed session lives on, an unlisted one lingers); a session ACTIVE there that the report misses lingers if
    /// it bound more than [`RECONCILE_GRACE`] ago (a lost end message cannot keep it active). Returns the lingering
    /// records and the listed sessions `auth` does not have ACTIVE on that gateway (the gateway is told to drop them:
    /// after an `auth` restart that lost a bind, the client binds afresh).
    pub fn live_report(
        &mut self,
        gateway: NodeId,
        live: &HashSet<SessionId>,
        now: Instant,
    ) -> (Vec<SessionRecord>, Vec<SessionId>) {
        let mut linger: Vec<SessionId> = Vec::new();
        self.pending_ends.retain(|s, (g, _)| {
            if *g != gateway {
                return true;
            }
            if !live.contains(s) {
                linger.push(*s);
            }
            false
        });
        for (s, b) in &self.sessions {
            if b.gateway == gateway
                && b.state == SessionState::Active
                && !live.contains(s)
                && now.saturating_duration_since(b.bound_at) >= RECONCILE_GRACE
                && !linger.contains(s)
            {
                linger.push(*s);
            }
        }
        let records = linger
            .into_iter()
            .filter_map(|s| self.linger(s, now))
            .collect();
        let unknown = live
            .iter()
            .filter(|s| {
                !self
                    .sessions
                    .get(s)
                    .is_some_and(|b| b.gateway == gateway && b.state == SessionState::Active)
            })
            .copied()
            .collect();
        (records, unknown)
    }

    /// Reported ends whose gateway sent no live report within [`END_CONFIRM_WAIT`] linger anyway.
    pub fn overdue_ends(&mut self, now: Instant) -> Vec<SessionRecord> {
        let due: Vec<SessionId> = self
            .pending_ends
            .iter()
            .filter(|(_, (_, t))| now.saturating_duration_since(*t) >= END_CONFIRM_WAIT)
            .map(|(s, _)| *s)
            .collect();
        due.into_iter()
            .filter_map(|s| {
                self.pending_ends.remove(&s);
                self.linger(s, now)
            })
            .collect()
    }

    /// Closes `session` at once (`JoinService` closed it: kick, superseded by a newer join, its linger ended).
    pub fn close_now(&mut self, session: SessionId) -> Option<SessionRecord> {
        self.pending_ends.remove(&session);
        self.close(session, TAG_CLOSED).map(|(r, _)| r)
    }

    /// True if the table changed since the last call (snapshot trigger).
    pub fn take_dirty(&mut self) -> bool {
        core::mem::take(&mut self.dirty)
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

    fn close(&mut self, session: SessionId, why: u64) -> Option<(SessionRecord, NodeId)> {
        if !self.sessions.contains_key(&session) {
            return None;
        }
        let version = self.version(why);
        let b = self.sessions.remove(&session)?;
        self.pending_ends.remove(&session);
        self.dirty = true;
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
            .filter_map(|s| self.close(s, TAG_CLOSED).map(|(r, _)| r))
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
        let (rec, gateway) = self.close(session, TAG_QUARANTINED)?;
        let level = match self.quarantined.get(&player) {
            Some(q) if now.saturating_duration_since(q.last) < Q2_DECAY => {
                q.level.saturating_add(1)
            }
            _ => 1,
        };
        let delay = vn_cell_worker::quarantine::rejoin_delay(level).as_duration();
        self.dirty = true;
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

    /// The table as a snapshot (times relative to `now`).
    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Snapshot {
            v: SNAPSHOT_VERSION,
            seq: self.seq,
            boot: self.boot,
            join: None,
            sessions: self
                .sessions
                .iter()
                .map(|(s, b)| SnapSession {
                    session: s.get(),
                    player: b.player.get(),
                    gateway: b.gateway.get(),
                    linger: b.state == SessionState::Linger,
                    version: b.version,
                    linger_left_ms: b.linger_until.map(|t| ms(t.saturating_duration_since(now))),
                })
                .collect(),
            quarantined: self
                .quarantined
                .iter()
                .map(|(p, q)| SnapQuarantine {
                    player: p.get(),
                    left_ms: ms(q.until.saturating_duration_since(now)),
                    level: q.level,
                    ago_ms: ms(now.saturating_duration_since(q.last)),
                })
                .collect(),
            closed: self
                .tombstones
                .iter()
                .map(|(r, _)| SnapSession {
                    session: r.session.get(),
                    player: r.player.get(),
                    gateway: r.gateway.get(),
                    linger: false,
                    version: r.version,
                    linger_left_ms: None,
                })
                .collect(),
        }
    }

    /// A table restored from `snap` at `now` (an `auth` child restart: the sessions, their avatars and the rejoin
    /// delays continue; W3code-3). Entries that do not decode are skipped; the bounds of a live table apply.
    ///
    /// `boot` is this world boot (W6code-6): a snapshot of another boot (or one written before boots were recorded)
    /// describes sessions whose gateways are gone, so every session comes back **lingering** with a full linger and
    /// a new record version: no gateway's inputs are accepted for it, its client may bind it again through the new
    /// edge (no new avatar), and otherwise it closes after the linger and receivers despawn its avatar. Rejoin
    /// delays and tombstones carry over.
    pub fn restore(snap: &Snapshot, now: Instant, boot: u64) -> Self {
        let mut t = Table {
            seq: snap.seq,
            boot,
            ..Table::default()
        };
        if !(1..=SNAPSHOT_VERSION).contains(&snap.v) {
            return t;
        }
        let foreign = snap.boot != boot || snap.boot == 0;
        for e in snap.sessions.iter().take(MAX_SESSIONS) {
            let (Ok(session), Ok(player)) = (SessionId::new(e.session), PlayerId::new(e.player))
            else {
                continue;
            };
            let state = if e.linger {
                SessionState::Linger
            } else {
                SessionState::Active
            };
            t.sessions.insert(
                session,
                Bound {
                    player,
                    gateway: NodeId::new(e.gateway),
                    version: e.version,
                    since: now,
                    state,
                    linger_until: e
                        .linger_left_ms
                        .map(|m| now + Duration::from_millis(m.min(LINGER.as_millis() as u64 * 2))),
                    bound_at: now,
                },
            );
        }
        for q in snap.quarantined.iter().take(MAX_QUARANTINED) {
            let Ok(player) = PlayerId::new(q.player) else {
                continue;
            };
            t.quarantined.insert(
                player,
                Quarantined {
                    until: now + Duration::from_millis(q.left_ms.min(Q2_DECAY.as_millis() as u64)),
                    level: q.level,
                    last: now
                        .checked_sub(Duration::from_millis(
                            q.ago_ms.min(Q2_DECAY.as_millis() as u64),
                        ))
                        .unwrap_or(now),
                },
            );
        }
        for c in snap.closed.iter().take(MAX_TOMBSTONES) {
            let (Ok(session), Ok(player)) = (SessionId::new(c.session), PlayerId::new(c.player))
            else {
                continue;
            };
            t.tombstones.push_back((
                SessionRecord {
                    session,
                    player,
                    gateway: NodeId::new(c.gateway),
                    state: SessionState::Closed,
                    version: c.version,
                },
                now,
            ));
        }
        if foreign && !t.sessions.is_empty() {
            let all: Vec<SessionId> = t.sessions.keys().copied().collect();
            for s in &all {
                if let Some(b) = t.sessions.get_mut(s) {
                    // `linger` below acts on ACTIVE sessions only.
                    b.state = SessionState::Active;
                }
                t.linger(*s, now);
            }
            tracing::info!(
                sessions = all.len(),
                "auth: sessions of an earlier world boot restored lingering"
            );
        }
        t
    }
}

/// Snapshot format version (2: the world boot and `JoinService`'s state; 1 is read as another boot's).
const SNAPSHOT_VERSION: u32 = 2;
/// The snapshot file in `secrets/auth/` (auth's only writable directory, ADR-0001 I5; 0600). Since W6code-7 it holds
/// key material of the current world boot (`JoinService`'s connect-token and resume-ticket rings) `[INVENTED]` name.
/// NEEDS: session metadata belongs in the store (ADR-0008 §D1) once `auth` can read it back.
pub const SNAPSHOT_FILE: &str = "sessions.snap";
/// Largest snapshot read back `[INVENTED]` (60,000 bus rows and as many `/join` records fit).
const MAX_SNAPSHOT_BYTES: u64 = 64 << 20;
/// Cap on auth session-snapshot rewrite bandwidth (~10 MiB/s `[INVENTED]`, CA-rulings wave 8: until the M3 delta
/// journal replaces whole-file snapshots, rapid churn cannot saturate disk writes).
const SNAPSHOT_RATE_BYTES_PER_SEC: u64 = 10 << 20;
/// Longest deferral the rewrite-rate cap imposes between two snapshots `[INVENTED]`.
const MAX_SNAPSHOT_COOLDOWN: Duration = Duration::from_secs(10);

fn snapshot_cooldown(bytes: usize) -> Duration {
    let ms = (bytes as u128)
        .saturating_mul(1000)
        .div_ceil(u128::from(SNAPSHOT_RATE_BYTES_PER_SEC));
    let ms = u64::try_from(ms).unwrap_or(u64::MAX);
    Duration::from_millis(ms).min(MAX_SNAPSHOT_COOLDOWN)
}

/// `auth`'s table on disk (JSON).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    /// Format version.
    pub v: u32,
    /// Record version sequence.
    pub seq: u64,
    /// The world boot it was written in (W6code-6; 0: unknown, read as another boot's).
    #[serde(default)]
    pub boot: u64,
    /// `JoinService`'s state, restored only within the same boot (W6code-7).
    #[serde(default)]
    pub join: Option<JoinSnap>,
    /// Live sessions.
    pub sessions: Vec<SnapSession>,
    /// Rejoin delays.
    pub quarantined: Vec<SnapQuarantine>,
    /// Recently closed sessions (replayed to restarted workers).
    pub closed: Vec<SnapSession>,
}

/// One session in a [`Snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapSession {
    /// SessionId.
    pub session: u64,
    /// PlayerId.
    pub player: u64,
    /// Bound gateway node.
    pub gateway: u32,
    /// Lingering.
    pub linger: bool,
    /// Record version.
    pub version: u64,
    /// Linger left (ms).
    pub linger_left_ms: Option<u64>,
}

/// One rejoin delay in a [`Snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapQuarantine {
    /// PlayerId.
    pub player: u64,
    /// Delay left (ms).
    pub left_ms: u64,
    /// Level.
    pub level: u32,
    /// Since the last quarantine (ms).
    pub ago_ms: u64,
}

/// `JoinService`'s state in a [`Snapshot`] ([`vn_auth::JoinState`], W6code-7). Byte fields are lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinSnap {
    /// The last SessionId issued.
    pub high_water: u64,
    /// The connect-token key ring.
    pub token_keys: RingSnap,
    /// The resume-ticket key ring.
    pub resume_keys: RingSnap,
    /// Every `/join` session.
    pub sessions: Vec<JoinSessionSnap>,
}

/// A key ring in a [`JoinSnap`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingSnap {
    /// Sealing key (`at`: active since, ms).
    pub current: RingKeySnap,
    /// Distributed, not sealing yet.
    pub prepared: Option<RingKeySnap>,
    /// Overlapping previous key (`at`: accepted until, ms).
    pub previous: Option<RingKeySnap>,
}

/// One key of a [`RingSnap`] (the hex is wiped when dropped).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingKeySnap {
    /// Generation.
    pub generation: u64,
    /// The key, hex.
    pub key: String,
    /// See [`RingSnap`].
    pub at: u64,
}

impl core::fmt::Debug for RingKeySnap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RingKeySnap(gen {}, at {})", self.generation, self.at)
    }
}

impl Drop for RingKeySnap {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

/// One `/join` session in a [`JoinSnap`] ([`vn_auth::session::SessionRecord`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinSessionSnap {
    /// SessionId.
    pub session: u64,
    /// PlayerId.
    pub player: u64,
    /// AccountId, hex (auth-internal).
    pub account: String,
    /// Client build.
    pub build: String,
    /// Created (ms).
    pub created: u64,
    /// The current token's private MAC, hex.
    pub token_mac: String,
    /// Bound or last bound gateway.
    pub gateway: Option<u32>,
    /// 0 issued, 1 active, 2 linger.
    pub phase: u8,
    /// Issued: bind-by; linger: until (ms).
    pub phase_until: u64,
    /// Resume public key, hex.
    pub resume_key: String,
    /// Current resume ticket id, hex.
    pub ticket_id: String,
    /// Record version.
    pub version: u64,
}

fn hex(b: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn ring_snap(r: &vn_auth::keys::RingState) -> RingSnap {
    let k = |k: &vn_auth::keys::RingKey| RingKeySnap {
        generation: k.generation.0,
        key: hex(&k.key[..]),
        at: k.at.get(),
    };
    RingSnap {
        current: k(&r.current),
        prepared: r.prepared.as_ref().map(k),
        previous: r.previous.as_ref().map(k),
    }
}

fn ring_state(r: &RingSnap) -> Option<vn_auth::keys::RingState> {
    let k = |k: &RingKeySnap| -> Option<vn_auth::keys::RingKey> {
        Some(vn_auth::keys::RingKey {
            generation: vn_auth::keys::KeyGeneration(k.generation),
            key: zeroize::Zeroizing::new(unhex::<32>(&k.key)?),
            at: vn_types::UnixMillis::new(k.at),
        })
    };
    Some(vn_auth::keys::RingState {
        current: k(&r.current)?,
        prepared: match &r.prepared {
            Some(p) => Some(k(p)?),
            None => None,
        },
        previous: match &r.previous {
            Some(p) => Some(k(p)?),
            None => None,
        },
    })
}

impl JoinSnap {
    /// From the service's state.
    pub fn of(s: &vn_auth::JoinState) -> Self {
        use vn_auth::session::SessionPhase;
        Self {
            high_water: s.session_high_water,
            token_keys: ring_snap(&s.token_keys),
            resume_keys: ring_snap(&s.resume_keys),
            sessions: s
                .sessions
                .iter()
                .map(|r| {
                    let (phase, until) = match r.phase {
                        SessionPhase::Issued { bind_by } => (0, bind_by.get()),
                        SessionPhase::Active => (1, 0),
                        SessionPhase::Linger { until } => (2, until.get()),
                    };
                    JoinSessionSnap {
                        session: r.session.get(),
                        player: r.player.get(),
                        account: hex(&r.account.0),
                        build: r.build.clone(),
                        created: r.created.get(),
                        token_mac: hex(&r.token_mac),
                        gateway: r.gateway.map(|g| g.0),
                        phase,
                        phase_until: until,
                        resume_key: hex(&r.resume_key),
                        ticket_id: hex(&r.ticket_id),
                        version: r.version,
                    }
                })
                .collect(),
        }
    }

    /// The service's state (`None`: a key ring does not decode; sessions that do not decode are skipped, logged).
    pub fn state(&self) -> Option<vn_auth::JoinState> {
        use vn_auth::session::{SessionPhase, SessionRecord as JoinRecord};
        let mut sessions = Vec::with_capacity(self.sessions.len().min(MAX_SESSIONS));
        for e in self.sessions.iter().take(MAX_SESSIONS) {
            let rec = (|| {
                let phase = match e.phase {
                    0 => SessionPhase::Issued {
                        bind_by: vn_types::UnixMillis::new(e.phase_until),
                    },
                    1 => SessionPhase::Active,
                    2 => SessionPhase::Linger {
                        until: vn_types::UnixMillis::new(e.phase_until),
                    },
                    _ => return None,
                };
                Some(JoinRecord {
                    session: SessionId::new(e.session).ok()?,
                    player: PlayerId::new(e.player).ok()?,
                    account: vn_auth::AccountId(unhex::<16>(&e.account)?),
                    build: (e.build.len() <= 256).then(|| e.build.clone())?,
                    created: vn_types::UnixMillis::new(e.created),
                    token_mac: unhex::<{ vn_auth::netcode::MAC_BYTES }>(&e.token_mac)?,
                    gateway: e.gateway.map(vn_auth::GatewayId),
                    phase,
                    resume_key: unhex::<32>(&e.resume_key)?,
                    ticket_id: unhex::<16>(&e.ticket_id)?,
                    version: e.version,
                })
            })();
            match rec {
                Some(r) => sessions.push(r),
                None => tracing::error!(
                    session = e.session,
                    "auth: a /join session in the snapshot does not decode; dropped"
                ),
            }
        }
        Some(vn_auth::JoinState {
            sessions,
            session_high_water: self.high_water,
            token_keys: ring_state(&self.token_keys)?,
            resume_keys: ring_state(&self.resume_keys)?,
        })
    }
}

/// Writes `snap` to `path` atomically (a fresh 0600 temporary file, synced, renamed over the old one).
pub fn write_snapshot(path: &std::path::Path, snap: &Snapshot) -> std::io::Result<usize> {
    // It may hold the boot's key rings (W6code-7): the encoded copy is wiped too.
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(snap).map_err(std::io::Error::other)?);
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp = dir.join(format!(
        ".{SNAPSHOT_FILE}.{:016x}.tmp",
        rand::random::<u64>()
    ));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(bytes.len())
}

/// Writes `text` to `path` atomically as a 0600 file (a fresh temporary file, synced, renamed).
pub fn write_text_0600(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp = dir.join(format!(".tmp.{:016x}", rand::random::<u64>()));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Reads a snapshot (`None`: none, or unreadable; an unreadable one is logged and ignored).
pub fn read_snapshot(path: &std::path::Path) -> Option<Snapshot> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_SNAPSHOT_BYTES {
        tracing::error!(path = %path.display(), "auth: session snapshot too large; ignored");
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e, "auth: session snapshot unreadable; ignored");
            None
        }
    }
}

/// `auth`'s session table (shared with the management backend and the control channel).
#[derive(Debug, Default)]
pub struct AuthState {
    table: Mutex<Table>,
    /// `/join` sessions (`crate::front`): binds of sessions this service issued are checked by it (T4).
    join: std::sync::OnceLock<Arc<vn_auth::JoinService>>,
    /// `front`'s view of `JoinService` (pending joins, J3/J4 deferrals), answered on front lanes.
    api: std::sync::OnceLock<Arc<vn_auth::FrontApi>>,
    /// Where the table is snapshotted (the production layout: an `auth` child restart keeps every session).
    persist: std::sync::OnceLock<std::path::PathBuf>,
    /// Gateway lanes (connect-token key updates go to each).
    gateway_lanes: Mutex<Vec<(NodeId, crate::lane::LaneTx)>>,
    /// The P6 receipt key set `auth` signs under the attestation root (`crate::receipts`), once installed.
    receipts: Mutex<Option<crate::receipts::KeySetAuthority>>,
    /// `JoinService`'s state read from this boot's snapshot, until the service is built from it (W6code-7).
    restored_join: Mutex<Option<JoinSnap>>,
    /// `JoinService`'s revision at the last snapshot (a change writes the snapshot again).
    join_revision: Mutex<Option<vn_auth::JoinRevision>>,
    /// Earliest instant the next periodic snapshot rewrite may run (CA-rulings wave 8: ~10 MiB/s cap).
    next_persist_at: Mutex<Option<Instant>>,
}

impl AuthState {
    /// A state whose table is restored from `path` (if a snapshot is there) and snapshotted to it from now on;
    /// `denied`: gateways that exited meanwhile (their sessions linger); `boot`: this world boot (W6code-6: a
    /// snapshot of another boot restores every session lingering, and its `JoinService` state is not used).
    pub fn persistent(path: std::path::PathBuf, denied: &[NodeId], boot: u64) -> Self {
        let now = Instant::now();
        let (table, join) = match read_snapshot(&path) {
            Some(snap) => {
                let mut t = Table::restore(&snap, now, boot);
                let lingering = t.gateways_dead(denied, now);
                let same_boot = snap.boot == boot && boot != 0;
                tracing::info!(
                    sessions = t.len(),
                    lingering = lingering.len(),
                    same_boot,
                    "auth: session table restored from the snapshot"
                );
                // The rewritten table (new boot, new versions) is written at the next pass.
                t.dirty = true;
                (t, snap.join.filter(|_| same_boot))
            }
            None => (
                Table {
                    boot,
                    ..Table::default()
                },
                None,
            ),
        };
        let s = Self {
            table: Mutex::new(table),
            restored_join: Mutex::new(join),
            ..Self::default()
        };
        let _ = s.persist.set(path);
        s
    }

    /// `JoinService`'s state of this world boot from the snapshot, once (`None`: a fresh boot, or it did not decode).
    pub fn take_join_state(&self) -> Option<vn_auth::JoinState> {
        let snap = self
            .restored_join
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let st = snap.state();
        if st.is_none() {
            tracing::error!(
                "auth: the join service state in the snapshot does not decode; starting it fresh"
            );
        }
        st
    }

    /// Writes the snapshot now, whatever changed (blocking I/O): `auth` at start, once `JoinService` exists, so its
    /// fresh key rings are on disk before any token is sealed with them.
    pub fn persist_now(&self) {
        self.with(|t| t.dirty = true);
        self.persist_inner(true, Instant::now());
    }

    /// Checks binds of `/join` sessions with `join` from now on (once; later calls are ignored).
    pub fn set_join(&self, join: Arc<vn_auth::JoinService>) {
        let _ = self.join.set(join);
    }

    /// Answers front lanes with `api` (and checks `/join` binds with its service).
    pub fn set_front_api(&self, api: Arc<vn_auth::FrontApi>) {
        self.set_join(api.service().clone());
        let _ = self.api.set(api);
    }

    /// Signs and broadcasts the receipt key set from now on (P6).
    pub fn set_receipts(&self, ks: crate::receipts::KeySetAuthority) {
        *self.receipts.lock().unwrap_or_else(PoisonError::into_inner) = Some(ks);
    }

    /// Runs `f` on the receipt key set, if installed.
    pub fn with_receipts<R>(
        &self,
        f: impl FnOnce(&mut crate::receipts::KeySetAuthority) -> R,
    ) -> Option<R> {
        self.receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .map(f)
    }

    /// The join service, if `front` runs.
    pub fn join(&self) -> Option<&Arc<vn_auth::JoinService>> {
        self.join.get()
    }

    /// The front API, if `front` runs.
    pub fn api(&self) -> Option<&Arc<vn_auth::FrontApi>> {
        self.api.get()
    }

    /// The `/join` connect-token keys gateways accept (empty without a front).
    pub fn token_keys(&self) -> Vec<[u8; 32]> {
        self.join()
            .map(|j| {
                j.gateway_key_set()
                    .into_iter()
                    .take(crate::lane::MAX_TOKEN_KEYS)
                    .map(|(_, k)| *k)
                    .collect()
            })
            .unwrap_or_default()
    }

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
    /// Runs `f` on the table (tests and the management backend).
    pub fn inspect<R>(&self, f: impl FnOnce(&Table) -> R) -> R {
        self.with(|t| f(t))
    }

    fn lanes(&self) -> std::sync::MutexGuard<'_, Vec<(NodeId, crate::lane::LaneTx)>> {
        self.gateway_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the snapshot if the table changed and the rewrite-rate cap allows it (blocking I/O: call from a
    /// blocking task).
    fn persist_if_dirty(&self) {
        self.persist_inner(false, Instant::now());
    }

    fn persist_inner(&self, force: bool, now: Instant) -> bool {
        let Some(path) = self.persist.get() else {
            return false;
        };
        if !force {
            let next = self
                .next_persist_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if next.is_some_and(|at| now < at) {
                return false;
            }
        }
        // `JoinService`'s state rides along whenever it or the table changed (W6code-7).
        let join_rev = self.join().map(|j| j.state_revision());
        let join_changed = {
            let last = self
                .join_revision
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            join_rev.is_some() && *last != join_rev
        };
        let snap = self.with(|t| {
            let dirty = t.take_dirty();
            (dirty || join_changed).then(|| t.snapshot(now))
        });
        let Some(mut snap) = snap else {
            return false;
        };
        snap.join = self.join().map(|j| JoinSnap::of(&j.export_state()));
        match write_snapshot(path, &snap) {
            Ok(written_bytes) => {
                *self
                    .join_revision
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = join_rev;
                *self
                    .next_persist_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) =
                    Some(now + snapshot_cooldown(written_bytes));
                true
            }
            Err(e) => {
                tracing::error!(path = %path.display(), error = %e, "auth: session snapshot not written");
                self.with(|t| t.dirty = true);
                false
            }
        }
    }
}

/// What `auth` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthSpec {
    /// Accept dev tokens (see the module docs).
    pub dev_tokens: bool,
}

/// True for a peer that receives `SessionRecord`: exactly the receivers of the bus rule (B4), so the two cannot
/// drift. Wave 7 (F2): the hand-kept list here left out `plugin-host`, so the plugins node never learned a session's
/// bound gateway and refused every honest receipt (`P6.bound_gateway`; evidence stripped).
fn receives_records(roles: vn_types::RoleSet) -> bool {
    let to = <SessionRecord as vn_bus::authz::Routed>::RULE.receivers;
    roles.iter().any(|r| to.contains(r))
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

/// True for a peer that receives `ReceiptKeySet`: derived from the bus rule (B4) so the two cannot drift
/// (S2-security wave 8).
fn receives_keyset(roles: vn_types::RoleSet) -> bool {
    let to = <vn_bus::msg::ReceiptKeySet as vn_bus::authz::Routed>::RULE.receivers;
    roles.iter().any(|r| to.contains(r))
}

/// P6: one pass of the signed receipt key set (bus `ReceiptKeySet`, a monotonic type) over ONE snapshot of the
/// links, `links` ([`crate::receipts::KeySetAuthority::pass`]): every verifier link gets each version at most once.
/// P4 (wave 5): the tick used to take a snapshot for pruning and enumerate the links again to broadcast, so a link
/// that connected in between (an `auth` restart: every verifier connects at once) got one version twice.
fn send_keysets(links: &[vn_bus::Link], state: &AuthState, now: Instant) {
    let verifiers: Vec<&vn_bus::Link> = links
        .iter()
        .filter(|l| receives_keyset(l.peer().roles()))
        .collect();
    let ids: Vec<LinkId> = verifiers.iter().map(|l| l.id()).collect();
    let out = state
        .with_receipts(|ks| ks.pass(&ids, now))
        .unwrap_or_default();
    for (id, m) in &out {
        if let Some(l) = verifiers.iter().find(|l| l.id() == *id) {
            let _ = l.try_send(m, SendMeta::default());
        }
    }
}

/// The cell manager's deny-list (`CertDenyList`: the children of `nodes` exited): their `/join` gateways are lost,
/// their lanes dropped, their sessions linger (returned, for the caller to broadcast), and their P6 receipt keys are
/// revoked (W6secu-4: the key set is re-signed without them at once and their later announcements are refused; the
/// caller broadcasts it with [`send_keysets`]). Before wave 7 the revocation was never called here, so a killed
/// gateway's key kept verifying receipts until it went silent for `KEY_LIVENESS`.
fn deny_listed(state: &AuthState, nodes: &[NodeId], now: Instant) -> Vec<SessionRecord> {
    if let Some(j) = state.join() {
        for n in nodes {
            let _ = j.gateway_lost(gateway_id(*n));
        }
    }
    state.lanes().retain(|(n, _)| !nodes.contains(n));
    if state.with_receipts(|ks| ks.revoke(nodes)) == Some(true) {
        tracing::warn!(gateways = ?nodes, "auth: deny-listed gateways' receipt keys revoked; key set re-signed");
    }
    let lingering = state.with(|t| t.gateways_dead(nodes, now));
    if !lingering.is_empty() {
        tracing::info!(
            sessions = lingering.len(),
            "auth: a gateway exited; its sessions linger"
        );
    }
    lingering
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
        None => {
            tracing::warn!(session = %session, %gateway, "auth: no link to the session's gateway for Evict")
        }
    }
    true
}

/// `vn admin kick` (J5, W6code-24): closes `session` at once (its CLOSED record goes to every receiver, which
/// despawns its avatar) and evicts it from its gateway. A `/join` session is kicked through `JoinService` (its
/// record and eviction follow as its effects, published here at once); a dev-token session through the table.
/// False if no such live session.
pub fn kick(bus: &Bus, state: &AuthState, session: SessionId) -> bool {
    if let Some(j) = state.join()
        && j.kick(session)
    {
        apply_join_effects(bus, state, j.drain_effects());
        // A session JoinService knew but the table had lingered already is closed there too.
        if let Some(rec) = state.with(|t| t.close_now(session)) {
            broadcast(bus, std::slice::from_ref(&rec));
        }
        return true;
    }
    let Some(rec) = state.with(|t| t.close_now(session)) else {
        return false;
    };
    tracing::warn!(session = %session, player = %rec.player, "auth: session kicked");
    broadcast(bus, std::slice::from_ref(&rec));
    evict(bus, rec.gateway, session, EvictReason::Kick);
    true
}

/// What `JoinService` says about a bind.
enum JoinVerdict {
    /// Not a `/join` session (or no front): the dev-token rules apply.
    NotJoin,
    /// Checked: the session's player.
    Player(PlayerId),
    /// Already bound by JoinService (a retried bind).
    Again,
    /// Refused.
    Refused(BindOutcome),
}

/// The gateway id `vn_auth` keys sessions by (the gateway's bus NodeId).
fn gateway_id(n: NodeId) -> vn_auth::GatewayId {
    vn_auth::GatewayId(n.get())
}

/// Checks a bind against `JoinService` (T4): the token's private MAC (in the first 16 bytes of
/// `SessionBind.token_hmac`, `[INVENTED]` encoding until the field is narrowed) and the Hello build must match the
/// `/join` record.
fn join_verdict(state: &AuthState, b: &vn_bus::msg::SessionBind, gateway: NodeId) -> JoinVerdict {
    let Some(j) = state.join() else {
        return JoinVerdict::NotJoin;
    };
    let mut mac = [0u8; 16];
    if let Some(m) = b.token_hmac.0.get(..16) {
        mac.copy_from_slice(m);
    }
    match j.session_bind(b.session, gateway_id(gateway), &mac, b.build.as_str()) {
        Ok(g) => JoinVerdict::Player(g.player),
        // `/join`'s SessionId range is the join service's alone: a dev token can never claim one there.
        Err(vn_auth::session::BindError::Unknown)
            if b.session.get() >= crate::front::SESSION_FLOOR =>
        {
            JoinVerdict::Refused(BindOutcome::Invalid { reason: 4 })
        }
        Err(vn_auth::session::BindError::Unknown) => JoinVerdict::NotJoin,
        Err(vn_auth::session::BindError::AlreadyBound) => JoinVerdict::Again,
        Err(vn_auth::session::BindError::Expired) => JoinVerdict::Refused(BindOutcome::Refused),
        // Mismatch (token MAC or Hello build, T4) and anything newer: a security refusal.
        Err(_) => JoinVerdict::Refused(BindOutcome::Invalid { reason: 3 }),
    }
}

/// Who is at the other end of an auth lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanePeer {
    /// A gateway (its bus NodeId: ends and live reports apply to its sessions only).
    Gateway(NodeId),
    /// The `/join` front.
    Front,
}

/// A new lane for `auth` ([`crate::lane`]).
#[derive(Debug)]
pub struct AuthLane {
    /// The peer.
    pub peer: LanePeer,
    /// The lane.
    pub lane: crate::lane::Lane,
}

/// Most front requests `auth` answers at once `[INVENTED]` (the front has its own caps; a join may wait 20 s).
pub const MAX_FRONT_CALLS: usize = 1024;

/// Runs `auth` on `bus` until `stop`; new lanes arrive on `lanes` (gateways and the front, [`crate::lane`]).
pub async fn run(
    spec: AuthSpec,
    bus: Bus,
    state: Arc<AuthState>,
    mut lanes: tokio::sync::mpsc::Receiver<AuthLane>,
    mut stop: watch::Receiver<bool>,
) {
    let Some(mut inbox) = bus.take_inbox() else {
        tracing::error!("auth: bus inbox already taken");
        return;
    };
    let mut known_links: HashSet<LinkId> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // JoinService effects (evictions, records) and the snapshot run on a short cadence.
    let mut fast = tokio::time::interval(Duration::from_millis(50));
    fast.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_persist = Instant::now();
    let mut lanes_open = true;
    loop {
        tokio::select! {
            m = inbox.recv() => match m {
                Some(inb) => on_inbound(&spec, &bus, &state, inb),
                None => break,
            },
            l = lanes.recv(), if lanes_open => match l {
                Some(l) => spawn_lane(&bus, &state, l),
                None => lanes_open = false,
            },
            _ = fast.tick() => {
                if let Some(j) = state.join() {
                    let fx = j.drain_effects();
                    if !fx.is_empty() {
                        apply_join_effects(&bus, &state, fx);
                    }
                }
                if last_persist.elapsed() >= Duration::from_millis(250) {
                    last_persist = Instant::now();
                    let st = state.clone();
                    // Blocking file I/O off the loop; one write at a time is enough (it is idempotent).
                    let _ = tokio::task::spawn_blocking(move || st.persist_if_dirty()).await;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let mut closed = state.with(|t| t.expire(now));
                for r in &closed {
                    tracing::info!(session = %r.session, "auth: session closed after linger");
                }
                let overdue = state.with(|t| t.overdue_ends(now));
                after_linger(&state, &overdue);
                closed.extend(overdue);
                broadcast(&bus, &closed);
                if let Some(j) = state.join() {
                    let report = j.tick();
                    if !report.token_rotation.is_empty() {
                        let keys = state.token_keys();
                        tracing::info!(events = ?report.token_rotation, keys = keys.len(), "auth: connect-token keys rotated; gateways told");
                        for (_, tx) in state.lanes().iter() {
                            let _ = tx.send(&crate::lane::LaneMsg::TokenKeys { keys: keys.clone() });
                        }
                    }
                }
                if let Some(api) = state.api() {
                    let _ = api.tick();
                }
                state.lanes().retain(|(_, tx)| !tx.is_closed());
                // New links (a restarted child) learn every live session; a replay never places an avatar.
                let links = bus.links();
                let live: HashSet<LinkId> = links.iter().map(vn_bus::Link::id).collect();
                // P6: the receipt key set on every change and at least every `BROADCAST_EVERY`; new verifier links get
                // the current set at once.
                send_keysets(&links, &state, now);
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
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || st.persist_if_dirty()).await;
}

/// Lingering sessions are reported to `JoinService` (its capacity, resumes and linger follow).
fn after_linger(state: &AuthState, records: &[SessionRecord]) {
    if let Some(j) = state.join() {
        for r in records {
            if r.state == SessionState::Linger {
                let _ = j.session_closed(r.session, gateway_id(r.gateway));
            }
        }
    }
}

/// Publishes `JoinService`'s effects (W3secu-1): its records drive the bus-facing table (a resume lingers the
/// session, a kick, a superseded session or an ended linger closes it: receivers despawn its avatar), and its
/// evictions close the connection at the bound gateway (bus `Evict`).
pub fn apply_join_effects(
    bus: &Bus,
    state: &AuthState,
    effects: Vec<vn_auth::session::SessionEffect>,
) {
    use vn_auth::session::{EvictionReason, SessionEffect, SessionStatus};
    let now = Instant::now();
    let mut records = Vec::new();
    for e in effects {
        match e {
            SessionEffect::Record(c) => match (c.status, c.gateway) {
                (SessionStatus::Linger, Some(g)) => {
                    if let Some(r) = state.with(|t| t.ended(c.session, NodeId::new(g.0), now)) {
                        records.push(r);
                    }
                }
                (SessionStatus::Closed, _) => {
                    if let Some(r) = state.with(|t| t.close_now(c.session)) {
                        tracing::info!(session = %c.session, "auth: /join session closed");
                        records.push(r);
                    }
                }
                // ACTIVE records are published by the bind itself (before its answer).
                _ => {}
            },
            SessionEffect::Evict(ev) => {
                let reason = match ev.reason {
                    EvictionReason::Resumed => EvictReason::Resumed,
                    // A management kick, or the account's session cap (a newer join superseded this one).
                    EvictionReason::Kick | EvictionReason::Superseded => EvictReason::Kick,
                };
                evict(bus, NodeId::new(ev.gateway.0), ev.session, reason);
            }
        }
    }
    broadcast(bus, &records);
}

/// Tells `gateway` to drop `session` (bus `Evict`).
fn evict(bus: &Bus, gateway: NodeId, session: SessionId, reason: EvictReason) {
    match bus.link_to(gateway) {
        Some(l) => {
            if let Err(e) = l.try_send(&Evict { session, reason }, SendMeta::default()) {
                tracing::warn!(session = %session, error = %e, "auth: Evict not sent");
            } else {
                tracing::info!(session = %session, %gateway, ?reason, "auth: session evicted at its gateway");
            }
        }
        None => {
            tracing::warn!(session = %session, %gateway, "auth: no link to the session's gateway for Evict")
        }
    }
}

fn spawn_lane(bus: &Bus, state: &Arc<AuthState>, l: AuthLane) {
    match l.peer {
        LanePeer::Gateway(g) => {
            tokio::spawn(gateway_lane(bus.clone(), state.clone(), g, l.lane));
        }
        LanePeer::Front => {
            tokio::spawn(front_lane(state.clone(), l.lane));
        }
    }
}

/// A gateway's lane: session ends and live reports in, connect-token keys out.
async fn gateway_lane(bus: Bus, state: Arc<AuthState>, gw: NodeId, mut lane: crate::lane::Lane) {
    use crate::lane::LaneMsg;
    let _ = lane.tx.send(&LaneMsg::TokenKeys {
        keys: state.token_keys(),
    });
    {
        let mut v = state.lanes();
        v.retain(|(n, tx)| *n != gw && !tx.is_closed());
        v.push((gw, lane.tx.clone()));
    }
    tracing::info!(gateway = %gw, "auth: gateway lane up");
    let mut asm = crate::lane::LiveAssembler::default();
    while let Some(m) = lane.rx.recv().await {
        match m {
            LaneMsg::Ended { session } => {
                if let Ok(s) = SessionId::new(session) {
                    tracing::debug!(session = %s, gateway = %gw, "auth: session end reported");
                    state.with(|t| t.end_reported(s, gw, Instant::now()));
                }
            }
            LaneMsg::Live {
                seq,
                part,
                last,
                sessions,
            } => {
                let Some(all) = asm.add(seq, part, last, sessions) else {
                    continue;
                };
                let live: HashSet<SessionId> = all
                    .into_iter()
                    .filter_map(|v| SessionId::new(v).ok())
                    .collect();
                if let Some(j) = state.join() {
                    j.gateway_seen(gateway_id(gw));
                }
                let (lingered, unknown) = state.with(|t| t.live_report(gw, &live, Instant::now()));
                if !lingered.is_empty() {
                    tracing::info!(gateway = %gw, sessions = lingered.len(), "auth: sessions ended at a live gateway linger");
                }
                after_linger(&state, &lingered);
                broadcast(&bus, &lingered);
                for s in unknown {
                    evict(&bus, gw, s, EvictReason::Expired);
                }
            }
            other => {
                tracing::debug!(gateway = %gw, msg = ?other, "auth: unexpected message on a gateway lane");
            }
        }
    }
    tracing::info!(gateway = %gw, "auth: gateway lane closed");
}

/// The front's lane: requests in (bounded concurrency), answers out.
async fn front_lane(state: Arc<AuthState>, mut lane: crate::lane::Lane) {
    use crate::lane::{FrontAnswer, LaneMsg};
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_FRONT_CALLS));
    tracing::info!("auth: front lane up");
    while let Some(m) = lane.rx.recv().await {
        let LaneMsg::Call { id, call } = m else {
            tracing::debug!("auth: unexpected message on the front lane");
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            let _ = lane.tx.send(&LaneMsg::Reply {
                id,
                reply: FrontAnswer::Unavailable {
                    why: "auth busy".into(),
                },
            });
            continue;
        };
        let (st, tx) = (state.clone(), lane.tx.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let reply = answer_front(&st, call).await;
            let _ = tx.send(&LaneMsg::Reply { id, reply });
        });
    }
    tracing::info!("auth: front lane closed");
}

/// One front request against `FrontApi` (every field re-checked: `front` is edge domain).
pub async fn answer_front(
    state: &AuthState,
    call: crate::lane::FrontCall,
) -> crate::lane::FrontAnswer {
    use crate::lane::{FrontAnswer, FrontCall};
    if matches!(call, FrontCall::ReceiptKeys) {
        // P6: owner backends fetch the signed key set over the front's HTTPS.
        return match state
            .with_receipts(crate::receipts::KeySetAuthority::current_bytes)
            .flatten()
        {
            Some(signed) => FrontAnswer::ReceiptKeys { signed },
            None => FrontAnswer::Unavailable {
                why: "no receipt key set".into(),
            },
        };
    }
    let Some(api) = state.api() else {
        return FrontAnswer::Unavailable {
            why: "no front configured".into(),
        };
    };
    let bad = || FrontAnswer::Unavailable {
        why: "malformed request".into(),
    };
    match &call {
        // Answered above.
        FrontCall::ReceiptKeys => bad(),
        FrontCall::Nonce { resume, .. } => {
            let r = if *resume {
                api.resume_nonce()
            } else {
                api.join_nonce()
            };
            match r {
                Ok(n) => FrontAnswer::Nonce {
                    value: n.0.to_vec(),
                    expires_ms: u64::try_from(vn_auth::nonce::NONCE_TTL.as_millis())
                        .unwrap_or(u64::MAX),
                },
                Err(e) => FrontAnswer::Unavailable { why: e.to_string() },
            }
        }
        FrontCall::Join { .. } => {
            let Some(c) = call.checked_join() else {
                return bad();
            };
            let r = api
                .begin_join(
                    vn_auth::JoinRequest {
                        provider: c.join.provider,
                        proof: c.join.proof,
                        nonce: vn_auth::nonce::AuthNonce(c.join.nonce),
                        resume_key: c.join.resume_key,
                        build: c.join.build,
                        peer: c.peer,
                    },
                    c.wait,
                )
                .await;
            FrontAnswer::from_join(&crate::front::map_join(r))
        }
        FrontCall::Poll {
            join_id, wait_ms, ..
        } => {
            let Ok(id) = <[u8; 16]>::try_from(join_id.as_slice()) else {
                return bad();
            };
            let wait = Duration::from_millis(*wait_ms).min(crate::lane::MAX_WAIT);
            let r = api.poll_join(vn_auth::JoinId(id), wait).await;
            FrontAnswer::from_join(&crate::front::map_join(r))
        }
        FrontCall::Resume { .. } => {
            let Some(c) = call.checked_resume() else {
                return bad();
            };
            let r = api.resume(vn_auth::ResumeRequest {
                ticket: c.resume.ticket,
                next_key: c.resume.next_key,
                nonce: vn_auth::nonce::AuthNonce(c.resume.nonce),
                signature: c.resume.signature,
                peer: c.peer,
            });
            FrontAnswer::from_resume(&crate::front::map_resume(r))
        }
    }
}

fn on_inbound(spec: &AuthSpec, bus: &Bus, state: &AuthState, mut inb: Inbound) {
    let peer = *inb.peer();
    match &inb.message {
        BusMessage::CertDenyList(d) if peer.has_role(Role::CellManager) => {
            let nodes: Vec<NodeId> = d.nodes.iter().copied().collect();
            let now = Instant::now();
            let lingering = deny_listed(state, &nodes, now);
            broadcast(bus, &lingering);
            // W6secu-4: the re-signed set without the deny-listed gateways' receipt keys goes out at once.
            send_keysets(&bus.links(), state, now);
            return;
        }
        BusMessage::ReceiptKeyAnnounce(a) if peer.has_role(Role::Gateway) => {
            // P6: the gateway is the authenticated sender; it announces keys for itself only.
            match state.with_receipts(|ks| ks.announce(peer.node(), a)) {
                Some(Ok(true)) => {
                    tracing::info!(gateway = %peer.node(), "auth: gateway receipt key added to the key set")
                }
                Some(Ok(false)) | None => {}
                Some(Err(e)) => {
                    tracing::warn!(target: "vn::security", r#type = "val.attest_invalid", action = "reject", rule = "P6.keyset", node = peer.node().get(), detail = %e, "auth: gateway receipt key refused")
                }
            }
            send_keysets(&bus.links(), state, Instant::now());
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
    let now = Instant::now();
    let (outcome, record, how) = match join_verdict(state, b, gateway) {
        JoinVerdict::NotJoin => {
            let (o, r) = state.with(|t| t.bind(*spec, b.session, gateway, now));
            (o, r, "dev token")
        }
        JoinVerdict::Player(p) => {
            let (o, r) = state.with(|t| t.bind_as(*spec, b.session, gateway, Some(p), now));
            (o, r, "/join")
        }
        JoinVerdict::Again => {
            // JoinService already bound it to this gateway: the same answer as before (a retried bind).
            let o = state.with(|t| match t.get(b.session) {
                Some(x) if x.gateway == gateway && x.state == SessionState::Active => {
                    BindOutcome::Bound { player: x.player }
                }
                _ => BindOutcome::Refused,
            });
            (o, None, "/join")
        }
        // JoinService refused it (and wrote the security event when it was one).
        JoinVerdict::Refused(o) => (o, None, "/join refused"),
    };
    if let Some(r) = &record {
        broadcast(bus, std::slice::from_ref(r));
        tracing::info!(session = %r.session, player = %r.player, gateway = %gateway, placement = wants_placement(r), how, "auth: session bound");
    } else if matches!(outcome, BindOutcome::Invalid { .. }) && how == "dev token" {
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
        assert!(
            lingering
                .iter()
                .all(|r| r.state == SessionState::Linger && !wants_placement(r))
        );
        // The same deny-list again changes nothing.
        assert!(t.gateways_dead(&[g1], now).is_empty());
        assert!(
            t.expire(now + Duration::from_secs(1)).is_empty(),
            "still lingering"
        );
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
        assert!(
            !wants_placement(&r),
            "the lingering avatar is kept: no second placement"
        );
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
        assert!(
            replay
                .iter()
                .any(|r| r.session == sid(4) && r.state == SessionState::Closed)
        );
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
        assert!(
            replay[0].version > r.version,
            "receivers that saw the bind apply the replay too"
        );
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
        // Receivers can tell a quarantine from an ordinary close (the hosting Cell kicks the session).
        assert!(is_quarantine(&rec), "{rec:?}");
        assert!(!wants_placement(&rec));
        let g2 = NodeId::new(6);
        t.bind(DEV, sid(12), g2, now);
        t.gateways_dead(&[g2], now);
        let closed = t.expire(now + LINGER + Duration::from_secs(1));
        assert_eq!(closed.len(), 1);
        assert!(
            !is_quarantine(&closed[0]),
            "a linger close is not a quarantine"
        );
        assert_eq!(tag(closed[0].version), TAG_CLOSED);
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

    /// W6code-6 regression: the snapshot used to be restored as it was on every start, also a new world boot, with
    /// ACTIVE rows on gateways that no longer exist: such sessions never ended and a rebind of the same SessionId
    /// through the new edge was refused (T12, "bound to another live gateway"). Within the boot an `auth` restart
    /// keeps them ACTIVE; another boot restores every session lingering: it may bind again through the new edge (no
    /// new avatar), else it closes after the linger.
    #[test]
    fn a_snapshot_of_another_world_boot_restores_every_session_lingering() {
        let now = Instant::now();
        let (old_gw, new_gw) = (NodeId::new(5), NodeId::new(40));
        let mut t = Table {
            boot: 7,
            ..Table::default()
        };
        t.bind(DEV, sid(1), old_gw, now);
        t.bind(DEV, sid(2), old_gw, now);
        let snap = t.snapshot(now);
        assert_eq!(snap.boot, 7);
        // The same boot (an auth child restart): ACTIVE as before.
        let same = Table::restore(&snap, now, 7);
        assert_eq!(same.get(sid(1)).unwrap().state, SessionState::Active);
        // Another boot: lingering, with a new record version, and the client binds again through the new edge.
        let mut other = Table::restore(&snap, now, 9);
        let b = *other.get(sid(1)).unwrap();
        assert_eq!(b.state, SessionState::Linger);
        assert!(b.linger_until.is_some());
        assert!(b.version > t.get(sid(1)).unwrap().version);
        let (o, r) = other.bind(DEV, sid(1), new_gw, now);
        assert!(matches!(o, BindOutcome::Bound { .. }), "{o:?}");
        assert!(!wants_placement(&r.unwrap()), "its avatar is kept");
        // The session nobody resumed closes after the linger.
        let closed = other.expire(now + LINGER + Duration::from_secs(6));
        assert_eq!(
            closed.iter().map(|r| r.session).collect::<Vec<_>>(),
            vec![sid(2)]
        );
        assert_eq!(other.len(), 1);
        // A snapshot without a boot (written before boots were recorded) is another boot's.
        let mut legacy = snap.clone();
        legacy.boot = 0;
        assert_eq!(
            Table::restore(&legacy, now, 7).get(sid(1)).unwrap().state,
            SessionState::Linger
        );
    }

    /// W6code-7: `JoinService`'s state survives the snapshot's encoding (sessions, both rings), and a snapshot
    /// written by another boot never hands it over.
    #[test]
    fn the_join_state_round_trips_through_the_snapshot_within_its_boot_only() {
        use vn_auth::keys::{ConnectToken, KeyRing, ResumeTicket, RotationPolicy};
        use vn_auth::session::{SessionPhase, SessionRecord as JoinRecord};
        let t0 = vn_types::UnixMillis::new(1_800_000_000_000);
        let mut tokens = KeyRing::<ConnectToken>::new(RotationPolicy::CONNECT_TOKEN, t0).unwrap();
        tokens
            .rotate_if_due(t0.saturating_add(Duration::from_secs(86_400 - 30)))
            .unwrap();
        let resume = KeyRing::<ResumeTicket>::new(RotationPolicy::CONNECT_TOKEN, t0).unwrap();
        let rec = JoinRecord {
            session: sid(crate::front::SESSION_FLOOR + 3),
            player: PlayerId::new(77).unwrap(),
            account: vn_auth::AccountId([9; 16]),
            build: "vn-client/1.0.0".into(),
            created: t0,
            token_mac: [4; vn_auth::netcode::MAC_BYTES],
            gateway: Some(vn_auth::GatewayId(12)),
            phase: SessionPhase::Linger {
                until: t0.saturating_add(Duration::from_secs(30)),
            },
            resume_key: [5; 32],
            ticket_id: [6; 16],
            version: 41,
        };
        let state = vn_auth::JoinState {
            sessions: vec![rec.clone()],
            session_high_water: 1 << 50,
            token_keys: tokens.export_state(),
            resume_keys: resume.export_state(),
        };
        let snap = JoinSnap::of(&state);
        let text = serde_json::to_string(&snap).unwrap();
        let back: JoinSnap = serde_json::from_str(&text).unwrap();
        let st = back.state().unwrap();
        assert_eq!(st.sessions, vec![rec]);
        assert_eq!(st.session_high_water, 1 << 50);
        let ring =
            KeyRing::<ConnectToken>::from_state(RotationPolicy::CONNECT_TOKEN, &st.token_keys);
        assert_eq!(ring.generations(), tokens.generations());
        assert_eq!(*ring.current().export(), *tokens.current().export());
        // In an AuthState: handed over within the boot only.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        let mut s = Table {
            boot: 7,
            ..Table::default()
        }
        .snapshot(Instant::now());
        s.join = Some(snap);
        write_snapshot(&path, &s).unwrap();
        assert!(
            AuthState::persistent(path.clone(), &[], 7)
                .take_join_state()
                .is_some()
        );
        assert!(
            AuthState::persistent(path, &[], 8)
                .take_join_state()
                .is_none()
        );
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

    /// Wave 7 (F2, found by vn-it m3): `SessionRecord`s reach every role the bus lets receive them, the plugin host
    /// included (it verifies receipts against the session's bound gateway, T12). Before, auth skipped it and every
    /// honest receipt at a plugin was refused `P6.bound_gateway`.
    #[test]
    fn session_records_reach_every_receiver_of_the_bus_rule_including_the_plugin_host() {
        assert!(receives_records(vn_types::RoleSet::single(
            Role::PluginHost
        )));
        let to = <SessionRecord as vn_bus::authz::Routed>::RULE.receivers;
        for r in Role::ALL {
            assert_eq!(
                receives_records(vn_types::RoleSet::single(r)),
                to.contains(r),
                "{r:?}"
            );
        }
    }

    /// W6secu-4 seam (wave 7, G3 → G4): the cell manager's deny-list (`CertDenyList`) revokes the gateway's receipt
    /// keys. The next signed set (what `send_keysets` broadcasts at once) no longer lists the deny-listed gateway, the
    /// other gateway keeps its key, and the dead gateway's later announcements are refused. Before the fix the deny
    /// list only lingered sessions: the set was not re-signed and the dead gateway's key kept verifying receipts.
    #[test]
    fn a_deny_listed_gateways_receipt_key_is_absent_from_the_next_signed_set() {
        use ed25519_dalek::SigningKey;
        let root = SigningKey::from_bytes(&[5u8; 32]);
        let state = AuthState::default();
        state.set_receipts(crate::receipts::KeySetAuthority::new(root.clone(), None));
        let (dead, alive) = (NodeId::new(20), NodeId::new(21));
        let now_ms = vn_types::UnixMillis::now().get();
        let key = |n: u8| vn_bus::msg::ReceiptKeyAnnounce {
            public_key: SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
            not_before: vn_types::UnixMillis::new(now_ms.saturating_sub(1_000)),
            not_after: vn_types::UnixMillis::new(now_ms + 3_600_000),
        };
        let t0 = Instant::now();
        assert_eq!(
            state.with_receipts(|ks| ks.announce_at(dead, &key(1), t0)),
            Some(Ok(true))
        );
        assert_eq!(
            state.with_receipts(|ks| ks.announce_at(alive, &key(2), t0)),
            Some(Ok(true))
        );
        let listed = |m: &vn_bus::msg::ReceiptKeySet, gw: NodeId| {
            vn_receipt::KeySet::verify_message(m, &root.verifying_key().to_bytes())
                .unwrap()
                .keys
                .iter()
                .any(|k| k.gateway == gw)
        };
        let first = state.with_receipts(|ks| ks.due(t0)).flatten().unwrap();
        assert!(listed(&first, dead) && listed(&first, alive));
        // A session on the dead gateway, so the deny-list's other effects are seen too.
        let (_, rec) = state.with(|t| t.bind(DEV, sid(9), dead, t0));
        assert!(rec.is_some());
        let lingering = deny_listed(&state, &[dead], t0 + Duration::from_secs(1));
        assert_eq!(lingering.len(), 1, "the dead gateway's session lingers");
        // The set `send_keysets` hands every verifier link next (`KeySetAuthority::pass` sends the current set to a
        // link that has not had its version): re-signed at once, without the dead gateway.
        let next = state
            .with_receipts(crate::receipts::KeySetAuthority::current)
            .flatten()
            .unwrap();
        assert!(
            next.version > first.version,
            "the deny-list re-signs the set at once"
        );
        assert!(
            !listed(&next, dead),
            "the deny-listed gateway's key is gone"
        );
        assert!(listed(&next, alive), "the other gateway keeps its key");
        assert_eq!(
            state.with_receipts(|ks| ks.announce_at(dead, &key(1), t0 + Duration::from_secs(2))),
            Some(Err(crate::receipts::AnnounceError::Revoked))
        );
    }

    /// CA-rulings wave 8: auth session-snapshot rewrites are capped at ~10 MiB/s until the M3 delta journal arrives,
    /// while dirty state is retained and written once the cooldown elapses (and `persist_now` bypasses the cooldown).
    #[test]
    fn snapshot_rewrite_rate_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.snap");
        let state = AuthState::persistent(path.clone(), &[], 1);
        let t0 = Instant::now();
        // Seed enough sessions so the snapshot is non-trivial (~100 KiB -> ~10 ms cooldown).
        let gw = NodeId::new(2);
        state.with(|t| {
            for i in 1..=1000u64 {
                t.bind(DEV, sid(i), gw, t0);
            }
        });
        assert!(state.persist_inner(false, t0), "first write proceeds");
        let len = usize::try_from(std::fs::metadata(&path).unwrap().len()).unwrap();
        let cool = snapshot_cooldown(len);
        assert!(
            cool >= Duration::from_millis(5),
            "expected cooldown for {len} B, got {cool:?}"
        );

        // Mark dirty again immediately: blocked by the rate cap, dirty bit kept.
        state.with(|t| t.dirty = true);
        assert!(
            !state.persist_inner(false, t0),
            "second immediate write must be deferred by the ~10 MiB/s cap"
        );
        assert!(
            state.with(|t| t.dirty),
            "dirty flag must remain set while deferred"
        );

        // Once the cooldown elapses, the deferred write proceeds.
        assert!(
            state.persist_inner(false, t0 + cool),
            "write proceeds once cooldown elapses"
        );
        assert!(!state.with(|t| t.dirty));

        // Cooldown formula caps at MAX_SNAPSHOT_COOLDOWN even for multi-hundred-MiB sizes.
        assert_eq!(snapshot_cooldown(200 << 20), MAX_SNAPSHOT_COOLDOWN);
    }
}
