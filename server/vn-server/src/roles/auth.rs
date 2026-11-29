// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `auth` role on the bus: `SessionBind` from gateways (T4, T12) and `SessionRecord` to every receiver that
//! binds sessions (cell workers, services, the store and gateways; ADR-0002 §D9 row 9).
//!
//! **M1 scope.** `/join` needs `front` (HTTPS, `TODO(M2)`), so no client can obtain a `/join` token in M1, and
//! `vn_auth::JoinService::session_bind` cannot check one: the gateway does not have the token's private MAC
//! (`vn-net` does not surface it yet). This binder therefore accepts only **dev tokens** (loopback tokens minted with
//! the world's dev key, `run/dev/token.key`), in the dev profile or a non-public `--dev-tokens` world, and maps each
//! SessionId to a PlayerId of the same value `[INVENTED]`. Everything else is refused as `Invalid` (T4 security
//! event at the gateway).
//!
//! T12 holds: a session binds to exactly one gateway; a later bind from another gateway is `Refused` without a
//! security event. The `SessionRecord` is broadcast **before** the bind is answered, so a Cell knows the session
//! (T12 session view) before the client can send its first owner update.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vn_bus::msg::{BindOutcome, SessionBindResult, SessionRecord, SessionState};
use vn_bus::{Bus, BusMessage, Inbound, LinkId, SendMeta};
use vn_types::{NodeId, PlayerId, Role, SessionId};

/// Most live sessions (`[INVENTED]`, the gateway's own cap is 10,000 per gateway).
pub const MAX_SESSIONS: usize = 60_000;

/// One bound session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The player.
    pub player: PlayerId,
    /// The gateway it is bound to.
    pub gateway: NodeId,
    /// Record version.
    pub version: u64,
    /// When it was bound.
    pub since: Instant,
}

/// `auth`'s session table (shared with the management backend).
#[derive(Debug, Default)]
pub struct AuthState {
    sessions: Mutex<HashMap<SessionId, Bound>>,
}

impl AuthState {
    /// Bound sessions, newest first, at most `limit`.
    pub fn sessions(&self, limit: usize) -> Vec<(SessionId, Bound)> {
        let m = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let mut v: Vec<(SessionId, Bound)> = m.iter().map(|(s, b)| (*s, *b)).collect();
        v.sort_by_key(|(_, b)| core::cmp::Reverse(b.since));
        v.truncate(limit);
        v
    }
    /// Live session count.
    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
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

/// The decision for one bind (pure; unit-tested).
pub fn decide(
    table: &mut HashMap<SessionId, Bound>,
    spec: AuthSpec,
    session: SessionId,
    gateway: NodeId,
    version: u64,
    now: Instant,
) -> (BindOutcome, Option<SessionRecord>) {
    if !spec.dev_tokens {
        // TODO(M2): /join records via front and the token MAC from vn-net (T4).
        return (BindOutcome::Invalid { reason: 1 }, None);
    }
    if let Some(b) = table.get(&session) {
        if b.gateway != gateway {
            return (BindOutcome::Refused, None);
        }
        return (BindOutcome::Bound { player: b.player }, None);
    }
    let Ok(player) = PlayerId::new(session.get()) else {
        return (BindOutcome::Invalid { reason: 2 }, None);
    };
    if table.len() >= MAX_SESSIONS {
        return (BindOutcome::Refused, None);
    }
    table.insert(
        session,
        Bound {
            player,
            gateway,
            version,
            since: now,
        },
    );
    (
        BindOutcome::Bound { player },
        Some(SessionRecord {
            session,
            player,
            gateway,
            state: SessionState::Active,
            version,
        }),
    )
}

fn receives_records(roles: vn_types::RoleSet) -> bool {
    [Role::CellWorker, Role::Services, Role::Store, Role::Gateway]
        .iter()
        .any(|r| roles.contains(*r))
}

/// Runs `auth` on `bus` until `stop`.
pub async fn run(spec: AuthSpec, bus: Bus, state: Arc<AuthState>, mut stop: watch::Receiver<bool>) {
    let Some(mut inbox) = bus.take_inbox() else {
        tracing::error!("auth: bus inbox already taken");
        return;
    };
    let mut version: u64 = 0;
    let mut known_links: HashSet<LinkId> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            m = inbox.recv() => match m {
                Some(inb) => on_inbound(&spec, &bus, &state, &mut version, inb),
                None => break,
            },
            _ = tick.tick() => {
                // New links (a restarted child) learn every live session.
                let links = bus.links();
                let live: HashSet<LinkId> = links.iter().map(vn_bus::Link::id).collect();
                for l in &links {
                    if known_links.contains(&l.id()) || !receives_records(l.peer().roles()) {
                        continue;
                    }
                    let records: Vec<SessionRecord> = state
                        .sessions
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .iter()
                        .map(|(s, b)| SessionRecord {
                            session: *s,
                            player: b.player,
                            gateway: b.gateway,
                            state: SessionState::Active,
                            version: b.version,
                        })
                        .collect();
                    for r in &records {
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

fn on_inbound(spec: &AuthSpec, bus: &Bus, state: &AuthState, version: &mut u64, mut inb: Inbound) {
    let gateway = inb.peer().node();
    let BusMessage::SessionBind(b) = &inb.message else {
        tracing::trace!(ty = ?inb.message.message_type(), "auth: inbound message not handled");
        return;
    };
    if !inb.peer().has_role(Role::Gateway) {
        return;
    }
    *version = version.saturating_add(1);
    let (outcome, record) = {
        let mut t = state
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        decide(&mut t, *spec, b.session, gateway, *version, Instant::now())
    };
    if let Some(r) = &record {
        for l in bus.links() {
            if receives_records(l.peer().roles()) {
                let _ = l.try_send(r, SendMeta::default());
            }
        }
        tracing::info!(session = %r.session, player = %r.player, gateway = %gateway, "auth: session bound (dev token)");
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

    #[test]
    fn t12_one_gateway_per_session_and_dev_only() {
        let mut t = HashMap::new();
        let s = SessionId::new(42).unwrap();
        let (g1, g2) = (NodeId::new(5), NodeId::new(6));
        let now = Instant::now();
        let spec = AuthSpec { dev_tokens: true };
        let (o, r) = decide(&mut t, spec, s, g1, 1, now);
        assert!(matches!(o, BindOutcome::Bound { .. }));
        let r = r.unwrap();
        assert_eq!((r.gateway, r.state), (g1, SessionState::Active));
        // Same gateway again: idempotent, no new record.
        let (o, r) = decide(&mut t, spec, s, g1, 2, now);
        assert!(matches!(o, BindOutcome::Bound { .. }) && r.is_none());
        // Another gateway: refused without a security event (T12).
        let (o, r) = decide(&mut t, spec, s, g2, 3, now);
        assert_eq!(o, BindOutcome::Refused);
        assert!(r.is_none());
        // Without dev tokens nothing binds in M1.
        let (o, _) = decide(
            &mut HashMap::new(),
            AuthSpec { dev_tokens: false },
            s,
            g1,
            1,
            now,
        );
        assert!(matches!(o, BindOutcome::Invalid { .. }));
    }
}
