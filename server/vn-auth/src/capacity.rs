// SPDX-License-Identifier: MIT OR Apache-2.0
//! World capacity at login (contracts rev 3 §5.20 J2, J4; Q-026 adopted default; D4 "never queues" in-world).
//!
//! - A full world answers `DENIED{world_full, retry_after}` at login; the client retries with backoff and jitter.
//! - With an owner `connection.waitlist` hook the join is **deferred at login** instead and the hook's rank orders
//!   admission (lower first, ties by arrival); an admitted player holds a reservation for ≤60 s `[INVENTED]`.
//! - Nothing ever waits in-world: this gate runs before the token exists.
//!
//! The gate counts *slots*: live sessions plus unexpired reservations. All operations are O(log n) or O(n) in the
//! bounded wait-list ([`CapacityConfig::max_waitlist`]); a full wait-list answers `world_full` like a world without
//! a hook. Waiting clients see their position move: [`CapacityGate::refresh_positions`] re-publishes every
//! position in one ordered pass per housekeeping tick.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use vn_types::{PlayerId, SessionId, UnixMillis};

use crate::hook::{HookError, JoinProgress};
use crate::identity::BoxFuture;

/// Reservation lifetime (J4: ≤60 s `[INVENTED]`).
pub const RESERVATION_TTL: Duration = Duration::from_secs(60);
/// Default `retry_after` for `world_full` `[INVENTED]`; the client adds backoff and jitter.
pub const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(15);
/// Default wait-list bound `[INVENTED]`.
pub const DEFAULT_MAX_WAITLIST: usize = 10_000;
/// Longest wait at login before `world_full` (mirrors J3's 5 min deferral bound `[INVENTED]`).
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_secs(300);

/// The owner's wait-list hook (IDL `on-waitlist(player, since) -> s32`; lower rank is admitted first).
pub trait WaitlistHook: Send + Sync {
    /// Ranks a deferred join. [`HookError::NotConfigured`]: no handler can exist in the world's current
    /// configuration, so the full world answers `world_full` as without a hook (J4); any other error ranks the join
    /// last.
    fn on_waitlist(
        &self,
        player: PlayerId,
        since: UnixMillis,
    ) -> BoxFuture<'static, Result<i32, HookError>>;
}

/// Capacity configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityConfig {
    /// Slots in the world (the owner's player cap; ≤50,000 by D2).
    pub max_players: u32,
    /// `retry_after` sent with `world_full`.
    pub retry_after: Duration,
    /// Reservation lifetime.
    pub reservation_ttl: Duration,
    /// Wait-list bound.
    pub max_waitlist: usize,
    /// Longest wait at login.
    pub max_wait: Duration,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            max_players: 2_000,
            retry_after: DEFAULT_RETRY_AFTER,
            reservation_ttl: RESERVATION_TTL,
            max_waitlist: DEFAULT_MAX_WAITLIST,
            max_wait: DEFAULT_MAX_WAIT,
        }
    }
}

/// A held slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReservationId(pub u64);

/// A wait-list ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WaitTicket(pub u64);

/// Result of asking for a slot.
#[derive(Debug)]
pub enum Admission {
    /// A slot is reserved until `expires`.
    Reserved {
        /// The reservation.
        id: ReservationId,
        /// Expiry.
        expires: UnixMillis,
    },
    /// The world is full: deny with retry (J4).
    Full {
        /// Hint for the client's retry.
        retry_after: Duration,
    },
    /// Deferred on the wait-list; `admitted` resolves with a reservation when the hook's order reaches it.
    Waitlisted {
        /// The ticket (for `cancel`).
        ticket: WaitTicket,
        /// Resolves when admitted (dropped if expired or cancelled).
        admitted: oneshot::Receiver<(ReservationId, UnixMillis)>,
    },
}

struct Waiter {
    player: PlayerId,
    since: UnixMillis,
    rank: i32,
    tx: oneshot::Sender<(ReservationId, UnixMillis)>,
    /// Where the login path watches this join's progress (J2: the position is shown at login).
    progress: Option<Arc<watch::Sender<JoinProgress>>>,
}

/// The capacity gate.
pub struct CapacityGate {
    cfg: CapacityConfig,
    sessions: u32,
    live: HashMap<SessionId, ()>,
    reservations: HashMap<ReservationId, (PlayerId, UnixMillis)>,
    /// Ordered by (rank, arrival ticket).
    queue: BTreeMap<(i32, u64), WaitTicket>,
    waiters: HashMap<WaitTicket, ((i32, u64), Waiter)>,
    next_id: u64,
}

impl core::fmt::Debug for CapacityGate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CapacityGate")
            .field("sessions", &self.sessions)
            .field("reservations", &self.reservations.len())
            .field("waitlist", &self.waiters.len())
            .finish()
    }
}

impl CapacityGate {
    /// A gate with no sessions.
    pub fn new(cfg: CapacityConfig) -> Self {
        Self {
            cfg,
            sessions: 0,
            live: HashMap::new(),
            reservations: HashMap::new(),
            queue: BTreeMap::new(),
            waiters: HashMap::new(),
            next_id: 1,
        }
    }

    /// The configuration.
    pub const fn config(&self) -> &CapacityConfig {
        &self.cfg
    }

    fn used(&self) -> u64 {
        u64::from(self.sessions)
            .saturating_add(u64::try_from(self.reservations.len()).unwrap_or(u64::MAX))
    }

    fn has_free_slot(&self) -> bool {
        self.used() < u64::from(self.cfg.max_players)
    }

    fn next(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Live sessions.
    pub const fn sessions(&self) -> u32 {
        self.sessions
    }
    /// Unexpired reservations.
    pub fn reservations(&self) -> usize {
        self.reservations.len()
    }
    /// Wait-list length.
    pub fn waitlist_len(&self) -> usize {
        self.waiters.len()
    }

    /// 1-based wait-list position of `ticket`.
    pub fn position(&self, ticket: WaitTicket) -> Option<u32> {
        let (key, _) = self.waiters.get(&ticket)?;
        let ahead = self.queue.range(..*key).count();
        u32::try_from(ahead).ok().map(|a| a.saturating_add(1))
    }

    /// Asks for a slot. `rank` is `Some` only if an owner wait-list hook is configured and already ranked the
    /// player (see [`rank_with_hook`]); without it a full world answers [`Admission::Full`].
    pub fn request(&mut self, player: PlayerId, rank: Option<i32>, now: UnixMillis) -> Admission {
        self.expire(now);
        // Never jump the wait-list: a free slot goes to a newcomer only when nobody waits.
        if self.has_free_slot() && self.waiters.is_empty() {
            let id = ReservationId(self.next());
            let expires = now.saturating_add(self.cfg.reservation_ttl);
            self.reservations.insert(id, (player, expires));
            return Admission::Reserved { id, expires };
        }
        match rank {
            Some(rank) if self.waiters.len() < self.cfg.max_waitlist => {
                let seq = self.next();
                let ticket = WaitTicket(seq);
                let (tx, rx) = oneshot::channel();
                self.queue.insert((rank, seq), ticket);
                self.waiters.insert(
                    ticket,
                    (
                        (rank, seq),
                        Waiter {
                            player,
                            since: now,
                            rank,
                            tx,
                            progress: None,
                        },
                    ),
                );
                self.admit_waiters(now);
                Admission::Waitlisted {
                    ticket,
                    admitted: rx,
                }
            }
            _ => Admission::Full {
                retry_after: self.cfg.retry_after,
            },
        }
    }

    /// Converts a reservation into a live session (the token was issued). False if it expired.
    pub fn commit(&mut self, id: ReservationId, session: SessionId, now: UnixMillis) -> bool {
        match self.reservations.remove(&id) {
            Some((_, expires)) if now < expires => {
                if self.live.insert(session, ()).is_none() {
                    self.sessions = self.sessions.saturating_add(1);
                }
                true
            }
            Some(_) => {
                self.admit_waiters(now);
                false
            }
            None => false,
        }
    }

    /// Counts a session that holds a slot already (restored after an `auth` restart within one world boot,
    /// W6code-7): it occupies its slot until [`CapacityGate::session_ended`].
    pub fn adopt(&mut self, session: SessionId) {
        if self.live.insert(session, ()).is_none() {
            self.sessions = self.sessions.saturating_add(1);
        }
    }

    /// Releases a reservation that will not be used (denied by the hook, failed issuance).
    pub fn release(&mut self, id: ReservationId, now: UnixMillis) {
        if self.reservations.remove(&id).is_some() {
            self.admit_waiters(now);
        }
    }

    /// A session ended (disconnect, kick, linger expiry): frees its slot.
    pub fn session_ended(&mut self, session: SessionId, now: UnixMillis) {
        if self.live.remove(&session).is_some() {
            self.sessions = self.sessions.saturating_sub(1);
            self.admit_waiters(now);
        }
    }

    /// Publishes `ticket`'s position into `progress` now and on every [`CapacityGate::refresh_positions`].
    pub fn watch_position(
        &mut self,
        ticket: WaitTicket,
        progress: Arc<watch::Sender<JoinProgress>>,
    ) {
        let Some(position) = self.position(ticket) else {
            return;
        };
        if let Some((_, w)) = self.waiters.get_mut(&ticket) {
            publish_position(&progress, position);
            w.progress = Some(progress);
        }
    }

    /// Re-publishes every watched waiter's position in one ordered pass (O(n); run once per housekeeping tick).
    /// Returns how many positions changed.
    pub fn refresh_positions(&mut self) -> usize {
        let mut changed = 0usize;
        for (i, ticket) in self.queue.values().enumerate() {
            let Some((_, w)) = self.waiters.get(ticket) else {
                continue;
            };
            let (Some(p), Ok(ahead)) = (&w.progress, u32::try_from(i)) else {
                continue;
            };
            if publish_position(p, ahead.saturating_add(1)) {
                changed = changed.saturating_add(1);
            }
        }
        changed
    }

    /// Leaves the wait-list (client gave up).
    pub fn cancel(&mut self, ticket: WaitTicket) {
        if let Some((key, _)) = self.waiters.remove(&ticket) {
            self.queue.remove(&key);
        }
    }

    /// Re-ranks a waiting player (owners may re-order through the hook).
    pub fn rerank(&mut self, ticket: WaitTicket, rank: i32, now: UnixMillis) {
        if let Some((key, mut w)) = self.waiters.remove(&ticket) {
            self.queue.remove(&key);
            let new_key = (rank, key.1);
            w.rank = rank;
            self.queue.insert(new_key, ticket);
            self.waiters.insert(ticket, (new_key, w));
            self.admit_waiters(now);
        }
    }

    /// Expires reservations and over-long waits; admits waiters into freed slots.
    pub fn expire(&mut self, now: UnixMillis) {
        self.reservations.retain(|_, (_, exp)| now < *exp);
        let max_wait = self.cfg.max_wait;
        let stale: Vec<WaitTicket> = self
            .waiters
            .iter()
            .filter(|(_, (_, w))| now >= w.since.saturating_add(max_wait) || w.tx.is_closed())
            .map(|(t, _)| *t)
            .collect();
        for t in stale {
            self.cancel(t);
        }
        self.admit_waiters(now);
    }

    fn admit_waiters(&mut self, now: UnixMillis) {
        while self.has_free_slot() {
            let Some((&key, &ticket)) = self.queue.iter().next() else {
                break;
            };
            self.queue.remove(&key);
            let Some((_, w)) = self.waiters.remove(&ticket) else {
                continue;
            };
            let id = ReservationId(self.next());
            let expires = now.saturating_add(self.cfg.reservation_ttl);
            if w.tx.send((id, expires)).is_ok() {
                self.reservations.insert(id, (w.player, expires));
                tracing::debug!(
                    player = w.player.get(),
                    rank = w.rank,
                    "wait-list admission"
                );
            }
        }
    }
}

/// Sets `progress` to `Waitlisted{position}`; true if it changed.
fn publish_position(progress: &watch::Sender<JoinProgress>, position: u32) -> bool {
    progress.send_if_modified(|p| {
        let next = JoinProgress::Waitlisted { position };
        if *p == next {
            false
        } else {
            *p = next;
            true
        }
    })
}

/// Asks the owner's wait-list hook for a rank, with the J3 decision timeout; a failing hook ranks last. `None`: the
/// hook answered [`HookError::NotConfigured`] (no handler can exist), so the caller answers as without a hook (J4).
pub async fn rank_with_hook(
    hook: &dyn WaitlistHook,
    player: PlayerId,
    since: UnixMillis,
    timeout: Duration,
) -> Option<i32> {
    let task = tokio::spawn(hook.on_waitlist(player, since));
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(Ok(rank))) => Some(rank),
        Ok(Ok(Err(HookError::NotConfigured))) => {
            tracing::debug!(
                player = player.get(),
                "no wait-list hook configured; a full world answers world_full (J4)"
            );
            None
        }
        other => {
            tracing::warn!(target: "vn::security", r#type = "auth.hook_error", action = "correct", rule = "J4", player = player.get(), ok = matches!(other, Ok(Ok(_))), "wait-list hook failed; ranking last");
            Some(i32::MAX)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis::new(1_000_000);

    fn p(n: u64) -> PlayerId {
        PlayerId::new(n).unwrap()
    }
    fn s(n: u64) -> SessionId {
        SessionId::new(n).unwrap()
    }

    fn gate(max: u32) -> CapacityGate {
        CapacityGate::new(CapacityConfig {
            max_players: max,
            ..CapacityConfig::default()
        })
    }

    fn reserve(g: &mut CapacityGate, n: u64) -> ReservationId {
        match g.request(p(n), None, T0) {
            Admission::Reserved { id, .. } => id,
            other => panic!("expected a reservation, got {other:?}"),
        }
    }

    #[test]
    fn full_world_refuses_with_retry() {
        let mut g = gate(1);
        let r = reserve(&mut g, 1);
        assert!(g.commit(r, s(1), T0));
        match g.request(p(2), None, T0) {
            Admission::Full { retry_after } => assert_eq!(retry_after, DEFAULT_RETRY_AFTER),
            other => panic!("{other:?}"),
        }
        g.session_ended(s(1), T0);
        assert!(matches!(
            g.request(p(2), None, T0),
            Admission::Reserved { .. }
        ));
    }

    #[test]
    fn reservations_count_and_expire() {
        let mut g = gate(1);
        let r = reserve(&mut g, 1);
        assert!(matches!(g.request(p(2), None, T0), Admission::Full { .. }));
        let later = T0.saturating_add(RESERVATION_TTL);
        assert!(
            !g.commit(r, s(1), later),
            "expired reservations cannot be committed"
        );
        assert!(matches!(
            g.request(p(2), None, later),
            Admission::Reserved { .. }
        ));
    }

    #[test]
    fn waitlist_orders_by_rank_then_arrival() {
        let mut g = gate(1);
        let r = reserve(&mut g, 1);
        assert!(g.commit(r, s(1), T0));
        let mut rx = Vec::new();
        for (n, rank) in [(2u64, 5), (3, 1), (4, 5), (5, 1)] {
            match g.request(p(n), Some(rank), T0) {
                Admission::Waitlisted { ticket, admitted } => rx.push((n, ticket, admitted)),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(g.position(rx[1].1), Some(1)); // player 3 (rank 1, first)
        assert_eq!(g.position(rx[3].1), Some(2)); // player 5 (rank 1, second)
        assert_eq!(g.position(rx[0].1), Some(3));
        // Free one slot at a time and observe admission order 3, 5, 2, 4.
        let mut order = Vec::new();
        for i in 0..4u64 {
            g.session_ended(s(1 + i), T0);
            for (n, _, a) in rx.iter_mut() {
                if let Ok((id, _)) = a.try_recv() {
                    order.push(*n);
                    assert!(g.commit(id, s(2 + i), T0));
                }
            }
        }
        assert_eq!(order, vec![3, 5, 2, 4]);
    }

    #[test]
    fn watched_positions_follow_the_list_in_one_pass() {
        let mut g = gate(1);
        let r = reserve(&mut g, 1);
        assert!(g.commit(r, s(1), T0));
        let mut waiting = Vec::new();
        for (n, rank) in [(2u64, 5), (3, 5), (4, 1)] {
            let Admission::Waitlisted { ticket, admitted } = g.request(p(n), Some(rank), T0) else {
                panic!("expected the wait-list");
            };
            let (tx, rx) = watch::channel(JoinProgress::Checking);
            g.watch_position(ticket, Arc::new(tx));
            waiting.push((n, ticket, admitted, rx));
        }
        let pos = |w: &(u64, WaitTicket, _, watch::Receiver<JoinProgress>)| w.3.borrow().clone();
        // At entry each sees its position at that moment; the rank-1 newcomer went ahead of both.
        assert_eq!(pos(&waiting[0]), JoinProgress::Waitlisted { position: 1 });
        assert_eq!(pos(&waiting[1]), JoinProgress::Waitlisted { position: 2 });
        assert_eq!(pos(&waiting[2]), JoinProgress::Waitlisted { position: 1 });
        assert_eq!(g.refresh_positions(), 2, "players 2 and 3 moved back");
        assert_eq!(pos(&waiting[0]), JoinProgress::Waitlisted { position: 2 });
        assert_eq!(pos(&waiting[1]), JoinProgress::Waitlisted { position: 3 });
        // Player 4 is admitted; the others move up on the next refresh, and an unchanged list changes nothing.
        g.session_ended(s(1), T0);
        assert!(waiting[2].2.try_recv().is_ok());
        assert_eq!(g.refresh_positions(), 2);
        assert_eq!(pos(&waiting[0]), JoinProgress::Waitlisted { position: 1 });
        assert_eq!(pos(&waiting[1]), JoinProgress::Waitlisted { position: 2 });
        assert_eq!(g.refresh_positions(), 0);
    }

    #[test]
    fn newcomers_never_jump_the_waitlist() {
        let mut g = gate(1);
        let r = reserve(&mut g, 1);
        assert!(g.commit(r, s(1), T0));
        let Admission::Waitlisted { mut admitted, .. } = g.request(p(2), Some(0), T0) else {
            panic!()
        };
        g.session_ended(s(1), T0);
        // The freed slot went to the waiter, so a newcomer without a rank is told the world is full.
        assert!(admitted.try_recv().is_ok());
        assert!(matches!(g.request(p(3), None, T0), Admission::Full { .. }));
    }

    #[test]
    fn waitlist_is_bounded_and_waits_expire() {
        let cfg = CapacityConfig {
            max_players: 0,
            max_waitlist: 1,
            ..CapacityConfig::default()
        };
        let mut g = CapacityGate::new(cfg);
        let Admission::Waitlisted {
            admitted: _keep, ..
        } = g.request(p(1), Some(0), T0)
        else {
            panic!()
        };
        assert!(
            matches!(g.request(p(2), Some(0), T0), Admission::Full { .. }),
            "bounded"
        );
        g.expire(T0.saturating_add(DEFAULT_MAX_WAIT));
        assert_eq!(g.waitlist_len(), 0, "waits end within 5 min");
    }

    #[test]
    fn abandoned_waiters_free_their_place() {
        let cfg = CapacityConfig {
            max_players: 0,
            max_waitlist: 1,
            ..CapacityConfig::default()
        };
        let mut g = CapacityGate::new(cfg);
        drop(g.request(p(1), Some(0), T0)); // the client went away: receiver dropped
        assert!(matches!(
            g.request(p(2), Some(0), T0),
            Admission::Waitlisted { .. }
        ));
    }

    struct Rank(i32);
    impl WaitlistHook for Rank {
        fn on_waitlist(
            &self,
            _: PlayerId,
            _: UnixMillis,
        ) -> BoxFuture<'static, Result<i32, HookError>> {
            let r = self.0;
            Box::pin(async move { Ok(r) })
        }
    }
    struct Hangs;
    impl WaitlistHook for Hangs {
        fn on_waitlist(
            &self,
            _: PlayerId,
            _: UnixMillis,
        ) -> BoxFuture<'static, Result<i32, HookError>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(0)
            })
        }
    }
    struct Answers(HookError);
    impl WaitlistHook for Answers {
        fn on_waitlist(
            &self,
            _: PlayerId,
            _: UnixMillis,
        ) -> BoxFuture<'static, Result<i32, HookError>> {
            let e = self.0.clone();
            Box::pin(async move { Err(e) })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hook_ranks_and_failures_rank_last() {
        assert_eq!(
            rank_with_hook(&Rank(-3), p(1), T0, Duration::from_secs(20)).await,
            Some(-3)
        );
        assert_eq!(
            rank_with_hook(&Hangs, p(1), T0, Duration::from_secs(20)).await,
            Some(i32::MAX)
        );
        // P1 (wave 5): a configured hook that fails ranks last; "not configured" is no hook at all.
        let failed = HookError::Failed("no connection.waitlist handler answered".into());
        assert_eq!(
            rank_with_hook(&Answers(failed), p(1), T0, Duration::from_secs(20)).await,
            Some(i32::MAX)
        );
        assert_eq!(
            rank_with_hook(
                &Answers(HookError::NotConfigured),
                p(1),
                T0,
                Duration::from_secs(20)
            )
            .await,
            None
        );
    }
}
