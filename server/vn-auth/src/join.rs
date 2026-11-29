// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `/join` pipeline (contracts rev 3 §5.20 J2: identity → issuance caps → capacity (J4) → owner hook (J3) →
//! token; ADR-0002 §D3 sequence diagram).
//!
//! Everything answers at login; nothing waits in-world. A join ends as [`JoinOutcome::Admitted`] (session, PlayerId
//! and a sealed netcode connect token) or [`JoinOutcome::Denied`] with a [`Denial`] whose
//! [`Denial::wire_reason`] is what the client sees (`world_full` carries `retry_after`, J4). While the join is
//! deferred (wait-list or owner hook) the caller can watch [`JoinProgress`].
//!
//! M1 has no `front` (it ships in M2), so this pipeline is called over the `auth` child's bus link by whatever
//! carries `/join` (the mock client and bots in M1). TODO(M2): `/join` and `/resume` over HTTPS via `front`, the
//! resume ticket and proof-of-possession resume (T5).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use vn_types::{PlayerId, SessionId, UnixMillis, WorldId};

use crate::accounts::{DirectoryError, IdentityDirectory};
use crate::capacity::{Admission, CapacityConfig, CapacityGate, WaitlistHook, rank_with_hook};
use crate::hook::{
    ConnectionHook, HookConfig, HookOutcome, HookRequest, JoinProgress, MAX_BUILD, Message,
    run_connection_hook,
};
use crate::identity::{
    IdentityError, MAX_PROOF, MAX_PROVIDER_ID, Profile, ProofContext, ProviderRegistry,
};
use crate::issuance::{IssuanceGuard, IssuanceLimits, Limited};
use crate::keys::{KEY_BYTES, Key, KeyGeneration, RelaySelect, RotationEvent, relay_subset};
use crate::netcode::MAC_BYTES;
use crate::nonce::{AuthNonce, NonceBook, NonceError};
use crate::session::{BindError, GatewayId, SessionIdAllocator, SessionRecord, SessionTable};
use crate::token::{ConnectTokenIssuer, IssuedToken, TokenIssuerConfig, TokenRequest};

/// Security-event tracing target (threat model §9 `auth` family).
pub const SECURITY_TARGET: &str = "vn::security";

/// Wall clock (UTC) used for tokens, nonces and records. Hook deadlines use Tokio's monotonic time.
pub trait Clock: Send + Sync {
    /// Now.
    fn now(&self) -> UnixMillis;
}

/// The system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixMillis {
        UnixMillis::now()
    }
}

/// A settable clock (tests, simulations).
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock at `t`.
    pub fn new(t: UnixMillis) -> Self {
        Self(AtomicU64::new(t.get()))
    }
    /// Sets the time.
    pub fn set(&self, t: UnixMillis) {
        self.0.store(t.get(), Ordering::SeqCst);
    }
    /// Advances the time.
    pub fn advance(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let _ = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_add(ms))
        });
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UnixMillis {
        UnixMillis::new(self.0.load(Ordering::SeqCst))
    }
}

/// Where tokens point (T6: relays, never gateways).
pub trait AddressPlan: Send + Sync {
    /// `(public, internal)` address pairs for `player` (1..=3).
    fn addresses(&self, player: PlayerId) -> Vec<(SocketAddr, SocketAddr)>;
}

/// Cluster of one: the edge child's listener (ADR-0002 §D2.7 "tokens list the host address").
#[derive(Debug, Clone)]
pub struct StaticAddresses(pub Vec<(SocketAddr, SocketAddr)>);

impl AddressPlan for StaticAddresses {
    fn addresses(&self, _player: PlayerId) -> Vec<(SocketAddr, SocketAddr)> {
        self.0
            .iter()
            .take(crate::token::MAX_TOKEN_ADDRESSES)
            .copied()
            .collect()
    }
}

/// Relay subsets by `k_sel` (T6). TODO(M3): probation pools, per-wave rotation, attack-time replacement groups.
pub struct SubsetAddresses {
    k_sel: Key<RelaySelect>,
    relays: Vec<(u32, SocketAddr, SocketAddr)>,
}

impl core::fmt::Debug for SubsetAddresses {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubsetAddresses")
            .field("relays", &self.relays.len())
            .finish_non_exhaustive()
    }
}

impl SubsetAddresses {
    /// A plan over `relays` `(relay_id, public, internal)` with the epoch's `k_sel`.
    pub fn new(k_sel: Key<RelaySelect>, relays: Vec<(u32, SocketAddr, SocketAddr)>) -> Self {
        Self { k_sel, relays }
    }
}

impl AddressPlan for SubsetAddresses {
    fn addresses(&self, player: PlayerId) -> Vec<(SocketAddr, SocketAddr)> {
        let ids: Vec<u32> = self.relays.iter().map(|r| r.0).collect();
        relay_subset(&self.k_sel, player, &ids, crate::token::MAX_TOKEN_ADDRESSES)
            .into_iter()
            .filter_map(|id| self.relays.iter().find(|r| r.0 == id).map(|r| (r.1, r.2)))
            .collect()
    }
}

/// What the owner's hook may see (`identity.claims`, `identity.ip` grants; J3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookGrants {
    /// Claim keys the hook may receive.
    pub claims: Vec<String>,
    /// Whether the hook may receive the client IP.
    pub ip: bool,
}

/// Join service configuration.
#[derive(Debug, Clone)]
pub struct JoinConfig {
    /// The world.
    pub world: WorldId,
    /// The profile.
    pub profile: Profile,
    /// Capacity (J4).
    pub capacity: CapacityConfig,
    /// Hook timing and failure policy (J3).
    pub hook: HookConfig,
    /// Hook grants.
    pub grants: HookGrants,
    /// Issuance caps (T8).
    pub issuance: IssuanceLimits,
    /// Token issuer.
    pub tokens: TokenIssuerConfig,
    /// Protocol minor written into tokens.
    pub proto_minor: u16,
    /// Session table bound.
    pub max_sessions: usize,
}

impl JoinConfig {
    /// Defaults for `world` under `profile`.
    pub fn new(world: WorldId, profile: Profile) -> Self {
        Self {
            world,
            profile,
            capacity: CapacityConfig::default(),
            hook: HookConfig::default(),
            grants: HookGrants::default(),
            issuance: IssuanceLimits::default(),
            tokens: TokenIssuerConfig::default(),
            proto_minor: 0,
            max_sessions: 60_000,
        }
    }
}

/// A `/join` request (as parsed by `front` in M2; bounded here again).
#[derive(Debug, Clone)]
pub struct JoinRequest {
    /// Identity provider id.
    pub provider: String,
    /// Provider-specific proof, bound to `nonce`, the world and `resume_key` (J1).
    pub proof: Vec<u8>,
    /// The single-use nonce from [`JoinService::nonce`].
    pub nonce: AuthNonce,
    /// The session's Ed25519 resume public key (T5).
    pub resume_key: [u8; 32],
    /// Client build (≤64 printable ASCII).
    pub build: String,
    /// The client's address.
    pub peer: IpAddr,
}

/// Why a join was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Denial {
    /// Malformed request.
    BadRequest(&'static str),
    /// T8 caps.
    RateLimited {
        /// When to retry.
        retry_after: Duration,
    },
    /// Nonce unknown, reused or expired.
    Nonce(NonceError),
    /// Identity refused.
    Identity(IdentityError),
    /// J4: world full; the client retries with backoff and jitter.
    WorldFull {
        /// Retry hint.
        retry_after: Duration,
    },
    /// The owner's hook denied (J3).
    Owner(Message),
    /// The hook failed and the policy is closed: deny with retry (J3).
    HookFailed(Message),
    /// Internal failure (tables full, RNG): retry later.
    Unavailable,
}

impl Denial {
    /// The reason string on the wire (`DENIED{…}`, ADR-0002 §D4).
    pub fn wire_reason(&self) -> &'static str {
        match self {
            Denial::BadRequest(_) => "bad_request",
            Denial::RateLimited { .. } => "rate_limited",
            Denial::Nonce(_) => "nonce",
            Denial::Identity(_) => "identity",
            Denial::WorldFull { .. } => "world_full",
            Denial::Owner(_) => "denied",
            Denial::HookFailed(_) => "retry",
            Denial::Unavailable => "unavailable",
        }
    }

    /// The retry hint, if any.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Denial::RateLimited { retry_after } | Denial::WorldFull { retry_after } => {
                Some(*retry_after)
            }
            _ => None,
        }
    }
}

/// An admitted join.
#[derive(Debug)]
pub struct JoinGrant {
    /// The new session.
    pub session: SessionId,
    /// The player.
    pub player: PlayerId,
    /// First join of this account in this world.
    pub first_join: bool,
    /// The connect token (30 s).
    pub token: IssuedToken,
}

/// Outcome of a join.
#[derive(Debug)]
pub enum JoinOutcome {
    /// Admitted with a token.
    Admitted(Box<JoinGrant>),
    /// Denied at login.
    Denied(Denial),
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn valid_build(b: &str) -> bool {
    !b.is_empty() && b.len() <= MAX_BUILD && b.bytes().all(|c| c.is_ascii_graphic())
}

/// The `auth` join service.
pub struct JoinService {
    cfg: JoinConfig,
    clock: Arc<dyn Clock>,
    providers: ProviderRegistry,
    directory: Arc<dyn IdentityDirectory>,
    addresses: Arc<dyn AddressPlan>,
    hook: Option<Arc<dyn ConnectionHook>>,
    waitlist_hook: Option<Arc<dyn WaitlistHook>>,
    nonces: Mutex<NonceBook>,
    issuance: Mutex<IssuanceGuard>,
    capacity: Mutex<CapacityGate>,
    issuer: Mutex<ConnectTokenIssuer>,
    sessions: Mutex<SessionTable>,
    session_ids: Mutex<SessionIdAllocator>,
}

impl core::fmt::Debug for JoinService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinService")
            .field("world", &self.cfg.world)
            .field("profile", &self.cfg.profile)
            .field("providers", &self.providers)
            .finish_non_exhaustive()
    }
}

/// Builder inputs that are trait objects.
pub struct JoinDeps {
    /// Wall clock.
    pub clock: Arc<dyn Clock>,
    /// Enabled identity providers.
    pub providers: ProviderRegistry,
    /// Identity links and PlayerIds.
    pub directory: Arc<dyn IdentityDirectory>,
    /// Token addresses.
    pub addresses: Arc<dyn AddressPlan>,
    /// The owner's `connection.request` handler (J3), if configured.
    pub hook: Option<Arc<dyn ConnectionHook>>,
    /// The owner's `connection.waitlist` handler (J4), if configured.
    pub waitlist_hook: Option<Arc<dyn WaitlistHook>>,
    /// Persisted SessionId high-water mark (0 if none).
    pub session_floor: u64,
}

/// The service could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JoinSetupError {
    /// Token issuer configuration.
    #[error(transparent)]
    Issuer(#[from] crate::token::IssueError),
    /// The provider registry's profile differs from the configuration's.
    #[error("provider registry profile does not match the world profile")]
    ProfileMismatch,
}

impl JoinService {
    /// Builds the service; token keys are generated now (per boot, §5.7).
    pub fn new(cfg: JoinConfig, deps: JoinDeps) -> Result<Self, JoinSetupError> {
        if deps.providers.profile() != cfg.profile {
            return Err(JoinSetupError::ProfileMismatch);
        }
        let now = deps.clock.now();
        let issuer = ConnectTokenIssuer::new(cfg.world, cfg.tokens, now)?;
        Ok(Self {
            nonces: Mutex::new(NonceBook::new()),
            issuance: Mutex::new(IssuanceGuard::new(cfg.issuance)),
            capacity: Mutex::new(CapacityGate::new(cfg.capacity)),
            issuer: Mutex::new(issuer),
            sessions: Mutex::new(SessionTable::new(cfg.max_sessions)),
            session_ids: Mutex::new(SessionIdAllocator::new(deps.session_floor)),
            clock: deps.clock,
            providers: deps.providers,
            directory: deps.directory,
            addresses: deps.addresses,
            hook: deps.hook,
            waitlist_hook: deps.waitlist_hook,
            cfg,
        })
    }

    /// The world.
    pub fn world(&self) -> WorldId {
        self.cfg.world
    }

    /// Issues a single-use nonce for the next `/join` (J1).
    pub fn nonce(&self) -> Result<AuthNonce, NonceError> {
        lock(&self.nonces).issue(self.clock.now())
    }

    fn deny(&self, d: Denial, player: Option<PlayerId>) -> JoinOutcome {
        tracing::info!(
            target: SECURITY_TARGET,
            r#type = "auth.join_denied",
            action = "deny",
            reason = d.wire_reason(),
            player = player.map(|p| p.get()),
            "join denied"
        );
        JoinOutcome::Denied(d)
    }

    /// Runs the J2 pipeline. `progress` (optional) receives deferral and wait-list updates.
    pub async fn join(
        &self,
        req: JoinRequest,
        progress: Option<Arc<watch::Sender<JoinProgress>>>,
    ) -> JoinOutcome {
        let progress =
            progress.unwrap_or_else(|| Arc::new(watch::channel(JoinProgress::Checking).0));
        // 0. Shape (cheap, before any state).
        if req.provider.is_empty() || req.provider.len() > MAX_PROVIDER_ID {
            return self.deny(Denial::BadRequest("provider"), None);
        }
        if req.proof.len() > MAX_PROOF {
            return self.deny(Denial::BadRequest("proof too large"), None);
        }
        if !valid_build(&req.build) {
            return self.deny(Denial::BadRequest("client build"), None);
        }
        // 1a. Per-IP cap first: the cheapest refusal (T8).
        if let Err(l) = lock(&self.issuance).check_ip(req.peer, self.clock.now()) {
            return self.limited(l, None);
        }
        // 1b. Single-use nonce, then identity (J1).
        if let Err(e) = lock(&self.nonces).consume(&req.nonce, self.clock.now()) {
            return self.deny(Denial::Nonce(e), None);
        }
        let ctx = ProofContext {
            world: self.cfg.world,
            nonce: &req.nonce,
            resume_key: &req.resume_key,
            peer: req.peer,
            profile: self.cfg.profile,
        };
        let identity = match self.providers.verify(&req.provider, ctx, &req.proof).await {
            Ok(i) => i,
            Err(e) => return self.deny(Denial::Identity(e), None),
        };
        let linked = match self.directory.link(&identity.provider, &identity.subject) {
            Ok(l) => l,
            Err(DirectoryError::Erased) => {
                return self.deny(Denial::Identity(IdentityError::Invalid), None);
            }
            Err(_) => return self.deny(Denial::Unavailable, None),
        };
        let player = linked.player;
        // 2. Issuance caps per account (T8).
        if let Err(l) = lock(&self.issuance).check_account(&linked.account, self.clock.now()) {
            return self.limited(l, Some(player));
        }
        // 3. Capacity (J4).
        let reservation = match self.reserve(player, &progress).await {
            Ok(r) => r,
            Err(d) => return self.deny(d, Some(player)),
        };
        // 4. Owner hook (J3).
        if let Some(hook) = &self.hook {
            let hreq = HookRequest {
                player,
                claims: identity
                    .claims
                    .iter()
                    .filter(|c| self.cfg.grants.claims.contains(&c.key))
                    .cloned()
                    .collect(),
                ip: self.cfg.grants.ip.then_some(req.peer),
                build: req.build.clone(),
            };
            let outcome =
                run_connection_hook(hook.as_ref(), hreq, self.cfg.hook, progress.clone()).await;
            let denial = match outcome {
                HookOutcome::Accepted | HookOutcome::FailedOpen(_) => None,
                HookOutcome::Denied(m) => Some(Denial::Owner(m)),
                HookOutcome::FailedClosed(_, m) => Some(Denial::HookFailed(m)),
            };
            if let Some(d) = denial {
                lock(&self.capacity).release(reservation, self.clock.now());
                return self.deny(d, Some(player));
            }
        }
        // 5. Token.
        match self.issue(&req, &linked, reservation) {
            Ok(grant) => JoinOutcome::Admitted(Box::new(grant)),
            Err(d) => {
                lock(&self.capacity).release(reservation, self.clock.now());
                self.deny(d, Some(player))
            }
        }
    }

    fn limited(&self, l: Limited, player: Option<PlayerId>) -> JoinOutcome {
        tracing::info!(target: SECURITY_TARGET, r#type = "auth.issuance_cap", action = "deny", cap = %l, player = player.map(|p| p.get()), "issuance cap");
        let d = match l {
            Limited::Ip { retry_after }
            | Limited::Account { retry_after }
            | Limited::Tokens { retry_after } => Denial::RateLimited { retry_after },
            Limited::Saturated => Denial::Unavailable,
        };
        JoinOutcome::Denied(d)
    }

    async fn reserve(
        &self,
        player: PlayerId,
        progress: &Arc<watch::Sender<JoinProgress>>,
    ) -> Result<crate::capacity::ReservationId, Denial> {
        let first = lock(&self.capacity).request(player, None, self.clock.now());
        let retry_after = match first {
            Admission::Reserved { id, .. } => return Ok(id),
            Admission::Full { retry_after } => retry_after,
            Admission::Waitlisted { .. } => return Err(Denial::Unavailable),
        };
        let Some(wl) = &self.waitlist_hook else {
            return Err(Denial::WorldFull { retry_after });
        };
        let since = self.clock.now();
        let rank = rank_with_hook(wl.as_ref(), player, since, self.cfg.hook.decision_timeout).await;
        let second = lock(&self.capacity).request(player, Some(rank), self.clock.now());
        match second {
            Admission::Reserved { id, .. } => Ok(id),
            Admission::Full { retry_after } => Err(Denial::WorldFull { retry_after }),
            Admission::Waitlisted { ticket, admitted } => {
                if let Some(position) = lock(&self.capacity).position(ticket) {
                    progress.send_replace(JoinProgress::Waitlisted { position });
                }
                let max_wait = lock(&self.capacity).config().max_wait;
                match tokio::time::timeout(max_wait, admitted).await {
                    Ok(Ok((id, _))) => Ok(id),
                    _ => {
                        lock(&self.capacity).cancel(ticket);
                        Err(Denial::WorldFull { retry_after })
                    }
                }
            }
        }
    }

    fn issue(
        &self,
        req: &JoinRequest,
        linked: &crate::accounts::Linked,
        reservation: crate::capacity::ReservationId,
    ) -> Result<JoinGrant, Denial> {
        let now = self.clock.now();
        let session = lock(&self.session_ids)
            .next(now)
            .map_err(|_| Denial::Unavailable)?;
        let addrs = self.addresses.addresses(linked.player);
        if addrs.is_empty() {
            return Err(Denial::Unavailable);
        }
        let treq = TokenRequest {
            session,
            public_addresses: addrs.iter().map(|a| a.0).collect(),
            internal_addresses: addrs.iter().map(|a| a.1).collect(),
            proto_minor: self.cfg.proto_minor,
        };
        let token = lock(&self.issuer)
            .issue(&treq, now)
            .map_err(|_| Denial::Unavailable)?;
        lock(&self.sessions)
            .insert(SessionRecord {
                session,
                player: linked.player,
                account: linked.account,
                build: req.build.clone(),
                created: now,
                token_mac: token.mac,
                gateway: None,
            })
            .map_err(|_| Denial::Unavailable)?;
        lock(&self.issuance).record_token(&linked.account, token.expires, now);
        if !lock(&self.capacity).commit(reservation, session, now) {
            lock(&self.sessions).end(session);
            return Err(Denial::WorldFull {
                retry_after: self.cfg.capacity.retry_after,
            });
        }
        tracing::info!(target: SECURITY_TARGET, r#type = "auth.join", action = "none", session = session.get(), player = linked.player.get(), first_join = linked.first_join, "join admitted");
        Ok(JoinGrant {
            session,
            player: linked.player,
            first_join: linked.first_join,
            token,
        })
    }

    /// `SessionBind{session_id, token_hmac}` from a gateway (T4, T12).
    pub fn session_bind(
        &self,
        session: SessionId,
        gateway: GatewayId,
        token_mac: &[u8; MAC_BYTES],
    ) -> Result<PlayerId, BindError> {
        let r = lock(&self.sessions)
            .bind(session, gateway, token_mac)
            .map(|rec| rec.player);
        if let Err(e) = r
            && e.is_security_event()
        {
            tracing::warn!(target: SECURITY_TARGET, r#type = "auth.sessionbind_refused", action = "reject", session = session.get(), gateway = gateway.0, reason = %e, "session bind refused");
        }
        r
    }

    /// A session ended (gateway report): frees its capacity slot.
    pub fn session_ended(&self, session: SessionId) {
        lock(&self.sessions).end(session);
        lock(&self.capacity).session_ended(session, self.clock.now());
    }

    /// Kicks a session (J5: the only framework sanction; management API). Returns the bound gateway, which the
    /// caller tells to disconnect the client.
    pub fn kick(&self, session: SessionId) -> Option<Option<GatewayId>> {
        let rec = lock(&self.sessions).end(session)?;
        lock(&self.capacity).session_ended(session, self.clock.now());
        tracing::warn!(target: SECURITY_TARGET, r#type = "mgmt.kick", action = "kick", session = session.get(), player = rec.player.get(), "session kicked");
        Some(rec.gateway)
    }

    /// Live session count and capacity usage `(sessions, reservations, waitlist)` for `mgmt status`.
    pub fn load(&self) -> (u32, usize, usize) {
        let c = lock(&self.capacity);
        (c.sessions(), c.reservations(), c.waitlist_len())
    }

    /// Advances token-key rotation; distribute [`JoinService::gateway_key_set`] after any event (T3).
    pub fn rotate_keys(&self) -> Vec<RotationEvent> {
        let now = self.clock.now();
        lock(&self.capacity).expire(now);
        match lock(&self.issuer).rotate_if_due(now) {
            Ok(ev) => ev,
            Err(e) => {
                tracing::error!(error = %e, "token key rotation failed");
                Vec::new()
            }
        }
    }

    /// The connect-token accept set for this gateway group (send over the authenticated bus link only).
    pub fn gateway_key_set(&self) -> Vec<(KeyGeneration, zeroize::Zeroizing<[u8; KEY_BYTES]>)> {
        lock(&self.issuer).keys().export_accept_set()
    }

    /// Gateway-side reference open (in-process gateway doubles and tests).
    pub fn open_token(
        &self,
        token: &[u8],
    ) -> Result<crate::token::OpenedToken, crate::netcode::TokenError> {
        lock(&self.issuer).open(token, self.clock.now())
    }
}
