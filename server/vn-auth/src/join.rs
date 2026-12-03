// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `/join` and `/resume` pipelines and the session lifecycle (contracts rev 3 §5.20 J1-J5, §5.7 T4, T5, T8,
//! T12; ADR-0002 §D3 sequence diagram and "Resume"; threat model F-1, F-2, T4secu-4).
//!
//! - **`/join`** (J2: identity → issuance caps → capacity (J4) → owner hook (J3) → token). Everything answers at
//!   login; nothing waits in-world. A join ends as [`JoinOutcome::Admitted`] (session, PlayerId, a sealed netcode
//!   connect token and a resume ticket) or [`JoinOutcome::Denied`] with a [`Denial`] whose [`Denial::wire_reason`]
//!   is what the client sees (`world_full` carries `retry_after`, J4). While the join is deferred (wait-list or
//!   owner hook) the caller can watch [`JoinProgress`]; [`crate::front::FrontApi`] turns that into HTTPS polling.
//! - **`/resume`** (T5): see [`crate::resume`]; [`JoinService::resume`] checks the single-use nonce, the ticket, the
//!   session and the proof-of-possession signature, then binds the next resume key and issues a fresh token.
//! - **Sessions end** ([`crate::session`]): `SessionClosed` from the bound gateway or the loss of that gateway
//!   starts the linger; unused tokens, finished lingers and kicks close the session, free its capacity slot and
//!   publish a CLOSED record. Changes reach the integrator as [`SessionEffect`]s through a bounded outbox
//!   ([`JoinService::drain_effects`]).
//! - **F-1:** with `fail = open`, a failed hook admits only accounts the hook accepted within
//!   [`JoinConfig::fail_open_window`] (7 days `[INVENTED]`, threat model F-1); new or denied accounts get the
//!   retry denial.
//! - **Session cap per account** `[INVENTED]` 2 by default: a newer `/join` supersedes the account's oldest
//!   session (closed, its gateway told to drop it), so one identity cannot pile up sessions and avatars.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use vn_types::{PlayerId, SessionId, UnixMillis, WorldId};
use zeroize::Zeroizing;

use crate::accounts::{AccountId, DirectoryError, IdentityDirectory, Linked};
use crate::capacity::{Admission, CapacityConfig, CapacityGate, WaitlistHook, rank_with_hook};
use crate::hook::{
    ConnectionHook, HookConfig, HookOutcome, HookRequest, JoinProgress, MAX_BUILD, Message,
    RETRY_MESSAGE, run_connection_hook,
};
use crate::identity::{
    IdentityError, MAX_PROOF, MAX_PROVIDER_ID, Profile, ProofContext, ProviderRegistry,
    ed25519_public_key, ed25519_verify_strict,
};
use crate::issuance::{IssuanceGuard, IssuanceLimits, Limited};
use crate::keys::{
    KEY_BYTES, Key, KeyGeneration, RelaySelect, RotationEvent, RotationPolicy, relay_subset,
};
use crate::netcode::MAC_BYTES;
use crate::nonce::{AuthNonce, NonceBook, NonceError, NoncePurpose};
use crate::resume::{
    MAX_TICKET_LIFETIME, RESUME_KEY_POLICY, ResumeTicketKeys, TICKET_BYTES, TicketError,
    resume_message,
};
use crate::session::{
    BindError, DEFAULT_BIND_GRACE, DEFAULT_LINGER, Eviction, EvictionReason, GatewayId,
    ResumeRefusal, SessionChange, SessionEffect, SessionIdAllocator, SessionPhase, SessionRecord,
    SessionTable,
};
use crate::token::{ConnectTokenIssuer, IssuedToken, TokenIssuerConfig, TokenRequest};

/// Security-event tracing target (threat model §9 `auth` family).
pub const SECURITY_TARGET: &str = "vn::security";
/// Bound of the effects outbox `[INVENTED]`; on overflow the oldest effect is dropped and counted, and the
/// integrator resynchronises receivers from [`JoinService::published_records`].
pub const MAX_PENDING_EFFECTS: usize = 65_536;
/// F-1 window `[INVENTED]` (threat model F-1: "accepted in the last 7 days").
pub const FAIL_OPEN_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
/// Accounts remembered for F-1 `[INVENTED]`.
pub const MAX_FAIL_OPEN_HISTORY: usize = 200_000;

pub use crate::clock::{Clock, ManualClock, SystemClock};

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
    /// Sessions per account before a newer `/join` supersedes the oldest `[INVENTED]` (≥1).
    pub max_sessions_per_account: usize,
    /// Linger after a disconnect or gateway loss.
    pub linger: Duration,
    /// Grace after a token's expiry for the first SessionBind.
    pub bind_grace: Duration,
    /// Resume-ticket lifetime (≤24 h).
    pub resume_ticket_lifetime: Duration,
    /// Resume-ticket key rotation.
    pub resume_rotation: RotationPolicy,
    /// F-1: how recently the hook must have accepted an account for `fail = open` to admit it.
    pub fail_open_window: Duration,
    /// A gateway with ACTIVE sessions that is not seen ([`JoinService::gateway_seen`]) for this long is treated as
    /// lost; `None` disables the liveness backstop (link loss must then be reported).
    pub gateway_ttl: Option<Duration>,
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
            max_sessions_per_account: 2,
            linger: DEFAULT_LINGER,
            bind_grace: DEFAULT_BIND_GRACE,
            resume_ticket_lifetime: MAX_TICKET_LIFETIME,
            resume_rotation: RESUME_KEY_POLICY,
            fail_open_window: FAIL_OPEN_WINDOW,
            gateway_ttl: Some(Duration::from_secs(30)),
        }
    }
}

/// A `/join` request (as parsed by `front`; bounded here again: `front` is edge domain and never trusted).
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
    /// The hook failed and the policy is closed (or F-1 refused `fail = open`): deny with retry (J3).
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

    /// The governing clause, for the security event's `rule` field (threat model §9).
    pub fn rule(&self) -> &'static str {
        match self {
            Denial::BadRequest(_) | Denial::Unavailable => "J2",
            Denial::RateLimited { .. } => "T8",
            Denial::Nonce(_) | Denial::Identity(_) => "J1",
            Denial::WorldFull { .. } => "J4",
            Denial::Owner(_) | Denial::HookFailed(_) => "J3",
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

    /// The owner's or framework's message for the player, if any (J3).
    pub fn message(&self) -> Option<&Message> {
        match self {
            Denial::Owner(m) | Denial::HookFailed(m) => Some(m),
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
    /// The resume ticket (T5), opaque to the client.
    pub resume_ticket: Zeroizing<[u8; TICKET_BYTES]>,
    /// The ticket's id, which the client signs at `/resume` (not secret: signing needs the resume key).
    pub ticket_id: [u8; 16],
    /// The ticket's expiry (UTC).
    pub ticket_expires: UnixMillis,
}

/// Outcome of a join.
#[derive(Debug)]
pub enum JoinOutcome {
    /// Admitted with a token.
    Admitted(Box<JoinGrant>),
    /// Denied at login.
    Denied(Denial),
}

/// A `/resume` request (T5): `{ticket, rk', Sig_rk(ticket_id ‖ WorldId ‖ nonce ‖ rk')}`.
#[derive(Debug, Clone)]
pub struct ResumeRequest {
    /// The sealed resume ticket from the last `/join` or `/resume`.
    pub ticket: Vec<u8>,
    /// The next resume public key `rk'` (must differ from the current one).
    pub next_key: [u8; 32],
    /// The single-use nonce from [`JoinService::resume_nonce`].
    pub nonce: AuthNonce,
    /// Ed25519 signature by the current resume key over [`resume_message`].
    pub signature: [u8; 64],
    /// The client's address.
    pub peer: IpAddr,
}

/// Why a resume was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResumeDenial {
    /// Malformed request (ticket length, invalid or unchanged next key).
    BadRequest(&'static str),
    /// Nonce unknown, reused, expired or a join nonce.
    Nonce(NonceError),
    /// The ticket does not open (forged, other world, expired, revoked key).
    Ticket(TicketError),
    /// The session is gone or the ticket was already used.
    Session(ResumeRefusal),
    /// The proof-of-possession signature does not verify.
    Signature,
    /// T8 caps.
    RateLimited {
        /// When to retry.
        retry_after: Duration,
    },
    /// Internal failure: retry later.
    Unavailable,
}

impl ResumeDenial {
    /// The reason on the wire. Ticket, session and signature failures share `refused` (the client must `/join`
    /// again; the detail is in the security event, not in an oracle for attackers).
    pub fn wire_reason(&self) -> &'static str {
        match self {
            ResumeDenial::BadRequest(_) => "bad_request",
            ResumeDenial::Nonce(_) => "nonce",
            ResumeDenial::Ticket(_) | ResumeDenial::Session(_) | ResumeDenial::Signature => {
                "refused"
            }
            ResumeDenial::RateLimited { .. } => "rate_limited",
            ResumeDenial::Unavailable => "unavailable",
        }
    }

    /// The retry hint, if any.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            ResumeDenial::RateLimited { retry_after } => Some(*retry_after),
            _ => None,
        }
    }

    fn detail(&self) -> &'static str {
        match self {
            ResumeDenial::BadRequest(d) => d,
            ResumeDenial::Nonce(_) => "nonce",
            ResumeDenial::Ticket(TicketError::Expired) => "ticket_expired",
            ResumeDenial::Ticket(TicketError::UnknownKey) => "ticket_key",
            ResumeDenial::Ticket(_) => "ticket_forged",
            ResumeDenial::Session(ResumeRefusal::TicketSpent) => "ticket_replayed",
            ResumeDenial::Session(_) => "no_session",
            ResumeDenial::Signature => "signature",
            ResumeDenial::RateLimited { .. } => "rate_limited",
            ResumeDenial::Unavailable => "unavailable",
        }
    }
}

/// A completed resume.
#[derive(Debug)]
pub struct ResumeGrant {
    /// The resumed session (same SessionId).
    pub session: SessionId,
    /// Its player.
    pub player: PlayerId,
    /// A fresh connect token for the same session.
    pub token: IssuedToken,
    /// The next resume ticket (for `rk'`).
    pub resume_ticket: Zeroizing<[u8; TICKET_BYTES]>,
    /// The next ticket's id (signed at the next `/resume`).
    pub ticket_id: [u8; 16],
    /// The ticket's expiry (UTC).
    pub ticket_expires: UnixMillis,
}

/// Outcome of a resume.
#[derive(Debug)]
pub enum ResumeOutcome {
    /// Resumed with a fresh token.
    Resumed(Box<ResumeGrant>),
    /// Refused; the client goes through `/join`.
    Denied(ResumeDenial),
}

/// A successful SessionBind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindGrant {
    /// The session's player.
    pub player: PlayerId,
    /// The ACTIVE record to publish **before** answering the bind (so receivers know the binding first).
    pub record: SessionChange,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn valid_build(b: &str) -> bool {
    !b.is_empty() && b.len() <= MAX_BUILD && b.bytes().all(|c| c.is_ascii_graphic())
}

/// F-1 memory: accounts the owner hook accepted, and when.
#[derive(Debug)]
struct HookHistory {
    accepted: HashMap<AccountId, UnixMillis>,
    window: Duration,
    max: usize,
}

impl HookHistory {
    fn record(&mut self, account: AccountId, now: UnixMillis) {
        if self.accepted.len() >= self.max && !self.accepted.contains_key(&account) {
            let window = self.window;
            self.accepted
                .retain(|_, at| now.saturating_since(*at) < window);
            if self.accepted.len() >= self.max {
                // Full of recent accepts: this account simply does not get the fail-open exemption.
                return;
            }
        }
        self.accepted.insert(account, now);
    }

    fn recently_accepted(&self, account: &AccountId, now: UnixMillis) -> bool {
        self.accepted
            .get(account)
            .is_some_and(|at| now.saturating_since(*at) < self.window)
    }
}

#[derive(Debug, Default)]
struct Outbox {
    queue: VecDeque<SessionEffect>,
    dropped: u64,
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
    resume_keys: Mutex<ResumeTicketKeys>,
    sessions: Mutex<SessionTable>,
    session_ids: Mutex<SessionIdAllocator>,
    hook_history: Mutex<HookHistory>,
    gateways_seen: Mutex<HashMap<GatewayId, UnixMillis>>,
    outbox: Mutex<Outbox>,
    effects_ready: Notify,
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
    /// The OS RNG failed while generating the resume-ticket key.
    #[error(transparent)]
    Rng(#[from] crate::keys::RngError),
    /// `max_sessions_per_account` is 0.
    #[error("max_sessions_per_account must be at least 1")]
    SessionCap,
}

/// What [`JoinService::tick`] did.
#[derive(Debug, Default)]
pub struct TickReport {
    /// Connect-token key rotation: publish [`JoinService::gateway_key_set`] after any event (T3).
    pub token_rotation: Vec<RotationEvent>,
    /// Resume-ticket key rotation (auth-internal; logged).
    pub resume_rotation: Vec<RotationEvent>,
    /// Sessions closed by expiry (unused tokens, finished lingers).
    pub expired: usize,
    /// Gateways treated as lost by the liveness backstop.
    pub gateways_lost: Vec<GatewayId>,
}

/// What a [`JoinService`] carries across a restart of `auth` within one world boot ([`JoinService::export_state`],
/// [`JoinService::restore`]; W6code-7). It holds key material: store it as `auth` stores keys (`secrets/auth/`,
/// 0600) and drop it with the boot. Nonces, pending joins, the wait-list and the issuance rate windows are not
/// carried (a join in flight across the restart is retried by its client).
#[derive(Debug)]
pub struct JoinState {
    /// Every session in every phase.
    pub sessions: Vec<crate::session::SessionRecord>,
    /// The last SessionId issued.
    pub session_high_water: u64,
    /// The connect-token key ring.
    pub token_keys: crate::keys::RingState,
    /// The resume-ticket key ring.
    pub resume_keys: crate::keys::RingState,
}

/// A fingerprint of a [`JoinService`]'s persistable state ([`JoinService::state_revision`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinRevision {
    sessions: u64,
    token_keys: (KeyGeneration, Option<KeyGeneration>, Option<KeyGeneration>),
    resume_keys: (KeyGeneration, Option<KeyGeneration>, Option<KeyGeneration>),
}

/// Where a new service's keys come from.
enum KeySource<'a> {
    Fresh,
    BootKey(&'a [u8; crate::keys::KEY_BYTES]),
    Restored(&'a JoinState),
}

impl JoinService {
    /// Builds the service; token and resume-ticket keys are generated now (per boot, §5.7).
    pub fn new(cfg: JoinConfig, deps: JoinDeps) -> Result<Self, JoinSetupError> {
        Self::build(cfg, deps, None)
    }

    /// As [`JoinService::new`], but tokens are sealed with `connect_token_key`: a key kept in `secrets/auth/` for
    /// the current world boot, so a restarted `auth` seals with the key its running gateways accept.
    pub fn with_connect_token_key(
        cfg: JoinConfig,
        deps: JoinDeps,
        connect_token_key: &[u8; crate::keys::KEY_BYTES],
    ) -> Result<Self, JoinSetupError> {
        Self::build(cfg, deps, Some(connect_token_key))
    }

    /// What the service carries across a restart of `auth` within one world boot (W6code-7).
    pub fn export_state(&self) -> JoinState {
        JoinState {
            sessions: lock(&self.sessions).iter().cloned().collect(),
            session_high_water: lock(&self.session_ids).high_water(),
            token_keys: lock(&self.issuer).keys().export_state(),
            resume_keys: lock(&self.resume_keys).export_state(),
        }
    }

    /// Changes so far to what [`JoinService::export_state`] returns (sessions, key rotations): persist when it moved.
    pub fn state_revision(&self) -> JoinRevision {
        JoinRevision {
            sessions: lock(&self.sessions).revision(),
            token_keys: lock(&self.issuer).keys().generations(),
            resume_keys: lock(&self.resume_keys).generations(),
        }
    }

    /// As [`JoinService::new`], continuing `state` (an `auth` restart within the same world boot, W6code-7): the
    /// sessions come back in their phases with their records, capacity slots and per-account counts, SessionIds
    /// continue above both the floor and the state's mark, both key rings continue (tokens and resume tickets
    /// issued before the restart open), and the gateways of ACTIVE sessions count as seen now (the liveness
    /// backstop gives them its TTL). Entries that do not fit the table's bound are dropped (logged).
    pub fn restore(
        cfg: JoinConfig,
        mut deps: JoinDeps,
        state: &JoinState,
    ) -> Result<Self, JoinSetupError> {
        deps.session_floor = deps.session_floor.max(state.session_high_water);
        let svc = Self::build_with(cfg, deps, KeySource::Restored(state))?;
        let now = svc.clock.now();
        let mut restored = 0usize;
        {
            let mut table = lock(&svc.sessions);
            let mut cap = lock(&svc.capacity);
            let mut seen = lock(&svc.gateways_seen);
            for rec in &state.sessions {
                let (session, phase, gateway) = (rec.session, rec.phase, rec.gateway);
                if table.restore(rec.clone()).is_err() {
                    tracing::error!(
                        session = session.get(),
                        "auth: restored session dropped (table full or duplicate)"
                    );
                    continue;
                }
                cap.adopt(session);
                if let (SessionPhase::Active, Some(g)) = (phase, gateway) {
                    seen.insert(g, now);
                }
                restored = restored.saturating_add(1);
            }
        }
        tracing::info!(sessions = restored, "auth: join service state restored");
        Ok(svc)
    }

    fn build(
        cfg: JoinConfig,
        deps: JoinDeps,
        connect_token_key: Option<&[u8; crate::keys::KEY_BYTES]>,
    ) -> Result<Self, JoinSetupError> {
        Self::build_with(
            cfg,
            deps,
            match connect_token_key {
                Some(k) => KeySource::BootKey(k),
                None => KeySource::Fresh,
            },
        )
    }

    fn build_with(
        cfg: JoinConfig,
        deps: JoinDeps,
        keys: KeySource<'_>,
    ) -> Result<Self, JoinSetupError> {
        if deps.providers.profile() != cfg.profile {
            return Err(JoinSetupError::ProfileMismatch);
        }
        if cfg.max_sessions_per_account == 0 {
            return Err(JoinSetupError::SessionCap);
        }
        let now = deps.clock.now();
        let (issuer, resume_keys) = match keys {
            KeySource::Fresh => (
                ConnectTokenIssuer::new(cfg.world, cfg.tokens, now)?,
                ResumeTicketKeys::new(
                    cfg.world,
                    cfg.resume_rotation,
                    cfg.resume_ticket_lifetime,
                    now,
                )?,
            ),
            KeySource::BootKey(k) => (
                ConnectTokenIssuer::with_key(cfg.world, cfg.tokens, k, now)?,
                ResumeTicketKeys::new(
                    cfg.world,
                    cfg.resume_rotation,
                    cfg.resume_ticket_lifetime,
                    now,
                )?,
            ),
            KeySource::Restored(s) => (
                ConnectTokenIssuer::with_ring_state(cfg.world, cfg.tokens, &s.token_keys)?,
                ResumeTicketKeys::with_ring_state(
                    cfg.world,
                    cfg.resume_rotation,
                    cfg.resume_ticket_lifetime,
                    &s.resume_keys,
                ),
            ),
        };
        Ok(Self {
            nonces: Mutex::new(NonceBook::new()),
            issuance: Mutex::new(IssuanceGuard::new(cfg.issuance)),
            capacity: Mutex::new(CapacityGate::new(cfg.capacity)),
            issuer: Mutex::new(issuer),
            resume_keys: Mutex::new(resume_keys),
            sessions: Mutex::new(SessionTable::new(cfg.max_sessions)),
            session_ids: Mutex::new(SessionIdAllocator::new(deps.session_floor)),
            hook_history: Mutex::new(HookHistory {
                accepted: HashMap::new(),
                window: cfg.fail_open_window,
                max: MAX_FAIL_OPEN_HISTORY,
            }),
            gateways_seen: Mutex::new(HashMap::new()),
            outbox: Mutex::new(Outbox::default()),
            effects_ready: Notify::new(),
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

    /// The configuration.
    pub const fn config(&self) -> &JoinConfig {
        &self.cfg
    }

    /// Now, by the service's clock.
    pub fn now(&self) -> UnixMillis {
        self.clock.now()
    }

    /// Issues a single-use nonce for the next `/join` (J1).
    pub fn nonce(&self) -> Result<AuthNonce, NonceError> {
        lock(&self.nonces).issue(self.clock.now(), NoncePurpose::Join)
    }

    /// Issues a single-use nonce for the next `/resume` (T5).
    pub fn resume_nonce(&self) -> Result<AuthNonce, NonceError> {
        lock(&self.nonces).issue(self.clock.now(), NoncePurpose::Resume)
    }

    // ---------------------------------------------------------------------------------------------------------
    // Effects outbox
    // ---------------------------------------------------------------------------------------------------------

    fn emit(&self, effects: impl IntoIterator<Item = SessionEffect>) {
        let mut any = false;
        {
            let mut o = lock(&self.outbox);
            for e in effects {
                if o.queue.len() >= MAX_PENDING_EFFECTS {
                    o.queue.pop_front();
                    o.dropped = o.dropped.saturating_add(1);
                    tracing::error!(
                        dropped = o.dropped,
                        "auth: session effects outbox full; oldest effect dropped (resync receivers)"
                    );
                }
                o.queue.push_back(e);
                any = true;
            }
        }
        if any {
            self.effects_ready.notify_one();
        }
    }

    /// Takes every pending session effect (records to publish, gateways to tell). The integrator publishes them in
    /// order.
    pub fn drain_effects(&self) -> Vec<SessionEffect> {
        lock(&self.outbox).queue.drain(..).collect()
    }

    /// Resolves when effects may be pending (pair with [`JoinService::drain_effects`] in the integrator's loop).
    pub async fn effects_ready(&self) {
        self.effects_ready.notified().await;
    }

    /// Effects dropped because the outbox overflowed.
    pub fn effects_dropped(&self) -> u64 {
        lock(&self.outbox).dropped
    }

    /// Current records of every ACTIVE or LINGER session (for a receiver that connects or after an overflow).
    pub fn published_records(&self) -> Vec<SessionChange> {
        lock(&self.sessions).published()
    }

    /// The gateway whose inputs for `session` are accepted (bus `SessionView`, T12).
    pub fn bound_gateway(&self, session: SessionId) -> Option<GatewayId> {
        lock(&self.sessions).bound_gateway(session)
    }

    // ---------------------------------------------------------------------------------------------------------
    // /join
    // ---------------------------------------------------------------------------------------------------------

    fn deny(&self, d: Denial, player: Option<PlayerId>) -> JoinOutcome {
        tracing::info!(
            target: SECURITY_TARGET,
            r#type = "auth.join_denied",
            action = "deny",
            rule = d.rule(),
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
        // T5: the resume key must be a usable Ed25519 key, or the session could never resume.
        if ed25519_public_key(&req.resume_key).is_err() {
            return self.deny(Denial::BadRequest("resume key"), None);
        }
        // 1a. Per-IP cap first: the cheapest refusal (T8).
        if let Err(l) = lock(&self.issuance).check_ip(req.peer, self.clock.now()) {
            return self.limited(l, None);
        }
        // 1b. Single-use nonce, then identity (J1).
        if let Err(e) = lock(&self.nonces).consume(&req.nonce, self.clock.now(), NoncePurpose::Join)
        {
            return self.deny(Denial::Nonce(e), None);
        }
        let ctx = ProofContext {
            world: self.cfg.world,
            nonce: &req.nonce,
            resume_key: &req.resume_key,
            peer: req.peer,
            profile: self.cfg.profile,
            now: self.clock.now(),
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
        // 3. Capacity (J4). `since` is kept: an accept after a deferral re-enters with it (J3).
        let since = self.clock.now();
        let reservation = match self.reserve(player, &progress, since).await {
            Ok(r) => r,
            Err(d) => return self.deny(d, Some(player)),
        };
        let mut held = Some(reservation);
        // 4. Owner hook (J3), with the F-1 rule for `fail = open`.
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
            // J3 (ADR-0004 rev 4.2 §d.4.1): a deferral releases the capacity reservation at once (a deferred join
            // may wait 5 min and must not hold a slot); an accept then re-runs capacity with the original `since`.
            let mut rx = progress.subscribe();
            let run = run_connection_hook(hook.as_ref(), hreq, self.cfg.hook, progress.clone());
            tokio::pin!(run);
            let mut watching = true;
            let outcome = loop {
                tokio::select! {
                    o = &mut run => break o,
                    changed = rx.changed(), if watching && held.is_some() => {
                        if changed.is_err() {
                            watching = false;
                        } else if matches!(*rx.borrow(), JoinProgress::Deferred(_))
                            && let Some(r) = held.take()
                        {
                            lock(&self.capacity).release(r, self.clock.now());
                            tracing::info!(player = player.get(), "deferred join: capacity reservation released (J3)");
                        }
                    }
                }
            };
            let now = self.clock.now();
            let denial = match outcome {
                HookOutcome::Accepted => {
                    lock(&self.hook_history).record(linked.account, now);
                    None
                }
                HookOutcome::FailedOpen(_) => {
                    if lock(&self.hook_history).recently_accepted(&linked.account, now) {
                        None
                    } else {
                        tracing::warn!(
                            target: SECURITY_TARGET,
                            r#type = "auth.hook_fail_open",
                            action = "deny",
                            rule = "F-1",
                            player = player.get(),
                            "fail = open admits only accounts the hook accepted recently (F-1)"
                        );
                        Some(Denial::HookFailed(Message::text(RETRY_MESSAGE)))
                    }
                }
                HookOutcome::Denied(m) => Some(Denial::Owner(m)),
                HookOutcome::FailedClosed(_, m) => Some(Denial::HookFailed(m)),
                // No hook configured (J3): as without a hook; nothing recorded for F-1.
                HookOutcome::NotConfigured => None,
            };
            if let Some(d) = denial {
                if let Some(r) = held.take() {
                    lock(&self.capacity).release(r, self.clock.now());
                }
                return self.deny(d, Some(player));
            }
        }
        // An accepted deferral re-runs capacity with the original `since` (wait-list re-entry or `world_full`).
        let reservation = match held {
            Some(r) => r,
            None => match self.reserve(player, &progress, since).await {
                Ok(r) => r,
                Err(d) => return self.deny(d, Some(player)),
            },
        };
        // 5. Token and resume ticket.
        match self.issue(&req, &linked, reservation) {
            Ok(grant) => JoinOutcome::Admitted(Box::new(grant)),
            Err(d) => {
                lock(&self.capacity).release(reservation, self.clock.now());
                self.deny(d, Some(player))
            }
        }
    }

    fn limited(&self, l: Limited, player: Option<PlayerId>) -> JoinOutcome {
        tracing::info!(target: SECURITY_TARGET, r#type = "auth.issuance_cap", action = "deny", rule = "T8", cap = %l, player = player.map(|p| p.get()), "issuance cap");
        JoinOutcome::Denied(Self::limited_denial(l))
    }

    fn limited_denial(l: Limited) -> Denial {
        match l {
            Limited::Ip { retry_after }
            | Limited::Account { retry_after }
            | Limited::Tokens { retry_after } => Denial::RateLimited { retry_after },
            Limited::Saturated => Denial::Unavailable,
        }
    }

    /// Asks for capacity; in a full world with a wait-list hook, waits in the list ranked with `since` (the join's
    /// first capacity request, also when an accepted deferral re-enters, J3).
    async fn reserve(
        &self,
        player: PlayerId,
        progress: &Arc<watch::Sender<JoinProgress>>,
        since: UnixMillis,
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
        // A hook that answers "not configured" (no handler can exist, J4) is no hook: `world_full`.
        let Some(rank) =
            rank_with_hook(wl.as_ref(), player, since, self.cfg.hook.decision_timeout).await
        else {
            return Err(Denial::WorldFull { retry_after });
        };
        let second = lock(&self.capacity).request(player, Some(rank), self.clock.now());
        match second {
            Admission::Reserved { id, .. } => Ok(id),
            Admission::Full { retry_after } => Err(Denial::WorldFull { retry_after }),
            Admission::Waitlisted { ticket, admitted } => {
                // The position is published now and refreshed by `tick` as the list moves (J4).
                lock(&self.capacity).watch_position(ticket, progress.clone());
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

    fn token_for(&self, session: SessionId, player: PlayerId) -> Result<IssuedToken, ()> {
        let addrs = self.addresses.addresses(player);
        if addrs.is_empty() {
            return Err(());
        }
        let treq = TokenRequest {
            session,
            public_addresses: addrs.iter().map(|a| a.0).collect(),
            internal_addresses: addrs.iter().map(|a| a.1).collect(),
            proto_minor: self.cfg.proto_minor,
        };
        lock(&self.issuer)
            .issue(&treq, self.clock.now())
            .map_err(|_| ())
    }

    /// Closes the account's oldest sessions so a new one fits under the per-account cap.
    fn supersede_for(&self, account: &AccountId) {
        let ended: Vec<(SessionRecord, SessionChange)> = {
            let mut t = lock(&self.sessions);
            let mine = t.of_account(account);
            let excess = mine
                .len()
                .saturating_add(1)
                .saturating_sub(self.cfg.max_sessions_per_account);
            mine.into_iter()
                .take(excess)
                .filter_map(|s| t.end(s))
                .collect()
        };
        let now = self.clock.now();
        let mut effects = Vec::new();
        for (rec, change) in ended {
            lock(&self.capacity).session_ended(rec.session, now);
            tracing::info!(
                session = rec.session.get(),
                player = rec.player.get(),
                "auth: session superseded by a newer join of the same account"
            );
            if let (SessionPhase::Active, Some(g)) = (rec.phase, rec.gateway) {
                effects.push(SessionEffect::Evict(Eviction {
                    session: rec.session,
                    gateway: g,
                    reason: EvictionReason::Superseded,
                }));
            }
            if rec.gateway.is_some() {
                effects.push(SessionEffect::Record(change));
            }
        }
        self.emit(effects);
    }

    fn issue(
        &self,
        req: &JoinRequest,
        linked: &Linked,
        reservation: crate::capacity::ReservationId,
    ) -> Result<JoinGrant, Denial> {
        let now = self.clock.now();
        let session = lock(&self.session_ids)
            .next(now)
            .map_err(|_| Denial::Unavailable)?;
        let token = self
            .token_for(session, linked.player)
            .map_err(|()| Denial::Unavailable)?;
        let ticket_id = ResumeTicketKeys::fresh_ticket_id().map_err(|_| Denial::Unavailable)?;
        let (ticket, contents) = lock(&self.resume_keys)
            .seal(ticket_id, session, req.resume_key, now)
            .map_err(|_| Denial::Unavailable)?;
        self.supersede_for(&linked.account);
        lock(&self.sessions)
            .insert(SessionRecord {
                session,
                player: linked.player,
                account: linked.account,
                build: req.build.clone(),
                created: now,
                token_mac: token.mac,
                gateway: None,
                phase: SessionPhase::Issued {
                    bind_by: token.expires.saturating_add(self.cfg.bind_grace),
                },
                resume_key: req.resume_key,
                ticket_id,
                version: 0,
            })
            .map_err(|_| Denial::Unavailable)?;
        lock(&self.issuance).record_token(&linked.account, token.expires, now);
        if !lock(&self.capacity).commit(reservation, session, now) {
            lock(&self.sessions).end(session);
            return Err(Denial::WorldFull {
                retry_after: self.cfg.capacity.retry_after,
            });
        }
        tracing::info!(
            session = session.get(),
            player = linked.player.get(),
            first_join = linked.first_join,
            "auth: join admitted"
        );
        Ok(JoinGrant {
            session,
            player: linked.player,
            first_join: linked.first_join,
            token,
            resume_ticket: Zeroizing::new(ticket),
            ticket_id,
            ticket_expires: contents.expires,
        })
    }

    // ---------------------------------------------------------------------------------------------------------
    // /resume (T5)
    // ---------------------------------------------------------------------------------------------------------

    fn resume_denied(&self, d: ResumeDenial, session: Option<SessionId>) -> ResumeOutcome {
        tracing::warn!(
            target: SECURITY_TARGET,
            r#type = "auth.resume_fail",
            action = "deny",
            rule = "T5",
            reason = d.detail(),
            session = session.map(|s| s.get()),
            "resume refused"
        );
        ResumeOutcome::Denied(d)
    }

    /// Runs `/resume` (T5). On success the session waits for a SessionBind with the fresh token; its old gateway
    /// (if the session was ACTIVE there) is told to drop it.
    pub fn resume(&self, req: ResumeRequest) -> ResumeOutcome {
        // 0. Shape.
        if req.ticket.len() != TICKET_BYTES {
            return self.resume_denied(ResumeDenial::BadRequest("ticket length"), None);
        }
        if ed25519_public_key(&req.next_key).is_err() {
            return self.resume_denied(ResumeDenial::BadRequest("next key"), None);
        }
        let now = self.clock.now();
        // 1. Single-use resume nonce.
        if let Err(e) = lock(&self.nonces).consume(&req.nonce, now, NoncePurpose::Resume) {
            return self.resume_denied(ResumeDenial::Nonce(e), None);
        }
        // 2. The ticket.
        let t = match lock(&self.resume_keys).open(&req.ticket, now) {
            Ok(t) => t,
            Err(e) => return self.resume_denied(ResumeDenial::Ticket(e), None),
        };
        if req.next_key == t.resume_key {
            return self.resume_denied(
                ResumeDenial::BadRequest("next key must differ"),
                Some(t.session),
            );
        }
        // 3. The session: ACTIVE or LINGER, this is its current ticket for its current key.
        let (player, account) =
            match lock(&self.sessions).check_resume(t.session, &t.ticket_id, &t.resume_key) {
                Ok(r) => (r.player, r.account),
                Err(e) => return self.resume_denied(ResumeDenial::Session(e), Some(t.session)),
            };
        // 4. Proof of possession of the current resume key over (ticket_id ‖ WorldId ‖ nonce ‖ rk').
        let msg = resume_message(&t.ticket_id, self.cfg.world, &req.nonce, &req.next_key);
        if ed25519_verify_strict(&t.resume_key, &msg, &req.signature).is_err() {
            return self.resume_denied(ResumeDenial::Signature, Some(t.session));
        }
        // 5. T8: the per-account attempt rate (a resume replaces its session's token, so the token cap does not
        //    apply).
        if let Err(l) = lock(&self.issuance).check_account_rate(&account, now) {
            let d = match Self::limited_denial(l) {
                Denial::RateLimited { retry_after } => ResumeDenial::RateLimited { retry_after },
                _ => ResumeDenial::Unavailable,
            };
            return self.resume_denied(d, Some(t.session));
        }
        // 6. Fresh token, next ticket, rebind the key.
        let Ok(token) = self.token_for(t.session, player) else {
            return self.resume_denied(ResumeDenial::Unavailable, Some(t.session));
        };
        let Ok(next_id) = ResumeTicketKeys::fresh_ticket_id() else {
            return self.resume_denied(ResumeDenial::Unavailable, Some(t.session));
        };
        let Ok((ticket, contents)) =
            lock(&self.resume_keys).seal(next_id, t.session, req.next_key, now)
        else {
            return self.resume_denied(ResumeDenial::Unavailable, Some(t.session));
        };
        let effects = match lock(&self.sessions).complete_resume(
            t.session,
            &t.ticket_id,
            token.mac,
            req.next_key,
            next_id,
            token.expires.saturating_add(self.cfg.bind_grace),
        ) {
            Ok(fx) => fx,
            // A concurrent resume with the same ticket won the race.
            Err(e) => return self.resume_denied(ResumeDenial::Session(e), Some(t.session)),
        };
        self.emit(effects);
        tracing::info!(
            session = t.session.get(),
            player = player.get(),
            "auth: session resumed"
        );
        ResumeOutcome::Resumed(Box::new(ResumeGrant {
            session: t.session,
            player,
            token,
            resume_ticket: Zeroizing::new(ticket),
            ticket_id: next_id,
            ticket_expires: contents.expires,
        }))
    }

    /// Runbook "`front` is suspect" (TMR-6): voids every outstanding resume ticket at once (clients `/join` again).
    pub fn revoke_resume_tickets(&self) -> Result<KeyGeneration, crate::keys::RngError> {
        let g = lock(&self.resume_keys).revoke_all(self.clock.now())?;
        // Operator action through the management API, which writes the audited `mgmt` event; this is the
        // operational trace (the catalogue has no `auth` type for it, threat model §9).
        tracing::warn!(
            generation = g.0,
            "auth: resume-ticket key revoked (runbook, TMR-6); outstanding tickets void"
        );
        Ok(g)
    }

    // ---------------------------------------------------------------------------------------------------------
    // Gateways and session lifecycle
    // ---------------------------------------------------------------------------------------------------------

    /// `SessionBind{session_id, token_hmac}` plus the client's Hello `build` from a gateway (T4, T12): the token's
    /// private MAC and the Hello build must match the `/join` (or `/resume`) record, and the session binds to
    /// exactly one gateway. Publish the returned record **before** answering the bind.
    pub fn session_bind(
        &self,
        session: SessionId,
        gateway: GatewayId,
        token_mac: &[u8; MAC_BYTES],
        hello_build: &str,
    ) -> Result<BindGrant, BindError> {
        let now = self.clock.now();
        let r = lock(&self.sessions).bind(session, gateway, token_mac, hello_build, now);
        match &r {
            Ok(_) => {
                lock(&self.gateways_seen).insert(gateway, now);
            }
            Err(e) if e.is_security_event() => {
                tracing::warn!(target: SECURITY_TARGET, r#type = "auth.sessionbind_refused", action = "reject", rule = "T4", session = session.get(), gateway = gateway.0, reason = %e, "session bind refused");
            }
            Err(_) => {}
        }
        r.map(|record| BindGrant {
            player: record.player,
            record,
        })
    }

    /// The bound gateway reports the session closed (bus `SessionClosed`): the session lingers. Ignored unless the
    /// session is ACTIVE on `gateway`. The LINGER record goes to the outbox.
    pub fn session_closed(&self, session: SessionId, gateway: GatewayId) -> bool {
        let now = self.clock.now();
        let c = lock(&self.sessions).close(session, gateway, now, self.cfg.linger);
        let changed = c.is_some();
        self.emit(c.map(SessionEffect::Record));
        changed
    }

    /// The gateway is gone (bus link lost, node deny-listed, child exit): its sessions linger so their clients can
    /// `/resume` elsewhere (T4code-21: a session bound to a dead gateway is never stuck).
    pub fn gateway_lost(&self, gateway: GatewayId) -> usize {
        let now = self.clock.now();
        let changes = lock(&self.sessions).gateway_lost(gateway, now, self.cfg.linger);
        lock(&self.gateways_seen).remove(&gateway);
        let n = changes.len();
        if n > 0 {
            tracing::warn!(
                gateway = gateway.0,
                sessions = n,
                "auth: gateway lost; its sessions linger"
            );
        }
        self.emit(changes.into_iter().map(SessionEffect::Record));
        n
    }

    /// The gateway is alive (any message or heartbeat on its bus link): feeds the liveness backstop.
    pub fn gateway_seen(&self, gateway: GatewayId) {
        lock(&self.gateways_seen).insert(gateway, self.clock.now());
    }

    /// A gateway's report of its live sessions: ACTIVE sessions on it that it no longer has linger (a lost
    /// at-most-once `SessionClosed` cannot leave a session ACTIVE forever).
    pub fn gateway_sessions(&self, gateway: GatewayId, live: &HashSet<SessionId>) -> usize {
        let now = self.clock.now();
        self.gateway_seen(gateway);
        let changes = lock(&self.sessions).reconcile(gateway, live, now, self.cfg.linger);
        let n = changes.len();
        self.emit(changes.into_iter().map(SessionEffect::Record));
        n
    }

    fn close_now(&self, session: SessionId) -> Option<SessionRecord> {
        let (rec, change) = lock(&self.sessions).end(session)?;
        lock(&self.capacity).session_ended(session, self.clock.now());
        if rec.gateway.is_some() {
            self.emit([SessionEffect::Record(change)]);
        }
        Some(rec)
    }

    /// Ends a session at once (no linger), e.g. an uncollected join: frees its capacity slot and publishes CLOSED.
    pub fn session_ended(&self, session: SessionId) {
        let _ = self.close_now(session);
    }

    /// Kicks a session (J5: the only framework sanction; management API): CLOSED record plus an eviction of its
    /// gateway. False if there was no such session.
    pub fn kick(&self, session: SessionId) -> bool {
        let Some(rec) = self.close_now(session) else {
            return false;
        };
        if let (SessionPhase::Active, Some(g)) = (rec.phase, rec.gateway) {
            self.emit([SessionEffect::Evict(Eviction {
                session,
                gateway: g,
                reason: EvictionReason::Kick,
            })]);
        }
        // The management API writes the audited `mgmt.kick`; this is the operational trace.
        tracing::warn!(
            session = session.get(),
            player = rec.player.get(),
            "auth: session kicked"
        );
        true
    }

    /// Live session count and capacity usage `(sessions, reservations, waitlist)` for `mgmt status`.
    pub fn load(&self) -> (u32, usize, usize) {
        let c = lock(&self.capacity);
        (c.sessions(), c.reservations(), c.waitlist_len())
    }

    /// Session-table rows (every phase).
    pub fn session_count(&self) -> usize {
        lock(&self.sessions).len()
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

    /// Housekeeping, about once per second: key rotation (tokens and resume tickets), capacity and nonce expiry,
    /// wait-list position updates (J4), session expiry (unused tokens, finished lingers) and the gateway liveness
    /// backstop.
    pub fn tick(&self) -> TickReport {
        let now = self.clock.now();
        let mut report = TickReport {
            token_rotation: self.rotate_keys(),
            ..TickReport::default()
        };
        match lock(&self.resume_keys).rotate_if_due(now) {
            Ok(ev) => report.resume_rotation = ev,
            Err(e) => tracing::error!(error = %e, "resume-ticket key rotation failed"),
        }
        lock(&self.nonces).prune(now);
        lock(&self.capacity).refresh_positions();
        if let Some(ttl) = self.cfg.gateway_ttl {
            let stale: Vec<GatewayId> = lock(&self.gateways_seen)
                .iter()
                .filter(|(_, at)| now.saturating_since(**at) >= ttl)
                .map(|(g, _)| *g)
                .collect();
            for g in stale {
                tracing::warn!(
                    gateway = g.0,
                    "auth: gateway not seen within its liveness TTL"
                );
                self.gateway_lost(g);
                report.gateways_lost.push(g);
            }
        }
        let expired = lock(&self.sessions).expire(now);
        report.expired = expired.len();
        let mut effects = Vec::new();
        for (rec, change) in expired {
            lock(&self.capacity).session_ended(rec.session, now);
            if rec.gateway.is_some() {
                effects.push(SessionEffect::Record(change));
            }
        }
        self.emit(effects);
        report
    }

    /// The connect-token accept set for this gateway group (send over the authenticated bus link only).
    pub fn gateway_key_set(&self) -> Vec<(KeyGeneration, Zeroizing<[u8; KEY_BYTES]>)> {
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
