// SPDX-License-Identifier: MIT OR Apache-2.0
//! The reference receipt verifier (contracts revision 4.4 P6 "Verification, before invoking", "Key-set freshness",
//! "Evidence, without spending"; ADR-0006 revision 4.3 "Verifier").
//!
//! **Spend** ([`Verifier::verify`]; a `receipt=` function, an owner backend), in order: decode (envelope v2, else
//! `P6.malformed`); world; a key set installed (`P6.keyset`) and fresh (`P6.keyset_stale`); a valid key of the
//! signing gateway (`P6.signer`) and a strict signature (`P6.signature`); the declaring resource = the resource of
//! the event type's package (`P6.resource`, the package rule); the bound gateway where the host knows it
//! (`P6.bound_gateway`); audience = self (`P6.audience`); event type = the callee's `receipt=` event, which is
//! **required** ([`Spend::event_type`], `P6.event`); the player if asserted (`P6.player`); `exp` and lifetime; the
//! payload digest recomputed from the carried record; issued-before-start; single use per (gateway, session,
//! `attest_seq`). The bound-argument check (`receipt-bind`) follows in the caller with the verified record
//! (`vn_runtime_core::receipt::check_binds`).
//!
//! **Evidence** ([`Verifier::evidence`]; a callee that does not spend the receipt): the same checks up to the
//! signature and resource, the bound gateway, the asserted player, `exp`, lifetime and digest; never audience, event,
//! issued-before-start or single use, and nothing is recorded. A host sets the callee's `ctx.player`/`ctx.session`
//! only from a receipt that passed the spend or this check.
//!
//! One [`Verifier`] serves one audience (a service, a plugin service or an owner backend), so "single use per
//! audience" is the per-verifier replay cache. Checks run in a fixed order and nothing is recorded unless every check
//! passed, so a refused receipt can still be spent once by its rightful caller.

use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use ed25519_dalek::{Signature, VerifyingKey};
use vn_types::{NodeId, PlayerId, ResourceId, SessionId, WorldId};

use crate::envelope::{ReceiptEnvelope, payload_digest};
use crate::keyset::{KeySet, KeySetError};
use crate::{DEFAULT_SKEW_MS, KEYSET_MAX_AGE_LIMIT_MS, KEYSET_MAX_AGE_MS, MAX_LIFETIME_MS};

/// Verifier configuration.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// This world.
    pub world: WorldId,
    /// This verifier's audience: `plugin:<p>/<svc>`, `service:<resource>/<service>` `[INVENTED]` for resource
    /// services, or `https://<host>` for an owner backend. Evidence checks ignore it.
    pub audience: String,
    /// The pinned attestation root (Ed25519 public key).
    pub root: [u8; 32],
    /// Tolerated clock difference.
    pub skew_ms: u64,
    /// Longest accepted lifetime (≤30 s).
    pub max_lifetime_ms: u64,
    /// Replay-cache entries; a full cache refuses (fails closed).
    pub replay_capacity: usize,
    /// True if the replay cache survives restarts (then receipts issued before this verifier started are accepted).
    pub persistent_replay: bool,
    /// The oldest key set (by its `version` = signing instant) this verifier installs or verifies under (contracts
    /// P6: 10 min `[INVENTED]`, at most 1 h; larger values are clamped).
    pub keyset_max_age_ms: u64,
}

impl VerifierConfig {
    /// Defaults: 2 s skew, 30 s lifetime, 1,000,000 replay entries `[INVENTED]`, in-memory replay cache, key sets at
    /// most 10 min old.
    pub fn new(world: WorldId, audience: &str, root: [u8; 32]) -> Self {
        Self {
            world,
            audience: audience.to_owned(),
            root,
            skew_ms: DEFAULT_SKEW_MS,
            max_lifetime_ms: MAX_LIFETIME_MS,
            replay_capacity: 1_000_000,
            persistent_replay: false,
            keyset_max_age_ms: KEYSET_MAX_AGE_MS,
        }
    }

    fn max_age(&self) -> u64 {
        self.keyset_max_age_ms.min(KEYSET_MAX_AGE_LIMIT_MS)
    }
}

/// One clock reading pair, taken by the caller right before [`Verifier::verify`]. Never store one for later.
#[derive(Debug, Clone, Copy)]
pub struct WallAndMono {
    /// UTC wall clock, Unix milliseconds.
    pub wall_ms: u64,
    /// Monotonic clock.
    pub mono: Instant,
}

impl WallAndMono {
    /// Reads both clocks now.
    pub fn now() -> Self {
        Self {
            wall_ms: wall_now_ms(),
            mono: Instant::now(),
        }
    }
}

/// The UTC wall clock in Unix milliseconds (0 before 1970).
pub fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// What a spending callee expects of the receipt (beyond the verifier's own world and audience).
#[derive(Debug, Clone)]
pub struct Spend<'a> {
    /// The `receipt=<event>` of the callee function (an owner backend names the one it accepts): the attested event
    /// type must equal it. Required (ADR-0006 revision 4.3).
    pub event_type: &'a str,
    /// The gateway the session is bound to (T12), when the verifier can see the session table (the service runtime
    /// and the plugin host can; owner backends cannot and rely on RES-4's bound).
    pub bound_gateway: Option<NodeId>,
    /// The player the call acts for, when the caller asserts one: it must be the receipt's player.
    pub player: Option<PlayerId>,
    /// The CallId spending the receipt. A receipt may be presented again only under the CallId that first spent it
    /// (an at-least-once retry); `None` means "spend once, no retries".
    pub spend_as: Option<[u8; 16]>,
}

impl<'a> Spend<'a> {
    /// A spend of `event_type` with nothing else asserted.
    pub fn of(event_type: &'a str) -> Self {
        Self {
            event_type,
            bound_gateway: None,
            player: None,
            spend_as: None,
        }
    }
}

/// A verified receipt: the player and the event the callee may act on (`ctx.attested`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Signing gateway.
    pub gateway: NodeId,
    /// Session.
    pub session: SessionId,
    /// The verified player.
    pub player: PlayerId,
    /// The declaring resource (= the resource of the event type's package).
    pub resource: ResourceId,
    /// The attested event type.
    pub event_type: String,
    /// The attested record (canonical payload bytes).
    pub record: Vec<u8>,
    /// Gateway counter.
    pub attest_seq: u64,
    /// UTC expiry.
    pub exp_ms: u64,
    /// True if this was a retry under the CallId that first spent the receipt.
    pub retry: bool,
}

/// Why a receipt was refused. Every variant except [`ReceiptError::Replayed`] and [`ReceiptError::ReplayCacheFull`]
/// maps to the security event `val.attest_invalid` with the variant's [`ReceiptError::rule`] when a spend fails; a
/// replay maps to `val.attest_replay`. A failed **evidence** check raises an event only for
/// [`ReceiptError::is_forgery`] (rule `P6.evidence`); the others only count.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    /// No receipt where the callee requires one.
    #[error("missing receipt")]
    Missing,
    /// Malformed envelope (also: an envelope of another version).
    #[error("malformed receipt")]
    Malformed,
    /// No key set installed yet.
    #[error("no receipt key set")]
    NoKeySet,
    /// The installed key set is older than the verifier's maximum age.
    #[error("the receipt key set is stale")]
    KeySetStale,
    /// Another world.
    #[error("receipt of another world")]
    WrongWorld,
    /// No key of the signing gateway is valid now.
    #[error("no valid key of the signing gateway")]
    UnknownGateway,
    /// Signature does not verify.
    #[error("bad receipt signature")]
    BadSignature,
    /// The declaring resource is not the resource of the event type's package (receipt v2).
    #[error("receipt names a resource other than its event's package")]
    WrongResource,
    /// The session is bound to another gateway (T12).
    #[error("receipt signed by a gateway the session is not bound to")]
    ForeignGateway,
    /// Audience is not this verifier.
    #[error("receipt for another audience")]
    WrongAudience,
    /// Another event type than the callee's `receipt=`.
    #[error("receipt of another event")]
    WrongEvent,
    /// Another player than the one the call acts for.
    #[error("receipt of another player")]
    ForeignPlayer,
    /// Past `exp` (plus skew).
    #[error("receipt expired")]
    Expired,
    /// `exp` further ahead than the longest lifetime.
    #[error("receipt lifetime above the maximum")]
    LifetimeTooLong,
    /// The record does not match the signed digest.
    #[error("attested record does not match its digest")]
    DigestMismatch,
    /// May have been issued before this verifier started (in-memory replay cache).
    #[error("receipt issued before the verifier started")]
    IssuedBeforeStart,
    /// Already spent (single use per signing gateway, session and `attest_seq`).
    #[error("receipt already spent")]
    Replayed,
    /// The replay cache is full (fails closed).
    #[error("replay cache full")]
    ReplayCacheFull,
}

impl ReceiptError {
    /// The `rule` of the security event (`P6.<check>`).
    pub fn rule(&self) -> &'static str {
        match self {
            ReceiptError::Missing => "P6.missing",
            ReceiptError::Malformed => "P6.malformed",
            ReceiptError::NoKeySet => "P6.keyset",
            ReceiptError::KeySetStale => "P6.keyset_stale",
            ReceiptError::WrongWorld => "P6.world",
            ReceiptError::UnknownGateway => "P6.signer",
            ReceiptError::BadSignature => "P6.signature",
            ReceiptError::WrongResource => "P6.resource",
            ReceiptError::ForeignGateway => "P6.bound_gateway",
            ReceiptError::WrongAudience => "P6.audience",
            ReceiptError::WrongEvent => "P6.event",
            ReceiptError::ForeignPlayer => "P6.player",
            ReceiptError::Expired => "P6.exp",
            ReceiptError::LifetimeTooLong => "P6.lifetime",
            ReceiptError::DigestMismatch => "P6.digest",
            ReceiptError::IssuedBeforeStart => "P6.start",
            ReceiptError::Replayed => "P6.single_use",
            ReceiptError::ReplayCacheFull => "P6.replay_cache",
        }
    }

    /// The security event type (threat model §9 `val` family).
    pub fn event_type(&self) -> &'static str {
        match self {
            ReceiptError::Replayed => "val.attest_replay",
            _ => "val.attest_invalid",
        }
    }

    /// True if no honest call chain produces this failure (a hand-built, altered or foreign-world receipt): a failed
    /// evidence check of this kind raises `val.attest_invalid` rule `P6.evidence` (contracts P6 "Evidence"); every
    /// other evidence failure (expired, moved session, unknown gateway during key propagation, stale or missing key
    /// set) only counts.
    pub fn is_forgery(&self) -> bool {
        matches!(
            self,
            ReceiptError::Malformed
                | ReceiptError::WrongWorld
                | ReceiptError::BadSignature
                | ReceiptError::WrongResource
                | ReceiptError::ForeignPlayer
                | ReceiptError::LifetimeTooLong
                | ReceiptError::DigestMismatch
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct Spent {
    token: Option<[u8; 16]>,
}

/// `(gateway, session, attest_seq)`.
type SpendKey = (u32, u64, u64);

/// The single-use cache: (signing gateway, session, attest_seq) → the spending CallId, ordered by `exp` for eviction.
///
/// **Why the gateway is part of the key.** `attest_seq` is a counter of the signing gateway. A session that resumes
/// on another gateway (a gateway loss, T7) is signed for by a fresh counter, so `(session, attest_seq)` alone repeats
/// and the honest receipt was refused as a replay (`val.attest_replay` against an honest player) for up to 30 s. The
/// same signed receipt always names the same gateway, so the key still refuses every real replay.
///
/// **Eviction watermark.** An entry is evicted only when the reading that evicts it refuses its receipt as
/// expired, and the largest evicted `exp` becomes a watermark: every later receipt whose `exp` is at or below it is
/// refused as expired whatever the wall clock reads then. Without the watermark a backward wall-clock step after an
/// eviction makes an evicted (spent) receipt look fresh again, which is a replay. The watermark is bounded by the
/// receipts actually spent (each `exp` was at most 30 s ahead of the clock that accepted it), so a wrong forward
/// step costs at most the receipts issued in the 30 s before it, never later ones.
#[derive(Debug, Default)]
struct ReplayCache {
    spent: HashMap<SpendKey, Spent>,
    by_exp: BTreeSet<(u64, SpendKey)>,
    watermark: u64,
}

impl ReplayCache {
    /// Drops entries whose receipts the current reading refuses as expired anyway, raising the watermark.
    fn evict(&mut self, now_wall_ms: u64, skew_ms: u64) {
        while let Some(&(exp, key)) = self.by_exp.first() {
            if now_wall_ms <= exp.saturating_add(skew_ms) {
                break;
            }
            self.by_exp.pop_first();
            self.spent.remove(&key);
            self.watermark = self.watermark.max(exp);
        }
    }
}

/// The verifier.
#[derive(Debug)]
pub struct Verifier {
    cfg: VerifierConfig,
    keys: Option<KeySet>,
    started: Instant,
    replay: ReplayCache,
}

impl Verifier {
    /// A verifier whose replay cache started at `started` (monotonic). A host that creates verifiers lazily (one
    /// per audience at first use) passes **its own** start instant, not the first use: a receipt is always issued
    /// before the call that carries it, so a start taken at first use refuses every first receipt (W6code-13).
    pub fn new(cfg: VerifierConfig, started: Instant) -> Self {
        Self {
            cfg,
            keys: None,
            started,
            replay: ReplayCache::default(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &VerifierConfig {
        &self.cfg
    }

    /// Installs a signed key set fetched from `auth` (verified against the pinned per-world root; no rollback, not
    /// older than the maximum age at `now_wall_ms`). Returns the installed version (owner backends persist it).
    pub fn install_keyset(&mut self, signed: &[u8], now_wall_ms: u64) -> Result<u64, KeySetError> {
        let set = KeySet::verify(signed, &self.cfg.root)?;
        self.install(set, now_wall_ms)
    }

    /// Installs a key set that arrived as the bus message `ReceiptKeySet` from `auth` (same checks).
    pub fn install_keyset_message(
        &mut self,
        msg: &vn_bus::msg::ReceiptKeySet,
        now_wall_ms: u64,
    ) -> Result<u64, KeySetError> {
        let set = KeySet::verify_message(msg, &self.cfg.root)?;
        self.install(set, now_wall_ms)
    }

    fn install(&mut self, set: KeySet, now_wall_ms: u64) -> Result<u64, KeySetError> {
        if let Some(held) = &self.keys
            && set.version <= held.version
        {
            return Err(KeySetError::Rollback {
                got: set.version,
                held: held.version,
            });
        }
        set.check_fresh(now_wall_ms, self.cfg.max_age(), self.cfg.skew_ms)?;
        let v = set.version;
        self.keys = Some(set);
        Ok(v)
    }

    /// The installed key-set version.
    pub fn keyset_version(&self) -> Option<u64> {
        self.keys.as_ref().map(|k| k.version)
    }

    /// Spent receipts remembered.
    pub fn spent(&self) -> usize {
        self.replay.spent.len()
    }

    /// The checks shared by spend and evidence, in the ADR-0006 revision 4.3 order: decode, world, key set (installed
    /// and fresh), signer key, signature, declaring resource, bound gateway.
    fn head(
        &self,
        envelope: &[u8],
        bound_gateway: Option<NodeId>,
        now: WallAndMono,
    ) -> Result<(ReceiptEnvelope, ResourceId), ReceiptError> {
        let cfg = &self.cfg;
        let env = ReceiptEnvelope::decode(envelope).map_err(|_| ReceiptError::Malformed)?;
        let r = &env.receipt;
        if r.world != cfg.world {
            return Err(ReceiptError::WrongWorld);
        }
        let keys = self.keys.as_ref().ok_or(ReceiptError::NoKeySet)?;
        if keys
            .check_fresh(now.wall_ms, cfg.max_age(), cfg.skew_ms)
            .is_err()
        {
            return Err(ReceiptError::KeySetStale);
        }
        let input = r.signing_input().map_err(|_| ReceiptError::Malformed)?;
        let sig = Signature::from_bytes(&r.sig.0);
        let mut any_key = false;
        let mut verified = false;
        for k in keys.keys_for(r.gateway, now.wall_ms, cfg.skew_ms, cfg.max_lifetime_ms) {
            any_key = true;
            if VerifyingKey::from_bytes(&k.key)
                .is_ok_and(|vk| vk.verify_strict(&input, &sig).is_ok())
            {
                verified = true;
                break;
            }
        }
        if !any_key {
            return Err(ReceiptError::UnknownGateway);
        }
        if !verified {
            return Err(ReceiptError::BadSignature);
        }
        // Receipt v2: the declaring resource is the event's package resource (the package rule).
        let package = vn_runtime_core::schema::package_resource(r.event_type.as_str());
        if package.as_ref() != Some(&r.resource) {
            return Err(ReceiptError::WrongResource);
        }
        if bound_gateway.is_some_and(|g| g != r.gateway) {
            return Err(ReceiptError::ForeignGateway);
        }
        let resource = r.resource.clone();
        Ok((env, resource))
    }

    /// Player, `exp`, lifetime and digest.
    fn tail(
        &self,
        env: &ReceiptEnvelope,
        player: Option<PlayerId>,
        now: WallAndMono,
    ) -> Result<(), ReceiptError> {
        let cfg = &self.cfg;
        let r = &env.receipt;
        if player.is_some_and(|p| p != r.player) {
            return Err(ReceiptError::ForeignPlayer);
        }
        let exp = r.exp.get();
        if now.wall_ms > exp.saturating_add(cfg.skew_ms) {
            return Err(ReceiptError::Expired);
        }
        if exp
            > now
                .wall_ms
                .saturating_add(cfg.max_lifetime_ms)
                .saturating_add(cfg.skew_ms)
        {
            return Err(ReceiptError::LifetimeTooLong);
        }
        if payload_digest(&env.record) != r.payload_digest {
            return Err(ReceiptError::DigestMismatch);
        }
        Ok(())
    }

    fn verified(env: ReceiptEnvelope, resource: ResourceId, retry: bool) -> Verified {
        let r = env.receipt;
        Verified {
            gateway: r.gateway,
            session: r.session,
            player: r.player,
            resource,
            event_type: r.event_type.as_str().to_owned(),
            record: env.record,
            attest_seq: r.attest_seq,
            exp_ms: r.exp.get(),
            retry,
        }
    }

    /// Evidence (contracts revision 4.4 P6 "Evidence, without spending"): verifies `envelope` as proof of its player
    /// for a callee that does not spend it — decode, world, fresh key set, signer key, strict signature, declaring
    /// resource, bound gateway, the asserted player, `exp`, lifetime and digest — and records nothing. Audience, event
    /// type, issued-before-start and single use are not checked: a foreign audience is no failure.
    pub fn evidence(
        &self,
        envelope: &[u8],
        bound_gateway: Option<NodeId>,
        asserted_player: Option<PlayerId>,
        now: WallAndMono,
    ) -> Result<Verified, ReceiptError> {
        let (env, resource) = self.head(envelope, bound_gateway, now)?;
        self.tail(&env, asserted_player, now)?;
        Ok(Self::verified(env, resource, false))
    }

    /// Verifies `envelope` and, if every check passes, spends it. `now` is one fresh reading of both clocks.
    pub fn verify(
        &mut self,
        envelope: &[u8],
        spend: &Spend<'_>,
        now: WallAndMono,
    ) -> Result<Verified, ReceiptError> {
        let (env, resource) = self.head(envelope, spend.bound_gateway, now)?;
        let r = &env.receipt;
        if r.audience.as_str() != self.cfg.audience {
            return Err(ReceiptError::WrongAudience);
        }
        if spend.event_type != r.event_type.as_str() {
            return Err(ReceiptError::WrongEvent);
        }
        self.tail(&env, spend.player, now)?;
        let (max_lifetime, skew) = (self.cfg.max_lifetime_ms, self.cfg.skew_ms);
        let exp = r.exp.get();
        if !self.cfg.persistent_replay {
            // A receipt issued before we started may have been spent by our previous incarnation. Issued before
            // start ⇒ exp − max_lifetime < start; refuse those (with skew), re-deriving start from this reading.
            let elapsed =
                u64::try_from(now.mono.saturating_duration_since(self.started).as_millis())
                    .unwrap_or(u64::MAX);
            let window = max_lifetime.saturating_add(skew.saturating_mul(2));
            if elapsed < window {
                let start_wall = now.wall_ms.saturating_sub(elapsed);
                if exp.saturating_sub(max_lifetime) < start_wall.saturating_add(skew) {
                    return Err(ReceiptError::IssuedBeforeStart);
                }
            }
        }
        // Single use: checked last, recorded only after everything else passed.
        let key: SpendKey = (r.gateway.get(), r.session.get(), r.attest_seq);
        let capacity = self.cfg.replay_capacity;
        self.replay.evict(now.wall_ms, skew);
        if exp <= self.replay.watermark {
            // Behind the eviction watermark: possibly spent and evicted; this reading must not revive it.
            return Err(ReceiptError::Expired);
        }
        let mut retry = false;
        match self.replay.spent.get(&key) {
            Some(s) => match (s.token, spend.spend_as) {
                (Some(a), Some(b)) if a == b => retry = true,
                _ => return Err(ReceiptError::Replayed),
            },
            None => {
                if self.replay.spent.len() >= capacity {
                    return Err(ReceiptError::ReplayCacheFull);
                }
                self.replay.spent.insert(
                    key,
                    Spent {
                        token: spend.spend_as,
                    },
                );
                self.replay.by_exp.insert((exp, key));
            }
        }
        Ok(Self::verified(env, resource, retry))
    }
}
