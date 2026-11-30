// SPDX-License-Identifier: MIT OR Apache-2.0
//! The reference receipt verifier (contracts P6 "Verification, before invoking"): the key set `auth` signs under the
//! pinned attestation root; signer = the session's bound gateway; audience = self; `exp`; single use per (session,
//! `attest_seq`), refusing receipts older than the verifier's start unless its replay cache persists; the payload
//! digest recomputed from the carried record. The bound-argument check (`receipt-bind`) follows in the caller with
//! the verified record (`vn_runtime_core::receipt::check_binds`).
//!
//! One [`Verifier`] serves one audience (a service, a plugin service or an owner backend), so "single use per
//! audience" is the per-verifier replay cache. Checks run in a fixed order and nothing is recorded unless every check
//! passed, so a refused receipt can still be spent once by its rightful caller.

use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use ed25519_dalek::{Signature, VerifyingKey};
use vn_types::{NodeId, PlayerId, SessionId, WorldId};

use crate::envelope::{ReceiptEnvelope, payload_digest};
use crate::keyset::{KeySet, KeySetError};
use crate::{DEFAULT_SKEW_MS, MAX_LIFETIME_MS};

/// Verifier configuration.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// This world.
    pub world: WorldId,
    /// This verifier's audience: `plugin:<p>/<svc>`, `service:<resource>/<service>` `[INVENTED]` for resource
    /// services, or `https://<host>` for an owner backend.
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
}

impl VerifierConfig {
    /// Defaults: 2 s skew, 30 s lifetime, 1,000,000 replay entries `[INVENTED]`, in-memory replay cache.
    pub fn new(world: WorldId, audience: &str, root: [u8; 32]) -> Self {
        Self {
            world,
            audience: audience.to_owned(),
            root,
            skew_ms: DEFAULT_SKEW_MS,
            max_lifetime_ms: MAX_LIFETIME_MS,
            replay_capacity: 1_000_000,
            persistent_replay: false,
        }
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
        let wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            wall_ms,
            mono: Instant::now(),
        }
    }
}

/// What the caller expects of the receipt (beyond the verifier's own world and audience).
#[derive(Debug, Clone, Default)]
pub struct Expect<'a> {
    /// The `receipt=<event>` of the callee function: the attested event type must equal it.
    pub event_type: Option<&'a str>,
    /// The gateway the session is bound to (T12), when the verifier can see the session table (the service runtime
    /// and the plugin host can; owner backends cannot and rely on RES-4's bound).
    pub bound_gateway: Option<NodeId>,
    /// The player the call acts for, when the caller asserts one: it must be the receipt's player.
    pub player: Option<PlayerId>,
    /// The CallId spending the receipt. A receipt may be presented again only under the CallId that first spent it
    /// (an at-least-once retry); `None` means "spend once, no retries".
    pub spend_as: Option<[u8; 16]>,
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
/// maps to the security event `val.attest_invalid` with the variant's [`ReceiptError::rule`]; a replay maps to
/// `val.attest_replay`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    /// No receipt where the callee requires one.
    #[error("missing receipt")]
    Missing,
    /// Malformed envelope.
    #[error("malformed receipt")]
    Malformed,
    /// No key set installed yet.
    #[error("no receipt key set")]
    NoKeySet,
    /// Another world.
    #[error("receipt of another world")]
    WrongWorld,
    /// No key of the signing gateway is valid now.
    #[error("no valid key of the signing gateway")]
    UnknownGateway,
    /// Signature does not verify.
    #[error("bad receipt signature")]
    BadSignature,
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
            ReceiptError::WrongWorld => "P6.world",
            ReceiptError::UnknownGateway => "P6.signer",
            ReceiptError::BadSignature => "P6.signature",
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
    /// A verifier that started at `started` (monotonic).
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

    /// Installs a signed key set fetched from `auth` (verified against the pinned per-world root; no rollback).
    pub fn install_keyset(&mut self, signed: &[u8]) -> Result<u64, KeySetError> {
        let set = KeySet::verify(signed, &self.cfg.root)?;
        self.install(set)
    }

    /// Installs a key set that arrived as the bus message `ReceiptKeySet` from `auth` (same checks).
    pub fn install_keyset_message(
        &mut self,
        msg: &vn_bus::msg::ReceiptKeySet,
    ) -> Result<u64, KeySetError> {
        let set = KeySet::verify_message(msg, &self.cfg.root)?;
        self.install(set)
    }

    fn install(&mut self, set: KeySet) -> Result<u64, KeySetError> {
        if let Some(held) = &self.keys
            && set.version <= held.version
        {
            return Err(KeySetError::Rollback {
                got: set.version,
                held: held.version,
            });
        }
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

    /// Verifies `envelope` and, if every check passes, spends it. `now` is one fresh reading of both clocks.
    pub fn verify(
        &mut self,
        envelope: &[u8],
        expect: &Expect<'_>,
        now: WallAndMono,
    ) -> Result<Verified, ReceiptError> {
        let cfg = &self.cfg;
        let env = ReceiptEnvelope::decode(envelope).map_err(|_| ReceiptError::Malformed)?;
        let r = &env.receipt;
        if r.world != cfg.world {
            return Err(ReceiptError::WrongWorld);
        }
        let keys = self.keys.as_ref().ok_or(ReceiptError::NoKeySet)?;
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
        if expect.bound_gateway.is_some_and(|g| g != r.gateway) {
            return Err(ReceiptError::ForeignGateway);
        }
        if r.audience.as_str() != cfg.audience {
            return Err(ReceiptError::WrongAudience);
        }
        if expect
            .event_type
            .is_some_and(|e| e != r.event_type.as_str())
        {
            return Err(ReceiptError::WrongEvent);
        }
        if expect.player.is_some_and(|p| p != r.player) {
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
        if !cfg.persistent_replay {
            // A receipt issued before we started may have been spent by our previous incarnation. Issued before
            // start ⇒ exp − max_lifetime < start; refuse those (with skew), re-deriving start from this reading.
            let elapsed =
                u64::try_from(now.mono.saturating_duration_since(self.started).as_millis())
                    .unwrap_or(u64::MAX);
            let window = cfg
                .max_lifetime_ms
                .saturating_add(cfg.skew_ms.saturating_mul(2));
            if elapsed < window {
                let start_wall = now.wall_ms.saturating_sub(elapsed);
                if exp.saturating_sub(cfg.max_lifetime_ms) < start_wall.saturating_add(cfg.skew_ms)
                {
                    return Err(ReceiptError::IssuedBeforeStart);
                }
            }
        }
        // Single use: checked last, recorded only after everything else passed.
        let key: SpendKey = (r.gateway.get(), r.session.get(), r.attest_seq);
        self.replay.evict(now.wall_ms, cfg.skew_ms);
        if exp <= self.replay.watermark {
            // Behind the eviction watermark: possibly spent and evicted; this reading must not revive it.
            return Err(ReceiptError::Expired);
        }
        let mut retry = false;
        match self.replay.spent.get(&key) {
            Some(s) => match (s.token, expect.spend_as) {
                (Some(a), Some(b)) if a == b => retry = true,
                _ => return Err(ReceiptError::Replayed),
            },
            None => {
                if self.replay.spent.len() >= cfg.replay_capacity {
                    return Err(ReceiptError::ReplayCacheFull);
                }
                self.replay.spent.insert(
                    key,
                    Spent {
                        token: expect.spend_as,
                    },
                );
                self.replay.by_exp.insert((exp, key));
            }
        }
        Ok(Verified {
            gateway: r.gateway,
            session: r.session,
            player: r.player,
            event_type: r.event_type.as_str().to_owned(),
            record: env.record,
            attest_seq: r.attest_seq,
            exp_ms: exp,
            retry,
        })
    }
}
