// SPDX-License-Identifier: MIT OR Apache-2.0
//! Gateway-side minting (contracts P6 "Attested": for client events tagged `@vn attest audience=...` the session's
//! bound gateway issues a receipt (envelope v2, revision 4.4): an Ed25519 signature by its own receipt key over (world,
//! gateway, session, PlayerId, declaring resource, event type, audience, payload digest, gateway `attest_seq`, tick, UTC
//! `exp` ≤30 s)). The declaring resource is the resource under which the gateway's event registry found the event (its
//! routing key), never derived from the id; the registry holds only events that pass the package rule.
//!
//! The gateway calls [`Minter::mint`] once per accepted, validated `attest` event, after the ≤2/s attest cap
//! (contracts §5.11), and hands the envelope to the routing layer with the event (`EventContext.receipt`). The
//! private key never leaves the gateway (edge sandbox).
//!
//! `attest_seq` is **the gateway's** counter (contracts P6 "gateway `attest_seq`"): one counter per [`Minter`],
//! starting at 1, shared by every session it signs for. A per-session counter that restarts when a session's counter
//! is dropped ([`Minter::forget`]) repeated `(session, attest_seq)` for a session that came back to the same gateway,
//! and verifiers refused its honest receipts as replays; one counter per gateway never repeats a value, and
//! verifiers key single use on `(gateway, session, attest_seq)` for sessions that move to another gateway.

use ed25519_dalek::{Signer as _, SigningKey};
use vn_bus::msg::{Receipt, Signature};
use vn_types::{BoundedString, NodeId, PlayerId, ResourceId, SessionId, Tick, UnixMillis, WorldId};

use crate::envelope::{ReceiptEnvelope, payload_digest};
use crate::{MAX_LIFETIME_MS, MAX_RECORD};

/// Kept for API compatibility: the minter no longer keeps per-session state, so there is no session table to fill.
pub const MAX_SESSIONS: usize = 65_536;

/// One accepted `@vn attest` event to sign for.
#[derive(Debug, Clone)]
pub struct MintRequest<'a> {
    /// The session (bound to this gateway).
    pub session: SessionId,
    /// Its player.
    pub player: PlayerId,
    /// The declaring resource: the registry key the event was found under (receipt v2).
    pub resource: &'a ResourceId,
    /// The event's schema id (`<ns>:<name>/<interface>.<record>`, ≤160 B on the wire).
    pub event_type: &'a str,
    /// The event's declared audience (`plugin:<p>/<svc>`, `service:<r>/<svc>` or `https://<host>`, ≤128 B).
    pub audience: &'a str,
    /// The canonical record bytes (≤ [`MAX_RECORD`]).
    pub record: &'a [u8],
    /// World tick of acceptance.
    pub tick: Tick,
    /// The current UTC wall clock, read now.
    pub now_wall_ms: u64,
    /// Lifetime (clamped to [`MAX_LIFETIME_MS`]).
    pub lifetime_ms: u64,
}

/// Why a receipt could not be minted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// A field is above its wire bound, or the envelope above 1024 bytes.
    #[error("receipt field too large: {0}")]
    TooLarge(&'static str),
    /// Never returned since `attest_seq` became one counter per gateway (kept for API compatibility).
    #[error("too many sessions with attest counters")]
    Sessions,
    /// The gateway's `attest_seq` counter is exhausted (2^64 − 1 receipts): the gateway needs a new NodeId.
    #[error("attest_seq exhausted")]
    Exhausted,
}

/// The gateway's receipt signer.
pub struct Minter {
    world: WorldId,
    gateway: NodeId,
    key: SigningKey,
    /// The last `attest_seq` issued (0: none yet).
    last_seq: u64,
}

impl core::fmt::Debug for Minter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Minter")
            .field("world", &self.world)
            .field("gateway", &self.gateway)
            .field("last_seq", &self.last_seq)
            .finish_non_exhaustive()
    }
}

impl Minter {
    /// A signer for `gateway` in `world` with its Ed25519 receipt key (seed bytes), issuing `attest_seq` from 1.
    ///
    /// Use this only for a gateway NodeId that has never signed before. A gateway **process** that restarts under
    /// the same NodeId and key must use [`Minter::resuming`]: restarting at 1 repeats `(gateway, session,
    /// attest_seq)` values verifiers spent in the last 30 s, and a session that resumes on it gets its honest
    /// receipts refused as replays.
    pub fn new(world: WorldId, gateway: NodeId, seed: &[u8; 32]) -> Self {
        Self::resuming(world, gateway, seed, 0)
    }

    /// A signer that continues after `last_seq` (the next receipt carries `last_seq + 1`). The gateway passes a value
    /// at or above every `attest_seq` its previous incarnation issued: a persisted high-water mark, or a time-derived
    /// floor such as `wall_ms × 2^20` read at start (≈ a million receipts per millisecond of headroom, far above the
    /// ≤2/s per-session attest cap; [INVENTED]) when the restart took longer than any backward wall-clock step.
    pub fn resuming(world: WorldId, gateway: NodeId, seed: &[u8; 32], last_seq: u64) -> Self {
        Self {
            world,
            gateway,
            key: SigningKey::from_bytes(seed),
            last_seq,
        }
    }

    /// The public key `auth` publishes in the key set.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Signs a receipt for one accepted attest event; returns the envelope bytes scripts carry.
    pub fn mint(&mut self, req: &MintRequest<'_>) -> Result<Vec<u8>, MintError> {
        if req.record.len() > MAX_RECORD {
            return Err(MintError::TooLarge("record"));
        }
        let event_type = BoundedString::from_str_bounded(req.event_type)
            .map_err(|_| MintError::TooLarge("event type"))?;
        let audience = BoundedString::from_str_bounded(req.audience)
            .map_err(|_| MintError::TooLarge("audience"))?;
        let attest_seq = self.last_seq.checked_add(1).ok_or(MintError::Exhausted)?;
        // Consumed even if encoding fails below: a value is never issued twice.
        self.last_seq = attest_seq;
        let exp = req
            .now_wall_ms
            .saturating_add(req.lifetime_ms.min(MAX_LIFETIME_MS));
        let mut receipt = Receipt {
            world: self.world,
            gateway: self.gateway,
            session: req.session,
            player: req.player,
            resource: req.resource.clone(),
            event_type,
            audience,
            payload_digest: payload_digest(req.record),
            attest_seq,
            tick: req.tick,
            exp: UnixMillis::new(exp),
            sig: Signature::ZERO,
        };
        let input = receipt
            .signing_input()
            .map_err(|_| MintError::TooLarge("receipt"))?;
        receipt.sig = Signature(self.key.sign(&input).to_bytes());
        ReceiptEnvelope {
            receipt,
            record: req.record.to_vec(),
        }
        .encode()
        .map_err(|_| MintError::TooLarge("envelope"))
    }

    /// A session closed. Nothing to drop: `attest_seq` is one counter per gateway, so a session that comes back
    /// to this gateway continues it and never repeats a value a verifier has already seen.
    pub fn forget(&mut self, session: SessionId) {
        let _ = session;
    }

    /// The last `attest_seq` issued (0 before the first receipt).
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
}
