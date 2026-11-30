// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed, size-capped client events (contracts rev 3 §5.2 "Client → server event", §5.3 P1, §5.11, §5.13;
//! ADR-0006 rev 4 `net-event dir=client->sim|client->service rate=<n>/s burst=<n> max-bytes=<n>`).
//!
//! The gateway checks every `client->*` event before it reaches a Cell or a service: the type must be registered,
//! the payload within its `max-bytes`, the per-(session, type) rate and burst respected, `@vn attest` events within
//! the ≤2/s cap. Validation is not authorization (P1): handlers authorize.
//!
//! TODO(M2): the IDL-generated validators (`range`, `max-len`, finite floats, enums, `entity-id` translation,
//! ADR-0006 §8) run here before routing, and `@vn attest` / `client->service` events get gateway receipts (P6,
//! ADR-0002 §D3). Until then the registry is filled programmatically and payloads are opaque bytes.
//!
//! Wire form on the EVENTS (and CHAT/UI) channel: the `vn-proto` B1 envelope `type u16 ‖ ver u8 ‖ payload`
//! ([`vn_proto::control::open_envelope`]), with script event types in `0x3000..=0x6FFF`
//! ([`vn_proto::registry::SCRIPT_EVENTS`]). Readers accept the schema's version N and N−1 (B1).

use std::collections::HashMap;
use std::time::Instant;

use thiserror::Error;
use vn_types::codec::SchemaVersion;

use crate::bucket::{Rate, TokenBucket};

/// Largest payload any event may declare (the §5.11 reliable-message cap minus the 3 B envelope).
pub const MAX_EVENT_BYTES: usize = 16 * 1024 - vn_proto::control::ENVELOPE_BYTES;

/// Where an event goes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EventTarget {
    /// `client->sim`: the authority Cell of the session's player entity.
    Sim,
    /// `client->service`: a keyed resource service; the key is the session's PlayerId at M1 `[INVENTED]` default.
    Service {
        /// Service name (`resource/service`).
        service: String,
    },
}

/// One registered event type.
#[derive(Debug, Clone, PartialEq)]
pub struct EventSchema {
    /// Wire ordinal.
    pub type_id: u16,
    /// IDL name (for logs).
    pub name: String,
    /// Direction / target.
    pub target: EventTarget,
    /// `max-bytes` of the payload.
    pub max_bytes: usize,
    /// `rate`/`burst`.
    pub rate: Rate,
    /// `@vn attest`.
    pub attest: bool,
    /// Current schema version N (readers accept N and N−1, B1).
    pub version: SchemaVersion,
}

/// Why an event schema cannot be registered (the IDL linter refuses these too, ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    /// `max-bytes` above the reliable-message cap.
    #[error("max-bytes above {MAX_EVENT_BYTES}")]
    TooLarge,
    /// Missing or non-positive rate or burst.
    #[error("rate and burst must be positive")]
    Rate,
    /// Duplicate ordinal.
    #[error("duplicate event type {0}")]
    Duplicate(u16),
    /// The type id is outside the script-event range `0x3000..=0x6FFF`.
    #[error("event type {0:#06x} outside the script-event range")]
    Range(u16),
}

/// The event registry (generated from the IDL at M2).
#[derive(Debug, Default, Clone)]
pub struct EventRegistry {
    schemas: HashMap<u16, EventSchema>,
}

impl EventRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a schema.
    pub fn register(&mut self, s: EventSchema) -> Result<(), SchemaError> {
        if !vn_proto::registry::SCRIPT_EVENTS.contains(s.type_id) {
            return Err(SchemaError::Range(s.type_id));
        }
        if s.max_bytes > MAX_EVENT_BYTES {
            return Err(SchemaError::TooLarge);
        }
        if !(s.rate.per_sec > 0.0 && s.rate.burst >= 1.0) {
            return Err(SchemaError::Rate);
        }
        if self.schemas.contains_key(&s.type_id) {
            return Err(SchemaError::Duplicate(s.type_id));
        }
        self.schemas.insert(s.type_id, s);
        Ok(())
    }

    /// The schema of `type_id`.
    pub fn get(&self, type_id: u16) -> Option<&EventSchema> {
        self.schemas.get(&type_id)
    }

    /// Number of types.
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }
}

/// Why an event was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum EventReject {
    /// Shorter than the 3 B envelope, or a malformed record.
    #[error("truncated event")]
    Truncated,
    /// The envelope's schema version is neither N nor N−1.
    #[error("unsupported event schema version")]
    Version,
    /// Unknown type.
    #[error("unknown event type")]
    UnknownType,
    /// Payload above `max-bytes`.
    #[error("event payload above max-bytes")]
    TooLarge,
    /// Per-type rate/burst exceeded.
    #[error("event rate exceeded")]
    Rate,
    /// `@vn attest` cap (2/s) exceeded.
    #[error("attest cap exceeded")]
    AttestCap,
    /// The input digest is on the F-7 drop list.
    #[error("input digest dropped after an attributed fault")]
    Poisoned,
    /// The payload does not validate against its declared record (P1).
    #[error("event payload does not match its declared record")]
    Invalid,
}

impl EventReject {
    /// Security event type and rule.
    pub fn event(self) -> (&'static str, &'static str) {
        match self {
            EventReject::Truncated => ("net.decode_error", "events.envelope"),
            EventReject::Version => ("val.idl_reject", "B1.version"),
            EventReject::UnknownType => ("val.idl_reject", "IDL.type"),
            EventReject::TooLarge => ("val.idl_reject", "IDL.max-bytes"),
            EventReject::Rate => ("net.cap_exceeded", "IDL.rate"),
            EventReject::AttestCap => ("net.cap_exceeded", "§5.11.attest"),
            EventReject::Poisoned => ("flt.quarantine", "F-7.digest"),
            EventReject::Invalid => ("val.idl_reject", "IDL.validate"),
        }
    }
}

/// Splits the EVENTS envelope into `(type, version, payload)`.
pub fn decode_event(msg: &[u8]) -> Result<(u16, SchemaVersion, &[u8]), EventReject> {
    let env = vn_proto::control::open_envelope(msg).map_err(|_| EventReject::Truncated)?;
    Ok((env.ty.get(), env.version, env.body))
}

/// Encodes the EVENTS envelope at `version`.
pub fn encode_event(type_id: u16, version: SchemaVersion, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        payload
            .len()
            .saturating_add(vn_proto::control::ENVELOPE_BYTES),
    );
    v.extend_from_slice(&type_id.to_le_bytes());
    v.push(version.get());
    v.extend_from_slice(payload);
    v
}

/// Per-session per-type buckets (bounded by the registry sizes).
#[derive(Debug, Default, Clone)]
pub struct SessionEventRates {
    buckets: HashMap<u16, TokenBucket>,
    script: HashMap<(vn_types::ResourceId, String), TokenBucket>,
}

impl SessionEventRates {
    /// Checks an event of `schema` against its rate and burst.
    pub fn admit(&mut self, schema: &EventSchema, now: Instant) -> bool {
        let b = self
            .buckets
            .entry(schema.type_id)
            .or_insert_with(|| TokenBucket::full(schema.rate));
        b.try_take(schema.rate, 1.0, now)
    }

    /// Checks a script event of `(resource, event)` against its declared rate and burst (keys come only from the
    /// world's [`crate::scripts::ScriptRegistry`], so the map is bounded by it).
    pub fn admit_script(
        &mut self,
        resource: &vn_types::ResourceId,
        event: &str,
        rate: Rate,
        now: Instant,
    ) -> bool {
        let b = self
            .script
            .entry((resource.clone(), event.to_owned()))
            .or_insert_with(|| TokenBucket::full(rate));
        b.try_take(rate, 1.0, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    pub(crate) fn schema(type_id: u16, max_bytes: usize, rate: f64, burst: f64) -> EventSchema {
        EventSchema {
            type_id,
            name: format!("test/ev{type_id}"),
            target: EventTarget::Sim,
            max_bytes,
            rate: Rate::new(rate, burst),
            attest: false,
            version: SchemaVersion::new(1),
        }
    }

    #[test]
    fn registry_rules() {
        let mut r = EventRegistry::new();
        assert!(r.register(schema(0x3001, 64, 10.0, 20.0)).is_ok());
        assert_eq!(
            r.register(schema(0x3001, 64, 10.0, 20.0)),
            Err(SchemaError::Duplicate(0x3001))
        );
        assert_eq!(
            r.register(schema(0x3002, 20_000, 10.0, 20.0)),
            Err(SchemaError::TooLarge)
        );
        assert_eq!(
            r.register(schema(0x3003, 64, 0.0, 20.0)),
            Err(SchemaError::Rate)
        );
        // Bus and CONTROL ids are never script events.
        assert_eq!(
            r.register(schema(0x1201, 64, 1.0, 1.0)),
            Err(SchemaError::Range(0x1201))
        );
        assert_eq!(
            r.register(schema(0x0001, 64, 1.0, 1.0)),
            Err(SchemaError::Range(1))
        );
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn envelope_and_rates() {
        assert_eq!(decode_event(&[1, 0]), Err(EventReject::Truncated));
        let v1 = SchemaVersion::new(1);
        let m = encode_event(0x3102, v1, b"abc");
        assert_eq!(m[..3], [0x02, 0x31, 1]);
        assert_eq!(decode_event(&m), Ok((0x3102, v1, &b"abc"[..])));
        let s = schema(0x3001, 64, 2.0, 3.0);
        let mut rates = SessionEventRates::default();
        let t = Instant::now();
        assert!(rates.admit(&s, t) && rates.admit(&s, t) && rates.admit(&s, t));
        assert!(!rates.admit(&s, t));
        assert!(rates.admit(&s, t + Duration::from_millis(500)));
    }
}
