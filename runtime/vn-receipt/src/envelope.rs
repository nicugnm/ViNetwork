// SPDX-License-Identifier: MIT OR Apache-2.0
//! The receipt envelope: the bytes a script sees as `ctx.receipt` and passes on with `{ receipt }` (P6).
//!
//! Layout `[INVENTED]` (vn-types codec, little-endian; ADR-0006 revision 4.3 "Receipt envelope v2"): `version u8 = 2` ‖
//! [`Receipt`] v2 (its vn-bus encoding, signature included) ‖ the attested event record (length-prefixed bytes, ≤ [`MAX_RECORD`]). The whole envelope is at most
//! [`MAX_ENVELOPE`] bytes. The record is the canonical encoding of the event payload the gateway accepted (the
//! runtime's script-wire value encoding); `payload_digest` in the signed receipt is SHA-256 of exactly these bytes,
//! so a verifier recomputes it from the carried record and never trusts a separately supplied payload.

use sha2::{Digest as _, Sha256};
use vn_bus::msg::{Digest32, Receipt};
use vn_types::{Decode, Reader, Writer};

use crate::{MAX_ENVELOPE, MAX_RECORD};

/// Envelope version written and read by this crate (version 2: receipt v2; a version-1 envelope is refused, there is no
/// version-1 reader).
pub const VERSION: u8 = 2;

/// Why envelope bytes were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// Above [`MAX_ENVELOPE`] bytes.
    #[error("receipt envelope above {MAX_ENVELOPE} bytes")]
    TooLarge,
    /// Unknown version byte.
    #[error("unknown receipt envelope version")]
    Version,
    /// The bytes do not decode (truncated, trailing bytes, bad field).
    #[error("malformed receipt envelope: {0}")]
    Malformed(String),
}

/// A receipt plus the attested event record it digests.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceiptEnvelope {
    /// The signed receipt.
    pub receipt: Receipt,
    /// The attested event record (canonical payload bytes).
    pub record: Vec<u8>,
}

/// SHA-256 of the attested record (the receipt's `payload_digest`).
pub fn payload_digest(record: &[u8]) -> Digest32 {
    let mut h = Sha256::new();
    h.update(record);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    Digest32(out)
}

impl ReceiptEnvelope {
    /// Encodes the envelope (refuses a record above [`MAX_RECORD`] or a total above [`MAX_ENVELOPE`]).
    pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
        if self.record.len() > MAX_RECORD {
            return Err(EnvelopeError::TooLarge);
        }
        let mut w = Writer::new(MAX_ENVELOPE);
        let enc = (|| {
            w.write_u8(VERSION)?;
            vn_types::Encode::encode(&self.receipt, &mut w)?;
            w.write_bytes(&self.record, MAX_RECORD)
        })();
        enc.map_err(|_| EnvelopeError::TooLarge)?;
        Ok(w.into_vec())
    }

    /// Decodes envelope bytes (never panics; bounded by [`MAX_ENVELOPE`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(EnvelopeError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        let version = r
            .read_u8()
            .map_err(|e| EnvelopeError::Malformed(e.to_string()))?;
        if version != VERSION {
            return Err(EnvelopeError::Version);
        }
        let receipt =
            Receipt::decode(&mut r).map_err(|e| EnvelopeError::Malformed(e.to_string()))?;
        let record = r
            .read_bytes(MAX_RECORD)
            .map_err(|e| EnvelopeError::Malformed(e.to_string()))?
            .to_vec();
        r.finish()
            .map_err(|e| EnvelopeError::Malformed(e.to_string()))?;
        Ok(Self { receipt, record })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_bus::msg::Signature;
    use vn_types::{
        BoundedString, NodeId, PlayerId, ResourceId, SessionId, Tick, UnixMillis, WorldId,
    };

    pub(crate) fn sample(record: Vec<u8>) -> ReceiptEnvelope {
        ReceiptEnvelope {
            receipt: Receipt {
                world: WorldId::new(9),
                gateway: NodeId::new(3),
                session: SessionId::new(77).unwrap(),
                player: PlayerId::new(5).unwrap(),
                resource: ResourceId::new("acme-shop").unwrap(),
                event_type: BoundedString::from_str_bounded("acme:shop/types.buy-request").unwrap(),
                audience: BoundedString::from_str_bounded("plugin:acme-bank/shop").unwrap(),
                payload_digest: payload_digest(&record),
                attest_seq: 1,
                tick: Tick::new(100),
                exp: UnixMillis::new(1_000_000),
                sig: Signature::ZERO,
            },
            record,
        }
    }

    #[test]
    fn round_trip_and_bounds() {
        let e = sample(vec![1, 2, 3]);
        let b = e.encode().unwrap();
        assert!(b.len() <= MAX_ENVELOPE);
        assert_eq!(b[0], 2, "envelope v2");
        assert_eq!(ReceiptEnvelope::decode(&b).unwrap(), e);
        // Trailing bytes, truncation, wrong version and oversize input are refused.
        let mut t = b.clone();
        t.push(0);
        assert!(ReceiptEnvelope::decode(&t).is_err());
        assert!(ReceiptEnvelope::decode(&b[..b.len() - 1]).is_err());
        for v in [0u8, 1, 3] {
            let mut x = b.clone();
            x[0] = v;
            assert_eq!(ReceiptEnvelope::decode(&x), Err(EnvelopeError::Version));
        }
        assert_eq!(
            ReceiptEnvelope::decode(&vec![2u8; MAX_ENVELOPE + 1]),
            Err(EnvelopeError::TooLarge)
        );
        assert_eq!(
            sample(vec![0; MAX_RECORD + 1]).encode(),
            Err(EnvelopeError::TooLarge)
        );
    }

    /// ADR-0006 revision 4.3 / `spec/net.md` N-A1: the worst-case envelope (every string at its bound, the largest
    /// ids, the record at 512 B) encodes within 1,024 B (computed 1,020 B).
    #[test]
    fn the_worst_case_envelope_fits_1024_bytes() {
        assert_eq!(MAX_RECORD, 512);
        let mut e = sample(vec![0xAB; MAX_RECORD]);
        let r = &mut e.receipt;
        r.world = WorldId::new(u64::MAX);
        r.gateway = NodeId::new(u32::MAX);
        r.session = SessionId::new((1 << 53) - 1).unwrap();
        r.player = PlayerId::new((1 << 53) - 1).unwrap();
        r.resource = ResourceId::new(&"r".repeat(ResourceId::MAX_LEN)).unwrap();
        r.event_type =
            BoundedString::from_str_bounded(&"e".repeat(vn_bus::msg::RECEIPT_EVENT_TYPE_MAX))
                .unwrap();
        r.audience =
            BoundedString::from_str_bounded(&"a".repeat(vn_bus::msg::RECEIPT_AUDIENCE_MAX))
                .unwrap();
        r.attest_seq = u64::MAX;
        r.tick = Tick::new(u64::MAX);
        r.exp = UnixMillis::new(u64::MAX);
        let b = e.encode().unwrap();
        assert!(b.len() <= MAX_ENVELOPE, "{} bytes", b.len());
        assert_eq!(b.len(), 1_020, "net.md N-A1 computed size");
        assert_eq!(ReceiptEnvelope::decode(&b).unwrap(), e);
    }

    /// A version-1 envelope (the wave-6 layout: no `resource`, version byte 1) is never read (R0-1: no v1 reader).
    #[test]
    fn a_version_1_envelope_is_refused() {
        let e = sample(vec![1, 2, 3]);
        let mut w = Writer::new(MAX_ENVELOPE);
        w.write_u8(1).unwrap();
        let r = &e.receipt;
        vn_types::Encode::encode(&r.world, &mut w).unwrap();
        vn_types::Encode::encode(&r.gateway, &mut w).unwrap();
        vn_types::Encode::encode(&r.session, &mut w).unwrap();
        vn_types::Encode::encode(&r.player, &mut w).unwrap();
        vn_types::Encode::encode(&r.event_type, &mut w).unwrap();
        vn_types::Encode::encode(&r.audience, &mut w).unwrap();
        vn_types::Encode::encode(&r.payload_digest, &mut w).unwrap();
        vn_types::Encode::encode(&r.attest_seq, &mut w).unwrap();
        vn_types::Encode::encode(&r.tick, &mut w).unwrap();
        vn_types::Encode::encode(&r.exp, &mut w).unwrap();
        vn_types::Encode::encode(&r.sig, &mut w).unwrap();
        w.write_bytes(&e.record, MAX_RECORD).unwrap();
        let v1 = w.into_vec();
        assert_eq!(ReceiptEnvelope::decode(&v1), Err(EnvelopeError::Version));
        // Relabelled as version 2 it is malformed (no resource where v2 has one), never misread.
        let mut relabelled = v1;
        relabelled[0] = 2;
        assert!(matches!(
            ReceiptEnvelope::decode(&relabelled),
            Err(EnvelopeError::Malformed(_))
        ));
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..1200)) {
            let _ = ReceiptEnvelope::decode(&bytes);
        }
    }
}
