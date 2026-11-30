// SPDX-License-Identifier: MIT OR Apache-2.0
//! The receipt envelope: the bytes a script sees as `ctx.receipt` and passes on with `{ receipt }` (P6).
//!
//! Layout `[INVENTED]` (vn-types codec, little-endian): `version u8 = 1` ‖ [`Receipt`] (its vn-bus encoding, signature
//! included) ‖ the attested event record (length-prefixed bytes, ≤ [`MAX_RECORD`]). The whole envelope is at most
//! [`MAX_ENVELOPE`] bytes. The record is the canonical encoding of the event payload the gateway accepted (the
//! runtime's script-wire value encoding); `payload_digest` in the signed receipt is SHA-256 of exactly these bytes,
//! so a verifier recomputes it from the carried record and never trusts a separately supplied payload.

use sha2::{Digest as _, Sha256};
use vn_bus::msg::{Digest32, Receipt};
use vn_types::{Decode, Reader, Writer};

use crate::{MAX_ENVELOPE, MAX_RECORD};

/// Envelope version written by this crate.
pub const VERSION: u8 = 1;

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
    use vn_types::{BoundedString, NodeId, PlayerId, SessionId, Tick, UnixMillis, WorldId};

    pub(crate) fn sample(record: Vec<u8>) -> ReceiptEnvelope {
        ReceiptEnvelope {
            receipt: Receipt {
                world: WorldId::new(9),
                gateway: NodeId::new(3),
                session: SessionId::new(77).unwrap(),
                player: PlayerId::new(5).unwrap(),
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
        assert_eq!(ReceiptEnvelope::decode(&b).unwrap(), e);
        // Trailing bytes, truncation, wrong version and oversize input are refused.
        let mut t = b.clone();
        t.push(0);
        assert!(ReceiptEnvelope::decode(&t).is_err());
        assert!(ReceiptEnvelope::decode(&b[..b.len() - 1]).is_err());
        let mut v = b.clone();
        v[0] = 2;
        assert_eq!(ReceiptEnvelope::decode(&v), Err(EnvelopeError::Version));
        assert_eq!(
            ReceiptEnvelope::decode(&vec![1u8; MAX_ENVELOPE + 1]),
            Err(EnvelopeError::TooLarge)
        );
        assert_eq!(
            sample(vec![0; MAX_RECORD + 1]).encode(),
            Err(EnvelopeError::TooLarge)
        );
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..1200)) {
            let _ = ReceiptEnvelope::decode(&bytes);
        }
    }
}
