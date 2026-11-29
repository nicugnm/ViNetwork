// SPDX-License-Identifier: MIT OR Apache-2.0
//! Snapshot, proxy and owner-update record envelopes (ADR-0002 rev 4 §D5 chunks `0x03`-`0x05`).
//!
//! `vn-proto` owns the **envelope**: the chunk framing ([`crate::vnp::SnapshotChunk`],
//! [`crate::vnp::OwnerChunk`]) and the bit-packed per-record headers below. The record **fields** (which
//! components a mask bit selects, quantisation, delta against a baseline) belong to `vn-repl` (ADR-0003 §D12),
//! which writes them into the same [`BitWriter`] right after each header.
//!
//! | Record | Header bits |
//! |---|---|
//! | SNAPSHOT | `slot 9b, gen 3b, baseline_age 5b, mask 8b` (25) |
//! | PROXY | `slot 9b, gen 3b, x 16b, y 16b, z 12b, kind 4b, heading 7b` (67, complete entry) |
//! | OWNER | `slot 9b, gen 3b, ownership_epoch u16, owner_seq u16` (44) |
//!
//! # Record bodies (v1, `[INVENTED]`, to be recorded in `spec/net.md`)
//!
//! Both bodies are `vn-repl`'s kinematic record (`vn_repl::delta::encode_kin_delta`), least-significant bit first like
//! these headers ([`crate::bits`]), so the 8-bit `mask` above is the first field of the body:
//!
//! - **SNAPSHOT** (S→C): `mask 8b` then, per set bit, either `1 ‖ small signed delta` against the baseline
//!   `baseline_age` ticks back, or `0 ‖ full value`; with `baseline_age = 0` (no baseline) the mask is `0xFF` and
//!   every field is full width. The sender picks the newest **acknowledged** state within 31 ticks; the receiver
//!   MUST decode and keep every record it receives, keyed by `(slot, gen)` and tick, whether or not the slot's
//!   `Spawn` has arrived yet (a packet ack means "the client holds this baseline"). Records are not
//!   self-delimiting: one undecodable record ends the chunk.
//! - **OWNER** (C→S): always a keyframe record (`mask 0xFF`, all fields full width, no baseline): the server
//!   never acknowledges OWNER state, so there is nothing to delta against.

use vn_types::ClientSlot;

use crate::bits::{BitReader, BitWriter};
use crate::error::ProtoError;

/// Bits of one PROXY entry.
pub const PROXY_ENTRY_BITS: usize = 67;
/// Bits of a SNAPSHOT record header.
pub const SNAPSHOT_RECORD_HEADER_BITS: usize = 25;
/// Bits of an OWNER record header.
pub const OWNER_RECORD_HEADER_BITS: usize = 44;
/// Largest `baseline_age` (5 bits): ages are in snapshots; 0 means "no baseline" (full record) [ASSUMED meaning,
/// ADR-0003 §D12 defines it].
pub const MAX_BASELINE_AGE: u8 = 31;

fn write_slot(w: &mut BitWriter, slot: ClientSlot) -> Result<(), ProtoError> {
    w.write(u64::from(slot.slot()), 9)?;
    w.write(u64::from(slot.generation()), 3)
}

fn read_slot(r: &mut BitReader<'_>) -> Result<ClientSlot, ProtoError> {
    let slot = r.read(9)? as u16;
    let generation = r.read(3)? as u8;
    ClientSlot::new(slot, generation)
        .map_err(|e| ProtoError::Decode(vn_types::DecodeError::InvalidId(e)))
}

/// Header of one SNAPSHOT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotRecordHeader {
    /// Entity slot in this client's view.
    pub slot: ClientSlot,
    /// Snapshots back to the acked baseline this record is a delta against (5 bits).
    pub baseline_age: u8,
    /// Field-group mask (8 bits; meaning owned by `vn-repl`).
    pub mask: u8,
}

impl SnapshotRecordHeader {
    /// Writes the 25-bit header.
    pub fn write(&self, w: &mut BitWriter) -> Result<(), ProtoError> {
        if self.baseline_age > MAX_BASELINE_AGE {
            return Err(ProtoError::Invalid("baseline_age"));
        }
        write_slot(w, self.slot)?;
        w.write(u64::from(self.baseline_age), 5)?;
        w.write(u64::from(self.mask), 8)
    }

    /// Reads the 25-bit header.
    pub fn read(r: &mut BitReader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            slot: read_slot(r)?,
            baseline_age: r.read(5)? as u8,
            mask: r.read(8)? as u8,
        })
    }
}

/// One far-tier proxy entry (complete; no further fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyEntry {
    /// Entity slot.
    pub slot: ClientSlot,
    /// Quantised x (16 bits).
    pub x: u16,
    /// Quantised y (16 bits).
    pub y: u16,
    /// Quantised z (12 bits).
    pub z: u16,
    /// Proxy kind (4 bits).
    pub kind: u8,
    /// Quantised heading (7 bits).
    pub heading: u8,
}

impl ProxyEntry {
    /// Writes the 67-bit entry.
    pub fn write(&self, w: &mut BitWriter) -> Result<(), ProtoError> {
        write_slot(w, self.slot)?;
        w.write(u64::from(self.x), 16)?;
        w.write(u64::from(self.y), 16)?;
        w.write(u64::from(self.z), 12)?;
        w.write(u64::from(self.kind), 4)?;
        w.write(u64::from(self.heading), 7)
    }

    /// Reads a 67-bit entry.
    pub fn read(r: &mut BitReader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            slot: read_slot(r)?,
            x: r.read(16)? as u16,
            y: r.read(16)? as u16,
            z: r.read(12)? as u16,
            kind: r.read(4)? as u8,
            heading: r.read(7)? as u8,
        })
    }

    /// Encodes a list of entries into a PROXY chunk body tail (`entries` of [`crate::vnp::ProxyChunk`]).
    pub fn encode_list(entries: &[ProxyEntry]) -> Result<(u8, Vec<u8>), ProtoError> {
        let count = u8::try_from(entries.len()).map_err(|_| ProtoError::Invalid("PROXY count"))?;
        let mut w = BitWriter::new(entries.len().saturating_mul(PROXY_ENTRY_BITS).div_ceil(8));
        for e in entries {
            e.write(&mut w)?;
        }
        Ok((count, w.into_vec()))
    }
}

/// Header of one OWNER record (C→S; the record body follows, owned by `vn-repl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnerRecordHeader {
    /// Entity slot.
    pub slot: ClientSlot,
    /// Ownership epoch the client believes it holds (checked against the grant).
    pub ownership_epoch: u16,
    /// Per-entity owner update sequence.
    pub owner_seq: u16,
}

impl OwnerRecordHeader {
    /// Writes the 44-bit header.
    pub fn write(&self, w: &mut BitWriter) -> Result<(), ProtoError> {
        write_slot(w, self.slot)?;
        w.write(u64::from(self.ownership_epoch), 16)?;
        w.write(u64::from(self.owner_seq), 16)
    }

    /// Reads the 44-bit header.
    pub fn read(r: &mut BitReader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            slot: read_slot(r)?,
            ownership_epoch: r.read(16)? as u16,
            owner_seq: r.read(16)? as u16,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn header_sizes() {
        let mut w = BitWriter::new(64);
        SnapshotRecordHeader {
            slot: ClientSlot::new(511, 7).unwrap(),
            baseline_age: 31,
            mask: 0xFF,
        }
        .write(&mut w)
        .unwrap();
        assert_eq!(w.bit_len(), SNAPSHOT_RECORD_HEADER_BITS);
        let mut w = BitWriter::new(64);
        OwnerRecordHeader {
            slot: ClientSlot::new(1, 1).unwrap(),
            ownership_epoch: 2,
            owner_seq: 3,
        }
        .write(&mut w)
        .unwrap();
        assert_eq!(w.bit_len(), OWNER_RECORD_HEADER_BITS);
        assert!(
            SnapshotRecordHeader {
                slot: ClientSlot::new(0, 0).unwrap(),
                baseline_age: 32,
                mask: 0
            }
            .write(&mut BitWriter::new(8))
            .is_err()
        );
    }

    fn arb_proxy() -> impl Strategy<Value = ProxyEntry> {
        (
            0u16..512,
            0u8..8,
            any::<u16>(),
            any::<u16>(),
            0u16..4096,
            0u8..16,
            0u8..128,
        )
            .prop_map(|(s, g, x, y, z, kind, heading)| ProxyEntry {
                slot: ClientSlot::new(s, g).unwrap(),
                x,
                y,
                z,
                kind,
                heading,
            })
    }

    proptest! {
        #[test]
        fn proxy_list_round_trip(list in proptest::collection::vec(arb_proxy(), 0..40)) {
            let (count, bytes) = ProxyEntry::encode_list(&list).unwrap();
            prop_assert_eq!(bytes.len(), (list.len() * PROXY_ENTRY_BITS).div_ceil(8));
            let chunk = crate::vnp::ProxyChunk { count, entries: &bytes };
            let back: Vec<_> = chunk.iter().collect();
            prop_assert_eq!(back, list);
        }

        #[test]
        fn snapshot_header_round_trip(s in 0u16..512, g in 0u8..8, age in 0u8..32, mask in any::<u8>()) {
            let h = SnapshotRecordHeader { slot: ClientSlot::new(s, g).unwrap(), baseline_age: age, mask };
            let mut w = BitWriter::new(8);
            h.write(&mut w).unwrap();
            let bytes = w.into_vec();
            let mut r = BitReader::new(&bytes);
            prop_assert_eq!(SnapshotRecordHeader::read(&mut r).unwrap(), h);
        }
    }
}
