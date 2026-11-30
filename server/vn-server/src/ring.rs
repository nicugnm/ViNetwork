// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crash rings (ADR-0001 rev 4 §4 I3): attribution of uncatchable faults.
//!
//! A child that runs attributed client input (M1: every `sim-N`, [`crate::plan::ChildKind::has_ring`]) writes a
//! fixed-size ring of 64-byte records **before** each owner update is processed. An abort, a double panic or a
//! stack overflow kills the process without unwinding, but the ring survives it: it is an anonymous memory file
//! (`memfd`, sealed against shrinking and growing) that the supervisor creates per spawn and passes down with the
//! child's `Start`. On the child's exit the supervisor hands the descriptor to `cm` with `ChildExited` without
//! reading it (it parses no hostile input); `cm` decodes it with the total decoder [`decode`] and quarantines the
//! attributed session **only if** the record's Cell was leased to the dead child (Q5,
//! [`crate::ring::accept_attribution`]): a forged ring cannot name strangers.
//!
//! Record (`[INVENTED]` v1, little-endian):
//!
//! | Offset | Field |
//! |---|---|
//! | 0 | magic `"VR"` |
//! | 2 | version `1` |
//! | 3 | kind (1 tick start, 2 input, 3 input phase over) |
//! | 4 | seq `u64` (1, 2, …; slot = seq mod [`SLOTS`]) |
//! | 12 | tick `u64` |
//! | 20 | session `u64` (0 = none) |
//! | 28 | entity `u64` |
//! | 36 | Cell `u32` |
//! | 40 | player `u64` |
//! | 48 | 12 reserved bytes, zero |
//! | 60 | CRC32C of bytes 0..60 |
//!
//! Records are written with `pwrite` (one syscall per owner update, ≈1 µs; `TODO(M2)`: a shared mapping makes
//! it a memory store). The newest valid record decides: an input record attributes the fault to its session; a
//! tick-start or input-over record means the fault was outside input processing (unattributed, Q3).

use std::fs::File;
use std::os::fd::OwnedFd;

use vn_types::{CellId, EntityId, NodeId, SessionId};

/// Bytes per record.
pub const RECORD: usize = 64;
/// Records in a ring `[INVENTED]`.
pub const SLOTS: usize = 64;
/// Ring size.
pub const RING_BYTES: usize = RECORD * SLOTS;
const MAGIC: [u8; 2] = *b"VR";
const VERSION: u8 = 1;

/// What a record marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A worker tick starts (nothing is attributed).
    Tick = 1,
    /// An owner update of `session` is about to be validated and applied.
    Input = 2,
    /// The input phase of a Cell is over (nothing is attributed).
    InputsDone = 3,
}

impl Kind {
    const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Kind::Tick,
            2 => Kind::Input,
            3 => Kind::InputsDone,
            _ => return None,
        })
    }
}

/// One decoded record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// Kind.
    pub kind: Kind,
    /// Sequence.
    pub seq: u64,
    /// World tick.
    pub tick: u64,
    /// Session (0 = none).
    pub session: u64,
    /// Entity (0 = none).
    pub entity: u64,
    /// Cell (0 = none).
    pub cell: u32,
    /// Player (0 = unknown).
    pub player: u64,
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0x82F6_3B78 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC_TABLE: [u32; 256] = crc_table();

/// CRC32C (Castagnoli), as in the ADR's ring format.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in bytes {
        let i = usize::from((c as u8) ^ *b);
        c = CRC_TABLE.get(i).copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

impl Record {
    /// Encodes the record.
    pub fn encode(&self) -> [u8; RECORD] {
        let mut b = [0u8; RECORD];
        let mut w = |off: usize, v: &[u8]| {
            if let Some(s) = b.get_mut(off..off + v.len()) {
                s.copy_from_slice(v);
            }
        };
        w(0, &MAGIC);
        w(2, &[VERSION, self.kind as u8]);
        w(4, &self.seq.to_le_bytes());
        w(12, &self.tick.to_le_bytes());
        w(20, &self.session.to_le_bytes());
        w(28, &self.entity.to_le_bytes());
        w(36, &self.cell.to_le_bytes());
        w(40, &self.player.to_le_bytes());
        let crc = crc32c(b.get(..60).unwrap_or_default());
        if let Some(s) = b.get_mut(60..64) {
            s.copy_from_slice(&crc.to_le_bytes());
        }
        b
    }

    /// Decodes one record slot (total: `None` for anything that is not a valid v1 record).
    pub fn decode(b: &[u8]) -> Option<Record> {
        if b.len() != RECORD || b.get(0..2)? != MAGIC || *b.get(2)? != VERSION {
            return None;
        }
        let crc = u32::from_le_bytes(b.get(60..64)?.try_into().ok()?);
        if crc != crc32c(b.get(..60)?) || b.get(48..60)?.iter().any(|x| *x != 0) {
            return None;
        }
        let u64_at = |o: usize| -> Option<u64> {
            Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
        };
        let r = Record {
            kind: Kind::from_code(*b.get(3)?)?,
            seq: u64_at(4)?,
            tick: u64_at(12)?,
            session: u64_at(20)?,
            entity: u64_at(28)?,
            cell: u32::from_le_bytes(b.get(36..40)?.try_into().ok()?),
            player: u64_at(40)?,
        };
        (r.seq != 0).then_some(r)
    }
}

/// Decodes a ring image: every valid record, oldest first (duplicate sequence numbers keep the first slot's).
/// Total on any input; at most [`SLOTS`] records.
pub fn decode(image: &[u8]) -> Vec<Record> {
    let mut v: Vec<Record> = image
        .as_chunks::<RECORD>()
        .0
        .iter()
        .take(SLOTS)
        .filter_map(|c| Record::decode(c))
        .collect();
    v.sort_by_key(|r| r.seq);
    v.dedup_by_key(|r| r.seq);
    v
}

/// The fault's attribution: the newest record, if it is an input record naming a session.
pub fn attribution(records: &[Record]) -> Option<Record> {
    let last = records.last()?;
    (last.kind == Kind::Input && last.session != 0 && last.cell != 0).then_some(*last)
}

/// Q5: an attribution counts only if its Cell was held by the dead child (`held` is the cell manager's lease
/// view at the child's exit). Returns the session to quarantine.
pub fn accept_attribution(
    rec: &Record,
    dead: NodeId,
    held_by: impl Fn(CellId) -> Option<NodeId>,
) -> Option<(SessionId, EntityId, CellId)> {
    let cell = CellId::new(rec.cell);
    if held_by(cell) != Some(dead) {
        return None;
    }
    let session = SessionId::new(rec.session).ok()?;
    let entity = EntityId::new(rec.entity).ok()?;
    Some((session, entity, cell))
}

/// The child's end: writes records in order (errors are counted, never fatal: the ring is evidence, not state).
#[derive(Debug)]
pub struct RingWriter {
    file: File,
    seq: u64,
    /// Writes that failed.
    pub errors: u64,
}

impl RingWriter {
    /// Writes into the inherited ring.
    pub fn new(fd: OwnedFd) -> Self {
        Self {
            file: File::from(fd),
            seq: 0,
            errors: 0,
        }
    }

    /// Appends one record (overwriting the oldest slot).
    pub fn record(
        &mut self,
        kind: Kind,
        tick: u64,
        session: u64,
        entity: u64,
        cell: u32,
        player: u64,
    ) {
        self.seq = self.seq.wrapping_add(1).max(1);
        let r = Record {
            kind,
            seq: self.seq,
            tick,
            session,
            entity,
            cell,
            player,
        };
        let slot = u64::try_from(SLOTS).unwrap_or(1);
        let off = (self.seq % slot) * u64::try_from(RECORD).unwrap_or(0);
        if write_at(&self.file, &r.encode(), off).is_err() {
            self.errors = self.errors.saturating_add(1);
        }
    }
}

#[cfg(unix)]
fn write_at(f: &File, b: &[u8], off: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(b, off)
}
#[cfg(not(unix))]
fn write_at(_f: &File, _b: &[u8], _off: u64) -> std::io::Result<()> {
    Err(std::io::Error::other("crash rings need Unix"))
}

/// Reads a ring image (at most [`RING_BYTES`]) from a received descriptor.
pub fn read_image(fd: OwnedFd) -> std::io::Result<Vec<u8>> {
    let f = File::from(fd);
    let mut buf = vec![0u8; RING_BYTES];
    let mut got = 0usize;
    while got < RING_BYTES {
        let n = read_at(&f, buf.get_mut(got..).unwrap_or_default(), got)?;
        if n == 0 {
            break;
        }
        got = got.saturating_add(n);
    }
    buf.truncate(got);
    Ok(buf)
}

#[cfg(unix)]
fn read_at(f: &File, b: &mut [u8], off: usize) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    f.read_at(b, u64::try_from(off).unwrap_or(u64::MAX))
}
#[cfg(not(unix))]
fn read_at(_f: &File, _b: &mut [u8], _off: usize) -> std::io::Result<usize> {
    Ok(0)
}

/// Creates a ring for one spawn (supervisor): a zeroed, sealed anonymous memory file of [`RING_BYTES`].
#[cfg(target_os = "linux")]
pub fn create(name: &str) -> std::io::Result<OwnedFd> {
    use rustix::fs::{MemfdFlags, SealFlags};
    let fd = rustix::fs::memfd_create(
        format!("vn-ring-{name}"),
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?;
    rustix::fs::ftruncate(&fd, u64::try_from(RING_BYTES).unwrap_or(0))?;
    // A ring that cannot shrink cannot fault its writer; one that cannot grow bounds what cm reads.
    rustix::fs::fcntl_add_seals(&fd, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)?;
    Ok(fd)
}

/// Creates a ring for one spawn (a temporary file where `memfd` is not available).
#[cfg(all(unix, not(target_os = "linux")))]
pub fn create(_name: &str) -> std::io::Result<OwnedFd> {
    let f = tempfile_ring()?;
    Ok(OwnedFd::from(f))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn tempfile_ring() -> std::io::Result<File> {
    let f = tempfile::tempfile()?;
    f.set_len(u64::try_from(RING_BYTES).unwrap_or(0))?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_the_standard_check_value() {
        // RFC 3720 / iSCSI check value of "123456789".
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn records_round_trip_and_the_decoder_is_total() {
        let r = Record {
            kind: Kind::Input,
            seq: 7,
            tick: 99,
            session: 42,
            entity: 1 << 40,
            cell: 3,
            player: 42,
        };
        let b = r.encode();
        assert_eq!(Record::decode(&b), Some(r));
        // Every single-bit flip is refused (CRC, magic, reserved bytes) or decodes to a valid record.
        for i in 0..RECORD {
            for bit in 0..8 {
                let mut c = b;
                c[i] ^= 1 << bit;
                assert_ne!(
                    Record::decode(&c),
                    Some(r),
                    "flip {i}:{bit} accepted unchanged"
                );
            }
        }
        // Arbitrary images never panic.
        let mut x: u64 = 0x1234_5678;
        for len in [0, 1, 63, 64, 65, RING_BYTES, RING_BYTES * 2] {
            let img: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            assert!(decode(&img).len() <= SLOTS);
        }
        assert!(
            Record::decode(&[0u8; RECORD]).is_none(),
            "an empty slot is no record"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_newest_input_record_survives_the_writer_and_attributes_the_fault() {
        let ring = create("test").unwrap();
        let theirs = ring.try_clone().unwrap();
        {
            let mut w = RingWriter::new(theirs);
            for i in 0..(SLOTS as u64 * 3) {
                w.record(Kind::Tick, i, 0, 0, 0, 0);
            }
            w.record(Kind::Input, 500, 42, 1 << 40, 3, 42);
            assert_eq!(w.errors, 0);
            // The writer is gone (as after an abort); only the reader's descriptor is left.
        }
        let recs = decode(&read_image(ring.try_clone().unwrap()).unwrap());
        assert_eq!(recs.len(), SLOTS);
        let a = attribution(&recs).unwrap();
        assert_eq!((a.session, a.cell, a.tick), (42, 3, 500));
        // Q5: accepted only if the Cell was the dead child's.
        let dead = NodeId::new(9);
        assert!(accept_attribution(&a, dead, |_| Some(dead)).is_some());
        assert!(accept_attribution(&a, dead, |_| Some(NodeId::new(8))).is_none());
        assert!(accept_attribution(&a, dead, |_| None).is_none());
        // A tick record after the input clears the attribution (the fault was outside input processing).
        let mut w = RingWriter::new(ring.try_clone().unwrap());
        w.seq = recs.last().unwrap().seq;
        w.record(Kind::InputsDone, 501, 0, 0, 3, 0);
        let recs = decode(&read_image(ring).unwrap());
        assert!(attribution(&recs).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sealed_ring_cannot_grow_or_shrink() {
        let ring = create("seal").unwrap();
        assert!(rustix::fs::ftruncate(&ring, 1).is_err());
        assert!(rustix::fs::ftruncate(&ring, (RING_BYTES * 2) as u64).is_err());
        let f = File::from(ring);
        assert_eq!(f.metadata().unwrap().len(), RING_BYTES as u64);
    }
}
