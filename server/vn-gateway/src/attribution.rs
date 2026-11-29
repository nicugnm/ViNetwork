// SPDX-License-Identifier: MIT OR Apache-2.0
//! Attributed input hand-off for quarantine (contracts rev 3 §5.14 Q1-Q4; ADR-0001 rev 4 §4 I1, I2; threat model
//! F-7).
//!
//! Every input the gateway hands to a Cell carries an [`Attribution`]: the session, the gateway-local **input
//! slot** (a compact u16 index plus generation, which the Cell may store as the 2-byte last-writer of each component
//! it applies, I2) and the **normalised digest** of the input (content without sequence or time fields, Q2), so a
//! fault in the Cell can be attributed to the sessions whose inputs it was applying.
//!
//! The gateway's own containment unit (I1) is one batch item: [`contain`] runs the item's handling under
//! `catch_unwind`; a panic drops that connection with a security event and never takes other sessions down.
//!
//! Fault reports (from Cells or, for uncatchable aborts, from the cell manager reading the crash ring) name the
//! attributed sessions; the gateway disconnects those hosted here with a `flt.quarantine` event (the exponential
//! rejoin delay of Q2 is enforced by `auth` at `/join`, TODO(M1-next): `auth` consumes the quarantine record) and,
//! per threat-model F-7, drops from **every** session for 30 min the inputs whose digest caused an attributed fault.

use std::collections::{HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use vn_types::{CellId, SessionId};

/// A gateway-local input slot: index (reused) and generation (bumped on reuse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InputSlot {
    /// Index 0..capacity.
    pub index: u16,
    /// Generation.
    pub generation: u16,
}

/// Allocates input slots; freed indices are reused oldest first with a new generation.
#[derive(Debug, Clone)]
pub struct InputSlots {
    gens: Vec<u16>,
    free: VecDeque<u16>,
}

impl InputSlots {
    /// `capacity` slots (≤ 65,536).
    pub fn new(capacity: usize) -> Self {
        let cap = u16::try_from(capacity.min(65_536).saturating_sub(1)).unwrap_or(u16::MAX);
        Self {
            gens: vec![0; usize::from(cap).saturating_add(1)],
            free: (0..=cap).collect(),
        }
    }

    /// Takes a slot.
    pub fn alloc(&mut self) -> Option<InputSlot> {
        let index = self.free.pop_front()?;
        let generation = self.gens.get(usize::from(index)).copied().unwrap_or(0);
        Some(InputSlot { index, generation })
    }

    /// Returns a slot.
    pub fn free(&mut self, s: InputSlot) {
        if let Some(g) = self.gens.get_mut(usize::from(s.index))
            && *g == s.generation
        {
            *g = g.wrapping_add(1);
            self.free.push_back(s.index);
        }
    }

    /// Free slots.
    pub fn available(&self) -> usize {
        self.free.len()
    }
}

/// A normalised input digest (Q2): BLAKE3 over a domain-separated encoding of the input's content, truncated to
/// 128 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InputDigest(pub [u8; 16]);

/// The kinds of input that are digested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A client event of a type.
    Event(u16),
    /// An owner update (record content only, without owner_seq or tick).
    Owner,
    /// An INPUT record.
    Input,
    /// A claim.
    Claim,
}

/// Digest of `content` (which must already exclude sequence and time fields).
pub fn normalised_digest(kind: InputKind, content: &[u8]) -> InputDigest {
    let mut h = blake3::Hasher::new();
    h.update(b"vn-gateway/input-digest/v1\0");
    match kind {
        InputKind::Event(t) => {
            h.update(&[1]);
            h.update(&t.to_le_bytes());
        }
        InputKind::Owner => {
            h.update(&[2]);
        }
        InputKind::Input => {
            h.update(&[3]);
        }
        InputKind::Claim => {
            h.update(&[4]);
        }
    }
    h.update(content);
    let mut out = [0u8; 16];
    out.copy_from_slice(h.finalize().as_bytes().get(..16).unwrap_or(&[0u8; 16]));
    InputDigest(out)
}

/// The attribution every batch item carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Attribution {
    /// The session whose input this is.
    pub session: SessionId,
    /// Its gateway-local input slot.
    pub slot: InputSlot,
    /// The normalised digest.
    pub digest: InputDigest,
}

/// A fault report naming sessions (Q1-Q5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultReport {
    /// The faulted Cell.
    pub cell: CellId,
    /// Attributed sessions (≤4 per fault pair without operator confirmation is enforced by the reporter, Q3).
    pub sessions: Vec<SessionId>,
    /// The input digest the fault was attributed to, if any.
    pub digest: Option<InputDigest>,
}

/// F-7 drop list: digests that caused attributed faults, dropped from every session for 30 min.
#[derive(Debug)]
pub struct DigestDropList {
    entries: HashMap<InputDigest, Instant>,
    ttl: Duration,
    capacity: usize,
}

impl DigestDropList {
    /// A list with `ttl` (30 min) and at most `capacity` digests.
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            capacity,
        }
    }

    /// Adds a digest. When full, the entry closest to expiry is replaced.
    pub fn add(&mut self, d: InputDigest, now: Instant) {
        if !self.entries.contains_key(&d) && self.entries.len() >= self.capacity {
            self.sweep(now);
            if self.entries.len() >= self.capacity
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(d, now);
    }

    /// True if inputs with this digest are dropped.
    pub fn blocks(&self, d: &InputDigest, now: Instant) -> bool {
        self.entries
            .get(d)
            .is_some_and(|t| now.saturating_duration_since(*t) < self.ttl)
    }

    /// Drops expired digests.
    pub fn sweep(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, t| now.saturating_duration_since(*t) < ttl);
    }

    /// Number of digests.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A batch item's handling panicked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panicked {
    /// The panic message, if it was a string (logged escaped, never trusted).
    pub message: String,
}

/// Runs one batch item's handling as a containment unit (I1). `AssertUnwindSafe` is sound here because a panicking
/// item's session is dropped right after and the gateway's shared state is only touched through methods that keep
/// it consistent at every `?`-free step; no `unsafe` is involved.
pub fn contain<R>(f: impl FnOnce() -> R) -> Result<R, Panicked> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|p| Panicked {
        message: p
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_reuse_with_new_generation() {
        let mut s = InputSlots::new(2);
        let a = s.alloc().unwrap();
        let b = s.alloc().unwrap();
        assert!(s.alloc().is_none());
        s.free(a);
        s.free(a); // double free ignored
        assert_eq!(s.available(), 1);
        let c = s.alloc().unwrap();
        assert_eq!(c.index, a.index);
        assert_eq!(c.generation, a.generation + 1);
        assert_ne!(b.index, c.index);
    }

    #[test]
    fn digests_are_normalised_and_domain_separated() {
        let a = normalised_digest(InputKind::Event(5), b"payload");
        assert_eq!(a, normalised_digest(InputKind::Event(5), b"payload"));
        assert_ne!(a, normalised_digest(InputKind::Event(6), b"payload"));
        assert_ne!(a, normalised_digest(InputKind::Owner, b"payload"));
    }

    #[test]
    fn drop_list_ttl_and_capacity() {
        let t = Instant::now();
        let mut d = DigestDropList::new(Duration::from_secs(1800), 2);
        let x = normalised_digest(InputKind::Owner, b"x");
        d.add(x, t);
        assert!(d.blocks(&x, t + Duration::from_secs(1799)));
        assert!(!d.blocks(&x, t + Duration::from_secs(1800)));
        d.add(
            normalised_digest(InputKind::Owner, b"y"),
            t + Duration::from_secs(1),
        );
        d.add(
            normalised_digest(InputKind::Owner, b"z"),
            t + Duration::from_secs(2),
        );
        assert_eq!(d.len(), 2);
        assert!(!d.blocks(&x, t + Duration::from_secs(3)), "oldest replaced");
    }

    #[test]
    fn contain_catches_a_panic() {
        let r = contain(|| -> u32 { panic!("seeded fault") });
        assert_eq!(
            r,
            Err(Panicked {
                message: "seeded fault".into()
            })
        );
        assert_eq!(contain(|| 7), Ok(7));
    }
}
