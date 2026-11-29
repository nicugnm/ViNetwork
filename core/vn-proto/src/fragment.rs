// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fragmentation and reassembly of reliable messages (ADR-0002 rev 4 §D5 `RELIABLE` chunk `b7 frag`,
//! `[frag_id u16, idx u8, count u8]`; §D6 inbound limits; contracts §5.11).
//!
//! # Rules
//!
//! - A message larger than [`FRAGMENT_SIZE`] is split into `count` fragments (2..=255); every fragment except the
//!   last carries exactly [`FRAGMENT_SIZE`] bytes, the last 1..=[`FRAGMENT_SIZE`]. Each fragment is its own
//!   reliable unit (own `msg_seq`), so loss costs one fragment, not the message.
//! - Limits are **asymmetric** ([`ReassemblyLimits::for_channel`]): the gateway accepts at most 16 KB per client
//!   message and no client BULK; the client accepts BULK up to 256 KB.
//! - Memory is **charged on bytes received**, never on the `count` a sender claims: an attacker announcing
//!   255 fragments makes the receiver hold only what it actually sent. Each charge also goes to a shared
//!   [`ReassemblyBudget`] (the 64 MB gateway-wide cap); when that refuses, the fragment is *shed* and the caller
//!   must not acknowledge the packet, so an honest sender retransmits and nothing is lost.
//! - At most `max_concurrent` reassemblies per channel (2), each completed within the timeout (2 s) or dropped.

use std::time::{Duration, Instant};

use crate::channel::{Direction, InboundLimits};
use crate::error::ProtoError;

/// Payload bytes per fragment [INVENTED]: 228 fragments carry a 256 KB BULK message and a fragment chunk still fits
/// one 1,200 B payload with the VNP header and chunk framing.
pub const FRAGMENT_SIZE: usize = 1152;

/// Largest fragment count the header can express.
pub const MAX_FRAGMENTS: usize = 255;

/// The fragment fields of a `RELIABLE` chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentHeader {
    /// Identifies the message being reassembled (per channel, wrapping).
    pub frag_id: u16,
    /// Index of this fragment.
    pub index: u8,
    /// Number of fragments of the message (≥ 2).
    pub count: u8,
}

/// Number of fragments for a message of `len` bytes, or `None` when it needs no fragmentation (≤ one fragment)
/// or cannot be fragmented (more than 255 fragments).
pub fn fragment_count(len: usize) -> Option<u8> {
    if len <= FRAGMENT_SIZE {
        return None;
    }
    u8::try_from(len.div_ceil(FRAGMENT_SIZE)).ok()
}

/// Splits a message into `(index, count, bytes)` fragments. Fails if the message needs more than 255 fragments
/// or fits in one.
pub fn split(msg: &[u8]) -> Result<impl Iterator<Item = (u8, u8, &[u8])> + '_, ProtoError> {
    let count = fragment_count(msg.len()).ok_or(ProtoError::MessageTooLarge {
        len: msg.len(),
        max: FRAGMENT_SIZE.saturating_mul(MAX_FRAGMENTS),
    })?;
    Ok(msg
        .chunks(FRAGMENT_SIZE)
        .zip(0u8..=u8::MAX)
        .map(move |(bytes, i)| (i, count, bytes)))
}

/// A shared byte budget for reassembly (the gateway-wide cap, §D6).
pub trait ReassemblyBudget {
    /// Tries to reserve `bytes`; `false` means "shed this fragment".
    fn try_charge(&mut self, bytes: usize) -> bool;
    /// Returns `bytes` previously reserved.
    fn release(&mut self, bytes: usize);
}

/// A budget without a global cap (clients, tests).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGlobalCap;

impl ReassemblyBudget for NoGlobalCap {
    fn try_charge(&mut self, _bytes: usize) -> bool {
        true
    }
    fn release(&mut self, _bytes: usize) {}
}

/// Limits of one channel's reassembler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblyLimits {
    /// Largest reassembled message.
    pub max_message_bytes: usize,
    /// Concurrent partial messages.
    pub max_concurrent: usize,
    /// Time from the first fragment to completion.
    pub timeout: Duration,
}

impl ReassemblyLimits {
    /// The limits for a channel when the sender is `sender` (asymmetric, §5.11 / §D6).
    pub fn for_channel(channel: crate::channel::ChannelId, sender: Direction) -> Self {
        let inbound = match sender {
            Direction::ClientToServer => InboundLimits::SERVER,
            Direction::ServerToClient => InboundLimits::CLIENT,
        };
        Self {
            max_message_bytes: channel.spec().max_message(sender),
            max_concurrent: inbound.max_reassemblies_per_channel,
            timeout: Duration::from_millis(inbound.reassembly_timeout_ms),
        }
    }

    /// Largest fragment count these limits admit.
    pub fn max_fragments(&self) -> usize {
        self.max_message_bytes
            .div_ceil(FRAGMENT_SIZE)
            .min(MAX_FRAGMENTS)
    }
}

/// Outcome of inserting a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reassembled {
    /// More fragments are needed.
    Pending,
    /// This fragment was already held.
    Duplicate,
    /// The message is complete.
    Complete(Vec<u8>),
}

/// A fragment was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReassemblyError {
    /// The fragment is malformed or inconsistent with earlier fragments (protocol violation).
    #[error("malformed fragment: {0}")]
    Malformed(&'static str),
    /// The message would exceed the channel's limit (protocol violation).
    #[error("fragmented message of at least {len} bytes exceeds {max}")]
    TooLarge {
        /// Lower bound of the announced size.
        len: usize,
        /// Limit.
        max: usize,
    },
    /// A new reassembly would exceed the per-channel concurrency cap (protocol violation).
    #[error("more than {max} concurrent reassemblies")]
    TooManyConcurrent {
        /// The cap.
        max: usize,
    },
    /// The shared budget refused the bytes; shed the fragment and do not acknowledge its packet.
    #[error("global reassembly budget exhausted")]
    Shed,
}

#[derive(Debug)]
struct Partial {
    frag_id: u16,
    count: u8,
    parts: Vec<Option<Box<[u8]>>>,
    received: usize,
    bytes: usize,
    started: Instant,
}

/// Reassembles fragmented messages of one channel.
#[derive(Debug)]
pub struct Reassembler {
    limits: ReassemblyLimits,
    partials: Vec<Partial>,
    buffered: usize,
}

impl Reassembler {
    /// A reassembler with `limits`.
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            limits,
            partials: Vec::new(),
            buffered: 0,
        }
    }

    /// Bytes currently held.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Partial messages currently held.
    pub fn in_progress(&self) -> usize {
        self.partials.len()
    }

    /// Inserts one fragment.
    pub fn insert(
        &mut self,
        now: Instant,
        hdr: FragmentHeader,
        data: &[u8],
        budget: &mut dyn ReassemblyBudget,
    ) -> Result<Reassembled, ReassemblyError> {
        let count = usize::from(hdr.count);
        let index = usize::from(hdr.index);
        if count < 2 {
            return Err(ReassemblyError::Malformed("fragment count below 2"));
        }
        if index >= count {
            return Err(ReassemblyError::Malformed("fragment index out of range"));
        }
        if count > self.limits.max_fragments() {
            return Err(ReassemblyError::TooLarge {
                len: count.saturating_sub(1).saturating_mul(FRAGMENT_SIZE),
                max: self.limits.max_message_bytes,
            });
        }
        let is_last = index == count.saturating_sub(1);
        if is_last {
            if data.is_empty() || data.len() > FRAGMENT_SIZE {
                return Err(ReassemblyError::Malformed("last fragment size"));
            }
            let total = count
                .saturating_sub(1)
                .saturating_mul(FRAGMENT_SIZE)
                .saturating_add(data.len());
            if total > self.limits.max_message_bytes {
                return Err(ReassemblyError::TooLarge {
                    len: total,
                    max: self.limits.max_message_bytes,
                });
            }
        } else if data.len() != FRAGMENT_SIZE {
            return Err(ReassemblyError::Malformed("inner fragment size"));
        }

        let pos = match self.partials.iter().position(|p| p.frag_id == hdr.frag_id) {
            Some(pos) => {
                let p = self
                    .partials
                    .get(pos)
                    .ok_or(ReassemblyError::Malformed("internal"))?;
                if p.count != hdr.count {
                    return Err(ReassemblyError::Malformed("fragment count changed"));
                }
                if matches!(p.parts.get(index), Some(Some(_))) {
                    return Ok(Reassembled::Duplicate);
                }
                pos
            }
            None => {
                if self.partials.len() >= self.limits.max_concurrent {
                    return Err(ReassemblyError::TooManyConcurrent {
                        max: self.limits.max_concurrent,
                    });
                }
                let mut parts = Vec::with_capacity(count);
                parts.resize_with(count, || None);
                self.partials.push(Partial {
                    frag_id: hdr.frag_id,
                    count: hdr.count,
                    parts,
                    received: 0,
                    bytes: 0,
                    started: now,
                });
                self.partials.len().saturating_sub(1)
            }
        };

        if !budget.try_charge(data.len()) {
            // Drop an empty partial we just created so shedding leaves no state behind.
            if let Some(p) = self.partials.get(pos)
                && p.received == 0
            {
                self.partials.swap_remove(pos);
            }
            return Err(ReassemblyError::Shed);
        }
        let p = self
            .partials
            .get_mut(pos)
            .ok_or(ReassemblyError::Malformed("internal"))?;
        if let Some(slot) = p.parts.get_mut(index) {
            *slot = Some(data.into());
        }
        p.received = p.received.saturating_add(1);
        p.bytes = p.bytes.saturating_add(data.len());
        self.buffered = self.buffered.saturating_add(data.len());

        if p.received < count {
            return Ok(Reassembled::Pending);
        }
        let p = self.partials.swap_remove(pos);
        let mut msg = Vec::with_capacity(p.bytes);
        for part in p.parts.into_iter().flatten() {
            msg.extend_from_slice(&part);
        }
        self.buffered = self.buffered.saturating_sub(p.bytes);
        budget.release(p.bytes);
        Ok(Reassembled::Complete(msg))
    }

    /// Drops partial messages older than the timeout; returns how many were dropped.
    pub fn expire(&mut self, now: Instant, budget: &mut dyn ReassemblyBudget) -> usize {
        let timeout = self.limits.timeout;
        let before = self.partials.len();
        let mut freed = 0usize;
        self.partials.retain(|p| {
            let keep = now.saturating_duration_since(p.started) < timeout;
            if !keep {
                freed = freed.saturating_add(p.bytes);
            }
            keep
        });
        self.buffered = self.buffered.saturating_sub(freed);
        budget.release(freed);
        before.saturating_sub(self.partials.len())
    }

    /// Drops everything (connection closed), returning the bytes to the budget.
    pub fn clear(&mut self, budget: &mut dyn ReassemblyBudget) {
        budget.release(self.buffered);
        self.buffered = 0;
        self.partials.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::ChannelId;
    use proptest::prelude::*;

    struct Cap(usize, usize);
    impl ReassemblyBudget for Cap {
        fn try_charge(&mut self, b: usize) -> bool {
            if self.0 + b > self.1 {
                false
            } else {
                self.0 += b;
                true
            }
        }
        fn release(&mut self, b: usize) {
            self.0 -= b;
        }
    }

    fn server_limits() -> ReassemblyLimits {
        ReassemblyLimits::for_channel(ChannelId::Events, Direction::ClientToServer)
    }

    #[test]
    fn split_and_reassemble_out_of_order() {
        let msg: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let frags: Vec<_> = split(&msg).unwrap().collect();
        assert_eq!(frags.len(), 5);
        let mut r = Reassembler::new(server_limits());
        let now = Instant::now();
        let mut out = None;
        for (i, count, bytes) in frags.iter().rev() {
            let hdr = FragmentHeader {
                frag_id: 9,
                index: *i,
                count: *count,
            };
            match r.insert(now, hdr, bytes, &mut NoGlobalCap).unwrap() {
                Reassembled::Complete(m) => out = Some(m),
                Reassembled::Pending => {}
                Reassembled::Duplicate => panic!("dup"),
            }
        }
        assert_eq!(out.unwrap(), msg);
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn asymmetric_size_limits() {
        // A client may not send more than 16 KB on a reliable channel: 15 fragments max.
        let lim = server_limits();
        assert_eq!(lim.max_message_bytes, 16 * 1024);
        assert_eq!(lim.max_fragments(), 15);
        let mut r = Reassembler::new(lim);
        let hdr = FragmentHeader {
            frag_id: 1,
            index: 0,
            count: 16,
        };
        assert!(matches!(
            r.insert(Instant::now(), hdr, &[0; FRAGMENT_SIZE], &mut NoGlobalCap),
            Err(ReassemblyError::TooLarge { .. })
        ));
        // The last fragment's size is checked against the exact cap.
        let hdr = FragmentHeader {
            frag_id: 1,
            index: 14,
            count: 15,
        };
        assert!(matches!(
            r.insert(Instant::now(), hdr, &[0; FRAGMENT_SIZE], &mut NoGlobalCap),
            Err(ReassemblyError::TooLarge { .. })
        ));
        // No client BULK at all; the client accepts 256 KB BULK from the server.
        let bulk_in = ReassemblyLimits::for_channel(ChannelId::Bulk, Direction::ClientToServer);
        assert_eq!(bulk_in.max_message_bytes, 0);
        let bulk_out = ReassemblyLimits::for_channel(ChannelId::Bulk, Direction::ServerToClient);
        assert_eq!(bulk_out.max_fragments(), 228);
    }

    #[test]
    fn concurrency_cap_and_timeout() {
        let mut r = Reassembler::new(server_limits());
        let t0 = Instant::now();
        for id in 0..2 {
            let hdr = FragmentHeader {
                frag_id: id,
                index: 0,
                count: 3,
            };
            assert_eq!(
                r.insert(t0, hdr, &[1; FRAGMENT_SIZE], &mut NoGlobalCap),
                Ok(Reassembled::Pending)
            );
        }
        let hdr = FragmentHeader {
            frag_id: 2,
            index: 0,
            count: 3,
        };
        assert_eq!(
            r.insert(t0, hdr, &[1; FRAGMENT_SIZE], &mut NoGlobalCap),
            Err(ReassemblyError::TooManyConcurrent { max: 2 })
        );
        assert_eq!(r.buffered_bytes(), 2 * FRAGMENT_SIZE);
        assert_eq!(
            r.expire(t0 + Duration::from_millis(1999), &mut NoGlobalCap),
            0
        );
        assert_eq!(r.expire(t0 + Duration::from_secs(2), &mut NoGlobalCap), 2);
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn charged_on_bytes_received_and_shed_on_global_cap() {
        let mut cap = Cap(0, FRAGMENT_SIZE + 10);
        let mut r = Reassembler::new(server_limits());
        let t0 = Instant::now();
        // Announcing 15 fragments costs only the one fragment actually sent.
        let hdr = FragmentHeader {
            frag_id: 7,
            index: 3,
            count: 15,
        };
        r.insert(t0, hdr, &[0; FRAGMENT_SIZE], &mut cap).unwrap();
        assert_eq!(cap.0, FRAGMENT_SIZE);
        let hdr2 = FragmentHeader {
            frag_id: 8,
            index: 0,
            count: 2,
        };
        assert_eq!(
            r.insert(t0, hdr2, &[0; FRAGMENT_SIZE], &mut cap),
            Err(ReassemblyError::Shed)
        );
        assert_eq!(r.in_progress(), 1, "shedding leaves no new partial");
        r.clear(&mut cap);
        assert_eq!(cap.0, 0);
    }

    #[test]
    fn inconsistent_fragments_rejected() {
        let mut r = Reassembler::new(server_limits());
        let t0 = Instant::now();
        let ok = FragmentHeader {
            frag_id: 1,
            index: 0,
            count: 3,
        };
        r.insert(t0, ok, &[0; FRAGMENT_SIZE], &mut NoGlobalCap)
            .unwrap();
        assert_eq!(
            r.insert(t0, ok, &[0; FRAGMENT_SIZE], &mut NoGlobalCap),
            Ok(Reassembled::Duplicate)
        );
        let changed = FragmentHeader { count: 4, ..ok };
        assert!(
            r.insert(t0, changed, &[0; FRAGMENT_SIZE], &mut NoGlobalCap)
                .is_err()
        );
        let short_inner = FragmentHeader { index: 1, ..ok };
        assert!(
            r.insert(t0, short_inner, &[0; 10], &mut NoGlobalCap)
                .is_err()
        );
        let one = FragmentHeader {
            frag_id: 2,
            index: 0,
            count: 1,
        };
        assert!(r.insert(t0, one, &[0; 10], &mut NoGlobalCap).is_err());
    }

    proptest! {
        #[test]
        fn round_trip_any_order(len in (FRAGMENT_SIZE + 1)..(16 * 1024), seed in any::<u64>()) {
            let msg: Vec<u8> = (0..len).map(|i| (i as u64 ^ seed) as u8).collect();
            let mut frags: Vec<_> = split(&msg).unwrap().collect();
            // deterministic shuffle
            let mut s = seed;
            for i in (1..frags.len()).rev() {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                frags.swap(i, (s >> 33) as usize % (i + 1));
            }
            let mut r = Reassembler::new(server_limits());
            let now = Instant::now();
            let mut done = None;
            for (i, c, b) in frags {
                if let Reassembled::Complete(m) = r.insert(now, FragmentHeader { frag_id: 3, index: i, count: c }, b, &mut NoGlobalCap).unwrap() {
                    done = Some(m);
                }
            }
            prop_assert_eq!(done.unwrap(), msg);
        }

        #[test]
        fn hostile_fragments_never_panic_and_stay_bounded(
            ops in proptest::collection::vec((any::<u16>(), any::<u8>(), any::<u8>(), 0usize..1300), 0..200)
        ) {
            let lim = server_limits();
            let mut r = Reassembler::new(lim);
            let now = Instant::now();
            for (id, idx, count, len) in ops {
                let data = vec![0u8; len];
                let _ = r.insert(now, FragmentHeader { frag_id: id % 4, index: idx, count }, &data, &mut NoGlobalCap);
                prop_assert!(r.in_progress() <= lim.max_concurrent);
                prop_assert!(r.buffered_bytes() <= lim.max_concurrent * lim.max_message_bytes);
            }
        }
    }
}
