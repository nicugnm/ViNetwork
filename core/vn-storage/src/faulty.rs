// SPDX-License-Identifier: MIT OR Apache-2.0
//! A fault-injecting redb [`redb::StorageBackend`] (ADR-0008 §D10 crash suite, K5).
//!
//! The backend models a disk that honours fsync:
//! - reads see every write issued so far (the page cache);
//! - `sync_data` makes everything written so far durable;
//! - a **kill** (after a chosen number of backend operations) makes every later operation fail, like a dead
//!   process; [`FaultyBackend::crash_image`] then returns what survives: the durable image plus an arbitrary subset
//!   of the unsynced writes, each possibly **torn** at 4 KiB granularity (sectors of one write land independently);
//! - an **fsync failure** makes `sync_data` fail once.
//!
//! It never decides correctness itself; tests reopen the image with redb and check that every acknowledged commit
//! survived and that no record fails its envelope tag.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use redb::{BackendError, StorageBackend};

/// Torn-write granularity (one page of a typical NVMe/SSD; `[ASSUMED]` 4 KiB atomic sectors are not relied on).
pub const TEAR_UNIT: usize = 4096;

/// Which faults to inject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FaultPlan {
    /// Kill the "process" after this many mutating backend operations (`write`, `set_len`, `sync_data`).
    pub kill_after_ops: Option<u64>,
    /// Make the n-th `sync_data` call (1-based) fail.
    pub fail_sync_number: Option<u64>,
}

#[derive(Debug, Clone)]
enum Pending {
    Write { offset: u64, data: Vec<u8> },
    SetLen(u64),
}

#[derive(Debug, Default)]
struct State {
    durable: Vec<u8>,
    current: Vec<u8>,
    pending: Vec<Pending>,
    mutating_ops: u64,
    syncs: u64,
    dead: bool,
    plan: FaultPlan,
}

/// The fault-injecting backend. Cloning yields another handle on the same "disk".
#[derive(Debug, Clone, Default)]
pub struct FaultyBackend {
    state: Arc<Mutex<State>>,
}

fn io_err(msg: &'static str) -> BackendError {
    BackendError::Io(std::io::Error::other(msg))
}

/// splitmix64: a tiny deterministic generator so crash images are reproducible from a seed.
#[derive(Debug, Clone)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    /// A generator seeded with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }
    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// A value in `0..bound` (`bound > 0`), or 0 when `bound == 0`.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64().checked_rem(bound).unwrap_or(0)
    }
    /// True with probability 1/2.
    pub fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

fn to_usize(v: u64) -> Result<usize, BackendError> {
    usize::try_from(v).map_err(|_| io_err("offset does not fit usize"))
}

fn write_into(buf: &mut Vec<u8>, offset: usize, data: &[u8]) {
    let end = offset.saturating_add(data.len());
    if buf.len() < end {
        buf.resize(end, 0);
    }
    if let Some(dst) = buf.get_mut(offset..end) {
        dst.copy_from_slice(data);
    }
}

impl FaultyBackend {
    /// An empty disk with `plan`.
    pub fn new(plan: FaultPlan) -> Self {
        let b = Self::default();
        b.lock().plan = plan;
        b
    }

    /// A disk whose content is `image` (all durable), with `plan`.
    pub fn from_image(image: Vec<u8>, plan: FaultPlan) -> Self {
        let b = Self::new(plan);
        {
            let mut st = b.lock();
            st.durable = image.clone();
            st.current = image;
        }
        b
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True once the kill fired.
    pub fn is_dead(&self) -> bool {
        self.lock().dead
    }

    /// Makes the next `sync_data` call fail (an fsync error), counting from now.
    pub fn fail_next_sync(&self) {
        let mut st = self.lock();
        st.plan.fail_sync_number = Some(st.syncs.saturating_add(1));
    }

    /// Kills the process now (every later operation fails).
    pub fn kill(&self) {
        self.lock().dead = true;
    }

    /// Mutating operations seen so far.
    pub fn mutating_ops(&self) -> u64 {
        self.lock().mutating_ops
    }

    /// Successful `sync_data` calls so far.
    pub fn syncs(&self) -> u64 {
        self.lock().syncs
    }

    /// The bytes that survive a crash now: the durable image plus a random subset of unsynced writes, torn at
    /// [`TEAR_UNIT`], chosen by `seed`.
    pub fn crash_image(&self, seed: u64) -> Vec<u8> {
        let st = self.lock();
        let mut rng = SplitMix64::new(seed);
        let mut image = st.durable.clone();
        for p in &st.pending {
            if !rng.coin() {
                continue;
            }
            match p {
                Pending::SetLen(len) => {
                    if let Ok(len) = usize::try_from(*len) {
                        image.resize(len, 0);
                    }
                }
                Pending::Write { offset, data } => {
                    let Ok(base) = usize::try_from(*offset) else {
                        continue;
                    };
                    let mut start = 0usize;
                    while start < data.len() {
                        let end = start.saturating_add(TEAR_UNIT).min(data.len());
                        if rng.coin()
                            && let Some(chunk) = data.get(start..end)
                        {
                            write_into(&mut image, base.saturating_add(start), chunk);
                        }
                        start = end;
                    }
                }
            }
        }
        image
    }

    /// The durable image only (what a clean power cut right now leaves).
    pub fn durable_image(&self) -> Vec<u8> {
        self.lock().durable.clone()
    }

    fn mutating(&self) -> Result<MutexGuard<'_, State>, BackendError> {
        let mut st = self.lock();
        if st.dead {
            return Err(io_err("process killed (fault injection)"));
        }
        st.mutating_ops = st.mutating_ops.saturating_add(1);
        if let Some(k) = st.plan.kill_after_ops
            && st.mutating_ops > k
        {
            st.dead = true;
            return Err(io_err("process killed (fault injection)"));
        }
        Ok(st)
    }
}

impl StorageBackend for FaultyBackend {
    fn len(&self) -> Result<u64, BackendError> {
        let st = self.lock();
        if st.dead {
            return Err(io_err("process killed (fault injection)"));
        }
        u64::try_from(st.current.len()).map_err(|_| io_err("length does not fit u64"))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let st = self.lock();
        if st.dead {
            return Err(io_err("process killed (fault injection)"));
        }
        let start = to_usize(offset)?;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| io_err("read range overflows"))?;
        let src = st.current.get(start..end).ok_or_else(|| {
            BackendError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
        })?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut st = self.mutating()?;
        let n = to_usize(len)?;
        st.current.resize(n, 0);
        st.pending.push(Pending::SetLen(len));
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        let mut st = self.mutating()?;
        let number = st.syncs.saturating_add(1);
        if st.plan.fail_sync_number == Some(number) {
            // A failed fsync: nothing becomes durable, and (like Linux) the dirty pages may be gone.
            st.syncs = number;
            return Err(io_err("injected fsync failure"));
        }
        st.syncs = number;
        st.durable = st.current.clone();
        st.pending.clear();
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut st = self.mutating()?;
        let start = to_usize(offset)?;
        write_into(&mut st.current, start, data);
        st.pending.push(Pending::Write {
            offset,
            data: data.to_vec(),
        });
        Ok(())
    }
}
