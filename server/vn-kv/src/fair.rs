// SPDX-License-Identifier: MIT OR Apache-2.0
//! The group-commit scheduler: priority lanes first, then KV by deficit round robin (ADR-0008 §D7 "Fairness").
//!
//! Each batch takes, in order:
//!
//! 1. [`Lane::Control`], then [`Lane::Checkpoint`], then [`Lane::Meta`] (session, lock and audit records), FIFO
//!    each, up to the batch byte budget;
//! 2. KV writes by **deficit round robin per resource** with a 4 KiB quantum `[INVENTED]`, taking at most **50 %**
//!    of the batch bytes when any priority work was waiting at the start of the batch `[INVENTED]` (all of the rest
//!    when none was).
//!
//! So a hostile resource at its limits shares the KV half of a batch with every other active resource in proportion
//! to bytes, and can never delay a checkpoint by more than one batch. Every lane is bounded: a full lane refuses
//! at once (ADR-0008 §D7 "nothing queues without bound").
//!
//! The scheduler is deterministic and clock-free, so its fairness properties are unit- and property-tested; the
//! committer ([`crate::service`]) only adds the 2 ms batch window.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// DRR quantum `[INVENTED]` (ADR-0008 §D7: 4 KiB).
pub const QUANTUM: usize = 4096;
/// Default batch byte budget `[INVENTED]` (ADR-0008 §D2: a batch closes at 4 MiB).
pub const BATCH_BYTES: usize = 4 << 20;
/// Backstop on DRR passes per batch (items up to 4 MiB progress within it).
const MAX_PASSES: usize = 1024;

/// Priority lanes, served before KV, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lane {
    /// Control records (fence floors, membership, marks).
    Control,
    /// Checkpoint batches.
    Checkpoint,
    /// Session, lock and audit records.
    Meta,
}

const LANES: [Lane; 3] = [Lane::Control, Lane::Checkpoint, Lane::Meta];

/// An item with a byte cost.
pub trait Cost {
    /// Bytes this item adds to a batch.
    fn cost(&self) -> usize;
}

/// A lane or a resource queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("queue full")]
pub struct QueueFull;

#[derive(Debug)]
struct Flow<T> {
    queue: VecDeque<T>,
    deficit: usize,
}

/// Lanes plus per-key KV flows.
#[derive(Debug)]
pub struct FairQueue<K, T> {
    lanes: [VecDeque<T>; 3],
    lane_cap: usize,
    flows: HashMap<K, Flow<T>>,
    /// Round-robin order of active flows.
    active: VecDeque<K>,
    flow_cap: usize,
    kv_len: usize,
    /// The front of `active` was paused mid-turn by the end of a batch.
    interrupted: bool,
}

/// One batch taken from the queue.
#[derive(Debug)]
pub struct Batch<K, T> {
    /// Priority items in lane order.
    pub priority: Vec<(Lane, T)>,
    /// KV items with their flow key, in DRR order.
    pub kv: Vec<(K, T)>,
    /// Bytes of priority items.
    pub priority_bytes: usize,
    /// Bytes of KV items.
    pub kv_bytes: usize,
}

impl<K, T> Batch<K, T> {
    /// True if nothing was taken.
    pub fn is_empty(&self) -> bool {
        self.priority.is_empty() && self.kv.is_empty()
    }
}

impl<K: Clone + Eq + Hash, T: Cost> FairQueue<K, T> {
    /// A queue whose priority lanes hold `lane_cap` items each and whose KV flows hold `flow_cap` items each.
    pub fn new(lane_cap: usize, flow_cap: usize) -> Self {
        Self {
            lanes: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            lane_cap,
            flows: HashMap::new(),
            active: VecDeque::new(),
            flow_cap,
            kv_len: 0,
            interrupted: false,
        }
    }

    fn lane_mut(&mut self, lane: Lane) -> &mut VecDeque<T> {
        let [c, k, m] = &mut self.lanes;
        match lane {
            Lane::Control => c,
            Lane::Checkpoint => k,
            Lane::Meta => m,
        }
    }

    /// Queues a priority item.
    pub fn push_priority(&mut self, lane: Lane, item: T) -> Result<(), QueueFull> {
        let cap = self.lane_cap;
        let q = self.lane_mut(lane);
        if q.len() >= cap {
            return Err(QueueFull);
        }
        q.push_back(item);
        Ok(())
    }

    /// Queues a KV item on `key`'s flow.
    pub fn push_kv(&mut self, key: K, item: T) -> Result<(), QueueFull> {
        let cap = self.flow_cap;
        let flow = self.flows.entry(key.clone()).or_insert_with(|| Flow {
            queue: VecDeque::new(),
            deficit: 0,
        });
        if flow.queue.len() >= cap {
            return Err(QueueFull);
        }
        if flow.queue.is_empty() {
            self.active.push_back(key);
        }
        flow.queue.push_back(item);
        self.kv_len = self.kv_len.saturating_add(1);
        Ok(())
    }

    /// Items queued on `key`'s KV flow.
    pub fn flow_len(&self, key: &K) -> usize {
        self.flows.get(key).map_or(0, |f| f.queue.len())
    }

    /// Total items queued.
    pub fn len(&self) -> usize {
        self.lanes
            .iter()
            .map(VecDeque::len)
            .fold(self.kv_len, usize::saturating_add)
    }

    /// True if nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn priority_waiting(&self) -> bool {
        self.lanes.iter().any(|q| !q.is_empty())
    }

    /// Takes the next batch of at most `max_bytes` (at least one item if anything is queued).
    pub fn pop_batch(&mut self, max_bytes: usize) -> Batch<K, T> {
        let mut batch = Batch {
            priority: Vec::new(),
            kv: Vec::new(),
            priority_bytes: 0,
            kv_bytes: 0,
        };
        let others_waiting = self.priority_waiting();
        'lanes: for lane in LANES {
            loop {
                let q = self.lane_mut(lane);
                let Some(cost) = q.front().map(Cost::cost) else {
                    break;
                };
                let total = batch.priority_bytes.saturating_add(cost);
                if total > max_bytes && !batch.priority.is_empty() {
                    break 'lanes;
                }
                let Some(item) = q.pop_front() else { break };
                batch.priority_bytes = total;
                batch.priority.push((lane, item));
            }
        }
        let share = if others_waiting {
            max_bytes / 2
        } else {
            max_bytes
        };
        let kv_budget = share.min(max_bytes.saturating_sub(batch.priority_bytes));
        self.take_kv(&mut batch, kv_budget);
        batch
    }

    fn take_kv(&mut self, batch: &mut Batch<K, T>, budget: usize) {
        // Classic DRR, with the batch boundary as a pure pause: a flow interrupted because the batch's KV share was
        // used up resumes first in the next batch **without** a new quantum, keeping its exact deficit.
        //
        // Each pass gives every other active flow one quantum. A pass that takes nothing only happens while every
        // head item still exceeds its flow's deficit, and deficits grow by a quantum per pass, so the loop ends
        // after at most ceil(largest item / QUANTUM) idle passes; MAX_PASSES is a hard backstop.
        let mut resume = std::mem::take(&mut self.interrupted);
        let mut passes = 0usize;
        while !self.active.is_empty() && passes < MAX_PASSES {
            passes = passes.saturating_add(1);
            let rounds = self.active.len();
            for _ in 0..rounds {
                let Some(key) = self.active.pop_front() else {
                    return;
                };
                let Some(flow) = self.flows.get_mut(&key) else {
                    resume = false;
                    continue;
                };
                if !std::mem::take(&mut resume) {
                    flow.deficit = flow.deficit.saturating_add(QUANTUM);
                }
                while let Some(cost) = flow.queue.front().map(Cost::cost) {
                    if cost > flow.deficit {
                        break;
                    }
                    // Over the KV share: pause here. An item larger than the whole share still goes out alone in
                    // an otherwise empty batch, so oversized items progress.
                    if batch.kv_bytes.saturating_add(cost) > budget && !batch.is_empty() {
                        self.active.push_front(key);
                        self.interrupted = true;
                        return;
                    }
                    let Some(item) = flow.queue.pop_front() else {
                        break;
                    };
                    flow.deficit = flow.deficit.saturating_sub(cost);
                    batch.kv_bytes = batch.kv_bytes.saturating_add(cost);
                    batch.kv.push((key.clone(), item));
                    self.kv_len = self.kv_len.saturating_sub(1);
                }
                if flow.queue.is_empty() {
                    self.flows.remove(&key);
                } else {
                    self.active.push_back(key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Item(usize, u32);
    impl Cost for Item {
        fn cost(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn priority_first_then_kv() {
        let mut q: FairQueue<u8, Item> = FairQueue::new(16, 16);
        q.push_kv(1, Item(100, 1)).unwrap();
        q.push_priority(Lane::Meta, Item(10, 2)).unwrap();
        q.push_priority(Lane::Control, Item(10, 3)).unwrap();
        q.push_priority(Lane::Checkpoint, Item(10, 4)).unwrap();
        let b = q.pop_batch(1 << 20);
        let order: Vec<u32> = b.priority.iter().map(|(_, i)| i.1).collect();
        assert_eq!(order, vec![3, 4, 2]);
        assert_eq!(b.kv.len(), 1);
        assert!(q.is_empty());
    }

    #[test]
    fn kv_takes_at_most_half_when_others_wait() {
        let mut q: FairQueue<u8, Item> = FairQueue::new(64, 1024);
        for i in 0..1000 {
            q.push_kv(1, Item(1000, i)).unwrap();
        }
        q.push_priority(Lane::Checkpoint, Item(100, 0)).unwrap();
        let b = q.pop_batch(100_000);
        assert_eq!(b.priority.len(), 1);
        assert!(b.kv_bytes <= 50_000, "{}", b.kv_bytes);
        assert!(b.kv_bytes >= 45_000, "{}", b.kv_bytes);
        // Nothing else waiting: KV may fill the batch.
        let b = q.pop_batch(100_000);
        assert!(b.kv_bytes > 90_000, "{}", b.kv_bytes);
    }

    #[test]
    fn full_queues_refuse_at_once() {
        let mut q: FairQueue<u8, Item> = FairQueue::new(1, 2);
        q.push_priority(Lane::Control, Item(1, 0)).unwrap();
        assert_eq!(q.push_priority(Lane::Control, Item(1, 0)), Err(QueueFull));
        q.push_kv(7, Item(1, 0)).unwrap();
        q.push_kv(7, Item(1, 0)).unwrap();
        assert_eq!(q.push_kv(7, Item(1, 0)), Err(QueueFull));
        assert!(q.push_kv(8, Item(1, 0)).is_ok());
    }

    #[test]
    fn oversized_item_still_progresses() {
        let mut q: FairQueue<u8, Item> = FairQueue::new(4, 4);
        q.push_kv(1, Item(1 << 20, 9)).unwrap();
        let b = q.pop_batch(1000);
        assert_eq!(b.kv.len(), 1);
    }

    #[test]
    fn small_flow_is_not_starved_by_a_big_one() {
        let mut q: FairQueue<u8, Item> = FairQueue::new(4, 10_000);
        for i in 0..5000 {
            q.push_kv(1, Item(16 * 1024, i)).unwrap();
        }
        q.push_kv(2, Item(64, 0)).unwrap();
        let b = q.pop_batch(64 * 1024);
        assert!(
            b.kv.iter().any(|(k, _)| *k == 2),
            "polite flow served in the first batch"
        );
    }

    proptest! {
        /// Over many batches each backlogged flow's byte share is within one item plus one quantum of fair.
        #[test]
        fn drr_is_byte_fair(costs in proptest::collection::vec(1usize..16_384, 2..6)) {
            let mut q: FairQueue<usize, Item> = FairQueue::new(4, 100_000);
            for (k, c) in costs.iter().enumerate() {
                for i in 0..400 {
                    q.push_kv(k, Item(*c, i)).unwrap();
                }
            }
            let mut served = vec![0usize; costs.len()];
            for _ in 0..20 {
                let b = q.pop_batch(256 * 1024);
                for (k, it) in b.kv {
                    served[k] += it.0;
                }
            }
            let backlogged: Vec<usize> = (0..costs.len()).filter(|k| q.flow_len(k) > 0).collect();
            if backlogged.len() >= 2 {
                let max = backlogged.iter().map(|k| served[*k]).max().unwrap();
                let min = backlogged.iter().map(|k| served[*k]).min().unwrap();
                let slack = 2 * (16_384 + QUANTUM);
                prop_assert!(max - min <= slack, "served {:?} costs {:?}", served, costs);
            }
        }

        /// Every queued item is eventually returned exactly once, in FIFO order per flow.
        #[test]
        fn nothing_lost_or_reordered(ops in proptest::collection::vec((0u8..4, 1usize..20_000), 1..300)) {
            let mut q: FairQueue<u8, Item> = FairQueue::new(1000, 1000);
            for (i, (k, c)) in ops.iter().enumerate() {
                q.push_kv(*k, Item(*c, i as u32)).unwrap();
            }
            let mut seen: HashMap<u8, Vec<u32>> = HashMap::new();
            let mut n = 0;
            while !q.is_empty() {
                let b = q.pop_batch(64 * 1024);
                prop_assert!(!b.is_empty());
                for (k, it) in b.kv {
                    seen.entry(k).or_default().push(it.1);
                    n += 1;
                }
            }
            prop_assert_eq!(n, ops.len());
            for v in seen.values() {
                prop_assert!(v.windows(2).all(|w| w[0] < w[1]));
            }
        }
    }
}
