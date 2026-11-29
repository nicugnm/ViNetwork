// SPDX-License-Identifier: MIT OR Apache-2.0
//! Consumption of time-scoped EntityId blocks (contracts §2.5; ADR-0003 §D3; A5: only the cell manager grants them).
//!
//! A block issues ids for at most 10 s after its grant tick; the pool asks for the next block early (when the active
//! one is within 2 s of its deadline or below a quarter of its ids) so spawns never wait on the cell manager.

use std::collections::VecDeque;

use vn_types::{EntityId, EntityIdAllocator, EntityIdBlock, IdAllocError, NodeId, Tick, TickSpan};

/// No id could be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoId {
    /// No usable block: one was requested from the cell manager.
    #[error("no EntityId block available")]
    NoBlock,
}

/// Blocks held at once. `[INVENTED]`.
const MAX_BLOCKS: usize = 3;
/// Request a new block this long before the active one's deadline. `[INVENTED]`.
const LEAD: TickSpan = TickSpan::from_secs(2);
/// At most one request per this period. `[INVENTED]`.
const REQUEST_PERIOD: TickSpan = TickSpan::from_secs(1);

/// The node's EntityId pool.
#[derive(Debug, Clone)]
pub struct IdPool {
    node: NodeId,
    allocators: VecDeque<EntityIdAllocator>,
    last_request: Option<Tick>,
}

impl IdPool {
    /// An empty pool for `node`.
    pub fn new(node: NodeId) -> Self {
        Self {
            node,
            allocators: VecDeque::new(),
            last_request: None,
        }
    }

    /// Adds a block granted to this node; grants for other nodes or duplicates are ignored.
    pub fn add_block(&mut self, b: EntityIdBlock) -> bool {
        if b.node != self.node || self.allocators.iter().any(|a| a.block().index == b.index) {
            return false;
        }
        if self.allocators.len() >= MAX_BLOCKS {
            self.allocators.pop_front();
        }
        self.allocators.push_back(EntityIdAllocator::new(b));
        true
    }

    /// Issues an id at `now`, discarding exhausted or expired blocks.
    pub fn issue(&mut self, now: Tick) -> Result<EntityId, NoId> {
        while let Some(a) = self.allocators.front_mut() {
            match a.issue(now) {
                Ok(id) => return Ok(id),
                Err(IdAllocError::Exhausted | IdAllocError::WindowClosed { .. }) => {
                    self.allocators.pop_front();
                }
            }
        }
        Err(NoId::NoBlock)
    }

    /// True if a new block should be requested now (rate-limited); records the request.
    pub fn request_due(&mut self, now: Tick) -> bool {
        let usable = self.allocators.iter().any(|a| {
            a.block().may_issue_at(now.saturating_add(LEAD))
                && a.remaining() > vn_types::ENTITY_ID_BLOCK_SIZE / 4
        });
        if usable {
            return false;
        }
        if self
            .last_request
            .is_some_and(|t| now.checked_since(t).is_none_or(|d| d < REQUEST_PERIOD))
        {
            return false;
        }
        self.last_request = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_types::EntityIdBlockIndex;

    fn block(i: u64, node: u32, t: u64) -> EntityIdBlock {
        EntityIdBlock {
            index: EntityIdBlockIndex::new(i).unwrap(),
            node: NodeId::new(node),
            grant_tick: Tick::new(t),
        }
    }

    #[test]
    fn issues_within_window_and_requests_early() {
        let mut p = IdPool::new(NodeId::new(1));
        assert_eq!(p.issue(Tick::new(0)), Err(NoId::NoBlock));
        assert!(p.request_due(Tick::new(0)));
        assert!(!p.request_due(Tick::new(10)), "rate-limited");
        assert!(!p.add_block(block(3, 2, 0)), "another node's grant");
        assert!(p.add_block(block(3, 1, 0)));
        assert!(!p.add_block(block(3, 1, 0)), "duplicate");
        let a = p.issue(Tick::new(1)).unwrap();
        let b = p.issue(Tick::new(1)).unwrap();
        assert_eq!(b.get(), a.get() + 1);
        assert!(EntityIdBlockIndex::new(3).unwrap().contains(a));
        assert!(!p.request_due(Tick::new(30)));
        // 2 s before the 10 s deadline a new block is requested.
        assert!(p.request_due(Tick::new(8 * 30 + 1)));
        // After the window the block no longer issues.
        assert_eq!(p.issue(Tick::new(10 * 30)), Err(NoId::NoBlock));
    }
}
