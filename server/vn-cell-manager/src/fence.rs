// SPDX-License-Identifier: MIT OR Apache-2.0
//! # The fenced-lease authority host (P4)
//!
//! Contracts §5.4: "The cell manager is the single authority for cell, partition and fenced leases"; P4: a fenced
//! operation is admitted "at one linearization point in the lease authority"; the ConsensusLog records fenced-lease
//! grants, never renewals.
//!
//! The authority's state machine is `vn_services::fence::LeaseAuthority` (sans-I/O). B2 and the trust-domain lint
//! forbid this crate (core domain, role `cell-manager`) from linking `vn-services` (script domain, role `services`),
//! so the cell manager hosts it through the object-safe [`FenceAuthority`] trait, in bus wire types; `vn-server`
//! (the only crate that combines roles) implements it with a thin adapter over `LeaseAuthority` (reference adapter
//! with tests: `tests/common/fence_bridge.rs`).
//!
//! What the host ([`crate::bus::CmBus`]) does around the authority:
//!
//! | Duty | How |
//! |---|---|
//! | partitions | grants all P `vn.leases/authority` partitions to the authority in this process at start (one log entry), each at a bumped lease epoch; re-grants any partition the authority stops serving (a refused append), rebuilt from its journal |
//! | journal (`JournalSink`) | every [`FenceWrite`] is a conditional ConsensusLog append ([`crate::manager::CellManager::fence_append`]): committed only while the partition is still at the write's lease epoch; the verdict goes back through [`FenceAuthority::journaled`] |
//! | requests | `FenceCheck`, `LeaseMutate`, `LeaseLookup`, `LeaseHolderCheck` from the bus (authorized by role and, for lease calls, resource assignment); mutations that wait for the journal are answered when it commits |
//! | upkeep | [`FenceAuthority::tick`] once per second; journal compaction of partitions past a soft size |
//! | placer | [`crate::bus::CmBus::placer_moved`] in the same step as the placer moves a whole holder component (M4; no placer exists before) |
//!
//! Time: [`FenceNow::mono`] is the local monotonic clock, [`FenceNow::world_ms`] the cluster timeline's tick-derived
//! milliseconds (never the wall clock; it never runs back, also across cell-manager restarts).

use std::time::Instant;

use vn_bus::msg::{
    FenceCheck, FenceVerdict, HolderVerdict, LeaseLookupOutcome, LeaseMutate, LeaseOutcome,
    ScopedLeaseKey,
};
use vn_types::{EntityId, LeaseEpoch, SpaceRef};

/// "Now" for one authority call.
#[derive(Debug, Clone, Copy)]
pub struct FenceNow {
    /// Local monotonic time (TTLs, expiries, cooldowns).
    pub mono: Instant,
    /// World time in ms on the cluster timeline (journaled grant and release times).
    pub world_ms: u64,
}

/// A journal write the host makes durable, conditional on the partition still being at `partition_epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceWrite {
    /// The authority's ticket, acknowledged through [`FenceAuthority::journaled`].
    pub ticket: u64,
    /// The key's partition.
    pub partition: u16,
    /// The partition lease epoch the write is conditional on.
    pub partition_epoch: LeaseEpoch,
    /// The record bytes (the authority's own layout, ≤ [`crate::state::MAX_FENCE_RECORD`]).
    pub record: Vec<u8>,
}

/// The fenced-lease authority as the cell manager hosts it (object-safe, sans-I/O, owned by one lock: every call
/// is one step at the linearization point). Implemented in `vn-server` over `vn_services::fence::LeaseAuthority`.
pub trait FenceAuthority: Send + 'static {
    /// P of `vn.leases/authority` (fixed at first deploy; the host grants partitions `0..P`).
    fn partition_count(&self) -> u16;
    /// The host granted `partition` at `lease_epoch`: serve it, rebuilt from its journal `records` (log order).
    /// False if the grant is older than the journal (the host logs it and re-grants later).
    fn on_partition_grant(
        &mut self,
        partition: u16,
        lease_epoch: LeaseEpoch,
        records: &[Vec<u8>],
        now: FenceNow,
    ) -> bool;
    /// Partitions served now, with their lease epochs.
    fn served(&self) -> Vec<(u16, LeaseEpoch)>;
    /// A mutation: answered now (`Some`) or once its journal write is acknowledged (`None`; the answer comes from
    /// [`Self::take_answers`]).
    fn submit(&mut self, m: &LeaseMutate, now: FenceNow) -> Option<LeaseOutcome>;
    /// Journal writes to make durable, in order.
    fn take_journal(&mut self) -> Vec<FenceWrite>;
    /// The log's verdict on a write (`true` = committed). A refused write stops the partition (re-granted later).
    fn journaled(&mut self, ticket: u64, committed: bool, now: FenceNow);
    /// Answers completed since the last call: (CallId bytes, outcome).
    fn take_answers(&mut self) -> Vec<([u8; 16], LeaseOutcome)>;
    /// The admission check of a fenced operation (a linearizable read). A lease past its deadline answers
    /// `Unavailable` until its expiry is journaled (W6code-12); the check may queue that write, so the host drains
    /// [`Self::take_journal`] after it.
    fn admit(&mut self, check: &FenceCheck, now: FenceNow) -> FenceVerdict;
    /// `leases.view` (`Unavailable` for a lease past its deadline whose expiry is not journaled yet).
    fn lookup(&self, key: &ScopedLeaseKey, now: FenceNow) -> LeaseLookupOutcome;
    /// The re-check of a recovered entity copy (may queue an expiry write, as [`Self::admit`]).
    fn holder_check(&mut self, entity: EntityId, space: SpaceRef, now: FenceNow) -> HolderVerdict;
    /// The placer moved `entities` (a whole holder component) to `to`.
    fn placer_moved(&mut self, entities: &[EntityId], to: SpaceRef, now: FenceNow);
    /// Periodic upkeep (expiries: journaled, so a cell-manager restart never brings an expired lease back; cooldowns,
    /// dedupe retention).
    fn tick(&mut self, now: FenceNow);
    /// Journal compaction: of a partition's `records` (log order), which to keep (`true`) at world time
    /// `now_world_ms`. The kept records must rebuild the same state. The default keeps everything.
    fn compact(&self, records: &[Vec<u8>], now_world_ms: u64) -> Vec<bool> {
        let _ = now_world_ms;
        vec![true; records.len()]
    }
}
