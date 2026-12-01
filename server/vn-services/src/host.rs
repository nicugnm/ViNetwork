// SPDX-License-Identifier: MIT OR Apache-2.0
//! The keyed-service host (role `services`, trust domain `script`; contracts rev 3 §3.1, §5.2, §5.4; ADR-0001 rev 4
//! §4 I1 "Service: per activation turn; the caller retries under the same CallId; VMs that ran in the turn
//! restart").
//!
//! - **One non-reentrant activation per key** on the partition holder; turns of a key run strictly one at a time,
//!   in arrival order ("one turn per key", §5.2); keys are served round-robin.
//! - **Leases:** a call runs only while this node holds the partition at the epoch the sender routed with (B7);
//!   losing a lease (revocation, self-fence after 4 s without heartbeat ack) discards that partition's activations
//!   and answers their queued calls `NotHolder`.
//! - **At-least-once with dedupe (P3):** a retry of a completed call gets the cached result; a retry of a queued
//!   call is attached to it. The cache is in memory, bounded, 10 min `[INVENTED]`; TODO(M2): the ≥24 h durable
//!   dedupe of P3 via the store/KV.
//! - **Deadline:** a call whose 20 s deadline passed before its turn starts is answered `DeadlineExceeded`
//!   without running ("then no turn commits").
//! - **Containment (I1):** a panicking turn becomes `Faulted`, the activation is discarded (rebuilt fresh on the next
//!   call) and other keys keep running.
//!
//! Sans-I/O: the services child feeds calls from the bus and drives [`ServiceHost::run`] from its executor loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use vn_types::{LeaseEpoch, NodeId, Role};

use crate::call::{CallId, CallResult, Completion, Dedupe, ServiceCall, ServiceError};
use crate::lease::{LeaseError, LeaseTable, PartitionLease};
use crate::partition::{MAX_KEY, PartitionId, ServiceName, partition_of};
use crate::registry::{Activation, ServiceRegistry, TurnContext};

/// Host tunables (`[INVENTED]` defaults).
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// This node.
    pub node: NodeId,
    /// Self-fence after this long without a heartbeat ack (contracts §5.4: 4 s).
    pub fence_after: Duration,
    /// Completed calls remembered for dedupe.
    pub dedupe_capacity: usize,
    /// How long.
    pub dedupe_ttl: Duration,
    /// Live activations.
    pub max_activations: usize,
    /// Idle activations are evicted after this long.
    pub idle_eviction: Duration,
    /// Calls queued across all keys.
    pub max_queued: usize,
}

impl HostConfig {
    /// Defaults for `node`.
    pub fn new(node: NodeId) -> Self {
        Self {
            node,
            fence_after: Duration::from_secs(4),
            dedupe_capacity: 100_000,
            dedupe_ttl: Duration::from_secs(600),
            max_activations: 100_000,
            idle_eviction: Duration::from_secs(300),
            max_queued: 100_000,
        }
    }
}

/// What `submit` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    /// Queued; a [`Completion`] follows.
    Queued,
    /// A retry of a queued call: the original's completion answers it.
    InFlight,
    /// Answered at once: a dedupe hit or a refusal.
    Done(CallResult),
}

/// Counters.
#[derive(Debug, Default, Clone)]
pub struct HostStats {
    /// Turns run.
    pub turns: u64,
    /// Turns that panicked.
    pub faults: u64,
    /// Calls past their deadline at turn start.
    pub deadline_misses: u64,
    /// Dedupe hits.
    pub dedupe_hits: u64,
    /// Calls refused at submit.
    pub refused: u64,
}

struct Slot {
    act: Option<Box<dyn Activation>>,
    partition: PartitionId,
    mailbox: VecDeque<ServiceCall>,
    last_used: Instant,
    scheduled: bool,
}

/// The host.
pub struct ServiceHost {
    cfg: HostConfig,
    registry: ServiceRegistry,
    leases: LeaseTable,
    slots: HashMap<(ServiceName, Vec<u8>), Slot>,
    ready: VecDeque<(ServiceName, Vec<u8>)>,
    dedupe: Dedupe,
    inflight: HashSet<CallId>,
    queued: usize,
    completions: Vec<Completion>,
    stats: HostStats,
}

impl core::fmt::Debug for ServiceHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceHost")
            .field("node", &self.cfg.node)
            .field("services", &self.registry)
            .field("leases", &self.leases.len())
            .field("activations", &self.slots.len())
            .field("queued", &self.queued)
            .finish_non_exhaustive()
    }
}

impl ServiceHost {
    /// A host with `registry`, holding no leases yet.
    pub fn new(cfg: HostConfig, registry: ServiceRegistry) -> Self {
        Self {
            leases: LeaseTable::new(cfg.node, cfg.fence_after),
            registry,
            slots: HashMap::new(),
            ready: VecDeque::new(),
            dedupe: Dedupe::new(cfg.dedupe_capacity, cfg.dedupe_ttl),
            inflight: HashSet::new(),
            queued: 0,
            completions: Vec::new(),
            stats: HostStats::default(),
            cfg,
        }
    }

    /// Counters.
    pub fn stats(&self) -> &HostStats {
        &self.stats
    }

    /// The registry.
    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }

    /// Leases held.
    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    /// Live activations.
    pub fn activations(&self) -> usize {
        self.slots.len()
    }

    /// Takes finished calls.
    pub fn take_completions(&mut self) -> Vec<Completion> {
        std::mem::take(&mut self.completions)
    }

    /// A partition lease grant from `issuer` (only the cell manager, B11).
    pub fn on_grant(
        &mut self,
        lease: &PartitionLease,
        issuer: Role,
        now: Instant,
    ) -> Result<(), LeaseError> {
        if !self
            .registry
            .get(&lease.service)
            .is_some_and(|f| lease.partition.0 < f.spec().partitions)
        {
            // Not a service this host runs, or outside its P: refuse as a wrong holder.
            return Err(LeaseError::WrongHolder);
        }
        let had = self.leases.held(&lease.service, lease.partition);
        self.leases.grant(lease, issuer, now)?;
        if had.is_some() {
            // Re-granted at a higher epoch (e.g. after a cm restart, A4-style): state may be stale; start fresh.
            self.drop_partition(&lease.service, lease.partition);
        }
        Ok(())
    }

    /// A revocation.
    pub fn on_revoke(
        &mut self,
        service: &ServiceName,
        partition: PartitionId,
        lease_epoch: LeaseEpoch,
        issuer: Role,
    ) {
        if self.leases.revoke(service, partition, lease_epoch, issuer) {
            self.drop_partition(service, partition);
        }
    }

    /// The cell manager acknowledged this node's heartbeat.
    pub fn on_heartbeat_ack(&mut self, now: Instant) {
        self.leases.heartbeat_ack(now);
    }

    fn complete(&mut self, call_id: CallId, result: CallResult, now: Instant, cache: bool) {
        self.inflight.remove(&call_id);
        if cache {
            self.dedupe.insert(call_id, result.clone(), now);
        }
        self.completions.push(Completion { call_id, result });
    }

    /// Remembered completed calls and the dedupe eviction watermark (UUIDv7 ms).
    pub fn dedupe_state(&self) -> (usize, u64) {
        self.dedupe.state()
    }

    fn drop_partition(&mut self, service: &ServiceName, partition: PartitionId) {
        let keys: Vec<(ServiceName, Vec<u8>)> = self
            .slots
            .iter()
            .filter(|((s, _), slot)| s == service && slot.partition == partition)
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(slot) = self.slots.remove(&k) {
                for call in slot.mailbox {
                    self.queued = self.queued.saturating_sub(1);
                    self.inflight.remove(&call.call_id);
                    self.completions.push(Completion {
                        call_id: call.call_id,
                        result: Err(ServiceError::NotHolder { partition }),
                    });
                }
            }
        }
        self.ready.retain(|(s, key)| {
            !(s == service && partition_matches(&self.slots, s, key, partition))
        });
    }

    /// Submits a call (from the bus, already role- and domain-checked by `vn-bus`, B4).
    pub fn submit(&mut self, call: ServiceCall, now: Instant) -> Submitted {
        if let Some(r) = self.dedupe.get(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::Done(r.clone());
        }
        if self.inflight.contains(&call.call_id) {
            self.stats.dedupe_hits = self.stats.dedupe_hits.saturating_add(1);
            return Submitted::InFlight;
        }
        if call.attempt >= 1 {
            // A retry of a call this host does not know: its first attempt may have run before a restart (P3).
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Submitted::Done(Err(ServiceError::UnknownRetry));
        }
        if self.dedupe.behind(&call.call_id) {
            // Possibly ran and was evicted from the table: refused, never applied twice (P3).
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Submitted::Done(Err(ServiceError::BehindDedupeWatermark));
        }
        if self.dedupe.full_with(self.inflight.len().saturating_add(1)) {
            // A full table refuses new calls instead of evicting a remembered result (P3).
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        match self.check(&call, now) {
            Ok(partition) => self.enqueue(call, partition, now),
            Err(e) => {
                self.stats.refused = self.stats.refused.saturating_add(1);
                Submitted::Done(Err(e))
            }
        }
    }

    fn check(&self, call: &ServiceCall, now: Instant) -> Result<PartitionId, ServiceError> {
        let f = self
            .registry
            .get(&call.service)
            .ok_or(ServiceError::UnknownService)?;
        let spec = f.spec();
        let method = spec
            .method(&call.method)
            .ok_or(ServiceError::UnknownMethod)?;
        if !method.callers.allows(call.caller.kind) {
            return Err(ServiceError::CallerNotAllowed);
        }
        if call.key.len() > MAX_KEY || call.args.len() > spec.max_args {
            return Err(ServiceError::TooLarge);
        }
        let partition = partition_of(&call.service, &call.key, spec.partitions);
        if partition != call.partition {
            return Err(ServiceError::WrongPartition);
        }
        match self.leases.held(&call.service, partition) {
            None => return Err(ServiceError::NotHolder { partition }),
            Some(e) if e != call.lease_epoch => return Err(ServiceError::StaleLease),
            Some(_) => {}
        }
        if now >= call.deadline {
            return Err(ServiceError::DeadlineExceeded);
        }
        Ok(partition)
    }

    fn enqueue(&mut self, call: ServiceCall, partition: PartitionId, now: Instant) -> Submitted {
        if self.queued >= self.cfg.max_queued {
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        let key = (call.service.clone(), call.key.clone());
        if !self.slots.contains_key(&key) && self.slots.len() >= self.cfg.max_activations {
            self.evict_idle(now, true);
            if self.slots.len() >= self.cfg.max_activations {
                self.stats.refused = self.stats.refused.saturating_add(1);
                return Submitted::Done(Err(ServiceError::Overloaded));
            }
        }
        let mailbox_cap = self
            .registry
            .get(&call.service)
            .map_or(1, |f| f.spec().mailbox);
        let slot = self.slots.entry(key.clone()).or_insert_with(|| Slot {
            act: None,
            partition,
            mailbox: VecDeque::new(),
            last_used: now,
            scheduled: false,
        });
        if slot.mailbox.len() >= mailbox_cap {
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Submitted::Done(Err(ServiceError::Overloaded));
        }
        self.inflight.insert(call.call_id);
        slot.mailbox.push_back(call);
        self.queued = self.queued.saturating_add(1);
        if !slot.scheduled {
            slot.scheduled = true;
            self.ready.push_back(key);
        }
        Submitted::Queued
    }

    /// Runs up to `max_turns` turns, one per ready key in round-robin order. Returns the turns run.
    pub fn run(&mut self, now: Instant, max_turns: usize) -> usize {
        let mut turns = 0usize;
        while turns < max_turns {
            let Some(key) = self.ready.pop_front() else {
                break;
            };
            let Some(slot) = self.slots.get_mut(&key) else {
                continue;
            };
            let Some(call) = slot.mailbox.pop_front() else {
                slot.scheduled = false;
                continue;
            };
            self.queued = self.queued.saturating_sub(1);
            let partition = slot.partition;
            // Requeue the key behind the others if more calls wait (fairness), else unschedule.
            if slot.mailbox.is_empty() {
                slot.scheduled = false;
            } else {
                self.ready.push_back(key.clone());
            }
            if now >= call.deadline {
                self.stats.deadline_misses = self.stats.deadline_misses.saturating_add(1);
                self.complete(
                    call.call_id,
                    Err(ServiceError::DeadlineExceeded),
                    now,
                    false,
                );
                continue;
            }
            match self.leases.held(&call.service, partition) {
                Some(e) if e == call.lease_epoch => {}
                _ => {
                    self.complete(
                        call.call_id,
                        Err(ServiceError::NotHolder { partition }),
                        now,
                        false,
                    );
                    continue;
                }
            }
            let Some(factory) = self.registry.get(&call.service).cloned() else {
                self.complete(call.call_id, Err(ServiceError::UnknownService), now, false);
                continue;
            };
            let Some(slot) = self.slots.get_mut(&key) else {
                continue;
            };
            let act = slot.act.get_or_insert_with(|| factory.activate(&call.key));
            slot.last_used = now;
            let ctx = TurnContext {
                key: &call.key,
                caller: &call.caller,
                call_id: call.call_id,
                partition,
            };
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                act.turn(&ctx, &call.method, &call.args)
            }));
            turns = turns.saturating_add(1);
            self.stats.turns = self.stats.turns.saturating_add(1);
            match outcome {
                Ok(result) => {
                    // Committed turns (success or application error) are cached for dedupe.
                    self.complete(call.call_id, result, now, true);
                }
                Err(_) => {
                    self.stats.faults = self.stats.faults.saturating_add(1);
                    tracing::warn!(target: "vn::services", service = %call.service, "turn panicked; activation discarded");
                    if let Some(slot) = self.slots.get_mut(&key) {
                        slot.act = None; // the VM restarts through activation on the next call (A6-style)
                    }
                    self.complete(call.call_id, Err(ServiceError::Faulted), now, false);
                }
            }
        }
        turns
    }

    fn evict_idle(&mut self, now: Instant, force_one: bool) {
        let idle = self.cfg.idle_eviction;
        let mut victims: Vec<(ServiceName, Vec<u8>)> = self
            .slots
            .iter()
            .filter(|(_, s)| {
                s.mailbox.is_empty() && now.saturating_duration_since(s.last_used) >= idle
            })
            .map(|(k, _)| k.clone())
            .collect();
        if victims.is_empty()
            && force_one
            && let Some((k, _)) = self
                .slots
                .iter()
                .filter(|(_, s)| s.mailbox.is_empty())
                .min_by_key(|(_, s)| s.last_used)
        {
            victims.push(k.clone());
        }
        for k in victims {
            self.slots.remove(&k);
        }
    }

    /// Periodic maintenance: self-fence check, idle eviction, dedupe expiry.
    pub fn tick(&mut self, now: Instant) {
        for (service, partition) in self.leases.check(now) {
            self.drop_partition(&service, partition);
        }
        self.evict_idle(now, false);
        self.dedupe.expire(now);
    }
}

fn partition_matches(
    slots: &HashMap<(ServiceName, Vec<u8>), Slot>,
    service: &ServiceName,
    key: &[u8],
    partition: PartitionId,
) -> bool {
    slots
        .get(&(service.clone(), key.to_vec()))
        .is_none_or(|s| s.partition == partition)
}
