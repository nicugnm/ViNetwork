// SPDX-License-Identifier: MIT OR Apache-2.0
//! The store's bus endpoint (ADR-0008 §D4; contracts §3.3 B4, C3, C6): checkpoint writes and recovers from cell
//! workers, last-batch reads from the cell manager, and the partition map and id-block grants it follows.
//!
//! - **Writer identity** is the link's certificate (B4); the bus already checked that the writer presents its
//!   current lease and that the batch names the same `(cell, lease_epoch)` and writer as the frame.
//! - **Validation** is [`crate::checkpoint::validate_batch`]: the store's lease, floor, stamp and clock checks,
//!   then `vn_repl::validate_batch` (C6) with signatures checked against the peers' certificate keys.
//! - The partition map arrives as `PartitionMapDelta` into a [`MapMirror`] (the bus's lease view) and the
//!   [`crate::partition::ControlView`] (leases with bounds and history); id grants as `EntityIdBlockNotice`.
//! - **Cluster time (W3code-1).** Acceptance rests on the lease (holder, epoch, fence floor) and on stamp order;
//!   the only clock check is the future-tick bound, and it reads the store's tick on the cluster timeline: the clock
//!   the host passes (derived from the cell manager's published epoch, never the wall clock), never behind the
//!   highest frame tick the cell manager sent this store (plus the local monotonic time since). A store whose own
//!   clock lags the cell manager's therefore never refuses honest writers that follow the cell manager.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::watch;
use vn_bus::msg::{
    BusErrorCode, CheckpointLatest, CheckpointLatestResult, CheckpointRecover, CheckpointRecovered,
    CheckpointWrite, CheckpointWriteResult, MapChange, PartitionMapDelta, SessionRecord,
    WriteOutcome,
};
use vn_bus::{Bus, BusMessage, Inbound, Inbox, MapMirror, PeerKeys, SendMeta};
use vn_repl::{DecisionId, Digest32, Signature64};
use vn_types::{BoundedString, CellId, EntityId, NodeId, Role, Tick};

use crate::checkpoint::{Aabb, LeaseView, LinkVerifier, Rejection};
use crate::partition::{CheckpointError, Store};

/// Default A3 dilation the store applies when the map does not carry one (H at the fastest class, 125 m).
pub const DEFAULT_DILATION_M: f32 = 125.0;
/// Requests handled concurrently (checkpoint writes and recovers, session records) `[INVENTED]`; above it the
/// store answers `Busy` and the writer retries (C3 keeps its Offer copies meanwhile).
pub const MAX_INFLIGHT: usize = 1024;

/// The production [`LinkVerifier`]: node signatures with the certificate keys peers authenticated with, cell-manager
/// signatures with the cell manager's certificate key.
#[derive(Debug, Clone)]
pub struct CertLinks {
    keys: PeerKeys,
    cell_manager: NodeId,
}

impl CertLinks {
    /// Verifies with `keys` (the store bus's peer keys); `cell_manager` signs Resolves.
    pub fn new(keys: PeerKeys, cell_manager: NodeId) -> Self {
        Self { keys, cell_manager }
    }
}

impl LinkVerifier for CertLinks {
    fn node_signed(&self, node: NodeId, digest: &Digest32, sig: &Signature64) -> bool {
        self.keys
            .get(node)
            .is_some_and(|k| vn_repl::authority::ed25519::verify(&k, digest, sig))
    }
    fn cm_signed(&self, digest: &Digest32, sig: &Signature64) -> bool {
        self.keys
            .get(self.cell_manager)
            .is_some_and(|k| vn_repl::authority::ed25519::verify(&k, digest, sig))
    }
    fn decision(&self, _decision: DecisionId, _entity: EntityId, _cell: CellId) -> bool {
        // M1 has no Space changes or teleports, so the cm decision stream is empty (as in the cell worker).
        // TODO(M2): the cm's signed decision stream (contracts A3 (ii); ADR-0003 §D3).
        false
    }
}

/// Counters of the store service.
#[derive(Debug, Default)]
pub struct ServiceStats {
    /// Batches acknowledged.
    pub written: std::sync::atomic::AtomicU64,
    /// Batches refused (any reason).
    pub refused: std::sync::atomic::AtomicU64,
    /// Recovers served.
    pub recovered: std::sync::atomic::AtomicU64,
    /// Session records persisted.
    pub sessions: std::sync::atomic::AtomicU64,
}

/// The store's bus endpoint.
pub struct StoreService {
    store: Arc<Store>,
    bus: Bus,
    mirror: Arc<MapMirror>,
    links: Arc<dyn LinkVerifier>,
    now: Arc<dyn Fn() -> Tick + Send + Sync>,
    /// The cell manager's timeline as observed here: its highest frame tick and the local instant it arrived.
    reference: Mutex<Option<(Tick, Instant)>>,
    cell_manager: NodeId,
    dilation_m: f32,
    stats: Arc<ServiceStats>,
    inflight: Arc<tokio::sync::Semaphore>,
}

impl core::fmt::Debug for StoreService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoreService")
            .field("node", &self.bus.local().node())
            .finish_non_exhaustive()
    }
}

fn reason(s: &str) -> BoundedString<256> {
    BoundedString::try_from(s.get(..s.len().min(256)).unwrap_or("")).unwrap_or_default()
}

impl StoreService {
    /// A service for `store` on `bus` (whose lease view must be `mirror`); `now` is the world tick clock.
    pub fn new(
        store: Arc<Store>,
        bus: Bus,
        mirror: Arc<MapMirror>,
        links: Arc<dyn LinkVerifier>,
        cell_manager: NodeId,
        now: Arc<dyn Fn() -> Tick + Send + Sync>,
    ) -> Self {
        Self {
            store,
            bus,
            mirror,
            links,
            now,
            reference: Mutex::new(None),
            cell_manager,
            dilation_m: DEFAULT_DILATION_M,
            stats: Arc::new(ServiceStats::default()),
            inflight: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT)),
        }
    }

    /// Counters.
    pub fn stats(&self) -> Arc<ServiceStats> {
        Arc::clone(&self.stats)
    }

    /// This store's tick on the cluster timeline: the host's clock, never behind the cell manager's timeline as
    /// observed from its frames (W3code-1).
    pub fn now(&self) -> Tick {
        let own = (self.now)();
        let reference = *self
            .reference
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match reference {
            Some((tick, at)) => own.max(Tick::from_elapsed(
                tick.start_offset().saturating_add(at.elapsed()),
            )),
            None => own,
        }
    }

    /// A frame from the cell manager carried `tick` (its timeline when it sent the frame): raises the reference if
    /// it is ahead of what this store reads now. Only the configured cell manager's frames count.
    pub fn observe_cell_manager(&self, tick: Tick) {
        let arrived = Instant::now();
        let mut r = self
            .reference
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = match *r {
            Some((t, at)) => Tick::from_elapsed(
                t.start_offset()
                    .saturating_add(arrived.saturating_duration_since(at)),
            ),
            None => Tick::ZERO,
        };
        if tick > current {
            let own = (self.now)();
            if tick > own.saturating_add(vn_types::TickSpan::from_ticks(1)) {
                tracing::debug!(
                    cm_tick = tick.get(),
                    store_tick = own.get(),
                    "B8: the store's clock lags the cell manager's; following the cell manager"
                );
            }
            *r = Some((tick, arrived));
        }
    }

    /// Serves `inbox` until `stop` turns true or the bus goes away.
    pub async fn run(self, mut inbox: Inbox, mut stop: watch::Receiver<bool>) {
        let me = Arc::new(self);
        loop {
            let inbound = tokio::select! {
                m = inbox.recv() => m,
                _ = stop.changed() => None,
            };
            let Some(inbound) = inbound else { break };
            if *stop.borrow() {
                break;
            }
            Arc::clone(&me).on_inbound(inbound);
        }
    }

    fn on_inbound(self: Arc<Self>, mut inbound: Inbound) {
        let peer = *inbound.peer();
        let from_cm = peer.has_role(Role::CellManager) && peer.node() == self.cell_manager;
        if from_cm {
            self.observe_cell_manager(inbound.header.tick);
        }
        match &inbound.message {
            BusMessage::PartitionMapDelta(d) if from_cm => {
                self.on_map(d);
            }
            BusMessage::EntityIdBlockNotice(n) if from_cm => {
                self.store.view().add_id_block(n.block);
                self.store.view().prune_id_blocks(self.now());
            }
            BusMessage::CheckpointLatest(CheckpointLatest { cell }) if from_cm => {
                let (floor, batch) = self.store.latest(*cell);
                let msg = CheckpointLatestResult {
                    cell: *cell,
                    floor,
                    batch: batch.map(|b| (*b).clone()),
                };
                let _ = inbound.respond(&msg, SendMeta::at(self.now()));
            }
            BusMessage::CheckpointWrite(_) | BusMessage::CheckpointRecover(_)
                if peer.has_role(Role::CellWorker) =>
            {
                // Raft commits are async: one task per request, at most MAX_INFLIGHT at once.
                let Ok(permit) = Arc::clone(&self.inflight).try_acquire_owned() else {
                    let _ = inbound.respond_error(BusErrorCode::Busy, "store busy");
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    self.on_checkpoint(inbound).await
                });
            }
            BusMessage::SessionRecord(r) if peer.has_role(Role::Auth) => {
                let r: SessionRecord = r.clone();
                let Ok(permit) = Arc::clone(&self.inflight).try_acquire_owned() else {
                    tracing::warn!(
                        "store busy: session record dropped (auth re-publishes on its next change)"
                    );
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    match self.store.put_session(&r).await {
                        Ok(_) => {
                            self.stats
                                .sessions
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(e) => tracing::warn!(error = %e, "session record not persisted"),
                    }
                });
            }
            BusMessage::CellFenced(_) => {}
            other => {
                tracing::debug!(ty = ?other.message_type(), peer = %peer, "message not handled by the store");
            }
        }
    }

    fn on_map(&self, d: &PartitionMapDelta) {
        let changes = match self.mirror.apply(d) {
            Ok(c) => c,
            Err(gap) => {
                tracing::debug!(%gap, "store: partition-map delta not applied");
                return;
            }
        };
        for c in changes {
            match c {
                MapChange::CellLease {
                    cell,
                    auth_space,
                    bounds,
                    holder,
                    lease_epoch,
                    ..
                } => {
                    let Some(bounds) = Aabb::new(bounds.min(), bounds.max()) else {
                        continue;
                    };
                    self.store.view().set_lease(
                        cell,
                        Some(LeaseView {
                            holder,
                            lease_epoch,
                            auth_space,
                            bounds,
                            dilation_m: self.dilation_m,
                        }),
                    );
                }
                MapChange::CellRemoved { cell } => self.store.view().set_lease(cell, None),
                MapChange::Partition { .. } => {}
            }
        }
        self.bus.lease_view_changed();
    }

    async fn on_checkpoint(&self, mut inbound: Inbound) {
        let writer = inbound.peer().node();
        let now = self.now();
        match &inbound.message {
            BusMessage::CheckpointWrite(CheckpointWrite { batch }) => {
                let (cell, tick) = (batch.cell, batch.tick);
                let outcome = match self
                    .store
                    .write_batch(writer, batch, &*self.links, now)
                    .await
                {
                    Ok(_) => WriteOutcome::Applied,
                    Err(CheckpointError::Fenced { floor })
                    | Err(CheckpointError::Rejected(Rejection::Fenced { floor })) => {
                        WriteOutcome::Fenced { floor }
                    }
                    Err(CheckpointError::Stale { stored }) => WriteOutcome::Stale { stored },
                    // The map delta naming the lease may not have arrived: transient, the writer retries.
                    Err(CheckpointError::Rejected(Rejection::NotHolder))
                    | Err(CheckpointError::Rejected(Rejection::StaleStamp))
                    | Err(CheckpointError::Conflict)
                    | Err(CheckpointError::Unavailable(_)) => WriteOutcome::Unavailable,
                    Err(CheckpointError::Rejected(r)) => WriteOutcome::Invalid {
                        reason: reason(r.event_type()),
                    },
                    Err(CheckpointError::Undecodable) => WriteOutcome::Invalid {
                        reason: reason("repl.pair_violation"),
                    },
                };
                let counter = if outcome == WriteOutcome::Applied {
                    &self.stats.written
                } else {
                    &self.stats.refused
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let _ = inbound.respond(
                    &CheckpointWriteResult {
                        cell,
                        tick,
                        outcome,
                    },
                    SendMeta::at(now),
                );
            }
            BusMessage::CheckpointRecover(CheckpointRecover { cell, lease_epoch }) => {
                match self.store.recover(*cell, *lease_epoch).await {
                    Ok(r) => {
                        self.stats
                            .recovered
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let _ = inbound.respond(
                            &CheckpointRecovered {
                                cell: *cell,
                                batch: r.batch,
                            },
                            SendMeta::at(now),
                        );
                    }
                    Err(e) => {
                        tracing::warn!(cell = %cell, error = %e, "checkpoint recover failed");
                        let _ = inbound.respond_error(BusErrorCode::Internal, "store unavailable");
                    }
                }
            }
            _ => {}
        }
    }
}
