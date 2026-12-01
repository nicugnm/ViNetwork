// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cluster time in the server (W3code-1, T4code-22; ADR-0012): one world timeline, owned by the cell manager.
//!
//! Before this module every child anchored its tick clock once to `wall − t0` at its own start and then free-ran on
//! the monotonic clock. On a host whose wall clock steps (WSL2 here: about +1.8 s every 31 s against
//! `CLOCK_MONOTONIC`), a child started later than the store ran ahead of it by every step in between, and the store
//! refused all of that child's checkpoint batches as "in the future", forever. Now:
//!
//! - **One-process layout:** every role runs on the cell manager's own timeline ([`reference`]).
//! - **Child layout:** the `cm` child opens with the epoch the running cluster already uses (a `cm` restart while
//!   children live: the supervisor hands the last published value back in the start configuration) and adopts it
//!   inside [`CellManager::open`], before anything is logged at a tick ([`open_cm`]; ADR-0012 F2). It then publishes
//!   its [`ClusterEpoch`] in `Ready` ([`cm_epoch`]); the supervisor forwards it verbatim to every child it starts
//!   later (the `t0_ms` field of the start configuration), and each child derives its ticks from it and the host's
//!   shared `CLOCK_MONOTONIC` ([`child_clock`]). Heartbeat answers carry the cell manager's tick (bounded-slew
//!   corrections) and its horizon, the committed clock mark no process ticks beyond (ADR-0012 D5).
//!
//! The wall clock is used for display (the world's t0) and token expiries only; never to place a tick.

use std::sync::Arc;

use vn_cell_manager::CmError;
use vn_cell_manager::manager::{CellManager, CellManagerOptions};
use vn_cell_manager::resolve::DecisionSigner;
use vn_cell_manager::session::SystemClock;
use vn_cell_manager::storage::{DataLayout, TagKey};
use vn_cell_worker::driver::{TickClock, host_sample};
use vn_types::WorldId;
use vn_types::time::{ClusterEpoch, EpochError};

use crate::plan::ChildKind;

/// The tick clock of every role in the one-process layout: the cell manager's own timeline (never corrected by
/// heartbeats, which come from the same timeline).
pub fn reference(cm: &CellManager) -> TickClock {
    TickClock::reference(cm.cluster_clock())
}

/// The supervisor's hand-back as [`CellManagerOptions::handback`]: `running` is the value in the `cm` child's start
/// configuration (the epoch the live children run on when this is a `cm` restart, else 0), paired with one host
/// sample. A missing or invalid value gives none (the timeline resumes from the log's clock mark).
pub fn handback(running: u64) -> Option<(ClusterEpoch, vn_types::time::HostSample)> {
    match ClusterEpoch::unpack(running) {
        Ok(epoch) => Some((epoch, host_sample())),
        Err(EpochError::Missing) => None,
        Err(e) => {
            tracing::warn!(error = %e, "start configuration carries no usable cluster epoch; the timeline resumes from the log");
            None
        }
    }
}

/// Opens the `cm` child's cell manager in `data_dir` like `roles::cm::open`, adopting the supervisor's hand-back
/// (`running`, see [`handback`]) inside `open`, before `FenceAll` or any other record is logged at a tick
/// (ADR-0012 F2). A hand-back the log proves stale (another boot or world) is refused there and logged.
pub async fn open_cm(
    world_id: WorldId,
    data_dir: &std::path::Path,
    tag_key: [u8; 32],
    signing_seed: &[u8; 32],
    service_partitions: u16,
    running: u64,
) -> Result<Arc<CellManager>, CmError> {
    let mut opts = CellManagerOptions::new(world_id);
    opts.service_partitions = service_partitions;
    opts.handback = handback(running);
    let cm = CellManager::open(
        &DataLayout::new(data_dir),
        TagKey::from_bytes(tag_key),
        DecisionSigner::from_secret(signing_seed, world_id),
        opts,
        Arc::new(SystemClock),
    )
    .await?;
    Ok(Arc::new(cm))
}

/// The `cm` child's epoch for its `Ready` (64-bit form, [`ClusterEpoch::pack`]), published from one host sample. The
/// hand-back, if any, was adopted when the cell manager opened ([`open_cm`]).
pub fn cm_epoch(cm: &CellManager) -> anyhow::Result<u64> {
    let epoch = cm
        .publish_epoch(host_sample())
        .map_err(|e| anyhow::anyhow!("cluster epoch: {e}"))?;
    tracing::info!(
        ?epoch,
        tick = cm.now_tick().get(),
        horizon = cm.horizon().get(),
        "cluster epoch published"
    );
    Ok(epoch.pack())
}

/// A child's tick clock from the epoch in its start configuration (`published`, the `cm`'s `Ready` value).
///
/// Children that run ticks (`store`, `sim`) are always started after the `cm` published, so a missing or invalid
/// epoch fails their start instead of anchoring ticks on the wall clock. Other kinds run no ticks; they get the
/// epoch's clock when one is there, else a fixed clock nothing reads.
pub fn child_clock(kind: ChildKind, published: u64) -> anyhow::Result<TickClock> {
    match TickClock::from_published(published, host_sample()) {
        Ok(clock) => Ok(clock),
        Err(e) if matches!(kind, ChildKind::Store | ChildKind::Sim) => Err(anyhow::anyhow!(
            "no usable cluster epoch from the cell manager ({e}): a {} child does not anchor ticks on the wall clock",
            kind.name()
        )),
        Err(_) => Ok(TickClock::new(std::time::Instant::now())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::time::{Duration, Instant};

    use vn_types::time::{ClusterClock, Timeline};

    use super::*;

    /// W3code-1 at the child seam: a store or sim child refuses a wall-clock t0 or a missing epoch (it never anchors
    /// on `wall − t0`), and derives the publisher's tick from a published epoch.
    #[test]
    fn ticking_children_need_a_published_epoch() {
        for kind in [ChildKind::Store, ChildKind::Sim] {
            assert!(child_clock(kind, 0).is_err(), "{kind:?}");
            assert!(child_clock(kind, 1_800_000_000_000).is_err(), "{kind:?}");
        }
        assert!(child_clock(ChildKind::Edge, 0).is_ok());
        let cm = ClusterClock::new(Timeline::new(Instant::now(), Duration::from_secs(300)));
        let published = cm.epoch(host_sample()).unwrap().pack();
        let sim = child_clock(ChildKind::Sim, published).unwrap();
        let at = Instant::now();
        assert!(sim.tick_at(at).get().abs_diff(cm.tick_at(at).get()) <= 1);
    }

    /// ADR-0012 F2 at the `cm` child seam: the start configuration's value becomes the cell manager's hand-back (adopted
    /// inside `open`) only when it is a published epoch; nothing (a first start) or a wall-clock t0 gives none.
    #[test]
    fn only_a_published_epoch_is_handed_back_to_the_cell_manager() {
        assert!(handback(0).is_none());
        assert!(handback(1_800_000_000_000).is_none());
        let cm = ClusterClock::new(Timeline::new(Instant::now(), Duration::from_secs(70)));
        let published = cm.epoch(host_sample()).unwrap();
        let (epoch, sample) = handback(published.pack()).unwrap();
        assert_eq!(epoch, published);
        let world = epoch.world_at(sample.mono_ns);
        assert!(world.abs_diff(cm.world_at(sample.instant)) < Duration::from_millis(2));
    }
}
