// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot reload and versioned resources (contracts §5.6, ADR-0004 §j, §c.3).
//!
//! **Dev reload:** change → compile → stop → fresh VM → start → batched `entity.arrived{reload}`; components and
//! timers kept; net events queued ≤500 ms; target < 1 s. The executor runs the steps; this module owns the rules:
//! - [`EventHold`]: events for a switching resource are held ≤500 ms (older ones are dropped and counted);
//! - [`check_before_reload`]: the state handed over by `resource.beforeReload` is ≤64 KB;
//! - [`check_escalation`]: capability escalations need re-approval (the old version keeps running).
//!
//! **Cluster deploy:** a schema diff decides the switch ([`plan_switch`]): append-only → rolling switch (mixed
//! versions ≤30 s, readers N and N−1); incompatible → epoch switch at a tick barrier with `migrate()`.
//! [`VersionRegistry`] keeps "one version per resource except N/N−1 in a rolling switch".

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use vn_types::{ResourceId, ResourceVersion};

use crate::capability::{Approval, Escalation, Request, escalations};
use crate::limits::{
    BEFORE_RELOAD_MAX_BYTES, RELOAD_EVENT_HOLD, RELOAD_EVENT_HOLD_MAX, ROLLING_WINDOW,
};
use crate::schema::{Compat, EventSchema, events_compat};
use crate::value::Value;

/// Why a reload was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReloadError {
    /// New capabilities need re-approval.
    #[error("capability escalation needs re-approval: {0:?}")]
    Escalation(Vec<Escalation>),
    /// A switch is already in progress.
    #[error("a switch of {0} is already in progress")]
    Busy(ResourceId),
    /// The new version is not newer and not the previous one (rollback).
    #[error(
        "{resource}: {from} -> {to} is neither an upgrade nor a rollback to the previous version"
    )]
    Version {
        /// The resource.
        resource: ResourceId,
        /// Current.
        from: ResourceVersion,
        /// Proposed.
        to: ResourceVersion,
    },
    /// Not known.
    #[error("unknown resource {0}")]
    Unknown(ResourceId),
}

/// Refuses a reload whose manifest asks for more than was approved.
pub fn check_escalation(approved: &Approval, new: &Request) -> Result<(), ReloadError> {
    let e = escalations(approved, new);
    if e.is_empty() {
        Ok(())
    } else {
        Err(ReloadError::Escalation(e))
    }
}

/// `resource.beforeReload` returns ≤64 KB; anything larger is dropped (the new VM starts without it).
pub fn check_before_reload(state: Value) -> Option<Value> {
    match state.check_limits() {
        Ok(stats)
            if stats.bytes <= BEFORE_RELOAD_MAX_BYTES
                && state.approx_size() <= BEFORE_RELOAD_MAX_BYTES =>
        {
            Some(state)
        }
        _ => None,
    }
}

/// Holds events for one resource while it switches (contracts §5.6: ≤500 ms).
#[derive(Debug)]
pub struct EventHold<E> {
    held: VecDeque<(Duration, E)>,
    dropped: u64,
}

impl<E> Default for EventHold<E> {
    fn default() -> Self {
        Self {
            held: VecDeque::new(),
            dropped: 0,
        }
    }
}

impl<E> EventHold<E> {
    /// An empty hold.
    pub fn new() -> Self {
        Self::default()
    }
    /// Holds an event received at `now`.
    pub fn push(&mut self, now: Duration, event: E) {
        if self.held.len() >= RELOAD_EVENT_HOLD_MAX {
            self.held.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.held.push_back((now, event));
    }
    /// Releases what is still within the hold window at `now`, in arrival order; older events are dropped.
    pub fn release(&mut self, now: Duration) -> Vec<E> {
        let mut out = Vec::with_capacity(self.held.len());
        for (at, e) in self.held.drain(..) {
            if now.saturating_sub(at) <= RELOAD_EVENT_HOLD {
                out.push(e);
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
        out
    }
    /// Events dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    /// Events held.
    pub fn len(&self) -> usize {
        self.held.len()
    }
    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

/// How a cluster switches versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchMode {
    /// Append-only schema: nodes switch one by one; readers accept N and N−1 for ≤30 s.
    Rolling,
    /// Incompatible schema: every node switches at the same tick and runs `migrate()`.
    Epoch {
        /// Why.
        reason: String,
    },
}

/// Chooses the switch mode from the two schema versions.
pub fn plan_switch(old: &[EventSchema], new: &[EventSchema]) -> SwitchMode {
    match events_compat(old, new) {
        Compat::Identical | Compat::AppendOnly => SwitchMode::Rolling,
        Compat::Incompatible(reason) => SwitchMode::Epoch { reason },
    }
}

#[derive(Debug, Clone)]
enum VersionState {
    Stable(ResourceVersion),
    Rolling {
        old: ResourceVersion,
        new: ResourceVersion,
        deadline: Duration,
    },
    Epoch {
        old: ResourceVersion,
        new: ResourceVersion,
        at_tick: u64,
    },
}

/// Live versions per resource across the cluster (one, or N and N−1 during a switch).
#[derive(Debug, Default)]
pub struct VersionRegistry {
    state: BTreeMap<ResourceId, VersionState>,
    previous: BTreeMap<ResourceId, ResourceVersion>,
}

impl VersionRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }
    /// Records a first deployment.
    pub fn deploy(&mut self, id: &ResourceId, v: ResourceVersion) {
        self.state.insert(id.clone(), VersionState::Stable(v));
    }
    /// Starts a switch to `new`. Upgrades must be newer; a rollback may return to the previous version only.
    pub fn begin(
        &mut self,
        id: &ResourceId,
        new: ResourceVersion,
        mode: &SwitchMode,
        now: Duration,
        barrier_tick: u64,
    ) -> Result<(), ReloadError> {
        self.expire(now);
        let cur = match self.state.get(id) {
            Some(VersionState::Stable(v)) => *v,
            Some(_) => return Err(ReloadError::Busy(id.clone())),
            None => return Err(ReloadError::Unknown(id.clone())),
        };
        let rollback = self.previous.get(id) == Some(&new);
        if new <= cur && !rollback {
            return Err(ReloadError::Version {
                resource: id.clone(),
                from: cur,
                to: new,
            });
        }
        let next = match mode {
            SwitchMode::Rolling => VersionState::Rolling {
                old: cur,
                new,
                deadline: now.saturating_add(ROLLING_WINDOW),
            },
            SwitchMode::Epoch { .. } => VersionState::Epoch {
                old: cur,
                new,
                at_tick: barrier_tick,
            },
        };
        self.state.insert(id.clone(), next);
        Ok(())
    }
    /// Every node has switched: only N remains.
    pub fn finish(&mut self, id: &ResourceId) {
        if let Some(VersionState::Rolling { old, new, .. } | VersionState::Epoch { old, new, .. }) =
            self.state.get(id).cloned()
        {
            self.previous.insert(id.clone(), old);
            self.state.insert(id.clone(), VersionState::Stable(new));
        }
    }
    /// Forces rolling switches past their 30 s window to N (nodes still on N−1 must switch or stop the resource).
    pub fn expire(&mut self, now: Duration) {
        let due: Vec<ResourceId> = self
            .state
            .iter()
            .filter(
                |(_, s)| matches!(s, VersionState::Rolling { deadline, .. } if now >= *deadline),
            )
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            self.finish(&id);
        }
    }
    /// Which versions may run (and whose messages readers accept) at `now` / `tick`.
    pub fn live(&mut self, id: &ResourceId, now: Duration, tick: u64) -> Vec<ResourceVersion> {
        self.expire(now);
        match self.state.get(id) {
            Some(VersionState::Stable(v)) => vec![*v],
            Some(VersionState::Rolling { old, new, .. }) => vec![*old, *new],
            Some(VersionState::Epoch { old, new, at_tick }) => {
                if tick >= *at_tick {
                    vec![*new]
                } else {
                    vec![*old]
                }
            }
            None => Vec::new(),
        }
    }
    /// Whether a message or node on version `v` is accepted.
    pub fn accepts(
        &mut self,
        id: &ResourceId,
        v: ResourceVersion,
        now: Duration,
        tick: u64,
    ) -> bool {
        self.live(id, now, tick).contains(&v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Capability;

    fn v(major: u32, minor: u32) -> ResourceVersion {
        ResourceVersion {
            major,
            minor,
            patch: 0,
        }
    }

    #[test]
    fn hold_releases_within_500ms_and_drops_older() {
        let ms = Duration::from_millis;
        let mut h: EventHold<u32> = EventHold::new();
        h.push(ms(0), 1);
        h.push(ms(300), 2);
        h.push(ms(600), 3);
        assert_eq!(h.release(ms(700)), vec![2, 3]);
        assert_eq!(h.dropped(), 1);
        assert!(h.is_empty());
    }

    #[test]
    fn before_reload_state_is_capped() {
        assert!(check_before_reload(Value::str("small")).is_some());
        assert!(
            check_before_reload(Value::String(vec![b'x'; BEFORE_RELOAD_MAX_BYTES + 1])).is_none()
        );
    }

    #[test]
    fn escalations_block_reload() {
        let approved = Approval {
            capabilities: [Capability::Kv].into_iter().collect(),
            ..Approval::default()
        };
        let same = Request {
            capabilities: [Capability::Kv].into_iter().collect(),
            ..Request::default()
        };
        let more = Request {
            capabilities: [Capability::Kv, Capability::Leases].into_iter().collect(),
            ..Request::default()
        };
        assert!(check_escalation(&approved, &same).is_ok());
        assert!(
            matches!(check_escalation(&approved, &more), Err(ReloadError::Escalation(e)) if e.len() == 1)
        );
    }

    #[test]
    fn rolling_and_epoch_switches() {
        let s = Duration::from_secs;
        let id = ResourceId::new("r").unwrap();
        let mut reg = VersionRegistry::new();
        reg.deploy(&id, v(1, 0));
        assert!(
            reg.begin(&id, v(1, 0), &SwitchMode::Rolling, s(0), 0)
                .is_err(),
            "not newer"
        );
        reg.begin(&id, v(1, 1), &SwitchMode::Rolling, s(0), 0)
            .unwrap();
        assert_eq!(reg.live(&id, s(10), 0), vec![v(1, 0), v(1, 1)]);
        assert!(
            reg.begin(&id, v(1, 2), &SwitchMode::Rolling, s(10), 0)
                .is_err(),
            "busy"
        );
        // The 30 s window closes on its own.
        assert_eq!(reg.live(&id, s(30), 0), vec![v(1, 1)]);
        assert!(!reg.accepts(&id, v(1, 0), s(31), 0));
        // Rollback to the previous version is allowed; anything older is not.
        reg.begin(&id, v(1, 0), &SwitchMode::Rolling, s(40), 0)
            .unwrap();
        reg.finish(&id);
        assert!(
            reg.begin(&id, v(0, 9), &SwitchMode::Rolling, s(50), 0)
                .is_err()
        );
        // Epoch switch: old until the barrier tick, new from it, never both.
        reg.begin(
            &id,
            v(2, 0),
            &SwitchMode::Epoch { reason: "x".into() },
            s(60),
            900,
        )
        .unwrap();
        assert_eq!(reg.live(&id, s(61), 899), vec![v(1, 0)]);
        assert_eq!(reg.live(&id, s(61), 900), vec![v(2, 0)]);
        reg.finish(&id);
        assert_eq!(reg.live(&id, s(62), 901), vec![v(2, 0)]);
    }
}
