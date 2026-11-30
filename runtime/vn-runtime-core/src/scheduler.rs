// SPDX-License-Identifier: MIT OR Apache-2.0
//! The scheduler: coroutine waits, VM-local timers and named entity timers (ADR-0004 SR7, SR10, SR5).
//!
//! The scheduler never touches a VM. A VM reports what each of its tasks (coroutines) waits for — a sleep, the next
//! tick, or a host completion — and the scheduler hands back [`Wake`]s in a deterministic order: completions in
//! arrival order, then due items by `(due time, sequence)`. Time is the executor's monotonic clock, which is virtual
//! in ADR-0004 §j test mode.
//!
//! - **VM-local** waits and timers (`vn.sleep`, `vn.spawn`, `timers.after`, `timers.tick`) belong to one VM
//!   generation and are cancelled when that VM is replaced (reload, taint).
//! - **Entity timers** (`timers.every(e, ms, "name", payload ≤256 B)`) are entity state: they survive handoffs, Space
//!   changes, reloads and VM restarts, and fire by *name* into whichever VM generation is current.
//! - **Host completions** carry an SR5 deadline; a call still pending at its deadline wakes the task with
//!   `TimeoutError`, and a later completion is dropped.

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use vn_types::{EntityId, ResourceId};

use crate::error::{ErrorKind, VnError};
use crate::limits::{ENTITY_TIMER_MIN_PERIOD, ENTITY_TIMER_PAYLOAD_MAX, ENTITY_TIMERS_PER_OWNER};
use crate::side::VmUnit;
use crate::value::Value;

/// One VM generation: (resource, unit, generation). A new generation is created by every (re)start.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmKey {
    /// The resource.
    pub resource: ResourceId,
    /// The unit.
    pub unit: VmUnit,
    /// The generation (never reused within an executor).
    pub generation: u64,
}

/// A task (coroutine) of one VM generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

/// A VM-local timer of one VM generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerId(pub u64);

/// A pending host call (unique per executor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingId(pub u64);

/// What a yielded task waits for.
#[derive(Debug, Clone, PartialEq)]
pub enum WaitFor {
    /// `vn.sleep(ms)`.
    Sleep(Duration),
    /// `vn.sleep(0)` / `vn.wait()`: the next tick.
    NextTick,
    /// A host completion, with its absolute deadline.
    Completion {
        /// The call.
        pending: PendingId,
        /// Absolute deadline on the executor clock.
        deadline: Duration,
    },
}

/// What a woken task receives.
#[derive(Debug, Clone, PartialEq)]
pub enum WakeValue {
    /// Nothing (sleep, next tick).
    None,
    /// A host result.
    Completion(Result<Value, VnError>),
}

/// Something to run.
#[derive(Debug, Clone, PartialEq)]
pub enum Wake {
    /// Resume a task.
    Resume {
        /// The VM generation.
        vm: VmKey,
        /// The task.
        task: TaskId,
        /// What to resume it with.
        value: WakeValue,
    },
    /// Fire a VM-local timer.
    Timer {
        /// The VM generation.
        vm: VmKey,
        /// The timer.
        timer: TimerId,
    },
}

#[derive(Debug, Clone)]
enum Item {
    Sleep {
        vm: VmKey,
        task: TaskId,
    },
    Timer {
        vm: VmKey,
        timer: TimerId,
        period: Option<Duration>,
    },
    Deadline {
        pending: PendingId,
    },
}

/// Scheduler counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchedulerCounters {
    /// Completions for calls nobody waits for any more (task gone, VM replaced, deadline passed).
    pub orphan_completions: u64,
    /// Calls that hit their deadline.
    pub timeouts: u64,
}

/// The executor's scheduler.
#[derive(Debug, Default)]
pub struct Scheduler {
    now: Duration,
    seq: u64,
    queue: BTreeMap<(Duration, u64), Item>,
    next_tick: Vec<(VmKey, TaskId)>,
    pending: BTreeMap<PendingId, (VmKey, TaskId, (Duration, u64))>,
    timers: BTreeMap<(VmKey, TimerId), (Duration, u64)>,
    ready: VecDeque<Wake>,
    counters: SchedulerCounters,
}

impl Scheduler {
    /// A scheduler at time zero.
    pub fn new() -> Self {
        Self::default()
    }
    /// The scheduler's notion of now (the last `advance`).
    pub fn now(&self) -> Duration {
        self.now
    }
    /// Counters.
    pub fn counters(&self) -> SchedulerCounters {
        self.counters
    }
    fn push(&mut self, at: Duration, item: Item) -> (Duration, u64) {
        self.seq = self.seq.wrapping_add(1);
        let key = (at, self.seq);
        self.queue.insert(key, item);
        key
    }
    /// Moves the scheduler's clock forward to `now` without popping anything (due items wake at the next
    /// [`Scheduler::advance`]). Waits and timers are relative to this clock, so callers set it before arming.
    pub fn set_now(&mut self, now: Duration) {
        if now > self.now {
            self.now = now;
        }
    }
    /// Records that `task` of `vm` waits.
    pub fn wait(&mut self, vm: VmKey, task: TaskId, wait: WaitFor) {
        match wait {
            WaitFor::Sleep(d) => {
                let at = self.now.saturating_add(d);
                self.push(at, Item::Sleep { vm, task });
            }
            WaitFor::NextTick => self.next_tick.push((vm, task)),
            WaitFor::Completion { pending, deadline } => {
                let key = self.push(deadline, Item::Deadline { pending });
                self.pending.insert(pending, (vm, task, key));
            }
        }
    }
    /// Arms (or re-arms) a VM-local timer.
    pub fn arm_timer(
        &mut self,
        vm: VmKey,
        timer: TimerId,
        after: Duration,
        period: Option<Duration>,
    ) {
        self.cancel_timer(&vm, timer);
        let at = self.now.saturating_add(after);
        let key = self.push(
            at,
            Item::Timer {
                vm: vm.clone(),
                timer,
                period,
            },
        );
        self.timers.insert((vm, timer), key);
    }
    /// Cancels a VM-local timer.
    pub fn cancel_timer(&mut self, vm: &VmKey, timer: TimerId) {
        if let Some(key) = self.timers.remove(&(vm.clone(), timer)) {
            self.queue.remove(&key);
        }
    }
    /// Delivers a host completion. Unknown or late completions are dropped and counted.
    /// Whether a task (or a promise) still waits for `pending`.
    pub fn is_waiting(&self, pending: PendingId) -> bool {
        self.pending.contains_key(&pending)
    }
    /// Delivers a host completion to the task waiting for it (orphans are counted and dropped).
    pub fn complete(&mut self, pending: PendingId, result: Result<Value, VnError>) {
        match self.pending.remove(&pending) {
            Some((vm, task, deadline_key)) => {
                self.queue.remove(&deadline_key);
                self.ready.push_back(Wake::Resume {
                    vm,
                    task,
                    value: WakeValue::Completion(result),
                });
            }
            None => {
                self.counters.orphan_completions =
                    self.counters.orphan_completions.saturating_add(1)
            }
        }
    }
    /// Cancels everything of one VM generation (reload, taint, stop). In-flight host calls keep running at the host
    /// and keep their CallId; their completions are dropped here (SR11).
    pub fn cancel_vm(&mut self, vm: &VmKey) {
        self.queue.retain(|_, item| match item {
            Item::Sleep { vm: v, .. } | Item::Timer { vm: v, .. } => v != vm,
            Item::Deadline { .. } => true,
        });
        let dead: Vec<PendingId> = self
            .pending
            .iter()
            .filter(|(_, (v, _, _))| v == vm)
            .map(|(p, _)| *p)
            .collect();
        for p in dead {
            if let Some((_, _, key)) = self.pending.remove(&p) {
                self.queue.remove(&key);
            }
        }
        self.timers.retain(|(v, _), _| v != vm);
        self.next_tick.retain(|(v, _)| v != vm);
        self.ready.retain(|w| match w {
            Wake::Resume { vm: v, .. } | Wake::Timer { vm: v, .. } => v != vm,
        });
    }
    /// Advances to `now` and returns everything due: ready completions first, then due items in (time, seq) order.
    pub fn advance(&mut self, now: Duration) -> Vec<Wake> {
        if now > self.now {
            self.now = now;
        }
        let mut out: Vec<Wake> = self.ready.drain(..).collect();
        while let Some((&(at, seq), _)) = self.queue.iter().next() {
            if at > self.now {
                break;
            }
            let Some(item) = self.queue.remove(&(at, seq)) else {
                break;
            };
            match item {
                Item::Sleep { vm, task } => out.push(Wake::Resume {
                    vm,
                    task,
                    value: WakeValue::None,
                }),
                Item::Timer { vm, timer, period } => {
                    self.timers.remove(&(vm.clone(), timer));
                    if let Some(p) = period.filter(|p| !p.is_zero()) {
                        // Fire once, then re-arm on the period grid after now (missed periods are skipped).
                        let elapsed = self.now.saturating_sub(at);
                        let missed = elapsed.as_nanos().checked_div(p.as_nanos()).unwrap_or(0);
                        let steps = u32::try_from(missed.saturating_add(1)).unwrap_or(u32::MAX);
                        let next = at.saturating_add(p.saturating_mul(steps));
                        let key = self.push(
                            next,
                            Item::Timer {
                                vm: vm.clone(),
                                timer,
                                period,
                            },
                        );
                        self.timers.insert((vm.clone(), timer), key);
                    }
                    out.push(Wake::Timer { vm, timer });
                }
                Item::Deadline { pending } => {
                    if let Some((vm, task, _)) = self.pending.remove(&pending) {
                        self.counters.timeouts = self.counters.timeouts.saturating_add(1);
                        out.push(Wake::Resume {
                            vm,
                            task,
                            value: WakeValue::Completion(Err(VnError::new(
                                ErrorKind::Timeout,
                                "deadline passed",
                            ))),
                        });
                    }
                }
            }
        }
        out
    }
    /// Returns the tasks waiting for the next tick (call once per tick, after `advance`).
    pub fn tick(&mut self) -> Vec<Wake> {
        self.next_tick
            .drain(..)
            .map(|(vm, task)| Wake::Resume {
                vm,
                task,
                value: WakeValue::None,
            })
            .collect()
    }
    /// The earliest due time, if anything is queued.
    pub fn next_due(&self) -> Option<Duration> {
        self.queue.keys().next().map(|(t, _)| *t)
    }
    /// Whether a task of `vm` waits on `pending`.
    pub fn is_pending(&self, pending: PendingId) -> bool {
        self.pending.contains_key(&pending)
    }
    /// The VM whose task waits on `pending`.
    pub fn waiter(&self, pending: PendingId) -> Option<&VmKey> {
        self.pending.get(&pending).map(|(vm, _, _)| vm)
    }
}

/// A named entity timer (SR7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTimer {
    /// The entity.
    pub entity: EntityId,
    /// The owning resource.
    pub resource: ResourceId,
    /// The timer name (the handler registered under it receives the fire).
    pub name: String,
    /// The period.
    pub period: Duration,
    /// Re-armed after each fire (`repeat = true`), or one-shot.
    pub repeat: bool,
    /// Payload (≤256 B).
    pub payload: Vec<u8>,
    /// Time remaining until the next fire (used while migrating; [`EntityTimers`] stores absolute times).
    pub remaining: Duration,
}

/// One entity-timer fire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTimerFire {
    /// The entity.
    pub entity: EntityId,
    /// The owning resource.
    pub resource: ResourceId,
    /// The timer name.
    pub name: String,
    /// Payload.
    pub payload: Vec<u8>,
}

type EtKey = (EntityId, ResourceId, String);

/// The named entity timers of one executor (component-like state that migrates with entities).
#[derive(Debug, Default)]
pub struct EntityTimers {
    timers: BTreeMap<EtKey, (Duration, Duration, Vec<u8>, bool)>,
    due: BTreeMap<(Duration, EtKey), ()>,
}

impl EntityTimers {
    /// No timers.
    pub fn new() -> Self {
        Self::default()
    }
    /// `timers.every(e, period, name, payload)`: arms or replaces a named timer.
    pub fn every(
        &mut self,
        entity: EntityId,
        resource: &ResourceId,
        name: &str,
        period: Duration,
        payload: Vec<u8>,
        now: Duration,
    ) -> Result<(), VnError> {
        self.arm(entity, resource, name, period, true, payload, now)
    }
    /// Arms (or re-arms) a named timer that fires after `period`, then every `period` if `repeat`.
    #[allow(clippy::too_many_arguments)]
    pub fn arm(
        &mut self,
        entity: EntityId,
        resource: &ResourceId,
        name: &str,
        period: Duration,
        repeat: bool,
        payload: Vec<u8>,
        now: Duration,
    ) -> Result<(), VnError> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        {
            return Err(VnError::validation("timer names are [A-Za-z0-9_.-]{1,64}"));
        }
        if payload.len() > ENTITY_TIMER_PAYLOAD_MAX {
            return Err(VnError::validation(format!(
                "timer payload over {ENTITY_TIMER_PAYLOAD_MAX} bytes"
            )));
        }
        if period < ENTITY_TIMER_MIN_PERIOD {
            return Err(VnError::validation("timer period below one tick"));
        }
        let key: EtKey = (entity, resource.clone(), name.to_owned());
        let existing = self
            .timers
            .range((entity, resource.clone(), String::new())..)
            .take_while(|((e, r, _), _)| *e == entity && r == resource)
            .count();
        if !self.timers.contains_key(&key) && existing >= ENTITY_TIMERS_PER_OWNER {
            return Err(VnError::denied(format!(
                "more than {ENTITY_TIMERS_PER_OWNER} timers on this entity"
            )));
        }
        self.cancel(entity, resource, name);
        let at = now.saturating_add(period);
        self.timers
            .insert(key.clone(), (at, period, payload, repeat));
        self.due.insert((at, key), ());
        Ok(())
    }
    /// Cancels a named timer.
    pub fn cancel(&mut self, entity: EntityId, resource: &ResourceId, name: &str) -> bool {
        let key: EtKey = (entity, resource.clone(), name.to_owned());
        match self.timers.remove(&key) {
            Some((at, _, _, _)) => {
                self.due.remove(&(at, key));
                true
            }
            None => false,
        }
    }
    /// Timers due at `now`, in (time, entity, resource, name) order; each is re-armed one period later.
    pub fn due(&mut self, now: Duration) -> Vec<EntityTimerFire> {
        let mut out = Vec::new();
        while let Some(((at, key), ())) = self.due.iter().next().map(|(k, v)| (k.clone(), *v)) {
            if at > now {
                break;
            }
            self.due.remove(&(at, key.clone()));
            let repeat = self.timers.get(&key).is_some_and(|t| t.3);
            if !repeat {
                if let Some(t) = self.timers.remove(&key) {
                    out.push(EntityTimerFire {
                        entity: key.0,
                        resource: key.1,
                        name: key.2,
                        payload: t.2,
                    });
                }
                continue;
            }
            if let Some(t) = self.timers.get_mut(&key) {
                let next = now.saturating_add(t.1);
                t.0 = next;
                out.push(EntityTimerFire {
                    entity: key.0,
                    resource: key.1.clone(),
                    name: key.2.clone(),
                    payload: t.2.clone(),
                });
                self.due.insert((next, key), ());
            }
        }
        out
    }
    /// Removes and returns an entity's timers for a handoff or Space change (they migrate with it).
    pub fn take_entity(&mut self, entity: EntityId, now: Duration) -> Vec<EntityTimer> {
        let keys: Vec<EtKey> = self
            .timers
            .keys()
            .filter(|(e, _, _)| *e == entity)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for k in keys {
            if let Some((at, period, payload, repeat)) = self.timers.remove(&k) {
                self.due.remove(&(at, k.clone()));
                out.push(EntityTimer {
                    entity: k.0,
                    resource: k.1,
                    name: k.2,
                    period,
                    repeat,
                    payload,
                    remaining: at.saturating_sub(now),
                });
            }
        }
        out
    }
    /// Installs migrated timers.
    pub fn put(&mut self, timers: Vec<EntityTimer>, now: Duration) {
        for t in timers {
            let at = now.saturating_add(t.remaining);
            let key: EtKey = (t.entity, t.resource, t.name);
            self.timers
                .insert(key.clone(), (at, t.period, t.payload, t.repeat));
            self.due.insert((at, key), ());
        }
    }
    /// Drops an entity's timers (despawn).
    pub fn remove_entity(&mut self, entity: EntityId) {
        let _ = self.take_entity(entity, Duration::ZERO);
    }
    /// Timers held.
    pub fn len(&self) -> usize {
        self.timers.len()
    }
    /// Whether none are held.
    pub fn is_empty(&self) -> bool {
        self.timers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm(g: u64) -> VmKey {
        VmKey {
            resource: ResourceId::new("r").unwrap(),
            unit: VmUnit::Sim,
            generation: g,
        }
    }
    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn set_now_makes_waits_relative_to_the_current_clock() {
        let mut s = Scheduler::new();
        let vm = VmKey {
            resource: ResourceId::new("r").unwrap(),
            unit: VmUnit::Sim,
            generation: 1,
        };
        s.set_now(Duration::from_secs(100));
        s.wait(
            vm.clone(),
            TaskId(1),
            WaitFor::Sleep(Duration::from_millis(10)),
        );
        assert!(
            s.advance(Duration::from_millis(100_005)).is_empty(),
            "not due 5 ms in"
        );
        assert_eq!(s.advance(Duration::from_millis(100_010)).len(), 1);
        s.set_now(Duration::from_secs(1));
        assert_eq!(
            s.now(),
            Duration::from_millis(100_010),
            "the clock never moves back"
        );
    }

    #[test]
    fn sleeps_fire_in_time_then_sequence_order() {
        let mut s = Scheduler::new();
        s.wait(vm(1), TaskId(1), WaitFor::Sleep(ms(20)));
        s.wait(vm(1), TaskId(2), WaitFor::Sleep(ms(10)));
        s.wait(vm(1), TaskId(3), WaitFor::Sleep(ms(10)));
        s.wait(vm(1), TaskId(4), WaitFor::NextTick);
        assert!(s.advance(ms(5)).is_empty());
        let order: Vec<u64> = s
            .advance(ms(20))
            .into_iter()
            .map(|w| match w {
                Wake::Resume { task, .. } => task.0,
                Wake::Timer { .. } => 0,
            })
            .collect();
        assert_eq!(order, [2, 3, 1]);
        assert_eq!(s.tick().len(), 1);
        assert!(s.tick().is_empty());
    }

    #[test]
    fn periodic_timers_skip_missed_periods() {
        let mut s = Scheduler::new();
        s.arm_timer(vm(1), TimerId(7), ms(10), Some(ms(10)));
        assert_eq!(s.advance(ms(10)).len(), 1);
        // A long stall fires once, then re-arms on the grid.
        assert_eq!(s.advance(ms(55)).len(), 1);
        assert_eq!(s.next_due(), Some(ms(60)));
        s.cancel_timer(&vm(1), TimerId(7));
        assert!(s.advance(ms(1000)).is_empty());
    }

    #[test]
    fn completions_timeouts_and_vm_cancellation() {
        let mut s = Scheduler::new();
        s.wait(
            vm(1),
            TaskId(1),
            WaitFor::Completion {
                pending: PendingId(1),
                deadline: ms(100),
            },
        );
        s.wait(
            vm(1),
            TaskId(2),
            WaitFor::Completion {
                pending: PendingId(2),
                deadline: ms(100),
            },
        );
        s.complete(PendingId(1), Ok(Value::Bool(true)));
        let w = s.advance(ms(1));
        assert_eq!(
            w,
            vec![Wake::Resume {
                vm: vm(1),
                task: TaskId(1),
                value: WakeValue::Completion(Ok(Value::Bool(true)))
            }]
        );
        let w = s.advance(ms(100));
        assert!(matches!(
            &w[..],
            [Wake::Resume { task: TaskId(2), value: WakeValue::Completion(Err(e)), .. }] if e.kind() == ErrorKind::Timeout
        ));
        s.complete(PendingId(2), Ok(Value::Nil));
        assert_eq!(s.counters().orphan_completions, 1);
        assert_eq!(s.counters().timeouts, 1);
        // A replaced VM's waits vanish; another generation is untouched.
        s.wait(vm(1), TaskId(3), WaitFor::Sleep(ms(10)));
        s.wait(vm(2), TaskId(3), WaitFor::Sleep(ms(10)));
        s.arm_timer(vm(1), TimerId(1), ms(5), None);
        s.cancel_vm(&vm(1));
        let w = s.advance(ms(200));
        assert_eq!(w.len(), 1);
        assert!(matches!(&w[0], Wake::Resume { vm: v, .. } if v.generation == 2));
    }

    #[test]
    fn entity_timers_survive_and_migrate() {
        let r = ResourceId::new("r").unwrap();
        let e = EntityId::new(10).unwrap();
        let mut t = EntityTimers::new();
        t.every(e, &r, "regen", ms(100), b"hp".to_vec(), ms(0))
            .unwrap();
        assert!(t.every(e, &r, "big", ms(100), vec![0; 257], ms(0)).is_err());
        assert!(t.every(e, &r, "fast", ms(1), vec![], ms(0)).is_err());
        assert!(t.every(e, &r, "bad name", ms(100), vec![], ms(0)).is_err());
        assert!(t.due(ms(99)).is_empty());
        let f = t.due(ms(100));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].payload, b"hp");
        // Migrate out at 150 ms (50 ms remaining), in at a new executor's 1000 ms.
        let moved = t.take_entity(e, ms(150));
        assert!(t.is_empty());
        assert_eq!(moved[0].remaining, ms(50));
        let mut other = EntityTimers::new();
        other.put(moved, ms(1000));
        assert!(other.due(ms(1049)).is_empty());
        assert_eq!(other.due(ms(1050)).len(), 1);
        for i in 0..ENTITY_TIMERS_PER_OWNER {
            let _ = other.every(e, &r, &format!("t{i}"), ms(100), vec![], ms(0));
        }
        assert!(
            other
                .every(e, &r, "overflow", ms(100), vec![], ms(0))
                .is_err()
        );
        other.remove_entity(e);
        assert!(other.is_empty());
    }
}
