// SPDX-License-Identifier: MIT OR Apache-2.0
//! Script CPU and memory budgets (contracts §5.10, ADR-0004 §h; every number is `[INVENTED]` there).
//!
//! - **Classes** `light` / `standard` / `heavy` give each resource a ceiling (1 s average per tick), a reservation and a
//!   per-entry deadline `min(4 × ceiling, 8 ms)` on sim executors.
//! - **Aggregate**: scripts ≤8 ms per sim tick; reservations per executor sum ≤8 ms; above 8 ms aggregate, work above
//!   reservation is **deferred**, and a resource whose 1 s average exceeds its ceiling is **throttled**.
//! - **Kills**: an entry over its deadline is killed by the VM's interrupt; 3 kills in 60 s suspend the resource on
//!   this node. Taint restarts follow the same rule (ADR-0004 SR11 "repeats suspend").
//! - **Memory**: per-resource ceilings are VM allocator limits; past 90 % of the executor heap the resource furthest
//!   above its reservation stops ([`memory_victim`]).
//! - Host work and allocations are charged to the caller (F04): VMs add host costs to the entry's meter.

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use vn_types::ResourceId;

use crate::limits::{KILL_WINDOW, KILLS_TO_SUSPEND, RESTARTS_TO_SUSPEND};
use crate::side::Side;

const MIB: usize = 1024 * 1024;

/// A resource's budget class (`[budget] class`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum BudgetClass {
    /// 0.25 ms ceiling on sim.
    Light,
    /// 1 ms ceiling on sim (default).
    #[default]
    Standard,
    /// 4 ms ceiling on sim.
    Heavy,
}

impl BudgetClass {
    /// Parses the manifest name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(BudgetClass::Light),
            "standard" => Some(BudgetClass::Standard),
            "heavy" => Some(BudgetClass::Heavy),
            _ => None,
        }
    }
    /// The manifest name.
    pub const fn as_str(self) -> &'static str {
        match self {
            BudgetClass::Light => "light",
            BudgetClass::Standard => "standard",
            BudgetClass::Heavy => "heavy",
        }
    }
}

/// The budget of one resource on one side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SideBudget {
    /// CPU ceiling per tick or frame (1 s average). Zero = not tick-driven (services).
    pub ceiling: Duration,
    /// CPU reservation per tick or frame.
    pub reservation: Duration,
    /// Hard deadline of one entry.
    pub entry_deadline: Duration,
    /// VM heap ceiling (the allocator limit).
    pub memory_ceiling: usize,
    /// VM heap reservation (victim selection under pressure).
    pub memory_reservation: usize,
}

const fn us(n: u64) -> Duration {
    Duration::from_micros(n)
}

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The budget table (contracts §5.10, ADR-0004 §h).
pub fn side_budget(side: Side, class: BudgetClass) -> SideBudget {
    match side {
        Side::Sim | Side::Shared => {
            let (ceiling, reservation, mem, mem_res) = match class {
                BudgetClass::Light => (us(250), us(10), 16 * MIB, MIB),
                BudgetClass::Standard => (us(1000), us(40), 64 * MIB, 4 * MIB),
                BudgetClass::Heavy => (us(4000), us(250), 256 * MIB, 32 * MIB),
            };
            let four = ceiling.saturating_mul(4);
            SideBudget {
                ceiling,
                reservation,
                entry_deadline: if four < ms(8) { four } else { ms(8) },
                memory_ceiling: mem,
                memory_reservation: mem_res,
            }
        }
        Side::Service => {
            // 250 ms CPU per entry plus the 20 s wall deadline; ceilings 32/128/512 MB (ADR-0004 §h); reservations
            // are [INVENTED] at 1/16 of the ceiling.
            let mem = match class {
                BudgetClass::Light => 32 * MIB,
                BudgetClass::Standard => 128 * MIB,
                BudgetClass::Heavy => 512 * MIB,
            };
            SideBudget {
                ceiling: Duration::ZERO,
                reservation: Duration::ZERO,
                entry_deadline: ms(250),
                memory_ceiling: mem,
                memory_reservation: mem / 16,
            }
        }
        Side::Client => {
            // 0.1/0.25/1 ms per frame and 8/32/96 MB (ADR-0004 §h); 8 ms per entry hard (contracts §5.10).
            let (ceiling, mem) = match class {
                BudgetClass::Light => (us(100), 8 * MIB),
                BudgetClass::Standard => (us(250), 32 * MIB),
                BudgetClass::Heavy => (us(1000), 96 * MIB),
            };
            SideBudget {
                ceiling,
                reservation: ceiling.checked_div(4).unwrap_or(Duration::ZERO),
                entry_deadline: ms(8),
                memory_ceiling: mem,
                memory_reservation: mem / 8,
            }
        }
    }
}

/// Executor-wide limits (contracts §5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutorBudget {
    /// Aggregate script CPU per tick (sim 8 ms) or per frame (client 2 ms soft). Zero = no tick aggregate.
    pub aggregate_per_tick: Duration,
    /// Sum of reservations allowed (sim 8 ms).
    pub reservation_sum: Duration,
    /// Script heap of the whole executor (sim 768 MB, service 1.5 GB, client `[INVENTED]` 256 MB).
    pub heap: usize,
    /// Ticks in the 1 s average window.
    pub ticks_per_second: u32,
}

/// The executor budget for a side.
pub fn executor_budget(side: Side) -> ExecutorBudget {
    match side {
        Side::Sim | Side::Shared => ExecutorBudget {
            aggregate_per_tick: ms(8),
            reservation_sum: ms(8),
            heap: 768 * MIB,
            ticks_per_second: 30,
        },
        Side::Service => ExecutorBudget {
            aggregate_per_tick: Duration::ZERO,
            reservation_sum: Duration::ZERO,
            heap: 1536 * MIB,
            ticks_per_second: 1,
        },
        Side::Client => ExecutorBudget {
            aggregate_per_tick: ms(2),
            reservation_sum: ms(2),
            heap: 256 * MIB,
            ticks_per_second: 60,
        },
    }
}

/// Whether an entry may run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Run with this deadline.
    Run {
        /// The entry's hard deadline.
        deadline: Duration,
    },
    /// Aggregate exceeded and the resource is above its reservation: run next tick.
    Defer,
    /// The resource's 1 s average exceeds its ceiling: hold its work.
    Throttle,
    /// The resource is suspended on this node.
    Suspended,
}

/// What a kill or restart did to the resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrikeVerdict {
    /// Counted; the resource keeps running.
    Counted {
        /// Strikes inside the window.
        in_window: usize,
    },
    /// The third strike in the window: the resource is now suspended on this node.
    Suspend,
}

/// Registration failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// The reservations would exceed the executor's reservation sum.
    #[error("reservations would exceed {limit:?} on this executor")]
    ReservationsExceeded {
        /// The limit.
        limit: Duration,
    },
}

#[derive(Debug, Clone)]
struct Account {
    budget: SideBudget,
    tick_used: Duration,
    window: VecDeque<Duration>,
    window_sum: Duration,
    kills: VecDeque<Duration>,
    restarts: VecDeque<Duration>,
    suspended: bool,
}

/// Per-executor CPU accounting and admission.
#[derive(Debug, Clone)]
pub struct BudgetLedger {
    side: Side,
    exec: ExecutorBudget,
    tick_used: Duration,
    accounts: BTreeMap<ResourceId, Account>,
}

impl BudgetLedger {
    /// A ledger for an executor of `side`.
    pub fn new(side: Side) -> Self {
        Self {
            side,
            exec: executor_budget(side),
            tick_used: Duration::ZERO,
            accounts: BTreeMap::new(),
        }
    }
    /// The executor limits.
    pub fn executor(&self) -> ExecutorBudget {
        self.exec
    }
    /// Registers (or re-registers) a resource with its class.
    pub fn register(
        &mut self,
        id: &ResourceId,
        class: BudgetClass,
    ) -> Result<SideBudget, BudgetError> {
        let budget = side_budget(self.side, class);
        if !self.exec.reservation_sum.is_zero() {
            let others: Duration = self
                .accounts
                .iter()
                .filter(|(k, _)| *k != id)
                .fold(Duration::ZERO, |acc, (_, a)| {
                    acc.saturating_add(a.budget.reservation)
                });
            if others.saturating_add(budget.reservation) > self.exec.reservation_sum {
                return Err(BudgetError::ReservationsExceeded {
                    limit: self.exec.reservation_sum,
                });
            }
        }
        let entry = self.accounts.entry(id.clone()).or_insert_with(|| Account {
            budget,
            tick_used: Duration::ZERO,
            window: VecDeque::new(),
            window_sum: Duration::ZERO,
            kills: VecDeque::new(),
            restarts: VecDeque::new(),
            suspended: false,
        });
        entry.budget = budget;
        Ok(budget)
    }
    /// Forgets a resource.
    pub fn unregister(&mut self, id: &ResourceId) {
        self.accounts.remove(id);
    }
    /// The budget of a registered resource.
    pub fn budget(&self, id: &ResourceId) -> Option<SideBudget> {
        self.accounts.get(id).map(|a| a.budget)
    }
    /// Starts a new tick: rolls each resource's 1 s window.
    pub fn begin_tick(&mut self) {
        self.tick_used = Duration::ZERO;
        let cap = usize::try_from(self.exec.ticks_per_second)
            .unwrap_or(30)
            .max(1);
        for a in self.accounts.values_mut() {
            a.window.push_back(a.tick_used);
            a.window_sum = a.window_sum.saturating_add(a.tick_used);
            while a.window.len() > cap {
                if let Some(old) = a.window.pop_front() {
                    a.window_sum = a.window_sum.saturating_sub(old);
                }
            }
            a.tick_used = Duration::ZERO;
        }
    }
    /// The resource's average CPU per tick over the last second.
    pub fn average(&self, id: &ResourceId) -> Duration {
        self.accounts
            .get(id)
            .map(|a| {
                let n = u32::try_from(a.window.len()).unwrap_or(u32::MAX).max(1);
                a.window_sum.checked_div(n).unwrap_or_default()
            })
            .unwrap_or_default()
    }
    /// Admission of the next entry of `id` this tick.
    pub fn admit(&self, id: &ResourceId) -> Admission {
        let Some(a) = self.accounts.get(id) else {
            return Admission::Suspended;
        };
        if a.suspended {
            return Admission::Suspended;
        }
        if !a.budget.ceiling.is_zero() && self.average(id) > a.budget.ceiling {
            return Admission::Throttle;
        }
        if !self.exec.aggregate_per_tick.is_zero()
            && self.tick_used >= self.exec.aggregate_per_tick
            && a.tick_used >= a.budget.reservation
        {
            return Admission::Defer;
        }
        Admission::Run {
            deadline: a.budget.entry_deadline,
        }
    }
    /// Charges CPU (script time plus host work done for it) to a resource.
    pub fn charge(&mut self, id: &ResourceId, used: Duration) {
        self.tick_used = self.tick_used.saturating_add(used);
        if let Some(a) = self.accounts.get_mut(id) {
            a.tick_used = a.tick_used.saturating_add(used);
        }
    }
    /// Aggregate CPU used this tick.
    pub fn tick_used(&self) -> Duration {
        self.tick_used
    }
    /// Records a budget kill at monotonic time `now`.
    pub fn record_kill(&mut self, id: &ResourceId, now: Duration) -> StrikeVerdict {
        self.strike(id, now, KILLS_TO_SUSPEND, true)
    }
    /// Records a taint restart at monotonic time `now`.
    pub fn record_restart(&mut self, id: &ResourceId, now: Duration) -> StrikeVerdict {
        self.strike(id, now, RESTARTS_TO_SUSPEND, false)
    }
    fn strike(
        &mut self,
        id: &ResourceId,
        now: Duration,
        limit: usize,
        kill: bool,
    ) -> StrikeVerdict {
        let Some(a) = self.accounts.get_mut(id) else {
            return StrikeVerdict::Counted { in_window: 0 };
        };
        let q = if kill { &mut a.kills } else { &mut a.restarts };
        q.push_back(now);
        while q
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > KILL_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= limit {
            a.suspended = true;
            StrikeVerdict::Suspend
        } else {
            StrikeVerdict::Counted { in_window: q.len() }
        }
    }
    /// Whether the resource is suspended on this node.
    pub fn is_suspended(&self, id: &ResourceId) -> bool {
        self.accounts.get(id).is_some_and(|a| a.suspended)
    }
    /// Lifts a suspension (operator action).
    pub fn resume(&mut self, id: &ResourceId) {
        if let Some(a) = self.accounts.get_mut(id) {
            a.suspended = false;
            a.kills.clear();
            a.restarts.clear();
        }
    }
    /// Suspends a resource (memory victim, operator action).
    pub fn suspend(&mut self, id: &ResourceId) {
        if let Some(a) = self.accounts.get_mut(id) {
            a.suspended = true;
        }
    }
}

/// Memory pressure (contracts §5.10): past 90 % of `heap_cap`, the resource furthest above its reservation stops.
/// `usage` is `(resource, used bytes, reservation bytes)`; ties break by resource name.
pub fn memory_victim(usage: &[(ResourceId, usize, usize)], heap_cap: usize) -> Option<ResourceId> {
    let total: usize = usage
        .iter()
        .fold(0usize, |acc, (_, u, _)| acc.saturating_add(*u));
    let threshold = (heap_cap / 10).saturating_mul(9);
    if total <= threshold {
        return None;
    }
    usage
        .iter()
        .max_by(|a, b| {
            let over_a = a.1.saturating_sub(a.2);
            let over_b = b.1.saturating_sub(b.2);
            over_a.cmp(&over_b).then_with(|| b.0.cmp(&a.0))
        })
        .map(|(id, _, _)| id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }

    #[test]
    fn table_matches_contracts() {
        let l = side_budget(Side::Sim, BudgetClass::Light);
        let s = side_budget(Side::Sim, BudgetClass::Standard);
        let h = side_budget(Side::Sim, BudgetClass::Heavy);
        assert_eq!(l.entry_deadline, Duration::from_millis(1));
        assert_eq!(s.entry_deadline, Duration::from_millis(4));
        assert_eq!(
            h.entry_deadline,
            Duration::from_millis(8),
            "min(16 ms, 8 ms)"
        );
        assert_eq!(s.memory_ceiling, 64 * MIB);
        assert_eq!(h.reservation, Duration::from_micros(250));
        assert_eq!(
            side_budget(Side::Service, BudgetClass::Standard).entry_deadline,
            Duration::from_millis(250)
        );
        assert_eq!(
            side_budget(Side::Client, BudgetClass::Heavy).entry_deadline,
            Duration::from_millis(8)
        );
    }

    #[test]
    fn reservations_sum_is_capped() {
        let mut l = BudgetLedger::new(Side::Sim);
        // 32 heavy reservations = 8 ms exactly; the 33rd is refused.
        for i in 0..32 {
            l.register(&rid(&format!("r{i}")), BudgetClass::Heavy)
                .unwrap();
        }
        assert!(l.register(&rid("one-more"), BudgetClass::Heavy).is_err());
        // Re-registering an existing resource does not double count.
        assert!(l.register(&rid("r0"), BudgetClass::Heavy).is_ok());
    }

    #[test]
    fn defer_above_aggregate_and_throttle_above_ceiling() {
        let mut l = BudgetLedger::new(Side::Sim);
        let (a, b) = (rid("a"), rid("b"));
        l.register(&a, BudgetClass::Standard).unwrap();
        l.register(&b, BudgetClass::Standard).unwrap();
        l.begin_tick();
        assert!(matches!(l.admit(&a), Admission::Run { .. }));
        l.charge(&a, Duration::from_millis(9));
        // Aggregate exceeded: a is above its reservation -> deferred; b used nothing -> still runs.
        assert_eq!(l.admit(&a), Admission::Defer);
        assert!(matches!(l.admit(&b), Admission::Run { .. }));
        // Over the next ticks a's 1 s average is far above its 1 ms ceiling -> throttled.
        l.begin_tick();
        assert_eq!(l.admit(&a), Admission::Throttle);
        for _ in 0..40 {
            l.begin_tick();
        }
        assert!(
            matches!(l.admit(&a), Admission::Run { .. }),
            "window rolled off"
        );
    }

    #[test]
    fn three_kills_in_sixty_seconds_suspend() {
        let mut l = BudgetLedger::new(Side::Sim);
        let a = rid("a");
        l.register(&a, BudgetClass::Light).unwrap();
        let s = Duration::from_secs;
        assert_eq!(
            l.record_kill(&a, s(0)),
            StrikeVerdict::Counted { in_window: 1 }
        );
        assert_eq!(
            l.record_kill(&a, s(30)),
            StrikeVerdict::Counted { in_window: 2 }
        );
        // The first kill left the window.
        assert_eq!(
            l.record_kill(&a, s(61)),
            StrikeVerdict::Counted { in_window: 2 }
        );
        assert_eq!(l.record_kill(&a, s(62)), StrikeVerdict::Suspend);
        assert_eq!(l.admit(&a), Admission::Suspended);
        l.resume(&a);
        assert!(matches!(l.admit(&a), Admission::Run { .. }));
    }

    #[test]
    fn memory_victim_is_furthest_above_reservation() {
        let usage = [
            (rid("a"), 300 * MIB, 32 * MIB),
            (rid("b"), 200 * MIB, MIB),
            (rid("c"), 220 * MIB, 4 * MIB),
        ];
        assert_eq!(memory_victim(&usage, 1000 * MIB), None, "below 90 %");
        assert_eq!(memory_victim(&usage, 768 * MIB), Some(rid("a")));
    }
}
