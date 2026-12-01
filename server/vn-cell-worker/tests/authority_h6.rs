// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADR-0003 revision 4.2 authority amendments, replayed on the deterministic cluster simulator (brief
//! `instruction/handoff/wave4/authority-amendments.md` §3): attempt ids (H6-1, TLC trace t1), lease addressing (H6-6,
//! trace c1) and the Commit / ARRIVING / Cancelled machine (H6-2). Every test checks after **each** tick that at most
//! one Cell holds the entity ACTIVE, and at the end that exactly one does.
#![cfg(feature = "testkit")]

use std::cell::RefCell;
use std::rc::Rc;

use vn_cell_worker::testkit::{Fault, Sim, SimConfig, grid_world, partition};
use vn_cell_worker::{CellPhase, Endpoint, Envelope, Message, WorkerConfig};
use vn_spatial::Vec2;
use vn_types::{CellId, CellLeaseToken, EntityId, SpaceId, TickSpan, Vec3};

/// One entity on a 2-worker grid, never turning on its own.
fn sim(tweak: Option<fn(&mut WorkerConfig)>, seed: u64) -> Sim {
    Sim::new(SimConfig {
        seed,
        workers: 2,
        world: grid_world(2, 2, 256.0, 64.0),
        entities: 1,
        speed: 6.0,
        turn_every: u64::MAX,
        tweak,
    })
}

/// The entity's ACTIVE holders.
fn active(sim: &Sim, e: EntityId) -> Vec<CellId> {
    sim.holders(e)
        .into_iter()
        .filter(|(_, _, a)| *a)
        .map(|(_, c, _)| c)
        .collect()
}

fn token(sim: &Sim, c: CellId) -> CellLeaseToken {
    CellLeaseToken {
        cell: c,
        lease_epoch: sim.cm.leases()[&c].1,
    }
}

/// Steers the only client from its Cell A straight toward a neighbouring Cell B held by the other worker; returns
/// (entity, A, B).
fn steer_across(sim: &mut Sim) -> (EntityId, CellId, CellId) {
    let map = partition(&grid_world(2, 2, 256.0, 64.0));
    // Let the cluster settle and the entity become ACTIVE somewhere.
    for _ in 0..30 {
        sim.step();
    }
    let (e, pos) = (sim.clients[0].entity, sim.clients[0].pos);
    let a = active(sim, e)[0];
    let a_node = sim.holder_of(a).unwrap();
    let edge = 64.0f64;
    let dirs = [(1.0f32, 0.0f32), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)];
    for (dx, dy) in dirs {
        let probe = Vec2::new(
            f64::from(pos.x) + f64::from(dx) * edge,
            f64::from(pos.y) + f64::from(dy) * edge,
        );
        let Some(b) = map.cell_at(SpaceId::BASE, probe) else {
            continue;
        };
        if b != a && sim.holder_of(b).is_some_and(|n| n != a_node) {
            let speed = 6.0;
            let cl = &mut sim.clients[0];
            cl.target_vel = Vec3::new(dx * speed, dy * speed, 0.0);
            return (e, a, b);
        }
    }
    panic!("no neighbour Cell on the other worker");
}

/// Runs until `done` or `limit` ticks, asserting after every tick that at most one Cell holds `e` ACTIVE.
fn run_checked(sim: &mut Sim, e: EntityId, limit: u64, mut done: impl FnMut(&Sim) -> bool) -> bool {
    for _ in 0..limit {
        sim.step();
        let a = active(sim, e);
        assert!(
            a.len() <= 1,
            "two ACTIVE holders of {e:?} at {:?}: {a:?}",
            sim.now
        );
        assert!(sim.violations.is_empty(), "{:?}", sim.violations);
        if done(sim) {
            return true;
        }
    }
    false
}

fn stale_answers(sim: &Sim, cell: CellId) -> u64 {
    sim.workers
        .values()
        .filter_map(|w| w.cell(cell))
        .map(|c| c.transfer_counters().stale_answers)
        .sum()
}

/// Shared state of a scripted trace.
#[derive(Default)]
struct Trace {
    offers: Vec<u32>,
    refused_by_b: u32,
}

/// t1 (H6-1): the B→A link is slow; B refuses attempt 1 (scripted), A queries attempt 1 and B answers the Query with
/// `Refused(1)` too; A re-offers attempt 2, B accepts it, and the **second** `Refused(1)` reaches A while it offers
/// attempt 2. Before the amendment the answers named only (e, k): A went ACTIVE again while B held e — a permanent
/// duplicate between honest Cells. Now the stale answer is dropped and B ends up the only holder.
fn t1(offer_retry_after_ticks: Option<u64>, extra_second_refusal_delay: u64) {
    let tweak: Option<fn(&mut WorkerConfig)> = match offer_retry_after_ticks {
        None => None,
        Some(_) => Some(|c: &mut WorkerConfig| c.offer_retry_after = TickSpan::from_ticks(20)),
    };
    let mut sim = sim(tweak, 7);
    let (e, a, b) = steer_across(&mut sim);
    let (ta, tb) = (token(&sim, a), token(&sim, b));
    let trace = Rc::new(RefCell::new(Trace::default()));
    let tr = trace.clone();
    sim.fault = Some(Box::new(move |env: &Envelope, _now| {
        let mut t = tr.borrow_mut();
        match (&env.from, &env.to, &env.body) {
            (Endpoint::Cell(f), Endpoint::Cell(to), Message::Offer(o))
                if *f == a && *to == b && o.offer.header.entity == e =>
            {
                let n = o.offer.header.attempt;
                t.offers.push(n);
                if n == 1 {
                    // B refuses attempt 1 (scripted: the frame B would send), over the slow link.
                    return Fault::Replace(vec![(
                        16,
                        Envelope {
                            from: Endpoint::Cell(b),
                            to: Endpoint::Cell(a),
                            lease: Some(tb),
                            body: Message::Refused {
                                entity: e,
                                epoch: o.offer.header.epoch,
                                attempt: 1,
                                to: ta,
                            },
                        },
                    )]);
                }
                Fault::Deliver
            }
            // The slow link B→A (16 ticks); B's own `Refused(1)` (the answer to the Query) a little later still.
            (Endpoint::Cell(f), Endpoint::Cell(to), body) if *f == b && *to == a => {
                if let Message::Refused { attempt: 1, .. } = body {
                    t.refused_by_b += 1;
                    return Fault::Delay(16 + extra_second_refusal_delay);
                }
                Fault::Delay(16)
            }
            _ => Fault::Deliver,
        }
    }));
    let settled = run_checked(&mut sim, e, 900, |s| {
        active(s, e) == vec![b]
            && s.workers
                .values()
                .all(|w| w.cell(a).is_none_or(|c| !c.entities().contains_key(&e)))
    });
    let t = trace.borrow();
    assert!(
        t.offers.contains(&1) && t.offers.contains(&2),
        "attempts offered: {:?}",
        t.offers
    );
    assert!(
        t.refused_by_b >= 1,
        "B answered the Query for attempt 1 with Refused(1)"
    );
    assert!(
        settled,
        "B never became the only holder: holders {:?}",
        sim.holders(e)
    );
    assert!(
        stale_answers(&sim, a) >= 1,
        "the second Refused(1) reached A while it offered attempt 2 and was dropped"
    );
    assert_eq!(active(&sim, e), vec![b], "exactly one holder at the end");
}

#[test]
fn h6_1_stale_refused_after_retry() {
    t1(None, 0);
}

/// The same trace with `offer_retry_after` (20 ticks) above `offer_query_after` (15): the race needs the second
/// `Refused(1)` 8 ticks later than the first; either order must pass (no ordering between the timers is required).
#[test]
fn h6_1_stale_refused_after_retry_slow_retry() {
    t1(Some(20), 8);
}

/// H6-1: every answer to attempt 1 is lost; a `Refused(1)` injected 9 s after the Offer is outside the refuse window
/// (8 s) and ignored: A stays OFFERING and has escalated (the window is defence in depth, never the only protection).
#[test]
fn h6_1_late_refused_ignored() {
    let mut sim = sim(None, 11);
    let (e, a, b) = steer_across(&mut sim);
    let (ta, tb) = (token(&sim, a), token(&sim, b));
    let offered = Rc::new(RefCell::new(
        None::<(vn_types::AuthorityEpoch, vn_types::Tick)>,
    ));
    let o2 = offered.clone();
    sim.fault = Some(Box::new(move |env: &Envelope, now| {
        match (&env.from, &env.to, &env.body) {
            (Endpoint::Cell(f), Endpoint::Cell(to), Message::Offer(o)) if *f == a && *to == b => {
                o2.borrow_mut().get_or_insert((o.offer.header.epoch, now));
                Fault::Drop
            }
            // Every frame from B to A and every Query from A is lost.
            (Endpoint::Cell(f), Endpoint::Cell(to), _)
                if (*f == b && *to == a) || (*f == a && *to == b) =>
            {
                Fault::Drop
            }
            _ => Fault::Deliver,
        }
    }));
    assert!(
        run_checked(&mut sim, e, 900, |_| offered.borrow().is_some()),
        "A never offered"
    );
    let (k, _) = offered.borrow().unwrap();
    // 9 s later (270 ticks), a Refused(1) arrives.
    run_checked(&mut sim, e, 270, |_| false);
    sim.inject(Envelope {
        from: Endpoint::Cell(b),
        to: Endpoint::Cell(a),
        lease: Some(tb),
        body: Message::Refused {
            entity: e,
            epoch: k,
            attempt: 1,
            to: ta,
        },
    });
    sim.fault = None;
    sim.step();
    sim.step();
    let cell_a = sim.workers.values().find_map(|w| w.cell(a)).unwrap();
    let h = &cell_a.entities()[&e];
    match &h.state {
        vn_cell_worker::EntityState::Offering(of) => {
            assert_eq!(of.offer.header.attempt, 1);
            assert!(of.escalated, "A escalated after 1 s");
        }
        other => panic!("A left OFFERING on a refusal outside the window: {other:?}"),
    }
    assert!(stale_answers(&sim, a) >= 1);
}

/// H6-2: the Commit frame is lost; B stays ARRIVING (not announced, not ACTIVE) and repeats its Accept every 8 ticks;
/// A re-sends the Commit it keeps; B becomes the only holder.
#[test]
fn h6_2_commit_lost() {
    let mut sim = sim(None, 13);
    let (e, a, b) = steer_across(&mut sim);
    let dropped = Rc::new(RefCell::new(0u32));
    let d2 = dropped.clone();
    sim.fault = Some(Box::new(move |env: &Envelope, _| match &env.body {
        Message::Commit { entity, .. } if *entity == e && env.from == Endpoint::Cell(a) => {
            let mut n = d2.borrow_mut();
            if *n == 0 {
                *n += 1;
                return Fault::Drop;
            }
            Fault::Deliver
        }
        _ => Fault::Deliver,
    }));
    // While the Commit is missing, B holds e ARRIVING: never ACTIVE, never announced.
    let mut saw_arriving = false;
    let settled = run_checked(&mut sim, e, 900, |s| {
        if s.workers
            .values()
            .filter_map(|w| w.cell(b))
            .any(|c| c.entities().get(&e).is_some_and(|h| h.is_arriving()))
        {
            saw_arriving = true;
        }
        active(s, e) == vec![b]
    });
    assert_eq!(*dropped.borrow(), 1, "the first Commit was dropped");
    assert!(saw_arriving, "B was ARRIVING while the Commit was missing");
    assert!(
        settled,
        "B never became the holder after the Commit was re-sent"
    );
    // The dropped Commit is not delivered; the one that made B ACTIVE is the re-sent copy.
    assert!(
        sim.counts.get("Commit").copied().unwrap_or(0) >= 1,
        "the Commit was re-sent"
    );
}

/// H6-2: an ARRIVING attempt the source cancels is discarded without a tombstone; the source stays the only holder.
#[test]
fn h6_2_cancelled_arrival_is_discarded() {
    let mut sim = sim(None, 17);
    let (e, a, b) = steer_across(&mut sim);
    let ta = token(&sim, a);
    // Hold every Accept from B so B stays ARRIVING; A keeps OFFERING.
    sim.fault = Some(Box::new(move |env: &Envelope, _| match &env.body {
        Message::Accept { entity, .. } | Message::Have { entity, .. }
            if *entity == e && env.from == Endpoint::Cell(b) =>
        {
            Fault::Drop
        }
        _ => Fault::Deliver,
    }));
    assert!(
        run_checked(&mut sim, e, 900, |s| {
            s.workers
                .values()
                .filter_map(|w| w.cell(b))
                .any(|c| c.entities().get(&e).is_some_and(|h| h.is_arriving()))
        }),
        "B never accepted"
    );
    let cell_b = sim.workers.values().find_map(|w| w.cell(b)).unwrap();
    let arr = match &cell_b.entities()[&e].state {
        vn_cell_worker::EntityState::Arriving(arr) => *arr,
        other => panic!("{other:?}"),
    };
    let tb = token(&sim, b);
    // The source cancels that attempt (what A sends when an Accept arrives for an attempt it will never commit).
    sim.inject(Envelope {
        from: Endpoint::Cell(a),
        to: Endpoint::Cell(b),
        lease: Some(ta),
        body: Message::Cancelled {
            entity: e,
            epoch: arr.offer.header.epoch,
            attempt: arr.offer.header.attempt,
            to: tb,
        },
    });
    sim.step();
    sim.step();
    let cell_b = sim.workers.values().find_map(|w| w.cell(b)).unwrap();
    assert!(
        !cell_b.entities().contains_key(&e),
        "the cancelled arrival was discarded"
    );
    assert_eq!(cell_b.transfer_counters().cancelled, 1);
    // The source still holds e (OFFERING: its Have answers are lost too), nobody else does.
    let holders = sim.holders(e);
    assert!(
        holders.iter().all(|(_, c, _)| *c == a) && !holders.is_empty(),
        "the source stays the only holder: {holders:?}"
    );
}

/// c1 (H6-6): B accepts A's Offer, every Accept is lost, B checkpoints and its worker is killed; the replacement is
/// granted at the next lease epoch. A's Query names B's **old** lease, so the replacement drops it (counted, no
/// answer) instead of answering `Refused` for its predecessor; the sweep settles the entity; never two ACTIVE.
#[test]
fn h6_6_replacement_drops_predecessor_query() {
    let mut sim = sim(None, 19);
    let (e, _a, b) = steer_across(&mut sim);
    sim.fault = Some(Box::new(move |env: &Envelope, _| match &env.body {
        Message::Accept { entity, .. } | Message::Have { entity, .. }
            if *entity == e && env.from == Endpoint::Cell(b) =>
        {
            Fault::Drop
        }
        _ => Fault::Deliver,
    }));
    assert!(
        run_checked(&mut sim, e, 900, |s| {
            s.workers
                .values()
                .filter_map(|w| w.cell(b))
                .any(|c| c.entities().get(&e).is_some_and(|h| h.is_arriving()))
        }),
        "B never accepted"
    );
    let old_b = token(&sim, b);
    // B checkpoints (5 s interval) with e, then its worker dies.
    run_checked(&mut sim, e, 200, |s| {
        s.store
            .last(b)
            .is_some_and(|batch| batch.entities.iter().any(|x| x.record.id == e))
    });
    let b_node = sim.holder_of(b).unwrap();
    sim.crash(b_node);
    sim.fault = None;
    let replacement = |s: &Sim| {
        s.workers
            .values()
            .filter_map(|w| w.cell(b))
            .find(|c| c.token().lease_epoch > old_b.lease_epoch)
            .map(|c| (c.token(), c.phase(), c.transfer_counters().stale_addressed))
    };
    let settled = run_checked(&mut sim, e, 1800, |s| {
        replacement(s).is_some_and(|(_, phase, _)| phase == CellPhase::Active)
            && active(s, e).len() == 1
    });
    assert!(settled, "not settled: holders {:?}", sim.holders(e));
    let (tok, _, stale) = replacement(&sim).unwrap();
    assert!(tok.lease_epoch > old_b.lease_epoch);
    assert!(
        stale >= 1,
        "the replacement dropped the Query addressed to its predecessor (bus.stale_addressed)"
    );
    assert_eq!(active(&sim, e).len(), 1, "exactly one holder");
}

/// vn-it W3code-5 regression after H6-2 (`D9.owner_only` at the gateway): with the Commit step the target announces a
/// hand-off one hop after the source signs the Commit. The source must not publish the entity's removal before that
/// announcement can reach common subscribers, or the gateway mirror drops the entity and refuses the owner's input.
/// Checked on the deltas the (fake) gateway receives: the target's `AuthorityChanged` for e arrives no later than the
/// source's removal of e.
#[test]
fn h6_2_handoff_is_announced_before_the_source_removes_the_entity() {
    let mut sim = sim(None, 23);
    let (e, a, b) = steer_across(&mut sim);
    let seen = Rc::new(RefCell::new((
        None::<vn_types::Tick>,
        None::<vn_types::Tick>,
    )));
    let s2 = seen.clone();
    sim.fault = Some(Box::new(move |env: &Envelope, now| {
        if let (Endpoint::Cell(f), Endpoint::Gateway(_), Message::Delta(d)) =
            (&env.from, &env.to, &env.body)
        {
            let mut s = s2.borrow_mut();
            if *f == b && d.authority.iter().any(|c| c.entity == e) {
                s.0.get_or_insert(now);
            }
            if *f == a && d.removed.contains(&e) {
                s.1.get_or_insert(now);
            }
        }
        Fault::Deliver
    }));
    assert!(
        run_checked(&mut sim, e, 900, |_| {
            let s = seen.borrow();
            s.0.is_some() && s.1.is_some()
        }),
        "hand-off not observed: {:?}",
        seen.borrow()
    );
    let (announced, removed) = *seen.borrow();
    assert!(
        announced.unwrap() <= removed.unwrap(),
        "the source removed e (tick {removed:?}) before the target announced it (tick {announced:?})"
    );
}
