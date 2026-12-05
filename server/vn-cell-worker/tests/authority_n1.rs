// SPDX-License-Identifier: MIT OR Apache-2.0
//! ADR-0003 revisions 4.2 (brief step 5) and 4.3 (§9), replayed on the deterministic cluster simulator: no promotion
//! of an arrival (§9.3), the dead-proof skip (§9.1), the relay and the 8 s window (§3.9 item 3, §9.4), sweep results
//! that always end (§9.5) and compare-and-set actions (§3.9 item 7). Every test checks after **each** tick that at
//! most one Cell holds the entity ACTIVE, and at the end that exactly one does.
#![cfg(feature = "testkit")]

use std::cell::RefCell;
use std::rc::Rc;

use vn_cell_worker::testkit::{Fault, Sim, SimConfig, grid_world, partition};
use vn_cell_worker::{
    Endpoint, EntityState, Envelope, Message, RelayVerdict, SweepAction, WorkerConfig,
};
use vn_repl::{InboundLink, LiveState, ReportedKind, ReportedState};
use vn_spatial::Vec2;
use vn_types::{CellId, EntityId, NodeId, SpaceId, Vec3};

/// One entity on a 3-worker grid, never turning on its own.
fn sim(seed: u64) -> Sim {
    sim_with(seed, None)
}

fn sim_with(seed: u64, tweak: Option<fn(&mut WorkerConfig)>) -> Sim {
    Sim::new(SimConfig {
        seed,
        workers: 3,
        world: grid_world(2, 2, 256.0, 64.0),
        entities: 1,
        speed: 6.0,
        turn_every: u64::MAX,
        tweak,
    })
}

fn active(sim: &Sim, e: EntityId) -> Vec<CellId> {
    sim.holders(e)
        .into_iter()
        .filter(|(_, _, a)| *a)
        .map(|(_, c, _)| c)
        .collect()
}

/// Steers the only client from its Cell A toward a neighbouring Cell B held by another worker; returns (e, A, B).
fn steer_across(sim: &mut Sim) -> (EntityId, CellId, CellId) {
    let map = partition(&grid_world(2, 2, 256.0, 64.0));
    for _ in 0..30 {
        sim.step();
    }
    let (e, pos) = (sim.clients[0].entity, sim.clients[0].pos);
    let a = active(sim, e)[0];
    let a_node = sim.holder_of(a).unwrap();
    for (dx, dy) in [(1.0f32, 0.0f32), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)] {
        let probe = Vec2::new(
            f64::from(pos.x) + f64::from(dx) * 64.0,
            f64::from(pos.y) + f64::from(dy) * 64.0,
        );
        let Some(b) = map.cell_at(SpaceId::BASE, probe) else {
            continue;
        };
        if b != a && sim.holder_of(b).is_some_and(|n| n != a_node) {
            sim.clients[0].target_vel = Vec3::new(dx * 6.0, dy * 6.0, 0.0);
            return (e, a, b);
        }
    }
    panic!("no neighbour Cell on another worker");
}

/// Runs until `done` or `limit` ticks, asserting after every tick that at most one Cell holds `e` ACTIVE and that no
/// violation was recorded.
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

fn cell(sim: &Sim, c: CellId) -> Option<&vn_cell_worker::Cell> {
    let node = sim.holder_of(c)?;
    sim.workers.get(&node)?.cell(c)
}

fn arriving(sim: &Sim, c: CellId, e: EntityId) -> bool {
    cell(sim, c).is_some_and(|x| x.entities().get(&e).is_some_and(|h| h.is_arriving()))
}

/// A fault hook that drops every frame `drop` selects (the closure sees the envelope).
fn dropping(drop: impl Fn(&Envelope) -> bool + 'static) -> vn_cell_worker::testkit::FaultHook {
    Box::new(move |env: &Envelope, _| {
        if drop(env) {
            Fault::Drop
        } else {
            Fault::Deliver
        }
    })
}

/// The answers that would let the source commit (B's Accept/Have, and the cell manager's relay to A).
fn commit_path(env: &Envelope, e: EntityId, a: CellId, b: CellId) -> bool {
    match &env.body {
        Message::Accept { entity, .. } | Message::Have { entity, .. } => {
            *entity == e && env.from == Endpoint::Cell(b)
        }
        Message::Relay { entity, cell, .. } => *entity == e && *cell == a,
        _ => false,
    }
}

/// B accepted A's Offer and is ARRIVING; A can never commit (its answers and its relay are lost). Returns A's node.
fn arrival_without_commit(sim: &mut Sim, e: EntityId, a: CellId, b: CellId) -> NodeId {
    sim.fault = Some(dropping(move |env| commit_path(env, e, a, b)));
    assert!(
        run_checked(sim, e, 900, |s| arriving(s, b, e)),
        "B never accepted"
    );
    // The owner stops, so the entity stays in B once B holds it (the assertions name B).
    sim.clients[0].target_vel = Vec3::ZERO;
    sim.holder_of(a).unwrap()
}

/// Rev 4.3 §9.3 (`n1_p_arrival_survives_source_crash`): honest A offers, B accepts, A is killed before it commits.
/// With A's batch holding the Offer copy, B is activated by a Resolve within the sweep; nothing promotes B before the
/// sweep result (no ACTIVE holder, no announcement for e) — the promotion on `CellFenced` is gone.
#[test]
fn n1_p_arrival_survives_source_crash_with_the_offer_copy() {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    // A checkpoints its Offer copy (its next interval), then dies.
    assert!(
        run_checked(&mut sim, e, 400, |s| s
            .store
            .last(a)
            .is_some_and(|x| x.offer_copies.iter().any(|c| c.record.id == e))),
        "A never checkpointed the Offer copy"
    );
    sim.crash(a_node);
    // Until the sweep result: B stays ARRIVING (never ACTIVE, never announced).
    let resolved = run_checked(&mut sim, e, 900, |s| {
        if !arriving(s, b, e) {
            return true;
        }
        assert!(active(s, e).is_empty(), "an arrival was promoted");
        false
    });
    assert!(resolved, "B's arrival was never decided");
    let b_cell = cell(&sim, b).unwrap();
    let h = &b_cell.entities()[&e];
    assert!(h.is_active(), "B lost the sweep: {:?}", sim.holders(e));
    assert!(
        matches!(h.inbound, InboundLink::Resolve(_)),
        "B is ACTIVE only by the sweep's Resolve: {:?}",
        h.inbound
    );
    sim.run(60);
    assert_eq!(active(&sim, e).len(), 1, "exactly one holder");
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
}

/// The same with A's batch older than the Offer (a record at k): the arrival is no evidence, A's replacement is
/// restored by Resolve and B discards (rev 4.3 §9.3, `n1_p_arrival_survives_source_crash` second half).
#[test]
fn n1_p_arrival_survives_source_crash_older_batch() {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    assert!(
        sim.store
            .last(a)
            .is_some_and(|x| x.entities.iter().any(|r| r.record.id == e)
                && !x.offer_copies.iter().any(|c| c.record.id == e)),
        "precondition: A's last batch holds e as a record"
    );
    sim.crash(a_node);
    let settled = run_checked(&mut sim, e, 900, |s| {
        !arriving(s, b, e) && active(s, e).len() == 1
    });
    assert!(settled, "not settled: {:?}", sim.holders(e));
    assert_eq!(active(&sim, e), vec![a], "A's replacement restored e");
    let b_cell = cell(&sim, b).unwrap();
    assert!(!b_cell.entities().contains_key(&e), "B discarded");
    assert_eq!(b_cell.transfer_counters().discarded, 1);
    assert!(
        b_cell.rtj().incoming(e).is_none(),
        "the incoming entry is forgotten"
    );
}

/// Rev 4.3 §9.1 (`n1_1_dead_proof_record_is_skipped`, trace h1): B is ARRIVING on A's Offer when A is fenced, and
/// writes its next batch before it gets a sweep result. The store skips e (its proof's lease is dead), commits the
/// rest and names e; no security event, B not fenced, no `ArrivalCheckpointed`. The sweep (A's batch holds the copy)
/// then activates B by Resolve and B's next batch stores e under the Resolve.
#[test]
fn n1_1_dead_proof_record_is_skipped() {
    // Checkpoints every second, so B writes between the fence and its (held back) sweep result well before the cell
    // manager would fence it for not acknowledging (4 × report_wait).
    let mut sim = sim_with(
        31,
        Some(|c| {
            c.checkpoint_interval = vn_types::TickSpan::from_secs(1);
            c.checkpoint_retry = vn_types::TickSpan::from_ticks(10);
        }),
    );
    let (e, a, b) = steer_across(&mut sim);
    // Trace h1: B's first batch holding e is written after A's fence (until then B's writes are lost), and B's sweep
    // results are held back until that batch was answered; ArrivalCheckpointed for e is counted.
    let acks = Rc::new(RefCell::new(0u32));
    let held = Rc::new(RefCell::new(true));
    let fenced_a = Rc::new(RefCell::new(false));
    let (acks2, held2, fenced2) = (Rc::clone(&acks), Rc::clone(&held), Rc::clone(&fenced_a));
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if commit_path(env, e, a, b) {
            return Fault::Drop;
        }
        match &env.body {
            Message::CellFenced { cell, .. } if *cell == a => {
                *fenced2.borrow_mut() = true;
                Fault::Deliver
            }
            Message::CheckpointWrite(batch) if batch.cell == b && !*fenced2.borrow() => Fault::Drop,
            Message::ArrivalCheckpointed { entity, .. } if *entity == e => {
                *acks2.borrow_mut() += 1;
                Fault::Deliver
            }
            Message::Sweep { cell, .. } if *cell == b && *held2.borrow() => Fault::Drop,
            _ => Fault::Deliver,
        }
    }));
    assert!(
        run_checked(&mut sim, e, 900, |s| arriving(s, b, e)),
        "B never accepted"
    );
    sim.clients[0].target_vel = Vec3::ZERO;
    let a_node = sim.holder_of(a).unwrap();
    assert!(run_checked(&mut sim, e, 400, |s| s
        .store
        .last(a)
        .is_some_and(|x| x
            .offer_copies
            .iter()
            .any(|c| c.record.id == e))));
    sim.crash(a_node);
    assert!(
        run_checked(&mut sim, e, 900, |s| s.store.skipped.contains(&(b, e))),
        "B's batch was never skipped"
    );
    assert!(
        sim.store
            .last(b)
            .is_some_and(|x| x.entities.iter().all(|r| r.record.id != e)),
        "the stored batch has no e"
    );
    assert!(sim.store.refusals.is_empty(), "{:?}", sim.store.refusals);
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
    assert!(
        arriving(&sim, b, e),
        "B still ARRIVING (not fenced, not promoted)"
    );
    *held.borrow_mut() = false;
    let stored = run_checked(&mut sim, e, 900, |s| {
        s.store.last(b).is_some_and(|x| {
            x.entities
                .iter()
                .any(|r| r.record.id == e && matches!(r.inbound, InboundLink::Resolve(_)))
        })
    });
    assert!(stored, "B's next batch never stored e under its Resolve");
    assert_eq!(active(&sim, e), vec![b]);
    assert_eq!(
        *acks.borrow(),
        0,
        "no ArrivalCheckpointed for an arrival A never committed"
    );
}

/// Rev 4.2 §3.2 item 5 and §3.9 item 3: every Commit frame is lost for good; B escalates after 1 s and the cell
/// manager relays A's Commit (from A's RTJ). B goes ACTIVE with the committed link; nothing is stuck ARRIVING.
#[test]
fn target_escalation_relays_a_lost_commit() {
    let mut sim = sim(23);
    let (e, a, b) = steer_across(&mut sim);
    sim.fault = Some(dropping(
        move |env| matches!(&env.body, Message::Commit { entity, .. } if *entity == e && env.from == Endpoint::Cell(a)),
    ));
    assert!(run_checked(&mut sim, e, 900, |s| arriving(s, b, e)));
    let done = run_checked(&mut sim, e, 120, |s| active(s, e) == vec![b]);
    assert!(done, "B never got the Commit: {:?}", sim.holders(e));
    let h = &cell(&sim, b).unwrap().entities()[&e];
    assert!(
        matches!(h.inbound, InboundLink::Committed(_)),
        "{:?}",
        h.inbound
    );
    assert!(
        cell(&sim, b)
            .unwrap()
            .transfer_counters()
            .target_escalations
            >= 1
    );
    assert!(
        sim.cm
            .stats
            .relays
            .iter()
            .any(|(_, c, x, v)| *c == b && *x == e && matches!(v, RelayVerdict::Commit(_))),
        "{:?}",
        sim.cm.stats.relays
    );
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}

/// Rev 4.3 §9.4 (`n1_4_relay_refusal_after_the_window`): every frame A → B is lost for 9 s; A offers (n = 1),
/// queries, escalates; the cell manager asks B (it does not know the attempt) and tells A, but that answer reaches A
/// only after the 8 s Refused window. A is ACTIVE at k again (the window is for the target's own frames only) and
/// offers n = 2 once the link is back. The late `Offer(1)` is then delivered to B: refused or cancelled; one holder.
#[test]
fn n1_4_relay_refusal_after_the_window() {
    let mut sim = sim(23);
    let (e, a, b) = steer_across(&mut sim);
    let first = Rc::new(RefCell::new(None::<(Envelope, vn_types::Tick)>));
    let first2 = Rc::clone(&first);
    sim.fault = Some(Box::new(move |env: &Envelope, now| {
        let a_to_b = env.from == Endpoint::Cell(a) && env.to == Endpoint::Cell(b);
        if let Some((_, t0)) = *first2.borrow()
            && now.checked_since(t0).is_some_and(|d| d.get() >= 270)
        {
            return Fault::Deliver;
        }
        if a_to_b {
            if let Message::Offer(m) = &env.body
                && m.offer.header.entity == e
                && first2.borrow().is_none()
            {
                *first2.borrow_mut() = Some((env.clone(), now));
            }
            return Fault::Drop;
        }
        // The relay's answer to A arrives late: after the 8 s window.
        if matches!(&env.body, Message::Relay { cell, .. } if *cell == a) {
            return Fault::Delay(260);
        }
        Fault::Deliver
    }));
    // The relay answer arrives and A is ACTIVE again at k.
    let back = run_checked(&mut sim, e, 900, |s| {
        s.cm.stats
            .relays
            .iter()
            .any(|(_, c, _, v)| *c == a && *v == RelayVerdict::Refused)
            && cell(s, a).is_some_and(|x| {
                x.entities()
                    .get(&e)
                    .is_some_and(|h| matches!(h.state, EntityState::Active))
            })
    });
    assert!(back, "A never returned to ACTIVE: {:?}", sim.holders(e));
    // Then A offers again (n = 2) and its target takes e.
    let moved = run_checked(&mut sim, e, 900, |s| {
        let x = active(s, e);
        x.len() == 1 && x[0] != a
    });
    assert!(
        moved,
        "the second attempt never completed: {:?}",
        sim.holders(e)
    );
    // The late Offer(1) reaches B now: refused (watermark) — never a second holder.
    let (late, _) = first.borrow().clone().expect("captured Offer(1)");
    sim.fault = None;
    sim.inject(late);
    assert!(!run_checked(&mut sim, e, 120, |_| false));
    assert_eq!(active(&sim, e).len(), 1, "exactly one holder");
}

/// Rev 4.2 §3.9 item 7 (`h6_9_cas_nack`): a sweep action whose `was` no longer matches the Cell's state is not
/// applied; the Cell's acknowledgement nacks it with its current report (the cell manager decides again).
#[test]
fn h6_9_cas_nack() {
    let mut sim = sim(23);
    for _ in 0..30 {
        sim.step();
    }
    let e = sim.clients[0].entity;
    let a = active(&sim, e)[0];
    let acks = Rc::new(RefCell::new(Vec::new()));
    let acks2 = Rc::clone(&acks);
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if let Message::SweepAck { seq, nacks, .. } = &env.body {
            acks2.borrow_mut().push((*seq, nacks.clone()));
        }
        Fault::Deliver
    }));
    let epoch = cell(&sim, a).unwrap().entities()[&e].record.authority_epoch;
    // A Drop computed from a stale report (ARRIVING), while the Cell holds e ACTIVE.
    let stale = SweepAction::Drop {
        entity: e,
        upto: epoch,
        cancel: false,
        was: ReportedState {
            kind: ReportedKind::Arriving,
            epoch,
            attempt: 1,
        },
    };
    let sweep = |seq| Envelope {
        from: Endpoint::CellManager,
        to: Endpoint::Cell(a),
        lease: None,
        body: Message::Sweep {
            cell: a,
            seq,
            actions: vec![stale.clone()],
        },
    };
    sim.inject(sweep(900));
    sim.run(3);
    assert_eq!(active(&sim, e), vec![a], "the stale Drop was not applied");
    let got = acks.borrow().clone();
    assert_eq!(got.len(), 1, "{got:?}");
    let (seq, nacks) = &got[0];
    assert_eq!(*seq, 900);
    assert!(
        nacks
            .iter()
            .any(|r| r.entity == e && matches!(r.state, LiveState::Active { .. })),
        "the nack carries the current report: {nacks:?}"
    );
    // A repeated result is acknowledged again, with the same nacks, and applies nothing.
    sim.inject(sweep(900));
    sim.run(3);
    assert_eq!(acks.borrow().len(), 2);
    assert_eq!(acks.borrow()[1], got[0]);
    assert_eq!(active(&sim, e), vec![a]);
    assert_eq!(cell(&sim, a).unwrap().transfer_counters().sweep_nacks, 1);
}

/// Rev 4.3 §9.5 (`n1_5_lost_ack_is_repeated`): the loser's first `SweepAck` is lost; the cell manager re-sends the
/// result, the loser acknowledges it again without applying it twice, and the winner's Activate (which waits for
/// that acknowledgement) follows.
#[test]
fn n1_5_lost_ack_is_repeated() {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    let dropped = Rc::new(RefCell::new(0u32));
    let dropped2 = Rc::clone(&dropped);
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if commit_path(env, e, a, b) {
            return Fault::Drop;
        }
        if matches!(&env.body, Message::SweepAck { cell, .. } if cell.cell == b)
            && *dropped2.borrow() == 0
        {
            *dropped2.borrow_mut() += 1;
            return Fault::Drop;
        }
        Fault::Deliver
    }));
    sim.crash(a_node);
    let settled = run_checked(&mut sim, e, 1200, |s| {
        active(s, e).len() == 1 && !arriving(s, b, e)
    });
    assert!(settled, "not settled: {:?}", sim.holders(e));
    assert_eq!(*dropped.borrow(), 1, "B's first acknowledgement was lost");
    assert!(sim.cm.stats.resends >= 1, "the result was re-sent");
    assert_eq!(active(&sim, e), vec![a], "A's replacement won");
    assert_eq!(
        cell(&sim, b).unwrap().transfer_counters().discarded,
        1,
        "the Discard was applied once"
    );
}

/// Rev 4.3 §9.5 (`n1_5_silent_loser_is_fenced`): a loser that never acknowledges its Discard is fenced into the
/// sweep after 4 × `report_wait`; the winner activates; one holder.
#[test]
fn n1_5_silent_loser_is_fenced() {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    sim.fault = Some(dropping(move |env| {
        commit_path(env, e, a, b)
            || matches!(&env.body, Message::SweepAck { cell, .. } if cell.cell == b)
    }));
    let b_lease = sim.cm.leases()[&b].1;
    sim.crash(a_node);
    let settled = run_checked(&mut sim, e, 1800, |s| {
        s.cm.leases()[&b].1 > b_lease && active(s, e).len() == 1
    });
    assert!(
        settled,
        "not settled: {:?} stalled {}",
        sim.holders(e),
        sim.cm.stats.stalled
    );
    assert!(sim.cm.stats.stalled >= 1, "the sweep-stalled warning");
    sim.fault = None;
    sim.run(600);
    assert_eq!(
        active(&sim, e).len(),
        1,
        "exactly one holder: {:?}",
        sim.holders(e)
    );
}

/// Rev 4.3 §9.2 item 11 (deferred tombstone; `n1_2_despawn_before_checkpoint_settles`, worker half): an entity
/// despawned before any committed batch of its Cell listed it is not forgotten silently: its last record rides in the
/// next batch (an unsettled sweep decision is settled by it) and the tombstone follows once that batch committed. The
/// store refuses nothing and e never comes back.
#[test]
fn n1_2_deferred_tombstone_rides_after_the_record() {
    let mut sim = sim(37);
    for _ in 0..30 {
        sim.step();
    }
    let e0 = sim.clients[0].entity;
    let c = active(&sim, e0)[0];
    let node = sim.holder_of(c).unwrap();
    let pos = cell(&sim, c).unwrap().entities()[&e0].record.kin.pos;
    let now = sim.now;
    let w = sim.workers.get_mut(&node).unwrap();
    let e = w
        .spawn(
            c,
            1,
            vn_repl::Kinematics {
                pos,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert!(w.despawn(c, e, now), "despawned before any checkpoint");
    let (mut record_seen, mut tomb_after_record) = (false, false);
    for _ in 0..600 {
        sim.step();
        if let Some(b) = sim.store.last(c) {
            if b.entities.iter().any(|x| x.record.id == e) {
                record_seen = true;
            }
            if record_seen && b.tombstones.iter().any(|t| t.entity == e) {
                assert!(b.entities.iter().all(|x| x.record.id != e));
                tomb_after_record = true;
            }
        }
        assert!(sim.holders(e).is_empty(), "the despawned entity came back");
    }
    assert!(
        record_seen,
        "the despawned entity's last record was never written"
    );
    assert!(tomb_after_record, "no tombstone after the record committed");
    assert!(sim.store.refusals.is_empty(), "{:?}", sim.store.refusals);
}

// ---------------------------------------------------------------------------------------------------------------
// Rev 4.3 §9.2 (N1-2, N1-3): settled before closed; rev 4.2 §2.3: the store gate
// ---------------------------------------------------------------------------------------------------------------

/// Drops every checkpoint write of `cell` under `lease` (that Cell "has written no batch since").
fn no_writes_of(cell: CellId, lease: vn_types::LeaseEpoch) -> impl Fn(&Envelope) -> bool {
    move |env: &Envelope| matches!(&env.body, Message::CheckpointWrite(b) if b.cell == cell && b.lease_epoch == lease)
}

/// True once a sweep decision for `e` names `cell` as its winner.
fn decided_for(sim: &Sim, e: EntityId, cell: CellId) -> bool {
    sim.cm.stats.decisions.iter().any(|(_, _, d)| {
        d.entity == e
            && matches!(
                &d.winner,
                Some(vn_repl::Winner::Keep { cell: c } | vn_repl::Winner::Restore { cell: c, .. })
                    if *c == cell
            )
    })
}

/// Runs until the cm closed `(cell, lease)` and exactly one Cell holds `e` ACTIVE, checking the "settled before
/// closed" order on every tick: when `SweepClosed{cell, lease}` appears, a committed batch of the holder's current
/// lease already holds e (a record under a committed link or a Resolve, or that Cell's own Offer copy).
fn settle_and_check_close(
    sim: &mut Sim,
    e: EntityId,
    cell: CellId,
    lease: vn_types::LeaseEpoch,
    limit: u64,
) -> bool {
    let mut closed_seen = false;
    run_checked(sim, e, limit, |s| {
        let closed = s
            .store
            .closed
            .iter()
            .any(|(_, c, l)| *c == cell && *l == lease);
        if closed && !closed_seen {
            closed_seen = true;
            let holder = active(s, e);
            assert_eq!(
                holder.len(),
                1,
                "closed with no single holder: {:?}",
                s.holders(e)
            );
            let h = holder[0];
            let b = s.store.last(h).expect("the holder checkpointed");
            assert_eq!(
                Some(b.lease_epoch),
                s.cm.leases().get(&h).map(|x| x.1),
                "settled by a batch of the holder's current lease"
            );
            assert!(
                vn_repl::batch_settles(b, e, vn_types::AuthorityEpoch::ZERO),
                "SweepClosed for ({cell:?}, {lease:?}) before a committed batch of {h:?} held e"
            );
        }
        closed_seen && active(s, e).len() == 1
    })
}

/// Common k1 set-up: A hands e to B (committed) while B's checkpoint writes are lost; A is killed at once (its last
/// batch: e at k as a record). Returns (sim, e, A, B, A's lease, B's node).
fn k1_setup(seed: u64) -> (Sim, EntityId, CellId, CellId, vn_types::LeaseEpoch, NodeId) {
    let mut sim = sim(seed);
    let (e, a, b) = steer_across(&mut sim);
    let b_lease = sim.cm.leases()[&b].1;
    sim.fault = Some(dropping(no_writes_of(b, b_lease)));
    assert!(
        run_checked(&mut sim, e, 900, |s| active(s, e) == vec![b]),
        "B never committed"
    );
    sim.clients[0].target_vel = Vec3::ZERO;
    let a_lease = sim.cm.leases()[&a].1;
    let a_node = sim.holder_of(a).unwrap();
    let b_node = sim.holder_of(b).unwrap();
    assert!(
        sim.store
            .last(a)
            .is_some_and(|x| x.entities.iter().any(|r| r.record.id == e)),
        "precondition: A's last batch holds e at k as a record"
    );
    sim.crash(a_node);
    (sim, e, a, b, a_lease, b_node)
}

/// Rev 4.3 §9.2 (`n1_2_winner_dies_before_applying`, trace k1): A hands e to B (committed); B has written no batch
/// since; A is killed; the sweep decides for B (Resolve) and B is killed before it applies. A's lease-1 batch is still
/// in the store, the second sweep restores e from it in A's replacement by Resolve, exactly one holder, and
/// `SweepClosed` for (A, 1) only after the holder's batch holds e.
#[test]
fn n1_2_winner_dies_before_applying() {
    let (mut sim, e, a, b, a_lease, b_node) = k1_setup(31);
    assert!(
        run_checked(&mut sim, e, 900, |s| decided_for(s, e, b)),
        "the first sweep never decided for B"
    );
    // Killed before the Activate is delivered (it is still on the bus).
    sim.crash(b_node);
    assert!(sim.cm.unsettled.get(e).is_some(), "an entry for e exists");
    assert!(
        sim.cm.unsettled.keeps((a, a_lease)),
        "the entry keeps A's fenced lease"
    );
    // A's lease-1 batch stays in the store whatever A's replacement writes, until (A, 1) closes.
    let kept = move |s: &Sim| {
        s.store.latest_at(a, a_lease).is_some_and(|x| {
            x.lease_epoch == a_lease && x.entities.iter().any(|r| r.record.id == e)
        }) || s
            .store
            .closed
            .iter()
            .any(|(_, c, l)| *c == a && *l == a_lease)
    };
    assert!(kept(&sim));
    let b_lease = sim.cm.leases()[&b].1;
    assert!(
        run_checked(&mut sim, e, 600, |s| {
            assert!(kept(s), "A's lease-1 batch went before its lease closed");
            s.cm.leases()[&b].1 > b_lease && active(s, e).len() == 1
        }),
        "the second sweep did not restore e: {:?}",
        sim.holders(e)
    );
    assert_eq!(active(&sim, e), vec![a], "restored in A's replacement");
    let h = &cell(&sim, a).unwrap().entities()[&e];
    assert!(
        matches!(h.inbound, InboundLink::Resolve(_)),
        "{:?}",
        h.inbound
    );
    assert!(
        settle_and_check_close(&mut sim, e, a, a_lease, 1200),
        "(A, {a_lease:?}) never closed: unsettled {:?}",
        sim.cm.unsettled.get(e)
    );
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
}

/// Rev 4.3 §9.2 (`n1_2_winner_dies_after_applying`): B applies its Activate and is killed before its next
/// checkpoint. "Close when every Activate is acknowledged" loses e here; settled-before-closed restores it from A's
/// kept batch.
#[test]
fn n1_2_winner_dies_after_applying() {
    let (mut sim, e, a, b, a_lease, b_node) = k1_setup(31);
    assert!(
        run_checked(&mut sim, e, 900, |s| cell(s, b).is_some_and(|c| c
            .entities()
            .get(&e)
            .is_some_and(
                |h| h.is_active() && matches!(h.inbound, InboundLink::Resolve(_))
            ))),
        "B never applied its Activate"
    );
    sim.crash(b_node);
    assert!(sim.cm.unsettled.keeps((a, a_lease)));
    let b_lease = sim.cm.leases()[&b].1;
    assert!(
        run_checked(&mut sim, e, 900, |s| {
            s.cm.leases()[&b].1 > b_lease && active(s, e).len() == 1
        }),
        "e lost: {:?}",
        sim.holders(e)
    );
    assert_eq!(active(&sim, e), vec![a], "restored from A's kept batch");
    assert!(settle_and_check_close(&mut sim, e, a, a_lease, 1200));
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
}

/// Rev 4.3 §9.2 (`n1_2_arriving_winner_dies`, k1 as TLC printed it): A offers e to B; B accepts; A checkpoints its
/// Offer copy and is killed; B (ARRIVING) wins by Resolve and is killed before applying. e is restored from A's kept
/// batch (the Offer copy) by Resolve; exactly one holder.
#[test]
fn n1_2_arriving_winner_dies() {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    assert!(
        run_checked(&mut sim, e, 400, |s| s
            .store
            .last(a)
            .is_some_and(|x| x.offer_copies.iter().any(|c| c.record.id == e))),
        "A never checkpointed the Offer copy"
    );
    let a_lease = sim.cm.leases()[&a].1;
    let b_node = sim.holder_of(b).unwrap();
    sim.crash(a_node);
    assert!(
        run_checked(&mut sim, e, 900, |s| decided_for(s, e, b)),
        "the sweep never decided for B"
    );
    sim.crash(b_node);
    assert!(sim.cm.unsettled.keeps((a, a_lease)));
    let b_lease = sim.cm.leases()[&b].1;
    let restored = run_checked(&mut sim, e, 900, |s| {
        s.cm.leases()[&b].1 > b_lease && active(s, e).len() == 1
    });
    assert!(restored, "e lost: {:?}", sim.holders(e));
    let holder = active(&sim, e)[0];
    let h = &cell(&sim, holder).unwrap().entities()[&e];
    assert!(
        matches!(h.inbound, InboundLink::Resolve(_)),
        "{:?}",
        h.inbound
    );
    assert!(settle_and_check_close(&mut sim, e, a, a_lease, 1200));
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
}

/// Rev 4.2 §2.3 / H6-12b (`h6_12_replacement_cannot_overwrite_batch`, scratch trace x2b): Z holds e in its committed
/// batch and dies; its replacement writes an empty batch before its sweep result: refused `Recovering` (no event),
/// the fenced batch stays the latest, and the sweep restores e.
#[test]
fn h6_12_replacement_cannot_overwrite_batch() {
    let mut sim = sim(37);
    sim.run(200);
    let e = sim.clients[0].entity;
    sim.clients[0].target_vel = Vec3::ZERO;
    let z = active(&sim, e)[0];
    assert!(
        run_checked(&mut sim, e, 400, |s| s
            .store
            .last(z)
            .is_some_and(|x| x.entities.iter().any(|r| r.record.id == e))),
        "Z never checkpointed e"
    );
    let z_lease = sim.cm.leases()[&z].1;
    let z_node = sim.holder_of(z).unwrap();
    // The first sweep result to Z's replacement is held back (less than the 4 x report_wait stall fence), so the
    // forged write comes first.
    let held = Rc::new(RefCell::new(false));
    sim.fault = Some(Box::new(move |env: &Envelope, _| match &env.body {
        Message::Sweep { cell, .. } if *cell == z && !*held.borrow() => {
            *held.borrow_mut() = true;
            Fault::Delay(30)
        }
        _ => Fault::Deliver,
    }));
    sim.crash(z_node);
    assert!(
        run_checked(&mut sim, e, 400, |s| s.cm.leases()[&z].1 > z_lease),
        "Z was never re-granted"
    );
    let (r_node, r_lease) = sim.cm.leases()[&z];
    let base = sim.store.last(z).cloned().expect("Z's batch");
    let forged = vn_repl::CheckpointBatch {
        lease_epoch: r_lease,
        tick: sim.now,
        writer: r_node,
        entities: vn_types::BoundedVec::empty(),
        offer_copies: vn_types::BoundedVec::empty(),
        tombstones: vn_types::BoundedVec::empty(),
        ..base
    };
    sim.inject(Envelope {
        from: Endpoint::Cell(z),
        to: Endpoint::Store,
        lease: Some(vn_types::CellLeaseToken {
            cell: z,
            lease_epoch: r_lease,
        }),
        body: Message::CheckpointWrite(Box::new(forged)),
    });
    sim.step();
    assert!(
        sim.store
            .refusals
            .iter()
            .any(|(c, r)| *c == z && *r == vn_cell_worker::msg::StoreRefusal::Recovering),
        "the replacement's early write was not refused: {:?}",
        sim.store.refusals
    );
    assert_eq!(
        sim.store.last(z).map(|b| b.lease_epoch),
        Some(z_lease),
        "the fenced batch is still the latest"
    );
    let restored = run_checked(&mut sim, e, 600, |s| active(s, e) == vec![z]);
    assert!(restored, "e not restored: {:?}", sim.holders(e));
    assert!(sim.events.is_empty(), "no security event: {:?}", sim.events);
}

/// Rev 4.3 §9.2 (`n1_2_settles_and_closes`): after a crash and its sweep every entry is settled within 2C (+ one
/// settling pass), `SweepClosed` goes for every fenced lease, and the store keeps none of their batches.
#[test]
fn n1_2_settles_and_closes() {
    let mut sim = Sim::new(SimConfig {
        seed: 41,
        workers: 3,
        world: grid_world(2, 2, 256.0, 64.0),
        entities: 12,
        speed: 4.0,
        turn_every: 300,
        tweak: None,
    });
    sim.run(400);
    let victim = sim.random_worker().unwrap();
    let fenced: Vec<(CellId, vn_types::LeaseEpoch)> = sim
        .cm
        .leases()
        .iter()
        .filter(|(_, (n, _))| *n == victim)
        .map(|(c, (_, l))| (*c, *l))
        .collect();
    assert!(!fenced.is_empty());
    sim.crash(victim);
    let sweeps = sim.cm.stats.sweeps;
    for _ in 0..600 {
        sim.step();
        if sim.cm.stats.sweeps > sweeps {
            break;
        }
    }
    assert!(sim.cm.stats.sweeps > sweeps, "no sweep");
    let decided_at = sim.now;
    let c = sim.config().checkpoint_interval.get();
    let limit = c.saturating_mul(3).saturating_add(60);
    let mut done = false;
    for _ in 0..limit {
        sim.step();
        if sim.cm.unsettled.is_empty() && sim.cm.unclosed.is_empty() {
            done = true;
            break;
        }
    }
    assert!(
        done,
        "not settled within 2C (+1 pass) of {decided_at:?}: {} entries, unclosed {:?}",
        sim.cm.unsettled.len(),
        sim.cm.unclosed
    );
    for (c, l) in &fenced {
        assert!(
            sim.store.closed.iter().any(|(_, x, y)| x == c && y == l),
            "no SweepClosed for ({c:?}, {l:?})"
        );
        assert!(sim.store.kept(*c).is_empty(), "{c:?} still keeps a batch");
    }
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}

/// Rev 4.3 §9.5 item 3 (`n1_5_nack_cap_warns`): a scripted Cell nacks its Discard again and again (every
/// acknowledgement replaced by a nack with a stale ARRIVING report). Above `SWEEP_REDECIDE_MAX` re-decisions the cell
/// manager raises `repl.sweep_stalled`; with the M3 switch on it also fences that Cell into a sweep. One holder.
fn nack_cap(m3: bool) -> (u64, bool) {
    let mut sim = sim(31);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    sim.cm.m3_fence_on_stall = m3;
    let h = cell(&sim, b).unwrap().entities()[&e].clone();
    let InboundLink::Offer(offer) = h.inbound else {
        panic!("B is ARRIVING on A's Offer: {:?}", h.inbound)
    };
    let stale = vn_repl::LiveReport {
        cell: b,
        entity: e,
        state: LiveState::Arriving {
            offer,
            record: h.record.clone(),
            lineage: h.lineage.clone(),
        },
    };
    let nacked = Rc::new(RefCell::new(0u32));
    let n2 = Rc::clone(&nacked);
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if commit_path(env, e, a, b) {
            return Fault::Drop;
        }
        match &env.body {
            Message::SweepAck { cell, seq, .. } if cell.cell == b => {
                *n2.borrow_mut() += 1;
                Fault::Replace(vec![(
                    0,
                    Envelope {
                        body: Message::SweepAck {
                            cell: *cell,
                            seq: *seq,
                            nacks: vec![stale.clone()],
                        },
                        ..env.clone()
                    },
                )])
            }
            _ => Fault::Deliver,
        }
    }));
    let b_lease = sim.cm.leases()[&b].1;
    sim.crash(a_node);
    let stalled = run_checked(&mut sim, e, 1500, |s| s.cm.stats.stalled >= 1);
    assert!(
        stalled,
        "no repl.sweep_stalled after {} nacks",
        nacked.borrow()
    );
    assert!(
        *nacked.borrow() > vn_repl::SWEEP_REDECIDE_MAX,
        "stalled only above the cap: {} nacks",
        nacked.borrow()
    );
    sim.fault = None;
    sim.run(900);
    assert_eq!(
        active(&sim, e).len(),
        1,
        "exactly one holder: {:?}",
        sim.holders(e)
    );
    (sim.cm.stats.stalled, sim.cm.leases()[&b].1 > b_lease)
}

#[test]
fn n1_5_nack_cap_warns() {
    let (stalled, fenced) = nack_cap(false);
    assert!(stalled >= 1, "the warning");
    assert!(!fenced, "until M3 the nacking Cell is only reported");
    let (stalled, fenced) = nack_cap(true);
    assert!(stalled >= 1);
    assert!(
        fenced,
        "with the M3 switch the nacking Cell is fenced into a sweep"
    );
}

/// Rev 4.3 §9.2 item 7 (`n1_2_cm_restart_with_open_decision`): a sweep decides an entity `e` (leaving an open
/// unsettled entry and an unclosed fenced lease whose batch is kept in the store). Before the winner checkpoints `e`,
/// the cell manager restarts (wiping all in-memory `unsettled` / `runs`), and then the winner ALSO crashes before
/// checkpointing. Re-sweeping the Raft-durable `unclosed` leases recovers `e` from the kept batch: 0 duplicates,
/// 0 losses.
#[test]
fn n1_2_cm_restart_with_open_decision() {
    let mut sim = sim(41);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);

    // Block checkpoints from B so the sweep's decision stays open (unsettled) and A's fenced lease stays unclosed.
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if commit_path(env, e, a, b) {
            return Fault::Drop;
        }
        if matches!(env.body, Message::CheckpointWrite(_)) && env.from == Endpoint::Cell(b) {
            return Fault::Drop;
        }
        Fault::Deliver
    }));
    let sweeps = sim.cm.stats.sweeps;
    sim.crash(a_node);
    assert!(
        run_checked(&mut sim, e, 600, |s| {
            s.cm.stats.sweeps > sweeps && !s.cm.unsettled.is_empty()
        }),
        "sweep never produced an open unsettled decision"
    );
    assert!(
        !sim.cm.unclosed.is_empty(),
        "fenced lease must stay unclosed while unsettled"
    );

    // Cell manager restarts while the decision is still open (in-memory unsettled wiped; unclosed survives).
    sim.restart_cm();
    // Now crash the winner (who never checkpointed e) before the restarted CM finishes settling!
    let winner_node = sim
        .holders(e)
        .into_iter()
        .map(|(n, _, _)| n)
        .next()
        .unwrap_or_else(|| sim.cm.leases()[&b].0);
    sim.fault = None;
    sim.crash(winner_node);
    let _ = sim.restart_worker();

    assert!(
        run_checked(&mut sim, e, 1500, |s| active(s, e).len() == 1),
        "entity lost after cm restart + winner crash: {:?}",
        sim.holders(e)
    );
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}

/// Rev 4.3 §9.2 item 7 / ColdKeeps (`n1_2_world_crash_with_open_decision`): a sweep decides `e` (unsettled, kept
/// batch in the store, `unclosed` non-empty). Before the winner checkpoints `e`, the **entire world** crashes
/// (`crash_all` + `cold_start`). The cold-start sweep reads kept batches of `unclosed` leases (`ColdKeeps`) and
/// restores `e` with 0 duplicates and 0 losses.
#[test]
fn n1_2_world_crash_with_open_decision() {
    let mut sim = sim(42);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);

    // Block B's checkpoints so B does not persist e before the whole-world crash.
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if commit_path(env, e, a, b) {
            return Fault::Drop;
        }
        if matches!(env.body, Message::CheckpointWrite(_)) && env.from == Endpoint::Cell(b) {
            return Fault::Drop;
        }
        Fault::Deliver
    }));
    let sweeps = sim.cm.stats.sweeps;
    sim.crash(a_node);
    assert!(
        run_checked(&mut sim, e, 600, |s| {
            s.cm.stats.sweeps > sweeps && !s.cm.unsettled.is_empty()
        }),
        "sweep never produced an open unsettled decision"
    );
    assert!(!sim.cm.unclosed.is_empty());

    // Whole-world power cut before the winner checkpoints!
    sim.fault = None;
    sim.crash_all();
    sim.cold_start(2);

    assert!(
        run_checked(&mut sim, e, 1500, |s| active(s, e).len() == 1),
        "entity lost across whole-world crash with open decision: {:?}",
        sim.holders(e)
    );
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}

/// Rev 4.3 N1-3 (`n1_3_chain_lost_commit_two_crashes`): A hands off `e` to B with `Commit` dropped (B is ARRIVING
/// on A's Offer), A crashes, sweep decides while B is still ARRIVING, and a second worker crash hits B's worker
/// before settling. Throughout both crashes `active(e).len() <= 1`, and once recovered `e` is ACTIVE at exactly
/// one Cell with 0 duplicates and 0 losses.
#[test]
fn n1_3_chain_lost_commit_two_crashes() {
    let mut sim = sim(43);
    let (e, a, b) = steer_across(&mut sim);
    let a_node = arrival_without_commit(&mut sim, e, a, b);
    let b_node = sim.cm.leases()[&b].0;

    // First crash: A crashes while B is ARRIVING with Commit lost.
    sim.crash(a_node);
    let sweeps = sim.cm.stats.sweeps;
    assert!(
        run_checked(&mut sim, e, 600, |s| s.cm.stats.sweeps > sweeps),
        "first sweep never ran"
    );
    // Second crash: crash B's worker right after the first sweep decides (before settling)!
    sim.fault = None;
    sim.crash(b_node);
    let _ = sim.restart_worker();
    let _ = sim.restart_worker();

    assert!(
        run_checked(&mut sim, e, 1800, |s| active(s, e).len() == 1),
        "entity lost after lost-commit chain + two crashes: {:?}",
        sim.holders(e)
    );
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}
