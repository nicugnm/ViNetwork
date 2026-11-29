// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cluster-level behaviour: movement validation against cheats, attributed quarantine of a seeded Cell panic,
//! RESYNC after link backpressure, a poisoned checkpoint batch, and a forged third-party authority claim.
#![cfg(feature = "testkit")]

use std::collections::BTreeSet;

use vn_cell_worker::testkit::{GATEWAY, Sim, SimConfig, TestSigner};
use vn_cell_worker::{Endpoint, Envelope, Message, OwnerUpdate, QuarantineAction, SimHook};
use vn_repl::{
    AuthorityChanged, AuthorityLink, CheckpointBatch, CheckpointEntity, EntityRecord, InboundLink,
    OfferHeader,
};
use vn_types::{AuthorityEpoch, BoundedVec, CellId, CellLeaseToken, SessionId, Vec3};

fn holder_cell(sim: &Sim, e: vn_types::EntityId) -> Option<CellId> {
    sim.holders(e)
        .into_iter()
        .find(|(_, _, active)| *active)
        .map(|(_, c, _)| c)
}

#[test]
fn speed_cheat_is_corrected_then_revoked_and_honest_clients_are_untouched() {
    let mut sim = Sim::new(SimConfig {
        seed: 5,
        ..SimConfig::default()
    });
    sim.run(30 * 3);
    let cheater = sim.clients[0].session;
    // T-01: +0.6 m per update on top of honest motion (≈26 m/s at 30 updates/s, v_max of the class is 70 m/s, so
    // only the 1 s path budget and the velocity check can tell).
    sim.clients[0].cheat_extra_m = 0.6;
    sim.run(30 * 10);
    let rejects: Vec<_> = sim.events_of(&["val.move_reject"]);
    assert!(!rejects.is_empty());
    assert!(
        rejects.iter().all(|e| e.session == Some(cheater)),
        "only the cheater is rejected: {rejects:?}"
    );
    assert!(sim.gateway.corrections.iter().all(|(s, _)| *s == cheater));
    assert!(
        sim.gateway.revocations.iter().any(|(s, _)| *s == cheater),
        "ownership revoked after 5 failures"
    );
    assert!(
        sim.events_of(&["val.ownership_revoked"])
            .iter()
            .all(|e| e.session == Some(cheater))
    );
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
}

#[test]
fn teleport_is_rejected_and_not_applied() {
    let mut sim = Sim::new(SimConfig {
        seed: 6,
        ..SimConfig::default()
    });
    sim.run(30 * 3);
    let e = sim.clients[1].entity;
    let session = sim.clients[1].session;
    let cell = holder_cell(&sim, e).unwrap();
    let node = sim.holder_of(cell).unwrap();
    let before = sim.workers[&node].cell(cell).unwrap().entities()[&e]
        .record
        .kin
        .pos;
    // Inject a single 80 m jump directly (as if the client sent it).
    let c = &sim.clients[1];
    let jump = OwnerUpdate {
        session,
        player: c.player,
        gateway: GATEWAY,
        entity: e,
        ownership_epoch: c.ownership,
        owner_seq: c.seq.wrapping_add(1),
        kin: vn_repl::Kinematics {
            pos: Vec3::new(before.x + 80.0, before.y, 0.0),
            vel: c.vel,
            yaw: 0.0,
            flags: 0,
        },
    };
    sim.clients[1].seq = sim.clients[1].seq.wrapping_add(1);
    sim.clients[1].active = false;
    sim.inject(Envelope {
        from: Endpoint::Gateway(GATEWAY),
        to: Endpoint::Cell(cell),
        lease: None,
        body: Message::Owner(jump),
    });
    sim.run(2);
    let rejects = sim.events_of(&["val.move_reject"]);
    assert!(
        rejects
            .iter()
            .any(|r| r.session == Some(session) && r.rule == "D8.single"),
        "{rejects:?}"
    );
    let after = sim.workers[&node].cell(cell).unwrap().entities()[&e]
        .record
        .kin
        .pos;
    assert!(
        (after.x - before.x).abs() < 1.0,
        "the jump was not applied: {before:?} → {after:?}"
    );
    assert!(sim.gateway.corrections.iter().any(|(s, _)| *s == session));
}

struct PanicOn(SessionId);
impl SimHook for PanicOn {
    fn on_owner_update(&mut self, _cell: CellId, _record: &EntityRecord, update: &OwnerUpdate) {
        if update.session == self.0 {
            panic!("seeded fault for the quarantine test");
        }
    }
}

/// M1 exit: a seeded Cell panic quarantines only the attributed session; other Cells keep ticking; the faulted Cell
/// is rehydrated through the sweep and nothing checkpointed is lost.
#[test]
fn seeded_cell_panic_quarantines_only_the_attributed_session() {
    let mut sim = Sim::new(SimConfig {
        seed: 9,
        ..SimConfig::default()
    });
    sim.run(30 * 8);
    let victim = sim.clients[2].clone();
    let cell = holder_cell(&sim, victim.entity).unwrap();
    let node = sim.holder_of(cell).unwrap();
    let faults_before: u64 = sim.workers.values().map(|w| w.faults()).sum();
    let other_cells: usize = sim.workers[&node].cells().count() - 1;
    sim.workers
        .get_mut(&node)
        .unwrap()
        .set_hook(Box::new(PanicOn(victim.session)));
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    sim.run(3);
    std::panic::set_hook(prev);
    let faults: u64 = sim.workers.values().map(|w| w.faults()).sum();
    assert!(faults > faults_before, "the seeded fault happened");
    // The worker's other Cells survived the fault.
    assert!(sim.workers[&node].cells().count() >= other_cells);
    let q: Vec<_> = sim.cm.stats.quarantines.iter().collect();
    assert!(!q.is_empty());
    for a in &q {
        match a {
            QuarantineAction::Quarantine { session, level, .. } => {
                assert_eq!(*session, victim.session, "only the attributed session");
                assert!(*level >= 1);
            }
            other => panic!("unexpected action {other:?}"),
        }
    }
    let flt = sim.events_of(&["flt.quarantine"]);
    assert!(flt.iter().all(|e| e.session == Some(victim.session)));
    // Recovery: the surrendered Cell is fenced, re-granted and swept; nothing checkpointed is lost.
    sim.workers
        .get_mut(&node)
        .unwrap()
        .set_hook(Box::new(vn_cell_worker::NoHook));
    sim.run(30 * 10);
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
    assert!(sim.cm.stats.sweeps >= 1);
}

#[test]
fn resync_after_link_backpressure() {
    let mut sim = Sim::new(SimConfig {
        seed: 3,
        ..SimConfig::default()
    });
    sim.run(30 * 2);
    let e = sim.clients[0].entity;
    let cell = holder_cell(&sim, e).unwrap();
    let k0 = sim.gateway.keyframes;
    sim.inject(Envelope {
        from: Endpoint::Gateway(GATEWAY),
        to: Endpoint::Cell(cell),
        lease: None,
        body: Message::LinkBlocked,
    });
    sim.run(8);
    sim.inject(Envelope {
        from: Endpoint::Gateway(GATEWAY),
        to: Endpoint::Cell(cell),
        lease: None,
        body: Message::LinkWritable,
    });
    sim.run(3);
    assert!(
        sim.gateway.keyframes > k0,
        "a subscriber >3 ticks behind gets a keyframe"
    );
    sim.run(30);
    assert!(sim.gateway.events.is_empty(), "{:?}", sim.gateway.events);
}

/// C6 / T-44: a Byzantine writer's poisoned batch (foreign entity claimed fresh, inflated epoch with a forged link)
/// is refused, and a whole-world power cut afterwards captures nothing.
#[test]
fn poisoned_checkpoint_batch_captures_nothing() {
    let mut sim = Sim::new(SimConfig {
        seed: 13,
        ..SimConfig::default()
    });
    sim.run(30 * 12);
    let victim = sim.clients[0].entity;
    let victim_cell = holder_cell(&sim, victim).unwrap();
    // The attacker holds some other Cell.
    let (atk_cell, atk_node) = sim
        .cm
        .leases()
        .iter()
        .find(|(c, (n, _))| **c != victim_cell && Some(*n) != sim.holder_of(victim_cell))
        .map(|(c, (n, e))| ((*c, *e), *n))
        .unwrap();
    let base = sim.store.last(atk_cell.0).cloned().unwrap();
    let pos = {
        let b = sim.store.last(atk_cell.0).unwrap();
        b.entities
            .first()
            .map(|x| x.record.kin.pos)
            .unwrap_or(Vec3::ZERO)
    };
    let mut stolen = EntityRecord::new(
        victim,
        1,
        vn_repl::Kinematics {
            pos,
            ..Default::default()
        },
        sim.now,
    );
    let forged_link = OfferHeader {
        entity: victim,
        epoch: AuthorityEpoch::new(40),
        source: CellLeaseToken {
            cell: victim_cell,
            lease_epoch: vn_types::LeaseEpoch::new(1),
        },
        target: atk_cell.0,
        decision: None,
    }
    .sign(&TestSigner(atk_node)); // signed with the attacker's own key, not the victim holder's
    let refusals_before = sim.store.refusals.len();
    for (epoch, inbound) in [
        (0u32, InboundLink::Fresh),
        (41, InboundLink::Offer(forged_link)),
    ] {
        stolen.authority_epoch = AuthorityEpoch::new(epoch);
        let mut entities = base.entities.as_slice().to_vec();
        let lineage = match inbound {
            InboundLink::Offer(o) => BoundedVec::new(vec![o]).unwrap(),
            _ => BoundedVec::empty(),
        };
        entities.push(CheckpointEntity {
            record: stolen.clone(),
            inbound,
            lineage,
        });
        let poisoned = CheckpointBatch {
            tick: sim.now,
            entities: BoundedVec::new(entities).unwrap(),
            ..base.clone()
        };
        sim.inject(Envelope {
            from: Endpoint::Cell(atk_cell.0),
            to: Endpoint::Store,
            lease: Some(CellLeaseToken {
                cell: atk_cell.0,
                lease_epoch: atk_cell.1,
            }),
            body: Message::CheckpointWrite(Box::new(poisoned)),
        });
        sim.step();
    }
    let new: Vec<_> = sim.store.refusals[refusals_before..].to_vec();
    assert_eq!(new.len(), 2, "both poisoned batches refused: {new:?}");
    assert!(new.iter().all(
        |(c, r)| *c == atk_cell.0 && matches!(r, vn_cell_worker::msg::StoreRefusal::Invalid(_))
    ));
    assert!(sim.store.last(atk_cell.0).unwrap().entity(victim).is_none());
    // Power cut and cold start: the victim is still exactly where it was, once.
    sim.run(30 * 6);
    sim.cold_start(3);
    sim.run(30 * 20);
    sim.check_no_loss();
    assert!(sim.violations.is_empty(), "{:?}", sim.violations);
    let holders: BTreeSet<CellId> = sim.holders(victim).into_iter().map(|(_, c, _)| c).collect();
    assert_eq!(holders.len(), 1);
    assert!(
        !holders.contains(&atk_cell.0),
        "not captured by the attacker's Cell"
    );
}

/// A Byzantine Cell sends "+1 with correct previous" to a neighbour inside a ghost.
///
/// - From a node that never held the entity's Cell: the Offer signature cannot verify → `repl.pair_violation`.
/// - From a node that also holds the real holder's Cell (colluding holders, RES-18): the signature verifies, but the
///   claimed position is outside the attacker's dilated bounds → a gap (no event), never a capture.
#[test]
fn forged_third_party_claims_are_rejected_by_neighbour_cells() {
    for same_node in [false, true] {
        let mut sim = Sim::new(SimConfig {
            seed: 17,
            ..SimConfig::default()
        });
        sim.run(30 * 10);
        let mut found = None;
        'outer: for w in sim.workers.values() {
            for c in w.cells() {
                for (e, g) in c.ghosts() {
                    if c.view().verified(*e).is_some() {
                        found = Some((c.id(), *e, g.holder, g.epoch));
                        break 'outer;
                    }
                }
            }
        }
        let (observer, e, holder, k) = found.expect("some ghost exists");
        let holder_node = sim.holder_of(holder).unwrap();
        let atk = sim
            .cm
            .leases()
            .iter()
            .filter(|(c, _)| **c != observer && **c != holder)
            .find(|(_, (n, _))| (*n == holder_node) == same_node)
            .map(|(c, _)| *c)
            .unwrap();
        let atk_tok = CellLeaseToken {
            cell: atk,
            lease_epoch: sim.cm.leases()[&atk].1,
        };
        let atk_node = sim.holder_of(atk).unwrap();
        let forged = OfferHeader {
            entity: e,
            epoch: k,
            source: CellLeaseToken {
                cell: holder,
                lease_epoch: sim.cm.leases()[&holder].1,
            },
            target: atk,
            decision: None,
        }
        .sign(&TestSigner(atk_node));
        let pos = sim
            .workers
            .values()
            .flat_map(|w| w.cell(holder))
            .next()
            .unwrap()
            .entities()[&e]
            .record
            .kin
            .pos;
        let claim = AuthorityChanged {
            entity: e,
            epoch: k.pair_successor().unwrap(),
            holder: atk_tok,
            previous: Some(holder),
            position: pos,
            tick: sim.now,
            link: AuthorityLink::Offer(forged),
        };
        let ghost = vn_cell_worker::msg::GhostMsg {
            entity: e,
            epoch: claim.epoch,
            kin: vn_repl::Kinematics {
                pos,
                ..Default::default()
            },
            speed: 1.0,
            tick: sim.now,
            changed: Some(claim),
            to: observer,
        };
        let events_before = sim.events.len();
        sim.inject(Envelope {
            from: Endpoint::Cell(atk),
            to: Endpoint::Cell(observer),
            lease: Some(atk_tok),
            body: Message::Ghost(Box::new(ghost)),
        });
        sim.run(2);
        let ev: Vec<_> = sim.events[events_before..]
            .iter()
            .filter(|x| x.ty == "repl.pair_violation" && x.entity == Some(e))
            .collect();
        if same_node {
            assert!(
                ev.is_empty(),
                "a bounds failure is a gap, never an event: {ev:?}"
            );
        } else {
            assert!(
                ev.iter().any(|x| x.cell == Some(observer)),
                "forged signature must raise pair_violation"
            );
        }
        let obs = sim
            .workers
            .values()
            .flat_map(|w| w.cell(observer))
            .next()
            .unwrap();
        assert!(
            obs.view().verified(e).is_none_or(|r| r.holder.cell != atk),
            "not captured"
        );
        assert!(obs.ghosts().get(&e).is_none_or(|g| g.holder != atk));
        assert!(sim.violations.is_empty());
    }
}
