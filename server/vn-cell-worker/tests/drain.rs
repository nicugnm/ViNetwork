// SPDX-License-Identifier: MIT OR Apache-2.0
//! Planned drains (ADR-0003 §D3 rev 4.2): what a draining Cell accepts between its final checkpoint and the store's
//! acknowledgement (W6code-1). The successor restores the final checkpoint as it is, so nothing may change the Cell's
//! entities after that batch was built without the batch being written again.
#![cfg(feature = "testkit")]

use std::cell::Cell as Flag;
use std::rc::Rc;

use vn_cell_worker::testkit::{Fault, Sim, SimConfig, grid_world};
use vn_cell_worker::{CellPhase, Endpoint, Envelope, Message, SpawnError};
use vn_repl::Kinematics;
use vn_types::{CellId, NodeId, SessionId, Vec3};

fn sim() -> Sim {
    Sim::new(SimConfig {
        seed: 5,
        workers: 2,
        world: grid_world(2, 2, 256.0, 64.0),
        entities: 1,
        speed: 0.0,
        turn_every: u64::MAX,
        tweak: None,
    })
}

fn kin(pos: Vec3) -> Kinematics {
    Kinematics {
        pos,
        ..Kinematics::default()
    }
}

/// The Cell and node holding the only client's entity, and that entity's position.
fn home(sim: &Sim) -> (CellId, NodeId, Vec3) {
    let e = sim.clients[0].entity;
    let (node, cell, _) = sim
        .holders(e)
        .into_iter()
        .find(|(_, _, a)| *a)
        .expect("the entity is ACTIVE somewhere");
    (cell, node, sim.clients[0].pos)
}

/// W6code-1: a Cell draining for a planned migration still accepted spawns, despawns and ownership grants after its
/// final checkpoint was built; the first acknowledgement of that batch surrendered the Cell, and the successor
/// restored the batch as it was: a spawned entity vanished, a despawned one came back, a grant was rolled back.
/// Now spawns and grants are refused while draining (`NoCell`, placement retries at the successor) and a despawn
/// reopens the final checkpoint, so the surrender waits for a batch written after it.
#[test]
fn a_draining_cell_neither_loses_a_spawn_nor_resurrects_a_despawn() {
    let mut sim = sim();
    for _ in 0..30 {
        sim.step();
    }
    let (a, node, pos) = home(&sim);
    // A second, script-like entity in the same Cell; committed in a batch before the drain.
    let now = sim.now;
    let e2 = sim
        .workers
        .get_mut(&node)
        .unwrap()
        .spawn(a, 1, kin(Vec3::new(pos.x + 1.0, pos.y + 1.0, 0.0)), now)
        .expect("spawn before the drain");
    for _ in 0..200 {
        sim.step();
    }
    assert!(
        sim.store
            .last(a)
            .is_some_and(|b| b.entities.iter().any(|x| x.record.id == e2)),
        "e2 is checkpointed before the drain"
    );

    // Every store acknowledgement for Cell `a` from now on arrives 20 ticks late: the window W6code-1 is about.
    let slow = Rc::new(Flag::new(true));
    let s = slow.clone();
    sim.fault = Some(Box::new(move |env: &Envelope, _| {
        if s.get() && matches!(env.body, Message::CheckpointWritten { cell, .. } if cell == a) {
            Fault::Delay(20)
        } else {
            Fault::Deliver
        }
    }));
    let lease = sim.cm.leases()[&a].1;
    sim.inject(Envelope {
        from: Endpoint::CellManager,
        to: Endpoint::Worker(node),
        lease: None,
        body: Message::LeaseRevoke {
            cell: a,
            lease_epoch: lease,
            drain: true,
        },
    });
    // The drain begins and its final checkpoint goes out (the entities are at rest: settled at once).
    for _ in 0..4 {
        sim.step();
    }
    let w = sim.workers.get_mut(&node).unwrap();
    assert!(w.cell(a).is_some_and(|c| c.is_draining()), "draining");
    let now = sim.now;
    // A spawn in the window is refused like a Cell that is not here.
    assert_eq!(
        w.spawn(a, 1, kin(Vec3::new(pos.x + 2.0, pos.y + 2.0, 0.0)), now),
        Err(SpawnError::NoCell),
        "a spawn into a draining Cell"
    );
    // So is an ownership grant.
    assert_eq!(
        w.grant_ownership(a, e2, SessionId::new(77).unwrap(), NodeId::new(900)),
        None,
        "an ownership grant in a draining Cell"
    );
    // A despawn is applied and reopens the final checkpoint.
    assert!(w.despawn(a, e2, now), "despawn in the window");

    // The successor (the testkit cell manager fences the surrendered Cell and restores it from the store) must not
    // bring e2 back.
    let mut surrendered_at = None;
    for _ in 0..400 {
        sim.step();
        if surrendered_at.is_none() && sim.workers.get(&node).is_none_or(|w| w.cell(a).is_none()) {
            surrendered_at = Some(sim.now);
            slow.set(false);
        }
        if surrendered_at.is_some()
            && sim
                .workers
                .values()
                .any(|w| w.cell(a).is_some_and(|c| c.phase() == CellPhase::Active))
        {
            break;
        }
    }
    assert!(surrendered_at.is_some(), "the drain never completed");
    let b = sim.store.last(a).expect("a final batch");
    assert!(
        !b.entities.iter().any(|x| x.record.id == e2),
        "the final batch still holds the despawned entity"
    );
    for _ in 0..60 {
        sim.step();
    }
    let present = sim.present_entities();
    assert!(
        !present.contains(&e2),
        "the despawned entity came back after the migration"
    );
    assert!(
        present.contains(&sim.clients[0].entity),
        "the client's entity survived the migration"
    );
}
