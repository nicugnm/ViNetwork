// SPDX-License-Identifier: MIT OR Apache-2.0
//! P4 fenced-lease conformance at the lease authority (contracts §5.3 P4 "Conformance: a holder forced across two
//! Spaces attempts the same fenced operation from both under chaos, and exactly one succeeds; a stale entity copy
//! never acts"; contracts §6 M2 exit "P4 split holder, stale copy"; RES-5).
//!
//! The receiving host is modelled as the KV store / `egress` / service runtime would behave: it asks the authority
//! for admission of its TD5-bound actor, then applies the operation at most once per idempotency key
//! `durableKey(lease.key, lease.epoch, slot)` (P3). The chaos covers lost replies and retries, journal writes that
//! land late, authority failovers (partition lost, re-granted at a higher partition epoch, rebuilt from the
//! journal) and the placer moving part of the holder. Every run is seeded and reproducible.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use vn_services::fence::{
    Actor, Admission, Answer, AuthorityConfig, Holder, HolderCheck, JournalRecord, JournalWrite,
    LeaseAuthority, Mutation, Now, Op, ScopedKey, compact,
};
use vn_types::{
    EntityId, FenceEpoch, FencedLease, LeaseEpoch, LeaseKey, ResourceId, SpaceId, SpaceKind,
    SpaceRef,
};

// ---- harness ------------------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn e(n: u64) -> EntityId {
    EntityId::new(n).unwrap()
}

fn space(n: u64) -> SpaceRef {
    if n == 1 {
        SpaceRef::BASE
    } else {
        SpaceRef::new(SpaceId::new(n).unwrap(), SpaceKind::Instance).unwrap()
    }
}

fn key(k: &str) -> ScopedKey {
    ScopedKey {
        resource: ResourceId::new("acme-heist").unwrap(),
        key: LeaseKey::new(k).unwrap(),
    }
}

/// A UUIDv7-shaped call id: `ms` timestamp and a counter.
fn call(ms: u64, n: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[8..16].copy_from_slice(&n.to_be_bytes());
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    b
}

/// The durable log the cell manager keeps for the authority's partitions, with conditional appends.
#[derive(Default)]
struct Log {
    holder_epoch: HashMap<u16, LeaseEpoch>,
    records: Vec<(u16, JournalRecord)>,
}

impl Log {
    fn append(&mut self, w: &JournalWrite) -> bool {
        if self.holder_epoch.get(&w.partition.0) != Some(&w.partition_epoch) {
            return false; // the partition moved on: a stale authority cannot commit
        }
        self.records.push((w.partition.0, w.record.clone()));
        true
    }
    fn of(&self, p: u16) -> Vec<JournalRecord> {
        self.records
            .iter()
            .filter(|(pp, _)| *pp == p)
            .map(|(_, r)| r.clone())
            .collect()
    }
}

/// One authority incarnation plus the log, the clock and a partition-lease counter (the cell manager's part).
struct World {
    auth: LeaseAuthority,
    log: Log,
    base: Instant,
    ms: u64,
    partition_epoch: u32,
}

impl World {
    fn new() -> Self {
        let mut w = Self {
            auth: LeaseAuthority::new(AuthorityConfig {
                partitions: 4,
                ..AuthorityConfig::default()
            }),
            log: Log::default(),
            base: Instant::now(),
            ms: 1_000,
            partition_epoch: 0,
        };
        w.grant_all();
        w
    }
    fn now(&self) -> Now {
        Now {
            mono: self.base + Duration::from_millis(self.ms),
            world_ms: self.ms,
        }
    }
    fn advance(&mut self, ms: u64) {
        self.ms += ms;
    }
    /// The cell manager (re-)grants every partition at the next lease epoch to a fresh authority (a failover).
    fn grant_all(&mut self) {
        self.partition_epoch += 1;
        let now = self.now();
        for p in 0..4u16 {
            self.log
                .holder_epoch
                .insert(p, LeaseEpoch::new(self.partition_epoch));
            let recs = self.log.of(p);
            self.auth.on_partition_grant(
                vn_services::PartitionId(p),
                LeaseEpoch::new(self.partition_epoch),
                &recs,
                now,
            );
        }
    }
    /// A crash of the authority: a new incarnation starts empty and receives the partitions again.
    fn failover(&mut self) {
        self.auth = LeaseAuthority::new(AuthorityConfig {
            partitions: 4,
            ..AuthorityConfig::default()
        });
        self.grant_all();
    }
    /// Commits every queued journal write (or drops them, as if they never reached the log).
    fn flush(&mut self, lose: bool) -> Vec<([u8; 16], Answer)> {
        let now = self.now();
        for w in self.auth.take_journal() {
            let ok = !lose && self.log.append(&w);
            if !lose {
                self.auth.journaled(w.ticket, ok, now);
            }
        }
        self.auth.take_answers()
    }
    fn mutate(&mut self, m: Mutation) -> Answer {
        let c = m.call;
        let now = self.now();
        if let Some(a) = self.auth.submit(m, now) {
            return a;
        }
        let answers = self.flush(false);
        answers
            .into_iter()
            .find(|(cc, _)| *cc == c)
            .map(|(_, a)| a)
            .expect("an answer after the journal write")
    }
    fn acquire(&mut self, k: &ScopedKey, actor: Actor, holder: Holder, c: [u8; 16]) -> Answer {
        self.mutate(Mutation {
            call: c,
            key: k.clone(),
            actor,
            op: Op::Acquire {
                holder,
                ttl: Duration::from_secs(900),
                cooldown: Duration::from_secs(3600),
            },
        })
    }
}

/// The receiving host: admission for its TD5-bound actor, then at most one effect per `(key, epoch, slot)`.
#[derive(Default)]
struct Receiver {
    applied: HashSet<(String, u64, &'static str)>,
    effects: Vec<(EntityId, SpaceRef)>,
}

impl Receiver {
    fn fenced_op(
        &mut self,
        w: &mut World,
        lease: &FencedLease,
        actor: Actor,
        slot: &'static str,
    ) -> Result<(), Admission> {
        match w.auth.admit(lease, &actor, w.now()) {
            Admission::Admitted => {
                if self
                    .applied
                    .insert((lease.key.as_str().to_owned(), lease.epoch.get(), slot))
                {
                    self.effects.push((actor.entity, actor.space));
                }
                Ok(())
            }
            other => Err(other),
        }
    }
}

fn granted(a: Answer) -> FencedLease {
    match a {
        Answer::Granted(l) => l,
        other => panic!("expected a grant, got {other:?}"),
    }
}

// ---- conformance --------------------------------------------------------------------------------------------------

/// Contracts P4 conformance: a holder forced across two Spaces attempts the same fenced operation from both under
/// chaos, and exactly one succeeds: the copy in the active Space. The chaos per seed: lost replies and retries under
/// one idempotency key, authority failovers (a fresh incarnation rebuilt from the journal at the next partition
/// epoch), time passing, a partial placer move, and the half left behind trying to take the lease over (a fresh
/// acquire) or to present a forged next epoch. Journal timing (writes in flight, refused, lost) is covered by
/// `p4_mutations_of_one_key_are_linearized_behind_the_journal`, `p4_a_refused_journal_write_stops_the_partition` and
/// `p4_epochs_never_repeat_across_failovers_and_a_stale_authority_cannot_commit`.
#[test]
fn p4_split_holder_exactly_one_fenced_operation_succeeds_under_chaos() {
    let mut successes_by_space = HashMap::new();
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut w = World::new();
        let k = key("vault/7");
        // A crew of two members acquires a scene lease in Space 2 (both present there).
        let (p1, p2) = (e(11), e(12));
        let a = space(2);
        let b = space(3);
        let holder = Holder::Scene {
            members: vec![p1, p2],
        };
        let lease = granted(w.acquire(
            &k,
            Actor {
                entity: p1,
                space: a,
            },
            holder,
            call(1, seed),
        ));
        // The split: the placer moves only p2 to Space 3 (a partial move never moves the active Space).
        w.auth.placer_moved(&[p2], b, w.now());
        w.flush(false);
        let mut rx = Receiver::default();
        // Both halves now try the same fenced operation ("collect"), each retrying until it gets an answer or gives
        // up after 20 attempts; the chaos interleaves them.
        let mut pending = vec![(p1, a, 0u32), (p2, b, 0u32)];
        let mut answers: HashMap<EntityId, Result<(), Admission>> = HashMap::new();
        while !pending.is_empty() {
            let i = (rng.next() as usize) % pending.len();
            let (who, sp, tries) = pending[i];
            if rng.chance(10) {
                w.failover();
            }
            if rng.chance(20) {
                w.advance(rng.next() % 2_000);
            }
            if rng.chance(15) {
                // The half left behind tries to take the lease over with a fresh acquire: never a second lease.
                let takeover = w.acquire(
                    &k,
                    Actor {
                        entity: p2,
                        space: b,
                    },
                    Holder::Scene { members: vec![p2] },
                    call(2, rng.next() % 1_000_000),
                );
                assert!(
                    matches!(takeover, Answer::Denied { .. }),
                    "seed {seed}: the other half got {takeover:?}"
                );
            }
            if rng.chance(15) {
                // ... or presents a forged next epoch: refused, no effect.
                let forged = FencedLease {
                    epoch: FenceEpoch::new(lease.epoch.get() + 1),
                    ..lease.clone()
                };
                let r = rx.fenced_op(
                    &mut w,
                    &forged,
                    Actor {
                        entity: p2,
                        space: b,
                    },
                    "collect",
                );
                assert_eq!(r, Err(Admission::Stale), "seed {seed}");
            }
            let r = rx.fenced_op(
                &mut w,
                &lease,
                Actor {
                    entity: who,
                    space: sp,
                },
                "collect",
            );
            let reply_lost = rng.chance(30);
            if reply_lost && tries < 20 {
                pending[i].2 += 1; // retry with the same idempotency key
                continue;
            }
            answers.insert(who, r);
            pending.remove(i);
        }
        assert_eq!(
            rx.effects.len(),
            1,
            "seed {seed}: exactly one fenced operation takes effect: {:?}",
            rx.effects
        );
        assert_eq!(
            rx.effects[0],
            (p1, a),
            "seed {seed}: the copy in the active Space"
        );
        assert_eq!(answers[&p1], Ok(()), "seed {seed}");
        assert_eq!(answers[&p2], Err(Admission::WrongSpace), "seed {seed}");
        *successes_by_space.entry(rx.effects[0].1).or_insert(0) += 1;
    }
    assert_eq!(successes_by_space.len(), 1);
}

/// The same with an entity holder whose attachment group is split by a Space change, and the placer later moving
/// the whole component: the active Space follows the whole component only, and the half left behind stops acting.
#[test]
fn p4_the_active_space_moves_only_with_the_whole_holder_component() {
    let mut w = World::new();
    let k = key("truck/3");
    let (truck, trailer) = (e(21), e(22));
    let (a, b) = (space(2), space(3));
    let holder = Holder::Entity {
        anchor: truck,
        group: vec![truck, trailer],
    };
    let lease = granted(w.acquire(
        &k,
        Actor {
            entity: truck,
            space: a,
        },
        holder,
        call(1, 1),
    ));
    let mut rx = Receiver::default();
    // The trailer alone is moved: the lease stays in Space 2.
    w.auth.placer_moved(&[trailer], b, w.now());
    w.flush(false);
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: trailer,
                space: b
            },
            "a"
        ),
        Err(Admission::WrongSpace)
    );
    // The whole component moves to Space 3, in one placer step.
    w.auth.placer_moved(&[truck, trailer], b, w.now());
    // Not visible before the move is journaled (one linearization point: the commit).
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: truck,
                space: b
            },
            "b"
        ),
        Err(Admission::WrongSpace)
    );
    w.flush(false);
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: truck,
                space: b
            },
            "b"
        ),
        Ok(())
    );
    // A copy of the truck left in Space 2 can no longer act, and a failover keeps the move.
    w.failover();
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: truck,
                space: a
            },
            "c"
        ),
        Err(Admission::WrongSpace)
    );
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: trailer,
                space: b
            },
            "c"
        ),
        Ok(())
    );
    // A non-member never acts.
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &lease,
            Actor {
                entity: e(99),
                space: b
            },
            "d"
        ),
        Err(Admission::NotMember)
    );
}

/// Contracts P4: "a stale entity copy never acts". A copy recovered from an older checkpoint into another Space is
/// reported stale by the re-check that runs before scripts (so the runtime despawns it), and its fenced operations
/// are refused; a copy that still remembers an older epoch is refused after the key was granted again.
#[test]
fn p4_a_stale_entity_copy_never_acts() {
    let mut w = World::new();
    let k = key("courier/route-4");
    let ped = e(31);
    let (a, b) = (space(2), space(5));
    let holder = Holder::Entity {
        anchor: ped,
        group: vec![ped],
    };
    let first = granted(w.acquire(
        &k,
        Actor {
            entity: ped,
            space: a,
        },
        holder.clone(),
        call(1, 1),
    ));
    let mut rx = Receiver::default();
    // The live copy is in Space 2: the re-check keeps it.
    assert_eq!(
        w.auth.holder_check(ped, a, w.now()),
        HolderCheck::Live(vec![first.clone()])
    );
    // A Cell crash restores an older copy of the same entity into Space 5 (a different copy of the world).
    assert_eq!(
        w.auth.holder_check(ped, b, w.now()),
        HolderCheck::Stale(vec![first.clone()])
    );
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &first,
            Actor {
                entity: ped,
                space: b
            },
            "pay"
        ),
        Err(Admission::WrongSpace)
    );
    // The live copy releases and acquires again (epoch moves on); a stale copy holding the first epoch never acts,
    // in either Space.
    assert_eq!(
        w.mutate(Mutation {
            call: call(2, 2),
            key: k.clone(),
            actor: Actor {
                entity: ped,
                space: a
            },
            op: Op::Release { epoch: first.epoch },
        }),
        Answer::Released
    );
    w.advance(3_600_001); // past the cooldown
    let second = granted(w.acquire(
        &k,
        Actor {
            entity: ped,
            space: a,
        },
        holder,
        call(3_601_002, 3),
    ));
    assert!(second.epoch > first.epoch);
    for sp in [a, b] {
        assert_eq!(
            rx.fenced_op(
                &mut w,
                &first,
                Actor {
                    entity: ped,
                    space: sp
                },
                "pay"
            ),
            Err(Admission::Stale)
        );
    }
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &second,
            Actor {
                entity: ped,
                space: a
            },
            "pay"
        ),
        Ok(())
    );
    assert_eq!(rx.effects, vec![(ped, a)]);
    // Unrelated entities have no lease to re-check.
    assert_eq!(w.auth.holder_check(e(77), a, w.now()), HolderCheck::NoLease);
}

/// Regression (wave 4): the recovered-copy re-check treated every member of any live lease as a possible stale copy,
/// so a scene member the placer moved alone, or a passenger seated in a vehicle holding an entity lease, restored
/// after a Cell crash in its own Space was reported `Stale` and the runtime despawned it (a player's own ped). Only
/// a copy of the entity a lease is anchored on is stale; the others are kept and still cannot act on the lease.
#[test]
fn p4_the_recovered_copy_recheck_never_condemns_scene_members_or_passengers() {
    let mut w = World::new();
    let (a, b) = (space(2), space(3));
    // A scene of two players in Space 2; the placer later moves only p2 to Space 3.
    let (p1, p2) = (e(51), e(52));
    let scene = granted(w.acquire(
        &key("scene/bank"),
        Actor {
            entity: p1,
            space: a,
        },
        Holder::Scene {
            members: vec![p1, p2],
        },
        call(1, 1),
    ));
    w.auth.placer_moved(&[p2], b, w.now());
    w.flush(false);
    assert_eq!(w.auth.holder_check(p2, b, w.now()), HolderCheck::NoLease);
    // A van holding an entity lease with a seated passenger; the passenger's copy is restored in Space 3.
    let (van, passenger) = (e(61), e(62));
    let job = granted(w.acquire(
        &key("van/9"),
        Actor {
            entity: van,
            space: a,
        },
        Holder::Entity {
            anchor: van,
            group: vec![van, passenger],
        },
        call(1, 2),
    ));
    assert_eq!(
        w.auth.holder_check(passenger, b, w.now()),
        HolderCheck::NoLease
    );
    // The anchor's copy outside the active Space is still stale, the one inside is live.
    assert_eq!(
        w.auth.holder_check(van, b, w.now()),
        HolderCheck::Stale(vec![job.clone()])
    );
    assert_eq!(
        w.auth.holder_check(van, a, w.now()),
        HolderCheck::Live(vec![job.clone()])
    );
    // Kept copies outside the active Space still cannot act on either lease.
    let mut rx = Receiver::default();
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &scene,
            Actor {
                entity: p2,
                space: b
            },
            "s"
        ),
        Err(Admission::WrongSpace)
    );
    assert_eq!(
        rx.fenced_op(
            &mut w,
            &job,
            Actor {
                entity: passenger,
                space: b
            },
            "j"
        ),
        Err(Admission::WrongSpace)
    );
    assert!(rx.effects.is_empty());
}

/// Epochs minted after a failover exceed every epoch of the previous incarnation, even for a grant whose journal
/// write never landed (so a fencing token is never reused), and a stale authority cannot commit.
#[test]
fn p4_epochs_never_repeat_across_failovers_and_a_stale_authority_cannot_commit() {
    let mut w = World::new();
    let k = key("a");
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Entity {
        anchor: e(1),
        group: vec![e(1)],
    };
    // The grant is decided, but its journal write is lost with the crash: the caller never got an answer.
    assert_eq!(
        w.auth.submit(
            Mutation {
                call: call(1, 1),
                key: k.clone(),
                actor,
                op: Op::Acquire {
                    holder: holder.clone(),
                    ttl: Duration::from_secs(60),
                    cooldown: Duration::ZERO,
                },
            },
            w.now()
        ),
        None
    );
    let lost: Vec<JournalWrite> = w.auth.take_journal();
    let lost_epoch = match &lost[0].record {
        JournalRecord::Granted { epoch, .. } => *epoch,
        r => panic!("{r:?}"),
    };
    w.failover();
    // The old incarnation's write arrives late at the log: refused (partition epoch moved on).
    assert!(!w.log.append(&lost[0]));
    let l = granted(w.acquire(&k, actor, holder, call(2, 2)));
    assert!(l.epoch > lost_epoch, "{:?} > {:?}", l.epoch, lost_epoch);
    assert!(l.epoch.get() < (1u64 << 53), "safe-int");
}

/// Cooldown follows expiry and release; `Denied{until}` reports the remaining time; renew extends; release is
/// idempotent and the wrong half of a split cannot release; non-members cannot acquire; quotas hold.
#[test]
fn p4_lifecycle_cooldown_after_expiry_and_release() {
    let mut w = World::new();
    let k = key("heist/bank");
    let p = e(41);
    let a = space(2);
    let actor = Actor {
        entity: p,
        space: a,
    };
    let holder = Holder::Scene { members: vec![p] };
    let acquire = |w: &mut World, c, ttl: u64, cd: u64| {
        w.mutate(Mutation {
            call: c,
            key: k.clone(),
            actor,
            op: Op::Acquire {
                holder: holder.clone(),
                ttl: Duration::from_secs(ttl),
                cooldown: Duration::from_secs(cd),
            },
        })
    };
    let l = granted(acquire(&mut w, call(1, 1), 10, 100));
    // Held: another acquire is denied until the TTL runs out.
    assert_eq!(
        acquire(&mut w, call(1, 2), 10, 100),
        Answer::Denied {
            retry_after: Duration::from_secs(10)
        }
    );
    // A retry of the first acquire (same CallId) gets the same lease, not a denial.
    assert_eq!(
        acquire(&mut w, call(1, 1), 10, 100),
        Answer::Granted(l.clone())
    );
    // Renew within the TTL extends it.
    w.advance(8_000);
    let renew = |w: &mut World, c, epoch, actor| {
        w.mutate(Mutation {
            call: c,
            key: k.clone(),
            actor,
            op: Op::Renew { epoch },
        })
    };
    assert_eq!(renew(&mut w, call(9, 3), l.epoch, actor), Answer::Renewed);
    w.advance(8_000);
    assert!(
        w.auth.admit(&l, &actor, w.now()).admitted(),
        "renewed at 8 s, alive at 16 s"
    );
    // Expiry at 18 s starts the 100 s cooldown. Past the deadline the lease is never admitted; it is reported ended
    // (`Stale`) only once its expiry is journaled (W6code-12), so a reload can never bring it back.
    w.advance(2_001);
    assert_eq!(w.auth.admit(&l, &actor, w.now()), Admission::Unavailable);
    assert!(
        matches!(
            &w.auth.take_journal()[..],
            [jw] if matches!(jw.record, JournalRecord::Expired { epoch, .. } if epoch == l.epoch)
        ),
        "the admission queued exactly the expiry record"
    );
    w.failover();
    // The write was lost with the crash: never reported ended, the lease is back (renewals are not journaled).
    assert!(w.auth.admit(&l, &actor, w.now()).admitted());
    w.advance(10_001);
    assert_eq!(w.auth.admit(&l, &actor, w.now()), Admission::Unavailable);
    w.flush(false);
    assert_eq!(w.auth.admit(&l, &actor, w.now()), Admission::Stale);
    assert_eq!(w.auth.stats().expiries, 1);
    assert_eq!(renew(&mut w, call(18, 4), l.epoch, actor), Answer::Stale);
    match acquire(&mut w, call(18, 5), 10, 100) {
        Answer::Denied { retry_after } => {
            assert!(
                retry_after > Duration::from_secs(99) && retry_after <= Duration::from_secs(100)
            )
        }
        other => panic!("{other:?}"),
    }
    w.advance(100_000);
    let l2 = granted(acquire(&mut w, call(118, 6), 10, 100));
    assert!(l2.epoch > l.epoch);
    // A member that is not in the active Space can neither renew nor release.
    let elsewhere = Actor {
        entity: p,
        space: space(9),
    };
    assert_eq!(
        renew(&mut w, call(118, 7), l2.epoch, elsewhere),
        Answer::Stale
    );
    let release = |w: &mut World, c, epoch, actor| {
        w.mutate(Mutation {
            call: c,
            key: k.clone(),
            actor,
            op: Op::Release { epoch },
        })
    };
    assert_eq!(
        release(&mut w, call(118, 8), l2.epoch, elsewhere),
        Answer::Stale
    );
    assert!(w.auth.admit(&l2, &actor, w.now()).admitted());
    // Release starts the cooldown; releasing again (or an old epoch) is a no-op.
    assert_eq!(
        release(&mut w, call(118, 9), l2.epoch, actor),
        Answer::Released
    );
    assert_eq!(
        release(&mut w, call(118, 10), l2.epoch, actor),
        Answer::Released
    );
    assert_eq!(
        release(&mut w, call(118, 11), l.epoch, actor),
        Answer::Released
    );
    assert!(matches!(
        acquire(&mut w, call(118, 12), 10, 100),
        Answer::Denied { .. }
    ));
    // The cooldown survives a failover (journaled with world time).
    w.advance(50_000);
    w.failover();
    match acquire(&mut w, call(168, 13), 10, 100) {
        Answer::Denied { retry_after } => assert_eq!(retry_after, Duration::from_secs(50)),
        other => panic!("{other:?}"),
    }
    // Non-members cannot acquire for a holder they are not in; empty or oversized holders are refused.
    w.advance(60_000);
    let other = Actor {
        entity: e(42),
        space: a,
    };
    assert_eq!(
        w.mutate(Mutation {
            call: call(300, 14),
            key: k.clone(),
            actor: other,
            op: Op::Acquire {
                holder: Holder::Scene { members: vec![p] },
                ttl: Duration::from_secs(10),
                cooldown: Duration::ZERO,
            },
        }),
        Answer::Refused
    );
    assert_eq!(
        w.mutate(Mutation {
            call: call(300, 15),
            key: k.clone(),
            actor,
            op: Op::Acquire {
                holder: Holder::Scene {
                    members: (1..=65).map(e).collect()
                },
                ttl: Duration::from_secs(10),
                cooldown: Duration::ZERO,
            },
        }),
        Answer::Refused
    );
}

#[test]
fn p4_a_resource_cannot_hold_more_than_its_quota() {
    let mut w = World::new();
    w.auth = LeaseAuthority::new(AuthorityConfig {
        partitions: 4,
        max_leases_per_resource: 3,
        ..AuthorityConfig::default()
    });
    w.grant_all();
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Scene {
        members: vec![e(1)],
    };
    for i in 0..3 {
        granted(w.acquire(&key(&format!("k{i}")), actor, holder.clone(), call(1, i)));
    }
    assert_eq!(
        w.acquire(&key("k3"), actor, holder, call(1, 9)),
        Answer::Quota
    );
}

/// One linearization point per key: a second acquire submitted while the first one's journal write is in flight
/// waits and is then denied; an admission during the write sees only committed state.
#[test]
fn p4_mutations_of_one_key_are_linearized_behind_the_journal() {
    let mut w = World::new();
    let k = key("door");
    let (x, y) = (e(1), e(2));
    let a = SpaceRef::BASE;
    let mk = |c, who| Mutation {
        call: c,
        key: k.clone(),
        actor: Actor {
            entity: who,
            space: a,
        },
        op: Op::Acquire {
            holder: Holder::Scene {
                members: vec![x, y],
            },
            ttl: Duration::from_secs(30),
            cooldown: Duration::ZERO,
        },
    };
    assert_eq!(w.auth.submit(mk(call(1, 1), x), w.now()), None);
    assert_eq!(
        w.auth.submit(mk(call(1, 2), y), w.now()),
        None,
        "queued behind the write"
    );
    let probe = FencedLease {
        resource: k.resource.clone(),
        key: k.key.clone(),
        epoch: FenceEpoch::new(1),
    };
    assert_eq!(
        w.auth.admit(
            &probe,
            &Actor {
                entity: x,
                space: a
            },
            w.now()
        ),
        Admission::Stale,
        "nothing committed yet"
    );
    let answers = w.flush(false);
    assert_eq!(answers.len(), 2);
    let first = answers.iter().find(|(c, _)| *c == call(1, 1)).unwrap();
    let second = answers.iter().find(|(c, _)| *c == call(1, 2)).unwrap();
    let l = granted(first.1.clone());
    assert!(matches!(second.1, Answer::Denied { .. }), "{second:?}");
    assert!(
        w.auth
            .admit(
                &l,
                &Actor {
                    entity: y,
                    space: a
                },
                w.now()
            )
            .admitted()
    );
}

/// A refused journal write (the partition was re-granted elsewhere) answers `Unavailable` and the authority stops
/// serving that partition; a lost partition answers `Unavailable` to its waiting mutations.
#[test]
fn p4_a_refused_journal_write_stops_the_partition() {
    let mut w = World::new();
    let k = key("x");
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Scene {
        members: vec![e(1)],
    };
    // The cell manager re-granted the partitions to someone else (epoch moved on in the log only).
    for p in 0..4u16 {
        w.log.holder_epoch.insert(p, LeaseEpoch::new(99));
    }
    assert_eq!(
        w.acquire(&k, actor, holder, call(1, 1)),
        Answer::Unavailable
    );
    let p = w.auth.partition_of(&k);
    assert!(!w.auth.partitions().iter().any(|(pp, _)| *pp == p));
    assert_eq!(w.auth.stats().journal_refused, 1);
}

/// P3 per resource (ADR-0008 §D7): one resource's call volume never evicts another resource's dedupe entries or
/// raises its watermark, and a CallId names one mutation. Regression: the authority kept one table for every
/// resource, so a resource issuing many lease calls evicted the others' entries and pushed the shared watermark past
/// their calls, which were then refused (or, for a retry, never answered with the lease it had been granted).
#[test]
fn p3_dedupe_tables_and_watermarks_are_per_resource() {
    let mut w = World::new();
    w.auth = LeaseAuthority::new(AuthorityConfig {
        partitions: 4,
        dedupe_capacity: 8,
        ..AuthorityConfig::default()
    });
    w.grant_all();
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Scene {
        members: vec![e(1)],
    };
    let victim = ScopedKey {
        resource: ResourceId::new("acme-bank").unwrap(),
        key: LeaseKey::new("vault").unwrap(),
    };
    let l = granted(w.acquire(&victim, actor, holder.clone(), call(5_000, 1)));
    // Another resource ("acme-heist") makes 100 lease calls, all later than the victim's.
    for i in 0..100u64 {
        granted(w.acquire(
            &key(&format!("n{i}")),
            actor,
            holder.clone(),
            call(9_000 + i, 100 + i),
        ));
    }
    // The victim's retry still gets its own lease back, and its next call is not behind anyone's watermark.
    assert_eq!(
        w.acquire(&victim, actor, holder.clone(), call(5_000, 1)),
        Answer::Granted(l.clone())
    );
    assert_eq!(w.auth.dedupe_state(&victim.resource), (1, 0));
    assert_eq!(
        w.mutate(Mutation {
            call: call(6_000, 2),
            key: victim.clone(),
            actor,
            op: Op::Renew { epoch: l.epoch },
        }),
        Answer::Renewed
    );
    // The noisy resource evicted only its own entries; within it the watermark refuses an evicted call instead of
    // applying it twice.
    let (n, mark) = w.auth.dedupe_state(&key("x").resource);
    assert!(n <= 8 && mark >= 9_000, "{n} {mark}");
    assert_eq!(
        w.acquire(&key("n0"), actor, holder.clone(), call(9_000, 100)),
        Answer::Refused
    );
    // A CallId presented again for another key is refused, never answered with the first key's lease.
    let other = ScopedKey {
        resource: victim.resource.clone(),
        key: LeaseKey::new("other").unwrap(),
    };
    assert_eq!(
        w.acquire(&other, actor, holder, call(5_000, 1)),
        Answer::Refused
    );
}

/// Epochs are unique per key even if a partition is granted twice at one lease epoch (contracts §2.6 requires a bump
/// at every grant; this is the authority's defence if the cell manager does not), and a grant older than the journal
/// is not served. Regression: a fresh incarnation restarted its grant counter at 0 and minted an epoch the journal
/// already held.
#[test]
fn p4_a_partition_grant_never_mints_a_journaled_epoch_again() {
    let mut w = World::new();
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Scene {
        members: vec![e(1)],
    };
    let k = key("door");
    let p = w.auth.partition_of(&k);
    let in_p = |w: &World, prefix: &str, not: &[&ScopedKey]| {
        (0u32..)
            .map(|i| key(&format!("{prefix}-{i}")))
            .find(|x| w.auth.partition_of(x) == p && !not.contains(&x))
            .unwrap()
    };
    let first = granted(w.acquire(&k, actor, holder.clone(), call(1, 1)));
    let k2 = in_p(&w, "door", &[&k]);
    // A fresh incarnation granted the partition at the same lease epoch continues after the journaled grant.
    w.auth = LeaseAuthority::new(AuthorityConfig {
        partitions: 4,
        ..AuthorityConfig::default()
    });
    let recs = w.log.of(p.0);
    let epoch_now = LeaseEpoch::new(w.partition_epoch);
    assert!(w.auth.on_partition_grant(p, epoch_now, &recs, w.now()));
    let second = granted(w.acquire(&k2, actor, holder.clone(), call(1, 2)));
    assert!(second.epoch > first.epoch, "{second:?} after {first:?}");
    // The world moves on to partition epoch 2 and grants under it; then an incarnation granted epoch 1 (stale) does
    // not serve the partition at all.
    w.failover();
    let k3 = in_p(&w, "gate", &[&k, &k2]);
    granted(w.acquire(&k3, actor, holder.clone(), call(1, 3)));
    w.auth = LeaseAuthority::new(AuthorityConfig {
        partitions: 4,
        ..AuthorityConfig::default()
    });
    let recs = w.log.of(p.0);
    assert!(
        !w.auth
            .on_partition_grant(p, LeaseEpoch::new(1), &recs, w.now())
    );
    assert!(!w.auth.partitions().iter().any(|(pp, _)| *pp == p));
    let late = in_p(&w, "late", &[&k, &k2, &k3]);
    let now = w.now();
    assert_eq!(
        w.auth.submit(
            Mutation {
                call: call(1, 4),
                key: late,
                actor,
                op: Op::Acquire {
                    holder,
                    ttl: Duration::from_secs(60),
                    cooldown: Duration::ZERO,
                },
            },
            now
        ),
        Some(Answer::Unavailable)
    );
}

/// The journal compacts to the latest grant per key and drops released keys whose cooldown ended.
#[test]
fn p4_journal_compaction_keeps_what_a_reload_needs() {
    let mut w = World::new();
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let holder = Holder::Scene {
        members: vec![e(1)],
    };
    let l1 = granted(w.mutate(Mutation {
        call: call(1, 1),
        key: key("a"),
        actor,
        op: Op::Acquire {
            holder: holder.clone(),
            ttl: Duration::from_secs(60),
            cooldown: Duration::from_secs(10),
        },
    }));
    w.mutate(Mutation {
        call: call(1, 2),
        key: key("a"),
        actor,
        op: Op::Release { epoch: l1.epoch },
    });
    granted(w.acquire(&key("b"), actor, holder, call(1, 3)));
    let all: Vec<JournalRecord> = w.log.records.iter().map(|(_, r)| r.clone()).collect();
    assert_eq!(all.len(), 3);
    let kept = compact(&all, w.ms + 20_000);
    assert_eq!(
        kept.len(),
        1,
        "key a's cooldown ended; key b's grant stays: {kept:?}"
    );
    assert_eq!(kept[0].key(), &key("b"));
    assert_eq!(
        compact(&all, w.ms).len(),
        3,
        "within the cooldown everything is kept"
    );
}

// ---- W6code-12: expiry is journaled ------------------------------------------------------------------------------

/// W6code-12 regression (b): an expired lease never comes back after an authority failover (a cell-manager restart
/// rebuilds the authority from the journal). Before the fix an expiry changed memory only, so the reload reinstalled
/// the grant with a full new TTL ("renewals are not journaled"): its holder was admitted again after it had been
/// refused as stale, and another acquirer was denied for a TTL.
#[test]
fn p4_an_expired_lease_never_comes_back_after_a_failover() {
    let mut w = World::new();
    let k = key("door/9");
    let holder = Actor {
        entity: e(7),
        space: SpaceRef::BASE,
    };
    let l = granted(w.mutate(Mutation {
        call: call(1, 1),
        key: k.clone(),
        actor: holder,
        op: Op::Acquire {
            holder: Holder::Entity {
                anchor: e(7),
                group: vec![e(7)],
            },
            ttl: Duration::from_secs(10),
            cooldown: Duration::from_secs(5),
        },
    }));
    // Left to expire: the upkeep pass journals the expiry at the deadline (11 s).
    w.advance(10_000);
    let now = w.now();
    w.auth.tick(now);
    w.flush(false);
    assert_eq!(w.auth.admit(&l, &holder, w.now()), Admission::Stale);
    assert_eq!(w.auth.view(&k, w.now()), Ok(None));
    // The authority fails over (a cell-manager restart) one second later and is rebuilt from the journal.
    w.advance(1_000);
    w.failover();
    assert_eq!(
        w.auth.admit(&l, &holder, w.now()),
        Admission::Stale,
        "the expired lease came back after the failover"
    );
    assert_eq!(w.auth.view(&k, w.now()), Ok(None));
    assert_eq!(
        w.auth.holder_check(e(7), space(3), w.now()),
        HolderCheck::NoLease
    );
    assert_eq!(
        w.mutate(Mutation {
            call: call(12, 2),
            key: k.clone(),
            actor: holder,
            op: Op::Renew { epoch: l.epoch },
        }),
        Answer::Stale
    );
    // The cooldown runs from the journaled deadline (11 s + 5 s), across the failover; then another holder may take it.
    let other = Actor {
        entity: e(8),
        space: SpaceRef::BASE,
    };
    let take = |w: &mut World, c| {
        w.mutate(Mutation {
            call: c,
            key: k.clone(),
            actor: other,
            op: Op::Acquire {
                holder: Holder::Scene {
                    members: vec![e(8)],
                },
                ttl: Duration::from_secs(10),
                cooldown: Duration::ZERO,
            },
        })
    };
    assert_eq!(
        take(&mut w, call(12, 3)),
        Answer::Denied {
            retry_after: Duration::from_secs(4)
        }
    );
    w.advance(4_000);
    let l2 = granted(take(&mut w, call(16, 4)));
    assert!(l2.epoch > l.epoch);
}

/// W6code-12: a mutation after a lease's deadline waits behind the journaled expiry and is decided after it, in the
/// key's order; nothing reports the lease ended before the expiry commits.
#[test]
fn p4_mutations_after_the_deadline_are_decided_after_the_journaled_expiry() {
    let mut w = World::new();
    let k = key("gate/1");
    let a = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    let b = Actor {
        entity: e(2),
        space: SpaceRef::BASE,
    };
    let acquire = |c, who: Actor| Mutation {
        call: c,
        key: k.clone(),
        actor: who,
        op: Op::Acquire {
            holder: Holder::Scene {
                members: vec![who.entity],
            },
            ttl: Duration::from_secs(10),
            cooldown: Duration::ZERO,
        },
    };
    let l = granted(w.mutate(acquire(call(1, 1), a)));
    w.advance(10_000);
    let now = w.now();
    // b's acquire after the deadline: the expiry is journaled first, b waits.
    assert_eq!(w.auth.submit(acquire(call(11, 2), b), now), None);
    // a's renew arrives meanwhile and waits too; the lease is neither admitted nor reported ended or absent.
    let renew = Mutation {
        call: call(11, 3),
        key: k.clone(),
        actor: a,
        op: Op::Renew { epoch: l.epoch },
    };
    assert_eq!(w.auth.submit(renew, now), None);
    assert_eq!(w.auth.admit(&l, &a, now), Admission::Unavailable);
    assert_eq!(w.auth.view(&k, now), Err(Answer::Unavailable));
    let writes = w.auth.take_journal();
    assert!(
        matches!(&writes[..], [jw] if matches!(jw.record, JournalRecord::Expired { epoch, .. } if epoch == l.epoch)),
        "{writes:?}"
    );
    for jw in &writes {
        let ok = w.log.append(jw);
        w.auth.journaled(jw.ticket, ok, now);
    }
    assert!(
        w.auth.take_answers().is_empty(),
        "the second grant is not journaled yet"
    );
    let answers = w.flush(false);
    assert!(
        matches!(&answers[..], [(c1, Answer::Granted(l2)), (c2, Answer::Stale)]
            if *c1 == call(11, 2) && *c2 == call(11, 3) && l2.epoch > l.epoch),
        "{answers:?}"
    );
    assert_eq!(w.auth.stats().expiries, 1);
}

/// W6code-12 regression (a): keys acquired and left to expire leave the journal once their cooldown is over. Before
/// the fix no expiry was journaled and compaction dropped a key only after a release, so every such key cost one
/// record for ever, until the partition's journal was full and refused every append (and the partition was dropped).
#[test]
fn p4_compaction_drops_keys_left_to_expire_and_keeps_the_state() {
    let mut w = World::new();
    let actor = Actor {
        entity: e(1),
        space: SpaceRef::BASE,
    };
    for i in 0..50u64 {
        granted(w.mutate(Mutation {
            call: call(1, 100 + i),
            key: key(&format!("crate/{i}")),
            actor,
            op: Op::Acquire {
                holder: Holder::Scene {
                    members: vec![e(1)],
                },
                ttl: Duration::from_secs(1),
                cooldown: Duration::from_secs(2),
            },
        }));
    }
    let live = granted(w.acquire(
        &key("live"),
        actor,
        Holder::Scene {
            members: vec![e(1)],
        },
        call(1, 1),
    ));
    w.advance(1_000);
    let now = w.now();
    w.auth.tick(now);
    w.flush(false);
    assert_eq!(w.auth.stats().expiries, 50);
    assert_eq!(w.log.records.len(), 101);
    let compacted = |w: &World, at: u64| -> Vec<(u16, JournalRecord)> {
        (0..4u16)
            .flat_map(|p| compact(&w.log.of(p), at).into_iter().map(move |r| (p, r)))
            .collect()
    };
    // Within the cooldown every expired key is kept (a reload must keep its cooldown).
    assert_eq!(compacted(&w, w.ms).len(), 101);
    // Once it is over only the live lease remains.
    let kept = compacted(&w, w.ms + 2_001);
    assert!(
        matches!(&kept[..], [(_, JournalRecord::Granted { key: kk, epoch, .. })] if *kk == key("live") && *epoch == live.epoch),
        "{kept:?}"
    );
    // The compacted journal rebuilds the same state: the live lease survives, the expired keys are free.
    w.log.records = kept;
    w.advance(2_001);
    w.failover();
    assert!(w.auth.admit(&live, &actor, w.now()).admitted());
    granted(w.mutate(Mutation {
        call: call(5, 1),
        key: key("crate/7"),
        actor,
        op: Op::Acquire {
            holder: Holder::Scene {
                members: vec![e(1)],
            },
            ttl: Duration::from_secs(1),
            cooldown: Duration::ZERO,
        },
    }));
}

/// Compaction keeps only the last Space move of a live grant (each placer move used to cost one record for the
/// lease's whole life), and the result rebuilds the same active Space.
#[test]
fn p4_compaction_keeps_only_the_last_move_of_a_live_grant() {
    let mut w = World::new();
    let members = [e(1), e(2)];
    let actor = Actor {
        entity: e(1),
        space: space(2),
    };
    let l = granted(w.acquire(
        &key("convoy"),
        actor,
        Holder::Scene {
            members: members.to_vec(),
        },
        call(1, 1),
    ));
    for s in 3..=9u64 {
        let now = w.now();
        w.auth.placer_moved(&members, space(s), now);
        w.flush(false);
    }
    assert_eq!(w.log.records.len(), 8);
    let p = w.auth.partition_of(&key("convoy")).0;
    let kept = compact(&w.log.of(p), w.ms);
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert!(matches!(kept[1], JournalRecord::Moved { to, .. } if to == space(9)));
    w.log.records = kept.into_iter().map(|r| (p, r)).collect();
    w.failover();
    let in_9 = Actor {
        entity: e(2),
        space: space(9),
    };
    assert!(w.auth.admit(&l, &in_9, w.now()).admitted());
    let in_8 = Actor {
        entity: e(2),
        space: space(8),
    };
    assert_eq!(w.auth.admit(&l, &in_8, w.now()), Admission::WrongSpace);
}
