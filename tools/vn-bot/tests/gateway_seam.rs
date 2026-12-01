// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client seam against the real gateway: a bot's `vn-client-core` [`ClientCore`] with its [`HeadlessAdapter`]
//! talks to `vn_gateway::Edge` over the real `vn_net::Server` (no dev-server double, no shims on the wire), over
//! the in-memory datagram network on a virtual clock. The bus side (auth's bind answer, the Cell, the cell
//! manager) is `vn_bot::gwsim`'s stand-in.
//!
//! Covers: netcode handshake from a dev connect token, the client's `Hello` → the gateway's `SessionBind` →
//! `Welcome` (route ticket armed) → IN_SESSION; `Spawn` on CONTROL for the own (owned) avatar and NPCs; SNAPSHOT
//! deltas decoded by the client core against its own history and interpolated into the adapter; the own avatar's
//! OWNER records routed by the gateway to the Cell as `ClientBatch` owner items under the bound PlayerId; and the
//! `vn-bot run --transport vn-net --gateway` runner on mock-world scenarios. Numbers are [INVENTED] test data.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss
)]

use std::net::SocketAddr;
use std::sync::Arc;

use rand::SeedableRng;
use rand::rngs::StdRng;
use vn_bot::fleet::FleetConfig;
use vn_bot::gwsim::{GatewayHost, GatewayHostConfig, NPC_RADIUS};
use vn_bot::vnnet::{Target, VnNetConfig, run_vn_net};
use vn_client_core::{
    ClientCore, ConnState, CoreConfig, DatagramIo, Event, HeadlessAdapter, MemIo, MemNet,
    PumpInput, Transform,
};
use vn_mockworld::{MockMap, Scenario};
use vn_types::Vec3;

const NPCS: u32 = 3;
/// The NPCs circle the first spawn point.
const SPAWN: Vec3 = Vec3::new(10.0, 20.0, 1.0);
const STEP_US: u64 = 5_000;
const FIRST_SESSION: u64 = 100;

fn gw_addr() -> SocketAddr {
    "127.0.0.1:40100".parse().unwrap()
}

/// Each bot its own source address: vn-net's per-IP handshake bucket would otherwise throttle a fleet behind one IP.
fn bot_addr(i: u16) -> SocketAddr {
    let [hi, lo] = i.to_be_bytes();
    SocketAddr::from(([127, 2, hi, lo.wrapping_add(1)], 50_000))
}

struct Bot {
    core: ClientCore,
    adapter: HeadlessAdapter,
    connected: bool,
    anchor: Option<(Transform, u64)>,
}

struct World {
    now_us: u64,
    frame: u64,
    host: GatewayHost,
    gw_io: MemIo,
    net: MemNet,
    rng: StdRng,
    bots: Vec<Bot>,
}

impl World {
    /// A gateway with spawn points for `n` bots and all `n` connected at virtual time 0.
    fn new(n: u16) -> World {
        let mut w = World::empty(n, 60.0);
        for i in 0..n {
            w.connect(i, 0);
        }
        w
    }

    /// A gateway with spawn points for `n` bots, sized for `duration_s`, and no bot yet.
    fn empty(n: u16, duration_s: f64) -> World {
        let net = MemNet::with_capacity(1 << 16);
        let gw_io = net.endpoint(gw_addr());
        let host = GatewayHost::new(GatewayHostConfig {
            addr: gw_addr(),
            spawn_points: (0..n)
                .map(|i| Vec3::new(SPAWN.x + 2.0 * f32::from(i), SPAWN.y, SPAWN.z))
                .collect(),
            first_session: FIRST_SESSION,
            npcs: NPCS,
            seed: 7,
            duration_s,
        })
        .unwrap();
        World {
            now_us: 0,
            frame: 0,
            host,
            gw_io,
            net,
            rng: StdRng::seed_from_u64(7),
            bots: Vec::new(),
        }
    }

    /// Bot `i` connects now with a token minted at the virtual time `minted_at_us`.
    fn connect(&mut self, i: u16, minted_at_us: u64) {
        let session = FIRST_SESSION + u64::from(i);
        let token = self
            .host
            .mint_token(session, minted_at_us, &mut self.rng)
            .unwrap();
        let mut core = ClientCore::new(CoreConfig {
            client_build: "1".into(),
            rng_seed: Some(u64::from(i) + 1),
            ..CoreConfig::default()
        });
        core.connect_token(
            &token,
            session,
            Box::new(self.net.endpoint(bot_addr(i))) as Box<dyn DatagramIo>,
        )
        .unwrap();
        self.bots.push(Bot {
            core,
            adapter: HeadlessAdapter::default(),
            connected: false,
            anchor: None,
        });
    }

    fn step(&mut self) {
        self.now_us += STEP_US;
        self.frame += 1;
        self.host.step(self.now_us, &mut self.gw_io);
        // Each bot walks its avatar from wherever the server placed it, then pumps its core.
        for b in &mut self.bots {
            if let Some((t, since)) = b.anchor {
                let dt = (self.now_us - since) as f32 / 1e6;
                b.adapter.set_local_transform(Transform {
                    position: Vec3::new(t.position.x + 1.5 * dt, t.position.y, t.position.z),
                    rotation: t.rotation,
                    velocity: Vec3::new(1.5, 0.0, 0.0),
                });
            }
            b.core
                .pump(
                    &mut b.adapter,
                    &PumpInput {
                        frame_index: self.frame,
                        time_us: self.now_us,
                        dt_us: u32::try_from(STEP_US).unwrap(),
                        world_ready: true,
                    },
                )
                .unwrap();
            for e in b.core.take_events(usize::MAX) {
                if let Event::Connected { .. } = e {
                    b.connected = true;
                }
            }
            if b.anchor.is_none()
                && b.core
                    .entities()
                    .any(|e| e.own_avatar && e.handle.is_some())
            {
                b.anchor = Some((b.adapter.local_transform(), self.now_us));
            }
        }
    }

    fn run(&mut self, secs: f64) {
        let steps = (secs * 1e6 / STEP_US as f64) as u64;
        for _ in 0..steps {
            self.step();
        }
    }
}

fn check_bot(w: &World, i: usize) {
    let b = &w.bots[i];
    let s = b.core.stats();
    assert!(b.connected, "bot {i}: Connected event");
    assert_eq!(b.core.state(), ConnState::InSession, "bot {i}");
    assert_eq!(s.decode_errors, 0, "bot {i}: {s:?}");
    assert!(s.snapshots_in > 20, "bot {i}: {s:?}");
    assert!(s.records_in > 0, "bot {i}: {s:?}");
    let ents: Vec<_> = b.core.entities().collect();
    let own: Vec<_> = ents.iter().filter(|e| e.own_avatar).collect();
    assert_eq!(own.len(), 1, "bot {i}: {ents:?}");
    assert!(
        own[0].owned && own[0].handle.is_some(),
        "bot {i}: {:?}",
        own[0]
    );
    // The NPCs, decoded from SNAPSHOT deltas and interpolated into the adapter, lie on their circles (NPC j circles
    // spawn point j mod n).
    let n = w.bots.len();
    let centres: Vec<Vec3> = (0..usize::try_from(NPCS).unwrap())
        .map(|j| Vec3::new(SPAWN.x + 2.0 * (j % n) as f32, SPAWN.y, SPAWN.z))
        .collect();
    let on_circle = ents
        .iter()
        .filter(|e| !e.own_avatar && !e.owned)
        .filter_map(|e| e.handle.and_then(|h| b.adapter.entity(h)))
        .filter(|(_, _, t)| {
            centres.iter().any(|c| {
                let r = ((t.position.x - c.x).powi(2) + (t.position.y - c.y).powi(2)).sqrt();
                (r - NPC_RADIUS).abs() < 0.5
            })
        })
        .count();
    assert!(
        on_circle >= usize::try_from(NPCS).unwrap(),
        "bot {i}: {ents:?}"
    );
    assert!(s.owner_updates >= 20, "bot {i}: {s:?}");
    assert_eq!(s.corrections, 0, "bot {i}: {s:?}");
}

#[test]
fn bot_client_core_through_the_real_gateway() {
    let mut w = World::new(1);
    w.run(4.0);
    let h = w.host.stats();
    assert_eq!(
        h.binds, 1,
        "Hello reached the gateway and produced one SessionBind"
    );
    check_bot(&w, 0);
    // The own avatar's OWNER records reached the Cell, attributed to the bound player, decodable.
    let routed = w.host.owner_items_of(FIRST_SESSION);
    assert!(routed >= 20, "{routed} owner items routed: {h:?}");
    assert_eq!(h.owner_items, routed, "{h:?}");
    assert_eq!(
        (h.owner_undecodable, h.owner_misattributed),
        (0, 0),
        "{h:?}"
    );
    let g = w.host.gateway_stats();
    assert_eq!(g.owner_updates, routed, "{g:?}");
    assert_eq!(
        (g.inputs_rejected, g.inputs_expired, g.panics),
        (0, 0, 0),
        "{g:?}"
    );
    // Spawns came from granted id blocks: the A3 view needed no authority fetch.
    assert_eq!(h.fetches, 0, "{h:?}");
    assert_eq!(w.host.ids_exhausted(), 0);
}

#[test]
fn a_fleet_of_bots_shares_one_gateway() {
    let mut w = World::new(24);
    w.run(4.0);
    assert_eq!(w.host.stats().binds, 24);
    for i in 0..w.bots.len() {
        check_bot(&w, i);
    }
    // Every bot's owner records reach the Cell under its own player.
    for i in 0..24u64 {
        let n = w.host.owner_items_of(FIRST_SESSION + i);
        assert!(n >= 20, "bot {i}: {n} owner items");
    }
    assert_eq!(w.host.stats().owner_misattributed, 0);
    // Every bot sees the others: 23 avatars + 3 NPCs (K = 128).
    for b in &w.bots {
        let others = b.core.entities().filter(|e| !e.own_avatar).count();
        assert_eq!(others, 23 + usize::try_from(NPCS).unwrap());
    }
}

/// The host runs on a virtual clock, so the gateway must read token expiry on it (`WallClock::Simulated`): a token
/// minted at virtual 0 is expired 45 virtual seconds later even though almost no real time has passed. With the
/// default `Detect`, the real start reading resolved to the system clock and this stale token was accepted.
#[test]
fn the_gateway_reads_token_expiry_on_the_virtual_clock() {
    let mut w = World::empty(2, 120.0);
    assert_eq!(w.host.wall_source(), vn_net::WallSource::Simulated);
    w.connect(0, 0);
    w.run(45.0);
    let before = w.host.net_stats().dropped_expired;
    // Bot 1 arrives at virtual 45 s holding a token created at the start second (expired at virtual 31 s).
    w.connect(1, 0);
    w.run(3.0);
    let late = &w.bots[1];
    assert!(!late.connected, "a token expired in virtual time connected");
    assert_ne!(late.core.state(), ConnState::InSession);
    assert!(
        w.host.net_stats().dropped_expired > before,
        "{:?}",
        w.host.net_stats()
    );
    assert_eq!(w.host.stats().binds, 1, "{:?}", w.host.stats());
}

/// A bot that connects 45 virtual seconds after the gateway started gets a token minted at its own connect time
/// and joins like the first one (gwsim used to mint every token at its start second, which the virtual clock
/// refuses 30 s later).
#[test]
fn a_bot_connecting_after_30_virtual_seconds_joins_with_a_fresh_token() {
    let mut w = World::empty(2, 120.0);
    w.connect(0, 0);
    w.run(45.0);
    let now = w.now_us;
    w.connect(1, now);
    w.run(4.0);
    assert_eq!(w.host.stats().binds, 2, "{:?}", w.host.stats());
    assert_eq!(w.host.net_stats().dropped_expired, 0);
    assert_eq!(w.host.net_stats().dropped_token_time, 0);
    assert_eq!(w.bots.len(), 2);
    for (i, b) in w.bots.iter().enumerate() {
        let s = b.core.stats();
        assert!(b.connected, "bot {i}: Connected event");
        assert_eq!(b.core.state(), ConnState::InSession, "bot {i}");
        assert_eq!(s.decode_errors, 0, "bot {i}: {s:?}");
        assert!(s.snapshots_in > 20, "bot {i}: {s:?}");
        assert_eq!(
            b.core
                .entities()
                .filter(|e| e.own_avatar && e.owned)
                .count(),
            1,
            "bot {i}"
        );
    }
    assert!(w.host.owner_items_of(FIRST_SESSION + 1) >= 20);
    assert_eq!(w.host.ids_exhausted(), 0);
}

/// The archetype reading is a seam the protocol has not fixed yet: a Cell archetype without the kind byte (as the
/// gateway's own test fixture sends) is refused by the client core and spawns nothing.
#[test]
fn spawn_archetype_without_a_kind_byte_is_refused_by_the_client() {
    assert_eq!(vn_client_core::msgs::split_archetype(3), None);
    assert_eq!(
        vn_client_core::msgs::split_archetype(vn_bot::gwsim::ped_archetype(3)),
        Some((1, 3))
    );
}

fn runner_cfg(bots: usize, scenario: Scenario, secs: f64) -> VnNetConfig {
    VnNetConfig {
        fleet: FleetConfig {
            bots,
            scenario,
            seed: 3,
            map: Arc::new(MockMap::builtin().unwrap()),
        },
        duration_s: secs,
        fps: 30,
        threads: 1,
        target: Target::Gateway { npcs: 8 },
    }
}

#[test]
fn runner_drives_mockworld_scenarios_through_the_gateway() {
    for scenario in [Scenario::Walk, Scenario::Drive, Scenario::Fly] {
        let r = run_vn_net(&runner_cfg(40, scenario, 6.0)).unwrap();
        assert_eq!(r.connected, 40, "{scenario:?}");
        assert_eq!(r.in_session_at_end, 40, "{scenario:?}");
        assert_eq!(r.decode_errors, 0, "{scenario:?}");
        assert_eq!(r.corrections, 0, "{scenario:?}");
        assert_eq!(r.packets_lost_up, 0, "{scenario:?}");
        let g = r.gateway.unwrap();
        assert_eq!(g.host.binds, 40);
        assert_eq!(g.panics, 0);
        assert_eq!(g.inputs_rejected, 0, "{scenario:?}: {g:?}");
        assert_eq!(g.host.owner_misattributed + g.host.owner_undecodable, 0);
        // Everything the gateway accepted reached the Cell; almost everything the bots sent was accepted (the
        // last frame's records are still in flight when the run stops).
        assert_eq!(g.host.owner_items, g.owner_updates, "{scenario:?}: {g:?}");
        assert!(
            g.owner_updates * 100 >= r.owner_updates * 95,
            "{scenario:?}: {g:?} vs {}",
            r.owner_updates
        );
    }
}

#[test]
fn gateway_runs_are_deterministic() {
    let a = run_vn_net(&runner_cfg(12, Scenario::Mixed, 3.0)).unwrap();
    let b = run_vn_net(&runner_cfg(12, Scenario::Mixed, 3.0)).unwrap();
    assert_eq!(a.owner_updates, b.owner_updates);
    assert_eq!(a.records_in, b.records_in);
    assert_eq!(a.datagrams_down, b.datagrams_down);
    assert_eq!(a.gateway.unwrap().host, b.gateway.unwrap().host);
}
