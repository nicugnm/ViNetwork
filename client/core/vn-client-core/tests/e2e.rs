// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic end-to-end tests: client core ⇄ dev-server double, both on the real vn-net endpoints (netcode 1.03
//! handshake from a minted connect token, ChaCha20-Poly1305, VNP channels) over the in-memory datagram network, with
//! the mock adapter driven through its C function table (the same path `vn_core_pump` takes), frame by frame on a
//! virtual clock. Covers connect, spawn/bind, ~100 ms interpolation against ground truth, owner updates, corrections
//! (reconciliation under a speed cheat), adapter-lost entities, the session timeout and a refused token.
#![allow(unsafe_code)] // driving the adapter's C table; every block carries a SAFETY comment.

use core::ffi::c_void;
use core::mem::size_of;

use std::net::SocketAddr;
use vn_client_core::abi::*;

use vn_client_core::devserver::{DevServer, DevServerConfig};
use vn_client_core::{
    ClientCore, ConnState, CoreConfig, DatagramIo, DisconnectReason, EntityKind, Event, FfiAdapter,
    GameAdapter, MemIo, MemNet, PumpInput, Transform,
};

const DT: u32 = 16_667;

/// The mock's table seen through the core's copy of the header mirror (the same `abi/rust/vn_adapter.rs`, compiled
/// into each crate): exactly what a C host hands over.
fn mock_table() -> &'static vn_adapter_api {
    let p: *const vn_adapter_mock::abi::vn_adapter_api = vn_adapter_mock::api();
    // SAFETY: both types are compiled from the same `#[repr(C)]` definition, so the layouts are identical; the table
    // is a static.
    unsafe { &*p.cast::<vn_adapter_api>() }
}
fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 40_000))
}
fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], 50_000))
}

type Probe = Box<dyn FnMut(&mut Ctx<'_>)>;

/// What a probe sees inside the frame callback, right after the pump.
struct Ctx<'a> {
    adapter: &'a mut FfiAdapter,
    core: &'a ClientCore,
    server: &'a DevServer,
    now: u64,
}

/// State the frame callback uses. It lives in its own heap allocation reached only through `Harness::st`, so the
/// callback's `&mut CbState` never aliases a live `&mut Harness` (Stacked Borrows clean).
struct CbState {
    core: ClientCore,
    adapter: Option<FfiAdapter>,
    server: DevServer,
    probe: Option<Probe>,
    pumps: u64,
    pump_errors: u64,
}

struct Harness {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    st: *mut CbState,
    srv: MemIo,
    session: u64,
    deliver: bool,
    now: u64,
}

unsafe extern "C" fn on_frame(user: *mut c_void, frame: *const vn_adapter_frame) {
    // SAFETY: `user` is the CbState registered in `Harness::new`; no other reference to it is live during a step.
    let h = unsafe { &mut *user.cast::<CbState>() };
    // SAFETY: the adapter passes a valid frame for the call.
    let f = unsafe { &*frame };
    let input = PumpInput {
        frame_index: f.frame_index,
        time_us: f.time_us,
        dt_us: f.dt_us,
        world_ready: f.flags & VN_FRAME_FLAG_WORLD_READY != 0,
    };
    let Some(adapter) = h.adapter.as_mut() else {
        return;
    };
    h.pumps += 1;
    if h.core
        .pump(adapter as &mut dyn GameAdapter, &input)
        .is_err()
    {
        h.pump_errors += 1;
    }
    if let Some(mut p) = h.probe.take() {
        p(&mut Ctx {
            adapter,
            core: &h.core,
            server: &h.server,
            now: f.time_us,
        });
        h.probe = Some(p);
    }
}

impl Harness {
    fn new(config: &str, server_cfg: DevServerConfig) -> Harness {
        Harness::with_token(config, server_cfg, |_| {})
    }

    /// `tamper` may corrupt the minted token before the core sees it.
    fn with_token(
        config: &str,
        server_cfg: DevServerConfig,
        tamper: impl FnOnce(&mut [u8]),
    ) -> Harness {
        let api = mock_table();
        let ci = vn_adapter_create_info {
            seed: 7,
            config: vn_str::of(config),
            ..vn_adapter_create_info::default()
        };
        let mut inst = core::ptr::null_mut();
        // SAFETY: valid create info and out slot.
        let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
        assert_eq!(status, VN_OK);
        // SAFETY: table and instance from the same adapter, used on this thread.
        let adapter = unsafe { FfiAdapter::new(api, inst) }.unwrap();
        let net = MemNet::new();
        let srv = net.endpoint(server_addr());
        let cli = net.endpoint(client_addr());
        let mut server = DevServer::new(server_cfg, server_addr(), 0).unwrap();
        let (mut token, session) = server.mint_token(0).unwrap();
        tamper(&mut token);
        let mut core = ClientCore::new(CoreConfig {
            client_build: "42".into(),
            rng_seed: Some(3),
            ..CoreConfig::default()
        });
        core.set_adapter_identity(
            &adapter.info().id,
            &adapter.info().version,
            adapter.caps().supported,
        );
        core.connect_token(&token, session, Box::new(cli)).unwrap();
        let st = Box::into_raw(Box::new(CbState {
            core,
            adapter: Some(adapter),
            server,
            probe: None,
            pumps: 0,
            pump_errors: 0,
        }));
        // SAFETY: `st` stays allocated until Drop, which destroys the instance first.
        let s = unsafe { (api.set_frame_callback.unwrap())(inst, Some(on_frame), st.cast()) };
        assert_eq!(s, VN_OK);
        Harness {
            api,
            inst,
            st,
            srv,
            session,
            deliver: true,
            now: 0,
        }
    }

    /// Short-lived access to the callback state; never hold it across `step`.
    fn st(&mut self) -> &mut CbState {
        // SAFETY: allocated in `new`, freed only in Drop; outside `step` nothing else references it.
        unsafe { &mut *self.st }
    }

    fn frame(&mut self) {
        self.now += u64::from(DT);
        let now = self.now;
        let deliver = self.deliver;
        let mut buf = vec![0u8; 2048];
        let mut inbound = Vec::new();
        while let Some((n, from)) = self.srv.recv_from(&mut buf).unwrap() {
            inbound.push((from, buf[..n].to_vec()));
        }
        if deliver {
            let mut out = Vec::new();
            let server = &mut self.st().server;
            for (from, d) in &inbound {
                server.handle_datagram(now, *from, d);
            }
            server.advance(now);
            while let Some(t) = server.poll_transmit() {
                out.push(t);
            }
            for t in out {
                self.srv.send_to(t.to, &t.data).unwrap();
            }
        }
        let (step, inst) = (self.api.step.unwrap(), self.inst);
        // SAFETY: valid instance; not inside the callback; no reference into CbState is live here.
        assert_eq!(unsafe { step(inst, DT) }, VN_OK);
    }

    fn run_secs(&mut self, secs: f64) {
        let frames = (secs * 1.0e6 / f64::from(DT)) as u32;
        for _ in 0..frames {
            self.frame();
        }
    }

    fn core(&mut self) -> &mut ClientCore {
        &mut self.st().core
    }

    fn server(&mut self) -> &DevServer {
        &self.st().server
    }

    fn set_probe(&mut self, p: Option<Probe>) {
        self.st().probe = p;
    }

    fn events(&mut self) -> Vec<Event> {
        self.core().take_events(10_000)
    }

    /// Local player transform, read through a probe (world calls need the safe point).
    fn local_player(&mut self) -> Transform {
        let cell = std::rc::Rc::new(std::cell::Cell::new(None));
        let c2 = cell.clone();
        self.set_probe(Some(Box::new(move |ctx| {
            let h = ctx.adapter.local_player().unwrap();
            c2.set(Some(ctx.adapter.get_transform(h).unwrap()));
        })));
        self.frame();
        self.set_probe(None);
        cell.get().unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // SAFETY: valid instance, not inside the callback; nothing uses it afterwards.
        unsafe { (self.api.destroy.unwrap())(self.inst) };
        // SAFETY: allocated with Box::into_raw in `new`; the instance (the only other user) is gone.
        drop(unsafe { Box::from_raw(self.st) });
    }
}

#[test]
fn connects_binds_avatar_and_spawns_npcs() {
    let mut h = Harness::new("scenario=idle", DevServerConfig::default());
    h.run_secs(1.0);
    assert_eq!(h.core().state(), ConnState::InSession);
    assert_eq!(h.st().pump_errors, 0);
    let ents: Vec<_> = h.core().entities().collect();
    assert_eq!(ents.len(), 5, "4 NPCs + own avatar: {ents:?}");
    assert!(
        ents.iter().all(|e| e.handle.is_some()),
        "all spawned or bound: {ents:?}"
    );
    let avatar: Vec<_> = ents.iter().filter(|e| e.own_avatar).collect();
    assert_eq!(avatar.len(), 1);
    assert!(avatar[0].owned);
    assert_eq!(avatar[0].kind, EntityKind::Ped);
    let ev = h.events();
    assert!(
        matches!(ev.first(), Some(Event::Connected { .. })),
        "{ev:?}"
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::OwnershipGranted { epoch: 1, .. }))
    );
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(e, Event::EntitySpawned { .. }))
            .count(),
        5
    );
    // The own avatar is the adapter's local player, not a spawned copy.
    let lp = std::rc::Rc::new(std::cell::Cell::new(0));
    let lp2 = lp.clone();
    h.set_probe(Some(Box::new(move |ctx| {
        lp2.set(ctx.adapter.local_player().unwrap())
    })));
    h.frame();
    assert_eq!(avatar[0].handle, Some(lp.get()));
    let s = h.core().stats();
    assert_eq!(s.spawns, 4);
    assert_eq!(s.decode_errors, 0);
    assert_eq!(s.adapter_errors, 0);
}

#[test]
fn remote_entities_follow_ground_truth_at_render_time() {
    let mut h = Harness::new("scenario=idle", DevServerConfig::default());
    h.run_secs(1.5);
    let errs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(EntityKind, f32)>::new()));
    let e2 = errs.clone();
    h.set_probe(Some(Box::new(move |ctx| {
        let Some(render) = ctx.core.render_time_us(ctx.now) else {
            return;
        };
        for v in ctx.core.entities().filter(|v| !v.owned) {
            let truth = ctx.server.npc_transform_at_us(v.id, render).unwrap();
            let got = ctx.adapter.get_transform(v.handle.unwrap()).unwrap();
            let d = got.position.distance_squared(truth.position).sqrt();
            e2.borrow_mut().push((v.kind, d));
        }
    })));
    h.run_secs(3.0);
    let errs = errs.borrow();
    assert!(errs.len() > 100);
    for k in [EntityKind::Ped, EntityKind::Vehicle, EntityKind::Object] {
        let max = errs
            .iter()
            .filter(|(kk, _)| *kk == k)
            .map(|(_, d)| *d)
            .fold(0.0f32, f32::max);
        eprintln!(
            "interp max error {k:?}: {max:.4} m over {} samples",
            errs.len()
        );
    }
    for (kind, d) in errs.iter() {
        let tol = match kind {
            EntityKind::Ped => 0.05,
            EntityKind::Vehicle => 0.15,
            // Static: only the 1 cm position quantisation of the kinematic record (vn-repl).
            EntityKind::Object => 0.01,
        };
        assert!(*d <= tol, "{kind:?} off ground truth by {d} m");
    }
    // ~100 ms buffer: the delay starts at 100 ms and, with zero jitter, settles inside the 66..=200 ms band.
    let delay = h.core().interp_delay_us();
    assert!((66_000..=200_000).contains(&delay), "{delay}");
    // The server-clock estimate is within a tick of the true server time (tick = floor(elapsed × 30) + 1).
    let now = h.now;
    let est = h.core().server_time_estimate_us(now).unwrap();
    let truth = (now - u64::from(DT)) as i64;
    assert!((est - truth).abs() <= 40_000, "estimate {est} vs {truth}");
}

#[test]
fn owner_updates_reach_the_server_without_corrections() {
    let mut h = Harness::new("scenario=line;speed=3", DevServerConfig::default());
    h.run_secs(3.0);
    let local = h.local_player();
    let session = h.session;
    let server = h.server().avatar_transform(session).unwrap();
    assert!(local.position.x > 7.0, "walked: {}", local.position.x);
    assert!(
        (local.position.x - server.position.x).abs() < 0.5,
        "server tracks the owner: {} vs {}",
        local.position.x,
        server.position.x
    );
    let s = h.core().stats();
    assert_eq!(s.corrections, 0);
    assert!(
        (50..=70).contains(&s.owner_updates),
        "≈20 Hz: {}",
        s.owner_updates
    );
    assert_eq!(h.server().stats().owner_rejected, 0);
}

#[test]
fn speed_cheat_is_corrected_and_reconciled() {
    let mut h = Harness::new("scenario=line;speed=40", DevServerConfig::default());
    h.run_secs(4.0);
    let local = h.local_player();
    let session = h.session;
    let server = h.server().avatar_transform(session).unwrap();
    let s = h.core().stats();
    eprintln!(
        "speed cheat: corrections={} snaps={} server_rejected={} local_x={:.1} server_x={:.1}",
        s.corrections,
        s.snaps,
        h.server().stats().owner_rejected,
        local.position.x,
        server.position.x
    );
    assert!(s.corrections > 0, "{s:?}");
    assert!(h.server().stats().owner_rejected > 0);
    // Server-authoritative: the path budget (v_max × 1.1 + 1 m per s) bounds the accepted progress.
    assert!(
        server.position.x <= (12.0 * 1.1 + 1.0) * 4.0 + 1.0,
        "server x {}",
        server.position.x
    );
    // Reconciliation pins the local entity near the server's state instead of running away at 40 m/s.
    assert!(
        (local.position.x - server.position.x).abs() < 10.0,
        "local {} vs server {}",
        local.position.x,
        server.position.x
    );
    assert!(
        local.position.x < 40.0 * 4.0 * 0.5,
        "local did not run away: {}",
        local.position.x
    );
    let ev = h.events();
    assert!(ev.iter().any(|e| matches!(e, Event::Corrected { .. })));
}

#[test]
fn entity_lost_by_the_game_is_respawned() {
    let mut h = Harness::new("scenario=idle", DevServerConfig::default());
    h.run_secs(1.0);
    let victim = h.core().entities().find(|e| !e.owned).unwrap();
    let old = victim.handle.unwrap();
    h.set_probe(Some(Box::new(move |ctx| {
        // The "game" removes the entity behind the core's back.
        let _ = ctx.adapter.despawn(old);
    })));
    h.frame();
    h.set_probe(None);
    h.run_secs(0.2);
    let now = h.core().entities().find(|e| e.id == victim.id).unwrap();
    assert!(now.handle.is_some());
    assert_ne!(now.handle, Some(old));
    assert!(h.core().stats().entities_lost >= 1);
    assert!(
        h.events()
            .iter()
            .any(|e| matches!(e, Event::EntityLost { id } if *id == victim.id))
    );
}

#[test]
fn silence_times_out_and_cleans_the_adapter() {
    let mut h = Harness::new("scenario=idle", DevServerConfig::default());
    h.run_secs(1.0);
    assert_eq!(h.core().state(), ConnState::InSession);
    h.deliver = false;
    h.run_secs(10.5);
    assert_eq!(h.core().state(), ConnState::Disconnected);
    let ev = h.events();
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::Disconnected {
                reason: DisconnectReason::Timeout
            }
        )),
        "{ev:?}"
    );
    // Remote entities were despawned from the adapter on the next pump: only the local player is left.
    let count = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let c2 = count.clone();
    let api = h.api;
    let inst = h.inst;
    h.set_probe(Some(Box::new(move |_ctx| {
        let mut out = vn_value::default();
        // SAFETY: inside the frame callback (safe point) of `inst`; no arguments; valid result slot.
        let s = unsafe {
            (api.natives_invoke.unwrap())(
                inst,
                vn_adapter_mock::NATIVE_ENTITY_COUNT,
                core::ptr::null(),
                0,
                &raw mut out,
            )
        };
        assert_eq!(s, VN_OK);
        c2.set(out.bits);
    })));
    h.frame();
    assert_eq!(count.get(), 1);
    assert_eq!(h.core().entities().count(), 0);
}

#[test]
fn hello_timeout_without_server() {
    let mut h = Harness::new("scenario=idle", DevServerConfig::default());
    h.deliver = false;
    h.run_secs(10.5);
    assert_eq!(h.core().state(), ConnState::Disconnected);
    assert!(h.events().iter().any(|e| matches!(
        e,
        Event::Disconnected {
            reason: DisconnectReason::HelloTimeout
        }
    )));
}

#[test]
fn forged_token_never_connects_and_garbage_is_refused_up_front() {
    // A flipped byte in the sealed private part: the server cannot open it and stays silent (netcode 1.03), so the
    // client's handshake times out.
    let mut h = Harness::with_token("scenario=idle", DevServerConfig::default(), |t| {
        t[100] ^= 0x40;
    });
    h.run_secs(3.0);
    assert_eq!(h.core().state(), ConnState::Disconnected);
    assert!(h.events().iter().any(|e| matches!(
        e,
        Event::Disconnected {
            reason: DisconnectReason::HelloTimeout
        }
    )));
    assert_eq!(h.server().session_count(), 0);
    assert!(h.server().net_stats().dropped_token_auth > 0);
    // Wrong length or protocol id: refused by connect_token itself.
    let net = MemNet::new();
    let mut core = ClientCore::new(CoreConfig::default());
    let err = core
        .connect_token(&[0u8; 100], 1, Box::new(net.endpoint(client_addr())))
        .unwrap_err();
    assert_eq!(err.status(), VN_E_INVALID_ARGUMENT);
    let mut server = DevServer::new(DevServerConfig::default(), server_addr(), 0).unwrap();
    let (mut token, _) = server.mint_token(0).unwrap();
    token[13] ^= 1; // inside the protocol id
    assert!(
        core.connect_token(&token, 1, Box::new(net.endpoint(client_addr())))
            .is_err()
    );
    assert_eq!(core.state(), ConnState::Disconnected);
}

#[test]
fn deterministic_runs_match() {
    let run = || {
        let mut h = Harness::new("scenario=wander;speed=4", DevServerConfig::default());
        h.run_secs(2.0);
        let t = h.local_player();
        let s = h.core().stats();
        (
            t.position.x.to_bits(),
            t.position.y.to_bits(),
            s.owner_updates,
            s.datagrams_in,
            s.bytes_in,
        )
    };
    assert_eq!(run(), run());
}

#[test]
fn spawn_desc_layout_is_v1() {
    assert_eq!(size_of::<vn_spawn_desc>(), 64);
}
