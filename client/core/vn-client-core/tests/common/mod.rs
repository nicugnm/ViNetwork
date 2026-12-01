// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared harness of the client scripting tests: the mock adapter driven through its C function table (the path
//! `vn_core_pump` takes), frame by frame on a virtual clock, with the client script host pumped inside the frame
//! callback (the adapter's safe point). Optionally a client core connected to the dev-server double over the
//! in-memory datagram network (real vn-net endpoints), in which case the script host runs through
//! [`ClientScripts::pump`] exactly as the C ABI drives it.
#![allow(unsafe_code)] // driving the adapter's C table; every block carries a SAFETY comment.
#![allow(dead_code)] // each test binary uses a subset.

use core::ffi::c_void;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_client_core::abi::*;
use vn_client_core::assets::MemFetch;
use vn_client_core::devassets::{DevResource, ManifestSigner, SignedResource};
use vn_client_core::devserver::{DEV_WORLD_ID, DevServer, DevServerConfig};
use vn_client_core::script::ScriptLog;
use vn_client_core::{
    ClientCore, ClientScripts, CoreConfig, DatagramIo, FfiAdapter, GameAdapter, MemIo, MemNet,
    NativeValue, PumpInput, ScriptsConfig,
};
use vn_types::WorldId;

/// Frame length (60 fps).
pub const DT: u32 = 16_667;
/// The signer of every test world.
pub const SIGNER_SEED: [u8; 32] = [0x5A; 32];

pub fn signer() -> ManifestSigner {
    ManifestSigner::from_seed(SIGNER_SEED)
}

/// The mock's table seen through the core's copy of the header mirror.
pub fn mock_table() -> &'static vn_adapter_api {
    let p: *const vn_adapter_mock::abi::vn_adapter_api = vn_adapter_mock::api();
    // SAFETY: both types are compiled from the same `#[repr(C)]` definition, so the layouts are identical; the table
    // is a static.
    unsafe { &*p.cast::<vn_adapter_api>() }
}

/// A client resource: `vn-resource.toml` (with `extra` TOML appended) and `client/main.luau`.
pub fn client_resource(name: &str, extra: &str, src: &str) -> DevResource {
    resource_with(name, "", extra, &[("client/main.luau", src)])
}

/// A resource with `sides` TOML after the client side, `extra` TOML after that, and these files.
pub fn resource_with(name: &str, sides: &str, extra: &str, files: &[(&str, &str)]) -> DevResource {
    let toml = format!(
        "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\napi = \"0.1\"\n\n[sides.client]\nentry = \"client/main.luau\"\n{sides}{extra}"
    );
    let mut all: Vec<(&str, &[u8])> = vec![("vn-resource.toml", toml.as_bytes())];
    all.extend(files.iter().map(|(p, s)| (*p, s.as_bytes())));
    DevResource::new(name, "1.0.0", &all).unwrap()
}

/// Sign `resources` and serve them from an in-memory origin.
pub fn mem_world(resources: &[DevResource]) -> (MemFetch, Vec<SignedResource>) {
    let s = signer();
    let mut mem = MemFetch::default();
    let mut out = Vec::new();
    for r in resources {
        let signed = s.sign(r).unwrap();
        mem.add_manifest(&signed.digest, signed.envelope.clone());
        for body in signed.files.values() {
            mem.add_blob(body.clone());
        }
        out.push(signed);
    }
    (mem, out)
}

/// Script host config trusting the test signer (a player's host: no dev flag).
pub fn scripts_config(fetch: Option<MemFetch>) -> ScriptsConfig {
    ScriptsConfig {
        trusted_manifest_keys: vec![signer().public_key()],
        tls_roots_pem: None,
        allow_private_dev_origins: false,
        cache_dir: None,
        world_id: WorldId::new(DEV_WORLD_ID),
        world_name: "test world".into(),
        fuel: None,
        fetch: fetch.map(|m| Box::new(m) as Box<dyn vn_client_core::assets::Fetch>),
    }
}

pub type Probe = Box<dyn FnMut(&mut FfiAdapter, &mut ClientScripts)>;

/// State the frame callback uses; reached only through `Rig::st`, never aliased by a live `&mut Rig`.
pub struct RigState {
    pub adapter: Option<FfiAdapter>,
    pub scripts: ClientScripts,
    pub core: Option<ClientCore>,
    pub probe: Option<Probe>,
    pub logs: Vec<ScriptLog>,
    pub pumps: u64,
}

struct NetSide {
    server: DevServer,
    srv_io: MemIo,
}

pub struct Rig {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    st: *mut RigState,
    net: Option<NetSide>,
    pub now: u64,
    pub session: u64,
}

unsafe extern "C" fn on_frame(user: *mut c_void, frame: *const vn_adapter_frame) {
    // SAFETY: `user` is the RigState registered in `Rig::build`; no other reference to it is live during a step.
    let st = unsafe { &mut *user.cast::<RigState>() };
    // SAFETY: the adapter passes a valid frame for the call.
    let f = unsafe { &*frame };
    let input = PumpInput {
        frame_index: f.frame_index,
        time_us: f.time_us,
        dt_us: f.dt_us,
        world_ready: f.flags & VN_FRAME_FLAG_WORLD_READY != 0,
    };
    let Some(adapter) = st.adapter.as_mut() else {
        return;
    };
    st.pumps += 1;
    match st.core.as_mut() {
        Some(core) => {
            let out = core
                .pump(adapter as &mut dyn GameAdapter, &input)
                .unwrap_or_default();
            st.scripts
                .pump(core, adapter as &mut dyn GameAdapter, &input, &out);
        }
        None => st
            .scripts
            .frame(adapter as &mut dyn GameAdapter, f.time_us, f.frame_index),
    }
    st.logs.extend(st.scripts.take_logs());
    if let Some(mut p) = st.probe.take() {
        p(adapter, &mut st.scripts);
        st.probe = Some(p);
    }
}

fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 40_000))
}
fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], 50_000))
}

/// A connect token for `server` sealed under `key` the way `auth` seals one (`vn_net::crypto::generate_connect_token`,
/// the dev world's user data), created one second after the server's start (the netcode 1.03 restart rule).
fn auth_token(key: [u8; 32], start_unix: u64, server: SocketAddr, session: u64) -> Vec<u8> {
    use rand::SeedableRng;
    use vn_net::crypto::{ConnectTokenParams, Key, generate_connect_token};
    use vn_proto::netcode::{AddressList, VnUserData};
    let user = VnUserData {
        world_id: WorldId::new(DEV_WORLD_ID),
        session_id: vn_types::SessionId::new(session).unwrap(),
        proto_minor: vn_proto::PROTOCOL_MINOR,
        group: 0,
    };
    let create = start_unix + 1;
    let params = ConnectTokenParams {
        protocol_id: vn_proto::PROTOCOL_ID,
        create_timestamp: create,
        expire_timestamp: create + 30,
        timeout_seconds: 10,
        client_id: session,
        server_addresses: AddressList::new(vec![server]).unwrap(),
        user_data: user.encode(),
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5EED);
    generate_connect_token(&Key::from_bytes(key), &params, &mut rng)
        .unwrap()
        .encode()
        .unwrap()
        .to_vec()
}

impl Rig {
    /// Scripts only (no session): the host calls `ClientScripts` directly.
    pub fn new(adapter_config: &str, cfg: ScriptsConfig) -> Rig {
        Rig::build(adapter_config, cfg, None)
    }

    /// A client core in session with the dev-server double, scripts pumped through `ClientScripts::pump`.
    pub fn with_server(adapter_config: &str, cfg: ScriptsConfig, server: DevServerConfig) -> Rig {
        Rig::build(adapter_config, cfg, Some((server, server_addr())))
    }

    /// As [`Rig::with_server`], with the dev-server double answering at `at` on the in-memory network (e.g. a public
    /// address: a world on the internet that announces the dev profile in `Welcome`, as the double always does).
    /// Dev tokens are loopback-only, so the token is sealed the way `auth` seals one (same key, same user data).
    pub fn with_server_at(
        adapter_config: &str,
        cfg: ScriptsConfig,
        server: DevServerConfig,
        at: SocketAddr,
    ) -> Rig {
        Rig::build(adapter_config, cfg, Some((server, at)))
    }

    fn build(
        adapter_config: &str,
        cfg: ScriptsConfig,
        server: Option<(DevServerConfig, SocketAddr)>,
    ) -> Rig {
        let api = mock_table();
        let ci = vn_adapter_create_info {
            seed: 7,
            config: vn_str::of(adapter_config),
            ..vn_adapter_create_info::default()
        };
        let mut inst = core::ptr::null_mut();
        // SAFETY: valid create info and out slot.
        let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
        assert_eq!(status, VN_OK, "mock config {adapter_config:?}");
        // SAFETY: table and instance from the same adapter, used on this thread.
        let adapter = unsafe { FfiAdapter::new(api, inst) }.unwrap();
        let scripts = ClientScripts::new(cfg).unwrap();
        let (core, net, session) = match server {
            None => (None, None, 0),
            Some((server_cfg, at)) => {
                let net = MemNet::new();
                let srv_io = net.endpoint(at);
                let cli = net.endpoint(client_addr());
                let (token_key, start_unix) = (server_cfg.token_key, server_cfg.start_unix);
                let mut server = DevServer::new(server_cfg, at, 0).unwrap();
                let (token, session) = if at.ip().is_loopback() {
                    let (t, s) = server.mint_token(0).unwrap();
                    (t.to_vec(), s)
                } else {
                    (auth_token(token_key, start_unix, at, 1), 1)
                };
                let mut core = ClientCore::new(CoreConfig {
                    client_build: "scripts-test".into(),
                    rng_seed: Some(3),
                    ..CoreConfig::default()
                });
                core.set_adapter_identity(
                    &adapter.info().id,
                    &adapter.info().version,
                    adapter.caps().supported,
                );
                core.connect_token(&token, session, Box::new(cli)).unwrap();
                (Some(core), Some(NetSide { server, srv_io }), session)
            }
        };
        let st = Box::into_raw(Box::new(RigState {
            adapter: Some(adapter),
            scripts,
            core,
            probe: None,
            logs: Vec::new(),
            pumps: 0,
        }));
        // SAFETY: `st` stays allocated until Drop, which destroys the instance first.
        let s = unsafe { (api.set_frame_callback.unwrap())(inst, Some(on_frame), st.cast()) };
        assert_eq!(s, VN_OK);
        Rig {
            api,
            inst,
            st,
            net,
            now: 0,
            session,
        }
    }

    /// Short-lived access to the callback state; never hold it across `frame`.
    pub fn st(&mut self) -> &mut RigState {
        // SAFETY: allocated in `build`, freed only in Drop; outside `frame` nothing else references it.
        unsafe { &mut *self.st }
    }

    pub fn scripts(&mut self) -> &mut ClientScripts {
        &mut self.st().scripts
    }

    pub fn server(&mut self) -> &mut DevServer {
        &mut self.net.as_mut().expect("no server in this rig").server
    }

    /// One frame: the server side (if any) on the virtual clock, then one adapter step (the callback pumps).
    pub fn frame(&mut self) {
        self.now += u64::from(DT);
        let now = self.now;
        if let Some(n) = self.net.as_mut() {
            let mut buf = vec![0u8; 2048];
            while let Some((len, from)) = n.srv_io.recv_from(&mut buf).unwrap() {
                n.server.handle_datagram(now, from, &buf[..len]);
            }
            n.server.advance(now);
            while let Some(t) = n.server.poll_transmit() {
                n.srv_io.send_to(t.to, &t.data).unwrap();
            }
        }
        let (step, inst) = (self.api.step.unwrap(), self.inst);
        // SAFETY: valid instance; not inside the callback; no reference into RigState is live here.
        assert_eq!(unsafe { step(inst, DT) }, VN_OK);
    }

    pub fn frames(&mut self, n: u32) {
        for _ in 0..n {
            self.frame();
        }
    }

    /// Run frames until `cond` holds; panics after `wall` of real time (downloads run on a real thread).
    pub fn until(
        &mut self,
        wall: Duration,
        what: &str,
        mut cond: impl FnMut(&mut RigState) -> bool,
    ) {
        let deadline = Instant::now() + wall;
        loop {
            if cond(self.st()) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}; stats {:?}; logs {:?}",
                self.st().scripts.stats(),
                self.st().logs
            );
            self.frame();
            // Let the asset worker run between virtual frames.
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Call a mock native at the safe point (inside the next frame's callback).
    pub fn native(&mut self, id: u64, args: Vec<NativeValue>) -> NativeValue {
        let cell = std::rc::Rc::new(std::cell::RefCell::new(None));
        let c2 = cell.clone();
        self.st().probe = Some(Box::new(move |a, _| {
            *c2.borrow_mut() = Some(a.natives_invoke(id, &args));
        }));
        self.frame();
        self.st().probe = None;
        let r = cell.borrow_mut().take().expect("probe ran");
        r.unwrap()
    }

    /// Calls of mock native `id` so far (`mock.calls`).
    pub fn native_calls(&mut self, id: u64) -> i64 {
        match self.native(
            vn_adapter_mock::natives::NATIVE_CALLS,
            vec![NativeValue::I64(id as i64)],
        ) {
            NativeValue::I64(n) => n,
            other => panic!("mock.calls returned {other:?}"),
        }
    }

    /// The info lines `resource`'s scripts logged so far (`vn.log.info`, `print`); host warnings and errors about
    /// the resource are left out.
    pub fn logs_of(&mut self, resource: &str) -> Vec<String> {
        self.st()
            .logs
            .iter()
            .filter(|l| {
                l.level == vn_runtime_core::executor::LogLevel::Info
                    && l.resource.as_ref().is_some_and(|r| r.as_str() == resource)
            })
            .map(|l| l.message.clone())
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // SAFETY: instance from `build`; destroyed before the callback state it points to is freed.
        unsafe { (self.api.destroy.unwrap())(self.inst) };
        // SAFETY: allocated in `build` with Box::into_raw; the adapter can no longer call back.
        let mut st = unsafe { Box::from_raw(self.st) };
        st.adapter = None;
    }
}
