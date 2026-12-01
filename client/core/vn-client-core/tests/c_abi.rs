// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests of the `vn_client_core.h` C ABI as a host uses it: create against the mock adapter's table, connect over
//! loopback UDP to the dev-server double, pump inside the adapter's frame callback, read events/entities/stats,
//! and the boundary rules (struct_size, thread, re-entrancy, fault injection → VN_E_PANIC → FAULTED).
#![allow(unsafe_code)] // calling the C ABI; every block carries a SAFETY comment.

use core::ffi::{c_char, c_void};
use core::mem::size_of;
use std::time::{Duration, Instant};

use vn_client_core::abi::*;
use vn_client_core::devserver::{DevServerConfig, UdpDevServer};
use vn_client_core::ffi::*;

fn mock_table() -> &'static vn_adapter_api {
    let p: *const vn_adapter_mock::abi::vn_adapter_api = vn_adapter_mock::api();
    // SAFETY: same `#[repr(C)]` mirror compiled into both crates; static table.
    unsafe { &*p.cast::<vn_adapter_api>() }
}

struct Host {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    core: *mut vn_core,
    last_pump: vn_status,
    last_out: vn_core_pump_out,
}

unsafe extern "C" fn on_frame(user: *mut c_void, frame: *const vn_adapter_frame) {
    // SAFETY: the Host registered below; only touched through this pointer during a step.
    let h = unsafe { &mut *user.cast::<Host>() };
    // SAFETY: valid for the call.
    let f = unsafe { &*frame };
    let input = vn_core_pump_in {
        struct_size: size_of::<vn_core_pump_in>() as u32,
        frame_flags: f.flags,
        frame_index: f.frame_index,
        time_us: f.time_us,
        dt_us: f.dt_us,
        reserved: 0,
    };
    let mut out = vn_core_pump_out {
        struct_size: size_of::<vn_core_pump_out>() as u32,
        ..Default::default()
    };
    // SAFETY: live core; valid in/out structs; we are inside the adapter's safe point.
    h.last_pump = unsafe { vn_core_pump(h.core, &raw const input, &raw mut out) };
    h.last_out = out;
}

fn last_error() -> String {
    let mut buf = [0 as c_char; 512];
    let mut len = 0usize;
    // SAFETY: valid buffer of 512 bytes and length slot.
    let s = unsafe { vn_core_last_error(buf.as_mut_ptr(), buf.len(), &raw mut len) };
    assert_eq!(s, VN_OK);
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8(bytes).unwrap()
}

fn config(flags: u32) -> vn_core_config {
    vn_core_config {
        struct_size: size_of::<vn_core_config>() as u32,
        flags,
        interp_delay_ms: 0,
        owner_send_hz: 0,
        client_build: vn_str::of("c-abi-test"),
        log: None,
        log_user: core::ptr::null_mut(),
    }
}

/// Returns a boxed host (stable address for the callback) with adapter instance and core.
fn host(flags: u32, adapter_config: &str) -> Box<Host> {
    let api = mock_table();
    let ci = vn_adapter_create_info {
        seed: 1,
        config: vn_str::of(adapter_config),
        ..vn_adapter_create_info::default()
    };
    let mut inst = core::ptr::null_mut();
    // SAFETY: valid pointers.
    let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
    assert_eq!(status, VN_OK);
    let cfg = config(flags);
    let mut core = core::ptr::null_mut();
    // SAFETY: valid config, table and instance from the same adapter, valid out slot.
    let s = unsafe { vn_core_create(&raw const cfg, api, inst, &raw mut core) };
    assert_eq!(s, VN_OK, "{}", last_error());
    let mut h = Box::new(Host {
        api,
        inst,
        core,
        last_pump: VN_OK,
        last_out: vn_core_pump_out::default(),
    });
    let user: *mut Host = &raw mut *h;
    // SAFETY: the box outlives the instance (`teardown` destroys it first).
    let status = unsafe { (api.set_frame_callback.unwrap())(inst, Some(on_frame), user.cast()) };
    assert_eq!(status, VN_OK);
    h
}

fn step(h: &Host) {
    let (f, inst) = (h.api.step.unwrap(), h.inst);
    // SAFETY: valid instance, not inside the callback. `h` is only read before the call.
    assert_eq!(unsafe { f(inst, 16_667) }, VN_OK);
}

fn teardown(h: &Host) {
    // SAFETY: core first (it borrows the instance), then the instance; both live.
    unsafe { vn_core_destroy(h.core) };
    // SAFETY: as above.
    unsafe { (h.api.destroy.unwrap())(h.inst) };
}

#[test]
fn version_and_status_names() {
    assert_eq!(vn_core_abi_version() >> 16, VN_CORE_ABI_MAJOR);
    // Minor 3: `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` (W3secu-2).
    assert_eq!(vn_core_abi_version(), 0x1_0003);
    assert_eq!(VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS, 1);
    let n = vn_core_status_name(VN_E_PANIC);
    // SAFETY: static string.
    assert_eq!(unsafe { n.as_str() }, Some("VN_E_PANIC"));
    // SAFETY: static string.
    let status = unsafe { vn_core_status_name(-999).as_str() };
    assert_eq!(status, Some("VN_E_INTERNAL"));
}

#[test]
fn create_validates_inputs() {
    let api = mock_table();
    let mut core = core::ptr::null_mut();
    // SAFETY: null adapter is refused before use.
    let s = unsafe {
        vn_core_create(
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
            &raw mut core,
        )
    };
    assert_eq!(s, VN_E_INVALID_ARGUMENT);
    assert!(core.is_null());
    let ci = vn_adapter_create_info::default();
    let mut inst = core::ptr::null_mut();
    // SAFETY: valid pointers.
    let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
    assert_eq!(status, VN_OK);
    let mut short = config(0);
    short.struct_size = 8;
    // SAFETY: valid pointers; short struct is refused.
    let s = unsafe { vn_core_create(&raw const short, api, inst, &raw mut core) };
    assert_eq!(s, VN_E_INVALID_ARGUMENT);
    assert!(last_error().contains("struct_size"));
    // A table claiming another major is refused.
    let mut wrong = *api;
    wrong.abi_version = 2 << 16;
    // SAFETY: valid pointers; `wrong` lives for the call and is refused.
    let s = unsafe { vn_core_create(core::ptr::null(), &raw const wrong, inst, &raw mut core) };
    assert_eq!(s, VN_E_VERSION);
    // Null config means defaults.
    // SAFETY: valid pointers.
    let s = unsafe { vn_core_create(core::ptr::null(), api, inst, &raw mut core) };
    assert_eq!(s, VN_OK);
    // SAFETY: live core, then live instance.
    unsafe { vn_core_destroy(core) };
    // SAFETY: destroy(NULL) is a no-op.
    unsafe { vn_core_destroy(core::ptr::null_mut()) };
    // SAFETY: live instance.
    unsafe { (api.destroy.unwrap())(inst) };
}

#[test]
fn connects_with_a_token_over_udp_and_mirrors_entities() {
    let server = UdpDevServer::spawn(DevServerConfig::default()).unwrap();
    let h = host(0, "scenario=circle;speed=3");
    let (token, session) = server.mint_token().unwrap();
    // SAFETY: live core; token borrowed for the call.
    let status = unsafe { vn_core_connect_token(h.core, token.as_ptr(), token.len(), session) };
    assert_eq!(status, VN_OK, "{}", last_error());
    // SAFETY: live core; second connect is a state error.
    let status = unsafe { vn_core_connect_token(h.core, token.as_ptr(), token.len(), session) };
    assert_eq!(status, VN_E_STATE);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut in_session_frames = 0;
    while Instant::now() < deadline && in_session_frames < 90 {
        step(&h);
        assert_eq!(h.last_pump, VN_OK, "{}", last_error());
        if h.last_out.state == VN_CORE_STATE_IN_SESSION && h.last_out.entities >= 5 {
            in_session_frames += 1;
        }
        std::thread::sleep(Duration::from_millis(16));
    }
    assert!(
        in_session_frames >= 90,
        "never reached a populated session: {:?}",
        h.last_out
    );
    assert_eq!(h.last_out.owned, 1);

    let mut evs = [vn_core_event::default(); 64];
    let mut n = 0u32;
    // SAFETY: live core; 64-slot array; count slot.
    let status = unsafe { vn_core_events_take(h.core, evs.as_mut_ptr(), 64, &raw mut n) };
    assert_eq!(status, VN_OK);
    assert!(n >= 6);
    assert_eq!(evs[0].kind, VN_CORE_EVENT_CONNECTED);
    assert_eq!(evs[0].value, i64::try_from(session).unwrap());

    let mut total = 0u32;
    // SAFETY: count-only query (capacity 0, null array).
    let s = unsafe { vn_core_get_entities(h.core, core::ptr::null_mut(), 0, &raw mut total) };
    assert_eq!((s, total), (VN_E_LIMIT, 5));
    let mut ents = [vn_core_entity::default(); 2];
    // SAFETY: 2-slot array.
    let s = unsafe { vn_core_get_entities(h.core, ents.as_mut_ptr(), 2, &raw mut total) };
    assert_eq!((s, total), (VN_E_LIMIT, 5));
    let mut ents = [vn_core_entity::default(); 8];
    // SAFETY: 8-slot array.
    let s = unsafe { vn_core_get_entities(h.core, ents.as_mut_ptr(), 8, &raw mut total) };
    assert_eq!((s, total), (VN_OK, 5));
    assert!(
        ents[..5]
            .iter()
            .all(|e| e.flags & VN_CORE_ENTITY_SPAWNED != 0 && e.handle != 0)
    );
    assert_eq!(
        ents[..5]
            .iter()
            .filter(|e| e.flags & VN_CORE_ENTITY_OWN_AVATAR != 0)
            .count(),
        1
    );

    let mut st = vn_core_stats {
        struct_size: size_of::<vn_core_stats>() as u32,
        ..Default::default()
    };
    // SAFETY: valid out struct.
    assert_eq!(unsafe { vn_core_get_stats(h.core, &raw mut st) }, VN_OK);
    assert!(st.datagrams_in > 20 && st.owner_updates > 20, "{st:?}");
    assert_eq!(st.decode_errors, 0);
    assert_eq!(
        st.assumed_caps_used, 0,
        "the mock's capabilities are all CONFIRMED"
    );

    // SAFETY: live core.
    assert_eq!(unsafe { vn_core_disconnect(h.core) }, VN_OK);
    step(&h);
    let mut state = 99;
    // SAFETY: valid out slot.
    assert_eq!(unsafe { vn_core_get_state(h.core, &raw mut state) }, VN_OK);
    assert_eq!(state, VN_CORE_STATE_DISCONNECTED);
    teardown(&h);
    let (ss, net) = server.stop();
    assert_eq!(ss.sessions_opened, 1);
    assert!(ss.owner_accepted > 20, "{ss:?}");
    assert_eq!(net.dropped_auth, 0, "{net:?}");
}

#[test]
fn refuses_the_withdrawn_dev_wire_and_malformed_tokens() {
    let h = host(0, "");
    // SAFETY: live core; the address is not read.
    let status = unsafe { vn_core_connect(h.core, vn_str::of("127.0.0.1:4000")) };
    assert_eq!(status, VN_E_UNSUPPORTED);
    assert!(last_error().contains("vn_core_connect_token"));
    // SAFETY: live core; null token is refused before any read.
    let status = unsafe { vn_core_connect_token(h.core, core::ptr::null(), 2048, 0) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    let short = [0u8; 100];
    // SAFETY: live core; 100 readable bytes.
    let status = unsafe { vn_core_connect_token(h.core, short.as_ptr(), short.len(), 0) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    let garbage = [0xA5u8; VN_CORE_CONNECT_TOKEN_BYTES];
    // SAFETY: live core; 2048 readable bytes that are not a token.
    let status = unsafe { vn_core_connect_token(h.core, garbage.as_ptr(), garbage.len(), 0) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    let mut state = 99;
    // SAFETY: valid out slot.
    assert_eq!(unsafe { vn_core_get_state(h.core, &raw mut state) }, VN_OK);
    assert_eq!(state, VN_CORE_STATE_DISCONNECTED);
    teardown(&h);
}

#[test]
fn wrong_thread_is_refused() {
    let h = host(0, "");
    let addr = h.core as usize;
    let s = std::thread::spawn(move || {
        let mut state = 0u32;
        // SAFETY: the core must refuse a foreign thread before touching state.
        unsafe { vn_core_get_state(addr as *const vn_core, &raw mut state) }
    })
    .join()
    .unwrap();
    assert_eq!(s, VN_E_WRONG_THREAD);
    teardown(&h);
}

#[test]
fn injected_panic_returns_vn_e_panic_and_faults_the_core() {
    // Without the flag fault injection is unavailable.
    let h = host(0, "");
    // SAFETY: live core.
    let status = unsafe { vn_core_debug_inject(h.core, VN_CORE_FAULT_PANIC) };
    assert_eq!(status, VN_E_UNSUPPORTED);
    teardown(&h);

    let h = host(VN_CORE_FLAG_ALLOW_FAULT_INJECTION, "");
    step(&h);
    assert_eq!(h.last_pump, VN_OK);
    // SAFETY: live core; the panic must be contained at the boundary, never unwind into this frame.
    let s = unsafe { vn_core_debug_inject(h.core, VN_CORE_FAULT_PANIC) };
    assert_eq!(s, VN_E_PANIC);
    assert!(
        last_error().contains("deliberate panic"),
        "{}",
        last_error()
    );
    let mut state = 0;
    // SAFETY: valid out slot; state works when FAULTED.
    assert_eq!(unsafe { vn_core_get_state(h.core, &raw mut state) }, VN_OK);
    assert_eq!(state, VN_CORE_STATE_FAULTED);
    // The host keeps running: the adapter still steps, the pump reports FAULTED.
    step(&h);
    assert_eq!(h.last_pump, VN_E_FAULTED);
    // SAFETY: live (faulted) core.
    let status = unsafe { vn_core_connect(h.core, vn_str::of("127.0.0.1:1")) };
    assert_eq!(status, VN_E_FAULTED);
    let mut st = vn_core_stats {
        struct_size: size_of::<vn_core_stats>() as u32,
        ..Default::default()
    };
    // SAFETY: valid out struct; stats work when FAULTED.
    assert_eq!(unsafe { vn_core_get_stats(h.core, &raw mut st) }, VN_OK);
    assert_eq!(st.state, VN_CORE_STATE_FAULTED);
    teardown(&h);
}

#[test]
fn output_struct_size_rules() {
    let h = host(0, "");
    let mut small = vn_core_stats {
        struct_size: 16,
        ..Default::default()
    };
    // SAFETY: valid struct whose declared size is below v1.0.
    let status = unsafe { vn_core_get_stats(h.core, &raw mut small) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    // A larger (future-minor) caller struct gets exactly our bytes and our struct_size back.
    #[repr(C)]
    struct Bigger {
        s: vn_core_stats,
        extra: u64,
    }
    let mut big = Bigger {
        s: vn_core_stats {
            struct_size: size_of::<Bigger>() as u32,
            ..Default::default()
        },
        extra: 0xDEAD_BEEF,
    };
    // SAFETY: the caller object really is size_of::<Bigger>() bytes.
    let status = unsafe { vn_core_get_stats(h.core, (&raw mut big).cast()) };
    assert_eq!(status, VN_OK);
    assert_eq!(big.s.struct_size as usize, size_of::<vn_core_stats>());
    assert_eq!(big.extra, 0xDEAD_BEEF);
    teardown(&h);
}

fn scripts_config(keys: &[u8], roots: &str) -> vn_core_scripts_config {
    vn_core_scripts_config {
        struct_size: size_of::<vn_core_scripts_config>() as u32,
        flags: 0,
        world_id: vn_client_core::devserver::DEV_WORLD_ID,
        world_name: vn_str::of("c-abi world"),
        trusted_keys: keys.as_ptr(),
        trusted_key_count: (keys.len() / 32) as u32,
        reserved: 0,
        cache_dir: vn_str::EMPTY,
        tls_roots_pem: vn_str::of(roots),
    }
}

fn script_stats(h: &Host) -> (vn_status, vn_core_script_stats) {
    let mut s = vn_core_script_stats {
        struct_size: size_of::<vn_core_script_stats>() as u32,
        ..Default::default()
    };
    // SAFETY: live core; valid out struct.
    let status = unsafe { vn_core_get_script_stats(h.core, &raw mut s) };
    (status, s)
}

#[test]
fn scripts_enable_validates_its_config_and_runs_a_resource_through_the_pump() {
    use vn_client_core::devassets::{AssetsDouble, DevResource, ManifestSigner};
    use vn_client_core::devserver::DevScripts;
    use vn_client_core::scriptwire::{ResourceList, ScriptEvent};

    let signer = ManifestSigner::from_seed([0x33; 32]);
    let toml = "[resource]\nname = \"abi-hello\"\nversion = \"1.0.0\"\napi = \"0.1\"\n\n[sides.client]\nentry = \"client/main.luau\"\n";
    let src = "local vn = require('@vn/client')\nlocal natives = require('@vn/natives')\nvn.on('resource.start', function() natives.invoke('mock.hud_text', { 'abi' }) end)\n";
    let res = DevResource::new(
        "abi-hello",
        "1.0.0",
        &[
            ("vn-resource.toml", toml.as_bytes()),
            ("client/main.luau", src.as_bytes()),
        ],
    )
    .unwrap();
    let signed = signer.sign(&res).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);
    let server = UdpDevServer::spawn(DevServerConfig {
        scripts: DevScripts {
            list: Some(ResourceList {
                origin: assets.origin(),
                resources: vec![signed.entry(&[])],
            }),
            greet: vec![ScriptEvent {
                resource: res.name.clone(),
                event: "greeting".into(),
                payload: vn_runtime_core::value::Value::Nil,
            }],
        },
        ..DevServerConfig::default()
    })
    .unwrap();
    let h = host(0, "scenario=idle");
    assert_eq!(
        script_stats(&h).0,
        VN_E_STATE,
        "no stats before scripting is enabled"
    );

    let key = signer.public_key();
    let pem = String::from_utf8(assets.ca_pem()).unwrap();
    let enable = |cfg: &vn_core_scripts_config| {
        // SAFETY: live core; the config, its keys and strings are borrowed for the call.
        unsafe { vn_core_scripts_enable(h.core, cfg) }
    };
    // SAFETY: live core; a null config is refused.
    let s = unsafe { vn_core_scripts_enable(h.core, core::ptr::null()) };
    assert_eq!(s, VN_E_INVALID_ARGUMENT);
    let mut short = scripts_config(&key, &pem);
    short.struct_size = 8;
    assert_eq!(enable(&short), VN_E_INVALID_ARGUMENT, "short struct");
    assert_eq!(
        enable(&scripts_config(&[], &pem)),
        VN_E_INVALID_ARGUMENT,
        "no keys"
    );
    let many = vec![0u8; 32 * 17];
    let mut too_many = scripts_config(&key, &pem);
    too_many.trusted_keys = many.as_ptr();
    too_many.trusted_key_count = 17;
    assert_eq!(enable(&too_many), VN_E_INVALID_ARGUMENT, "17 keys");
    let not_a_point = [0x02u8; 32];
    assert_eq!(
        enable(&scripts_config(&not_a_point, &pem)),
        VN_E_INVALID_ARGUMENT,
        "{}",
        last_error()
    );
    let mut no_world = scripts_config(&key, &pem);
    no_world.world_id = 0;
    assert_eq!(enable(&no_world), VN_E_INVALID_ARGUMENT, "world 0");
    for unknown in [
        0x2,
        0x8000_0000,
        !VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS,
        u32::MAX,
    ] {
        let mut flags = scripts_config(&key, &pem);
        flags.flags = unknown;
        assert_eq!(
            enable(&flags),
            VN_E_INVALID_ARGUMENT,
            "unknown flags {unknown:#x}"
        );
    }
    let bad_utf8 = [0xFFu8, 0xFE];
    let mut bad_dir = scripts_config(&key, &pem);
    bad_dir.cache_dir = vn_str {
        ptr: bad_utf8.as_ptr().cast(),
        len: 2,
    };
    assert_eq!(
        enable(&bad_dir),
        VN_E_INVALID_ARGUMENT,
        "non-UTF-8 cache dir"
    );
    assert_eq!(
        enable(&scripts_config(
            &key,
            "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"
        )),
        VN_E_INVALID_ARGUMENT,
        "bad trust anchors: {}",
        last_error()
    );
    // A development host: the double's CA and the explicit dev flag (its assets origin is on loopback, W3secu-2).
    let mut dev_host = scripts_config(&key, &pem);
    dev_host.flags = VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS;
    assert_eq!(enable(&dev_host), VN_OK, "{}", last_error());
    assert_eq!(enable(&dev_host), VN_E_STATE, "only once");

    let (token, session) = server.mint_token().unwrap();
    // SAFETY: live core; token borrowed for the call.
    let status = unsafe { vn_core_connect_token(h.core, token.as_ptr(), token.len(), session) };
    assert_eq!(status, VN_OK, "{}", last_error());
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        step(&h);
        assert_eq!(h.last_pump, VN_OK, "{}", last_error());
        let (s, st) = script_stats(&h);
        assert_eq!(s, VN_OK);
        if st.resources_running == 1 && st.events_routed == 1 {
            assert_eq!(
                (st.native_calls, st.integrity_failures, st.resources_failed),
                (1, 0, 0)
            );
            break;
        }
        assert!(Instant::now() < deadline, "the resource never ran: {st:?}");
        std::thread::sleep(Duration::from_millis(16));
    }
    // Output struct_size rules: below the 1.2 size is refused, a larger (future) struct gets 208 bytes.
    let mut small = vn_core_script_stats {
        struct_size: 16,
        ..Default::default()
    };
    // SAFETY: live core; valid out struct.
    let st = unsafe { vn_core_get_script_stats(h.core, &raw mut small) };
    assert_eq!(st, VN_E_INVALID_ARGUMENT);
    #[repr(C)]
    struct Bigger {
        s: vn_core_script_stats,
        sentinel: u64,
    }
    let mut big = Bigger {
        s: vn_core_script_stats {
            struct_size: size_of::<Bigger>() as u32,
            ..Default::default()
        },
        sentinel: 0xA5A5_A5A5_A5A5_A5A5,
    };
    // SAFETY: live core; the struct is larger than the callee's.
    let st = unsafe { vn_core_get_script_stats(h.core, &raw mut big.s) };
    assert_eq!(st, VN_OK);
    assert_eq!(big.s.struct_size, 208);
    assert_eq!(big.sentinel, 0xA5A5_A5A5_A5A5_A5A5);
    assert_eq!(big.s.resources_running, 1);
    teardown(&h);
}

/// W3secu-2 regression through the C ABI (ABI 1.3): a host that pins the assets CA but leaves `flags` at zero (the
/// ABI 1.2 layout, so every 1.2 host) never dials a private assets origin, although the server announces `dev`.
/// Before the fix the pinned CA alone let the core fetch and run the resource from the loopback origin.
#[test]
fn scripts_abi_zero_flags_never_dial_a_private_origin_even_with_pinned_roots() {
    use vn_client_core::devassets::{AssetsDouble, DevResource, ManifestSigner};
    use vn_client_core::devserver::DevScripts;
    use vn_client_core::scriptwire::ResourceList;

    let signer = ManifestSigner::from_seed([0x34; 32]);
    let toml = "[resource]\nname = \"abi-private\"\nversion = \"1.0.0\"\napi = \"0.1\"\n\n[sides.client]\nentry = \"client/main.luau\"\n";
    let res = DevResource::new(
        "abi-private",
        "1.0.0",
        &[
            ("vn-resource.toml", toml.as_bytes()),
            ("client/main.luau", b"local vn = require('@vn/client')\n"),
        ],
    )
    .unwrap();
    let signed = signer.sign(&res).unwrap();
    let assets = AssetsDouble::spawn().unwrap();
    assets.publish(&signed);
    let server = UdpDevServer::spawn(DevServerConfig {
        scripts: DevScripts {
            list: Some(ResourceList {
                origin: assets.origin(),
                resources: vec![signed.entry(&[])],
            }),
            greet: Vec::new(),
        },
        ..DevServerConfig::default()
    })
    .unwrap();
    let h = host(0, "scenario=idle");
    let key = signer.public_key();
    let pem = String::from_utf8(assets.ca_pem()).unwrap();
    let cfg = scripts_config(&key, &pem);
    assert_eq!(cfg.flags, 0);
    // SAFETY: live core; the config, its keys and strings are borrowed for the call.
    let s = unsafe { vn_core_scripts_enable(h.core, &raw const cfg) };
    assert_eq!(s, VN_OK, "{}", last_error());
    let (token, session) = server.mint_token().unwrap();
    // SAFETY: live core; token borrowed for the call.
    let status = unsafe { vn_core_connect_token(h.core, token.as_ptr(), token.len(), session) };
    assert_eq!(status, VN_OK, "{}", last_error());
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        step(&h);
        assert_eq!(h.last_pump, VN_OK, "{}", last_error());
        let (s, st) = script_stats(&h);
        assert_eq!(s, VN_OK);
        if st.resources_failed == 1 {
            assert_eq!(
                (
                    st.resources_running,
                    st.integrity_failures,
                    st.bytes_downloaded
                ),
                (0, 0, 0),
                "{st:?}"
            );
            break;
        }
        assert_eq!(
            st.resources_running, 0,
            "the private origin was used: {st:?}"
        );
        assert!(Instant::now() < deadline, "no refusal: {st:?}");
        std::thread::sleep(Duration::from_millis(16));
    }
    assert_eq!(
        (assets.requests(), assets.connections()),
        (0, 0),
        "nothing ever dialled the private origin"
    );
    teardown(&h);
}
