// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-process tests of the mock adapter's `vn_adapter_api` table (ADR-0005). The C++ conformance suite
//! (`client/adapters/conformance`) runs the same contract against the built cdylib.
#![allow(unsafe_code)] // calling the C ABI table; every block carries a SAFETY comment.

use core::ffi::c_void;
use core::mem::size_of;

use vn_adapter_mock::abi::*;
use vn_adapter_mock::{NATIVE_DEBUG_PANIC, NATIVE_ECHO, NATIVE_ENTITY_COUNT, vn_adapter_query};

fn table() -> &'static vn_adapter_api {
    let mut p: *const vn_adapter_api = core::ptr::null();
    // SAFETY: `p` is a valid out slot.
    let s = unsafe { vn_adapter_query(VN_ADAPTER_ABI_VERSION, &raw mut p) };
    assert_eq!(s, VN_OK);
    // SAFETY: on VN_OK the adapter wrote a pointer to its static table.
    unsafe { &*p }
}

fn create(api: &vn_adapter_api, config: &str) -> (vn_status, *mut vn_adapter_instance) {
    let ci = vn_adapter_create_info {
        seed: 42,
        config: vn_str::of(config),
        ..vn_adapter_create_info::default()
    };
    let mut inst = core::ptr::null_mut();
    // SAFETY: valid create info and out slot.
    let s = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
    (s, inst)
}

struct Probe {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    calls: u32,
    spawned: vn_adapter_handle,
    statuses: Vec<vn_status>,
    frames: Vec<u64>,
}

unsafe extern "C" fn on_frame(user: *mut c_void, frame: *const vn_adapter_frame) {
    // SAFETY: `user` is the `Probe` registered by the test, alive for the whole step call.
    let p = unsafe { &mut *user.cast::<Probe>() };
    // SAFETY: the adapter passes a valid frame for the duration of the callback.
    let f = unsafe { &*frame };
    p.calls += 1;
    p.frames.push(f.frame_index);
    let api = p.api;
    // Lifecycle calls are refused re-entrantly.
    // SAFETY: valid instance; this is the re-entrancy probe.
    p.statuses.push(unsafe { (api.step.unwrap())(p.inst, 1) });
    // SAFETY: as above.
    p.statuses
        .push(unsafe { (api.set_frame_callback.unwrap())(p.inst, None, core::ptr::null_mut()) });
    if p.spawned == 0 {
        let desc = vn_spawn_desc {
            struct_size: size_of::<vn_spawn_desc>() as u32,
            kind: VN_ENTITY_KIND_VEHICLE,
            model: 77,
            transform: vn_transform::default(),
            flags: VN_SPAWN_FLAG_REMOTE,
            reserved: 0,
        };
        let mut h = 0;
        // SAFETY: inside the frame callback (safe point), valid desc and out slot.
        p.statuses
            .push(unsafe { (api.entity_spawn.unwrap())(p.inst, &raw const desc, &raw mut h) });
        p.spawned = h;
    }
}

#[test]
fn version_negotiation() {
    let mut p: *const vn_adapter_api = core::ptr::null();
    // SAFETY: valid out slot.
    let status = unsafe { vn_adapter_query(2 << 16, &raw mut p) };
    assert_eq!(status, VN_E_VERSION);
    assert!(p.is_null());
    // SAFETY: null out slot is refused, not dereferenced.
    let status = unsafe { vn_adapter_query(VN_ADAPTER_ABI_VERSION, core::ptr::null_mut()) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    let api = table();
    assert_eq!(api.struct_size, V1_1_SIZE_API);
    assert!(table_has_v1_1(api.struct_size));
    assert_eq!(abi_major(api.abi_version), VN_ADAPTER_ABI_MAJOR);
    let mut info = vn_adapter_info {
        struct_size: size_of::<vn_adapter_info>() as u32,
        ..Default::default()
    };
    // SAFETY: valid out struct.
    assert_eq!(unsafe { (api.get_info.unwrap())(&raw mut info) }, VN_OK);
    // SAFETY: static strings from the adapter.
    assert_eq!(unsafe { info.id.as_str() }, Some("mock"));
    let mut short = vn_adapter_info {
        struct_size: 8,
        ..Default::default()
    };
    // SAFETY: valid out struct with a too-small size.
    let status = unsafe { (api.get_info.unwrap())(&raw mut short) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
}

#[test]
fn lifecycle_safe_point_and_world() {
    let api = table();
    let (s, inst) = create(api, "scenario=line;speed=2");
    assert_eq!(s, VN_OK);
    assert!(!inst.is_null());

    let mut caps = vn_adapter_caps {
        struct_size: size_of::<vn_adapter_caps>() as u32,
        ..Default::default()
    };
    // SAFETY: valid instance and out struct.
    let status = unsafe { (api.get_capabilities.unwrap())(inst, &raw mut caps) };
    assert_eq!(status, VN_OK);
    assert_eq!(caps.confirmed & !caps.supported, 0);
    assert_eq!(caps.supported & !VN_CAP_MASK_V1, 0);
    assert_ne!(caps.supported & cap_bit(VN_CAP_HOST_STEP), 0);

    // World calls outside the callback are refused.
    let mut h = 0;
    // SAFETY: valid instance and out slot; outside the safe point on purpose.
    let status = unsafe { (api.get_local_player.unwrap())(inst, &raw mut h) };
    assert_eq!(status, VN_E_NOT_SAFE_POINT);

    let mut probe = Probe {
        api,
        inst,
        calls: 0,
        spawned: 0,
        statuses: Vec::new(),
        frames: Vec::new(),
    };
    // SAFETY: `probe` outlives every step below and the callback is removed before it is dropped.
    let s =
        unsafe { (api.set_frame_callback.unwrap())(inst, Some(on_frame), (&raw mut probe).cast()) };
    assert_eq!(s, VN_OK);
    for _ in 0..3 {
        // SAFETY: valid instance, not inside the callback.
        assert_eq!(unsafe { (api.step.unwrap())(inst, 16_667) }, VN_OK);
    }
    assert_eq!(probe.calls, 3);
    assert_eq!(probe.frames, vec![0, 1, 2]);
    assert_eq!(&probe.statuses[..3], &[VN_E_STATE, VN_E_STATE, VN_OK]);
    assert_ne!(probe.spawned, 0);

    // SAFETY: removing the callback; afterwards `probe` may be dropped.
    let status = unsafe { (api.set_frame_callback.unwrap())(inst, None, core::ptr::null_mut()) };
    assert_eq!(status, VN_OK);
    // SAFETY: valid instance.
    assert_eq!(unsafe { (api.step.unwrap())(inst, 16_667) }, VN_OK);
    assert_eq!(probe.calls, 3, "no callback after removal");

    // Wrong thread.
    let addr = inst as usize;
    let st = std::thread::spawn(move || {
        let inst = addr as *mut vn_adapter_instance;
        // SAFETY: the adapter must refuse a foreign thread before touching any state.
        unsafe { (table().step.unwrap())(inst, 1) }
    })
    .join()
    .unwrap();
    assert_eq!(st, VN_E_WRONG_THREAD);

    // SAFETY: valid instance, not inside the callback.
    unsafe { (api.destroy.unwrap())(inst) };
    // SAFETY: destroy(NULL) is a no-op.
    unsafe { (api.destroy.unwrap())(core::ptr::null_mut()) };
}

struct NativeProbe {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    results: Vec<(vn_status, vn_value)>,
    echo_text: Option<String>,
}

unsafe extern "C" fn natives_frame(user: *mut c_void, _frame: *const vn_adapter_frame) {
    // SAFETY: the registered NativeProbe, alive for the step call.
    let p = unsafe { &mut *user.cast::<NativeProbe>() };
    let api = p.api;
    let arg = vn_value {
        type_: VN_VALUE_STR,
        str_: vn_str::of("hello"),
        ..Default::default()
    };
    let mut out = vn_value::default();
    // SAFETY: inside the safe point; one valid argument; valid result slot.
    let s = unsafe {
        (api.natives_invoke.unwrap())(p.inst, NATIVE_ECHO, &raw const arg, 1, &raw mut out)
    };
    // SAFETY: the echo result string stays valid until the next call on the instance.
    p.echo_text = unsafe { out.str_.as_str() }.map(str::to_owned);
    p.results.push((s, out));
    // SAFETY: as above, no arguments.
    let s = unsafe {
        (api.natives_invoke.unwrap())(
            p.inst,
            NATIVE_ENTITY_COUNT,
            core::ptr::null(),
            0,
            &raw mut out,
        )
    };
    p.results.push((s, out));
    // SAFETY: as above; unknown id.
    let s =
        unsafe { (api.natives_invoke.unwrap())(p.inst, 999, core::ptr::null(), 0, &raw mut out) };
    p.results.push((s, out));
    // SAFETY: as above; the deliberate panic must come back as VN_E_PANIC, never unwind into us.
    let s = unsafe {
        (api.natives_invoke.unwrap())(
            p.inst,
            NATIVE_DEBUG_PANIC,
            core::ptr::null(),
            0,
            &raw mut out,
        )
    };
    p.results.push((s, out));
}

#[test]
fn natives_and_fault_containment() {
    let api = table();
    let (s, inst) = create(api, "allow_debug_panic=1");
    assert_eq!(s, VN_OK);
    let mut probe = NativeProbe {
        api,
        inst,
        results: Vec::new(),
        echo_text: None,
    };
    // SAFETY: `probe` outlives the step; the instance is destroyed before `probe` drops.
    let s = unsafe {
        (api.set_frame_callback.unwrap())(inst, Some(natives_frame), (&raw mut probe).cast())
    };
    assert_eq!(s, VN_OK);
    // SAFETY: valid instance, not inside the callback.
    assert_eq!(unsafe { (api.step.unwrap())(inst, 1000) }, VN_OK);
    let r = &probe.results;
    assert_eq!(r[0].0, VN_OK);
    assert_eq!(probe.echo_text.as_deref(), Some("hello"));
    assert_eq!(
        (r[1].0, r[1].1.type_, r[1].1.bits),
        (VN_OK, VN_VALUE_I64, 1)
    );
    assert_eq!(r[2].0, VN_E_NOT_FOUND);
    assert_eq!(r[3].0, VN_E_PANIC);
    // FAULTED: everything but destroy is refused.
    let mut caps = vn_adapter_caps {
        struct_size: size_of::<vn_adapter_caps>() as u32,
        ..Default::default()
    };
    // SAFETY: valid instance (faulted) and out struct.
    let status = unsafe { (api.get_capabilities.unwrap())(inst, &raw mut caps) };
    assert_eq!(status, VN_E_FAULTED);
    // SAFETY: valid instance (faulted).
    assert_eq!(unsafe { (api.step.unwrap())(inst, 1000) }, VN_E_FAULTED);
    // SAFETY: destroy is legal on a faulted instance.
    unsafe { (api.destroy.unwrap())(inst) };
}

#[test]
fn debug_panic_is_refused_unless_enabled() {
    let api = table();
    let (s, inst) = create(api, "");
    assert_eq!(s, VN_OK);
    let mut probe = NativeProbe {
        api,
        inst,
        results: Vec::new(),
        echo_text: None,
    };
    // SAFETY: as in natives_and_fault_containment.
    let s = unsafe {
        (api.set_frame_callback.unwrap())(inst, Some(natives_frame), (&raw mut probe).cast())
    };
    assert_eq!(s, VN_OK);
    // SAFETY: valid instance, not inside the callback.
    assert_eq!(unsafe { (api.step.unwrap())(inst, 1000) }, VN_OK);
    // SAFETY: valid instance; `probe` outlives it.
    unsafe { (api.destroy.unwrap())(inst) };
    assert_eq!(probe.results[3].0, VN_E_NOT_FOUND);
}

#[test]
fn bad_create_inputs() {
    let api = table();
    assert_eq!(create(api, "scenario=teleport").0, VN_E_INVALID_ARGUMENT);
    let mut ci = vn_adapter_create_info {
        host_abi_version: 3 << 16,
        ..Default::default()
    };
    let mut inst = core::ptr::null_mut();
    // SAFETY: valid pointers; wrong major.
    let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
    assert_eq!(status, VN_E_VERSION);
    assert!(inst.is_null());
    ci = vn_adapter_create_info {
        struct_size: 16,
        ..Default::default()
    };
    // SAFETY: valid pointers; short struct.
    let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
    // SAFETY: null pointers are refused.
    let status = unsafe { (api.create.unwrap())(core::ptr::null(), &raw mut inst) };
    assert_eq!(status, VN_E_INVALID_ARGUMENT);
}

struct ConsentProbe {
    api: &'static vn_adapter_api,
    inst: *mut vn_adapter_instance,
    ticket: u64,
    polls: Vec<(vn_status, vn_consent_result)>,
    prompt_status: vn_status,
    indicator_status: vn_status,
    short_request: vn_status,
}

unsafe extern "C" fn consent_frame(user: *mut c_void, _frame: *const vn_adapter_frame) {
    // SAFETY: the registered ConsentProbe, alive for the step call.
    let p = unsafe { &mut *user.cast::<ConsentProbe>() };
    let api = p.api;
    if p.ticket == 0 {
        let req = vn_consent_request {
            struct_size: size_of::<vn_consent_request>() as u32,
            kind: VN_CONSENT_MICROPHONE,
            world_id: 7,
            resource: vn_str::of("voice"),
            world_name: vn_str::of("test world"),
        };
        // SAFETY: inside the safe point; valid request and out slot.
        p.prompt_status =
            unsafe { (api.consent_prompt.unwrap())(p.inst, &raw const req, &raw mut p.ticket) };
        let short = vn_consent_request {
            struct_size: 8,
            ..req
        };
        let mut t = 0;
        // SAFETY: as above; a request below the v1.1 size must be refused.
        p.short_request =
            unsafe { (api.consent_prompt.unwrap())(p.inst, &raw const short, &raw mut t) };
        // SAFETY: as above; bit 1 is VN_CONSENT_MICROPHONE.
        p.indicator_status = unsafe {
            (api.consent_indicator.unwrap())(p.inst, consent_kind_bit(VN_CONSENT_MICROPHONE))
        };
        return;
    }
    let mut r = vn_consent_result {
        struct_size: size_of::<vn_consent_result>() as u32,
        ..Default::default()
    };
    // SAFETY: inside the safe point; valid out struct.
    let s = unsafe { (api.consent_poll.unwrap())(p.inst, p.ticket, &raw mut r) };
    p.polls.push((s, r));
}

#[test]
fn v1_1_natives_file_and_consent_prompt() {
    let api = table();
    let (s, inst) = create(api, "consent=grant;consent_after_ms=600");
    assert_eq!(s, VN_OK);
    let mut file = vn_str::EMPTY;
    // SAFETY: valid instance and out slot; natives_file is legal outside the callback.
    assert_eq!(
        unsafe { (api.natives_file.unwrap())(inst, &raw mut file) },
        VN_OK
    );
    // SAFETY: static string from the adapter.
    let text = unsafe { file.as_str() }.unwrap();
    assert!(text.contains("\"world-owned-write\"") && text.contains("mock.echo"));
    let mut probe = ConsentProbe {
        api,
        inst,
        ticket: 0,
        polls: Vec::new(),
        prompt_status: VN_E_INTERNAL,
        indicator_status: VN_E_INTERNAL,
        short_request: VN_OK,
    };
    // Outside the callback the consent entries are world functions and refuse.
    let mut t = 0u64;
    let req = vn_consent_request {
        struct_size: size_of::<vn_consent_request>() as u32,
        kind: VN_CONSENT_CLIPBOARD,
        ..Default::default()
    };
    // SAFETY: valid instance, request and out slot.
    assert_eq!(
        unsafe { (api.consent_prompt.unwrap())(inst, &raw const req, &raw mut t) },
        VN_E_NOT_SAFE_POINT
    );
    // SAFETY: `probe` outlives the steps; the instance is destroyed before it drops.
    let s = unsafe {
        (api.set_frame_callback.unwrap())(inst, Some(consent_frame), (&raw mut probe).cast())
    };
    assert_eq!(s, VN_OK);
    // 100 ms frames: prompt at frame 1, then polls; the mock answers once 600 ms of adapter time have passed.
    for _ in 0..9 {
        // SAFETY: valid instance, not inside the callback.
        assert_eq!(unsafe { (api.step.unwrap())(inst, 100_000) }, VN_OK);
    }
    assert_eq!(probe.prompt_status, VN_OK);
    assert_ne!(probe.ticket, 0);
    assert_eq!(probe.short_request, VN_E_INVALID_ARGUMENT);
    assert_eq!(probe.indicator_status, VN_OK);
    let states: Vec<(vn_status, u32)> = probe.polls.iter().map(|(s, r)| (*s, r.state)).collect();
    let granted_at = states
        .iter()
        .position(|&(s, st)| s == VN_OK && st == VN_CONSENT_GRANTED)
        .expect("granted after 600 ms");
    assert!(
        states[..granted_at]
            .iter()
            .all(|&(s, st)| s == VN_OK && st == VN_CONSENT_PENDING)
    );
    assert_eq!(probe.polls[granted_at].1.decided_after_us, 600_000);
    assert!(
        states[granted_at + 1..]
            .iter()
            .all(|&(s, _)| s == VN_E_NOT_FOUND),
        "a final answer forgets the ticket: {states:?}"
    );
    // SAFETY: valid instance, not inside the callback.
    unsafe { (api.destroy.unwrap())(inst) };
}

#[test]
fn consent_none_cannot_prompt() {
    let api = table();
    let (s, inst) = create(api, "consent=none");
    assert_eq!(s, VN_OK);
    let mut probe = ConsentProbe {
        api,
        inst,
        ticket: 0,
        polls: Vec::new(),
        prompt_status: VN_OK,
        indicator_status: VN_E_INTERNAL,
        short_request: VN_OK,
    };
    // SAFETY: as in v1_1_natives_file_and_consent_prompt.
    let s = unsafe {
        (api.set_frame_callback.unwrap())(inst, Some(consent_frame), (&raw mut probe).cast())
    };
    assert_eq!(s, VN_OK);
    // SAFETY: valid instance, not inside the callback.
    assert_eq!(unsafe { (api.step.unwrap())(inst, 1000) }, VN_OK);
    assert_eq!(probe.prompt_status, VN_E_UNSUPPORTED);
    // SAFETY: valid instance, not inside the callback.
    unsafe { (api.destroy.unwrap())(inst) };
}
