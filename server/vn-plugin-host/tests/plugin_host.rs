// SPDX-License-Identifier: MIT OR Apache-2.0
//! The plugin host against a real plugin (the `vn-plugin-host-fixture` cdylib) in real worker children
//! (`vn-plugin-worker`): IPC round trip, malformed responses, crashes, hangs, capability denials, hash mismatches,
//! a file swapped after start, crash loops and the in-process opt-in.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use vn_plugin::abi::side;
use vn_plugin::wire::{from_bytes, to_bytes};
use vn_plugin_host::host::MAX_CTX_STR;
use vn_plugin_host::image::SealedImage;
use vn_plugin_host::{
    CallRequest, Caller, CommandSpawner, ConfigError, Failure, Grants, HostFunctions, Isolation,
    Limits, Manifest, PluginHost, PluginSpec, PluginStatus, Status,
};

/// The fixture's `ctx-view` record: (call-id, idem, side, deadline-ms, attempt).
type CtxView = (String, String, u32, u32, u32);

#[path = "common/fixture.rs"]
mod fixture;
use fixture::fixture_so;

const IFACE: &str = "acme:probe/probe";
const RESOURCE: &str = "probe-user";

fn schema() -> vn_idl::ir::Api {
    let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture-plugin/wit");
    vn_idl::load_dirs(&[(wit.as_path(), "probe", false)])
        .unwrap()
        .api
}

struct World {
    _dir: tempfile::TempDir,
    so: PathBuf,
    sha: [u8; 32],
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let so = dir.path().join("libprobe.so");
    std::fs::copy(fixture_so(), &so).unwrap();
    let sha = SealedImage::open(&so, "probe").unwrap().sha256();
    World { _dir: dir, so, sha }
}

fn spec(w: &World) -> PluginSpec {
    PluginSpec {
        manifest: Manifest {
            id: "probe".into(),
            version: "0.1.0".into(),
            provides: vec![IFACE.into()],
            host_calls: vec!["vn:test/allowed".into()],
            ..Manifest::default()
        },
        path: w.so.clone(),
        sha256: w.sha,
        deps: vec![],
        isolation: Isolation::Process,
        group: None,
    }
}

struct Host;
impl HostFunctions for Host {
    fn call(&self, _: &str, func: &str, _: &[u8]) -> Result<Vec<u8>, Status> {
        if func == "vn:test/allowed#ping" {
            Ok(vec![])
        } else {
            Err(Status::UNSUPPORTED)
        }
    }
}

fn fast_limits() -> Limits {
    Limits {
        ping_interval: Duration::from_millis(50),
        hang_after: Duration::from_millis(600),
        backoff_min: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        ..Limits::default()
    }
}

fn grants() -> Grants {
    let mut g = Grants::new();
    g.grant_all(RESOURCE, ["plugin:probe/probe"]).unwrap();
    g
}

fn host_with(spec: PluginSpec, limits: Limits) -> PluginHost {
    PluginHost::builder(schema())
        .spawner(Arc::new(CommandSpawner::new(env!(
            "CARGO_BIN_EXE_vn-plugin-worker"
        ))))
        .host_functions(Arc::new(Host))
        .limits(limits)
        .grants(grants())
        .plugin(spec)
        .build()
        .unwrap()
}

fn call(h: &PluginHost, func: &str, args: Vec<u8>) -> Result<Vec<u8>, vn_plugin_host::CallError> {
    h.call(CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        func,
        args,
    ))
    .wait_timeout(Duration::from_secs(30))
    .expect("the host resolves every call")
}

fn echo(h: &PluginHost, s: &str) -> String {
    from_bytes::<String>(&call(h, "echo", to_bytes(&s.to_string()).unwrap()).unwrap()).unwrap()
}

fn pid(h: &PluginHost) -> Option<u32> {
    h.plugins()
        .into_iter()
        .find(|p| p.id == "probe")
        .and_then(|p| p.pid)
}

fn info(h: &PluginHost) -> vn_plugin_host::PluginInfo {
    h.plugins().into_iter().find(|p| p.id == "probe").unwrap()
}

fn wait_ready(h: &PluginHost) {
    let end = Instant::now() + Duration::from_secs(20);
    while h.status("probe") != Some(PluginStatus::Ready) {
        assert!(
            Instant::now() < end,
            "plugin did not come back: {:?}",
            h.status("probe")
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ipc_round_trip_runs_the_plugin_in_a_worker_child() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    assert_eq!(h.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
    assert_eq!(echo(&h, "héllo"), "héllo");
    assert_eq!(echo(&h, ""), "");
    let i = info(&h);
    let worker = i.pid.expect("a worker child");
    assert_ne!(worker, std::process::id());
    assert!(i.label.starts_with("isolated"), "{}", i.label);
    assert_eq!(i.in_flight, 0);
    // The worker's own counter proves both calls ran there.
    assert_eq!(
        from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(),
        3
    );
    // A declared host call goes through; the status comes back to the plugin.
    let st = from_bytes::<i32>(
        &call(
            &h,
            "host-call",
            to_bytes(&"vn:test/allowed#ping".to_string()).unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(st.unwrap(), 0);
}

#[test]
fn a_malformed_plugin_response_never_reaches_the_caller() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let e = call(&h, "malformed", vec![]).unwrap_err();
    assert_eq!(e.status, Status::INVALID);
    assert!(matches!(e.failure, Failure::MalformedResult(_)), "{e:?}");
    let e = call(&h, "out-of-range", vec![]).unwrap_err();
    assert!(
        matches!(e.failure, Failure::MalformedResult(ref m) if m.contains("range")),
        "{e:?}"
    );
    assert_eq!(info(&h).malformed, 2);
    // The plugin keeps serving.
    assert_eq!(echo(&h, "still"), "still");
}

#[test]
fn invalid_arguments_are_refused_before_the_plugin_runs() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let long = to_bytes(&"x".repeat(65)).unwrap();
    let e = call(&h, "echo", long).unwrap_err();
    assert!(
        matches!(e.failure, Failure::InvalidArgs(ref m) if m.contains("max-len")),
        "{e:?}"
    );
    let e = call(&h, "echo", vec![1, 0, 0]).unwrap_err();
    assert!(matches!(e.failure, Failure::InvalidArgs(_)), "{e:?}");
    // Neither call reached the plugin.
    assert_eq!(
        from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(),
        1
    );
}

#[test]
fn a_plugin_crash_is_contained_and_the_worker_restarts() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    assert_eq!(echo(&h, "a"), "a");
    let before = pid(&h).unwrap();
    // The crashing call is retried once (at-least-once), crashes again and fails; the host survives.
    let e = call(&h, "crash", vec![]).unwrap_err();
    assert_eq!(e.failure, Failure::Crashed);
    assert_eq!(e.status, Status::UNAVAILABLE);
    wait_ready(&h);
    assert_eq!(echo(&h, "b"), "b");
    let after = pid(&h).unwrap();
    assert_ne!(before, after, "a new worker process serves after the crash");
    let i = info(&h);
    assert_eq!(i.crashes, 2);
    assert!(i.restarts >= 2);
    // A fresh process: its counter restarted.
    assert_eq!(
        from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(),
        2
    );
}

#[test]
fn a_call_without_its_grant_is_denied() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let args = to_bytes(&"x".to_string()).unwrap();
    let e = h
        .call(CallRequest::new(
            Caller::Resource("stranger".into()),
            "probe",
            IFACE,
            "echo",
            args.clone(),
        ))
        .wait();
    assert_eq!(e.unwrap_err().status, Status::DENIED);
    // A grant for one method does not cover another.
    let mut g = Grants::new();
    g.grant_all("narrow", ["plugin:probe/probe#count"]).unwrap();
    h.set_grants(g);
    let ok = h
        .call(CallRequest::new(
            Caller::Resource("narrow".into()),
            "probe",
            IFACE,
            "count",
            vec![],
        ))
        .wait();
    assert!(ok.is_ok());
    let e = h
        .call(CallRequest::new(
            Caller::Resource("narrow".into()),
            "probe",
            IFACE,
            "echo",
            args.clone(),
        ))
        .wait()
        .unwrap_err();
    assert_eq!(e.failure, Failure::Denied);
    // Framework callers reach only vn:connect/* interfaces.
    let e = h
        .call(CallRequest::new(
            Caller::Framework,
            "probe",
            IFACE,
            "echo",
            args,
        ))
        .wait()
        .unwrap_err();
    assert_eq!(e.failure, Failure::Denied);
    assert_eq!(info(&h).denied, 3);
    // The plugin's undeclared host call is refused, counted, and the plugin sees VN_E_DENIED.
    h.set_grants(grants());
    let st = call(
        &h,
        "host-call",
        to_bytes(&"vn:kv/kv#get".to_string()).unwrap(),
    )
    .unwrap();
    assert_eq!(from_bytes::<i32>(&st).unwrap(), Status::DENIED.0);
    assert_eq!(info(&h).denied, 4);
}

#[test]
fn a_hash_mismatch_is_refused_and_never_loaded() {
    let w = world();
    let mut s = spec(&w);
    s.sha256[0] ^= 0xFF;
    let h = host_with(s, fast_limits());
    let states = h.start();
    match &states[0].1 {
        PluginStatus::Refused(why) => assert!(why.contains("SHA-256 mismatch"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(pid(&h), None, "no worker was started for a refused plugin");
    let e = call(&h, "echo", to_bytes(&"x".to_string()).unwrap()).unwrap_err();
    assert!(matches!(e.failure, Failure::Refused(_)), "{e:?}");
}

#[test]
fn a_file_swapped_after_start_is_never_loaded() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let verified = h.verified_sha256("probe").unwrap();
    // Replace the listed file with other bytes (an attacker with write access after the hash was taken).
    std::fs::write(&w.so, b"\x7fELF not the plugin").unwrap();
    // Force a reload: the restarted worker gets the sealed image, not the file.
    let _ = call(&h, "crash", vec![]);
    wait_ready(&h);
    assert_eq!(echo(&h, "same bytes"), "same bytes");
    assert_eq!(h.verified_sha256("probe").unwrap(), verified);
}

#[test]
fn deadlines_and_stalled_workers_are_enforced() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let mut req = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        "hang",
        vec![],
    );
    req.deadline = Some(Duration::from_millis(200));
    let t = Instant::now();
    let e = h.call(req).wait().unwrap_err();
    assert_eq!(e.failure, Failure::Timeout);
    assert!(t.elapsed() < Duration::from_secs(5));
    // A stalled dispatcher stops the pongs: the watchdog kills and restarts the worker.
    let before = pid(&h).unwrap();
    let e = call(&h, "stall", vec![]).unwrap_err();
    assert_eq!(e.failure, Failure::Crashed);
    wait_ready(&h);
    assert_ne!(pid(&h).unwrap(), before);
    assert_eq!(echo(&h, "alive"), "alive");
}

#[test]
fn garbage_from_a_worker_kills_it_and_the_host_recovers() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let before = pid(&h).unwrap();
    let e = call(&h, "garbage", vec![]).unwrap_err();
    assert_eq!(e.failure, Failure::Crashed);
    wait_ready(&h);
    assert_ne!(pid(&h).unwrap(), before);
    assert_eq!(echo(&h, "ok"), "ok");
}

#[test]
fn a_crash_loop_faults_the_plugin_until_reset() {
    let w = world();
    let limits = Limits {
        crash_limit: 3,
        max_attempts: 1,
        ..fast_limits()
    };
    let h = host_with(spec(&w), limits);
    h.start();
    for _ in 0..3 {
        let e = call(&h, "crash", vec![]).unwrap_err();
        assert!(
            matches!(e.failure, Failure::Crashed | Failure::Unavailable),
            "{e:?}"
        );
        let end = Instant::now() + Duration::from_secs(10);
        while !matches!(
            h.status("probe"),
            Some(PluginStatus::Ready | PluginStatus::Faulted(_))
        ) {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        matches!(h.status("probe"), Some(PluginStatus::Faulted(_))),
        "{:?}",
        h.status("probe")
    );
    let e = call(&h, "echo", to_bytes(&"x".to_string()).unwrap()).unwrap_err();
    assert_eq!(e.status, Status::FAULTED);
    assert!(h.reset("probe"));
    wait_ready(&h);
    assert_eq!(echo(&h, "back"), "back");
}

#[test]
fn in_process_loading_is_an_explicit_opt_in() {
    let w = world();
    // Refused for a plugin that declares secrets (ADR-0001 §2).
    let mut s = spec(&w);
    s.isolation = Isolation::InProcess;
    s.manifest.secrets = true;
    let err = PluginHost::builder(schema())
        .plugin(s.clone())
        .build()
        .unwrap_err();
    assert_eq!(err, ConfigError::InProcessRefused("probe".into()));
    // Allowed otherwise: the same binary, called through the same table, no worker.
    s.manifest.secrets = false;
    let h = PluginHost::builder(schema())
        .grants(grants())
        .plugin(s)
        .build()
        .unwrap();
    assert_eq!(h.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
    assert_eq!(echo(&h, "inline"), "inline");
    let i = info(&h);
    assert_eq!(i.label, "full trust");
    assert_eq!(i.pid, None);
    let e = call(&h, "malformed", vec![]).unwrap_err();
    assert!(matches!(e.failure, Failure::MalformedResult(_)));
}

#[test]
fn process_plugins_need_a_spawner_and_pinned_interfaces() {
    let w = world();
    let err = PluginHost::builder(schema())
        .plugin(spec(&w))
        .build()
        .unwrap_err();
    assert_eq!(err, ConfigError::NoSpawner);
    let mut s = spec(&w);
    s.manifest.provides.push("acme:probe/other".into());
    let err = PluginHost::builder(schema())
        .spawner(Arc::new(CommandSpawner::new("/nonexistent")))
        .plugin(s)
        .build()
        .unwrap_err();
    assert!(matches!(err, ConfigError::UnknownInterface(_, _)));
}

#[test]
fn a_completion_made_by_a_failing_invoke_is_dropped() {
    // vn_plugin.h: "the host ignores every completion of a call whose invoke failed". The probe completes with a
    // valid result and then returns VN_E_INVALID_ARGUMENT from invoke; the caller must see the failure, in a worker
    // child and in-process alike.
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let e = call(&h, "complete-then-fail", vec![]).unwrap_err();
    assert_eq!((e.failure, e.status), (Failure::Plugin, Status::INVALID));
    assert_eq!(echo(&h, "after"), "after");
    let mut s = spec(&w);
    s.isolation = Isolation::InProcess;
    let inproc = PluginHost::builder(schema())
        .grants(grants())
        .plugin(s)
        .build()
        .unwrap();
    assert_eq!(
        inproc.start(),
        vec![("probe".to_string(), PluginStatus::Ready)]
    );
    let e = call(&inproc, "complete-then-fail", vec![]).unwrap_err();
    assert_eq!((e.failure, e.status), (Failure::Plugin, Status::INVALID));
    assert_eq!(echo(&inproc, "after"), "after");
}

#[test]
fn workers_outlive_the_thread_that_started_the_host() {
    // The worker's PR_SET_PDEATHSIG fires when the *thread* that spawned it exits. Starting the host from a
    // short-lived thread (a blocking-pool thread in vn-server) must not kill its workers.
    let w = world();
    let h = Arc::new(host_with(spec(&w), fast_limits()));
    let h2 = Arc::clone(&h);
    let states = std::thread::spawn(move || h2.start()).join().unwrap();
    assert_eq!(states, vec![("probe".to_string(), PluginStatus::Ready)]);
    let before = pid(&h).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(echo(&h, "still here"), "still here");
    assert_eq!(pid(&h), Some(before), "the worker was replaced");
    assert_eq!(info(&h).crashes, 0);
}

#[test]
fn a_worker_that_stops_reading_never_blocks_callers() {
    let w = world();
    let h = Arc::new(host_with(spec(&w), fast_limits()));
    h.start();
    let before = pid(&h).unwrap();
    // The plugin stops its whole process: it reads nothing and answers no pings.
    let mut freeze = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        "freeze",
        vec![],
    );
    freeze.deadline = Some(Duration::from_millis(300));
    let frozen = h.call(freeze);
    std::thread::sleep(Duration::from_millis(100));
    // 8 MiB of calls overflow the socket buffer. `call` must still return at once for every one of them (and the
    // watchdog must still run): run them on a helper thread and give up after 5 s rather than hang the suite.
    let (tx, rx) = mpsc::channel();
    let hh = Arc::clone(&h);
    std::thread::spawn(move || {
        let big = to_bytes(&vec![0u8; 1 << 20]).unwrap();
        let t = Instant::now();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                hh.call(CallRequest::new(
                    Caller::Resource(RESOURCE.into()),
                    "probe",
                    IFACE,
                    "sink",
                    big.clone(),
                ))
            })
            .collect();
        let _ = tx.send((t.elapsed(), handles));
    });
    let (took, handles) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("call() blocked on a stopped worker");
    assert!(
        took < Duration::from_secs(1),
        "call() took {took:?} against a stopped worker"
    );
    assert_eq!(
        frozen
            .wait_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap_err()
            .failure,
        Failure::Timeout
    );
    // The watchdog kills the stopped worker; the queued calls are retried on the new one (same CallId).
    for hd in handles {
        let r = hd
            .wait_timeout(Duration::from_secs(30))
            .expect("the host resolves every call");
        assert_eq!(from_bytes::<u32>(&r.unwrap()).unwrap(), 1 << 20);
    }
    wait_ready(&h);
    assert_ne!(pid(&h).unwrap(), before);
    assert_eq!(echo(&h, "thawed"), "thawed");
}

#[test]
fn a_crash_mid_call_is_retried_with_the_same_call_id() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let mut req = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        "crash-once",
        vec![],
    );
    req.ctx.call_id = "call-1".into();
    req.ctx.idem = "key-1".into();
    let r = h
        .call(req)
        .wait_timeout(Duration::from_secs(30))
        .expect("resolved");
    let v: CtxView = from_bytes(&r.unwrap()).unwrap();
    assert_eq!(
        (v.0.as_str(), v.1.as_str(), v.4),
        ("call-1", "key-1", 1),
        "{v:?}"
    );
    assert!(
        v.3 > 0 && v.3 <= 20_000,
        "deadline_ms {} is the time left",
        v.3
    );
    assert_eq!(info(&h).crashes, 1);
}

#[test]
fn the_host_fills_in_call_ids_and_refuses_forged_contexts() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    // No CallId from the caller: the host makes one, and the idempotency key defaults to it.
    let a: CtxView = from_bytes(&call(&h, "ctx-echo", vec![]).unwrap()).unwrap();
    let b: CtxView = from_bytes(&call(&h, "ctx-echo", vec![]).unwrap()).unwrap();
    assert!(a.0.starts_with("vnph-"), "{a:?}");
    assert_eq!(a.1, a.0);
    assert_ne!(a.0, b.0);
    assert_eq!(a.2, side::SIM);
    // A resource cannot claim the framework side.
    let mut req = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        "ctx-echo",
        vec![],
    );
    req.ctx.side = side::FRAMEWORK;
    assert!(matches!(
        h.call(req).wait().unwrap_err().failure,
        Failure::InvalidArgs(_)
    ));
    // Oversized context strings never reach the plugin.
    let mut req = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        IFACE,
        "ctx-echo",
        vec![],
    );
    req.ctx.idem = "k".repeat(MAX_CTX_STR + 1);
    assert!(matches!(
        h.call(req).wait().unwrap_err().failure,
        Failure::InvalidArgs(_)
    ));
    // A resource never reaches framework interfaces, even with a grant that names one.
    let mut g = grants();
    g.grant_all(RESOURCE, ["plugin:probe/hooks"]).unwrap();
    h.set_grants(g);
    let req = CallRequest::new(
        Caller::Resource(RESOURCE.into()),
        "probe",
        "vn:connect/hooks",
        "anything",
        vec![],
    );
    assert_eq!(h.call(req).wait().unwrap_err().failure, Failure::Denied);
}

/// A gatekeeper whose evidence check accepts only the receipt `b"good"`, which proves player 7 in session 70.
struct EvidenceGate;

impl vn_plugin_host::Gatekeeper for EvidenceGate {
    fn admit_fence(&self, _: &str, _: &str, _: &vn_plugin_host::CallCtxWire) -> Result<(), Status> {
        Err(Status::DENIED)
    }
    fn verify_receipt(
        &self,
        _: &str,
        _: &str,
        _: &[u8],
        _: &[vn_idl_ir::validate::Value],
        _: &vn_plugin_host::CallCtxWire,
    ) -> Result<vn_plugin_host::SpentReceipt, Status> {
        Err(Status::DENIED)
    }
    fn evidence(&self, _: &str, _: &str, receipt: &[u8], player: u64) -> Option<(u64, u64)> {
        (receipt == b"good" && player == 7).then_some((7, 70))
    }
}

/// R0-3 / W6secu-2 (contracts revision 4.4 P6 "Evidence", P8): the plugin's `ctx.player` and `ctx.session` come only
/// from a receipt the gatekeeper verified and that names the asserted player. Before the fix the host passed the
/// caller's asserted player (from a hand-built, unsigned envelope) straight to the plugin.
#[test]
fn the_acting_player_reaches_a_plugin_only_with_verified_evidence() {
    let w = world();
    let h = PluginHost::builder(schema())
        .spawner(Arc::new(CommandSpawner::new(env!(
            "CARGO_BIN_EXE_vn-plugin-worker"
        ))))
        .host_functions(Arc::new(Host))
        .gatekeeper(Arc::new(EvidenceGate))
        .limits(fast_limits())
        .grants(grants())
        .plugin(spec(&w))
        .build()
        .unwrap();
    h.start();
    let seen = |player: Option<u64>, receipt: Option<&[u8]>| -> (u32, u32) {
        let mut req = CallRequest::new(
            Caller::Resource(RESOURCE.into()),
            "probe",
            IFACE,
            "player-echo",
            vec![],
        );
        req.ctx.player = player;
        req.ctx.session = Some(99);
        req.receipt = receipt.map(<[u8]>::to_vec);
        let r = h
            .call(req)
            .wait_timeout(Duration::from_secs(30))
            .expect("resolved");
        from_bytes(&r.unwrap()).unwrap()
    };
    // An asserted player without a receipt, or with a forged one: stripped (and the asserted session too).
    assert_eq!(seen(Some(7), None), (0, 0));
    assert_eq!(seen(Some(7), Some(b"forged")), (0, 0));
    // A verified receipt of another player than the asserted one: stripped.
    assert_eq!(seen(Some(8), Some(b"good")), (0, 0));
    // Verified evidence naming the asserted player: player and session from the receipt.
    assert_eq!(seen(Some(7), Some(b"good")), (7, 70));
    // No asserted player: none.
    assert_eq!(seen(None, Some(b"good")), (0, 0));
}

/// A host whose workers run with `env` (fault injections of the seal and the fixture).
fn host_env(spec: PluginSpec, env: &[(&str, &str)]) -> PluginHost {
    let mut sp = CommandSpawner::new(env!("CARGO_BIN_EXE_vn-plugin-worker"));
    for (k, v) in env {
        sp = sp.env(*k, *v);
    }
    PluginHost::builder(schema())
        .spawner(Arc::new(sp))
        .host_functions(Arc::new(Host))
        .limits(fast_limits())
        .grants(grants())
        .plugin(spec)
        .build()
        .unwrap()
}

fn map_exec(h: &PluginHost) -> i32 {
    from_bytes::<i32>(&call(h, "map-exec", vec![]).unwrap()).unwrap()
}

/// ADR-0013 test (a): once its worker is sealed, a plugin that asks for executable memory (what a JIT or injected
/// code does) gets `EPERM`, and the worker lives on and keeps serving. Before the seal existed `mprotect` succeeded.
#[test]
fn a_sealed_worker_refuses_executable_memory_and_keeps_serving() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    assert_eq!(h.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
    let worker = pid(&h);
    assert_eq!(map_exec(&h), libc::EPERM);
    assert_eq!(echo(&h, "still here"), "still here");
    assert_eq!(pid(&h), worker, "the worker was not restarted");
    assert!(!info(&h).label.contains("exec"), "{}", info(&h).label);
}

/// ADR-0013 §D2: a worker whose seal self-test fails (here: the filter skipped by the test-only fault injection, so
/// every probe succeeds) never serves a call; its plugins are refused. Before the seal the plugin was Ready.
#[test]
fn a_failed_seal_self_test_refuses_the_workers_plugins() {
    let w = world();
    let h = host_env(spec(&w), &[("VN_PLUGIN_SEAL_FAULT", "skip-filter")]);
    let states = h.start();
    match &states[0].1 {
        PluginStatus::Refused(why) => {
            assert!(why.contains("seal failed: mmap-exec"), "{why}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let e = call(&h, "echo", to_bytes(&"x".to_string()).unwrap()).unwrap_err();
    assert!(matches!(e.failure, Failure::Refused(_)), "{e:?}");
}

/// W8secu-1 (S2-security, wave 8): an executable mapping made before the seal that could still change (here a
/// read-write-execute page the plugin maps in its `init`) fails the seal: the plugin is refused. Before the map scan
/// the seal passed and the plugin could rewrite that page for ever.
#[test]
fn an_executable_mapping_made_before_the_seal_fails_it() {
    let w = world();
    let h = host_env(spec(&w), &[("VN_PROBE_RWX_AT_INIT", "1")]);
    let states = h.start();
    match &states[0].1 {
        PluginStatus::Refused(why) => assert!(why.contains("exec-mappings"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // The same plugin without the page seals and serves.
    let ok = host_env(spec(&w), &[]);
    assert_eq!(ok.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
}

/// ADR-0013 §D3 test (c): a plugin whose approved manifest declares `exec_memory` maps executable memory after start
/// (its worker is not sealed, and `vn admin top` labels it "exec"), and an `exec_memory` plugin never shares a worker
/// with a plugin that does not declare it.
#[test]
fn an_exec_memory_plugin_runs_unsealed_in_a_worker_of_its_own() {
    let w = world();
    let mut s = spec(&w);
    s.manifest.exec_memory = true;
    let h = host_with(s.clone(), fast_limits());
    assert_eq!(h.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
    assert_eq!(
        map_exec(&h),
        0,
        "an exec_memory worker maps executable memory"
    );
    assert!(info(&h).label.contains("exec"), "{}", info(&h).label);
    let mut a = s;
    a.group = Some("shared".into());
    let mut b = spec(&w);
    b.manifest.id = "probe-two".into();
    b.group = Some("shared".into());
    let err = PluginHost::builder(schema())
        .spawner(Arc::new(CommandSpawner::new(env!(
            "CARGO_BIN_EXE_vn-plugin-worker"
        ))))
        .plugin(a)
        .plugin(b)
        .build()
        .unwrap_err();
    assert_eq!(err, ConfigError::ExecMemoryShared("shared".into()));
}
