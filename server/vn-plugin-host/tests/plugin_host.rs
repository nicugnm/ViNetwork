// SPDX-License-Identifier: MIT OR Apache-2.0
//! The plugin host against a real plugin (the `vn-plugin-host-fixture` cdylib) in real worker children
//! (`vn-plugin-worker`): IPC round trip, malformed responses, crashes, hangs, capability denials, hash mismatches,
//! a file swapped after start, crash loops and the in-process opt-in.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vn_plugin::wire::{from_bytes, to_bytes};
use vn_plugin_host::image::SealedImage;
use vn_plugin_host::{
    CallRequest, Caller, CommandSpawner, ConfigError, Failure, Grants, HostFunctions, Isolation, Limits, Manifest,
    PluginHost, PluginSpec, PluginStatus, Status,
};

#[path = "common/fixture.rs"]
mod fixture;
use fixture::fixture_so;

const IFACE: &str = "acme:probe/probe";
const RESOURCE: &str = "probe-user";

fn schema() -> vn_idl::ir::Api {
    let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture-plugin/wit");
    vn_idl::load_dirs(&[(wit.as_path(), "probe", false)]).unwrap().api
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
        if func == "vn:test/allowed#ping" { Ok(vec![]) } else { Err(Status::UNSUPPORTED) }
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
        .spawner(Arc::new(CommandSpawner::new(env!("CARGO_BIN_EXE_vn-plugin-worker"))))
        .host_functions(Arc::new(Host))
        .limits(limits)
        .grants(grants())
        .plugin(spec)
        .build()
        .unwrap()
}

fn call(h: &PluginHost, func: &str, args: Vec<u8>) -> Result<Vec<u8>, vn_plugin_host::CallError> {
    h.call(CallRequest::new(Caller::Resource(RESOURCE.into()), "probe", IFACE, func, args))
        .wait_timeout(Duration::from_secs(30))
        .expect("the host resolves every call")
}

fn echo(h: &PluginHost, s: &str) -> String {
    from_bytes::<String>(&call(h, "echo", to_bytes(&s.to_string()).unwrap()).unwrap()).unwrap()
}

fn pid(h: &PluginHost) -> Option<u32> {
    h.plugins().into_iter().find(|p| p.id == "probe").and_then(|p| p.pid)
}

fn info(h: &PluginHost) -> vn_plugin_host::PluginInfo {
    h.plugins().into_iter().find(|p| p.id == "probe").unwrap()
}

fn wait_ready(h: &PluginHost) {
    let end = Instant::now() + Duration::from_secs(20);
    while h.status("probe") != Some(PluginStatus::Ready) {
        assert!(Instant::now() < end, "plugin did not come back: {:?}", h.status("probe"));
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
    assert_eq!(from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(), 3);
    // A declared host call goes through; the status comes back to the plugin.
    let st = from_bytes::<i32>(&call(&h, "host-call", to_bytes(&"vn:test/allowed#ping".to_string()).unwrap()).unwrap());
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
    assert!(matches!(e.failure, Failure::MalformedResult(ref m) if m.contains("range")), "{e:?}");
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
    assert!(matches!(e.failure, Failure::InvalidArgs(ref m) if m.contains("max-len")), "{e:?}");
    let e = call(&h, "echo", vec![1, 0, 0]).unwrap_err();
    assert!(matches!(e.failure, Failure::InvalidArgs(_)), "{e:?}");
    // Neither call reached the plugin.
    assert_eq!(from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(), 1);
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
    assert_eq!(from_bytes::<u32>(&call(&h, "count", vec![]).unwrap()).unwrap(), 2);
}

#[test]
fn a_call_without_its_grant_is_denied() {
    let w = world();
    let h = host_with(spec(&w), fast_limits());
    h.start();
    let args = to_bytes(&"x".to_string()).unwrap();
    let e = h
        .call(CallRequest::new(Caller::Resource("stranger".into()), "probe", IFACE, "echo", args.clone()))
        .wait();
    assert_eq!(e.unwrap_err().status, Status::DENIED);
    // A grant for one method does not cover another.
    let mut g = Grants::new();
    g.grant_all("narrow", ["plugin:probe/probe#count"]).unwrap();
    h.set_grants(g);
    let ok = h.call(CallRequest::new(Caller::Resource("narrow".into()), "probe", IFACE, "count", vec![])).wait();
    assert!(ok.is_ok());
    let e = h
        .call(CallRequest::new(Caller::Resource("narrow".into()), "probe", IFACE, "echo", args.clone()))
        .wait()
        .unwrap_err();
    assert_eq!(e.failure, Failure::Denied);
    // Framework callers reach only vn:connect/* interfaces.
    let e = h.call(CallRequest::new(Caller::Framework, "probe", IFACE, "echo", args)).wait().unwrap_err();
    assert_eq!(e.failure, Failure::Denied);
    assert_eq!(info(&h).denied, 3);
    // The plugin's undeclared host call is refused, counted, and the plugin sees VN_E_DENIED.
    h.set_grants(grants());
    let st = call(&h, "host-call", to_bytes(&"vn:kv/kv#get".to_string()).unwrap()).unwrap();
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
    let mut req = CallRequest::new(Caller::Resource(RESOURCE.into()), "probe", IFACE, "hang", vec![]);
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
        assert!(matches!(e.failure, Failure::Crashed | Failure::Unavailable), "{e:?}");
        let end = Instant::now() + Duration::from_secs(10);
        while !matches!(h.status("probe"), Some(PluginStatus::Ready | PluginStatus::Faulted(_))) {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(matches!(h.status("probe"), Some(PluginStatus::Faulted(_))), "{:?}", h.status("probe"));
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
    let err = PluginHost::builder(schema()).plugin(s.clone()).build().unwrap_err();
    assert_eq!(err, ConfigError::InProcessRefused("probe".into()));
    // Allowed otherwise: the same binary, called through the same table, no worker.
    s.manifest.secrets = false;
    let h = PluginHost::builder(schema()).grants(grants()).plugin(s).build().unwrap();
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
    let err = PluginHost::builder(schema()).plugin(spec(&w)).build().unwrap_err();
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
