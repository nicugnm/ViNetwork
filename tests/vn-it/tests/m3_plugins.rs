// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native plugins through the real `vn-server` (ADR-0001 rev 4 §2 "isolated by default", contracts §3.1
//! `plugin-host`, §5.3 P6/P8; the role API of `vn-plugin-host`): the plugin-rust template (`sdk/templates/plugin-rust`,
//! the `acme-garage` example plugin) is approved in `world.toml`, loaded by the world's plugin host into a worker
//! process, and called from a Luau sim script of the fixture resource `tests/vn-it/fixtures/plug` (the template's
//! `acme-parking` resource: `park` and `take` declare `receipt=` its events and bind the plate, ADR-0006 rev 4.3).
//!
//! | Criterion | Here |
//! |---|---|
//! | a Luau script calls a native plugin; the call acts for the verified player (receipt of an attested event) | `plug park ok 00`, `plug vehicles ok` with the parked vehicle |
//! | arguments are validated against the pinned IR before the plugin runs | `plug invalid refused invalid-arguments` (plate over `max-len=8`) |
//! | a forged envelope gives a plugin no acting player and spends nothing (P6 "Evidence", `receipt=`) | the entry's receipt with its attested record changed: `vehicles` answers `no-player` (`plug forged-read ok 0104000000`), `park` is refused (`plug forged-park refused receipt-rejected`) |
//! | a crashed plugin worker is contained (no other process restarts) and restarted by the plugin host | SIGKILL of the worker; the sim, services and plugin host keep their pids; the next call is served by a new worker (its in-memory garage is empty) |
//! | child layout: the worker is a sandboxed `plugin-0` child (seccomp, Landlock, self-test) | the worker's `Ready` with no failed check |
//!
//! `#[ignore]`: needs the `vn`, `vn-server` and `vn-mock-client` binaries and the template's library
//! (`cargo build -p vn-cli -p vn-server -p vn-mock-client -p vn-adapter-mock -p acme-garage-plugin`). Linux only.
//! Run: `cargo test -p vn-it --test m3_plugins -- --ignored --nocapture --test-threads 1`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use vn_it::process::{kill9, mock_client_binary, probe, tree, vn_binary};
use vn_it::server::{Launch, World, free_udp, wait_for};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The template's cdylib next to the test binaries (`<target>/debug/libacme_garage_plugin.so`).
fn garage_library() -> PathBuf {
    if let Some(p) = std::env::var_os("VN_IT_GARAGE_PLUGIN") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().unwrap();
    // `<target>/debug/deps/m3_plugins-<hash>` (classic layout) or `<target>/debug/build/vn-it/<hash>/out/…` (cargo
    // 1.100's build-dir layout): the library is uplifted to `<target>/debug/`.
    let mut dirs: Vec<PathBuf> = std::env::var_os("CARGO_TARGET_DIR")
        .map(|t| PathBuf::from(t).join("debug"))
        .into_iter()
        .collect();
    dirs.extend(exe.ancestors().skip(1).map(Path::to_path_buf));
    for dir in dirs {
        let p = dir.join("libacme_garage_plugin.so");
        if p.is_file() {
            return p;
        }
    }
    panic!(
        "BLOCKED: libacme_garage_plugin.so not found near {} (cargo build -p acme-garage-plugin, or set VN_IT_GARAGE_PLUGIN)",
        exe.display()
    );
}

/// A world with the fixture resource and the approved `acme-garage` plugin.
fn prepare(world: &Path) {
    let vn = vn_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let o = Command::new(&vn)
        .arg("build")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/plug"))
        .arg("--out")
        .arg(world.join("resources").join("acme-parking"))
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "vn build fixtures/plug: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let plugins = world.join("plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    let lib = std::fs::read(garage_library()).unwrap();
    std::fs::write(plugins.join("libacme_garage_plugin.so"), &lib).unwrap();
    let sha: String = Sha256::digest(&lib)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // The pinned IR: the plugin's WIT with the SDK's packages (what `vn-idl ir` writes).
    let loaded = vn_idl::load_dirs(&[
        (repo().join("sdk/api").as_path(), "sdk/api", true),
        (
            repo().join("sdk/templates/plugin-rust/wit").as_path(),
            "wit",
            false,
        ),
    ])
    .unwrap();
    std::fs::write(
        plugins.join("api.json"),
        serde_json::to_vec(&loaded.api).unwrap(),
    )
    .unwrap();
    std::fs::write(
        world.join("world.toml"),
        format!(
            r#"format = 1
[world]
id = "00000000c0ffee01"
name = "plugins"
profile = "dev"
created_unix_ms = 1

[plugins]
schema = "api.json"

[[plugins.plugin]]
id = "acme-garage"
version = "0.1.0"
library = "libacme_garage_plugin.so"
sha256 = "{sha}"
provides = ["acme:garage/garage"]
"#
        ),
    )
    .unwrap();
}

/// Runs `vn-mock-client` as `session` with `commands` (`"<frame>:<command>"`) for `frames` frames.
fn client(w: &World, world: &Path, session: &str, frames: &str, commands: &[&str]) {
    let bin = mock_client_binary().unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    let dev = world.join("run/dev");
    let key = std::fs::read_to_string(dev.join("assets-manifest.pub")).unwrap();
    let key_file = dev.join("token.key");
    let ca = dev.join("assets-ca.pem");
    let world_id = w.world_id().unwrap_or(0).to_string();
    let addr = w.addr.to_string();
    let mut args: Vec<String> = [
        "--server",
        &addr,
        "--token-key-file",
        key_file.to_str().unwrap(),
        "--world-id",
        &world_id,
        "--session",
        session,
        "--manifest-key",
        key.trim(),
        "--assets-ca",
        ca.to_str().unwrap(),
        "--scenario",
        "idle",
        "--frames",
        frames,
        "--expect-scripts",
        "1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for c in commands {
        args.push("--script-command".into());
        args.push((*c).to_owned());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = probe(&bin, &refs, Duration::from_secs(150));
    eprintln!("vn-mock-client exit {:?}:\n{}", out.code, out.output);
    assert_eq!(out.code, Some(0), "vn-mock-client failed");
}

/// The `plug <case> ...` outcomes in `log`.
fn outcomes(log: &str, case: &str) -> Vec<String> {
    let needle = format!("plug {case} ");
    log.lines()
        .filter_map(|l| {
            // `<outcome> <detail>`, without the log's trailing `worker=… resource=…` fields.
            l.find(&needle).map(|i| {
                l[i + needle.len()..]
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        })
        .collect()
}

/// The vehicles answer for one vehicle `plate` (model 42, fuel 500): `result<list<vehicle>, _>` ok, one element.
fn one_vehicle(plate: &str) -> String {
    let mut b = vec![0u8];
    b.extend(1u32.to_le_bytes());
    b.extend(u32::try_from(plate.len()).unwrap().to_le_bytes());
    b.extend(plate.as_bytes());
    b.extend(42u32.to_le_bytes());
    b.extend(500u16.to_le_bytes());
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The worker process of the plugin host in the world's process tree.
fn worker_pid(w: &World, children: bool) -> Option<u32> {
    let marker = if children {
        "--kind plugin-worker"
    } else {
        "plugin-worker"
    };
    tree(w.pid)
        .into_iter()
        .find(|p| p.cmdline.contains(marker) && p.state != 'Z')
        .map(|p| p.pid)
}

fn pids_of(w: &World, kinds: &[&str]) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = tree(w.pid)
        .into_iter()
        .filter(|p| kinds.iter().any(|k| p.cmdline.contains(k)))
        .map(|p| (p.cmdline.clone(), p.pid))
        .collect();
    v.sort();
    v
}

fn run(children: bool) {
    if !cfg!(target_os = "linux") {
        panic!("BLOCKED: native plugins run on Linux only");
    }
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("w");
    prepare(&world);
    let launch = if children {
        Launch::children(240)
    } else {
        Launch::dev(240)
    };
    let mut w =
        World::start(&world, free_udp(), &launch).unwrap_or_else(|e| panic!("BLOCKED: {e}"));
    w.wait_ready(Duration::from_secs(90))
        .unwrap_or_else(|e| panic!("FAIL: {e}\n{}", w.tail(60)));
    let up = wait_for(Duration::from_secs(60), || {
        w.log().contains("plug started")
            && w.log().contains("plugins node running")
            && w.log().contains("plugin state after start")
    });
    assert!(
        up.is_some(),
        "the plugin host did not start:\n{}",
        w.tail(120)
    );
    assert!(
        w.log()
            .lines()
            .any(|l| l.contains("plugin state after start") && l.contains("Ready")),
        "the plugin is not ready after start:\n{}",
        w.tail(120)
    );
    if children {
        // The worker is the sandboxed `plugin-0` child; its self-test passed.
        let ok = wait_for(Duration::from_secs(10), || {
            w.log().lines().any(|l| {
                l.contains("plugin-0")
                    && l.contains("child ready")
                    && l.contains("selftest_failed=[]")
            })
        });
        assert!(
            ok.is_some(),
            "plugin-0 did not report ready with a passing self-test:\n{}",
            w.tail(120)
        );
    }
    let first = worker_pid(&w, children).expect("a plugin worker process");

    // A Luau script calls the plugin for the verified player; bad arguments never reach the plugin. Each read and
    // each refusal is asked for twice: in the child layout a sim child's script log line is occasionally missing from
    // the relayed log (reported in the wave-5 I2 report), and outcomes are read from the log.
    client(
        &w,
        &world,
        "11",
        "1400",
        // After the join-time burst of Cell placements: the supervisor relays at most 200 lines/s per child.
        &[
            "420:g 0 VN1",
            "540:g 1",
            "660:g 3 TOOLONGPLATE",
            "780:g 1",
            "900:g 3 TOOLONGPLATE",
            "1020:g 4",
            "1140:g 4",
        ],
    );
    let complete = wait_for(Duration::from_secs(20), || {
        let l = w.log();
        outcomes(&l, "invalid").len() == 2
            && outcomes(&l, "vehicles").len() == 2
            && outcomes(&l, "forged-park").len() == 2
    });
    let log = w.log();
    let (vehicles, invalid) = (outcomes(&log, "vehicles"), outcomes(&log, "invalid"));
    let (forged_read, forged_park) = (outcomes(&log, "forged-read"), outcomes(&log, "forged-park"));
    eprintln!(
        "session 1: park {:?} vehicles {vehicles:?} invalid {invalid:?} forged-read {forged_read:?} forged-park \
         {forged_park:?} (all lines: {})",
        outcomes(&log, "park"),
        complete.is_some()
    );
    assert!(
        !vehicles.is_empty() && !invalid.is_empty(),
        "no plugin outcomes:\n{}",
        w.tail(120)
    );
    assert!(
        vehicles
            .iter()
            .all(|v| *v == format!("ok {}", one_vehicle("VN1"))),
        "the parked vehicle is listed for the same (receipt-verified) player: {vehicles:?}"
    );
    assert!(
        invalid.iter().all(|v| v == "refused invalid-arguments"),
        "{invalid:?}"
    );
    // `park` spends the receipt of the player's park-request and binds its plate (the vehicles list above proves it
    // ran for that player even when its one log line is lost in the child layout's relay).
    let park = outcomes(&log, "park");
    assert!(
        park.iter().all(|p| p == "ok 00"),
        "{park:?}\n{}",
        w.tail(80)
    );
    // G4 follow-up (wave 7) negative cases: a forged envelope (the attested record changed after signing) proves no
    // player: the read is answered `no-player` (the host stripped `ctx.player`), the spend is refused.
    assert!(
        !forged_read.is_empty() && forged_read.iter().all(|v| v == "ok 0104000000"),
        "a forged envelope must give the plugin no acting player: {forged_read:?}\n{}",
        w.tail(80)
    );
    assert!(
        !forged_park.is_empty() && forged_park.iter().all(|v| v == "refused receipt-rejected"),
        "a forged envelope must not be spent: {forged_park:?}\n{}",
        w.tail(80)
    );
    assert!(
        !log.contains("plug forged-read refused no-receipt"),
        "the list-request carried no receipt"
    );

    // Crash containment: kill the worker; nothing else restarts; the plugin host starts a new worker.
    let others = [
        "--kind sim",
        "--kind services",
        "--kind plugins ",
        "--kind edge",
    ];
    let before = if children {
        pids_of(&w, &others)
    } else {
        Vec::new()
    };
    let mark = w.log().len();
    assert!(kill9(first), "SIGKILL of the plugin worker {first}");
    let restarted = wait_for(Duration::from_secs(30), || {
        worker_pid(&w, children).is_some_and(|p| p != first)
    });
    assert!(
        restarted.is_some(),
        "the plugin host did not restart its worker:\n{}",
        w.tail(120)
    );
    client(
        &w,
        &world,
        "12",
        "1100",
        &["420:g 1", "540:g 1", "660:g 0 VN2", "780:g 1", "900:g 1"],
    );
    let _ = wait_for(Duration::from_secs(20), || {
        outcomes(&w.log_since(mark), "vehicles").len() == 4
    });
    let after_log = w.log_since(mark);
    let v = outcomes(&after_log, "vehicles");
    eprintln!("session 2: vehicles {v:?}");
    let (empty, vn2) = (
        "ok 0000000000".to_owned(),
        format!("ok {}", one_vehicle("VN2")),
    );
    assert!(
        v.contains(&empty) && v.contains(&vn2),
        "a new worker answers (its in-memory garage started empty), then lists the new vehicle: {v:?}\n{}",
        w.tail(80)
    );
    assert!(
        v.iter().all(|x| *x == empty || *x == vn2),
        "nothing of the killed worker survives: {v:?}"
    );
    if children {
        assert_eq!(
            pids_of(&w, &others),
            before,
            "the worker's crash restarted no other process"
        );
        assert!(
            !after_log.contains("recovered"),
            "the supervisor restarted a child for a plugin worker crash:\n{after_log}"
        );
    }
    let _ = w.stop();
}

#[test]
#[ignore = "needs the vn, vn-server, vn-mock-client binaries and the acme-garage-plugin library (Linux)"]
fn a_luau_script_calls_the_template_plugin_and_a_crashed_worker_is_restarted_in_the_child_layout() {
    run(true);
}

#[test]
#[ignore = "needs the vn, vn-server, vn-mock-client binaries and the acme-garage-plugin library (Linux)"]
fn a_luau_script_calls_the_template_plugin_and_a_crashed_worker_is_restarted_in_one_process() {
    run(false);
}
