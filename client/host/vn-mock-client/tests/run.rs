// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs the `vn-mock-client` binary end to end: mock adapter cdylib loaded at run time, the client core through its
//! C ABI, a loopback vn-net session (minted token, AEAD) with the dev-server double, a real-time circle scenario.

use std::path::PathBuf;
use std::process::Command;

/// The mock adapter cdylib cargo built for this test (a dev-dependency): next to the binary, in `deps/`, or, with
/// cargo's build-dir layout (cargo >= 1.9x), in `build/vn-adapter-mock/<hash>/out/` (the newest one).
fn mock_adapter() -> Option<PathBuf> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_vn-mock-client"));
    let dir = exe.parent()?.to_path_buf();
    let name = format!(
        "{}vn_adapter_mock{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    if let Some(p) = [dir.join(&name), dir.join("deps").join(&name)]
        .into_iter()
        .find(|p| p.exists())
    {
        return Some(p);
    }
    std::fs::read_dir(dir.join("build").join("vn-adapter-mock"))
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path().join("out").join(&name))
        .filter_map(|p| Some((std::fs::metadata(&p).and_then(|m| m.modified()).ok()?, p)))
        .max()
        .map(|(_, p)| p)
}

#[test]
fn headless_session_against_the_dev_server() {
    let Some(adapter) = mock_adapter() else {
        // The cdylib is a dev-dependency artefact; report loudly instead of passing silently.
        panic!(
            "libvn_adapter_mock not built next to vn-mock-client; run `cargo build -p vn-adapter-mock` first"
        );
    };
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .args([
            "--dev-server",
            "--frames",
            "150",
            "--scenario",
            "circle",
            "--expect-remote",
            "4",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("state=2"), "ended IN_SESSION: {stdout}");
    assert!(stdout.contains("pump_errors=0"), "{stdout}");
    assert!(stdout.contains("decode_errors=0"), "{stdout}");
    assert!(stdout.contains("sessions_opened=1"), "{stdout}");
}

#[test]
fn refuses_a_malformed_token_file() {
    let Some(adapter) = mock_adapter() else {
        panic!(
            "libvn_adapter_mock not built next to vn-mock-client; run `cargo build -p vn-adapter-mock` first"
        );
    };
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("vn-mock-client-bad.token");
    std::fs::write(&path, b"not a token").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .arg("--token-file")
        .arg(&path)
        .args(["--frames", "2"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hex digits"), "{stderr}");
    // Right size, wrong content: refused before any packet is sent.
    std::fs::write(&path, [0xA5u8; 2048]).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .arg("--token-file")
        .arg(&path)
        .args(["--frames", "2"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not a connect token"), "{stderr}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn mockworld_walk_scenario_against_the_dev_server() {
    let Some(adapter) = mock_adapter() else {
        panic!(
            "libvn_adapter_mock not built next to vn-mock-client; run `cargo build -p vn-adapter-mock` first"
        );
    };
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .args([
            "--dev-server",
            "--world",
            "walk",
            "--frames",
            "120",
            "--expect-remote",
            "4",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("scenario world=walk"), "{stderr}");
    assert!(
        stdout.contains("state=2") && stdout.contains("owner_rejected=0"),
        "{stdout}"
    );
}

#[test]
fn a_client_resource_runs_in_the_mock_client_and_receives_the_server_event() {
    let Some(adapter) = mock_adapter() else {
        panic!("libvn_adapter_mock not built next to vn-mock-client");
    };
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello-client");
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .args(["--dev-server", "--scenario", "idle", "--frames", "240"])
        .arg("--script-dir")
        .arg(&dir)
        .args(["--expect-scripts", "1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    // The dev-server double listed the resource; the client fetched it over HTTPS, verified the signed manifest
    // and ran it in its Luau VM, where it called the mock adapter's natives at the safe point.
    assert!(
        stderr.contains("serving resource hello-client (2 files)"),
        "{stderr}"
    );
    // The double's assets origin is on loopback: the dev-server mode sets the host's dev flag (W3secu-2).
    assert!(
        stderr.contains("private assets origins of dev worlds: allowed (dev/loopback mode)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("script hello-client: hello from vn-mock-client echo=42 entities>=true"),
        "{stderr}"
    );
    assert!(
        stdout.contains("scripts: resources_running=1 resources_failed=0 integrity_failures=0"),
        "{stdout}"
    );
    assert!(
        stdout.contains("native_calls=2 native_refused=0"),
        "{stdout}"
    );
    // The dev-server double's greeting reached the resource's `net.on` handler in the client VM, which answered
    // with a `net.emit` the double received.
    assert!(
        stderr.contains("script hello-client: greeting: hello from the dev server"),
        "{stderr}"
    );
    assert!(
        stdout.contains(
            "events_in=1 events_routed=1 events_delivered=1 events_undeliverable=0 events_dropped=0"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("events_out=1"), "{stdout}");
    assert!(
        stdout.contains("resource_lists=1 script_events_out=1 script_events_in=1"),
        "{stdout}"
    );
    assert!(
        stdout.contains("state=2") && stdout.contains("pump_errors=0"),
        "{stdout}"
    );
}

#[test]
fn a_bad_manifest_key_is_refused_before_connecting() {
    let Some(adapter) = mock_adapter() else {
        panic!("libvn_adapter_mock not built next to vn-mock-client");
    };
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .args(["--dev-server", "--frames", "2", "--manifest-key", "abcd"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("64 hex digits"), "{stderr}");
    // A well-formed string that is not an Ed25519 point: the core refuses the scripting config.
    let out = Command::new(env!("CARGO_BIN_EXE_vn-mock-client"))
        .arg("--adapter")
        .arg(&adapter)
        .args(["--dev-server", "--frames", "2", "--manifest-key"])
        .arg("02".repeat(32))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("vn_core_scripts_enable: VN_E_INVALID_ARGUMENT"),
        "{stderr}"
    );
}
