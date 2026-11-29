// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs the `vn-mock-client` binary end to end: mock adapter cdylib loaded at run time, the client core through its
//! C ABI, a loopback vn-net session (minted token, AEAD) with the dev-server double, a real-time circle scenario.

use std::path::PathBuf;
use std::process::Command;

fn mock_adapter() -> Option<PathBuf> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_vn-mock-client"));
    let dir = exe.parent()?.to_path_buf();
    let name = format!(
        "{}vn_adapter_mock{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    [dir.join(&name), dir.join("deps").join(&name)]
        .into_iter()
        .find(|p| p.exists())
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
