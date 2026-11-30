// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-server self-test` end to end: the real binary starts the production child layout with the real I5 sandbox
//! (Landlock, the seccomp guard and the default-deny allow-lists) and every child must become ready with a passing
//! self-test. The unit tests in `src/sandbox/tests.rs` check the compiled filters call by call against a traced
//! list; this test catches a call the list missed: on 2026-11-30 the edge allow-list refused `fchmod(fd, 0600)`
//! from the dev-key writer and the edge died with EPERM before it was ready, while every unit test passed
//! (ADR-0001 rev 4 §4 I5; contracts TD4; T4code-7, T4code-20, T4secu-5, T4secu-7).
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Stdio};

/// The running kernel's Landlock ABI (0 = none), asked independently of what the children report.
#[allow(unsafe_code)]
fn landlock_abi() -> u32 {
    // SAFETY: landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) reads no memory and creates
    // nothing; it returns the ABI version or -1.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    u32::try_from(r).unwrap_or(0)
}

#[test]
fn every_child_of_the_real_layout_becomes_ready_and_passes_its_self_test() {
    let out = Command::new(env!("CARGO_BIN_EXE_vn-server"))
        .args(["self-test", "--json"])
        .env("VN_LOG", "warn")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("self-test could not run"),
        "the child layout did not start under the sandbox:\n{stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("self-test --json output ({e}):\n{stdout}\n{stderr}"));
    let children = v["children"].as_array().expect("children");
    let names: Vec<&str> = children.iter().filter_map(|c| c[0].as_str()).collect();
    for want in ["ca", "cm", "store", "auth", "mgmt", "edge", "sim-0"] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    let abi = landlock_abi();
    for c in children {
        let name = c[0].as_str().unwrap_or("?");
        let barriers: Vec<&str> = c[3]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b.as_str())
            .collect();
        let failed: Vec<&str> = c[4]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b.as_str())
            .collect();
        // Every child has the guard in front of its program, wherever it runs.
        for b in [
            "seccomp",
            "seccomp-arch-guard",
            "no-new-privs",
            "non-dumpable",
        ] {
            assert!(barriers.contains(&b), "{name}: {b} missing in {barriers:?}");
        }
        let confined = name == "edge" || name.starts_with("sim-");
        if confined {
            assert!(
                barriers.contains(&"seccomp-default-deny"),
                "{name}: {barriers:?}"
            );
            // With ABI >= 3 every probe (write, truncate, chmod, rename, connect, x32, siblings, prctl, …) must be
            // refused. Without Landlock the canaries are readable and the self-test must fail closed. ABI 1 and 2
            // may pass the probes (seccomp refuses truncate(2)); public_allowed refuses them below.
            if abi >= 3 {
                assert!(failed.is_empty(), "{name}: failed checks {failed:?}");
            } else if abi == 0 {
                assert!(!failed.is_empty(), "{name}: passed without Landlock");
            }
        }
    }
    if abi >= 3 {
        assert!(
            v["public_refused"].is_null(),
            "public refused on Landlock ABI {abi}: {}",
            v["public_refused"]
        );
        assert!(out.status.success(), "{:?}", out.status);
    } else {
        eprintln!("kernel Landlock ABI {abi} < 3: public exposure must be refused");
        assert!(!v["public_refused"].is_null());
        assert!(!out.status.success());
    }
}
