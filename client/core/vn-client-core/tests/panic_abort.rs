// SPDX-License-Identifier: MIT OR Apache-2.0
//! "panic = abort across FFI" (ADR-0001 rev 4 §4 "Client core", ADR-0005 §11): the design relies on two facts,
//! both tested here in a child process so the test runner survives.
//! 1. A panic that escapes an `extern "C"` function aborts the process (Rust ≥ 1.81, ADR-0001 V3) instead of
//!    unwinding into C/C++ — so even a bug that bypasses `ffi_guard` cannot corrupt a C++ host's stack.
//! 2. A panic inside a guarded export (`vn_core_debug_inject`) is contained: the process continues and the call
//!    returns `VN_E_PANIC` (covered in c_abi.rs; here we check it also does not abort a child process).
#![allow(unsafe_code)] // calling an extern "C" fn and the C ABI; every block carries a SAFETY comment.

use std::process::Command;

extern "C" fn unguarded_export_that_panics() {
    #[allow(clippy::panic)]
    {
        panic!("this panic must not unwind across extern \"C\"");
    }
}

fn run_child(test: &str, mode: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("VN_PANIC_ABORT_CHILD", mode)
        .output()
        .unwrap()
}

#[test]
fn panic_escaping_extern_c_aborts_the_process() {
    if std::env::var("VN_PANIC_ABORT_CHILD").as_deref() == Ok("escape") {
        unguarded_export_that_panics();
        // Unreachable if the guarantee holds; exit 0 would make the parent fail.
        std::process::exit(0);
    }
    let out = run_child("panic_escaping_extern_c_aborts_the_process", "escape");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "child survived an escaping panic: {stderr}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            out.status.signal(),
            Some(6),
            "expected SIGABRT; stderr: {stderr}"
        );
    }
    assert!(
        stderr.contains("panic in a function that cannot unwind"),
        "stderr: {stderr}"
    );
}

#[test]
fn guarded_panic_does_not_abort() {
    if std::env::var("VN_PANIC_ABORT_CHILD").as_deref() == Ok("guarded") {
        use vn_client_core::abi::*;
        use vn_client_core::ffi::*;
        let p: *const vn_adapter_mock::abi::vn_adapter_api = vn_adapter_mock::api();
        // SAFETY: same repr(C) mirror in both crates; static table.
        let api = unsafe { &*p.cast::<vn_adapter_api>() };
        let ci = vn_adapter_create_info::default();
        let mut inst = core::ptr::null_mut();
        // SAFETY: valid pointers.
        let status = unsafe { (api.create.unwrap())(&raw const ci, &raw mut inst) };
        assert_eq!(status, VN_OK);
        let cfg = vn_core_config {
            struct_size: core::mem::size_of::<vn_core_config>() as u32,
            flags: VN_CORE_FLAG_ALLOW_FAULT_INJECTION,
            interp_delay_ms: 0,
            owner_send_hz: 0,
            client_build: vn_str::EMPTY,
            log: None,
            log_user: core::ptr::null_mut(),
        };
        let mut c = core::ptr::null_mut();
        // SAFETY: valid pointers.
        let status = unsafe { vn_core_create(&raw const cfg, api, inst, &raw mut c) };
        assert_eq!(status, VN_OK);
        // SAFETY: live core.
        let status = unsafe { vn_core_debug_inject(c, VN_CORE_FAULT_PANIC) };
        assert_eq!(status, VN_E_PANIC);
        // SAFETY: live core, then instance.
        unsafe { vn_core_destroy(c) };
        // SAFETY: live instance.
        unsafe { (api.destroy.unwrap())(inst) };
        std::process::exit(42);
    }
    let out = run_child("guarded_panic_does_not_abort", "guarded");
    assert_eq!(
        out.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
