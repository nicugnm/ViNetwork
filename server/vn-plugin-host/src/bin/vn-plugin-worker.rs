// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-plugin-worker`: the plugin-host worker child (ADR-0001 rev 4 §2). Started by the plugin host with its IPC
//! socket on the descriptor named by `VN_PLUGIN_WORKER_FD`; never run by hand. Linux only (see the crate docs).

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(vn_plugin_host::worker::main_from_env());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vn-plugin-worker: the plugin host is implemented for Linux only (ADR-0001 §2)");
    std::process::exit(2);
}
