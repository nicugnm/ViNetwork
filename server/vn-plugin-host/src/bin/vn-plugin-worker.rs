// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-plugin-worker`: the plugin-host worker child (ADR-0001 rev 4 §2). Started by the plugin host with its IPC
//! socket on the descriptor named by `VN_PLUGIN_WORKER_FD`; never run by hand.

fn main() {
    std::process::exit(vn_plugin_host::worker::main_from_env());
}
