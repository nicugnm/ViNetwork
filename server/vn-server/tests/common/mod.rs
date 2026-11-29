// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers: a free loopback port and a bot fleet against a running vn-server.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use vn_bot::fleet::FleetConfig;
use vn_bot::vnnet::{Target, Tokens, VnNetConfig, VnNetReport, run_vn_net};
use vn_mockworld::{MockMap, Scenario};

/// A loopback UDP port that was free a moment ago.
pub fn free_udp() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

/// Runs `bots` real clients (vn-client-core over vn-net, bot-minted loopback dev tokens) for `secs` seconds.
pub fn fleet(
    server: SocketAddr,
    key: [u8; 32],
    world: u64,
    first_session: u64,
    bots: usize,
    scenario: Scenario,
    secs: f64,
) -> VnNetReport {
    let cfg = VnNetConfig {
        fleet: FleetConfig {
            bots,
            scenario,
            seed: 7,
            map: Arc::new(MockMap::builtin().unwrap()),
        },
        duration_s: secs,
        fps: 60,
        threads: 2,
        target: Target::Udp {
            server,
            tokens: Tokens::DevKey {
                key,
                world,
                first_session,
            },
            spread_sources: false,
        },
    };
    run_vn_net(&cfg).unwrap()
}

/// Reads a hex key file.
pub fn read_key(path: &std::path::Path) -> [u8; 32] {
    vn_server::roles::parse_hex32(&std::fs::read_to_string(path).unwrap()).unwrap()
}
