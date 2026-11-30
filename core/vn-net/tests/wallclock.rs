// SPDX-License-Identifier: MIT OR Apache-2.0
//! W3code-2: connect-token times are checked against the gateway's **current** wall clock with an explicit skew
//! tolerance, not against a reading taken at start and advanced by the monotonic clock. On the WSL2 build host the
//! wall clock steps about +1.8 s every ~31 s against `CLOCK_MONOTONIC`; once the steps add up to more than the skew
//! tolerance, an anchored clock refuses every fresh full-lifetime token (`dropped_token_time`) until the gateway
//! restarts. Also: a backward wall step never revives a consumed token whose history entry was purged.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use vn_net::sim::LinkConfig;
use vn_net::wallclock::system_unix_secs;
use vn_net::{ClientState, Server, WallClock, WallSource};
use vn_proto::PROTOCOL_ID;
use vn_proto::netcode::{self, PacketType, Receiver};

const MS: Duration = Duration::from_millis(10);

fn lan() -> LinkConfig {
    LinkConfig::ideal(Duration::from_millis(5))
}

/// A host wall clock in simulated time: `START_UNIX` + elapsed since `t0` + a step offset the test controls
/// (the same clock auth mints with: both run on one host here).
#[derive(Clone)]
struct SteppedWall {
    t0: Instant,
    offset: Arc<AtomicI64>,
}

impl SteppedWall {
    fn new(t0: Instant) -> Self {
        Self {
            t0,
            offset: Arc::new(AtomicI64::new(0)),
        }
    }
    fn at(&self, now: Instant) -> u64 {
        let base = START_UNIX + now.saturating_duration_since(self.t0).as_secs();
        base.saturating_add_signed(self.offset.load(Ordering::Relaxed))
    }
    fn step(&self, secs: i64) {
        self.offset.fetch_add(secs, Ordering::Relaxed);
    }
    fn clock(&self) -> WallClock {
        let me = self.clone();
        WallClock::custom(move |now| me.at(now))
    }
}

/// A world whose gateway reads `wall`, and the clock the test steps.
fn world(seed: u64, clock: impl FnOnce(&SteppedWall) -> WallClock) -> (World, SteppedWall) {
    let mut w = World::new(lan(), seed);
    let wall = SteppedWall::new(w.t0);
    let mut cfg = server_config();
    cfg.wall_clock = clock(&wall);
    w.server = Server::new(cfg, w.t0, START_UNIX).unwrap();
    (w, wall)
}

/// Runs 95 s of world time with the host's pattern, rounded up to whole seconds: a +3 s wall step every 31 s
/// (three steps, +9 s in all), then mints a full-lifetime token with the stepped clock (as auth would) and
/// connects a client with it.
fn join_after_steps(w: &mut World, wall: &SteppedWall, seed: u8) -> bool {
    for _ in 0..3 {
        w.run(Duration::from_secs(31), Duration::from_millis(100));
        wall.step(3);
    }
    w.run(Duration::from_secs(2), Duration::from_millis(100));
    let create = wall.at(w.now);
    let tok = token_at(
        &token_key(),
        77,
        vec![server_addr()],
        u64::from(seed),
        create,
        30,
    );
    let idx = w.add_client(seed, tok);
    w.run_until(Duration::from_secs(3), MS, |w| {
        w.clients[idx].client.state() == ClientState::Connected
    })
}

#[test]
fn fresh_tokens_are_admitted_after_forward_wall_steps() {
    let (mut w, wall) = world(61, SteppedWall::clock);
    assert!(
        join_after_steps(&mut w, &wall, 61),
        "a fresh token minted after +9 s of wall steps connects: stats {:?}",
        w.server.stats()
    );
    assert_eq!(w.server.stats().dropped_token_time, 0);
    assert!(
        w.server.stats().wall_clock_steps >= 3,
        "each +3 s step is seen"
    );
}

#[test]
fn an_anchored_clock_refuses_the_same_token_this_is_the_w3code_2_failure() {
    // The pre-fix behaviour, kept as `WallClock::Simulated` for deterministic simulations: the start reading plus
    // monotonic time never sees the steps, so after +9 s the token's expiry is beyond `now + 30 + 2`.
    let (mut w, wall) = world(62, |_| WallClock::Simulated);
    assert!(!join_after_steps(&mut w, &wall, 62));
    assert!(w.server.stats().dropped_token_time > 0);
    assert_eq!(w.server.connected_clients(), 0);
}

/// The connection request bytes of `tok` with `salt`.
fn request(tok: &netcode::ConnectToken, salt: [u8; 8]) -> Vec<u8> {
    netcode::write_connection_request(
        PROTOCOL_ID,
        tok.expire_timestamp,
        &tok.nonce,
        &tok.encrypted_private,
        &salt,
    )
    .to_vec()
}

/// Presents `tok` from `from` at `now`; true if the server answered with a challenge.
fn challenged(
    server: &mut Server,
    now: Instant,
    from: SocketAddr,
    tok: &netcode::ConnectToken,
    salt: [u8; 8],
) -> bool {
    server.handle_datagram(now, from, &request(tok, salt));
    let (tx, _) = drain_server(server);
    tx.iter().any(|t| {
        t.to == from
            && netcode::parse_encrypted(&t.data, Receiver::Client)
                .is_ok_and(|p| p.packet_type == PacketType::ConnectionChallenge)
    })
}

#[test]
fn skew_tolerance_is_explicit_in_both_directions() {
    let (mut w, wall) = world(63, SteppedWall::clock);
    w.run(Duration::from_secs(5), Duration::from_millis(100));
    let now = w.now;
    let wall_now = wall.at(now);
    // auth up to 2 s ahead: admitted; 3 s ahead: beyond the ceiling.
    for (i, (ahead, ok)) in [(0u64, true), (2, true), (3, false)]
        .into_iter()
        .enumerate()
    {
        let tok = token_at(
            &token_key(),
            90 + i as u64,
            vec![server_addr()],
            63,
            wall_now + ahead,
            30,
        );
        let from = SocketAddr::from(([10, 3, 0, i as u8 + 1], 6000));
        assert_eq!(
            challenged(&mut w.server, now, from, &tok, [i as u8; 8]),
            ok,
            "auth {ahead} s ahead"
        );
    }
    assert_eq!(w.server.stats().dropped_token_time, 1);
    // The restart rule gets no skew allowance (replay safety across a restart, crate::wallclock): right after the
    // gateway started, a token created after its start second is admitted, one created at or before it never is,
    // even though an auth running 1 or 2 s behind would mint exactly those.
    let (mut w, _wall) = world(64, SteppedWall::clock);
    let now = w.now;
    for (i, (create, ok)) in [
        (START_UNIX + 1, true),
        (START_UNIX, false),
        (START_UNIX - 1, false),
        (START_UNIX - 2, false),
    ]
    .into_iter()
    .enumerate()
    {
        let tok = token_at(
            &token_key(),
            95 + i as u64,
            vec![server_addr()],
            64,
            create,
            30,
        );
        let from = SocketAddr::from(([10, 3, 1, i as u8 + 1], 6000));
        assert_eq!(
            challenged(&mut w.server, now, from, &tok, [i as u8; 8]),
            ok,
            "created at {create}, the gateway started at {START_UNIX}"
        );
    }
}

#[test]
fn a_backward_wall_step_never_revives_a_purged_token() {
    let (mut w, wall) = world(65, SteppedWall::clock);
    let tok = token_for(&token_key(), 80, vec![server_addr()], 65);
    let a: SocketAddr = "10.2.0.1:5000".parse().unwrap();
    let now = w.now;
    raw_handshake(&mut w.server, now, a, &tok, [1; 8]);
    // The session times out (10 s); the history purges the consumed entry once the token expired (31 s).
    for _ in 0..40 {
        w.now += Duration::from_secs(1);
        let now = w.now;
        w.server.update(now);
        let _ = drain_server(&mut w.server);
    }
    assert_eq!(w.server.connected_clients(), 0);
    assert!(wall.at(w.now) > tok.expire_timestamp);
    // The wall clock steps back 25 s: the token's expiry is in the "future" again.
    wall.step(-25);
    assert!(wall.at(w.now) < tok.expire_timestamp);
    // The token is presented again from another address with a fresh salt: nothing may answer it.
    let b: SocketAddr = "10.2.0.2:5001".parse().unwrap();
    let before = w.server.stats().dropped_expired;
    let now = w.now;
    assert!(
        !challenged(&mut w.server, now, b, &tok, [2; 8]),
        "no challenge for a consumed token after a backward step"
    );
    assert_eq!(w.server.stats().dropped_expired, before + 1);
    // A token minted now (by the stepped-back clock) still connects: the step is shorter than a lifetime.
    let fresh = token_at(
        &token_key(),
        81,
        vec![server_addr()],
        66,
        wall.at(w.now),
        30,
    );
    let c: SocketAddr = "10.2.0.3:5002".parse().unwrap();
    let now = w.now;
    raw_handshake(&mut w.server, now, c, &fresh, [3; 8]);
}

#[test]
fn detect_uses_the_system_clock_for_a_real_start_and_simulation_for_an_anchor() {
    let t0 = Instant::now();
    let real = Server::new(server_config(), t0, system_unix_secs().saturating_sub(1)).unwrap();
    assert_eq!(real.wall_source(), WallSource::System);
    let sim = Server::new(server_config(), t0, START_UNIX).unwrap();
    assert_eq!(sim.wall_source(), WallSource::Simulated);
    // A real-time gateway admits a token minted with the real clock long after its own start reading: the start
    // reading only anchors the restart rule.
    let mut cfg_sys = server_config();
    cfg_sys.wall_clock = WallClock::System;
    let unix = system_unix_secs();
    let mut s = Server::new(cfg_sys, t0, unix.saturating_sub(1)).unwrap();
    let tok = token_at(&token_key(), 82, vec![server_addr()], 67, unix, 30);
    let a: SocketAddr = "10.2.0.4:5003".parse().unwrap();
    // Two hours of monotonic time later (an anchored clock would now read unix + 7,200 and call it expired).
    let later = t0 + Duration::from_secs(7_200);
    let tok2 = token_at(&token_key(), 83, vec![server_addr()], 68, unix, 30);
    raw_handshake(&mut s, t0, a, &tok, [4; 8]);
    let b: SocketAddr = "10.2.0.5:5004".parse().unwrap();
    raw_handshake(&mut s, later, b, &tok2, [5; 8]);
}
