// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end harness tests: deterministic sim runs, chaos accounting and a real loopback UDP run.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use vn_bot::fleet::FleetConfig;
use vn_bot::refserver::RefServerConfig;
use vn_bot::report::BotReport;
use vn_bot::run::{RunConfig, run_sim, run_udp, serve_echo};
use vn_bot::simnet::{LinkConditions, NetConditions};
use vn_mockworld::{MockMap, Scenario};

fn cfg(bots: usize, scenario: Scenario, secs: f64, link: LinkConditions, seed: u64) -> RunConfig {
    RunConfig {
        fleet: FleetConfig {
            bots,
            scenario,
            seed,
            map: Arc::new(MockMap::builtin().unwrap()),
        },
        duration_s: secs,
        net: NetConditions::symmetric(link),
        server: RefServerConfig::default(),
    }
}

/// Everything in a sim report except wall-clock measurements and memory.
fn deterministic_view(r: &BotReport) -> String {
    let mut v = serde_json::to_value(r).unwrap();
    let o = v.as_object_mut().unwrap();
    for k in [
        "wall_s",
        "bot_tick_us",
        "world_step_us",
        "server_tick_us",
        "memory",
    ] {
        o.remove(k);
    }
    serde_json::to_string(&v).unwrap()
}

#[test]
fn sim_runs_are_reproducible() {
    let link = LinkConditions {
        jitter_us: 30_000,
        loss: 0.02,
        duplicate: 0.01,
        reorder: 0.02,
        reorder_delay_us: 50_000,
        latency_us: 20_000,
    };
    let a = run_sim(&cfg(200, Scenario::Mixed, 10.0, link, 9)).unwrap();
    let b = run_sim(&cfg(200, Scenario::Mixed, 10.0, link, 9)).unwrap();
    let c = run_sim(&cfg(200, Scenario::Mixed, 10.0, link, 10)).unwrap();
    assert_eq!(deterministic_view(&a), deterministic_view(&b));
    assert_ne!(deterministic_view(&a), deterministic_view(&c));
}

#[test]
fn ideal_link_rtt_is_twice_the_latency_and_nothing_is_lost() {
    let r = run_sim(&cfg(
        200,
        Scenario::Walk,
        10.0,
        LinkConditions::ideal(20_000),
        1,
    ))
    .unwrap();
    assert_eq!(r.bots, 200);
    assert_eq!(r.rtt_us.min, 40_000);
    assert_eq!(r.rtt_us.max, 40_000);
    let up = r.up_loss.unwrap();
    assert_eq!(up.lost, 0);
    assert_eq!(r.down_loss.lost, 0);
    // Walkers send at 20 Hz: 200 bots × 10 s × 20.
    assert_eq!(r.up.datagrams, 200 * 10 * 20);
    assert!(r.down.bytes > 0 && r.records_rx > 0);
    assert_eq!(r.malformed_rx, 0);
    assert_eq!(r.ticks, 300);
}

#[test]
fn injected_loss_is_measured_in_both_directions() {
    // ADR-0003 §D15 S11: 2% and 5% loss with 30 ms jitter.
    for loss in [0.02, 0.05] {
        let link = LinkConditions {
            loss,
            jitter_us: 30_000,
            ..LinkConditions::ideal(20_000)
        };
        let r = run_sim(&cfg(200, Scenario::Drive, 20.0, link, 3)).unwrap();
        let up = r.up_loss.unwrap();
        let down = r.down_loss;
        for (dir, l) in [("up", up.loss_ratio), ("down", down.loss_ratio)] {
            assert!(
                (l - loss).abs() < loss * 0.2,
                "{dir}: measured {l:.4} for configured {loss}"
            );
        }
        // Upstream cannot reorder: drivers send every 33.3 ms and U[0, 30 ms] jitter never inverts two packets
        // that far apart. Downstream interleaves acks with 20 Hz snapshots (gaps of a few ms), so it does.
        assert_eq!(up.late, 0);
        assert!(down.late > 0);
        assert!(r.rtt_us.max <= 2 * (20_000 + 30_000));
        assert!(r.rtt_us.min >= 40_000);
        let net = r.net.unwrap();
        assert!(net.dropped > 0 && net.overflow == 0);
    }
}

#[test]
fn duplicates_are_detected_not_double_counted() {
    let link = LinkConditions {
        duplicate: 0.1,
        ..LinkConditions::ideal(10_000)
    };
    let r = run_sim(&cfg(50, Scenario::Walk, 10.0, link, 4)).unwrap();
    let up = r.up_loss.unwrap();
    assert!(up.duplicates > 0 && r.down_loss.duplicates > 0);
    assert_eq!(up.lost, 0);
    assert_eq!(r.down_loss.lost, 0);
}

#[test]
fn crowd_downstream_respects_the_budget() {
    let r = run_sim(&cfg(
        400,
        Scenario::CrowdGather,
        120.0,
        LinkConditions::ideal(10_000),
        5,
    ))
    .unwrap();
    // ADR-0002: downstream cap 32 KB/s per client. Acks ride on top of the snapshot budget in this model.
    let cap = 32.0 * 1024.0;
    let acks = 20.0 * 34.0; // ≤ 20 acks/s of 34 B each
    assert!(
        r.down_bytes_per_s_per_bot.max as f64 <= cap + acks,
        "{:?}",
        r.down_bytes_per_s_per_bot
    );
    assert!(
        r.server_stats.unwrap().records_capped > 0,
        "a 400-bot crowd must hit K or the budget"
    );
}

#[test]
fn bad_duration_is_an_error() {
    assert!(run_sim(&cfg(1, Scenario::Walk, 0.0, LinkConditions::ideal(0), 1)).is_err());
    assert!(
        run_sim(&cfg(
            1,
            Scenario::Walk,
            f64::NAN,
            LinkConditions::ideal(0),
            1
        ))
        .is_err()
    );
}

#[test]
fn udp_loopback_round_trip() {
    // Real sockets on 127.0.0.1 only: serve-echo in a thread, 200 bots for 2 s.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let server = std::thread::spawn(move || {
        serve_echo(
            &socket,
            RefServerConfig::default(),
            Some(Duration::from_secs(30)),
            &stop2,
        )
        .unwrap()
    });
    let r = run_udp(
        &cfg(200, Scenario::Walk, 2.0, LinkConditions::ideal(0), 6),
        addr,
        16,
    )
    .unwrap();
    stop.store(true, Ordering::Relaxed);
    let served = server.join().unwrap();
    assert_eq!(served.bots, 200);
    assert_eq!(served.stats.malformed_rx, 0);
    assert_eq!(served.stats.rejected_address, 0);
    assert!(r.rtt_us.count > 0, "no RTT samples");
    assert!(r.up.datagrams >= 200 * 20, "{} datagrams", r.up.datagrams);
    assert_eq!(r.malformed_rx, 0);
    assert_eq!(r.misrouted_rx, 0);
    // Loopback: replies arrive; allow a little loss for a loaded CI box.
    assert!(r.down_loss.loss_ratio < 0.05, "{:?}", r.down_loss);
    assert!(
        r.rtt_us.p50 < 100_000,
        "loopback p50 RTT {} µs",
        r.rtt_us.p50
    );
    assert!(r.to_text().contains("udp-probe"));
}
