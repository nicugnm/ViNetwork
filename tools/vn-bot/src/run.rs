// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runners: the deterministic in-process simulation, the real-time UDP probe client and the UDP reference
//! server (`vn-bot serve-echo`).

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use vn_mockworld::ScenarioError;
use vn_types::TICK_HZ;

use crate::fleet::{Fleet, FleetConfig, Outgoing, tick_time_us};
use crate::metrics::Histogram;
use crate::proto::{self, MAX_DATAGRAM};
use crate::refserver::{RefServer, RefServerConfig, ServerStats, UpstreamTotals};
use crate::report::{BotReport, ReportInputs, ServerView};
use crate::simnet::{Endpoint, NetConditions, SimNet};

/// Longest run accepted (s): 24 h [INVENTED]; soaks beyond that should restart the tool.
pub const MAX_DURATION_S: f64 = 86_400.0;

/// What to run.
#[derive(Debug, Clone)]
pub struct RunConfig {
    /// The fleet.
    pub fleet: FleetConfig,
    /// Simulated (sim) or wall-clock (udp) duration.
    pub duration_s: f64,
    /// Network impairments (sim only).
    pub net: NetConditions,
    /// Reference-server model (sim, and `serve-echo`).
    pub server: RefServerConfig,
}

/// Runner errors.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The scenario could not be built.
    #[error(transparent)]
    Scenario(#[from] ScenarioError),
    /// A socket operation failed.
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    /// Bad parameters.
    #[error("{0}")]
    Config(String),
}

/// Resident set size of this process in KiB (Linux `/proc/self/status`; `None` elsewhere or on error).
#[must_use]
pub fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// RSS samples over a run, for memory-growth soaks.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct MemorySamples {
    /// RSS before the first tick (KiB).
    pub start_kib: Option<u64>,
    /// RSS after the last tick (KiB).
    pub end_kib: Option<u64>,
    /// Largest sample (KiB).
    pub max_kib: Option<u64>,
    /// Samples taken (every 30 simulated seconds plus start and end).
    pub samples: u32,
    /// Every sample in order (KiB); bounded by the 24 h run limit to ≤ 2,882 entries.
    pub series_kib: Vec<u64>,
}

impl MemorySamples {
    /// RSS growth from the second sample (after warm-up) to the last, in KiB; `None` with fewer than 3 samples.
    #[must_use]
    pub fn growth_after_warmup_kib(&self) -> Option<i128> {
        if self.series_kib.len() < 3 {
            return None;
        }
        let warm = *self.series_kib.get(1)?;
        let last = *self.series_kib.last()?;
        Some(i128::from(last) - i128::from(warm))
    }
}

impl MemorySamples {
    fn sample(&mut self) {
        let Some(v) = rss_kib() else {
            return;
        };
        if self.start_kib.is_none() {
            self.start_kib = Some(v);
        }
        self.end_kib = Some(v);
        self.max_kib = Some(self.max_kib.map_or(v, |m| m.max(v)));
        self.samples = self.samples.saturating_add(1);
        self.series_kib.push(v);
    }
}

/// Ticks between RSS samples (30 s).
const RSS_EVERY_TICKS: u64 = 30 * TICK_HZ as u64;

fn us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn ticks_for(duration_s: f64) -> Result<u64, RunError> {
    if !(duration_s.is_finite() && duration_s > 0.0 && duration_s <= MAX_DURATION_S) {
        return Err(RunError::Config(format!(
            "duration must be in (0, {MAX_DURATION_S}] s, got {duration_s}"
        )));
    }
    Ok((duration_s * f64::from(TICK_HZ)).ceil() as u64)
}

/// Runs the fleet against the reference server over the deterministic network emulator, in virtual time (as
/// fast as the CPU allows). Everything except the wall-clock histograms is a pure function of the config.
pub fn run_sim(cfg: &RunConfig) -> Result<BotReport, RunError> {
    let ticks = ticks_for(cfg.duration_s)?;
    let mut fleet = Fleet::new(&cfg.fleet)?;
    let mut server: RefServer<Endpoint> = RefServer::new(cfg.server.clone());
    let mut net = SimNet::new(cfg.net, cfg.fleet.seed);
    let snap_period = 1_000_000 / u64::from(cfg.server.snapshot_hz.max(1));
    let mut next_snap = 0u64;
    let mut bot_tick = Histogram::default();
    let mut out = Vec::new();
    let mut srv_out = Vec::new();
    let mut mem = MemorySamples::default();
    mem.sample();
    let wall = Instant::now();
    for tick in 0..ticks {
        if tick > 0 && tick % RSS_EVERY_TICKS == 0 {
            mem.sample();
        }
        let (t0, t1) = (tick_time_us(tick), tick_time_us(tick.saturating_add(1)));
        let started = Instant::now();
        out.clear();
        fleet.step(t0, &mut out);
        for o in out.drain(..) {
            net.send(o.at_us, Endpoint::Bot(o.bot), Endpoint::Server, o.data);
        }
        let mut bot_cpu = started.elapsed();
        loop {
            let next_pkt = net.next_due().unwrap_or(u64::MAX);
            let next = next_pkt.min(next_snap);
            if next >= t1 {
                break;
            }
            if next_snap <= next_pkt {
                srv_out.clear();
                server.snapshot_tick(next_snap, &mut srv_out);
                for (to, data) in srv_out.drain(..) {
                    net.send(next_snap, Endpoint::Server, to, data);
                }
                next_snap = next_snap.saturating_add(snap_period);
            } else if let Some(d) = net.pop_due(next_pkt) {
                match d.to {
                    Endpoint::Server => {
                        srv_out.clear();
                        server.on_datagram(d.at_us, d.from, &d.data, &mut srv_out);
                        for (to, data) in srv_out.drain(..) {
                            net.send(d.at_us, Endpoint::Server, to, data);
                        }
                    }
                    Endpoint::Bot(_) => {
                        let s = Instant::now();
                        fleet.on_datagram(d.at_us, None, &d.data);
                        bot_cpu += s.elapsed();
                    }
                }
            }
        }
        bot_tick.record(us(bot_cpu));
    }
    mem.sample();
    Ok(BotReport::build(ReportInputs {
        transport: "sim".to_owned(),
        server_label: "in-process reference server (test double)".to_owned(),
        fleet: &fleet,
        simulated_s: tick_time_us(ticks) as f64 / 1e6,
        wall_s: wall.elapsed().as_secs_f64(),
        late_ticks: 0,
        bot_tick: &bot_tick,
        server: Some(ServerView {
            stats: server.stats(),
            tick_us: server.tick_histogram(),
            upstream: server.upstream_totals(),
        }),
        net: Some((net.stats(), cfg.net)),
        send_errors: 0,
        memory: &mem,
    }))
}

/// Runs the fleet in real time against a UDP probe server (`vn-bot serve-echo`) at `addr`, with `sockets` UDP
/// sockets shared round-robin by the bots (bot *i* uses socket *i* mod `sockets`).
pub fn run_udp(cfg: &RunConfig, addr: SocketAddr, sockets: usize) -> Result<BotReport, RunError> {
    let ticks = ticks_for(cfg.duration_s)?;
    let mut fleet = Fleet::new(&cfg.fleet)?;
    let pool = sockets.clamp(1, cfg.fleet.bots.max(1));
    let bind: SocketAddr = match (addr.is_ipv4(), addr.ip().is_loopback()) {
        (true, true) => "127.0.0.1:0",
        (true, false) => "0.0.0.0:0",
        (false, true) => "[::1]:0",
        (false, false) => "[::]:0",
    }
    .parse()
    .map_err(|e| RunError::Config(format!("bind address: {e}")))?;
    let mut socks = Vec::with_capacity(pool);
    for _ in 0..pool {
        let s = UdpSocket::bind(bind)?;
        s.connect(addr)?;
        s.set_nonblocking(true)?;
        socks.push(s);
    }
    let mut mem = MemorySamples::default();
    mem.sample();
    let start = Instant::now();
    let now_us = || us(start.elapsed());
    let tick_us = tick_time_us(1);
    let mut bot_tick = Histogram::default();
    let mut pending: Vec<Outgoing> = Vec::new();
    let mut late_ticks = 0u64;
    let mut send_errors = 0u64;
    let mut buf = vec![0u8; 2048];
    let mut out = Vec::new();

    // Receives everything waiting on every socket; returns the number of datagrams and the CPU time spent.
    let poll = |fleet: &mut Fleet, buf: &mut [u8]| -> (usize, Duration) {
        let mut n = 0usize;
        let mut cpu = Duration::ZERO;
        for (si, s) in socks.iter().enumerate() {
            loop {
                match s.recv(buf) {
                    Ok(len) => {
                        let t = Instant::now();
                        let at = us(start.elapsed());
                        let data = buf.get(..len).unwrap_or(&[]);
                        let serves = |b: u32| (b as usize) % pool == si;
                        fleet.on_datagram(at, Some(&serves), data);
                        cpu += t.elapsed();
                        n = n.saturating_add(1);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    // ICMP port unreachable surfaces as ConnectionRefused on a connected UDP socket.
                    Err(_) => break,
                }
            }
        }
        (n, cpu)
    };

    let send = |o: &mut Outgoing, socks: &[UdpSocket], at: u64| -> bool {
        proto::patch_state_sent_us(&mut o.data, at);
        socks
            .get((o.bot as usize) % pool)
            .is_some_and(|s| s.send(&o.data).is_ok())
    };

    for tick in 0..ticks {
        if tick > 0 && tick % RSS_EVERY_TICKS == 0 {
            mem.sample();
        }
        let t0 = tick_time_us(tick);
        // Wait for the tick, sending paced datagrams and receiving meanwhile.
        let mut rx_cpu = Duration::ZERO;
        loop {
            let now = now_us();
            let mut idle = true;
            while let Some(o) = pending.last_mut() {
                if o.at_us > now {
                    break;
                }
                if !send(o, &socks, now_us()) {
                    send_errors = send_errors.saturating_add(1);
                }
                pending.pop();
                idle = false;
            }
            let (n, cpu) = poll(&mut fleet, &mut buf);
            rx_cpu += cpu;
            if n > 0 {
                idle = false;
            }
            if now >= t0 {
                break;
            }
            if idle {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        if now_us() > t0.saturating_add(tick_us) {
            late_ticks = late_ticks.saturating_add(1);
        }
        let t = Instant::now();
        out.clear();
        fleet.step(t0, &mut out);
        pending.append(&mut out);
        // Latest first, so `last()` is the next to send.
        pending.sort_unstable_by_key(|o| std::cmp::Reverse(o.at_us));
        bot_tick.record(us(t.elapsed() + rx_cpu));
    }
    // Flush what is still paced, say goodbye, then collect late replies for 300 ms.
    for mut o in pending.drain(..).rev() {
        if !send(&mut o, &socks, now_us()) {
            send_errors = send_errors.saturating_add(1);
        }
    }
    mem.sample();
    let simulated_s = now_us() as f64 / 1e6;
    let drain_until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < drain_until {
        let (n, _) = poll(&mut fleet, &mut buf);
        if n == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    for mut o in fleet.byes() {
        if !send(&mut o, &socks, now_us()) {
            send_errors = send_errors.saturating_add(1);
        }
    }
    Ok(BotReport::build(ReportInputs {
        transport: "udp-probe".to_owned(),
        server_label: addr.to_string(),
        fleet: &fleet,
        simulated_s,
        wall_s: start.elapsed().as_secs_f64(),
        late_ticks,
        bot_tick: &bot_tick,
        server: None,
        net: None,
        send_errors,
        memory: &mem,
    }))
}

/// What `serve-echo` observed.
#[derive(Debug, Clone)]
pub struct ServeReport {
    /// Counters.
    pub stats: ServerStats,
    /// µs per snapshot tick.
    pub tick_us: Histogram,
    /// Bots seen.
    pub bots: usize,
    /// Upstream sequence accounting.
    pub upstream: UpstreamTotals,
    /// Replies that could not be sent.
    pub send_errors: u64,
    /// Datagrams the receive thread dropped because its queue was full (0 unless the server loop falls behind).
    pub rx_queue_dropped: u64,
}

/// Runs the reference server on `socket` until `stop` is set or `duration` elapses. A dedicated thread drains the
/// socket ([`crate::sock::RxThread`]) so the kernel receive buffer never waits for the send phase of a snapshot
/// tick (the wave-1 2,000-bot loss).
pub fn serve_echo(
    socket: &UdpSocket,
    cfg: RefServerConfig,
    duration: Option<Duration>,
    stop: &Arc<AtomicBool>,
) -> Result<ServeReport, RunError> {
    let rx = crate::sock::RxThread::spawn(socket, MAX_DATAGRAM.saturating_mul(2))?;
    let mut server: RefServer<SocketAddr> = RefServer::new(cfg.clone());
    let start = Instant::now();
    let snap_period = Duration::from_micros(1_000_000 / u64::from(cfg.snapshot_hz.max(1)));
    let mut next_snap = start;
    let mut out = Vec::new();
    let mut send_errors = 0u64;
    let send_all = |out: &mut Vec<(SocketAddr, Vec<u8>)>, errors: &mut u64| {
        for (to, data) in out.drain(..) {
            if socket.send_to(&data, to).is_err() {
                *errors = errors.saturating_add(1);
            }
        }
    };
    while !stop.load(Ordering::Relaxed) && duration.is_none_or(|d| start.elapsed() < d) {
        let mut idle = true;
        let mut pending = rx.try_recv();
        while let Some(d) = pending {
            idle = false;
            out.clear();
            server.on_datagram(
                us(d.at.saturating_duration_since(start)),
                d.from,
                &d.data,
                &mut out,
            );
            send_all(&mut out, &mut send_errors);
            pending = rx.try_recv();
        }
        if Instant::now() >= next_snap {
            idle = false;
            out.clear();
            server.snapshot_tick(us(start.elapsed()), &mut out);
            send_all(&mut out, &mut send_errors);
            next_snap += snap_period;
        }
        if idle {
            let wait = next_snap
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(2));
            if let Some(d) = rx.recv_timeout(wait) {
                out.clear();
                server.on_datagram(
                    us(d.at.saturating_duration_since(start)),
                    d.from,
                    &d.data,
                    &mut out,
                );
                send_all(&mut out, &mut send_errors);
            }
        }
    }
    Ok(ServeReport {
        stats: server.stats(),
        tick_us: server.tick_histogram().clone(),
        bots: server.bots(),
        upstream: server.upstream_totals(),
        send_errors,
        rx_queue_dropped: rx.dropped(),
    })
}
