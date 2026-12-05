// SPDX-License-Identifier: MIT OR Apache-2.0
//! # vn-bot: headless load generator for ViNetwork
//!
//! Runs N bots (200 by default, thousands per process) that each drive one [`vn_mockworld`] agent through a
//! scenario (walk, drive at 70 m/s, fly at 250 m/s, crowd, mixed) and report latency, bandwidth, loss and tick
//! histograms (contracts §4.1 `vn-bot`, ADR-0003 rev 4 §D15, ADR-0001 rev 4 follow-up 8).
//!
//! ## Transports (wave 1)
//!
//! | `--transport` | Path | Status |
//! |---|---|---|
//! | `sim` (default) | in-process deterministic network emulator ([`simnet`]) + reference server ([`refserver`]) | implemented; reproducible from the seed; loss/jitter/reorder/duplicate injection |
//! | `udp-probe` | real UDP sockets to `vn-bot serve-echo` speaking the provisional probe format ([`proto`]) | implemented; loopback/lab only, unauthenticated |
//! | `vn-net` | the real client: one `vn-client-core` `ClientCore` per bot over vn-net ([`vnnet`]) | implemented: in-process against the real gateway (`--gateway`: `vn_gateway::Edge` over `vn_net::Server` with a stand-in Cell and cell manager, [`gwsim`]) or the dev-server double (both deterministic), or UDP against any vn-net server (`vn-bot serve-dev`, or tokens from a server's `/join`) |
//!
//! The reference server and the dev-server double are test doubles. Their numbers characterise this harness, not
//! `vn-server`.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

pub mod cluster_stress;
pub mod fleet;
pub mod gwsim;
pub mod metrics;
pub mod proto;
pub mod refserver;
pub mod report;
pub mod run;
pub mod simnet;
pub mod sock;
pub mod vnnet;

/// Parses a duration such as `90`, `90s`, `1.5m`, `500ms` or `2h` into seconds.
pub fn parse_duration_s(s: &str) -> Result<f64, String> {
    let t = s.trim();
    let (num, mul) = if let Some(n) = t.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = t.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = t.strip_suffix('m') {
        (n, 60.0)
    } else if let Some(n) = t.strip_suffix('h') {
        (n, 3600.0)
    } else {
        (t, 1.0)
    };
    let v: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {s:?} (examples: 60, 60s, 1.5m, 500ms, 2h)"))?;
    let secs = v * mul;
    if secs.is_finite() && secs > 0.0 {
        Ok(secs)
    } else {
        Err(format!("duration {s:?} must be positive"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_s("60"), Ok(60.0));
        assert_eq!(parse_duration_s("60s"), Ok(60.0));
        assert_eq!(parse_duration_s("1.5m"), Ok(90.0));
        assert_eq!(parse_duration_s("500ms"), Ok(0.5));
        assert_eq!(parse_duration_s(" 2h "), Ok(7200.0));
        assert!(parse_duration_s("0").is_err());
        assert!(parse_duration_s("-1s").is_err());
        assert!(parse_duration_s("abc").is_err());
        assert!(parse_duration_s("infs").is_err());
    }
}
