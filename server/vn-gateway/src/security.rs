// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security events the gateway emits (threat model §9, normative schema `vn:security/event` v1).
//!
//! The gateway is an edge child: its events are evidence, not truth. It fills the fields it knows (type, severity,
//! action, rule, subject, source, ≤256 B escaped detail); the host adds `v`, `id`, `ts`, `tick`, `world`, `node`,
//! `child`, `role` and the hash chain. Flood control per §9: aggregation per (type, subject) per 10 s and at most
//! 200 events/s from this child; overflow is counted and reported as `log.dropped`. Logging never blocks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_types::{EntityId, PlayerId, SessionId};

/// Severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// What the framework did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityAction {
    /// Nothing.
    None,
    /// The input was rejected.
    Reject,
    /// The session was kicked.
    Kick,
    /// The session was quarantined (Q2).
    Quarantine,
    /// An alert was raised.
    Alert,
}

/// One security event (gateway-side fields of threat model §9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// `<family>.<name>` from the catalogue (e.g. `net.cap_exceeded`, `val.idl_reject`, `repl.pair_violation`).
    pub ty: &'static str,
    /// Severity.
    pub severity: Severity,
    /// Action taken.
    pub action: SecurityAction,
    /// Clause or validation key (`§5.11.pps`, `A3.link`).
    pub rule: &'static str,
    /// Session subject.
    pub session: Option<SessionId>,
    /// Player subject.
    pub player: Option<PlayerId>,
    /// Entity subject.
    pub entity: Option<EntityId>,
    /// Source address (raw log only, never a metric label).
    pub src: Option<SocketAddr>,
    /// Escaped detail, ≤256 B.
    pub detail: String,
}

impl SecurityEvent {
    /// A new event with no subject.
    pub fn new(
        ty: &'static str,
        severity: Severity,
        action: SecurityAction,
        rule: &'static str,
    ) -> Self {
        Self {
            ty,
            severity,
            action,
            rule,
            session: None,
            player: None,
            entity: None,
            src: None,
            detail: String::new(),
        }
    }

    /// Sets the session subject.
    pub fn session(mut self, s: SessionId) -> Self {
        self.session = Some(s);
        self
    }

    /// Sets the entity subject.
    pub fn entity(mut self, e: EntityId) -> Self {
        self.entity = Some(e);
        self
    }

    /// Sets the player subject.
    pub fn player(mut self, p: Option<PlayerId>) -> Self {
        self.player = p;
        self
    }

    /// Sets the escaped detail (non-printable and non-ASCII characters escaped, truncated to 256 B).
    pub fn detail(mut self, d: &str) -> Self {
        let mut out = String::new();
        for ch in d.chars() {
            let piece: String = if ch.is_ascii_graphic() || ch == ' ' {
                ch.to_string()
            } else {
                ch.escape_default().to_string()
            };
            if out.len().saturating_add(piece.len()) > 256 {
                break;
            }
            out.push_str(&piece);
        }
        self.detail = out;
        self
    }
}

/// An aggregated event ready for the host's sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedEvent {
    /// The first event of the window.
    pub event: SecurityEvent,
    /// Occurrences in the window.
    pub count: u32,
    /// Window length.
    pub window: Duration,
}

/// Aggregating, rate-capped event buffer.
#[derive(Debug)]
pub struct SecurityLog {
    window: Duration,
    max_per_sec: u32,
    open: HashMap<(&'static str, Option<SessionId>), (SecurityEvent, u32, Instant)>,
    ready: Vec<AggregatedEvent>,
    second_start: Option<Instant>,
    in_second: u32,
    dropped: u64,
}

impl Default for SecurityLog {
    fn default() -> Self {
        Self::new(Duration::from_secs(10), 200)
    }
}

impl SecurityLog {
    /// A log aggregating over `window` with at most `max_per_sec` new windows per second.
    pub fn new(window: Duration, max_per_sec: u32) -> Self {
        Self {
            window,
            max_per_sec,
            open: HashMap::new(),
            ready: Vec::new(),
            second_start: None,
            in_second: 0,
            dropped: 0,
        }
    }

    /// Records an event.
    pub fn emit(&mut self, ev: SecurityEvent, now: Instant) {
        let key = (ev.ty, ev.session);
        if let Some((_, count, _)) = self.open.get_mut(&key) {
            *count = count.saturating_add(1);
            return;
        }
        match self.second_start {
            Some(s) if now.saturating_duration_since(s) < Duration::from_secs(1) => {}
            _ => {
                self.second_start = Some(now);
                self.in_second = 0;
            }
        }
        if self.in_second >= self.max_per_sec {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.in_second = self.in_second.saturating_add(1);
        tracing::warn!(
            target: "vn::security",
            r#type = ev.ty,
            rule = ev.rule,
            action = ?ev.action,
            session = ?ev.session.map(|s| s.get()),
            entity = ?ev.entity.map(|e| e.get()),
            "security event"
        );
        self.open.insert(key, (ev, 1, now));
    }

    /// Closes windows older than the aggregation window (call periodically).
    pub fn flush(&mut self, now: Instant) {
        let window = self.window;
        let mut closed = Vec::new();
        self.open.retain(|_, (ev, count, start)| {
            if now.saturating_duration_since(*start) >= window {
                closed.push(AggregatedEvent {
                    event: ev.clone(),
                    count: *count,
                    window,
                });
                false
            } else {
                true
            }
        });
        self.ready.extend(closed);
    }

    /// Closes every window now (shutdown, tests).
    pub fn flush_all(&mut self) {
        let window = self.window;
        self.ready.extend(
            self.open
                .drain()
                .map(|(_, (ev, count, _))| AggregatedEvent {
                    event: ev,
                    count,
                    window,
                }),
        );
    }

    /// Takes the closed windows.
    pub fn drain(&mut self) -> Vec<AggregatedEvent> {
        std::mem::take(&mut self.ready)
    }

    /// Events dropped by the rate cap (`log.dropped`).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Open (not yet flushed) windows, for inspection.
    pub fn open_types(&self) -> Vec<&'static str> {
        self.open.keys().map(|(t, _)| *t).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_and_caps() {
        let t = Instant::now();
        let mut log = SecurityLog::new(Duration::from_secs(10), 2);
        let s = SessionId::new(1).unwrap();
        for _ in 0..5 {
            log.emit(
                SecurityEvent::new(
                    "net.cap_exceeded",
                    Severity::Low,
                    SecurityAction::Reject,
                    "§5.11.pps",
                )
                .session(s),
                t,
            );
        }
        log.emit(
            SecurityEvent::new("val.idl_reject", Severity::Low, SecurityAction::Reject, "x"),
            t,
        );
        log.emit(
            SecurityEvent::new(
                "repl.pair_violation",
                Severity::High,
                SecurityAction::Reject,
                "y",
            ),
            t,
        );
        assert_eq!(log.dropped(), 1);
        log.flush(t + Duration::from_secs(10));
        let out = log.drain();
        assert_eq!(out.len(), 2);
        let cap = out
            .iter()
            .find(|e| e.event.ty == "net.cap_exceeded")
            .unwrap();
        assert_eq!(cap.count, 5);
    }

    #[test]
    fn detail_is_escaped_and_bounded() {
        let ev = SecurityEvent::new("x.y", Severity::Info, SecurityAction::None, "r")
            .detail("a\nb\u{202e}c");
        assert_eq!(ev.detail, "a\\nb\\u{202e}c");
        let long = "z".repeat(1000);
        assert_eq!(
            SecurityEvent::new("x.y", Severity::Info, SecurityAction::None, "r")
                .detail(&long)
                .detail
                .len(),
            256
        );
    }
}
