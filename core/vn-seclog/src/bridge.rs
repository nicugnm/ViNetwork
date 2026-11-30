// SPDX-License-Identifier: MIT OR Apache-2.0
//! A `tracing` layer that routes the security events every crate already emits on the `vn::security` (or
//! `security`) tracing target through the writer, so they reach the per-child file with aggregation, quotas and the
//! audit chain without each emitter changing. The embedder (vn-server) installs it next to its fmt layer.
//!
//! Field mapping (the spellings in use across the workspace on 2026-11-30):
//!
//! | tracing field | record |
//! |---|---|
//! | `type` (`r#type`), `ty`, or `family` + `event` | `type` (must be in the catalogue; otherwise refused and counted in `log.dropped`) |
//! | `action` | `action` ([`Action::parse`]; an unknown spelling becomes `none` with `detail.action_raw`) |
//! | `rule` | `rule` (`unspecified` when a val, net or sbx emitter gave none) |
//! | `sev` / `severity` | raises the severity |
//! | `player`, `session`, `entity`, `node` (or the bus's `peer`), `resource`, `plugin` | `subject` (numbers, or `Some(n)` debug forms) |
//! | `addr` / `src` | `src.addr` |
//! | `tick` | `tick` |
//! | anything else, and the message | `detail` (escaped, ≤256 B per value, ≤1 KB in total) |

use std::net::SocketAddr;

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::catalogue;
use crate::event::{Action, SecurityEvent, Severity, Src, Subject, escape_text};
use crate::writer::{Emitted, SecLog};

/// Tracing targets treated as security events.
pub const TARGETS: &[&str] = &["vn::security", "security"];

/// The layer.
#[derive(Debug, Clone)]
pub struct SecLogLayer {
    log: SecLog,
}

impl SecLogLayer {
    /// A layer writing through `log`.
    pub fn new(log: SecLog) -> Self {
        Self { log }
    }
}

#[derive(Debug, Clone)]
enum FieldVal {
    U(u64),
    I(i64),
    B(bool),
    S(String),
}

impl FieldVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            FieldVal::U(v) => Some(*v),
            FieldVal::I(v) => u64::try_from(*v).ok(),
            FieldVal::S(s) => {
                let t = s.trim();
                let t = t
                    .strip_prefix("Some(")
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or(t);
                // Typed ids debug-print as `Kind(n)`.
                let t = t
                    .find('(')
                    .and_then(|i| t.get(i.saturating_add(1)..))
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or(t);
                t.parse().ok()
            }
            FieldVal::B(_) => None,
        }
    }
    fn as_text(&self) -> String {
        match self {
            FieldVal::U(v) => v.to_string(),
            FieldVal::I(v) => v.to_string(),
            FieldVal::B(v) => v.to_string(),
            FieldVal::S(s) => s.clone(),
        }
    }
}

#[derive(Default)]
struct Fields(Vec<(String, FieldVal)>);

impl Visit for Fields {
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.push(f, FieldVal::U(v));
    }
    fn record_i64(&mut self, f: &Field, v: i64) {
        self.push(f, FieldVal::I(v));
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.push(f, FieldVal::B(v));
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        self.push(f, FieldVal::S(v.to_owned()));
    }
    fn record_debug(&mut self, f: &Field, v: &dyn core::fmt::Debug) {
        let mut s = format!("{v:?}");
        s.truncate(s.len().min(1024));
        while !s.is_char_boundary(s.len()) {
            s.pop();
        }
        self.push(f, FieldVal::S(s));
    }
}

impl Fields {
    fn push(&mut self, f: &Field, v: FieldVal) {
        if self.0.len() < 64 {
            let name = f.name().strip_prefix("r#").unwrap_or(f.name());
            self.0.push((name.to_owned(), v));
        }
    }
    fn take(&mut self, names: &[&str]) -> Option<FieldVal> {
        let i = self
            .0
            .iter()
            .position(|(n, _)| names.contains(&n.as_str()))?;
        Some(self.0.remove(i).1)
    }
}

/// Builds a record from the fields of one tracing event (`None` if it names no type).
fn to_event(mut f: Fields) -> Option<SecurityEvent> {
    let ty = match f.take(&["type", "ty"]) {
        Some(t) => t.as_text(),
        None => {
            let fam = f.take(&["family"])?.as_text();
            let ev = f.take(&["event"])?.as_text();
            format!("{fam}.{ev}")
        }
    };
    let ty = ty.trim_matches('"').to_owned();
    let raw_action = f.take(&["action"]).map(|a| a.as_text());
    let action = raw_action
        .as_deref()
        .map(|a| a.trim_matches('"').to_ascii_lowercase())
        .and_then(|a| Action::parse(&a));
    let mut ev = SecurityEvent::new(&ty, action.unwrap_or(Action::None));
    if action.is_none()
        && let Some(raw) = &raw_action
    {
        ev = ev.detail("action_raw", escape_text(raw, 32));
    }
    match f.take(&["rule"]) {
        Some(r) => ev = ev.rule(r.as_text().trim_matches('"')),
        None if catalogue::rule_required(&ty) => ev = ev.rule("unspecified"),
        None => {}
    }
    if let Some(s) = f
        .take(&["sev", "severity"])
        .and_then(|s| Severity::parse(&s.as_text().to_ascii_lowercase()))
    {
        ev = ev.severity(s);
    }
    let subject = Subject {
        player: f.take(&["player"]).and_then(|v| v.as_u64()),
        session: f.take(&["session"]).and_then(|v| v.as_u64()),
        entity: f.take(&["entity"]).and_then(|v| v.as_u64()),
        node: f
            .take(&["node", "peer"])
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok()),
        resource: f.take(&["resource"]).map(|v| v.as_text()),
        plugin: f.take(&["plugin"]).map(|v| v.as_text()),
    };
    ev = ev.subject(subject);
    if let Some(a) = f
        .take(&["addr", "src"])
        .and_then(|v| v.as_text().trim_matches('"').parse::<SocketAddr>().ok())
    {
        ev = ev.src(Src {
            addr: Some(a),
            relay: None,
        });
    }
    if let Some(t) = f.take(&["tick"]).and_then(|v| v.as_u64()) {
        ev = ev.tick(t);
    }
    for (name, v) in f.0 {
        ev = match v {
            FieldVal::U(n) => ev.detail(&name, n),
            FieldVal::I(n) => ev.detail(&name, n),
            FieldVal::B(b) => ev.detail(&name, b),
            FieldVal::S(s) => ev.detail_client_text(&name, &s),
        };
    }
    Some(ev)
}

impl<S: Subscriber> Layer<S> for SecLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if !TARGETS.contains(&event.metadata().target()) {
            return;
        }
        let mut f = Fields::default();
        event.record(&mut f);
        // An event without a type is counted as an unknown type (reported by `log.dropped`), never lost silently.
        let ev = to_event(f).unwrap_or_else(|| SecurityEvent::new("", Action::None));
        let _: Emitted = self.log.emit(ev);
    }
}
