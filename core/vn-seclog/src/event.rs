// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `vn:security/event` v1 record (threat model §9 field table).
//!
//! Emitters build a [`SecurityEvent`] (type, action, rule, subject, source, typed detail); the writer adds `v`,
//! `id`, `ts`, `world`, `node`, `child`, `role`, the severity, aggregation counts and the audit chain. Scripts never
//! set host fields: there is no API that takes them from a caller.

use std::net::SocketAddr;

use serde_json::{Map, Value};

/// Largest serialized `detail` (threat model §9: ≤1 KB).
pub const MAX_DETAIL: usize = 1024;
/// Largest client-supplied text inside `detail` after escaping (threat model §9: ≤256 B).
pub const MAX_CLIENT_TEXT: usize = 256;
/// Longest `rule`.
pub const MAX_RULE: usize = 64;
/// Longest resource or plugin name in a subject.
pub const MAX_NAME: usize = 64;

/// Severity (`sev`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// info
    Info,
    /// low
    Low,
    /// medium
    Medium,
    /// high
    High,
    /// critical
    Critical,
}

impl Severity {
    /// The schema spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Parses the schema spelling (also `warn`/`warning` → medium and `error` → high, for bridged emitters).
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" | "warn" | "warning" => Severity::Medium,
            "high" | "error" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

/// What the framework did (`action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// none
    None,
    /// reject
    Reject,
    /// correct
    Correct,
    /// revoke
    Revoke,
    /// kick
    Kick,
    /// quarantine
    Quarantine,
    /// deny
    Deny,
    /// freeze
    Freeze,
    /// alert
    Alert,
    /// refuse_start
    RefuseStart,
}

impl Action {
    /// The schema spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Action::None => "none",
            Action::Reject => "reject",
            Action::Correct => "correct",
            Action::Revoke => "revoke",
            Action::Kick => "kick",
            Action::Quarantine => "quarantine",
            Action::Deny => "deny",
            Action::Freeze => "freeze",
            Action::Alert => "alert",
            Action::RefuseStart => "refuse_start",
        }
    }

    /// Parses an action, mapping the spellings existing emitters use: `drop` → reject, `kill` (a child) →
    /// quarantine, `refuse_public` → refuse_start. Unknown spellings are `None` (the caller keeps the raw value in
    /// `detail`).
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Action::None,
            "reject" | "drop" => Action::Reject,
            "correct" => Action::Correct,
            "revoke" => Action::Revoke,
            "kick" => Action::Kick,
            "quarantine" | "kill" => Action::Quarantine,
            "deny" => Action::Deny,
            "freeze" => Action::Freeze,
            "alert" => Action::Alert,
            "refuse_start" | "refuse_public" => Action::RefuseStart,
            _ => return None,
        })
    }
}

/// Pseudonymous subject ids (`subject`); never an AccountId.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Subject {
    /// PlayerId.
    pub player: Option<u64>,
    /// SessionId.
    pub session: Option<u64>,
    /// Resource name.
    pub resource: Option<String>,
    /// Plugin id.
    pub plugin: Option<String>,
    /// EntityId.
    pub entity: Option<u64>,
    /// NodeId.
    pub node: Option<u32>,
}

impl Subject {
    pub(crate) fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(v) = self.player {
            m.insert("player".into(), v.into());
        }
        if let Some(v) = self.session {
            m.insert("session".into(), v.into());
        }
        if let Some(v) = &self.resource {
            m.insert("resource".into(), escape_text(v, MAX_NAME).into());
        }
        if let Some(v) = &self.plugin {
            m.insert("plugin".into(), escape_text(v, MAX_NAME).into());
        }
        if let Some(v) = self.entity {
            m.insert("entity".into(), v.into());
        }
        if let Some(v) = self.node {
            m.insert("node".into(), v.into());
        }
        Value::Object(m)
    }

    /// A stable aggregation key.
    pub(crate) fn key(&self) -> String {
        self.to_json().to_string()
    }
}

/// Source of the event (`src`): raw log only, never a metric label.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Src {
    /// Address and port.
    pub addr: Option<SocketAddr>,
    /// Relay node.
    pub relay: Option<u32>,
}

/// One security event as an emitter builds it.
#[derive(Debug, Clone, PartialEq)]
pub struct SecurityEvent {
    pub(crate) ty: String,
    pub(crate) sev: Option<Severity>,
    pub(crate) action: Action,
    pub(crate) rule: Option<String>,
    pub(crate) subject: Subject,
    pub(crate) src: Src,
    pub(crate) detail: Map<String, Value>,
    pub(crate) tick: u64,
    pub(crate) trace: Option<String>,
}

impl SecurityEvent {
    /// An event of catalogue type `ty` (checked by the writer) with `action`.
    pub fn new(ty: &str, action: Action) -> Self {
        Self {
            ty: ty.to_owned(),
            sev: None,
            action,
            rule: None,
            subject: Subject::default(),
            src: Src::default(),
            detail: Map::new(),
            tick: 0,
            trace: None,
        }
    }

    /// The type.
    pub fn ty(&self) -> &str {
        &self.ty
    }

    /// The action.
    pub fn action(&self) -> Action {
        self.action
    }

    /// The rule (`V8.vel`, `T9.rate`, `TD4.canary`, `P6.single_use`, ...).
    pub fn rule(mut self, rule: &str) -> Self {
        self.rule = Some(escape_text(rule, MAX_RULE));
        self
    }

    /// Raises (never lowers) the severity above the type's default.
    pub fn severity(mut self, sev: Severity) -> Self {
        self.sev = Some(sev);
        self
    }

    /// The subject.
    pub fn subject(mut self, subject: Subject) -> Self {
        self.subject = subject;
        self
    }

    /// Shorthand: the subject's player.
    pub fn player(mut self, p: u64) -> Self {
        self.subject.player = Some(p);
        self
    }

    /// Shorthand: the subject's session.
    pub fn session(mut self, s: u64) -> Self {
        self.subject.session = Some(s);
        self
    }

    /// Shorthand: the subject's resource.
    pub fn resource(mut self, r: &str) -> Self {
        self.subject.resource = Some(r.to_owned());
        self
    }

    /// Shorthand: the subject's entity.
    pub fn entity(mut self, e: u64) -> Self {
        self.subject.entity = Some(e);
        self
    }

    /// Shorthand: the subject's node.
    pub fn node(mut self, n: u32) -> Self {
        self.subject.node = Some(n);
        self
    }

    /// The source address.
    pub fn src(mut self, src: Src) -> Self {
        self.src = src;
        self
    }

    /// The world tick of the event.
    pub fn tick(mut self, tick: u64) -> Self {
        self.tick = tick;
        self
    }

    /// The W3C trace id.
    pub fn trace(mut self, trace: &str) -> Self {
        self.trace = Some(escape_text(trace, 64));
        self
    }

    /// A typed detail field set by framework code (numbers, booleans, framework strings).
    pub fn detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.detail
            .insert(escape_text(key, 32), clamp_value(value.into()));
        self
    }

    /// A detail field holding text that a client or a script supplied: control characters escaped, ≤256 B.
    pub fn detail_client_text(mut self, key: &str, text: &str) -> Self {
        self.detail.insert(
            escape_text(key, 32),
            Value::String(escape_text(text, MAX_CLIENT_TEXT)),
        );
        self
    }
}

fn clamp_value(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(escape_text(&s, MAX_CLIENT_TEXT)),
        other => other,
    }
}

/// Escapes control and non-printing characters (`\u{..}`) and truncates to `max` bytes at a char boundary, adding
/// `…` when truncated. The output never contains raw control characters, so a value cannot forge a JSON line or a
/// terminal escape when an operator reads the raw file.
pub fn escape_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max.saturating_add(8)));
    for c in s.chars() {
        if is_unsafe_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
        // Stop early on huge inputs: one extra escape is at most 10 bytes.
        if out.len() > max.saturating_add(16) {
            break;
        }
    }
    if out.len() <= max {
        return out;
    }
    let mut cut = max.saturating_sub('…'.len_utf8());
    while cut > 0 && !out.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    out.truncate(cut);
    if max >= '…'.len_utf8() {
        out.push('…');
    }
    out
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_removes_controls_and_bounds_length() {
        let e = escape_text("a\nb\u{1b}[31mc\u{202e}", 256);
        assert!(!e.chars().any(char::is_control), "{e:?}");
        assert!(e.contains("\\u{a}") && e.contains("\\u{1b}") && e.contains("\\u{202e}"));
        let long = "x".repeat(1000);
        let t = escape_text(&long, 256);
        assert!(t.len() <= 256, "{}", t.len());
        assert!(t.ends_with('…'));
        assert_eq!(escape_text("short", 256), "short");
        let multi = "é".repeat(200);
        let m = escape_text(&multi, 256);
        assert!(m.len() <= 256);
    }

    #[test]
    fn action_and_severity_spellings() {
        assert_eq!(Action::parse("drop"), Some(Action::Reject));
        assert_eq!(Action::parse("kill"), Some(Action::Quarantine));
        assert_eq!(Action::parse("refuse_public"), Some(Action::RefuseStart));
        assert_eq!(Action::parse("explode"), None);
        assert_eq!(Severity::parse("error"), Some(Severity::High));
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
    }

    proptest::proptest! {
        #[test]
        fn escaped_text_is_bounded_and_control_free(s in ".{0,600}", max in 4usize..400) {
            let e = escape_text(&s, max);
            proptest::prop_assert!(e.len() <= max);
            proptest::prop_assert!(!e.chars().any(char::is_control));
        }
    }
}
