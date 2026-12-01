// SPDX-License-Identifier: MIT OR Apache-2.0
//! The owner's connection hook (contracts rev 3 §5.20 J3, J5; ADR-0006 `vn:connect/hooks.on-request`; ADR-0004
//! §d.4; threat model T-10, F-1, FZ-18).
//!
//! One handler per world (a service method or a plugin) receives the PlayerId, the claims its `identity.claims`
//! grant allows (IPs only with `identity.ip`), the client build and a deferral handle, and answers **accept**,
//! **deny{message}** or — through the handle — **defer{message}** with updates. Rules enforced here:
//!
//! - a decision is due within [`HOOK_TIMEOUT`] (20 s) unless the hook deferred; a deferred join must be decided
//!   within [`MAX_DEFERRAL`] (5 min) of its start `[INVENTED]`;
//! - a hook that fails, panics or times out **denies with a retry message** unless the owner set
//!   [`FailPolicy::Open`] (logged as `auth.hook_fail_open`);
//! - J3's rules apply to a **configured** hook (contracts §5.20 J3). A bridge whose side knows that no handler can
//!   exist in the world's current configuration (no resource or plugin holds the `connection.hook` grant) answers
//!   [`HookError::NotConfigured`]; the join then proceeds as with no hook at all ([`HookOutcome::NotConfigured`]).
//!   Anything else — no handler registered *yet*, a handler that throws, a stopped hook resource, an unreachable
//!   services node — is a failure of a configured hook and goes to the fail policy;
//! - messages are plain text ≤512 B or a card; an invalid message never changes the decision's kind, it is
//!   replaced by the framework default (logged as `auth.hook_error`);
//! - bans, whitelists and priority are owner policy inside the hook (J5): the framework keeps none of them.
//!
//! TODO(M2): validate cards against the client core's card schema (FZ-18). Until then M1 refuses cards and
//! substitutes the default text.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use vn_types::PlayerId;

use crate::identity::{BoxFuture, Claim};

/// Decision deadline without a deferral (J3: 20 s).
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(20);
/// Deferral deadline from the start of the join (J3: within 5 min `[INVENTED]`).
pub const MAX_DEFERRAL: Duration = Duration::from_secs(300);
/// Plain-text message limit (J3: ≤512 B).
pub const MAX_TEXT_BYTES: usize = 512;
/// Longest client build string accepted.
pub const MAX_BUILD: usize = 64;
/// Default deny text when the hook failed closed.
pub const RETRY_MESSAGE: &str =
    "The server could not check your connection right now. Please try again shortly.";
/// Default text when a hook's message was invalid.
pub const DEFAULT_DENY_MESSAGE: &str = "Connection refused by the server.";
/// Default text for a deferral whose message was invalid.
pub const DEFAULT_DEFER_MESSAGE: &str = "Please wait…";

/// A message shown to the joining player (J3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Plain text ≤512 B (rendered as text by the client core: no HTML, no script).
    Text(String),
    /// A card (JSON validated against the client core's card schema; M2).
    Card(String),
}

/// Why a message is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MessageError {
    /// Empty or longer than 512 bytes.
    #[error("message length must be 1..=512 bytes")]
    Length,
    /// Contains control characters other than newline and tab.
    #[error("message contains control characters")]
    Control,
    /// Cards are not accepted until M2 (no schema yet).
    #[error("card messages need the client card schema (M2)")]
    CardsUnsupported,
}

impl Message {
    /// A text message.
    pub fn text(s: impl Into<String>) -> Self {
        Message::Text(s.into())
    }

    /// Validates the message (J3).
    pub fn validate(&self) -> Result<(), MessageError> {
        match self {
            Message::Text(t) => {
                if t.is_empty() || t.len() > MAX_TEXT_BYTES {
                    return Err(MessageError::Length);
                }
                if t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                    return Err(MessageError::Control);
                }
                Ok(())
            }
            // TODO(M2): schema-validated cards (contracts §5.20 J3, threat model FZ-18).
            Message::Card(_) => Err(MessageError::CardsUnsupported),
        }
    }

    /// `self` if valid, else `Text(default)` (the decision kind never changes).
    pub fn or_default(self, default: &str) -> (Self, Option<MessageError>) {
        match self.validate() {
            Ok(()) => (self, None),
            Err(e) => (Message::Text(default.to_owned()), Some(e)),
        }
    }
}

/// The hook's final answer (IDL `decision { accept, deny(message) }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    /// Admit.
    Accept,
    /// Refuse with a message.
    Deny(Message),
}

/// The hook failed (owner code: errors, panics and timeouts all land here).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HookError {
    /// The hook reported an error (owner text; shown bounded and escaped, threat model §9 `detail`).
    #[error("connection hook error: {}", crate::util::log_text(.0))]
    Failed(String),
    /// The hook panicked or was cancelled.
    #[error("connection hook aborted")]
    Aborted,
    /// No decision within the deadline.
    #[error("connection hook timed out")]
    TimedOut,
    /// No handler can exist: the world's current configuration has no resource or plugin granted the hook
    /// (`connection.hook`). Not a failure: J3 (and J4 for the wait-list hook) apply to a *configured* hook only, so
    /// the join proceeds as without one. Bridges answer this only when they know it; when unsure (their side is
    /// unreachable or still starting) they fail, and the fail policy decides.
    #[error("no connection hook is configured")]
    NotConfigured,
}

/// What the hook sees (J3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRequest {
    /// The joining player.
    pub player: PlayerId,
    /// Claims allowed by the `identity.claims` grant.
    pub claims: Vec<Claim>,
    /// The client IP, only with the `identity.ip` grant.
    pub ip: Option<IpAddr>,
    /// Client build (≤64 printable ASCII bytes).
    pub build: String,
}

/// Progress of a join, observable by the login path (the client sees deferral messages at login, J2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinProgress {
    /// Checks running.
    Checking,
    /// Waiting for a slot in a full world (J4), with the current wait-list position (1-based).
    Waitlisted {
        /// Position (1 = next).
        position: u32,
    },
    /// The owner hook deferred the join.
    Deferred(Message),
}

/// The deferral handle (IDL `resource pending-join { defer, update }`).
#[derive(Debug, Clone)]
pub struct PendingJoin {
    tx: Arc<watch::Sender<JoinProgress>>,
}

impl PendingJoin {
    /// A handle publishing into `tx`.
    pub fn new(tx: Arc<watch::Sender<JoinProgress>>) -> Self {
        Self { tx }
    }

    /// Defers the join with a message (extends the deadline to 5 min from the start).
    pub fn defer(&self, m: Message) {
        let (m, err) = m.or_default(DEFAULT_DEFER_MESSAGE);
        if let Some(e) = err {
            tracing::warn!(target: "vn::security", r#type = "auth.hook_error", action = "correct", rule = "J3", error = %e, "invalid deferral message replaced");
        }
        self.tx.send_replace(JoinProgress::Deferred(m));
    }

    /// Updates the message of a deferred join (same as `defer`).
    pub fn update(&self, m: Message) {
        self.defer(m);
    }
}

/// The owner's connection hook. Implementations are bridges to a service method or plugin; the future is
/// `'static` so the framework can contain panics and abort it at the deadline.
pub trait ConnectionHook: Send + Sync {
    /// Decides on a join (J3).
    fn on_request(
        &self,
        req: HookRequest,
        join: PendingJoin,
    ) -> BoxFuture<'static, Result<HookDecision, HookError>>;
}

/// What happens when the hook fails or times out (J3: deny with retry unless `fail = open`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailPolicy {
    /// Deny with [`RETRY_MESSAGE`] (default).
    #[default]
    Closed,
    /// Admit (owner's explicit choice; logged as `auth.hook_fail_open`, threat model T-10).
    Open,
}

/// Hook timing and failure policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookConfig {
    /// Decision deadline without a deferral.
    pub decision_timeout: Duration,
    /// Deadline of a deferred join, from its start.
    pub max_deferral: Duration,
    /// Failure policy.
    pub fail: FailPolicy,
}

impl Default for HookConfig {
    fn default() -> Self {
        Self {
            decision_timeout: HOOK_TIMEOUT,
            max_deferral: MAX_DEFERRAL,
            fail: FailPolicy::Closed,
        }
    }
}

/// The framework-level outcome of running the hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookOutcome {
    /// The hook accepted.
    Accepted,
    /// The hook denied (message validated or replaced).
    Denied(Message),
    /// The hook failed and the policy is open: admitted.
    FailedOpen(HookError),
    /// The hook failed and the policy is closed: denied with the retry message.
    FailedClosed(HookError, Message),
    /// No hook is configured ([`HookError::NotConfigured`]): the join proceeds as without a hook (no fail policy,
    /// nothing recorded for F-1).
    NotConfigured,
}

impl HookOutcome {
    /// True if the join proceeds.
    pub fn admits(&self) -> bool {
        matches!(
            self,
            HookOutcome::Accepted | HookOutcome::FailedOpen(_) | HookOutcome::NotConfigured
        )
    }
}

/// Runs the hook with J3's deadlines, deferral handling, panic containment and failure policy. Must run inside a
/// Tokio runtime.
pub async fn run_connection_hook(
    hook: &dyn ConnectionHook,
    req: HookRequest,
    cfg: HookConfig,
    progress: Arc<watch::Sender<JoinProgress>>,
) -> HookOutcome {
    let start = Instant::now();
    let player = req.player;
    let mut rx = progress.subscribe();
    let fut = hook.on_request(req, PendingJoin::new(progress));
    let mut task = tokio::spawn(fut);
    let mut deferred = false;
    let mut watching = true;
    let result: Result<HookDecision, HookError> = loop {
        let budget = if deferred {
            cfg.max_deferral
        } else {
            cfg.decision_timeout
        };
        // A deadline beyond Instant's range means "never": fall back to a year.
        let deadline = start
            .checked_add(budget)
            .or_else(|| start.checked_add(Duration::from_secs(365 * 24 * 3600)))
            .unwrap_or(start);
        tokio::select! {
            joined = &mut task => {
                break match joined {
                    Ok(r) => r,
                    Err(_) => Err(HookError::Aborted),
                };
            }
            () = tokio::time::sleep_until(deadline) => {
                // Re-check a deferral that raced the timer.
                if !deferred && matches!(*rx.borrow(), JoinProgress::Deferred(_)) {
                    deferred = true;
                    continue;
                }
                task.abort();
                break Err(HookError::TimedOut);
            }
            changed = rx.changed(), if watching => {
                match changed {
                    Ok(()) => {
                        if matches!(*rx.borrow(), JoinProgress::Deferred(_)) {
                            deferred = true;
                        }
                    }
                    Err(_) => watching = false,
                }
            }
        }
    };
    match result {
        Ok(HookDecision::Accept) => HookOutcome::Accepted,
        Ok(HookDecision::Deny(m)) => {
            let (m, err) = m.or_default(DEFAULT_DENY_MESSAGE);
            if let Some(e) = err {
                tracing::warn!(target: "vn::security", r#type = "auth.hook_error", action = "correct", rule = "J3", player = player.get(), error = %e, "invalid deny message replaced");
            }
            HookOutcome::Denied(m)
        }
        Err(HookError::NotConfigured) => {
            tracing::debug!(
                player = player.get(),
                "no connection hook configured; the join proceeds without one (J3)"
            );
            HookOutcome::NotConfigured
        }
        Err(e) => match cfg.fail {
            FailPolicy::Open => {
                tracing::warn!(target: "vn::security", r#type = "auth.hook_fail_open", action = "none", rule = "J3", player = player.get(), error = %e, "connection hook failed; fail = open");
                HookOutcome::FailedOpen(e)
            }
            FailPolicy::Closed => {
                tracing::warn!(target: "vn::security", r#type = "auth.hook_error", action = "deny", rule = "J3", player = player.get(), error = %e, "connection hook failed; denying with retry");
                HookOutcome::FailedClosed(e, Message::Text(RETRY_MESSAGE.to_owned()))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Result<HookDecision, HookError>);
    impl ConnectionHook for Fixed {
        fn on_request(
            &self,
            _: HookRequest,
            _: PendingJoin,
        ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
            let r = self.0.clone();
            Box::pin(async move { r })
        }
    }

    struct Slow(Duration, bool);
    impl ConnectionHook for Slow {
        fn on_request(
            &self,
            _: HookRequest,
            j: PendingJoin,
        ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
            let (d, defer) = (self.0, self.1);
            Box::pin(async move {
                if defer {
                    j.defer(Message::text("Checking your whitelist…"));
                }
                tokio::time::sleep(d).await;
                Ok(HookDecision::Accept)
            })
        }
    }

    struct Panics;
    impl ConnectionHook for Panics {
        fn on_request(
            &self,
            _: HookRequest,
            _: PendingJoin,
        ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
            Box::pin(async move { panic!("owner bug") })
        }
    }

    fn req() -> HookRequest {
        HookRequest {
            player: PlayerId::new(5).unwrap(),
            claims: vec![],
            ip: None,
            build: "1.0.0".into(),
        }
    }

    fn progress() -> Arc<watch::Sender<JoinProgress>> {
        Arc::new(watch::channel(JoinProgress::Checking).0)
    }

    #[tokio::test]
    async fn accept_and_deny() {
        let c = HookConfig::default();
        assert_eq!(
            run_connection_hook(&Fixed(Ok(HookDecision::Accept)), req(), c, progress()).await,
            HookOutcome::Accepted
        );
        let d = run_connection_hook(
            &Fixed(Ok(HookDecision::Deny(Message::text("Whitelist only")))),
            req(),
            c,
            progress(),
        )
        .await;
        assert_eq!(d, HookOutcome::Denied(Message::text("Whitelist only")));
        assert!(!d.admits());
    }

    #[tokio::test]
    async fn invalid_deny_message_still_denies() {
        let c = HookConfig::default();
        for bad in [
            Message::text(""),
            Message::text("x".repeat(513)),
            Message::text("a\u{7}b"),
            Message::Card("{}".into()),
        ] {
            let d = run_connection_hook(&Fixed(Ok(HookDecision::Deny(bad))), req(), c, progress())
                .await;
            assert_eq!(d, HookOutcome::Denied(Message::text(DEFAULT_DENY_MESSAGE)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_fails_closed_or_open() {
        let c = HookConfig::default();
        let out =
            run_connection_hook(&Slow(Duration::from_secs(21), false), req(), c, progress()).await;
        assert_eq!(
            out,
            HookOutcome::FailedClosed(HookError::TimedOut, Message::text(RETRY_MESSAGE))
        );
        let open = HookConfig {
            fail: FailPolicy::Open,
            ..c
        };
        let out = run_connection_hook(
            &Slow(Duration::from_secs(21), false),
            req(),
            open,
            progress(),
        )
        .await;
        assert_eq!(out, HookOutcome::FailedOpen(HookError::TimedOut));
        assert!(out.admits());
    }

    #[tokio::test(start_paused = true)]
    async fn deferral_extends_to_five_minutes_and_no_further() {
        let c = HookConfig::default();
        let p = progress();
        let out =
            run_connection_hook(&Slow(Duration::from_secs(200), true), req(), c, p.clone()).await;
        assert_eq!(out, HookOutcome::Accepted);
        assert_eq!(
            *p.borrow(),
            JoinProgress::Deferred(Message::text("Checking your whitelist…"))
        );
        let out =
            run_connection_hook(&Slow(Duration::from_secs(301), true), req(), c, progress()).await;
        assert_eq!(
            out,
            HookOutcome::FailedClosed(HookError::TimedOut, Message::text(RETRY_MESSAGE))
        );
    }

    #[tokio::test]
    async fn panics_and_errors_are_contained() {
        let c = HookConfig::default();
        let out = run_connection_hook(&Panics, req(), c, progress()).await;
        assert_eq!(
            out,
            HookOutcome::FailedClosed(HookError::Aborted, Message::text(RETRY_MESSAGE))
        );
        let out = run_connection_hook(
            &Fixed(Err(HookError::Failed("db down".into()))),
            req(),
            c,
            progress(),
        )
        .await;
        assert!(matches!(
            out,
            HookOutcome::FailedClosed(HookError::Failed(_), _)
        ));
    }

    /// P1 (wave 5): "no hook configured" is not a failure of a configured hook: it admits under both policies,
    /// while a configured hook that fails still meets the fail policy.
    #[tokio::test]
    async fn an_unconfigured_hook_admits_and_a_failing_configured_hook_meets_the_fail_policy() {
        for fail in [FailPolicy::Closed, FailPolicy::Open] {
            let c = HookConfig {
                fail,
                ..HookConfig::default()
            };
            let out =
                run_connection_hook(&Fixed(Err(HookError::NotConfigured)), req(), c, progress())
                    .await;
            assert_eq!(out, HookOutcome::NotConfigured);
            assert!(out.admits());
        }
        let out = run_connection_hook(
            &Fixed(Err(HookError::Failed(
                "no connection.request handler answered".into(),
            ))),
            req(),
            HookConfig::default(),
            progress(),
        )
        .await;
        assert_eq!(
            out,
            HookOutcome::FailedClosed(
                HookError::Failed("no connection.request handler answered".into()),
                Message::text(RETRY_MESSAGE)
            )
        );
        assert!(!out.admits());
    }

    #[test]
    fn message_rules() {
        assert!(Message::text("Line 1\nLine 2\tTabbed").validate().is_ok());
        assert_eq!(Message::text("x".repeat(512)).validate(), Ok(()));
        assert_eq!(
            Message::text("x".repeat(513)).validate(),
            Err(MessageError::Length)
        );
        assert_eq!(
            Message::text("\u{1b}[31m").validate(),
            Err(MessageError::Control)
        );
        assert_eq!(
            Message::Card("{}".into()).validate(),
            Err(MessageError::CardsUnsupported)
        );
    }
}
