// SPDX-License-Identifier: MIT OR Apache-2.0
//! Synthetic natives and the consent prompt of the mock adapter (ADR-0005 §9 natives placeholder, v1.1 natives file
//! and consent entries; ADR-0006 §7 safety classes; contracts §5.12).
//!
//! The natives file (`natives/mock-synthetic.json`, [INVENTED] data with provenance tags) lists one native per safety
//! class so the client ceiling is exercised on every class. Natives of the never-tier classes (file system, network,
//! online services, save data, telemetry, process, unclassified) do nothing except count the call: a correct client
//! core never lets script code reach them, and `mock.forbidden_calls` lets a test prove that.
//!
//! The consent prompt is a scripted stand-in for the adapter's topmost prompt: `consent=grant|deny|pending|none` decides
//! every prompt after `consent_after_ms` of adapter time (`none`: the instance cannot prompt). A real adapter ignores
//! input for 500 ms; the mock can be configured to answer sooner, so tests can check that the core refuses such
//! grants.

use std::collections::BTreeMap;

use crate::abi::*;
use crate::config::ConsentMode;

/// The natives file (ADR-0006 §7), static for the library's lifetime.
pub const NATIVES_FILE: &str = include_str!("../natives/mock-synthetic.json");

/// `mock.echo` (pure): returns its argument.
pub const NATIVE_ECHO: u64 = 1;
/// `mock.entity_count` (world-read): the live entity count as I64.
pub const NATIVE_ENTITY_COUNT: u64 = 2;
/// Last id of the "always" and "grantable" demo natives (3 hud .. 9 player-control).
const LAST_PERMITTED_DEMO: u64 = 9;
/// First and last id of the never-tier natives (10 file-system .. 16 unclassified).
const FIRST_FORBIDDEN: u64 = 10;
const LAST_FORBIDDEN: u64 = 16;
/// `mock.forbidden_calls` (world-read): how often a never-tier native was invoked on this instance.
pub const NATIVE_FORBIDDEN_CALLS: u64 = 17;
/// `mock.consent_indicator` (world-read): the last `consent_indicator` mask.
pub const NATIVE_CONSENT_INDICATOR: u64 = 18;
/// `mock.consent_prompts` (world-read): prompts shown on this instance.
pub const NATIVE_CONSENT_PROMPTS: u64 = 19;
/// `mock.calls` (world-read): invocations of the native whose id is the I64 argument.
pub const NATIVE_CALLS: u64 = 20;
/// Panics on purpose when the config sets `allow_debug_panic=1` (fault-injection tests). Not in the natives file, so
/// script code can never name it.
pub const NATIVE_DEBUG_PANIC: u64 = 0xFFFF_0001;

/// Most prompts the mock keeps open [INVENTED].
pub const MAX_OPEN_PROMPTS: usize = 16;

/// What a native call does, decided before any instance borrow is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeAction {
    /// Return the first argument.
    Echo,
    /// Return the live entity count.
    EntityCount,
    /// A permitted demo native without effect.
    Noop,
    /// A never-tier native: counted, no effect.
    Forbidden,
    /// Read a counter.
    Counter(u64),
    /// Calls of another native.
    Calls,
    /// The fault-injection native.
    DebugPanic,
}

/// Classify a native id.
pub fn action(id: u64) -> Option<NativeAction> {
    Some(match id {
        NATIVE_ECHO => NativeAction::Echo,
        NATIVE_ENTITY_COUNT => NativeAction::EntityCount,
        3..=LAST_PERMITTED_DEMO => NativeAction::Noop,
        FIRST_FORBIDDEN..=LAST_FORBIDDEN => NativeAction::Forbidden,
        NATIVE_FORBIDDEN_CALLS | NATIVE_CONSENT_INDICATOR | NATIVE_CONSENT_PROMPTS => {
            NativeAction::Counter(id)
        }
        NATIVE_CALLS => NativeAction::Calls,
        NATIVE_DEBUG_PANIC => NativeAction::DebugPanic,
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy)]
struct Prompt {
    shown_us: u64,
}

/// Per-instance counters and the open consent prompts.
#[derive(Debug, Default)]
pub struct NativeState {
    calls: BTreeMap<u64, u64>,
    forbidden: u64,
    indicator: u32,
    prompts_shown: u64,
    next_ticket: u64,
    open: BTreeMap<u64, Prompt>,
}

impl NativeState {
    /// Count one call of `id`.
    pub fn count(&mut self, id: u64) {
        let c = self.calls.entry(id).or_insert(0);
        *c = c.saturating_add(1);
        if (FIRST_FORBIDDEN..=LAST_FORBIDDEN).contains(&id) {
            self.forbidden = self.forbidden.saturating_add(1);
        }
    }

    /// Calls of `id` so far.
    pub fn calls(&self, id: u64) -> u64 {
        self.calls.get(&id).copied().unwrap_or(0)
    }

    /// A counter native's value.
    pub fn counter(&self, id: u64) -> u64 {
        match id {
            NATIVE_FORBIDDEN_CALLS => self.forbidden,
            NATIVE_CONSENT_INDICATOR => u64::from(self.indicator),
            NATIVE_CONSENT_PROMPTS => self.prompts_shown,
            _ => 0,
        }
    }

    /// Record the indicator mask.
    pub fn set_indicator(&mut self, mask: u32) {
        self.indicator = mask;
    }

    /// Show a prompt at adapter time `now_us`; `None` when too many are open.
    pub fn prompt(&mut self, now_us: u64) -> Option<u64> {
        if self.open.len() >= MAX_OPEN_PROMPTS {
            return None;
        }
        self.next_ticket = self.next_ticket.saturating_add(1);
        let t = self.next_ticket;
        self.open.insert(t, Prompt { shown_us: now_us });
        self.prompts_shown = self.prompts_shown.saturating_add(1);
        Some(t)
    }

    /// Poll a prompt at adapter time `now_us`: `None` for an unknown ticket, else `(state, decided_after_us)`. A final
    /// answer forgets the ticket.
    pub fn poll(
        &mut self,
        ticket: u64,
        now_us: u64,
        mode: ConsentMode,
        after_ms: u32,
    ) -> Option<(vn_consent_state, u64)> {
        let p = *self.open.get(&ticket)?;
        let waited = now_us.saturating_sub(p.shown_us);
        let after_us = u64::from(after_ms).saturating_mul(1000);
        let decided = match mode {
            ConsentMode::Pending | ConsentMode::None => None,
            _ if waited < after_us => None,
            ConsentMode::Grant => Some(VN_CONSENT_GRANTED),
            ConsentMode::Deny => Some(VN_CONSENT_DENIED),
        };
        match decided {
            None => Some((VN_CONSENT_PENDING, 0)),
            Some(state) => {
                self.open.remove(&ticket);
                Some((state, after_us))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_natives_file_parses_and_names_every_class() {
        let v: serde_json::Value = serde_json::from_str(NATIVES_FILE).unwrap();
        let natives = v["natives"].as_array().unwrap();
        let classes: std::collections::BTreeSet<&str> = natives
            .iter()
            .map(|n| n["class"].as_str().unwrap())
            .collect();
        for c in [
            "pure",
            "world-read",
            "world-local",
            "hud",
            "camera",
            "audio",
            "input-local",
            "world-owned-write",
            "player-control",
            "file-system",
            "network",
            "online-services",
            "save-data",
            "telemetry",
            "process",
        ] {
            assert!(classes.contains(c), "{c} missing");
        }
        for n in natives {
            let id = n["id"].as_u64().unwrap();
            assert!(action(id).is_some(), "native {id} has no implementation");
            assert_ne!(id, NATIVE_DEBUG_PANIC, "the fault native is never listed");
        }
    }

    #[test]
    fn prompts_decide_after_the_configured_delay() {
        let mut s = NativeState::default();
        let t = s.prompt(1_000).unwrap();
        assert_eq!(
            s.poll(t, 400_000, ConsentMode::Grant, 600),
            Some((VN_CONSENT_PENDING, 0))
        );
        assert_eq!(
            s.poll(t, 601_000, ConsentMode::Grant, 600),
            Some((VN_CONSENT_GRANTED, 600_000))
        );
        assert_eq!(s.poll(t, 700_000, ConsentMode::Grant, 600), None);
        let t = s.prompt(0).unwrap();
        assert_eq!(
            s.poll(t, 10_000_000, ConsentMode::Pending, 0),
            Some((VN_CONSENT_PENDING, 0))
        );
        assert_eq!(s.counter(NATIVE_CONSENT_PROMPTS), 2);
    }

    #[test]
    fn forbidden_calls_are_counted() {
        let mut s = NativeState::default();
        s.count(1);
        s.count(11);
        s.count(16);
        assert_eq!(s.counter(NATIVE_FORBIDDEN_CALLS), 2);
        assert_eq!(s.calls(11), 1);
        assert_eq!(s.calls(2), 0);
    }
}
