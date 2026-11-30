// SPDX-License-Identifier: MIT OR Apache-2.0
//! Consent prompts for consent-gated client capabilities (contracts §5.12, ADR-0004 §h): microphone, clipboard,
//! open-URL and screen capture.
//!
//! A consent-gated capability is bound to a resource only when the operator approved it **and** the player
//! consented: either a current record in the runtime's [`ConsentLedger`] (≤ 30 days per world, resource and capability)
//! or a fresh prompt the adapter shows through its v1.1 consent entries (topmost, 500 ms input ignore, deliberate
//! confirm, script UI dimmed, indicator). The core adds its own checks on top of the adapter's:
//!
//! - never on dev worlds (the ledger refuses them; nothing is prompted);
//! - one prompt at a time, in request order (no stacked prompts a click could confirm in bulk);
//! - a grant decided less than [`MIN_DECISION`] after the prompt appeared, by the adapter's measure **or** by the
//!   core's frame clock, counts as a refusal (the prompt must ignore input for its first 500 ms);
//! - an adapter that cannot prompt, an adapter error, an unknown state or [`PROMPT_TIMEOUT`] without an answer is a
//!   refusal (fail closed).
//!
//! A refused capability is removed from the resource's request before it loads, so its API never resolves.

use core::time::Duration;
use std::collections::VecDeque;

use vn_runtime_core::capability::Capability;
use vn_runtime_core::ceiling::ConsentLedger;
use vn_types::{ResourceId, WorldId};

use crate::abi::VN_E_UNSUPPORTED;
use crate::adapter::{ConsentKind, ConsentPoll};
use crate::script::natives::AdapterSlot;

/// Shortest decision the core accepts as deliberate (contracts §5.12: 500 ms input ignore).
pub const MIN_DECISION: Duration = Duration::from_millis(500);
/// A prompt not answered within this is refused [INVENTED].
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// Most queued prompts [INVENTED].
pub const MAX_QUEUED: usize = 64;
/// Most prompts shown in one session [INVENTED]: a server listing many resources that each ask for a consent-gated
/// capability must not wear the player down with a long series of prompts (prompt fatigue); the rest are refused
/// without a prompt.
pub const MAX_PROMPTS_PER_SESSION: u32 = 8;

/// The prompt kind of a consent-gated capability.
pub fn kind_of(cap: &Capability) -> Option<ConsentKind> {
    Some(match cap {
        Capability::Microphone => ConsentKind::Microphone,
        Capability::Clipboard => ConsentKind::Clipboard,
        Capability::OpenUrl => ConsentKind::OpenUrl,
        Capability::ScreenCapture => ConsentKind::ScreenCapture,
        _ => return None,
    })
}

/// Why a consent-gated capability was not granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Dev world: never granted.
    DevWorld,
    /// The adapter cannot show prompts.
    NoPrompt,
    /// The player refused (or the prompt was dismissed).
    Denied,
    /// Confirmed faster than [`MIN_DECISION`].
    TooFast,
    /// No answer within [`PROMPT_TIMEOUT`].
    Timeout,
    /// The adapter failed.
    AdapterError,
    /// Too many prompts queued.
    QueueFull,
    /// The session already showed [`MAX_PROMPTS_PER_SESSION`] prompts.
    TooManyPrompts,
}

impl Refusal {
    /// A log reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::DevWorld => "consent-gated capabilities are never granted on dev worlds",
            Refusal::NoPrompt => "this adapter cannot show consent prompts",
            Refusal::Denied => "the player refused",
            Refusal::TooFast => "confirmed within 500 ms of the prompt (not a deliberate confirm)",
            Refusal::Timeout => "the prompt was not answered in time",
            Refusal::AdapterError => "the consent prompt failed",
            Refusal::QueueFull => "too many consent prompts are pending",
            Refusal::TooManyPrompts => {
                "this session already showed the most consent prompts allowed"
            }
        }
    }
}

/// A finished decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The resource.
    pub resource: ResourceId,
    /// The capability.
    pub cap: Capability,
    /// Granted, or why not.
    pub result: Result<(), Refusal>,
}

#[derive(Debug, Clone)]
struct Ask {
    resource: ResourceId,
    cap: Capability,
    kind: ConsentKind,
}

#[derive(Debug, Clone)]
struct Active {
    ask: Ask,
    ticket: u64,
    shown_us: u64,
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConsentCounters {
    /// Prompts shown.
    pub prompts: u64,
    /// Grants (fresh or remembered).
    pub granted: u64,
    /// Refusals of any kind.
    pub refused: u64,
    /// Grants refused for being faster than [`MIN_DECISION`].
    pub too_fast: u64,
}

/// The consent state of one client core.
#[derive(Debug)]
pub struct ConsentFlow {
    world: WorldId,
    world_name: String,
    ledger: ConsentLedger,
    queue: VecDeque<Ask>,
    active: Option<Active>,
    done: Vec<Decision>,
    session_prompts: u32,
    /// Counters.
    pub counters: ConsentCounters,
}

impl ConsentFlow {
    /// A flow for one world.
    pub fn new(world: WorldId, world_name: &str) -> Self {
        Self {
            world,
            world_name: world_name.chars().take(64).collect(),
            ledger: ConsentLedger::default(),
            queue: VecDeque::new(),
            active: None,
            done: Vec::new(),
            session_prompts: 0,
            counters: ConsentCounters::default(),
        }
    }

    /// Ask for `cap` on behalf of `resource`. Remembered consent and dev worlds decide at once; otherwise a prompt is
    /// queued and decided by later [`ConsentFlow::step`]s.
    pub fn request(
        &mut self,
        resource: &ResourceId,
        cap: &Capability,
        dev_world: bool,
        wall: Duration,
    ) {
        let decide = |r| Decision {
            resource: resource.clone(),
            cap: cap.clone(),
            result: r,
        };
        let Some(kind) = kind_of(cap) else {
            return;
        };
        if dev_world {
            self.counters.refused = self.counters.refused.saturating_add(1);
            self.done.push(decide(Err(Refusal::DevWorld)));
            return;
        }
        if self
            .ledger
            .is_current(self.world, false, resource, cap, wall)
        {
            self.counters.granted = self.counters.granted.saturating_add(1);
            self.done.push(decide(Ok(())));
            return;
        }
        if self.queue.len() >= MAX_QUEUED {
            self.counters.refused = self.counters.refused.saturating_add(1);
            self.done.push(decide(Err(Refusal::QueueFull)));
            return;
        }
        self.queue.push_back(Ask {
            resource: resource.clone(),
            cap: cap.clone(),
            kind,
        });
    }

    /// A new session starts: its prompt allowance is fresh, nothing of the old one is pending.
    pub fn new_session(&mut self) {
        self.queue.clear();
        self.active = None;
        self.done.clear();
        self.session_prompts = 0;
    }

    /// Drop every pending ask of `resource` (it was unloaded or replaced).
    pub fn forget(&mut self, resource: &ResourceId) {
        self.queue.retain(|a| &a.resource != resource);
        if self
            .active
            .as_ref()
            .is_some_and(|a| &a.ask.resource == resource)
        {
            // The adapter keeps showing it; a later answer is ignored (the ticket is forgotten).
            self.active = None;
        }
    }

    /// Advance at the safe point (adapter frame time `now_us`, wall clock `wall`). Returns decisions made so far.
    pub fn step(&mut self, slot: &AdapterSlot, now_us: u64, wall: Duration) -> Vec<Decision> {
        if let Some(a) = self.active.take() {
            let waited = Duration::from_micros(now_us.saturating_sub(a.shown_us));
            match slot.with(|ad| ad.consent_poll(a.ticket)) {
                Ok(ConsentPoll::Pending) if waited >= PROMPT_TIMEOUT => {
                    self.finish(a.ask, Err(Refusal::Timeout), wall);
                }
                Ok(ConsentPoll::Pending) => self.active = Some(a),
                Ok(ConsentPoll::Granted { after_us }) => {
                    let measured = Duration::from_micros(after_us).min(waited);
                    if measured < MIN_DECISION {
                        self.counters.too_fast = self.counters.too_fast.saturating_add(1);
                        self.finish(a.ask, Err(Refusal::TooFast), wall);
                    } else {
                        self.finish(a.ask, Ok(()), wall);
                    }
                }
                Ok(ConsentPoll::Denied) => self.finish(a.ask, Err(Refusal::Denied), wall),
                Err(_) => self.finish(a.ask, Err(Refusal::AdapterError), wall),
            }
        }
        while self.active.is_none()
            && self.session_prompts >= MAX_PROMPTS_PER_SESSION
            && let Some(ask) = self.queue.pop_front()
        {
            self.finish(ask, Err(Refusal::TooManyPrompts), wall);
        }
        if self.active.is_none()
            && let Some(ask) = self.queue.pop_front()
        {
            let (world, name) = (self.world.get(), self.world_name.clone());
            match slot.with(|ad| ad.consent_prompt(ask.kind, world, ask.resource.as_str(), &name)) {
                Ok(ticket) => {
                    self.counters.prompts = self.counters.prompts.saturating_add(1);
                    self.session_prompts = self.session_prompts.saturating_add(1);
                    self.active = Some(Active {
                        ask,
                        ticket,
                        shown_us: now_us,
                    });
                }
                Err(e) if e.0 == VN_E_UNSUPPORTED => self.finish(ask, Err(Refusal::NoPrompt), wall),
                Err(_) => self.finish(ask, Err(Refusal::AdapterError), wall),
            }
        }
        std::mem::take(&mut self.done)
    }

    fn finish(&mut self, ask: Ask, result: Result<(), Refusal>, wall: Duration) {
        match result {
            Ok(()) => {
                self.ledger
                    .grant(self.world, false, &ask.resource, &ask.cap, wall);
                self.counters.granted = self.counters.granted.saturating_add(1);
            }
            Err(_) => self.counters.refused = self.counters.refused.saturating_add(1),
        }
        self.done.push(Decision {
            resource: ask.resource,
            cap: ask.cap,
            result,
        });
    }

    /// Whether a prompt is up or queued for `resource`.
    pub fn pending_for(&self, resource: &ResourceId) -> bool {
        self.queue.iter().any(|a| &a.resource == resource)
            || self
                .active
                .as_ref()
                .is_some_and(|a| &a.ask.resource == resource)
    }
}
