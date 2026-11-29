// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client capability ceiling and native safety classes (contracts §5.12, ADR-0004 §h, ADR-0006 §7).
//!
//! The ceiling is compiled into `vn-client-core` and raised only by a project release; server-supplied code can never
//! exceed it. Natives come per adapter build with a safety class each; GTA VI natives are `[UNKNOWN]` (Q-005), so the
//! classes are `[INVENTED]` until ADR-0005 assigns natives, and the mock adapter's natives file covers every class.
//!
//! | Tier | Contents |
//! |---|---|
//! | always | UI, local input, local entities (quota), replicated reads, typed net events, per-world storage ≤1 MB; natives `pure`, `world-read`, `world-local`, `hud`, `camera`, `audio`, `input-local` |
//! | grantable | `world-owned-write`, `player-control`, `ui.web` |
//! | consent-gated | microphone, clipboard, open-URL, screen capture (≤30 days per world, resource, capability; never in `dev` worlds) |
//! | never | raw invoke, `file-system`, `network`, `online-services`, `save-data`, `telemetry`, `process`, `unclassified` |

use core::time::Duration;
use std::collections::BTreeMap;

use vn_types::{ResourceId, WorldId};

use crate::capability::{Capability, EffectiveCaps};
use crate::limits::CONSENT_MAX_AGE;

/// A native's safety class (ADR-0006 §7, `[INVENTED]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeClass {
    /// No side effects.
    Pure,
    /// Reads world state.
    WorldRead,
    /// Changes local-only world state.
    WorldLocal,
    /// HUD.
    Hud,
    /// Camera.
    Camera,
    /// Audio.
    Audio,
    /// Local input.
    InputLocal,
    /// Writes entities this client owns.
    WorldOwnedWrite,
    /// Controls the local player.
    PlayerControl,
    /// File system.
    FileSystem,
    /// Network.
    Network,
    /// Online, account or social services.
    OnlineServices,
    /// Save data.
    SaveData,
    /// Telemetry.
    Telemetry,
    /// Processes.
    Process,
    /// Not classified.
    Unclassified,
}

impl NativeClass {
    /// Parses the natives-file class name; unknown names are `unclassified` (fail closed).
    pub fn parse(s: &str) -> Self {
        match s {
            "pure" => NativeClass::Pure,
            "world-read" => NativeClass::WorldRead,
            "world-local" => NativeClass::WorldLocal,
            "hud" => NativeClass::Hud,
            "camera" => NativeClass::Camera,
            "audio" => NativeClass::Audio,
            "input-local" => NativeClass::InputLocal,
            "world-owned-write" => NativeClass::WorldOwnedWrite,
            "player-control" => NativeClass::PlayerControl,
            "file-system" => NativeClass::FileSystem,
            "network" => NativeClass::Network,
            "online-services" => NativeClass::OnlineServices,
            "save-data" => NativeClass::SaveData,
            "telemetry" => NativeClass::Telemetry,
            "process" => NativeClass::Process,
            _ => NativeClass::Unclassified,
        }
    }
}

/// The ceiling tier of a native class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeilingTier {
    /// Always available on the client.
    Always,
    /// Available when the world grants this capability.
    Grantable(Capability),
    /// Never available: dropped from the client world, so server-supplied code cannot name it.
    Never,
}

/// The compiled-in client ceiling for natives.
pub const fn native_tier(class: NativeClass) -> CeilingTier {
    match class {
        NativeClass::Pure
        | NativeClass::WorldRead
        | NativeClass::WorldLocal
        | NativeClass::Hud
        | NativeClass::Camera
        | NativeClass::Audio
        | NativeClass::InputLocal => CeilingTier::Always,
        NativeClass::WorldOwnedWrite => CeilingTier::Grantable(Capability::WorldOwnedWrite),
        NativeClass::PlayerControl => CeilingTier::Grantable(Capability::PlayerControl),
        NativeClass::FileSystem
        | NativeClass::Network
        | NativeClass::OnlineServices
        | NativeClass::SaveData
        | NativeClass::Telemetry
        | NativeClass::Process
        | NativeClass::Unclassified => CeilingTier::Never,
    }
}

/// The thread a native must run on (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeThread {
    /// The game thread (the adapter safe point).
    Game,
    /// Any thread.
    Any,
}

/// One native from an adapter's natives file (TODO(M2-idl): `vn-idl` turns the file into `vn:game-<adapter>@<build>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDecl {
    /// Script-visible name.
    pub name: String,
    /// The adapter's id or hash, if any.
    pub id: Option<u64>,
    /// Safety class.
    pub class: NativeClass,
    /// Thread rule.
    pub thread: NativeThread,
}

/// The natives a client VM may bind, after the ceiling and the resource's grants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeTable {
    allowed: BTreeMap<String, NativeDecl>,
    dropped_never: usize,
    dropped_ungranted: usize,
}

impl NativeTable {
    /// Filters an adapter's natives for one resource: never-classes are dropped outright, grantable ones need the
    /// grant (contracts §5.12). The raw-invoke surface does not exist here at all (dev client builds only).
    pub fn filter(decls: &[NativeDecl], caps: &EffectiveCaps) -> Self {
        let mut t = NativeTable::default();
        for d in decls {
            match native_tier(d.class) {
                CeilingTier::Always => {
                    t.allowed.insert(d.name.clone(), d.clone());
                }
                CeilingTier::Grantable(cap) if caps.has(&cap) => {
                    t.allowed.insert(d.name.clone(), d.clone());
                }
                CeilingTier::Grantable(_) => {
                    t.dropped_ungranted = t.dropped_ungranted.saturating_add(1)
                }
                CeilingTier::Never => t.dropped_never = t.dropped_never.saturating_add(1),
            }
        }
        t
    }
    /// A bound native by name.
    pub fn get(&self, name: &str) -> Option<&NativeDecl> {
        self.allowed.get(name)
    }
    /// Bound natives.
    pub fn len(&self) -> usize {
        self.allowed.len()
    }
    /// Whether none are bound.
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
    /// Natives dropped by the never-tier.
    pub fn dropped_never(&self) -> usize {
        self.dropped_never
    }
    /// Natives dropped for a missing grant.
    pub fn dropped_ungranted(&self) -> usize {
        self.dropped_ungranted
    }
}

/// Consent records for consent-gated client capabilities (contracts §5.12): ≤30 days per (world, resource,
/// capability), never for `dev` worlds. The prompt itself (topmost, 500 ms input ignore, deliberate confirm, dimmed
/// script UI, indicator) belongs to the client core UI.
#[derive(Debug, Clone, Default)]
pub struct ConsentLedger {
    granted: BTreeMap<(WorldId, ResourceId, String), Duration>,
}

impl ConsentLedger {
    /// Records the player's consent at wall time `now` (since the Unix epoch). Refused for dev worlds and for
    /// capabilities that are not consent-gated.
    pub fn grant(
        &mut self,
        world: WorldId,
        dev_world: bool,
        resource: &ResourceId,
        cap: &Capability,
        now: Duration,
    ) -> bool {
        if dev_world || !cap.is_consent_gated() {
            return false;
        }
        self.granted
            .insert((world, resource.clone(), cap.to_string()), now);
        true
    }
    /// Whether a consent is current.
    pub fn is_current(
        &self,
        world: WorldId,
        dev_world: bool,
        resource: &ResourceId,
        cap: &Capability,
        now: Duration,
    ) -> bool {
        if dev_world {
            return false;
        }
        self.granted
            .get(&(world, resource.clone(), cap.to_string()))
            .is_some_and(|t| now.saturating_sub(*t) <= CONSENT_MAX_AGE)
    }
    /// Withdraws a consent.
    pub fn revoke(&mut self, world: WorldId, resource: &ResourceId, cap: &Capability) {
        self.granted
            .remove(&(world, resource.clone(), cap.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::side::Side;

    fn decl(name: &str, class: &str) -> NativeDecl {
        NativeDecl {
            name: name.into(),
            id: None,
            class: NativeClass::parse(class),
            thread: NativeThread::Game,
        }
    }

    #[test]
    fn ceiling_filters_natives() {
        let all = [
            decl("vec_len", "pure"),
            decl("get_pos", "world-read"),
            decl("set_owned_vel", "world-owned-write"),
            decl("warp_player", "player-control"),
            decl("read_file", "file-system"),
            decl("open_socket", "network"),
            decl("friends", "online-services"),
            decl("save", "save-data"),
            decl("track", "telemetry"),
            decl("spawn_proc", "process"),
            decl("mystery", "something-new"),
        ];
        let none = EffectiveCaps::none(Side::Client);
        let t = NativeTable::filter(&all, &none);
        assert_eq!(t.len(), 2);
        assert_eq!(t.dropped_never(), 7);
        assert_eq!(t.dropped_ungranted(), 2);
        assert!(t.get("read_file").is_none());
        let granted = EffectiveCaps::from_caps(Side::Client, [Capability::PlayerControl]);
        let t = NativeTable::filter(&all, &granted);
        assert!(t.get("warp_player").is_some());
        assert!(t.get("set_owned_vel").is_none());
        assert!(t.get("mystery").is_none(), "unknown classes fail closed");
    }

    #[test]
    fn consent_expires_and_never_applies_to_dev_worlds() {
        let mut l = ConsentLedger::default();
        let w = WorldId::new(7);
        let r = ResourceId::new("voice-chat").unwrap();
        let day = Duration::from_secs(86_400);
        assert!(!l.grant(w, true, &r, &Capability::Microphone, day));
        assert!(!l.grant(w, false, &r, &Capability::Kv, day));
        assert!(l.grant(w, false, &r, &Capability::Microphone, day));
        assert!(l.is_current(w, false, &r, &Capability::Microphone, day * 30));
        assert!(!l.is_current(w, false, &r, &Capability::Microphone, day * 32));
        assert!(!l.is_current(w, true, &r, &Capability::Microphone, day));
        assert!(!l.is_current(w, false, &r, &Capability::Clipboard, day));
    }
}
