// SPDX-License-Identifier: MIT OR Apache-2.0
//! Parser for the mock adapter's `create_info.config` text (ADR-0005 §5): `key=value;key=value`.
//!
//! Strict: unknown keys and out-of-range values are refused, so a typo in a test scenario fails loudly instead of
//! running a different scenario. Every bound here is an `[INVENTED]` mock limit, not a game fact.

use crate::world::{Scenario, Vec3};

/// Most vn-mockworld agents a `world=` instance simulates [INVENTED].
pub const MAX_WORLD_AGENTS: u32 = 64;

/// Longest accepted config text.
pub const MAX_CONFIG_LEN: usize = 1024;
/// Most entities one mock instance holds (spawned + local player) [INVENTED].
pub const MAX_ENTITIES_LIMIT: u32 = 65_536;
/// Largest |coordinate| the mock accepts (m) [INVENTED; the synthetic map is 16 km wide].
pub const MAX_COORD: f32 = 8_192.0;
/// Fastest scripted local-player speed (m/s) [INVENTED].
pub const MAX_SPEED: f32 = 500.0;

/// Longest scripted consent delay (ms) [INVENTED].
pub const MAX_CONSENT_AFTER_MS: u32 = 600_000;

/// How the mock answers consent prompts (`consent=`; v1.1 consent entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentMode {
    /// Grant every prompt after `consent_after_ms`.
    Grant,
    /// Deny every prompt after `consent_after_ms` (the default: fail closed).
    Deny,
    /// Never answer.
    Pending,
    /// The instance cannot show a prompt (`consent_prompt` returns `VN_E_UNSUPPORTED`).
    None,
}

impl ConsentMode {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "grant" => ConsentMode::Grant,
            "deny" => ConsentMode::Deny,
            "pending" => ConsentMode::Pending,
            "none" => ConsentMode::None,
            _ => return None,
        })
    }
}

/// Parsed configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct MockConfig {
    /// How the local player moves.
    pub scenario: Scenario,
    /// Scripted speed (m/s).
    pub speed: f32,
    /// Circle radius (m).
    pub radius: f32,
    /// Local player spawn point.
    pub spawn: Vec3,
    /// Entity cap including the local player.
    pub max_entities: u32,
    /// Lets native `mock.debug_panic` panic on purpose (fault-injection tests).
    pub allow_debug_panic: bool,
    /// Wander: seconds between heading changes.
    pub wander_period_s: f32,
    /// Drive the local player from agent 0 of a vn-mockworld scenario over the built-in synthetic map
    /// (`world=walk|drive|fly|crowd-gather|mixed`); overrides `scenario` and `spawn`.
    pub world: Option<vn_mockworld::Scenario>,
    /// Agents in the vn-mockworld instance (`world_agents`, 1..=64).
    pub world_agents: u32,
    /// How consent prompts are answered (`consent=grant|deny|pending|none`).
    pub consent: ConsentMode,
    /// Adapter time (ms) after which a prompt is answered (`consent_after_ms`; a real prompt ignores input for 500).
    pub consent_after_ms: u32,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            scenario: Scenario::Idle,
            speed: 3.0,
            radius: 20.0,
            spawn: Vec3::ZERO,
            max_entities: 4096,
            allow_debug_panic: false,
            wander_period_s: 2.0,
            world: None,
            world_agents: 1,
            consent: ConsentMode::Deny,
            consent_after_ms: 600,
        }
    }
}

/// Why a config was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

fn parse_f32(key: &str, v: &str, min: f32, max: f32) -> Result<f32, ConfigError> {
    let x: f32 = v
        .trim()
        .parse()
        .map_err(|_| ConfigError(format!("{key}: not a number: {v:?}")))?;
    if !x.is_finite() || x < min || x > max {
        return Err(ConfigError(format!("{key}: {x} outside {min}..={max}")));
    }
    Ok(x)
}

fn parse_vec3(key: &str, v: &str) -> Result<Vec3, ConfigError> {
    let mut it = v.split(',');
    let mut next = || -> Result<f32, ConfigError> {
        let part = it
            .next()
            .ok_or_else(|| ConfigError(format!("{key}: expected x,y,z")))?;
        parse_f32(key, part, -MAX_COORD, MAX_COORD)
    };
    let (x, y, z) = (next()?, next()?, next()?);
    if it.next().is_some() {
        return Err(ConfigError(format!("{key}: expected exactly x,y,z")));
    }
    Ok(Vec3 { x, y, z })
}

fn parse_bool(key: &str, v: &str) -> Result<bool, ConfigError> {
    match v.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(ConfigError(format!(
            "{key}: expected 0/1/true/false, got {other:?}"
        ))),
    }
}

/// Parse `text`. Empty text yields the defaults.
pub fn parse(text: &str) -> Result<MockConfig, ConfigError> {
    if text.len() > MAX_CONFIG_LEN {
        return Err(ConfigError(format!(
            "config longer than {MAX_CONFIG_LEN} bytes"
        )));
    }
    let mut cfg = MockConfig::default();
    for item in text.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| ConfigError(format!("expected key=value, got {item:?}")))?;
        let key = key.trim();
        match key {
            "scenario" => {
                cfg.scenario = Scenario::parse(value.trim())
                    .ok_or_else(|| ConfigError(format!("scenario: unknown {value:?}")))?;
            }
            "speed" => cfg.speed = parse_f32(key, value, 0.0, MAX_SPEED)?,
            "radius" => cfg.radius = parse_f32(key, value, 0.5, MAX_COORD)?,
            "spawn" => cfg.spawn = parse_vec3(key, value)?,
            "max_entities" => {
                let n: u32 = value
                    .trim()
                    .parse()
                    .map_err(|_| ConfigError(format!("max_entities: not an integer: {value:?}")))?;
                if !(1..=MAX_ENTITIES_LIMIT).contains(&n) {
                    return Err(ConfigError(format!(
                        "max_entities: {n} outside 1..={MAX_ENTITIES_LIMIT}"
                    )));
                }
                cfg.max_entities = n;
            }
            "allow_debug_panic" => cfg.allow_debug_panic = parse_bool(key, value)?,
            "wander_period" => cfg.wander_period_s = parse_f32(key, value, 0.1, 3600.0)?,
            "world" => {
                let sc = value
                    .trim()
                    .parse::<vn_mockworld::Scenario>()
                    .map_err(|e| ConfigError(format!("world: {e}")))?;
                cfg.world = Some(sc);
            }
            "world_agents" => {
                let n: u32 = value
                    .trim()
                    .parse()
                    .map_err(|_| ConfigError(format!("world_agents: not an integer: {value:?}")))?;
                if !(1..=MAX_WORLD_AGENTS).contains(&n) {
                    return Err(ConfigError(format!(
                        "world_agents: {n} outside 1..={MAX_WORLD_AGENTS}"
                    )));
                }
                cfg.world_agents = n;
            }
            "consent" => {
                cfg.consent = ConsentMode::parse(value.trim())
                    .ok_or_else(|| ConfigError(format!("consent: unknown {value:?}")))?;
            }
            "consent_after_ms" => {
                let n: u32 = value.trim().parse().map_err(|_| {
                    ConfigError(format!("consent_after_ms: not an integer: {value:?}"))
                })?;
                if n > MAX_CONSENT_AFTER_MS {
                    return Err(ConfigError(format!(
                        "consent_after_ms: {n} above {MAX_CONSENT_AFTER_MS}"
                    )));
                }
                cfg.consent_after_ms = n;
            }
            other => return Err(ConfigError(format!("unknown key {other:?}"))),
        }
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn defaults_and_values() {
        assert_eq!(parse("").unwrap(), MockConfig::default());
        let c = parse(
            "scenario=circle; speed=4.5;radius=10;spawn=1,2,3;max_entities=8;allow_debug_panic=1",
        )
        .unwrap();
        assert_eq!(c.scenario, Scenario::Circle);
        assert_eq!(c.speed, 4.5);
        assert_eq!(c.radius, 10.0);
        assert_eq!(
            c.spawn,
            Vec3 {
                x: 1.0,
                y: 2.0,
                z: 3.0
            }
        );
        assert_eq!(c.max_entities, 8);
        assert!(c.allow_debug_panic);
        let w = parse("world=walk;world_agents=3").unwrap();
        assert_eq!(w.world, Some(vn_mockworld::Scenario::Walk));
        assert_eq!(w.world_agents, 3);
        assert_eq!(MockConfig::default().consent, ConsentMode::Deny);
        let c = parse("consent=grant;consent_after_ms=100").unwrap();
        assert_eq!((c.consent, c.consent_after_ms), (ConsentMode::Grant, 100));
    }

    #[test]
    fn refuses_bad_input() {
        for bad in [
            "nope",
            "colour=red",
            "speed=NaN",
            "speed=-1",
            "speed=inf",
            "spawn=1,2",
            "spawn=1,2,3,4",
            "max_entities=0",
            "max_entities=99999999",
            "scenario=fly",
            "allow_debug_panic=maybe",
            "world=teleport",
            "world_agents=0",
            "world_agents=65",
            "consent=yes",
            "consent_after_ms=-1",
            "consent_after_ms=600001",
        ] {
            assert!(parse(bad).is_err(), "{bad} should be refused");
        }
        assert!(parse(&"a".repeat(MAX_CONFIG_LEN + 1)).is_err());
    }

    proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let _ = parse(&s);
        }
    }
}
