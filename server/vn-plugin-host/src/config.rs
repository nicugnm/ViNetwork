// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the operator approved: plugin manifests, pinned images, isolation, `plugin:` grants and the host's limits
//! (ADR-0001 rev 4 §2, contracts §5.3 P8, §5.12).
//!
//! Parsing world config into these types is the integrator's job (vn-server); this module only validates them.
//! The manifest's DSSE signature (RFC 8785 canonical form) and SBOM are checked before these values exist and are
//! not part of this crate yet.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

/// How a plugin runs (`plugin.isolation`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Isolation {
    /// In a plugin-host worker child, over IPC (the default).
    #[default]
    Process,
    /// In the host's own process: an explicit opt-in, "full trust", refused for plugins that declare secrets,
    /// egress or `net.direct` (ADR-0001 §2). Logged as a warning at load.
    InProcess,
}

/// A shared object preloaded before the plugin (RES-13), pinned like the plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    /// Listed path.
    pub path: PathBuf,
    /// Pinned SHA-256.
    pub sha256: [u8; 32],
}

/// The plugin's signed manifest: what it provides and what it needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Plugin id (`acme-bank`): lower-case letters, digits and `-`, 1..=64 bytes.
    pub id: String,
    /// Version; the plugin's table must report the same.
    pub version: String,
    /// Interfaces it implements (`acme:bank/shop`, `vn:connect/identity-provider`); each must be in the pinned IR.
    pub provides: Vec<String>,
    /// Host interfaces it may call through `vn_host_v1.call` (`vn:connect/hooks`); every other host call is refused.
    pub host_calls: Vec<String>,
    /// Egress destinations (enforced by `egress`, listed here for the in-process rule and the monitor).
    pub egress: Vec<String>,
    /// `net.direct` destinations (enforced by the sandbox, listed here for the in-process rule).
    pub net_direct: Vec<String>,
    /// It keeps data in `data/plugins/<id>/`.
    pub data_dir: bool,
    /// It reads `secrets/plugins/<id>/`.
    pub secrets: bool,
    /// It maps executable memory after start (a JIT, libffi closures, a late `dlopen`; ADR-0013 §D3): its worker is
    /// never sealed and hosts no plugin without this flag. Takes effect only with the operator's approval of the
    /// manifest (the approved world config is that approval); `execve` stays denied either way.
    pub exec_memory: bool,
}

impl Manifest {
    /// True if the plugin needs anything that rules out in-process loading (ADR-0001 §2).
    pub fn needs_isolation(&self) -> bool {
        self.secrets || !self.egress.is_empty() || !self.net_direct.is_empty()
    }
}

/// One approved plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginSpec {
    /// The manifest.
    pub manifest: Manifest,
    /// Listed path of the shared library.
    pub path: PathBuf,
    /// Pinned SHA-256 from world config.
    pub sha256: [u8; 32],
    /// Dependencies preloaded in order.
    pub deps: Vec<Dependency>,
    /// Process (default) or in-process.
    pub isolation: Isolation,
    /// Plugins with the same group share one worker; `None` gives the plugin its own.
    pub group: Option<String>,
}

/// Why a configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A malformed plugin id.
    BadId(String),
    /// Two plugins with one id.
    Duplicate(String),
    /// A provided interface the pinned IR lacks.
    UnknownInterface(String, String),
    /// In-process loading of a plugin that needs isolation.
    InProcessRefused(String),
    /// More dependencies than a load carries.
    TooManyDeps(String),
    /// A malformed grant.
    BadGrant(String),
    /// Process-isolated plugins but no worker spawner.
    NoSpawner,
    /// A worker group mixes `exec_memory` plugins with plugins that do not declare it (ADR-0013 §D3).
    ExecMemoryShared(String),
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ConfigError::BadId(s) => write!(f, "bad plugin id `{s}`"),
            ConfigError::Duplicate(s) => write!(f, "plugin `{s}` is listed twice"),
            ConfigError::UnknownInterface(p, i) => {
                write!(f, "plugin `{p}` provides `{i}`, which is not pinned")
            }
            ConfigError::InProcessRefused(p) => write!(
                f,
                "plugin `{p}` declares secrets, egress or net.direct and cannot load in-process (ADR-0001 §2)"
            ),
            ConfigError::TooManyDeps(p) => write!(
                f,
                "plugin `{p}` has more than {} dependencies",
                vn_plugin::ipc::MAX_DEPS
            ),
            ConfigError::BadGrant(g) => write!(f, "bad grant `{g}`"),
            ConfigError::NoSpawner => f.write_str("process-isolated plugins need a worker spawner"),
            ConfigError::ExecMemoryShared(g) => write!(
                f,
                "worker group `{g}` mixes exec_memory plugins with plugins that do not declare it: an exec_memory \
                 plugin's worker is never sealed, so it gets a group of its own (ADR-0013 §D3)"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}

/// Checks a plugin id (`acme-bank`).
pub fn valid_id(s: &str) -> bool {
    is_name(s)
}

/// A resource's grant `plugin:<plugin>/<service>[#<method>]` (contracts P8); `<service>` is the interface name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Grant {
    /// Plugin id.
    pub plugin: String,
    /// Interface name (`shop` for `acme:bank/shop`).
    pub service: String,
    /// One method, or every method of the service.
    pub method: Option<String>,
}

impl core::str::FromStr for Grant {
    type Err = ConfigError;
    fn from_str(s: &str) -> Result<Grant, ConfigError> {
        let bad = || ConfigError::BadGrant(s.chars().take(128).collect());
        let rest = s.strip_prefix("plugin:").ok_or_else(bad)?;
        let (plugin, rest) = rest.split_once('/').ok_or_else(bad)?;
        let (service, method) = match rest.split_once('#') {
            Some((svc, m)) => (svc, Some(m)),
            None => (rest, None),
        };
        if !is_name(plugin) || !is_name(service) || method.is_some_and(|m| !is_name(m)) {
            return Err(bad());
        }
        Ok(Grant {
            plugin: plugin.to_string(),
            service: service.to_string(),
            method: method.map(str::to_string),
        })
    }
}

impl core::fmt::Display for Grant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "plugin:{}/{}", self.plugin, self.service)?;
        if let Some(m) = &self.method {
            write!(f, "#{m}")?;
        }
        Ok(())
    }
}

/// The world's `plugin:` grants, per resource. Nothing is granted by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    by_resource: BTreeMap<String, BTreeSet<Grant>>,
}

impl Grants {
    /// No grants.
    pub fn new() -> Grants {
        Grants::default()
    }

    /// Grants `g` to `resource`.
    pub fn grant(&mut self, resource: &str, g: Grant) {
        self.by_resource
            .entry(resource.to_string())
            .or_default()
            .insert(g);
    }

    /// Parses and grants every `plugin:` entry of `resource`'s world-config capability list (other capabilities
    /// are ignored here).
    pub fn grant_all<'a>(
        &mut self,
        resource: &str,
        caps: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ConfigError> {
        for c in caps {
            if c.starts_with("plugin:") {
                let g: Grant = c.parse()?;
                self.grant(resource, g);
            }
        }
        Ok(())
    }

    /// True if `resource` may call `plugin`'s `service#method`.
    pub fn allows(&self, resource: &str, plugin: &str, service: &str, method: &str) -> bool {
        self.by_resource.get(resource).is_some_and(|set| {
            set.iter().any(|g| {
                g.plugin == plugin
                    && g.service == service
                    && g.method.as_deref().is_none_or(|m| m == method)
            })
        })
    }

    /// Removes every grant of `resource` (it was unloaded or its approval revoked).
    pub fn revoke_all(&mut self, resource: &str) {
        self.by_resource.remove(resource);
    }
}

/// Limits and timers of the host. Every value is [INVENTED] and operator-tunable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Calls in flight per plugin; more are refused with `VN_E_LIMIT`.
    pub max_in_flight: usize,
    /// Deadline of a call that names none (the J3 hook timeout, 20 s).
    pub default_deadline: Duration,
    /// Longest deadline a caller may ask for.
    pub max_deadline: Duration,
    /// How often a worker is pinged.
    pub ping_interval: Duration,
    /// A worker that has not answered a ping for this long is killed as hung.
    pub hang_after: Duration,
    /// Time allowed for a worker's hello and each plugin's load.
    pub boot_timeout: Duration,
    /// First restart delay; doubles per consecutive crash up to `backoff_max`.
    pub backoff_min: Duration,
    /// Longest restart delay.
    pub backoff_max: Duration,
    /// This many crashes within `crash_window` fault the group until [`crate::PluginHost::reset`].
    pub crash_limit: usize,
    /// The crash-loop window.
    pub crash_window: Duration,
    /// Deliveries of one call across worker crashes (at-least-once, contracts §5.2): 2 = one retry.
    pub max_attempts: u32,
    /// Log lines per plugin per second forwarded to tracing; the rest are counted and dropped.
    pub log_per_sec: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_in_flight: 1024,
            default_deadline: Duration::from_secs(20),
            max_deadline: Duration::from_secs(300),
            ping_interval: Duration::from_millis(500),
            hang_after: Duration::from_secs(15),
            boot_timeout: Duration::from_secs(10),
            backoff_min: Duration::from_millis(250),
            backoff_max: Duration::from_secs(4),
            crash_limit: 5,
            crash_window: Duration::from_secs(60),
            max_attempts: 2,
            log_per_sec: 50,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_parse_and_scope_to_service_and_method() {
        let mut g = Grants::new();
        g.grant_all(
            "shop-ui",
            [
                "http",
                "plugin:acme-bank/shop",
                "plugin:acme-bank/bank#credit",
            ],
        )
        .unwrap();
        assert!(g.allows("shop-ui", "acme-bank", "shop", "buy"));
        assert!(g.allows("shop-ui", "acme-bank", "bank", "credit"));
        assert!(!g.allows("shop-ui", "acme-bank", "bank", "debit"));
        assert!(!g.allows("other", "acme-bank", "shop", "buy"));
        assert!(!g.allows("shop-ui", "acme-garage", "shop", "buy"));
        g.revoke_all("shop-ui");
        assert!(!g.allows("shop-ui", "acme-bank", "shop", "buy"));
        for bad in [
            "plugin:",
            "plugin:a",
            "plugin:A/b",
            "plugin:a/b#",
            "plugin:a/b#c#d",
            "plugin:-a/b",
            "plugin:a/*",
        ] {
            assert!(bad.parse::<Grant>().is_err(), "{bad}");
        }
        assert_eq!(
            "plugin:a/b#c".parse::<Grant>().unwrap().to_string(),
            "plugin:a/b#c"
        );
    }

    #[test]
    fn isolation_need_follows_the_manifest() {
        let mut m = Manifest::default();
        assert!(!m.needs_isolation());
        m.secrets = true;
        assert!(m.needs_isolation());
        let m = Manifest {
            egress: vec!["https://db.example".into()],
            ..Manifest::default()
        };
        assert!(m.needs_isolation());
        assert!(valid_id("acme-bank") && !valid_id("Acme") && !valid_id("") && !valid_id("-x"));
    }
}
