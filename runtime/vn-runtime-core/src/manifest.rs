// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-resource.toml`: parsing and validation (ADR-0004 §g; full schema owed by `spec/runtime.md`, so field names not
//! spelled out by §g are `[INVENTED]` and listed in the crate docs).
//!
//! Manifests are untrusted input (FZ-21): the parser is bounded before TOML sees the text (size cap and a linear
//! bracket-nesting pre-pass), rejects unknown keys, and validates every field into typed values. Nothing panics.
//!
//! ```toml
//! [resource]
//! name = "acme-shop"
//! version = "1.2.0"
//! api = "1.4"
//! publisher = "acme"
//! schema = "schema.wit"          # optional
//! isolation = "shared"           # or "dedicated"
//! features = ["vn-layers"]       # unstable features (ADR-0006 §4.5)
//! provides = ["acme-shop/types"]
//!
//! [dependencies]
//! acme-map = "^1.2"
//! "plugin:acme-bank" = "^1"
//!
//! [sides.sim]
//! entry = "src/sim/main.luau"
//! areas = ["acme-shop.counters"]
//! [sides.client]
//! entry = "src/client/main.ts"
//! [sides.service.orders]
//! entry = "src/service/orders.luau"
//! placement = "keyed"
//! key = "string"
//!
//! [capabilities]
//! request = ["kv", "http", "plugin:acme-bank/shop#buy"]
//! [capabilities.http]
//! destinations = ["api.acme.example"]
//!
//! [budget]
//! class = "standard"
//!
//! [config.max_orders]
//! type = "int"
//! default = 10
//! min = 1
//! max = 100
//!
//! [layers]
//! default_layer_scope = "migrateWithOwner"
//!
//! [script]
//! eval_grants = ["kv"]
//!
//! [ui]
//! views = ["ui/shop.luau"]
//! ```

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use vn_types::{ResourceId, ResourceVersion};

use crate::budget::BudgetClass;
use crate::bundle::ModulePath;
use crate::capability::{Capability, HttpDestination, Request, eval_grant_allowed};
use crate::limits::{
    MANIFEST_MAX_BYTES, MANIFEST_MAX_NESTING, MAX_AREAS, MAX_CAPABILITIES, MAX_CONFIG_ENTRIES,
    MAX_DEPENDENCIES, MAX_HTTP_DESTINATIONS, MAX_SERVICES, SHORT_TEXT_MAX_BYTES,
};
use crate::side::Side;

/// A manifest failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Larger than [`MANIFEST_MAX_BYTES`].
    #[error("manifest larger than {MANIFEST_MAX_BYTES} bytes")]
    TooLarge,
    /// Nested deeper than [`MANIFEST_MAX_NESTING`].
    #[error("manifest nested deeper than {MANIFEST_MAX_NESTING}")]
    TooDeep,
    /// Not valid TOML or an unknown or mistyped key.
    #[error("manifest syntax: {0}")]
    Syntax(String),
    /// A field failed validation.
    #[error("manifest field {field}: {reason}")]
    Invalid {
        /// The field.
        field: String,
        /// Why.
        reason: String,
    },
}

fn invalid(field: impl Into<String>, reason: impl fmt::Display) -> ManifestError {
    ManifestError::Invalid {
        field: field.into(),
        reason: reason.to_string(),
    }
}

/// The API minor a resource targets (`api = "1.4"`, ADR-0006 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion {
    /// Major.
    pub major: u16,
    /// Minor.
    pub minor: u16,
}

impl ApiVersion {
    /// Parses `MAJOR.MINOR`.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, b) = s.split_once('.')?;
        let digits =
            |x: &str| !x.is_empty() && x.len() <= 5 && x.bytes().all(|c| c.is_ascii_digit());
        if !digits(a) || !digits(b) {
            return None;
        }
        Some(Self {
            major: a.parse().ok()?,
            minor: b.parse().ok()?,
        })
    }
    /// ADR-0006 §4.2: the loader refuses a resource on a host with a lower maximum minor (or another major).
    pub fn supported_by(self, host: ApiVersion) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// `isolation = "shared" | "dedicated"` (P8, ADR-0004 §h).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Isolation {
    /// Shares a script child with other resources.
    #[default]
    Shared,
    /// Its own script child, so no co-hosted code can assert its principal (TD5).
    Dedicated,
}

/// `default_layer_scope` (ADR-0004 §d.3 spawn option `layerScope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerScope {
    /// `migrateWithOwner`
    MigrateWithOwner,
    /// `toBase`
    ToBase,
    /// `despawn`
    Despawn,
    /// `projected`
    Projected,
}

/// A side with only an entry (`client`, `shared`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideEntry {
    /// The entry module as written (`.luau` or `.ts`).
    pub entry: ModulePath,
}

/// The sim side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSide {
    /// Entry module.
    pub entry: ModulePath,
    /// Area sets that load the side lazily (ADR-0004 §c); empty = everywhere.
    pub areas: Vec<String>,
}

/// Keyed-service placement (contracts §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// One activation world-wide.
    Singleton,
    /// One activation per key; `key` names the key type (`string` or `safe-int`, `[INVENTED]`).
    Keyed {
        /// Key type.
        key: String,
    },
}

/// One `[sides.service.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSide {
    /// Entry module.
    pub entry: ModulePath,
    /// Placement.
    pub placement: Placement,
}

/// A typed `[config]` entry.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigType {
    /// `type = "bool"`.
    Bool,
    /// `type = "int"`: a safe integer in `[min, max]`.
    Int {
        /// Inclusive minimum.
        min: i64,
        /// Inclusive maximum.
        max: i64,
    },
    /// `type = "number"`: a finite number in `[min, max]`.
    Number {
        /// Inclusive minimum.
        min: f64,
        /// Inclusive maximum.
        max: f64,
    },
    /// `type = "string"` with `max-len` bytes.
    String {
        /// Maximum bytes.
        max_len: usize,
    },
}

/// A config value.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigValue {
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
    /// Number.
    Number(f64),
    /// String.
    String(String),
}

/// One `[config.<name>]`.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigEntry {
    /// Type and bounds.
    pub ty: ConfigType,
    /// Default value (validated).
    pub default: ConfigValue,
    /// Description.
    pub description: Option<String>,
}

const SAFE_INT_MAX: i64 = (1i64 << 53) - 1;

impl ConfigEntry {
    /// Validates a world-config override against the entry's type.
    pub fn validate(&self, v: &ConfigValue) -> Result<(), String> {
        match (&self.ty, v) {
            (ConfigType::Bool, ConfigValue::Bool(_)) => Ok(()),
            (ConfigType::Int { min, max }, ConfigValue::Int(i)) if i >= min && i <= max => Ok(()),
            (ConfigType::Number { min, max }, ConfigValue::Number(n))
                if n.is_finite() && n >= min && n <= max =>
            {
                Ok(())
            }
            (ConfigType::Number { min, max }, ConfigValue::Int(i)) => {
                #[allow(clippy::cast_precision_loss)]
                let n = *i as f64;
                if n >= *min && n <= *max {
                    Ok(())
                } else {
                    Err("out of range".into())
                }
            }
            (ConfigType::String { max_len }, ConfigValue::String(s)) if s.len() <= *max_len => {
                Ok(())
            }
            _ => Err("wrong type or out of range".into()),
        }
    }
}

/// The four `vn-tsc` toolchain digests a built manifest records (ADR-0004 §b.6, contracts §5.17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildDigests {
    /// SHA-256 of `vn-tsc`.
    pub vn_tsc: [u8; 32],
    /// SHA-256 of TypeScript 6.0.2.
    pub typescript: [u8; 32],
    /// SHA-256 of the audited lualib.
    pub lualib: [u8; 32],
    /// SHA-256 of `@vinetwork/types`.
    pub types: [u8; 32],
}

/// A validated manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    /// Resource name.
    pub name: ResourceId,
    /// Version (no pre-release or build metadata, `[INVENTED]`, matching `vn_types::ResourceVersion`).
    pub version: ResourceVersion,
    /// Targeted API minor.
    pub api: ApiVersion,
    /// The resource's WIT schema, if any.
    pub schema: Option<ModulePath>,
    /// Publisher id.
    pub publisher: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// What the resource provides (interfaces other resources may depend on).
    pub provides: BTreeSet<String>,
    /// Isolation.
    pub isolation: Isolation,
    /// Unstable features.
    pub features: BTreeSet<String>,
    /// Resource dependencies with semver ranges.
    pub dependencies: BTreeMap<ResourceId, semver::VersionReq>,
    /// Plugin WIT package dependencies (`plugin:<id>`).
    pub plugin_dependencies: BTreeMap<String, semver::VersionReq>,
    /// `[sides.client]`.
    pub client: Option<SideEntry>,
    /// `[sides.sim]`.
    pub sim: Option<SimSide>,
    /// `[sides.shared]`.
    pub shared: Option<SideEntry>,
    /// `[sides.service.<name>]`.
    pub services: BTreeMap<String, ServiceSide>,
    /// Requested capabilities, destinations and eval grants.
    pub request: Request,
    /// Budget class.
    pub budget: BudgetClass,
    /// Typed config.
    pub config: BTreeMap<String, ConfigEntry>,
    /// Default spawn layer scope.
    pub default_layer_scope: Option<LayerScope>,
    /// UI views.
    pub ui_views: Vec<ModulePath>,
    /// Toolchain digests (built manifests only).
    pub build: Option<BuildDigests>,
}

impl Manifest {
    /// Parses and validates a `vn-resource.toml`.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        if text.len() > MANIFEST_MAX_BYTES {
            return Err(ManifestError::TooLarge);
        }
        check_nesting(text)?;
        let raw: RawManifest = toml::from_str(text).map_err(|e| {
            let mut msg = e.message().to_owned();
            msg.truncate(SHORT_TEXT_MAX_BYTES);
            ManifestError::Syntax(msg)
        })?;
        raw.validate()
    }

    /// The entry of a side as written in the manifest.
    pub fn entry(&self, side: Side, service: Option<&str>) -> Option<&ModulePath> {
        match side {
            Side::Client => self.client.as_ref().map(|s| &s.entry),
            Side::Sim => self.sim.as_ref().map(|s| &s.entry),
            Side::Shared => self.shared.as_ref().map(|s| &s.entry),
            Side::Service => service.and_then(|n| self.services.get(n)).map(|s| &s.entry),
        }
    }

    /// Whether any entry is TypeScript (then the bundle must come from `vn build` with the four digests, §b.6).
    pub fn uses_typescript(&self) -> bool {
        let mut entries: Vec<&ModulePath> = Vec::new();
        entries.extend(self.client.iter().map(|s| &s.entry));
        entries.extend(self.sim.iter().map(|s| &s.entry));
        entries.extend(self.shared.iter().map(|s| &s.entry));
        entries.extend(self.services.values().map(|s| &s.entry));
        entries.iter().any(|e| e.extension() == Some("ts"))
    }
}

/// Linear pre-pass: bracket nesting outside strings and comments (FZ-21; the TOML parser recurses on nesting).
fn check_nesting(text: &str) -> Result<(), ManifestError> {
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        match c {
            b'#' => {
                while b.get(i).is_some_and(|&c| c != b'\n') {
                    i = i.saturating_add(1);
                }
            }
            b'"' | b'\'' => {
                let triple = b.get(i.saturating_add(1)) == Some(&c)
                    && b.get(i.saturating_add(2)) == Some(&c);
                if triple {
                    i = i.saturating_add(3);
                    while i < b.len()
                        && !(b.get(i) == Some(&c)
                            && b.get(i.saturating_add(1)) == Some(&c)
                            && b.get(i.saturating_add(2)) == Some(&c))
                    {
                        if c == b'"' && b.get(i) == Some(&b'\\') {
                            i = i.saturating_add(1);
                        }
                        i = i.saturating_add(1);
                    }
                    i = i.saturating_add(2);
                } else {
                    i = i.saturating_add(1);
                    while let Some(&d) = b.get(i) {
                        if d == b'\n' || d == c {
                            break;
                        }
                        if c == b'"' && d == b'\\' {
                            i = i.saturating_add(1);
                        }
                        i = i.saturating_add(1);
                    }
                }
            }
            b'[' | b'{' => {
                depth = depth.saturating_add(1);
                if depth > MANIFEST_MAX_NESTING {
                    return Err(ManifestError::TooDeep);
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------------------
// Raw (serde) shapes. Unknown keys are refused everywhere.
// ------------------------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    resource: RawResource,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default)]
    sides: RawSides,
    #[serde(default)]
    capabilities: RawCapabilities,
    #[serde(default)]
    budget: RawBudget,
    #[serde(default)]
    config: BTreeMap<String, RawConfig>,
    #[serde(default)]
    layers: Option<RawLayers>,
    #[serde(default)]
    script: Option<RawScript>,
    #[serde(default)]
    ui: Option<RawUi>,
    #[serde(default)]
    build: Option<RawBuild>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResource {
    name: String,
    version: String,
    api: String,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    isolation: Option<String>,
    #[serde(default)]
    features: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawSides {
    #[serde(default)]
    client: Option<RawEntry>,
    #[serde(default)]
    sim: Option<RawSim>,
    #[serde(default)]
    shared: Option<RawEntry>,
    #[serde(default)]
    service: BTreeMap<String, RawService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    entry: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSim {
    entry: String,
    #[serde(default)]
    areas: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    entry: String,
    placement: String,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawCapabilities {
    #[serde(default)]
    request: Vec<String>,
    #[serde(default)]
    http: Option<RawHttp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp {
    destinations: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawBudget {
    #[serde(default)]
    class: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(rename = "type")]
    ty: String,
    default: toml::Value,
    #[serde(default)]
    min: Option<toml::Value>,
    #[serde(default)]
    max: Option<toml::Value>,
    #[serde(default, rename = "max-len")]
    max_len: Option<u32>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLayers {
    default_layer_scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScript {
    #[serde(default)]
    eval_grants: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUi {
    #[serde(default)]
    views: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    vn_tsc: String,
    typescript: String,
    lualib: String,
    types: String,
}

fn short_text(field: &str, s: Option<String>) -> Result<Option<String>, ManifestError> {
    match s {
        Some(s) if s.len() > SHORT_TEXT_MAX_BYTES => Err(invalid(field, "too long")),
        Some(s) if s.chars().any(char::is_control) => Err(invalid(field, "control characters")),
        other => Ok(other),
    }
}

fn ident(s: &str) -> bool {
    ResourceId::new(s).is_ok()
}

fn entry_path(field: &str, s: &str) -> Result<ModulePath, ManifestError> {
    let p = ModulePath::new(s).map_err(|e| invalid(field, e))?;
    match p.extension() {
        Some("luau" | "ts") => Ok(p),
        _ => Err(invalid(field, "entries are .luau or .ts")),
    }
}

fn digest(field: &str, s: &str) -> Result<[u8; 32], ManifestError> {
    let hex = s
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid(field, "expected sha256:<64 hex>"))?;
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(invalid(field, "expected sha256:<64 hex>"));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = bytes.get(i.saturating_mul(2)).copied().and_then(hexval);
        let lo = bytes
            .get(i.saturating_mul(2).saturating_add(1))
            .copied()
            .and_then(hexval);
        match (hi, lo) {
            (Some(h), Some(l)) => *slot = (h << 4) | l,
            _ => return Err(invalid(field, "expected lowercase hex")),
        }
    }
    Ok(out)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

fn config_entry(name: &str, raw: RawConfig) -> Result<ConfigEntry, ManifestError> {
    let field = format!("config.{name}");
    let int =
        |v: &toml::Value| -> Option<i64> { v.as_integer().filter(|i| i.abs() <= SAFE_INT_MAX) };
    let num = |v: &toml::Value| -> Option<f64> {
        #[allow(clippy::cast_precision_loss)]
        v.as_float()
            .or_else(|| v.as_integer().map(|i| i as f64))
            .filter(|f| f.is_finite())
    };
    let ty = match raw.ty.as_str() {
        "bool" => ConfigType::Bool,
        "int" => {
            let min = match &raw.min {
                Some(v) => int(v).ok_or_else(|| invalid(&field, "min must be a safe integer"))?,
                None => -SAFE_INT_MAX,
            };
            let max = match &raw.max {
                Some(v) => int(v).ok_or_else(|| invalid(&field, "max must be a safe integer"))?,
                None => SAFE_INT_MAX,
            };
            if min > max {
                return Err(invalid(&field, "min > max"));
            }
            ConfigType::Int { min, max }
        }
        "number" => {
            let min = match &raw.min {
                Some(v) => num(v).ok_or_else(|| invalid(&field, "min must be finite"))?,
                None => f64::MIN,
            };
            let max = match &raw.max {
                Some(v) => num(v).ok_or_else(|| invalid(&field, "max must be finite"))?,
                None => f64::MAX,
            };
            if min > max {
                return Err(invalid(&field, "min > max"));
            }
            ConfigType::Number { min, max }
        }
        "string" => ConfigType::String {
            max_len: usize::try_from(raw.max_len.unwrap_or(256)).unwrap_or(256),
        },
        _ => return Err(invalid(&field, "type is bool, int, number or string")),
    };
    if raw.max_len.is_some() && !matches!(ty, ConfigType::String { .. }) {
        return Err(invalid(&field, "max-len only applies to strings"));
    }
    let default = match (&ty, &raw.default) {
        (ConfigType::Bool, toml::Value::Boolean(b)) => ConfigValue::Bool(*b),
        (ConfigType::Int { .. }, v) => {
            ConfigValue::Int(int(v).ok_or_else(|| invalid(&field, "default type"))?)
        }
        (ConfigType::Number { .. }, v) => {
            ConfigValue::Number(num(v).ok_or_else(|| invalid(&field, "default type"))?)
        }
        (ConfigType::String { .. }, toml::Value::String(s)) => ConfigValue::String(s.clone()),
        _ => return Err(invalid(&field, "default type")),
    };
    let entry = ConfigEntry {
        ty,
        default,
        description: short_text(&field, raw.description)?,
    };
    entry
        .validate(&entry.default)
        .map_err(|e| invalid(&field, format!("default {e}")))?;
    Ok(entry)
}

impl RawManifest {
    fn validate(self) -> Result<Manifest, ManifestError> {
        let r = self.resource;
        let name = ResourceId::new(&r.name).map_err(|e| invalid("resource.name", e))?;
        let v = semver::Version::parse(&r.version).map_err(|e| invalid("resource.version", e))?;
        if !v.pre.is_empty() || !v.build.is_empty() {
            return Err(invalid(
                "resource.version",
                "pre-release and build metadata are refused",
            ));
        }
        let to_u32 = |x: u64| {
            u32::try_from(x).map_err(|_| invalid("resource.version", "component too large"))
        };
        let version = ResourceVersion {
            major: to_u32(v.major)?,
            minor: to_u32(v.minor)?,
            patch: to_u32(v.patch)?,
        };
        let api = ApiVersion::parse(&r.api)
            .ok_or_else(|| invalid("resource.api", "expected MAJOR.MINOR"))?;
        let schema = r
            .schema
            .as_deref()
            .map(ModulePath::new)
            .transpose()
            .map_err(|e| invalid("resource.schema", e))?;
        let isolation = match r.isolation.as_deref() {
            None | Some("shared") => Isolation::Shared,
            Some("dedicated") => Isolation::Dedicated,
            Some(_) => return Err(invalid("resource.isolation", "shared or dedicated")),
        };
        let mut features = BTreeSet::new();
        for f in r.features {
            if !f.starts_with("vn-") || !ident(&f) {
                return Err(invalid(
                    "resource.features",
                    format!("{f:?} is not vn-<name>"),
                ));
            }
            features.insert(f);
        }
        let mut provides = BTreeSet::new();
        for p in r.provides {
            if p.is_empty()
                || p.len() > SHORT_TEXT_MAX_BYTES
                || !p.bytes().all(|c| {
                    c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || matches!(c, b'-' | b'_' | b'/' | b'.')
                })
            {
                return Err(invalid("resource.provides", format!("bad entry {p:?}")));
            }
            provides.insert(p);
        }

        // Dependencies.
        if self.dependencies.len() > MAX_DEPENDENCIES {
            return Err(invalid(
                "dependencies",
                format!("more than {MAX_DEPENDENCIES}"),
            ));
        }
        let mut dependencies = BTreeMap::new();
        let mut plugin_dependencies = BTreeMap::new();
        for (dep, range) in self.dependencies {
            let req = semver::VersionReq::parse(&range)
                .map_err(|e| invalid(format!("dependencies.{dep}"), e))?;
            if let Some(plugin) = dep.strip_prefix("plugin:") {
                if !ident(plugin) {
                    return Err(invalid(format!("dependencies.{dep}"), "bad plugin id"));
                }
                plugin_dependencies.insert(plugin.to_owned(), req);
            } else {
                let id =
                    ResourceId::new(&dep).map_err(|e| invalid(format!("dependencies.{dep}"), e))?;
                if id == name {
                    return Err(invalid(
                        format!("dependencies.{dep}"),
                        "a resource cannot depend on itself",
                    ));
                }
                dependencies.insert(id, req);
            }
        }

        // Sides.
        let client = self
            .sides
            .client
            .map(|e| entry_path("sides.client.entry", &e.entry).map(|entry| SideEntry { entry }))
            .transpose()?;
        let shared = self
            .sides
            .shared
            .map(|e| entry_path("sides.shared.entry", &e.entry).map(|entry| SideEntry { entry }))
            .transpose()?;
        let sim = match self.sides.sim {
            Some(s) => {
                if s.areas.len() > MAX_AREAS {
                    return Err(invalid("sides.sim.areas", format!("more than {MAX_AREAS}")));
                }
                for a in &s.areas {
                    if a.is_empty()
                        || a.len() > SHORT_TEXT_MAX_BYTES
                        || !a.bytes().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':')
                        })
                    {
                        return Err(invalid("sides.sim.areas", format!("bad area set {a:?}")));
                    }
                }
                Some(SimSide {
                    entry: entry_path("sides.sim.entry", &s.entry)?,
                    areas: s.areas,
                })
            }
            None => None,
        };
        if self.sides.service.len() > MAX_SERVICES {
            return Err(invalid(
                "sides.service",
                format!("more than {MAX_SERVICES}"),
            ));
        }
        let mut services = BTreeMap::new();
        for (svc, raw) in self.sides.service {
            let field = format!("sides.service.{svc}");
            if !ident(&svc) {
                return Err(invalid(&field, "bad service name"));
            }
            let placement = match (raw.placement.as_str(), raw.key) {
                ("singleton", None) => Placement::Singleton,
                ("keyed", Some(key)) if matches!(key.as_str(), "string" | "safe-int") => {
                    Placement::Keyed { key }
                }
                ("keyed", _) => {
                    return Err(invalid(
                        &field,
                        "keyed services need key = \"string\" | \"safe-int\"",
                    ));
                }
                ("singleton", Some(_)) => return Err(invalid(&field, "singletons take no key")),
                _ => return Err(invalid(&field, "placement is singleton or keyed")),
            };
            services.insert(
                svc,
                ServiceSide {
                    entry: entry_path(&format!("{field}.entry"), &raw.entry)?,
                    placement,
                },
            );
        }
        if client.is_none() && sim.is_none() && services.is_empty() {
            return Err(invalid(
                "sides",
                "a resource needs a client, sim or service side",
            ));
        }

        // Capabilities.
        if self.capabilities.request.len() > MAX_CAPABILITIES {
            return Err(invalid(
                "capabilities.request",
                format!("more than {MAX_CAPABILITIES}"),
            ));
        }
        let mut capabilities = BTreeSet::new();
        for c in &self.capabilities.request {
            let cap = Capability::parse(c).map_err(|e| invalid("capabilities.request", e))?;
            if !capabilities.insert(cap) {
                return Err(invalid("capabilities.request", format!("duplicate {c:?}")));
            }
        }
        let mut http_destinations = BTreeSet::new();
        if let Some(h) = self.capabilities.http {
            if !capabilities.contains(&Capability::Http) {
                return Err(invalid(
                    "capabilities.http",
                    "destinations without the http capability",
                ));
            }
            if h.destinations.is_empty() || h.destinations.len() > MAX_HTTP_DESTINATIONS {
                return Err(invalid(
                    "capabilities.http.destinations",
                    "1 to 32 destinations",
                ));
            }
            for d in h.destinations {
                let dest = HttpDestination::parse(&d).map_err(|e| {
                    invalid("capabilities.http.destinations", format!("{d:?}: {e}"))
                })?;
                http_destinations.insert(dest);
            }
        } else if capabilities.contains(&Capability::Http) {
            return Err(invalid(
                "capabilities.http",
                "http needs [capabilities.http] destinations",
            ));
        }
        if capabilities.contains(&Capability::ScriptEval)
            && capabilities.contains(&Capability::Http)
        {
            return Err(invalid(
                "capabilities.request",
                "script.eval and http are exclusive",
            ));
        }
        let server_side = sim.is_some() || !services.is_empty();
        for c in &capabilities {
            if c.allowed_on(Side::Sim) && !server_side {
                return Err(invalid(
                    "capabilities.request",
                    format!("{c} is server-only and the resource has no server side"),
                ));
            }
            if c.allowed_on(Side::Client) && client.is_none() {
                return Err(invalid(
                    "capabilities.request",
                    format!("{c} is client-only and the resource has no client side"),
                ));
            }
        }
        let mut eval_grants = BTreeSet::new();
        if let Some(s) = self.script {
            if !s.eval_grants.is_empty() && !capabilities.contains(&Capability::ScriptEval) {
                return Err(invalid(
                    "script.eval_grants",
                    "eval grants without script.eval",
                ));
            }
            for g in s.eval_grants {
                let cap = Capability::parse(&g).map_err(|e| invalid("script.eval_grants", e))?;
                eval_grant_allowed(&cap).map_err(|e| invalid("script.eval_grants", e))?;
                if !capabilities.iter().any(|c| c.covers(&cap)) {
                    return Err(invalid(
                        "script.eval_grants",
                        format!("{cap} is not requested by the resource itself"),
                    ));
                }
                eval_grants.insert(cap);
            }
        }

        let budget = match self.budget.class.as_deref() {
            None => BudgetClass::Standard,
            Some(c) => BudgetClass::parse(c)
                .ok_or_else(|| invalid("budget.class", "light, standard or heavy"))?,
        };

        if self.config.len() > MAX_CONFIG_ENTRIES {
            return Err(invalid("config", format!("more than {MAX_CONFIG_ENTRIES}")));
        }
        let mut config = BTreeMap::new();
        for (k, raw) in self.config {
            if !ident(&k) {
                return Err(invalid(format!("config.{k}"), "bad name"));
            }
            let entry = config_entry(&k, raw)?;
            config.insert(k, entry);
        }

        let default_layer_scope = match self.layers {
            None => None,
            Some(l) => Some(match l.default_layer_scope.as_str() {
                "migrateWithOwner" => LayerScope::MigrateWithOwner,
                "toBase" => LayerScope::ToBase,
                "despawn" => LayerScope::Despawn,
                "projected" => LayerScope::Projected,
                _ => {
                    return Err(invalid(
                        "layers.default_layer_scope",
                        "migrateWithOwner, toBase, despawn or projected",
                    ));
                }
            }),
        };
        let ui_views = self
            .ui
            .map(|u| u.views)
            .unwrap_or_default()
            .iter()
            .map(|v| ModulePath::new(v).map_err(|e| invalid("ui.views", e)))
            .collect::<Result<Vec<_>, _>>()?;
        let build = self
            .build
            .map(|b| -> Result<BuildDigests, ManifestError> {
                Ok(BuildDigests {
                    vn_tsc: digest("build.vn_tsc", &b.vn_tsc)?,
                    typescript: digest("build.typescript", &b.typescript)?,
                    lualib: digest("build.lualib", &b.lualib)?,
                    types: digest("build.types", &b.types)?,
                })
            })
            .transpose()?;

        Ok(Manifest {
            name,
            version,
            api,
            schema,
            publisher: short_text("resource.publisher", r.publisher)?,
            description: short_text("resource.description", r.description)?,
            provides,
            isolation,
            features,
            dependencies,
            plugin_dependencies,
            client,
            sim,
            shared,
            services,
            request: Request {
                capabilities,
                http_destinations,
                eval_grants,
            },
            budget,
            config,
            default_layer_scope,
            ui_views,
            build,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_api_is_the_generated_sdk_train() {
        // Resources built against sdk/api declare its train (`api = "0.2"`); a host offering another version refuses
        // every one of them (the wave-2 client host offered 1.4).
        let mut it = crate::vn_api::TRAIN.split('.');
        let train =
            ApiVersion::parse(&format!("{}.{}", it.next().unwrap(), it.next().unwrap())).unwrap();
        assert_eq!(crate::HOST_API, train);
        assert!(
            ApiVersion::parse("0.2")
                .unwrap()
                .supported_by(crate::HOST_API)
        );
    }

    const FULL: &str = r#"
[resource]
name = "acme-shop"
version = "1.2.0"
api = "1.4"
publisher = "acme"
isolation = "dedicated"
features = ["vn-layers"]
provides = ["acme-shop/types"]

[dependencies]
acme-map = "^1.2"
"plugin:acme-bank" = "^1"

[sides.sim]
entry = "src/sim/main.luau"
areas = ["acme-shop.counters"]
[sides.client]
entry = "src/client/main.ts"
[sides.service.orders]
entry = "src/service/orders.luau"
placement = "keyed"
key = "string"

[capabilities]
request = ["kv", "http", "plugin:acme-bank/shop#buy", "ui.web"]
[capabilities.http]
destinations = ["api.acme.example", "hooks.acme.example:8443"]

[budget]
class = "heavy"

[config.max_orders]
type = "int"
default = 10
min = 1
max = 100

[layers]
default_layer_scope = "migrateWithOwner"

[ui]
views = ["ui/shop.luau"]
"#;

    #[test]
    fn full_manifest_parses() {
        let m = Manifest::parse(FULL).unwrap();
        assert_eq!(m.name.as_str(), "acme-shop");
        assert_eq!(m.version.to_string(), "1.2.0");
        assert_eq!(m.api, ApiVersion { major: 1, minor: 4 });
        assert_eq!(m.isolation, Isolation::Dedicated);
        assert_eq!(m.budget, BudgetClass::Heavy);
        assert!(
            m.dependencies
                .contains_key(&ResourceId::new("acme-map").unwrap())
        );
        assert!(m.plugin_dependencies.contains_key("acme-bank"));
        assert_eq!(
            m.services.get("orders").unwrap().placement,
            Placement::Keyed {
                key: "string".into()
            }
        );
        assert_eq!(m.request.http_destinations.len(), 2);
        assert!(m.uses_typescript());
        assert_eq!(
            m.entry(Side::Service, Some("orders")).unwrap().as_str(),
            "src/service/orders.luau"
        );
        let cfg = m.config.get("max_orders").unwrap();
        assert!(cfg.validate(&ConfigValue::Int(50)).is_ok());
        assert!(cfg.validate(&ConfigValue::Int(500)).is_err());
        assert!(cfg.validate(&ConfigValue::String("x".into())).is_err());
    }

    fn minimal(extra: &str) -> String {
        format!(
            "[resource]\nname = \"r\"\nversion = \"1.0.0\"\napi = \"1.0\"\n[sides.sim]\nentry = \"main.luau\"\n{extra}"
        )
    }

    #[test]
    fn refusals() {
        let cases: &[(&str, &str)] = &[
            (
                "[capabilities]\nrequest = [\"script.eval\", \"http\"]\n[capabilities.http]\ndestinations = [\"a.example\"]\n",
                "exclusive",
            ),
            ("[capabilities]\nrequest = [\"http\"]\n", "destinations"),
            (
                "[capabilities]\nrequest = [\"mgmt.resources\"]\n",
                "reserved",
            ),
            ("[capabilities]\nrequest = [\"kv\", \"kv\"]\n", "duplicate"),
            (
                "[capabilities]\nrequest = [\"microphone\"]\n",
                "client-only",
            ),
            (
                "[capabilities]\nrequest = [\"script.eval\"]\n[script]\neval_grants = [\"http\"]\n",
                "never an eval grant",
            ),
            (
                "[capabilities]\nrequest = [\"script.eval\"]\n[script]\neval_grants = [\"kv\"]\n",
                "not requested",
            ),
            ("[script]\neval_grants = [\"kv\"]\n", "without script.eval"),
            ("[dependencies]\nr = \"^1\"\n", "itself"),
            (
                "[dependencies]\nother = \"not a range\"\n",
                "dependencies.other",
            ),
            ("[budget]\nclass = \"huge\"\n", "budget.class"),
            ("[unknown]\nx = 1\n", "syntax"),
            (
                "[config.x]\ntype = \"int\"\ndefault = 5\nmin = 10\n",
                "default",
            ),
            (
                "[config.x]\ntype = \"int\"\ndefault = 9007199254740993\n",
                "default type",
            ),
        ];
        for (extra, expect) in cases {
            let err = Manifest::parse(&minimal(extra)).unwrap_err().to_string();
            assert!(err.contains(expect), "{extra:?}: {err}");
        }
        // Path escapes and bad entries.
        for entry in ["../x.luau", "/abs.luau", "x.lua", "x", "a\\\\b.luau"] {
            let text = format!(
                "[resource]\nname = \"r\"\nversion = \"1.0.0\"\napi = \"1.0\"\n[sides.sim]\nentry = \"{entry}\"\n"
            );
            assert!(Manifest::parse(&text).is_err(), "{entry}");
        }
        // No side at all.
        assert!(
            Manifest::parse("[resource]\nname = \"r\"\nversion = \"1.0.0\"\napi = \"1.0\"\n")
                .is_err()
        );
        // Pre-release versions and bad api strings.
        assert!(Manifest::parse(&minimal("").replace("1.0.0", "1.0.0-beta")).is_err());
        assert!(Manifest::parse(&minimal("").replace("api = \"1.0\"", "api = \"1\"")).is_err());
    }

    #[test]
    fn hostile_input_is_bounded() {
        assert_eq!(
            Manifest::parse(&"#".repeat(MANIFEST_MAX_BYTES + 1)),
            Err(ManifestError::TooLarge)
        );
        let deep = format!("x = {}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(Manifest::parse(&deep), Err(ManifestError::TooDeep));
        // Brackets inside strings and comments do not count.
        let ok = minimal(
            "# [[[[[[[[[[[[[[[[[[[[\n[config.x]\ntype = \"string\"\ndefault = \"[[[[[[[[[[[[[[[[[[[[[[\"\n",
        );
        assert!(Manifest::parse(&ok).is_ok());
    }

    #[test]
    fn api_versions() {
        let host = ApiVersion { major: 1, minor: 4 };
        assert!(ApiVersion::parse("1.4").unwrap().supported_by(host));
        assert!(ApiVersion::parse("1.2").unwrap().supported_by(host));
        assert!(!ApiVersion::parse("1.5").unwrap().supported_by(host));
        assert!(!ApiVersion::parse("2.0").unwrap().supported_by(host));
        assert!(ApiVersion::parse("1.x").is_none());
        assert!(ApiVersion::parse("1.4.0").is_none());
    }
}
