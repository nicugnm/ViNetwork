// SPDX-License-Identifier: MIT OR Apache-2.0
//! The world's resources: built bundles in `<world>/resources/`, their dependency order, approvals and config
//! (ADR-0004 §g, contracts §5.6, §5.12; layout `[INVENTED]` until `spec/runtime.md`).
//!
//! ```text
//! <world>/resources/<dir>/   a `vn build` output (format vn-bundle/1): bundle.json, vn-resource.toml, sim/ client/
//!                            service/ module trees, events.json (declared net events), resource/<files>
//! <world>/world.toml         [resources] load = [...]       which resources run (dev: default every directory)
//!                                         operator_key = ".." production: hex Ed25519 key bundle.dsse.json must verify
//!                            [resources.grants] <name> = ["cap", ...]   approved capabilities
//!                            [resources.config.<name>] <key> = <value>  overrides of the resource's [config]
//!                            [resources.limits.<name>] idem_keys = N, idem_horizon_h = H   owner-key quota and horizon (P3)
//! ```
//!
//! A bundle is local operator input, still read defensively: bounded file sizes and counts, every file listed in
//! `bundle.json` is read and checked against its SHA-256 (a tampered or truncated bundle is refused, not loaded), the
//! built manifest is parsed by the runtime's parser, and `events.json` by the runtime's bounded parser.
//!
//! **Profiles.** Dev loads every directory (or `load`) unsigned and approves what each manifest requests (`vn dev`
//! trusts its developer, contracts §3.2). Production loads only `load`, requires a `bundle.dsse.json` that verifies
//! under `operator_key` (DSSE PAE over `bundle.json`, Ed25519, the format `vn build --key` writes) and approves only
//! `[resources.grants]`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use vn_runtime_core::Side;
use vn_runtime_core::bundle::{Bundle, ModulePath};
use vn_runtime_core::capability::{Approval, Capability};
use vn_runtime_core::executor::LoadRequest;
use vn_runtime_core::manifest::{ConfigValue, Manifest};
use vn_runtime_core::schema::EventSchema;
use vn_types::ResourceId;

/// The record file of a bundle.
pub const RECORD_FILE: &str = "bundle.json";
/// The operator signature of a bundle.
pub const SIGNATURE_FILE: &str = "bundle.dsse.json";
/// The DSSE payload type `vn build --key` signs (tools/vn-cli `bundle::PAYLOAD_TYPE`).
pub const PAYLOAD_TYPE: &str = "application/vnd.vinetwork.resource-bundle.v1+json";
/// Most resources in one world `[INVENTED]` (the client resource list carries at most 64).
pub const MAX_RESOURCES: usize = 64;
/// Most files in one bundle `[INVENTED]`.
pub const MAX_FILES: usize = 2048;
/// Largest file in a bundle `[INVENTED]` (the runtime's module cap is lower; assets may be larger).
pub const MAX_FILE: u64 = 16 << 20;
/// Largest bundle record `[INVENTED]`.
pub const MAX_RECORD: u64 = 8 << 20;

/// `[resources]` of `world.toml` (ADR-0004 rev 4.4: unknown keys refused; per-resource limits live under
/// `[resources.limits.<name>]` so no resource name can collide with a section key).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResourcesSection {
    /// Resources to run (directory names under `resources/`); empty in dev = every directory.
    pub load: Vec<String>,
    /// Hex Ed25519 public key the bundles' `bundle.dsse.json` must verify under (production).
    pub operator_key: Option<String>,
    /// Approved capabilities per resource.
    pub grants: BTreeMap<String, Vec<String>>,
    /// Config overrides per resource.
    pub config: BTreeMap<String, BTreeMap<String, toml::Value>>,
    /// `[connection]` (its own section of `world.toml`, carried here by `crate::config::resolve` so every load in
    /// every child applies it: R0-5, `crate::hooks::apply_connection`). `None`: not a world's load (tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<crate::hooks::ConnectionSection>,
    /// `[resources.limits.<name>]`: per-resource limits (contracts P3 revision 4.4; ADR-0004 rev 4.4).
    #[serde(default)]
    pub limits: BTreeMap<String, ResourceLimits>,
}

/// `[resources.limits.<name>]` of `world.toml`: one resource's limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Owner idempotency keys the resource may hold live: the quota Q of its owner-keyed service calls (default
    /// [`vn_store::idem::DEFAULT_QUOTA`] `[INVENTED]`, 1 ..= [`vn_store::idem::WORLD_CAP`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idem_keys: Option<u64>,
    /// How long its owner keys are kept, in hours: the horizon H (default 24 `[INVENTED]`, at least 1, at most 168 =
    /// [`vn_store::idem::MAX_HORIZON_MS`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idem_horizon_h: Option<u64>,
}

const HOUR_MS: u64 = 3600 * 1000;

impl ResourcesSection {
    /// Checks the `[resources.limits.<name>]` limits (ranges; names are checked against the loaded resources at load).
    pub fn check_limits(&self) -> Result<(), String> {
        let max_keys = u64::try_from(vn_store::idem::WORLD_CAP).unwrap_or(u64::MAX);
        let (min_h, max_h) = (
            vn_store::idem::MIN_HORIZON_MS / HOUR_MS,
            vn_store::idem::MAX_HORIZON_MS / HOUR_MS,
        );
        for (name, l) in &self.limits {
            if ResourceId::new(name).is_err() {
                return Err(format!("[resources.limits.{name}]: not a resource name"));
            }
            if let Some(k) = l.idem_keys
                && !(1..=max_keys).contains(&k)
            {
                return Err(format!(
                    "[resources.limits.{name}] idem_keys = {k}: must be 1 ..= {max_keys}"
                ));
            }
            if let Some(h) = l.idem_horizon_h
                && !(min_h..=max_h).contains(&h)
            {
                return Err(format!(
                    "[resources.limits.{name}] idem_horizon_h = {h}: must be {min_h} ..= {max_h} hours"
                ));
            }
        }
        Ok(())
    }

    /// The owner-key quota and horizon (ms) of every resource with a `[resources.limits.<name>]` override, the other
    /// value at its default (`vn_services::script::IdemPolicy::per_resource`).
    pub fn idem_per_resource(&self) -> std::collections::HashMap<String, (usize, u64)> {
        self.limits
            .iter()
            .filter(|(_, l)| l.idem_keys.is_some() || l.idem_horizon_h.is_some())
            .map(|(name, l)| {
                let quota = l.idem_keys.map_or(vn_store::idem::DEFAULT_QUOTA, |k| {
                    usize::try_from(k).unwrap_or(usize::MAX)
                });
                let horizon = l
                    .idem_horizon_h
                    .map_or(vn_store::idem::DEFAULT_HORIZON_MS, |h| {
                        h.saturating_mul(HOUR_MS)
                    });
                (name.clone(), (quota, horizon))
            })
            .collect()
    }
}

/// Why the world's resources could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("resources: {0}")]
pub struct ResourceError(pub String);

fn err(s: impl Into<String>) -> ResourceError {
    ResourceError(s.into())
}

/// One built resource.
#[derive(Debug, Clone)]
pub struct BuiltResource {
    /// Its directory.
    pub dir: PathBuf,
    /// The built manifest.
    pub manifest: Manifest,
    /// The built manifest's text (shipped to clients).
    pub manifest_text: Vec<u8>,
    /// SHA-256 of `bundle.json` (the bundle digest, contracts §2.5 resource ref).
    pub digest: [u8; 32],
    /// Side trees, side-relative paths (`src/sim/main.luau`).
    pub sides: BTreeMap<Side, BTreeMap<String, Vec<u8>>>,
    /// `events.json`, raw (shipped to clients) and parsed.
    pub events_json: Option<Vec<u8>>,
    /// The declared net events.
    pub events: Vec<EventSchema>,
    /// True if `bundle.dsse.json` verified under the operator key.
    pub signed: bool,
    /// `schema.json` (the resource's IR fragment, `vn_idl_ir::bundle`): service declarations and argument types.
    pub schema_json: Option<Vec<u8>>,
    /// The interim `services.json` (`vn_services::script::parse_declarations`), read only without a `schema.json`.
    pub services_json: Option<Vec<u8>>,
}

impl BuiltResource {
    /// The resource name.
    pub fn name(&self) -> &ResourceId {
        &self.manifest.name
    }

    /// The runtime bundle of `side` (its Luau modules), if the resource has that side.
    pub fn bundle(&self, side: Side) -> Option<Result<Bundle, ResourceError>> {
        let tree = self.sides.get(&side)?;
        let mut sources = Vec::new();
        for (p, b) in tree {
            if !p.ends_with(".luau") {
                continue;
            }
            match std::str::from_utf8(b) {
                Ok(t) => sources.push((p.as_str(), t)),
                Err(_) => return Some(Err(err(format!("{}: {p} is not UTF-8", self.name())))),
            }
        }
        Some(Bundle::new(sources).map_err(|e| err(format!("{} ({side}): {e}", self.name()))))
    }

    /// The files a client downloads (contracts §5.7 assets): the client tree, the manifest and the declared events.
    pub fn client_files(&self) -> Option<Vec<(String, Vec<u8>)>> {
        let tree = self.sides.get(&Side::Client)?;
        let mut out: Vec<(String, Vec<u8>)> = tree
            .iter()
            .filter(|(p, _)| p.ends_with(".luau"))
            .map(|(p, b)| (p.clone(), b.clone()))
            .collect();
        out.push(("vn-resource.toml".into(), self.manifest_text.clone()));
        if let Some(e) = &self.events_json {
            out.push((vn_runtime_core::declared::EVENTS_FILE.into(), e.clone()));
        }
        Some(out)
    }
}

/// The world's resources, in dependency (start) order, with their approvals and config.
#[derive(Debug, Clone, Default)]
pub struct WorldResources {
    /// Resources, dependencies first.
    pub resources: Vec<BuiltResource>,
    /// Approvals.
    pub approvals: BTreeMap<ResourceId, Approval>,
    /// Config overrides.
    pub config: BTreeMap<ResourceId, BTreeMap<String, ConfigValue>>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let b = s.get(i * 2..i * 2 + 2)?;
        *o = u8::from_str_radix(b, 16).ok()?;
    }
    Some(out)
}

fn read_bounded(p: &Path, max: u64) -> Result<Vec<u8>, ResourceError> {
    let meta = std::fs::symlink_metadata(p).map_err(|e| err(format!("{}: {e}", p.display())))?;
    if !meta.file_type().is_file() {
        return Err(err(format!("{}: not a regular file", p.display())));
    }
    if meta.len() > max {
        return Err(err(format!("{}: larger than {max} bytes", p.display())));
    }
    std::fs::read(p).map_err(|e| err(format!("{}: {e}", p.display())))
}

fn sha_tag(b: &[u8]) -> String {
    let d = Sha256::digest(b);
    let mut s = String::from("sha256:");
    for x in d {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// One `{path, sha256, bytes}` entry of the record.
fn entry(v: &serde_json::Value) -> Result<(String, String), ResourceError> {
    let p = v
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err("record entry without a path"))?;
    let h = v
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err("record entry without a sha256"))?;
    // Paths are bundle-relative module paths: no escapes.
    ModulePath::new(p).map_err(|e| err(e.to_string()))?;
    Ok((p.to_owned(), h.to_owned()))
}

/// Verifies `bundle.dsse.json` over `record` (DSSE v1 PAE, Ed25519) under `key`.
fn verify_signature(dir: &Path, record: &[u8], key: &[u8; 32]) -> Result<bool, ResourceError> {
    let p = dir.join(SIGNATURE_FILE);
    if !p.exists() {
        return Ok(false);
    }
    let env: serde_json::Value = serde_json::from_slice(&read_bounded(&p, 64 * 1024)?)
        .map_err(|e| err(format!("{}: {e}", p.display())))?;
    let payload = env
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| vn_assets::codec::base64_decode(s, MAX_RECORD as usize))
        .ok_or_else(|| err(format!("{}: no payload", p.display())))?;
    if payload != record
        || env.get("payloadType").and_then(serde_json::Value::as_str) != Some(PAYLOAD_TYPE)
    {
        return Ok(false);
    }
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
        return Err(err("operator_key is not an Ed25519 key"));
    };
    let pae = vn_assets::manifest::pae(PAYLOAD_TYPE, record);
    let sigs = env
        .get("signatures")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for s in sigs.iter().take(8) {
        let Some(sig) = s
            .get("sig")
            .and_then(serde_json::Value::as_str)
            .and_then(|b| vn_assets::codec::base64_decode(b, 128))
            .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
        else {
            continue;
        };
        if vk
            .verify_strict(&pae, &ed25519_dalek::Signature::from_bytes(&sig))
            .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads one bundle directory.
pub fn read_bundle(
    dir: &Path,
    operator_key: Option<&[u8; 32]>,
) -> Result<BuiltResource, ResourceError> {
    let record = read_bounded(&dir.join(RECORD_FILE), MAX_RECORD)?;
    let rec: serde_json::Value = serde_json::from_slice(&record)
        .map_err(|e| err(format!("{}: {e}", dir.join(RECORD_FILE).display())))?;
    if rec.get("format").and_then(serde_json::Value::as_str) != Some("vn-bundle/1") {
        return Err(err(format!("{}: not a vn-bundle/1 record", dir.display())));
    }
    let mut listed: Vec<(String, String)> = Vec::new();
    listed.push(entry(
        rec.get("manifest")
            .ok_or_else(|| err("record has no manifest"))?,
    )?);
    if let Some(sides) = rec.get("sides").and_then(serde_json::Value::as_object) {
        for (_, s) in sides {
            for f in s
                .get("files")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                listed.push(entry(f)?);
            }
        }
    }
    for f in rec
        .get("files")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        listed.push(entry(f)?);
    }
    if listed.len() > MAX_FILES {
        return Err(err(format!(
            "{}: more than {MAX_FILES} files",
            dir.display()
        )));
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (p, h) in listed {
        let data = read_bounded(&dir.join(&p), MAX_FILE)?;
        if sha_tag(&data) != h {
            return Err(err(format!(
                "{}: {p} does not match its digest in {RECORD_FILE} (tampered or rebuilt; run vn build again)",
                dir.display()
            )));
        }
        files.insert(p, data);
    }
    let manifest_text = files
        .get("vn-resource.toml")
        .cloned()
        .ok_or_else(|| err(format!("{}: no vn-resource.toml", dir.display())))?;
    let manifest = Manifest::parse(
        std::str::from_utf8(&manifest_text).map_err(|_| err("vn-resource.toml is not UTF-8"))?,
    )
    .map_err(|e| err(format!("{}: {e}", dir.display())))?;
    if rec.get("resource").and_then(serde_json::Value::as_str) != Some(manifest.name.as_str()) {
        return Err(err(format!(
            "{}: the record names another resource than its manifest",
            dir.display()
        )));
    }
    let mut sides: BTreeMap<Side, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for side in [Side::Client, Side::Sim, Side::Service] {
        let prefix = format!("{}/", side.as_str());
        let tree: BTreeMap<String, Vec<u8>> = files
            .iter()
            .filter_map(|(p, b)| p.strip_prefix(&prefix).map(|r| (r.to_owned(), b.clone())))
            .collect();
        if !tree.is_empty() {
            sides.insert(side, tree);
        }
    }
    let events_json = files.get(vn_runtime_core::declared::EVENTS_FILE).cloned();
    let events = match &events_json {
        Some(j) => vn_runtime_core::declared::parse(j)
            .map_err(|e| err(format!("{}: {e}", dir.display())))?,
        None => Vec::new(),
    };
    let signed = match operator_key {
        Some(k) => verify_signature(dir, &record, k)?,
        None => false,
    };
    let digest: [u8; 32] = Sha256::digest(&record).into();
    Ok(BuiltResource {
        dir: dir.to_path_buf(),
        manifest,
        manifest_text,
        digest,
        sides,
        events_json,
        events,
        signed,
        schema_json: files.get("schema.json").cloned(),
        services_json: files
            .get("services.json")
            .or_else(|| files.get("service/services.json"))
            .cloned(),
    })
}

fn config_value(v: &toml::Value) -> Option<ConfigValue> {
    Some(match v {
        toml::Value::Boolean(b) => ConfigValue::Bool(*b),
        toml::Value::Integer(i) => ConfigValue::Int(*i),
        toml::Value::Float(f) if f.is_finite() => ConfigValue::Number(*f),
        toml::Value::String(s) => ConfigValue::String(s.clone()),
        _ => return None,
    })
}

impl WorldResources {
    /// Reads `<world>/resources/` under `section`'s rules (see the module docs). A world without the directory has no
    /// resources.
    pub fn load(
        world_dir: &Path,
        dev: bool,
        section: &ResourcesSection,
    ) -> Result<Self, ResourceError> {
        let root = world_dir.join("resources");
        let operator_key = match &section.operator_key {
            Some(k) => Some(hex32(k).ok_or_else(|| err("operator_key is not 64 hex digits"))?),
            None => None,
        };
        let mut dirs: Vec<String> = if section.load.is_empty() {
            if !dev {
                // Production runs only what the operator named.
                Vec::new()
            } else {
                match std::fs::read_dir(&root) {
                    Ok(rd) => rd
                        .flatten()
                        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                        .filter_map(|e| e.file_name().into_string().ok())
                        .filter(|n| !n.starts_with('.'))
                        .collect(),
                    Err(_) => Vec::new(),
                }
            }
        } else {
            section.load.clone()
        };
        dirs.sort();
        dirs.dedup();
        if dirs.len() > MAX_RESOURCES {
            return Err(err(format!("more than {MAX_RESOURCES} resources")));
        }
        let mut built = Vec::new();
        for d in &dirs {
            if d.contains('/') || d.contains('\\') || d == "." || d == ".." {
                return Err(err(format!("bad resource directory name {d:?}")));
            }
            let r = read_bundle(&root.join(d), operator_key.as_ref())?;
            if !dev && !r.signed {
                return Err(err(format!(
                    "{}: production loads only bundles signed by operator_key ({SIGNATURE_FILE}; vn build --key)",
                    r.name()
                )));
            }
            built.push(r);
        }
        // R0-1 (contracts revision 4.4 P6, the package rule): every event id a resource declares lies in its own WIT
        // package and no id is declared twice in the world; its schema.json names its own package. Otherwise the world
        // refuses it (production: start or reload refused; dev: load error), so event ids name their resource.
        vn_runtime_core::schema::check_world_events(
            built
                .iter()
                .map(|r| (r.name(), r.events.iter().map(|e| e.name.as_str()))),
        )
        .map_err(|e| err(e.to_string()))?;
        for r in &built {
            if let Some(s) = &r.schema_json {
                vn_runtime_core::schema::check_schema_json_package(r.name(), s)
                    .map_err(|e| err(e.to_string()))?;
            }
        }
        let manifests: Vec<&Manifest> = built.iter().map(|r| &r.manifest).collect();
        let plan = vn_runtime_core::graph::resolve(&manifests, &BTreeMap::new())
            .map_err(|e| err(e.to_string()))?;
        let mut by_name: BTreeMap<ResourceId, BuiltResource> =
            built.into_iter().map(|r| (r.name().clone(), r)).collect();
        let mut resources = Vec::new();
        for id in plan.start {
            if let Some(r) = by_name.remove(&id) {
                resources.push(r);
            }
        }
        let mut approvals = BTreeMap::new();
        let mut config = BTreeMap::new();
        for r in &resources {
            let id = r.name().clone();
            let mut a = Approval::default();
            if dev {
                // `vn dev` approves what the manifest requests (contracts §3.2: the developer's own resources).
                a.capabilities = r.manifest.request.capabilities.clone();
                a.http_destinations = r.manifest.request.http_destinations.clone();
                a.eval_grants = r.manifest.request.eval_grants.clone();
            }
            for c in section
                .grants
                .get(id.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                let cap = Capability::parse(c)
                    .map_err(|e| err(format!("[resources.grants] {id}: {c}: {e}")))?;
                a.capabilities.insert(cap);
            }
            approvals.insert(id.clone(), a);
            let mut over = BTreeMap::new();
            for (k, v) in section.config.get(id.as_str()).into_iter().flatten() {
                let v = config_value(v).ok_or_else(|| {
                    err(format!("[resources.config.{id}] {k}: unsupported value"))
                })?;
                over.insert(k.clone(), v);
            }
            config.insert(id, over);
        }
        // R0-5: a grant names a loaded resource (a misspelled key would silently grant nothing, or the wrong thing
        // after a rename); capability names were checked above.
        let loaded = |k: &String| resources.iter().any(|r| r.name().as_str() == k.as_str());
        if let Some(k) = section.grants.keys().find(|k| !loaded(k)) {
            return Err(err(format!(
                "[resources.grants] {k}: no loaded resource has that name (contracts J3; check the spelling and \
                 [resources] load)"
            )));
        }
        // Limits name a loaded resource too (a misspelled name would silently keep the defaults, e.g. a quota the
        // operator meant to lower); their ranges were checked when the world file was read.
        section.check_limits().map_err(err)?;
        if let Some(k) = section.limits.keys().find(|k| !loaded(k)) {
            return Err(err(format!(
                "[resources.limits.{k}]: no loaded resource has that name (check the spelling and [resources] load)"
            )));
        }
        let unknown: BTreeSet<&String> = section.config.keys().filter(|k| !loaded(k)).collect();
        for k in unknown {
            tracing::warn!(resource = %k, "world.toml names a resource that is not loaded");
        }
        let mut res = Self {
            resources,
            approvals,
            config,
        };
        if let Some(conn) = &section.connection {
            crate::hooks::apply_connection(conn, &mut res).map_err(err)?;
        }
        Ok(res)
    }

    /// The load requests of `side`, in start order.
    pub fn requests(&self, side: Side) -> Result<Vec<LoadRequest>, ResourceError> {
        let mut out = Vec::new();
        for r in &self.resources {
            let Some(bundle) = r.bundle(side) else {
                continue;
            };
            out.push(LoadRequest {
                manifest: r.manifest.clone(),
                bundle: bundle?,
                approval: self.approvals.get(r.name()).cloned().unwrap_or_default(),
                provenance: None,
                config: self.config.get(r.name()).cloned().unwrap_or_default(),
                events: r.events.clone(),
            });
        }
        Ok(out)
    }

    /// The resource named `id`.
    pub fn get(&self, id: &ResourceId) -> Option<&BuiltResource> {
        self.resources.iter().find(|r| r.name() == id)
    }

    /// Every resource's declared events (for the gateway's registry).
    pub fn declared(&self) -> impl Iterator<Item = (&ResourceId, &[EventSchema])> {
        self.resources
            .iter()
            .map(|r| (r.name(), r.events.as_slice()))
    }

    /// Names, in start order.
    pub fn names(&self) -> Vec<ResourceId> {
        self.resources.iter().map(|r| r.name().clone()).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal built bundle (the layout `vn build` writes) in `dir`.
    pub(crate) fn write_bundle(dir: &Path, name: &str, sim: &str, deps: &str) {
        let manifest = format!(
            "[resource]\nname = \"{name}\"\nversion = \"0.1.0\"\napi = \"0.2\"\n{deps}\n[sides.sim]\nentry = \"main.luau\"\n"
        );
        std::fs::create_dir_all(dir.join("sim")).unwrap();
        std::fs::write(dir.join("vn-resource.toml"), &manifest).unwrap();
        std::fs::write(dir.join("sim/main.luau"), sim).unwrap();
        let rec = serde_json::json!({
            "format": "vn-bundle/1",
            "resource": name,
            "manifest": {"path": "vn-resource.toml", "sha256": sha_tag(manifest.as_bytes())},
            "sides": {"sim": {"entry": "main.luau", "files": [{"path": "sim/main.luau", "sha256": sha_tag(sim.as_bytes())}]}},
            "files": [],
        });
        std::fs::write(dir.join(RECORD_FILE), serde_json::to_vec(&rec).unwrap()).unwrap();
    }

    #[test]
    fn bundles_load_in_dependency_order_and_tampering_is_refused() {
        let w = tempfile::tempdir().unwrap();
        let r = w.path().join("resources");
        write_bundle(
            &r.join("b"),
            "b",
            "return 1\n",
            "[dependencies]\na = \"^0.1\"\n",
        );
        write_bundle(&r.join("a"), "a", "return 2\n", "");
        let dev = WorldResources::load(w.path(), true, &ResourcesSection::default()).unwrap();
        let names: Vec<String> = dev.names().iter().map(|n| n.as_str().to_owned()).collect();
        assert_eq!(names, ["a", "b"]);
        let reqs = dev.requests(Side::Sim).unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(dev.requests(Side::Client).unwrap().is_empty());
        // Production loads nothing it was not told to, and nothing unsigned.
        let prod = WorldResources::load(w.path(), false, &ResourcesSection::default()).unwrap();
        assert!(prod.resources.is_empty());
        let named = ResourcesSection {
            load: vec!["a".into()],
            operator_key: Some("11".repeat(32)),
            ..ResourcesSection::default()
        };
        let e = WorldResources::load(w.path(), false, &named).unwrap_err();
        assert!(e.0.contains("signed"), "{e}");
        // A file changed after the build no longer matches its record.
        std::fs::write(r.join("a/sim/main.luau"), "return 3\n").unwrap();
        let e = WorldResources::load(w.path(), true, &ResourcesSection::default()).unwrap_err();
        assert!(e.0.contains("does not match its digest"), "{e}");
    }

    /// R0-5 regression: a `[resources.grants]` key that names no loaded resource refuses the load (start and
    /// reload); before, the world started with a warning and the grant applied to nothing. An unknown capability name
    /// is refused too. `[connection]` carried in the section applies its rules at the load.
    #[test]
    fn grants_must_name_loaded_resources_and_known_capabilities() {
        let w = tempfile::tempdir().unwrap();
        write_bundle(&w.path().join("resources/a"), "a", "return 1\n", "");
        let mut s = ResourcesSection::default();
        s.grants.insert("a".into(), vec!["kv".into()]);
        assert!(WorldResources::load(w.path(), true, &s).is_ok());
        s.grants.insert("aa".into(), vec!["kv".into()]);
        let e = WorldResources::load(w.path(), true, &s).unwrap_err();
        assert!(e.0.contains("[resources.grants] aa"), "{e}");
        let mut s = ResourcesSection::default();
        s.grants.insert("a".into(), vec!["kvv".into()]);
        assert!(WorldResources::load(w.path(), true, &s).is_err());
        // A named handler that is not loaded refuses the load.
        let s = ResourcesSection {
            connection: Some(crate::hooks::ConnectionSection {
                hook: Some("gate".into()),
                fail: None,
            }),
            ..ResourcesSection::default()
        };
        let e = WorldResources::load(w.path(), true, &s).unwrap_err();
        assert!(e.0.contains("hook = \"gate\""), "{e}");
    }

    /// Adds `events.json` declaring `client->sim` event `id` to the bundle in `dir` (and to its record).
    fn add_event(dir: &Path, id: &str) {
        let events = format!(
            r#"{{"format":"vn-events/1","events":[{{"name":"{id}","dir":"client->sim","rate":1,"burst":2,"max_bytes":32,"attest":"service:test-prim/vault","record":{{"name":"r","fields":[{{"name":"item","ty":{{"string":{{"max_len":8}}}}}}]}}}}]}}"#
        );
        std::fs::write(dir.join("events.json"), &events).unwrap();
        let path = dir.join(RECORD_FILE);
        let mut rec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        rec["files"] =
            serde_json::json!([{"path": "events.json", "sha256": sha_tag(events.as_bytes())}]);
        std::fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
    }

    /// R0-1 (W6secu-3): a resource that declares an event id in another resource's package (here R2's attack:
    /// `test-thief` declares `test:prim/types.deposit` with the vault's audience) is refused at world load; the same
    /// world with the event in its own package loads. Before the fix both loaded and the gateway signed for both.
    #[test]
    fn an_event_declared_outside_its_resources_package_refuses_the_world() {
        let w = tempfile::tempdir().unwrap();
        let r = w.path().join("resources");
        write_bundle(&r.join("test-prim"), "test-prim", "return 1\n", "");
        add_event(&r.join("test-prim"), "test:prim/types.deposit");
        write_bundle(&r.join("test-thief"), "test-thief", "return 2\n", "");
        add_event(&r.join("test-thief"), "test:prim/types.deposit");
        let e = WorldResources::load(w.path(), true, &ResourcesSection::default())
            .expect_err("the world is refused");
        assert!(e.to_string().contains("test-thief"), "{e}");
        // In its own package the thief's event is no threat (another id, its own resource): the world loads.
        add_event(&r.join("test-thief"), "test:thief/types.deposit");
        assert!(WorldResources::load(w.path(), true, &ResourcesSection::default()).is_ok());
    }

    /// ADR-0004 rev 4.4: `[resources.limits.<r>] idem_keys` / `idem_horizon_h` (contracts P3 revision 4.4) parse
    /// into the per-resource owner-key policy; `[resources]` refuses unknown keys (including the legacy
    /// `[resources.<r>]` form), an unknown limit, a value out of range and a name that is not loaded. A resource
    /// named like a `[resources]` key (e.g. `load`) can still carry limits under `[resources.limits.load]`.
    #[test]
    fn per_resource_owner_key_limits_parse_and_are_checked() {
        #[derive(Deserialize)]
        struct W {
            resources: ResourcesSection,
        }
        let parse = |t: &str| toml::from_str::<W>(t).map(|w| w.resources);
        let s = parse(
            "[resources]\nload = [\"shop\"]\n[resources.grants]\nshop = [\"kv\"]\n\
             [resources.limits.shop]\nidem_keys = 5\nidem_horizon_h = 2\n\
             [resources.limits.bank]\nidem_horizon_h = 48\n\
             [resources.limits.load]\nidem_keys = 7\n",
        )
        .unwrap();
        assert_eq!(s.load, ["shop"]);
        assert_eq!(s.grants.len(), 1, "named keys stay named keys");
        s.check_limits().unwrap();
        let p = s.idem_per_resource();
        assert_eq!(p.get("shop"), Some(&(5, 2 * 3600 * 1000)));
        assert_eq!(
            p.get("bank"),
            Some(&(vn_store::idem::DEFAULT_QUOTA, 48 * 3600 * 1000))
        );
        assert_eq!(
            p.get("load"),
            Some(&(7, vn_store::idem::DEFAULT_HORIZON_MS))
        );
        assert_eq!(p.len(), 3);
        // The section survives the child spec's JSON round trip.
        let back: ResourcesSection =
            serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(back.idem_per_resource(), p);
        // Refused while parsing: a misspelled key of [resources], the old [resources.<r>] form, an unknown limit.
        assert!(parse("[resources]\nlod = [\"shop\"]\n").is_err());
        assert!(parse("[resources.shop]\nidem_keys = 5\n").is_err());
        assert!(parse("[resources.limits.shop]\nidem_key = 5\n").is_err());
        // Refused by the checks: out of range, not a resource name.
        for bad in [
            "[resources.limits.shop]\nidem_keys = 0\n",
            "[resources.limits.shop]\nidem_horizon_h = 0\n",
            "[resources.limits.shop]\nidem_horizon_h = 169\n",
            "[resources.limits.Shop]\nidem_keys = 1\n",
        ] {
            assert!(parse(bad).unwrap().check_limits().is_err(), "{bad}");
        }
        // At load, a limit names a loaded resource.
        let w = tempfile::tempdir().unwrap();
        write_bundle(&w.path().join("resources/shop"), "shop", "return 1\n", "");
        let ok = parse("[resources.limits.shop]\nidem_keys = 5\n").unwrap();
        assert!(WorldResources::load(w.path(), true, &ok).is_ok());
        let typo = parse("[resources.limits.shopp]\nidem_keys = 5\n").unwrap();
        let e = WorldResources::load(w.path(), true, &typo).unwrap_err();
        assert!(e.0.contains("[resources.limits.shopp]"), "{e}");
    }

    #[test]
    fn record_paths_cannot_escape_the_bundle() {
        let w = tempfile::tempdir().unwrap();
        let d = w.path().join("resources/a");
        write_bundle(&d, "a", "return 1\n", "");
        let mut rec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(d.join(RECORD_FILE)).unwrap()).unwrap();
        rec["files"] = serde_json::json!([{"path": "../../secrets/x", "sha256": "sha256:00"}]);
        std::fs::write(d.join(RECORD_FILE), serde_json::to_vec(&rec).unwrap()).unwrap();
        assert!(read_bundle(&d, None).is_err());
    }
}
