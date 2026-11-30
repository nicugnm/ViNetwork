// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn build`: a resource source directory → a deterministic, source-only bundle (ADR-0004 §b.6, §g; contracts §2.5
//! "Resource ref: name@semver + bundle SHA-256", §5.17).
//!
//! # Bundle layout (format `vn-bundle/1` [INVENTED]; `spec/runtime.md` is owed by runtime-architect)
//!
//! ```text
//! <out>/                     default <resource>/dist
//!   vn-resource.toml         the source manifest plus a [build] table with the four vn-tsc digests (TS only)
//!   bundle.json              the bundle record: RFC 8785 canonical JSON; its SHA-256 is the bundle digest
//!   bundle.dsse.json         DSSE envelope over bundle.json, Ed25519 by the operator key (only when one is configured)
//!   client/ sim/ service/    one complete module tree per side: the Luau a VM of that side loads, with source maps
//!   resource/<path>          other declared files (the WIT schema, UI views) at their resource-relative paths
//! ```
//!
//! Every side tree is what the runtime's `Bundle` for that side holds: vn-tsc output for the side's TypeScript entries
//! (its own `lualib_bundle.luau`, which differs per side because vn-tsc emits only the features a side uses) plus every
//! hand-written `.luau` file that belongs to the side under the runtime's directory rule (a path segment naming another
//! side keeps a file out, `vn_runtime_luau` `belongs_to`). Every chunk passes the Luau check ([`crate::luau`]) and the
//! tree passes the runtime's own bundle caps (`vn_runtime_core::bundle::Bundle`). Bundles never contain bytecode.
//!
//! # Determinism
//!
//! Same source tree + same SDK + same toolchain ⇒ byte-identical output, signature included (Ed25519 signatures are
//! deterministic): no timestamps, absolute paths, user names or environment input; file lists are sorted; the record
//! is canonical JSON. `vn verify` relies on this.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use vn_runtime_core::Side;
use vn_runtime_core::bundle::{Bundle as RuntimeBundle, ModulePath};
use vn_runtime_core::capability::Capability;
use vn_runtime_core::manifest::Manifest;

use crate::codec;
use crate::diag::Diags;
use crate::resource::{MANIFEST_FILE, Resource};
use crate::sdk::{self, Sdk};
use crate::sign::OperatorKey;
use crate::tsc::{CompileRequest, Digests, Tsc};
use crate::{luau, typings};

/// The bundle record's file name.
pub const RECORD_FILE: &str = "bundle.json";
/// The signature's file name.
pub const SIGNATURE_FILE: &str = "bundle.dsse.json";
/// The record format.
pub const FORMAT: &str = "vn-bundle/1";
/// DSSE payload type of a signed bundle record [INVENTED].
pub const PAYLOAD_TYPE: &str = "application/vnd.vinetwork.resource-bundle.v1+json";
/// The executable sides, in bundle order.
pub const SIDES: [Side; 3] = [Side::Client, Side::Sim, Side::Service];
/// Directory of the declared non-script files inside a bundle.
pub const RESOURCE_DIR: &str = "resource";
/// Largest bundle record accepted when reading a shipped bundle [INVENTED].
pub const MAX_RECORD: usize = 8 * 1024 * 1024;

/// Where a side-tree file came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Compiled from TypeScript by vn-tsc.
    VnTsc,
    /// A hand-written Luau source, copied.
    Source,
}

impl Origin {
    /// The record spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Origin::VnTsc => "vn-tsc",
            Origin::Source => "source",
        }
    }
}

/// One TypeScript side's compile, kept for `vn verify`'s vn-tsc step.
#[derive(Debug, Clone)]
pub struct TsSide {
    /// The side.
    pub side: Side,
    /// The request file inside the work directory.
    pub request: PathBuf,
}

/// A built bundle, in memory.
#[derive(Debug)]
pub struct Built {
    /// Every file of the bundle except the signature, by bundle-relative path (includes the record).
    pub files: BTreeMap<String, Vec<u8>>,
    /// `bundle.json`.
    pub record: Vec<u8>,
    /// SHA-256 of `bundle.json`.
    pub digest: [u8; 32],
    /// The TypeScript sides.
    pub ts_sides: Vec<TsSide>,
    /// `name@version`.
    pub reference: String,
}

impl Built {
    /// `name@version sha256:<hex>` (contracts §2.5 resource ref).
    pub fn display_ref(&self) -> String {
        format!("{} sha256:{}", self.reference, codec::hex(&self.digest))
    }
}

/// The runtime's directory rule (vn-runtime-luau `belongs_to`): a path with a segment naming another side is not part
/// of this side's VMs.
pub fn belongs_to(side: Side, path: &str) -> bool {
    let other: &[&str] = match side {
        Side::Client => &["sim", "service", "server"],
        Side::Sim | Side::Service => &["client"],
        Side::Shared => &[],
    };
    !path.split('/').any(|seg| other.contains(&seg))
}

/// The entries of a side: `(label, entry)`; services are labelled by name.
fn side_entries(m: &Manifest, side: Side) -> Vec<(String, ModulePath)> {
    match side {
        Side::Client => m
            .client
            .iter()
            .map(|s| ("entry".to_owned(), s.entry.clone()))
            .collect(),
        Side::Sim => m
            .sim
            .iter()
            .map(|s| ("entry".to_owned(), s.entry.clone()))
            .collect(),
        Side::Service => m
            .services
            .iter()
            .map(|(n, s)| (n.clone(), s.entry.clone()))
            .collect(),
        Side::Shared => Vec::new(),
    }
}

/// Directories holding shared TypeScript: the `[sides.shared]` entry's directory, and `src/shared` when present
/// [INVENTED convention].
fn shared_roots(res: &Resource) -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(s) = &res.manifest.shared {
        let d = s.entry.dir();
        if !d.is_empty() {
            roots.push(d.to_owned());
        }
    }
    if res.files.keys().any(|k| k.starts_with("src/shared/")) && !roots.iter().any(|r| r == "src/shared") {
        roots.push("src/shared".to_owned());
    }
    roots
}

fn file_entry(path: &str, data: &[u8]) -> Value {
    json!({"path": path, "sha256": codec::sha256_tag(data), "bytes": data.len() as u64})
}

/// Operator-facing notes on the manifest: what needs approval, what has rules attached.
pub fn manifest_notes(m: &Manifest, diags: &mut Diags) {
    let caps: Vec<String> = m.request.capabilities.iter().map(ToString::to_string).collect();
    if caps.is_empty() {
        diags.note("requests no capabilities beyond the baseline API");
    } else {
        diags.note(format!(
            "requests capabilities the operator must grant in world config: {}",
            caps.join(", ")
        ));
    }
    if !m.request.http_destinations.is_empty() {
        let d: Vec<String> = m.request.http_destinations.iter().map(ToString::to_string).collect();
        diags.note(format!("http destinations (egress validates each address): {}", d.join(", ")));
    }
    for c in &m.request.capabilities {
        if c.is_consent_gated() {
            diags.note(format!("{c} is consent-gated: players confirm it on their client (contracts §5.12)"));
        }
        if c.is_audited() {
            diags.note(format!("{c} is audited"));
        }
        if *c == Capability::ScriptEval {
            diags.warning(
                Some(MANIFEST_FILE),
                "script.eval: production worlds allow it only for first-party provenance and never with http \
                 (contracts §5.12); vn check does not yet trace eval arguments to net events, exports or KV (RES-14)",
            );
        }
    }
    if !m.features.is_empty() {
        let f: Vec<&str> = m.features.iter().map(String::as_str).collect();
        diags.warning(
            Some(MANIFEST_FILE),
            format!("unstable features need a world opt-in and may change in any minor: {}", f.join(", ")),
        );
    }
}

/// Builds `res` against `sdk` in memory, using `work` for vn-tsc requests and outputs. Findings go to `diags`; `None`
/// means the build failed.
pub fn build(sdk: &Sdk, res: &Resource, work: &Path, diags: &mut Diags) -> Option<Built> {
    let m = &res.manifest;
    match sdk.api_version() {
        Ok(host) if sdk::api_compatible(m.api, host) => {}
        Ok(host) => diags.error(
            Some(MANIFEST_FILE),
            format!(
                "api = \"{}\" is not served by this SDK (API {host}); in 0.x a minor change is breaking, so target \
                 api = \"{host}\"",
                m.api
            ),
        ),
        Err(e) => diags.error(None, format!("SDK: {e}")),
    }
    // Every declared file exists.
    let mut declared: Vec<(String, &'static str)> = Vec::new();
    for side in SIDES {
        for (_, e) in side_entries(m, side) {
            declared.push((e.as_str().to_owned(), "entry"));
        }
    }
    if let Some(s) = &m.shared {
        declared.push((s.entry.as_str().to_owned(), "shared entry"));
    }
    if let Some(s) = &m.schema {
        declared.push((s.as_str().to_owned(), "schema"));
    }
    for v in &m.ui_views {
        declared.push((v.as_str().to_owned(), "ui view"));
    }
    for (path, what) in &declared {
        if res.file(path).is_none() {
            diags.error(Some(MANIFEST_FILE), format!("the {what} {path} does not exist"));
        }
    }
    for p in res.files.keys().filter(|p| p.ends_with(".lua")) {
        diags.warning(Some(p), "Luau sources use the .luau extension; .lua files are not bundled");
    }
    if diags.has_errors() {
        return None;
    }

    let uses_ts = SIDES
        .iter()
        .flat_map(|s| side_entries(m, *s))
        .any(|(_, e)| e.extension() == Some("ts"));
    let mut tsc_ctx: Option<(Tsc, PathBuf)> = None;
    if uses_ts {
        let tsc = match Tsc::locate().and_then(|t| t.check_pinned(sdk).map(|_| t)) {
            Ok(t) => t,
            Err(e) => {
                diags.error(None, e);
                return None;
            }
        };
        let types = work.join("types");
        if !typings::write_ts(sdk, res, &types, diags) {
            return None;
        }
        tsc_ctx = Some((tsc, types));
    } else {
        typings::check_schema(sdk, res, diags);
        if diags.has_errors() {
            return None;
        }
    }

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut sides_rec = Map::new();
    let mut toolchain: Option<Digests> = None;
    let mut ts_sides = Vec::new();
    for side in SIDES {
        let entries = side_entries(m, side);
        if entries.is_empty() {
            continue;
        }
        let mut tree: BTreeMap<String, (Vec<u8>, Origin)> = BTreeMap::new();
        let ts_entries: Vec<String> = entries
            .iter()
            .filter(|(_, e)| e.extension() == Some("ts"))
            .map(|(_, e)| e.as_str().to_owned())
            .collect();
        if !ts_entries.is_empty() {
            let Some((tsc, types)) = &tsc_ctx else {
                return None;
            };
            let out = work.join(format!("out-{}", side.as_str()));
            let req = CompileRequest {
                v: 1,
                root: res.root.to_string_lossy().into_owned(),
                side: side.as_str().to_owned(),
                entries: ts_entries,
                types: vec![types.to_string_lossy().into_owned()],
                shared_roots: shared_roots(res),
                source_maps: true,
                lint: "vn-ts-portable".to_owned(),
            };
            let (resp, req_path) = match tsc.compile(&req, work, &out) {
                Ok(r) => r,
                Err(e) => {
                    diags.error(None, e);
                    return None;
                }
            };
            if !resp.toolchain.pinned || resp.side != side.as_str() {
                diags.error(
                    None,
                    format!("vn-tsc answered for side {:?} with pinned = {}", resp.side, resp.toolchain.pinned),
                );
                return None;
            }
            for d in &resp.diagnostics {
                let at = match (&d.file, d.line) {
                    (Some(f), Some(l)) => Some(format!("{f}:{l}:{}", d.column.unwrap_or(1))),
                    (Some(f), None) => Some(f.clone()),
                    _ => None,
                };
                let msg = format!("{} {} ({} side)", d.code, d.message, side.as_str());
                if d.severity == "error" {
                    diags.error(at.as_deref(), msg);
                } else {
                    diags.warning(at.as_deref(), msg);
                }
            }
            if !resp.ok {
                if !diags.has_errors() {
                    diags.error(None, format!("vn-tsc failed on the {} side", side.as_str()));
                }
                return None;
            }
            match &toolchain {
                None => toolchain = Some(resp.toolchain.digests.clone()),
                Some(t) if *t == resp.toolchain.digests => {}
                Some(_) => {
                    diags.error(None, "vn-tsc reported different toolchain digests for two sides");
                    return None;
                }
            }
            for f in &resp.files {
                let p = out.join(&f.path);
                let data = match std::fs::read(&p) {
                    Ok(d) => d,
                    Err(e) => {
                        diags.error(None, format!("vn-tsc output {}: {e}", f.path));
                        return None;
                    }
                };
                if codec::hex(&codec::sha256(&data)) != f.sha256 {
                    diags.error(None, format!("vn-tsc output {} does not match its reported digest", f.path));
                    return None;
                }
                tree.insert(f.path.clone(), (data, Origin::VnTsc));
            }
            ts_sides.push(TsSide {
                side,
                request: req_path,
            });
        }
        for (path, data) in &res.files {
            if path.ends_with(".luau") && belongs_to(side, path) {
                if tree.contains_key(path) {
                    diags.error(
                        Some(path),
                        format!("collides with vn-tsc output of the {} side", side.as_str()),
                    );
                    continue;
                }
                tree.insert(path.clone(), (data.clone(), Origin::Source));
            }
        }
        let mut entry_rec = Map::new();
        for (label, e) in &entries {
            let target = match e.luau_counterpart() {
                Ok(t) => t,
                Err(err) => {
                    diags.error(Some(MANIFEST_FILE), err.to_string());
                    continue;
                }
            };
            if !tree.contains_key(target.as_str()) {
                diags.error(
                    Some(e.as_str()),
                    format!(
                        "the {} side's Luau entry {} is not in its module tree (a path segment naming another side \
                         keeps a file out of this side)",
                        side.as_str(),
                        target
                    ),
                );
            }
            entry_rec.insert(label.clone(), Value::String(target.as_str().to_owned()));
        }
        // The Luau check of every chunk, then the runtime's own caps over the tree.
        let mut texts: Vec<(String, String)> = Vec::new();
        for (path, (data, _)) in &tree {
            if path.ends_with(".luau")
                && let Err(e) = luau::check_chunk(path, data)
            {
                diags.error(Some(path), format!("Luau ({} side): {e}", side.as_str()));
            }
            match std::str::from_utf8(data) {
                Ok(t) => texts.push((path.clone(), t.to_owned())),
                Err(_) => diags.error(Some(path), "not valid UTF-8"),
            }
        }
        if let Err(e) = RuntimeBundle::new(texts.iter().map(|(p, t)| (p.as_str(), t.as_str()))) {
            diags.error(None, format!("{} side: {e}", side.as_str()));
        }
        let mut list = Vec::new();
        for (path, (data, origin)) in &tree {
            let bpath = format!("{}/{path}", side.as_str());
            let mut fe = file_entry(&bpath, data);
            if let Some(o) = fe.as_object_mut() {
                o.insert("origin".into(), Value::String(origin.as_str().to_owned()));
            }
            list.push(fe);
            files.insert(bpath, data.clone());
        }
        let mut rec = Map::new();
        if side == Side::Service {
            rec.insert("services".into(), Value::Object(entry_rec));
        } else if let Some(v) = entry_rec.remove("entry") {
            rec.insert("entry".into(), v);
        }
        rec.insert("files".into(), Value::Array(list));
        sides_rec.insert(side.as_str().to_owned(), Value::Object(rec));
    }
    if diags.has_errors() {
        return None;
    }

    // Declared non-script files.
    let mut extra = Vec::new();
    let mut extra_paths: Vec<&str> = m.schema.iter().map(ModulePath::as_str).collect();
    extra_paths.extend(m.ui_views.iter().map(ModulePath::as_str));
    extra_paths.sort_unstable();
    extra_paths.dedup();
    for p in extra_paths {
        let data = res.file(p).map(<[u8]>::to_vec).unwrap_or_default();
        let bpath = format!("{RESOURCE_DIR}/{p}");
        extra.push(file_entry(&bpath, &data));
        files.insert(bpath, data);
    }

    // The built manifest: the source text plus the [build] digests, parsed again by the runtime's parser.
    let mut built_manifest = res.manifest_text.clone();
    if let Some(t) = &toolchain {
        if !built_manifest.ends_with('\n') {
            built_manifest.push('\n');
        }
        built_manifest.push_str(&format!(
            "\n# Written by `vn build`: the toolchain and declaration digests of this bundle (ADR-0004 §b.6).\n\
             [build]\nvn_tsc = \"sha256:{}\"\ntypescript = \"sha256:{}\"\nlualib = \"sha256:{}\"\ntypes = \"sha256:{}\"\n",
            t.vn_tsc, t.typescript, t.lualib, t.types
        ));
    }
    match Manifest::parse(&built_manifest) {
        Ok(bm) if bm.build.is_some() == toolchain.is_some() => {}
        Ok(_) => {
            diags.error(Some(MANIFEST_FILE), "the built manifest lost its [build] table");
            return None;
        }
        Err(e) => {
            diags.error(Some(MANIFEST_FILE), format!("the built manifest does not parse: {e}"));
            return None;
        }
    }
    let manifest_bytes = built_manifest.into_bytes();

    let source = res.source_digest();
    let source_tag = format!("sha256:{}", codec::hex(&source));
    let mut record = json!({
        "format": FORMAT,
        "resource": m.name.as_str(),
        "version": m.version.to_string(),
        "api": m.api.to_string(),
        "manifest": file_entry(MANIFEST_FILE, &manifest_bytes),
        "sides": Value::Object(sides_rec),
        "files": Value::Array(extra),
        "source": {"sha256": source_tag, "files": res.files.len() as u64},
        "provenance": {"packages": [{
            "name": m.name.as_str(),
            "publisher": m.publisher.clone().unwrap_or_default(),
            "source": source_tag,
        }]},
    });
    if let (Some(t), Some(o)) = (&toolchain, record.as_object_mut()) {
        o.insert(
            "toolchain".into(),
            json!({
                "vn_tsc": format!("sha256:{}", t.vn_tsc),
                "typescript": format!("sha256:{}", t.typescript),
                "lualib": format!("sha256:{}", t.lualib),
                "types": format!("sha256:{}", t.types),
            }),
        );
    }
    let record = match codec::canonical(&record) {
        Ok(r) => r,
        Err(e) => {
            diags.error(None, format!("bundle record: {}", e.0));
            return None;
        }
    };
    files.insert(MANIFEST_FILE.to_owned(), manifest_bytes);
    files.insert(RECORD_FILE.to_owned(), record.clone());
    let digest = codec::sha256(&record);
    Some(Built {
        files,
        record,
        digest,
        ts_sides,
        reference: format!("{}@{}", m.name.as_str(), m.version),
    })
}

/// Writes `built` to `out` atomically (a private staging directory next to it, then a rename). An existing `out` is
/// replaced only if it is empty or a previous bundle (holds `bundle.json`); anything else is refused. With `key`, the
/// signature is written too.
pub fn write(built: &Built, out: &Path, key: Option<&OperatorKey>) -> Result<(), String> {
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    match std::fs::symlink_metadata(out) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(format!("{} exists and is not a directory; refusing to replace it", out.display()));
        }
        Ok(_) => {
            let empty = std::fs::read_dir(out)
                .map_err(|e| format!("{}: {e}", out.display()))?
                .next()
                .is_none();
            if !empty && !out.join(RECORD_FILE).is_file() {
                return Err(format!(
                    "{} exists and is not a bundle (no {RECORD_FILE}); refusing to replace it",
                    out.display()
                ));
            }
        }
        Err(_) => {}
    }
    let staging = tempfile::Builder::new()
        .prefix(".vn-bundle-")
        .tempdir_in(&parent)
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    for (rel, data) in &built.files {
        let p = staging.path().join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&p, data).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if let Some(k) = key {
        let env = k.envelope(PAYLOAD_TYPE, &built.record)?;
        let p = staging.path().join(SIGNATURE_FILE);
        std::fs::write(&p, env).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    #[cfg(unix)]
    {
        // A bundle is public content (assets serve it to clients): make it world-readable, unlike the 0700 staging
        // directory tempfile creates.
        use std::os::unix::fs::PermissionsExt;
        set_modes(staging.path(), 0o755, 0o644)?;
        std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", staging.path().display()))?;
    }
    if out.exists() {
        std::fs::remove_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let staged = staging.keep();
    std::fs::rename(&staged, out).map_err(|e| {
        let _ = std::fs::remove_dir_all(&staged);
        format!("{}: {e}", out.display())
    })
}

#[cfg(unix)]
fn set_modes(dir: &Path, dmode: u32, fmode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = e.map_err(|e| e.to_string())?.path();
        let meta = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.is_dir() {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(dmode))
                .map_err(|e| format!("{}: {e}", p.display()))?;
            set_modes(&p, dmode, fmode)?;
        } else {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(fmode))
                .map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_directory_rule_matches_the_runtime() {
        assert!(belongs_to(Side::Sim, "src/sim/main.luau"));
        assert!(belongs_to(Side::Sim, "src/shared/util.luau"));
        assert!(!belongs_to(Side::Sim, "src/client/main.luau"));
        assert!(!belongs_to(Side::Client, "src/sim/main.luau"));
        assert!(!belongs_to(Side::Client, "src/server/x.luau"));
        assert!(belongs_to(Side::Client, "src/client.luau"), "only whole segments count");
        assert!(belongs_to(Side::Service, "src/service/orders.luau"));
    }
}
