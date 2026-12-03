// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn verify`: rebuild a bundle from its source and require it byte for byte (ADR-0004 §b.6, contracts §5.6, §5.17).
//!
//! Runs on the operator's build machine against the publisher's source:
//! 1. the shipped bundle is read as untrusted input: its record must be canonical `vn-bundle/1`, every listed file must
//!    exist with its digest, and nothing else may be in the bundle (symlinks refused);
//! 2. its toolchain digests must be the SDK's pinned ones (unknown vn-tsc, TypeScript or lualib digests are refused);
//! 3. the source is rebuilt with the same pipeline as `vn build`; the rebuilt record must equal the shipped one, which
//!    pins every file's bytes; for TypeScript sides vn-tsc's own `verify` also recompiles against the shipped tree;
//! 4. a signature, if shipped, must be a valid envelope over the shipped record; it is checked against the operator key
//!    when one is configured;
//! 5. with an operator key, a signed attestation is written into `resources.lock` (nodes refuse prebuilt third-party
//!    TypeScript without one). Without a key nothing is attested.
//!
//! `resources.lock` (format `vn-resources-lock/1` [INVENTED]): `{"format", "resources": {"<name>@<version>":
//! {"bundle": "sha256:..", "attestation": <DSSE envelope>}}}`; the attestation payload is canonical JSON
//! `{"type": "vn-verify/1", "resource", "version", "bundle", "source", "toolchain", "operator"}`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::bundle::{self, Built, RECORD_FILE, SIGNATURE_FILE};
use crate::codec;
use crate::diag::Diags;
use crate::resource::Resource;
use crate::sdk::Sdk;
use crate::sign::{Envelope, OperatorKey};
use crate::tsc::Tsc;

/// `resources.lock` format.
pub const LOCK_FORMAT: &str = "vn-resources-lock/1";
/// DSSE payload type of an attestation [INVENTED].
pub const ATTESTATION_TYPE: &str = "application/vnd.vinetwork.verify-attestation.v1+json";
/// Largest `resources.lock` read [INVENTED].
const MAX_LOCK: u64 = 16 * 1024 * 1024;
/// Most files a shipped bundle may hold [INVENTED].
const MAX_BUNDLE_FILES: usize = 20_000;

/// What `vn verify` established.
#[derive(Debug)]
pub struct Verified {
    /// `name@version sha256:<hex>`.
    pub reference: String,
    /// Files compared.
    pub files: usize,
    /// Where the attestation went, if written.
    pub attested: Option<PathBuf>,
}

/// Reads the shipped bundle at `dir`: every regular file, by `/` path (bounded; symlinks refused).
fn read_tree(dir: &Path, diags: &mut Diags) -> BTreeMap<String, Vec<u8>> {
    fn go(
        d: &Path,
        base: &Path,
        depth: usize,
        out: &mut BTreeMap<String, Vec<u8>>,
        diags: &mut Diags,
    ) {
        if depth > 40 {
            diags.error(None, format!("{}: nested too deep", d.display()));
            return;
        }
        let Ok(rd) = std::fs::read_dir(d) else {
            diags.error(None, format!("{}: cannot read", d.display()));
            return;
        };
        let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for p in paths {
            let rel = match p.strip_prefix(base) {
                Ok(r) => r
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/"),
                Err(_) => continue,
            };
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                diags.error(Some(&rel), "cannot stat");
                continue;
            };
            if meta.file_type().is_symlink() {
                diags.error(Some(&rel), "symlink inside the bundle");
            } else if meta.is_dir() {
                go(&p, base, depth + 1, out, diags);
            } else if out.len() >= MAX_BUNDLE_FILES || meta.len() > 64 * 1024 * 1024 {
                diags.error(Some(&rel), "bundle exceeds the verifier's limits");
                return;
            } else {
                match std::fs::read(&p) {
                    Ok(b) => {
                        out.insert(rel, b);
                    }
                    Err(e) => diags.error(Some(&rel), e.to_string()),
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    go(dir, dir, 0, &mut out, diags);
    out
}

/// The `(path, sha256 tag)` list a record declares, or why it is malformed.
fn listed_files(record: &Value) -> Result<Vec<(String, String)>, String> {
    let entry = |v: &Value| -> Result<(String, String), String> {
        let p = v
            .get("path")
            .and_then(Value::as_str)
            .ok_or("file entry without path")?;
        let s = v
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| codec::parse_sha256_tag(s).is_some())
            .ok_or("file entry without a sha256:<hex> digest")?;
        Ok((p.to_owned(), s.to_owned()))
    };
    let mut out = vec![entry(
        record.get("manifest").ok_or("record has no manifest")?,
    )?];
    let sides = record
        .get("sides")
        .and_then(Value::as_object)
        .ok_or("record has no sides")?;
    for (side, rec) in sides {
        if !bundle::SIDES.iter().any(|s| s.as_str() == side) {
            return Err(format!("unknown side {side:?}"));
        }
        for f in rec
            .get("files")
            .and_then(Value::as_array)
            .ok_or("side without files")?
        {
            let (p, s) = entry(f)?;
            if !p.starts_with(&format!("{side}/")) {
                return Err(format!("{p} is listed under the {side} side"));
            }
            out.push((p, s));
        }
    }
    for f in record
        .get("files")
        .and_then(Value::as_array)
        .ok_or("record has no files list")?
    {
        out.push(entry(f)?);
    }
    Ok(out)
}

/// The toolchain digests a record carries (plain hex), if any.
fn record_toolchain(record: &Value) -> Option<BTreeMap<&'static str, String>> {
    let t = record.get("toolchain")?;
    let mut out = BTreeMap::new();
    for k in ["vn_tsc", "typescript", "lualib", "types"] {
        let v = t.get(k)?.as_str()?;
        out.insert(k, codec::hex(&codec::parse_sha256_tag(v)?));
    }
    Some(out)
}

/// `vn verify`. `key` signs the attestation into `lock`.
pub fn verify(
    sdk: &Sdk,
    res: &Resource,
    bundle_dir: &Path,
    key: Option<&OperatorKey>,
    lock: &Path,
    diags: &mut Diags,
) -> Option<Verified> {
    // 1. The shipped bundle.
    let shipped = read_tree(bundle_dir, diags);
    if diags.has_errors() {
        return None;
    }
    let Some(record_bytes) = shipped.get(RECORD_FILE) else {
        diags.error(
            None,
            format!("{}: no {RECORD_FILE}: not a bundle", bundle_dir.display()),
        );
        return None;
    };
    if record_bytes.len() > bundle::MAX_RECORD || !codec::is_canonical(record_bytes) {
        diags.error(Some(RECORD_FILE), "not a canonical bundle record");
        return None;
    }
    let record: Value = match serde_json::from_slice(record_bytes) {
        Ok(v) => v,
        Err(e) => {
            diags.error(Some(RECORD_FILE), e.to_string());
            return None;
        }
    };
    if record.get("format").and_then(Value::as_str) != Some(bundle::FORMAT) {
        diags.error(
            Some(RECORD_FILE),
            format!("format is not {}", bundle::FORMAT),
        );
        return None;
    }
    let listed = match listed_files(&record) {
        Ok(l) => l,
        Err(e) => {
            diags.error(Some(RECORD_FILE), e);
            return None;
        }
    };
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for (p, s) in listed {
        if expected.insert(p.clone(), s).is_some() {
            diags.error(Some(RECORD_FILE), format!("{p} is listed twice"));
        }
    }
    for (p, want) in &expected {
        match shipped.get(p) {
            None => diags.error(Some(p), "listed in the record but missing from the bundle"),
            Some(data) if codec::sha256_tag(data) != *want => {
                diags.error(Some(p), "differs from the digest in the record")
            }
            Some(_) => {}
        }
    }
    for p in shipped.keys() {
        if p != RECORD_FILE && p != SIGNATURE_FILE && !expected.contains_key(p) {
            diags.error(Some(p), "in the bundle but not in its record");
        }
    }
    if diags.has_errors() {
        return None;
    }

    // 2. Known toolchain digests only.
    let shipped_tc = record_toolchain(&record);
    if record.get("toolchain").is_some() && shipped_tc.is_none() {
        diags.error(Some(RECORD_FILE), "malformed toolchain digests");
        return None;
    }
    if let Some(tc) = &shipped_tc {
        match sdk.pinned_tsc() {
            Ok(pinned) => {
                for (k, want) in [
                    ("vn_tsc", &pinned.vn_tsc),
                    ("typescript", &pinned.typescript),
                    ("lualib", &pinned.lualib),
                ] {
                    if tc.get(k) != Some(want) {
                        diags.error(
                            Some(RECORD_FILE),
                            format!("unknown {k} digest: this SDK pins {want}; the bundle was built by another toolchain"),
                        );
                    }
                }
            }
            Err(e) => diags.error(None, e),
        }
        if diags.has_errors() {
            return None;
        }
    }

    // 3. Rebuild and compare.
    let work = match tempfile::Builder::new().prefix("vn-verify-").tempdir() {
        Ok(w) => w,
        Err(e) => {
            diags.error(None, format!("work directory: {e}"));
            return None;
        }
    };
    let rebuilt: Built = bundle::build(sdk, res, work.path(), diags)?;
    if rebuilt.record != *record_bytes {
        let mut differ = Vec::new();
        for (p, data) in &rebuilt.files {
            if p == RECORD_FILE {
                continue;
            }
            match shipped.get(p) {
                None => differ.push(format!("{p} (only in the rebuild)")),
                Some(s) if s != data => differ.push(format!("{p} (bytes differ)")),
                Some(_) => {}
            }
        }
        for p in shipped.keys() {
            if p != RECORD_FILE && p != SIGNATURE_FILE && !rebuilt.files.contains_key(p) {
                differ.push(format!("{p} (only in the shipped bundle)"));
            }
        }
        if differ.is_empty() {
            differ.push("the bundle record (source digest, provenance or entries)".to_owned());
        }
        diags.error(
            None,
            format!(
                "the rebuild is not byte-identical to the shipped bundle: {}",
                differ.join(", ")
            ),
        );
        return None;
    }
    if !rebuilt.ts_sides.is_empty() {
        let tsc = match Tsc::locate() {
            Ok(t) => t,
            Err(e) => {
                diags.error(None, e);
                return None;
            }
        };
        let Some(tc) = &shipped_tc else {
            diags.error(
                Some(RECORD_FILE),
                "TypeScript sides without toolchain digests",
            );
            return None;
        };
        for ts in &rebuilt.ts_sides {
            let side = ts.side.as_str();
            let prefix = format!("{side}/");
            let files: Vec<Value> = record
                .pointer(&format!("/sides/{side}/files"))
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter(|f| f.get("origin").and_then(Value::as_str) == Some("vn-tsc"))
                .filter_map(|f| {
                    let p = f.get("path")?.as_str()?.strip_prefix(&prefix)?;
                    let s = codec::parse_sha256_tag(f.get("sha256")?.as_str()?)?;
                    Some(json!({"path": p, "sha256": codec::hex(&s)}))
                })
                .collect();
            let expect = json!({"v": 1, "toolchain": {"digests": tc}, "files": files});
            let expect_path = work.path().join(format!("expect-{side}.json"));
            if let Err(e) = std::fs::write(&expect_path, expect.to_string()) {
                diags.error(None, format!("{}: {e}", expect_path.display()));
                return None;
            }
            match tsc.verify(&ts.request, &expect_path, &bundle_dir.join(side)) {
                Ok(r) if r.ok => {}
                Ok(r) => {
                    diags.error(
                        None,
                        format!("vn-tsc verify ({side} side): {}", r.problems.join("; ")),
                    );
                    return None;
                }
                Err(e) => {
                    diags.error(None, e);
                    return None;
                }
            }
        }
    }

    // 4. The shipped signature.
    if let Some(sig) = shipped.get(SIGNATURE_FILE) {
        match Envelope::parse(sig) {
            Ok(env) if env.payload_type == bundle::PAYLOAD_TYPE && env.payload == *record_bytes => {
                let ids: Vec<&str> = env.signatures.iter().map(|(k, _)| k.as_str()).collect();
                match key {
                    Some(k) if env.signed_by(&k.verifying_key()) => {
                        diags.note(format!("signed by the operator key {}", k.key_id()));
                    }
                    Some(k) => diags.warning(
                        Some(SIGNATURE_FILE),
                        format!(
                            "signed by {}, not by the configured operator key {}",
                            ids.join(", "),
                            k.key_id()
                        ),
                    ),
                    None => diags.note(format!(
                        "signed by {} (not checked: no operator key configured)",
                        ids.join(", ")
                    )),
                }
            }
            Ok(_) => {
                diags.error(
                    Some(SIGNATURE_FILE),
                    "the envelope does not sign this bundle record",
                );
                return None;
            }
            Err(e) => {
                diags.error(Some(SIGNATURE_FILE), e);
                return None;
            }
        }
    }

    // 5. The attestation.
    let mut attested = None;
    if let Some(k) = key {
        let statement = json!({
            "type": "vn-verify/1",
            "resource": res.manifest.name.as_str(),
            "version": res.manifest.version.to_string(),
            "bundle": format!("sha256:{}", codec::hex(&rebuilt.digest)),
            "source": record.pointer("/source/sha256").cloned().unwrap_or(Value::Null),
            "toolchain": record.get("toolchain").cloned().unwrap_or(Value::Null),
            "operator": k.key_id(),
        });
        let payload = match codec::canonical(&statement) {
            Ok(p) => p,
            Err(e) => {
                diags.error(None, format!("attestation: {}", e.0));
                return None;
            }
        };
        let env = match k.envelope(ATTESTATION_TYPE, &payload) {
            Ok(e) => e,
            Err(e) => {
                diags.error(None, e);
                return None;
            }
        };
        if let Err(e) = write_lock(lock, &rebuilt.reference, &rebuilt.digest, &env) {
            diags.error(None, e);
            return None;
        }
        attested = Some(lock.to_path_buf());
    } else {
        diags.note(
            "no operator key configured (--key or $VN_OPERATOR_KEY_FILE): verified, but no attestation was written",
        );
    }
    Some(Verified {
        reference: rebuilt.display_ref(),
        files: expected.len(),
        attested,
    })
}

/// Adds or replaces `reference`'s entry in `lock` (written through a temporary file and a rename).
pub fn write_lock(
    lock: &Path,
    reference: &str,
    digest: &[u8; 32],
    envelope: &[u8],
) -> Result<(), String> {
    let mut doc = match std::fs::metadata(lock) {
        Ok(m) if m.len() > MAX_LOCK => return Err(format!("{}: too large", lock.display())),
        Ok(_) => {
            let text = std::fs::read(lock).map_err(|e| format!("{}: {e}", lock.display()))?;
            let v: Value =
                serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", lock.display()))?;
            if v.get("format").and_then(Value::as_str) != Some(LOCK_FORMAT) {
                return Err(format!("{}: not a {LOCK_FORMAT} file", lock.display()));
            }
            v
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            json!({"format": LOCK_FORMAT, "resources": {}})
        }
        Err(e) => return Err(format!("{}: {e}", lock.display())),
    };
    let env: Value = serde_json::from_slice(envelope).map_err(|e| e.to_string())?;
    let resources = doc
        .get_mut("resources")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| format!("{}: no resources table", lock.display()))?;
    let mut entry = Map::new();
    entry.insert(
        "bundle".into(),
        Value::String(format!("sha256:{}", codec::hex(digest))),
    );
    entry.insert("attestation".into(), env);
    resources.insert(reference.to_owned(), Value::Object(entry));
    let mut text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    text.push('\n');
    let dir = match lock.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".resources.lock-")
        .tempfile_in(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    std::io::Write::write_all(&mut tmp, text.as_bytes()).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
    }
    tmp.persist(lock)
        .map_err(|e| format!("{}: {e}", lock.display()))?;
    Ok(())
}

/// Checks the attestation for `reference` in `lock` against `vk` (what a node's intake does with `resources.lock`).
#[cfg(test)]
pub fn lock_attests(
    lock: &Path,
    reference: &str,
    digest: &[u8; 32],
    vk: &ed25519_dalek::VerifyingKey,
) -> bool {
    let Ok(text) = std::fs::read(lock) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&text) else {
        return false;
    };
    let Some(entry) = v.pointer(&format!(
        "/resources/{}",
        reference.replace('~', "~0").replace('/', "~1")
    )) else {
        return false;
    };
    let want = format!("sha256:{}", codec::hex(digest));
    if entry.get("bundle").and_then(Value::as_str) != Some(want.as_str()) {
        return false;
    }
    let Some(env) = entry
        .get("attestation")
        .and_then(|e| codec::canonical(e).ok())
    else {
        return false;
    };
    let Ok(env) = Envelope::parse(&env) else {
        return false;
    };
    let Ok(stmt) = serde_json::from_slice::<Value>(&env.payload) else {
        return false;
    };
    env.payload_type == ATTESTATION_TYPE
        && env.signed_by(vk)
        && stmt.get("bundle").and_then(Value::as_str) == Some(want.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::tests::write_key;

    const MANIFEST: &str = "[resource]\nname = \"acme-v\"\nversion = \"1.2.3\"\napi = \"0.2\"\npublisher = \"acme\"\n\n\
                            [sides.sim]\nentry = \"src/sim/main.luau\"\n\n[sides.client]\nentry = \"src/client/main.luau\"\n";

    /// A Luau-only resource (no Node needed) in `dir`.
    fn resource(dir: &Path) {
        for (p, text) in [
            ("vn-resource.toml", MANIFEST),
            (
                "src/sim/main.luau",
                "local util = require(\"../shared/util\")\nreturn util.twice(2)\n",
            ),
            ("src/client/main.luau", "return nil\n"),
            (
                "src/shared/util.luau",
                "local M = {}\nfunction M.twice(x: number): number return x * 2 end\nreturn M\n",
            ),
        ] {
            let f = dir.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        }
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        src: PathBuf,
        out: PathBuf,
        lock: PathBuf,
        key: OperatorKey,
        sdk: Sdk,
    }

    /// Builds the resource into `out`, signed by a fresh operator key.
    fn built() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("acme-v");
        resource(&src);
        let key = OperatorKey::load(&write_key(tmp.path(), "op.pem")).unwrap();
        let sdk = Sdk::locate(None).unwrap();
        let out = tmp.path().join("dist");
        let res = Resource::load(&src, Some(&out)).unwrap();
        let work = tempfile::tempdir().unwrap();
        let mut d = Diags::default();
        let b = bundle::build(&sdk, &res, work.path(), &mut d)
            .unwrap_or_else(|| panic!("{}", d.render()));
        bundle::write(&b, &out, Some(&key)).unwrap();
        let lock = tmp.path().join("resources.lock");
        Fixture {
            _tmp: tmp,
            src,
            out,
            lock,
            key,
            sdk,
        }
    }

    fn run(f: &Fixture, key: Option<&OperatorKey>) -> (Option<Verified>, Diags) {
        let res = Resource::load(&f.src, Some(&f.out)).unwrap();
        let mut d = Diags::default();
        let v = verify(&f.sdk, &res, &f.out, key, &f.lock, &mut d);
        (v, d)
    }

    fn record_digest(f: &Fixture) -> [u8; 32] {
        codec::sha256(&std::fs::read(f.out.join(RECORD_FILE)).unwrap())
    }

    #[test]
    fn a_luau_bundle_verifies_and_the_attestation_checks_out() {
        let f = built();
        let (v, d) = run(&f, Some(&f.key));
        let v = v.unwrap_or_else(|| panic!("{}", d.render()));
        assert_eq!(v.attested.as_deref(), Some(f.lock.as_path()));
        // The manifest, two sim modules (main, shared util) and two client modules (main, shared util).
        assert_eq!(v.files, 5, "{v:?}");
        let digest = record_digest(&f);
        assert!(lock_attests(
            &f.lock,
            "acme-v@1.2.3",
            &digest,
            &f.key.verifying_key()
        ));
        // Another key's attestation, another digest or another reference: no.
        let other = OperatorKey::load(&write_key(f._tmp.path(), "other.pem")).unwrap();
        assert!(!lock_attests(
            &f.lock,
            "acme-v@1.2.3",
            &digest,
            &other.verifying_key()
        ));
        assert!(!lock_attests(
            &f.lock,
            "acme-v@1.2.3",
            &[0; 32],
            &f.key.verifying_key()
        ));
        assert!(!lock_attests(
            &f.lock,
            "acme-v@1.2.4",
            &digest,
            &f.key.verifying_key()
        ));
        // Without a key: verified, nothing attested, the lock untouched.
        let before = std::fs::read(&f.lock).unwrap();
        let (v, _) = run(&f, None);
        assert!(v.unwrap().attested.is_none());
        assert_eq!(std::fs::read(&f.lock).unwrap(), before);
    }

    #[test]
    fn tampered_bundles_are_refused() {
        let f = built();
        let sim = f.out.join("sim/src/sim/main.luau");
        let original = std::fs::read(&sim).unwrap();
        // A changed file.
        std::fs::write(&sim, b"return 3\n").unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(
            d.render().contains("differs from the digest in the record"),
            "{}",
            d.render()
        );
        std::fs::write(&sim, &original).unwrap();
        // An extra file.
        std::fs::write(f.out.join("sim/extra.luau"), b"return 1\n").unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(d.render().contains("not in its record"), "{}", d.render());
        std::fs::remove_file(f.out.join("sim/extra.luau")).unwrap();
        // A missing file.
        std::fs::remove_file(&sim).unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(
            d.render().contains("missing from the bundle"),
            "{}",
            d.render()
        );
        std::fs::write(&sim, &original).unwrap();
        // A signature over another record.
        let sig = std::fs::read(f.out.join(SIGNATURE_FILE)).unwrap();
        let other = f.key.envelope(bundle::PAYLOAD_TYPE, b"{}").unwrap();
        std::fs::write(f.out.join(SIGNATURE_FILE), other).unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(
            d.render().contains("does not sign this bundle record"),
            "{}",
            d.render()
        );
        std::fs::write(f.out.join(SIGNATURE_FILE), sig).unwrap();
        // Restored: verifies again.
        assert!(run(&f, None).0.is_some());
    }

    #[test]
    fn a_rebuild_that_differs_from_the_shipped_bundle_is_refused() {
        let f = built();
        // The publisher's source changed after the bundle shipped: the rebuild is not the shipped bundle.
        std::fs::write(f.src.join("src/client/main.luau"), "return 1\n").unwrap();
        let (v, d) = run(&f, Some(&f.key));
        assert!(v.is_none());
        assert!(d.render().contains("not byte-identical"), "{}", d.render());
        assert!(!f.lock.exists(), "nothing is attested on a failure");
    }

    #[test]
    fn unknown_toolchain_digests_are_refused() {
        let f = built();
        // A record claiming a vn-tsc build by a toolchain this SDK does not pin.
        let mut rec: Value =
            serde_json::from_slice(&std::fs::read(f.out.join(RECORD_FILE)).unwrap()).unwrap();
        let z = format!("sha256:{}", "0".repeat(64));
        rec.as_object_mut().unwrap().insert(
            "toolchain".into(),
            json!({"vn_tsc": z, "typescript": z, "lualib": z, "types": z}),
        );
        std::fs::write(f.out.join(RECORD_FILE), codec::canonical(&rec).unwrap()).unwrap();
        std::fs::remove_file(f.out.join(SIGNATURE_FILE)).unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(
            d.render().contains("unknown vn_tsc digest"),
            "{}",
            d.render()
        );
        // A record that is not canonical JSON is refused before anything else.
        std::fs::write(f.out.join(RECORD_FILE), b"{ \"format\": \"vn-bundle/1\" }").unwrap();
        let (v, d) = run(&f, None);
        assert!(v.is_none());
        assert!(
            d.render().contains("not a canonical bundle record"),
            "{}",
            d.render()
        );
    }
}
