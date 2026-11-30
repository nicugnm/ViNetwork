// SPDX-License-Identifier: MIT OR Apache-2.0
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))] // validation module (ADR-0001 §4 I0)
//! Client-side verification of asset manifests and files (the vn-assets protocol, manifest format v1).
//!
//! The format is `vn-assets`'s ([`server/vn-assets/src/manifest.rs`], `[INVENTED]` v1 there): a DSSE v1 envelope
//! `{"payload":<b64>,"payloadType":"application/vnd.vinetwork.assets-manifest.v1+json","signatures":[{"keyid":<hex
//! sha256 of the key>,"sig":<b64 Ed25519>}]}` over the RFC 8785 canonical payload
//! `{"files":[{"digest":"sha256:<hex>","path":<path>,"size":<n>},…],"format":1,"resource":<name>,"version":"x.y.z"}`.
//! Client crates may not depend on server crates (arch-lint AL001), so this is an independent implementation of the
//! same protocol, pinned against `vn-assets` output by a golden vector in the tests; a shared core crate is a
//! chief-architect NEEDS from wave 2.
//!
//! Checks, in order, before anything is used: envelope size, schema and canonical form; payload type; payload
//! digest = the digest the server named (the resource list); an Ed25519 `verify_strict` signature by a trusted key;
//! canonical payload; the path grammar; no duplicate, case-colliding or directory-prefix paths (a file may not also
//! be a directory, T4secu-11); sizes within the caps. Files are then accepted only if their SHA-256 and size match.

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};
use vn_types::ResourceId;

/// DSSE payload type of an asset manifest (vn-assets `PAYLOAD_TYPE`).
pub const PAYLOAD_TYPE: &str = "application/vnd.vinetwork.assets-manifest.v1+json";
/// Manifest format version.
pub const FORMAT: u64 = 1;
/// Largest integer a canonical document carries (I-JSON).
pub const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// Client-side caps [INVENTED; the vn-assets defaults, except the totals a client accepts].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyLimits {
    /// Largest envelope.
    pub max_envelope: usize,
    /// Most signatures per envelope.
    pub max_signatures: usize,
    /// Most files per manifest.
    pub max_files: usize,
    /// Largest file.
    pub max_file: u64,
    /// Sum of file sizes a client downloads for one resource.
    pub max_total: u64,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        Self {
            max_envelope: 2 << 20,
            max_signatures: 4,
            max_files: 4096,
            max_file: 64 << 20,
            max_total: 256 << 20,
        }
    }
}

/// Why a manifest or file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Over a size cap.
    TooLarge(&'static str),
    /// Not JSON.
    Json,
    /// JSON of the wrong shape.
    Schema(&'static str),
    /// Not the RFC 8785 canonical encoding.
    NonCanonical,
    /// Another DSSE payload type.
    PayloadType,
    /// The payload does not hash to the expected digest.
    DigestMismatch,
    /// No signature by a trusted key verified.
    Unsigned,
    /// A file path is invalid.
    Path(&'static str),
    /// Duplicate, case-colliding or directory-prefix path.
    PathCollision(String),
    /// A file's bytes do not match the manifest.
    FileMismatch(String),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::TooLarge(w) => write!(f, "{w} over the cap"),
            VerifyError::Json => f.write_str("not JSON"),
            VerifyError::Schema(w) => write!(f, "schema: {w}"),
            VerifyError::NonCanonical => f.write_str("not in canonical form"),
            VerifyError::PayloadType => f.write_str("wrong payload type"),
            VerifyError::DigestMismatch => f.write_str("payload digest mismatch"),
            VerifyError::Unsigned => f.write_str("no valid signature by a trusted key"),
            VerifyError::Path(w) => write!(f, "invalid path: {w}"),
            VerifyError::PathCollision(p) => {
                write!(f, "duplicate, case-colliding or prefix path {p}")
            }
            VerifyError::FileMismatch(p) => write!(f, "file {p} does not match its manifest entry"),
        }
    }
}

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Exactly 64 lower-case hex digits.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        let [hi, lo] = pair else { return None };
        *o = (hex_val(*hi)? << 4) | hex_val(*lo)?;
    }
    Some(out)
}

/// `sha256:<64 hex>`.
pub fn parse_digest(s: &str) -> Option<[u8; 32]> {
    hex32(s.strip_prefix("sha256:")?)
}

/// The key id of a verifying key: lower-case hex SHA-256 of its 32 bytes (vn-assets `key_id`).
pub fn key_id(key: &VerifyingKey) -> String {
    hex(&sha256(key.as_bytes()))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard padded base64 (RFC 4648 §4).
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    let sym = |i: u32| char::from(B64.get((i & 63) as usize).copied().unwrap_or(b'A'));
    for chunk in bytes.chunks(3) {
        let (a, b, c) = match *chunk {
            [a] => (a, 0, 0),
            [a, b] => (a, b, 0),
            [a, b, c] => (a, b, c),
            _ => break,
        };
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        s.push(sym(n >> 18));
        s.push(sym(n >> 12));
        s.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        s.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
    s
}

fn b64_val(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c.checked_sub(b'A')?,
        b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26)?,
        b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52)?,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// Strict padded base64: one encoding per byte string (bad length, stray padding and non-zero pad bits refused).
pub fn base64_decode(s: &str, max: usize) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 || (bytes.len() / 4).saturating_mul(3) > max.saturating_add(2) {
        return None;
    }
    let quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(quads.saturating_mul(3));
    for (i, q) in bytes.chunks_exact(4).enumerate() {
        let [c0, c1, c2, c3] = q else { return None };
        let last = i.saturating_add(1) == quads;
        let pad = match (*c2, *c3) {
            (b'=', b'=') if last => 2,
            (_, b'=') if last => 1,
            _ => 0,
        };
        let v0 = b64_val(*c0)?;
        let v1 = b64_val(*c1)?;
        let v2 = if pad == 2 { 0 } else { b64_val(*c2)? };
        let v3 = if pad >= 1 { 0 } else { b64_val(*c3)? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        let [_, x, y, z] = n.to_be_bytes();
        match pad {
            0 => out.extend_from_slice(&[x, y, z]),
            1 if z == 0 => out.extend_from_slice(&[x, y]),
            2 if y == 0 && z == 0 => out.push(x),
            _ => return None,
        }
    }
    (out.len() <= max).then_some(out)
}

/// RFC 8785 string (the subset vn-assets writes: `"` `\` and controls escaped, everything else literal UTF-8).
fn jcs_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => {
                let v = u32::from(c);
                out.push_str("\\u00");
                out.push(char::from(
                    HEX.get((v >> 4) as usize).copied().unwrap_or(b'0'),
                ));
                out.push(char::from(
                    HEX.get((v & 15) as usize).copied().unwrap_or(b'0'),
                ));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Re-encode a parsed JSON value in RFC 8785 form for the manifest subset (strings, non-negative safe integers,
/// arrays, objects with ASCII member names). `None` for anything outside the subset.
fn jcs(v: &Json, out: &mut String, depth: usize) -> Option<()> {
    if depth > 8 {
        return None;
    }
    match v {
        Json::String(s) => jcs_string(out, s),
        Json::Number(n) => {
            let x = n.as_u64().filter(|x| *x <= MAX_SAFE_INT)?;
            out.push_str(&x.to_string());
        }
        Json::Array(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(it, out, depth.saturating_add(1))?;
            }
            out.push(']');
        }
        Json::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if keys.iter().any(|k| !k.is_ascii()) {
                return None;
            }
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(out, k);
                out.push(':');
                jcs(m.get(*k)?, out, depth.saturating_add(1))?;
            }
            out.push('}');
        }
        Json::Null | Json::Bool(_) => return None,
    }
    Some(())
}

/// The canonical bytes of `bytes` if they parse; refuses duplicate members because the re-encoding then differs.
fn canonical_json(bytes: &[u8]) -> Result<Json, VerifyError> {
    let v: Json = serde_json::from_slice(bytes).map_err(|_| VerifyError::Json)?;
    let mut s = String::with_capacity(bytes.len());
    jcs(&v, &mut s, 0).ok_or(VerifyError::NonCanonical)?;
    if s.as_bytes() != bytes {
        return Err(VerifyError::NonCanonical);
    }
    Ok(v)
}

/// DSSE pre-authentication encoding (DSSE v1 `protocol.md`).
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(64));
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

const DEVICE_NAMES: &[&str] = &["con", "prn", "aux", "nul"];

/// The vn-assets path grammar: `/`-separated segments `[A-Za-z0-9._-]+`, never `.`/`..`, no trailing `.`, no Windows
/// device names, ≤ 255 bytes and 16 segments.
pub fn check_path(s: &str) -> Result<(), VerifyError> {
    if s.is_empty() || s.len() > 255 {
        return Err(VerifyError::Path("empty or longer than 255 bytes"));
    }
    let mut depth = 0usize;
    for seg in s.split('/') {
        depth = depth.saturating_add(1);
        if depth > 16 {
            return Err(VerifyError::Path("deeper than 16 segments"));
        }
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') {
            return Err(VerifyError::Path("empty, '.', '..' or dot-terminated segment"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(VerifyError::Path("characters outside [A-Za-z0-9._-]"));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_lowercase();
        let device = DEVICE_NAMES.contains(&stem.as_str())
            || ["com", "lpt"].iter().any(|p| {
                stem.strip_prefix(p)
                    .is_some_and(|r| r.len() == 1 && r.bytes().all(|b| b.is_ascii_digit()))
            });
        if device {
            return Err(VerifyError::Path("Windows device name"));
        }
    }
    Ok(())
}

/// One file of a verified manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path inside the resource.
    pub path: String,
    /// SHA-256 of the file.
    pub digest: [u8; 32],
    /// Size in bytes.
    pub size: u64,
}

/// A verified manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    /// The resource.
    pub resource: ResourceId,
    /// `major.minor.patch`.
    pub version: String,
    /// The files, sorted by path.
    pub files: Vec<FileEntry>,
    /// SHA-256 of the payload (its content address).
    pub digest: [u8; 32],
    /// Hex id of the trusted key that verified it.
    pub key_id: String,
}

impl VerifiedManifest {
    /// The entry of `path`.
    pub fn file(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }

    /// Check a file's bytes against its entry.
    pub fn check_file(&self, entry: &FileEntry, bytes: &[u8]) -> Result<(), VerifyError> {
        if u64::try_from(bytes.len()).ok() != Some(entry.size) || sha256(bytes) != entry.digest {
            return Err(VerifyError::FileMismatch(entry.path.clone()));
        }
        Ok(())
    }
}

/// Keys trusted to sign asset manifests (the operator's build key, contracts §5.7; given by the host).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeys {
    keys: Vec<(String, VerifyingKey)>,
}

impl TrustedKeys {
    /// From raw 32-byte Ed25519 public keys; invalid points are skipped and counted in the returned `usize`.
    pub fn from_raw(keys: &[[u8; 32]]) -> (Self, usize) {
        let mut out = Self::default();
        let mut bad = 0usize;
        for k in keys {
            match VerifyingKey::from_bytes(k) {
                Ok(vk) => out.keys.push((key_id(&vk), vk)),
                Err(_) => bad = bad.saturating_add(1),
            }
        }
        (out, bad)
    }
    /// No keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    fn get(&self, id: &str) -> Option<&VerifyingKey> {
        self.keys.iter().find(|(k, _)| k == id).map(|(_, v)| v)
    }
}

fn members<'a>(
    v: &'a Json,
    keys: &[&str],
    what: &'static str,
) -> Result<&'a serde_json::Map<String, Json>, VerifyError> {
    let obj = v.as_object().ok_or(VerifyError::Schema(what))?;
    if obj.len() != keys.len() || !keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(VerifyError::Schema(what));
    }
    Ok(obj)
}

fn str_of<'a>(
    m: &'a serde_json::Map<String, Json>,
    k: &str,
    what: &'static str,
) -> Result<&'a str, VerifyError> {
    m.get(k)
        .and_then(Json::as_str)
        .ok_or(VerifyError::Schema(what))
}

fn version_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 10
                && !(p.len() > 1 && p.starts_with('0'))
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok()
        })
}

/// Verify a DSSE envelope whose payload must hash to `expected` (the digest the server named).
pub fn verify_envelope(
    bytes: &[u8],
    trusted: &TrustedKeys,
    limits: &VerifyLimits,
    expected: &[u8; 32],
) -> Result<VerifiedManifest, VerifyError> {
    if bytes.len() > limits.max_envelope {
        return Err(VerifyError::TooLarge("manifest envelope"));
    }
    let env = canonical_json(bytes)?;
    let top = members(&env, &["payload", "payloadType", "signatures"], "envelope")?;
    if str_of(top, "payloadType", "payloadType")? != PAYLOAD_TYPE {
        return Err(VerifyError::PayloadType);
    }
    let payload = base64_decode(str_of(top, "payload", "payload")?, limits.max_envelope)
        .ok_or(VerifyError::Schema("payload base64"))?;
    let digest = sha256(&payload);
    if &digest != expected {
        return Err(VerifyError::DigestMismatch);
    }
    let sigs = top
        .get("signatures")
        .and_then(Json::as_array)
        .ok_or(VerifyError::Schema("signatures"))?;
    if sigs.is_empty() || sigs.len() > limits.max_signatures {
        return Err(VerifyError::Schema("signature count"));
    }
    let pae = pae(PAYLOAD_TYPE, &payload);
    let mut key_id = None;
    for s in sigs {
        let m = members(s, &["keyid", "sig"], "signature")?;
        let id = str_of(m, "keyid", "keyid")?;
        let sig = base64_decode(str_of(m, "sig", "sig")?, 64)
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .ok_or(VerifyError::Schema("sig"))?;
        if key_id.is_none()
            && trusted
                .get(id)
                .is_some_and(|vk| vk.verify_strict(&pae, &Signature::from_bytes(&sig)).is_ok())
        {
            key_id = Some(id.to_owned());
        }
    }
    let key_id = key_id.ok_or(VerifyError::Unsigned)?;
    let mut m = parse_payload(&payload, limits)?;
    m.digest = digest;
    m.key_id = key_id;
    Ok(m)
}

fn parse_payload(payload: &[u8], limits: &VerifyLimits) -> Result<VerifiedManifest, VerifyError> {
    let v = canonical_json(payload)?;
    let top = members(&v, &["files", "format", "resource", "version"], "manifest")?;
    if top.get("format").and_then(Json::as_u64) != Some(FORMAT) {
        return Err(VerifyError::Schema("unsupported format"));
    }
    let resource = ResourceId::new(str_of(top, "resource", "resource")?)
        .map_err(|_| VerifyError::Schema("resource name"))?;
    let version = str_of(top, "version", "version")?;
    if !version_ok(version) {
        return Err(VerifyError::Schema("version"));
    }
    let list = top
        .get("files")
        .and_then(Json::as_array)
        .ok_or(VerifyError::Schema("files"))?;
    if list.len() > limits.max_files {
        return Err(VerifyError::TooLarge("file count"));
    }
    let mut files = Vec::with_capacity(list.len());
    let mut total = 0u64;
    for f in list {
        let m = members(f, &["digest", "path", "size"], "file")?;
        let path = str_of(m, "path", "path")?;
        check_path(path)?;
        let digest =
            parse_digest(str_of(m, "digest", "digest")?).ok_or(VerifyError::Schema("digest"))?;
        let size = m
            .get("size")
            .and_then(Json::as_u64)
            .filter(|n| *n <= MAX_SAFE_INT)
            .ok_or(VerifyError::Schema("size"))?;
        if size > limits.max_file {
            return Err(VerifyError::TooLarge("file"));
        }
        total = total.saturating_add(size);
        files.push(FileEntry {
            path: path.to_owned(),
            digest,
            size,
        });
    }
    if total > limits.max_total {
        return Err(VerifyError::TooLarge("resource total"));
    }
    if files
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.path.as_bytes() >= b.path.as_bytes()))
    {
        // Canonical manifests list files sorted by path bytes, without duplicates.
        return Err(VerifyError::NonCanonical);
    }
    check_collisions(&files)?;
    Ok(VerifiedManifest {
        resource,
        version: version.to_owned(),
        files,
        digest: [0; 32],
        key_id: String::new(),
    })
}

/// Refuse two paths equal under ASCII case folding, and a path that is a (folded) directory prefix of another
/// (`ui` and `ui/index.html`): a file may not also be a directory on any client file system (T4secu-11).
pub fn check_collisions(files: &[FileEntry]) -> Result<(), VerifyError> {
    let mut folded: Vec<String> = files.iter().map(|f| f.path.to_ascii_lowercase()).collect();
    folded.sort();
    for w in folded.windows(2) {
        let [a, b] = w else { continue };
        if a == b {
            return Err(VerifyError::PathCollision(b.clone()));
        }
    }
    let set: std::collections::BTreeSet<&str> = folded.iter().map(String::as_str).collect();
    for p in &folded {
        let mut rest = p.as_str();
        while let Some((dir, _)) = rest.rsplit_once('/') {
            if set.contains(dir) {
                return Err(VerifyError::PathCollision(dir.to_owned()));
            }
            rest = dir;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    /// Build a canonical manifest payload and envelope the way vn-assets does (test signer).
    pub(crate) fn sign(
        seed: [u8; 32],
        resource: &str,
        files: &[(&str, &[u8])],
    ) -> (Vec<u8>, [u8; 32], [u8; 32]) {
        let mut sorted: Vec<(&str, &[u8])> = files.to_vec();
        sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut p = String::from("{\"files\":[");
        for (i, (path, body)) in sorted.iter().enumerate() {
            if i > 0 {
                p.push(',');
            }
            p.push_str(&format!(
                "{{\"digest\":\"sha256:{}\",\"path\":\"{path}\",\"size\":{}}}",
                hex(&sha256(body)),
                body.len()
            ));
        }
        p.push_str(&format!(
            "],\"format\":1,\"resource\":\"{resource}\",\"version\":\"1.0.0\"}}"
        ));
        let key = SigningKey::from_bytes(&seed);
        let sig = key.sign(&pae(PAYLOAD_TYPE, p.as_bytes()));
        let env = format!(
            "{{\"payload\":\"{}\",\"payloadType\":\"{PAYLOAD_TYPE}\",\"signatures\":[{{\"keyid\":\"{}\",\"sig\":\"{}\"}}]}}",
            base64_encode(p.as_bytes()),
            key_id(&key.verifying_key()),
            base64_encode(&sig.to_bytes())
        );
        (
            env.into_bytes(),
            sha256(p.as_bytes()),
            key.verifying_key().to_bytes(),
        )
    }

    fn keys(k: [u8; 32]) -> TrustedKeys {
        TrustedKeys::from_raw(&[k]).0
    }

    #[test]
    fn dsse_pae_vector() {
        // DSSE protocol.md example [CONFIRMED] (also pinned in vn-assets).
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    /// A manifest envelope produced by `vn_assets::ManifestSigner::from_seed(&[7; 32])` for resource `chat` 1.4.2
    /// with `client.luau` = `print(1)` and `ui/index.html` = `<p>hi</p>` (generated once with vn-assets at
    /// f17fd7d+; client crates cannot depend on server crates, so the vector is pasted).
    const VN_ASSETS_GOLDEN: &str = include_str!("golden/vn-assets-chat-1.4.2.dsse.json");

    #[test]
    fn verifies_a_vn_assets_envelope() {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
        let env = VN_ASSETS_GOLDEN.trim_end().as_bytes();
        let v: Json = serde_json::from_slice(env).unwrap();
        let payload = base64_decode(v["payload"].as_str().unwrap(), 1 << 20).unwrap();
        let digest = sha256(&payload);
        let m = verify_envelope(
            env,
            &keys(key.to_bytes()),
            &VerifyLimits::default(),
            &digest,
        )
        .unwrap();
        assert_eq!(m.resource.as_str(), "chat");
        assert_eq!(m.version, "1.4.2");
        let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["client.luau", "ui/index.html"]);
        let e = m.file("client.luau").unwrap().clone();
        assert!(m.check_file(&e, b"print(1)").is_ok());
        assert_eq!(
            m.check_file(&e, b"print(2)"),
            Err(VerifyError::FileMismatch("client.luau".into()))
        );
    }

    #[test]
    fn refuses_tampering() {
        let l = VerifyLimits::default();
        let (env, digest, pk) = sign([1; 32], "hello", &[("main.luau", b"print(1)")]);
        assert!(verify_envelope(&env, &keys(pk), &l, &digest).is_ok());
        // Wrong key, wrong digest.
        let (_, _, other) = sign([2; 32], "hello", &[]);
        assert_eq!(
            verify_envelope(&env, &keys(other), &l, &digest),
            Err(VerifyError::Unsigned)
        );
        assert_eq!(
            verify_envelope(&env, &keys(pk), &l, &[0; 32]),
            Err(VerifyError::DigestMismatch)
        );
        // Whitespace (non-canonical), reordered members, payload type.
        let text = String::from_utf8(env.clone()).unwrap();
        let spaced = text.replacen(":", ": ", 1);
        assert_eq!(
            verify_envelope(spaced.as_bytes(), &keys(pk), &l, &digest),
            Err(VerifyError::NonCanonical)
        );
        let retyped = text.replace(PAYLOAD_TYPE, "application/vnd.in-toto+json");
        assert_eq!(
            verify_envelope(retyped.as_bytes(), &keys(pk), &l, &digest),
            Err(VerifyError::PayloadType)
        );
        // A duplicate member collapses in the parser; re-encoding exposes it.
        let dup = text.replacen("{\"payload\"", "{\"payload\":\"\",\"payload\"", 1);
        assert!(verify_envelope(dup.as_bytes(), &keys(pk), &l, &digest).is_err());
        assert_eq!(
            verify_envelope(b"\xff", &keys(pk), &l, &digest),
            Err(VerifyError::Json)
        );
        // Too large.
        let small = VerifyLimits {
            max_envelope: 10,
            ..VerifyLimits::default()
        };
        assert!(matches!(
            verify_envelope(&env, &keys(pk), &small, &digest),
            Err(VerifyError::TooLarge(_))
        ));
    }

    #[test]
    fn refuses_bad_paths_and_prefix_collisions() {
        let l = VerifyLimits::default();
        for bad in ["../x", "a//b", "con.txt", "x.", "a b"] {
            let (env, digest, pk) = sign([1; 32], "hello", &[(bad, b"1")]);
            assert!(
                matches!(
                    verify_envelope(&env, &keys(pk), &l, &digest),
                    Err(VerifyError::Path(_))
                ),
                "{bad}"
            );
        }
        // `ui` is a file and a directory (T4secu-11), also under case folding.
        let (env, digest, pk) = sign([1; 32], "hello", &[("ui", b"1"), ("ui/index.html", b"2")]);
        assert!(matches!(
            verify_envelope(&env, &keys(pk), &l, &digest),
            Err(VerifyError::PathCollision(_))
        ));
        let (env, digest, pk) = sign([1; 32], "hello", &[("UI", b"1"), ("ui/x.png", b"2")]);
        assert!(matches!(
            verify_envelope(&env, &keys(pk), &l, &digest),
            Err(VerifyError::PathCollision(_))
        ));
        let (env, digest, pk) = sign([1; 32], "hello", &[("A.luau", b"1"), ("a.luau", b"2")]);
        assert!(matches!(
            verify_envelope(&env, &keys(pk), &l, &digest),
            Err(VerifyError::PathCollision(_))
        ));
    }

    #[test]
    fn base64_is_strict() {
        assert_eq!(base64_decode("aGk=", 10).as_deref(), Some(&b"hi"[..]));
        assert!(base64_decode("aGl=", 10).is_none(), "non-zero pad bits");
        assert!(base64_decode("aGk", 10).is_none());
        assert!(base64_decode("a=Gk", 10).is_none());
        for n in 0..20usize {
            let b: Vec<u8> = (0..n as u8).collect();
            assert_eq!(base64_decode(&base64_encode(&b), 64).unwrap(), b);
        }
    }
}
