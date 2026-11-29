// SPDX-License-Identifier: MIT OR Apache-2.0
//! Asset manifests: the hashes of a resource version's client files, signed in a DSSE envelope.
//!
//! Signing follows the project's manifest rule (ADR-0004 §g, contracts §5.7 "Ed25519, DSSE over RFC 8785", threat
//! model FZ-21 "non-canonical or unsigned input refused"):
//!
//! - the **payload** is the RFC 8785 canonical JSON of the manifest (format `[INVENTED]` v1):
//!   `{"files":[{"digest":"sha256:<hex>","path":"<AssetPath>","size":<n>},…],"format":1,"resource":"<ResourceId>",
//!   "version":"<major.minor.patch>"}` with files sorted by path bytes, unique, and unique under ASCII case folding;
//! - the **envelope** is DSSE v1 (`[CONFIRMED]`: secure-systems-lab/dsse `envelope.md`, `protocol.md`):
//!   `{"payload":<b64>,"payloadType":<type>,"signatures":[{"keyid":<id>,"sig":<b64>}]}`, each signature an Ed25519
//!   signature over `PAE(type, payload)` = `"DSSEv1" SP len(type) SP type SP len(payload) SP payload`; we also write
//!   and require the envelope in canonical form;
//! - the **manifest digest** (its content address) is the SHA-256 of the payload bytes, so the envelope can gain or
//!   rotate signatures without changing the manifest's name, and a client that learned the digest from its
//!   session-signed resource list (contracts §5.7) can fetch it from any static host and check it.
//!
//! Verification checks size, envelope schema and canonical form, payload type, payload digest and a trusted
//! signature **before** the payload is parsed; the payload must then itself be canonical.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde_json::Value;
use vn_types::{ResourceId, ResourceVersion};

use crate::codec::{Jcs, MAX_SAFE_INT, base64_decode, base64_encode};
use crate::digest::Digest;
use crate::limits::AssetLimits;
use crate::path::{AssetPath, PathError};

/// DSSE payload type of an asset manifest `[INVENTED]`.
pub const PAYLOAD_TYPE: &str = "application/vnd.vinetwork.assets-manifest.v1+json";
/// Manifest format version.
pub const FORMAT: u64 = 1;

/// Why a manifest or envelope was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    /// Larger than the envelope cap.
    #[error("manifest envelope too large")]
    TooLarge,
    /// Not JSON.
    #[error("not JSON")]
    Json,
    /// JSON of the wrong shape.
    #[error("schema: {0}")]
    Schema(&'static str),
    /// Valid, but not the RFC 8785 canonical encoding.
    #[error("not in canonical form")]
    NonCanonical,
    /// Another DSSE payload type.
    #[error("wrong payload type")]
    PayloadType,
    /// The payload does not hash to the expected digest.
    #[error("payload digest mismatch")]
    DigestMismatch,
    /// No signature by a trusted key verified.
    #[error("no valid signature by a trusted key")]
    Unsigned,
    /// A file path is invalid.
    #[error(transparent)]
    Path(#[from] PathError),
    /// Two files share a path, or paths collide under case folding.
    #[error("duplicate or case-colliding path {0}")]
    Duplicate(String),
    /// More files than allowed.
    #[error("too many files")]
    TooManyFiles,
    /// A file or the whole manifest is larger than allowed.
    #[error("file or manifest size over the cap")]
    TooBig,
}

/// One client file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Its path in the resource.
    pub path: AssetPath,
    /// Its content address.
    pub digest: Digest,
    /// Its size in bytes.
    pub size: u64,
}

/// The client files of one resource version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetManifest {
    resource: ResourceId,
    version: ResourceVersion,
    files: Vec<FileEntry>,
}

fn parse_version(s: &str) -> Option<ResourceVersion> {
    let mut parts = s.split('.');
    let mut next = || -> Option<u32> {
        let p = parts.next()?;
        if p.is_empty()
            || p.len() > 10
            || (p.len() > 1 && p.starts_with('0'))
            || !p.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        p.parse().ok()
    };
    let v = ResourceVersion {
        major: next()?,
        minor: next()?,
        patch: next()?,
    };
    parts.next().is_none().then_some(v)
}

fn members<'a>(
    v: &'a Value,
    keys: &[&str],
    what: &'static str,
) -> Result<&'a serde_json::Map<String, Value>, ManifestError> {
    let obj = v.as_object().ok_or(ManifestError::Schema(what))?;
    if obj.len() != keys.len() || !keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(ManifestError::Schema(what));
    }
    Ok(obj)
}

fn str_of<'a>(
    m: &'a serde_json::Map<String, Value>,
    k: &str,
    what: &'static str,
) -> Result<&'a str, ManifestError> {
    m.get(k)
        .and_then(Value::as_str)
        .ok_or(ManifestError::Schema(what))
}

fn int_of(
    m: &serde_json::Map<String, Value>,
    k: &str,
    what: &'static str,
) -> Result<u64, ManifestError> {
    m.get(k)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_SAFE_INT)
        .ok_or(ManifestError::Schema(what))
}

impl AssetManifest {
    /// Builds a manifest: sorts the files and checks counts, sizes, duplicates and case collisions.
    pub fn new(
        resource: ResourceId,
        version: ResourceVersion,
        mut files: Vec<FileEntry>,
        limits: &AssetLimits,
    ) -> Result<Self, ManifestError> {
        if files.len() > limits.max_files {
            return Err(ManifestError::TooManyFiles);
        }
        files.sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));
        let mut total = 0u64;
        let mut folded = std::collections::BTreeSet::new();
        for f in &files {
            if f.size > limits.max_blob || f.size > MAX_SAFE_INT {
                return Err(ManifestError::TooBig);
            }
            total = total.saturating_add(f.size);
            if !folded.insert(f.path.fold()) {
                return Err(ManifestError::Duplicate(f.path.to_string()));
            }
        }
        if total > limits.max_manifest_total {
            return Err(ManifestError::TooBig);
        }
        Ok(Self {
            resource,
            version,
            files,
        })
    }

    /// The resource.
    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }
    /// The resource version.
    pub fn version(&self) -> ResourceVersion {
        self.version
    }
    /// The files, sorted by path.
    pub fn files(&self) -> &[FileEntry] {
        &self.files
    }
    /// The file at `path`.
    pub fn file(&self, path: &str) -> Option<&FileEntry> {
        self.files
            .binary_search_by(|f| f.path.as_str().as_bytes().cmp(path.as_bytes()))
            .ok()
            .and_then(|i| self.files.get(i))
    }
    /// Sum of file sizes.
    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |a, f| a.saturating_add(f.size))
    }

    fn to_jcs(&self) -> Jcs {
        Jcs::Obj(vec![
            (
                "files",
                Jcs::Arr(
                    self.files
                        .iter()
                        .map(|f| {
                            Jcs::Obj(vec![
                                ("digest", Jcs::Str(f.digest.to_string())),
                                ("path", Jcs::Str(f.path.to_string())),
                                ("size", Jcs::Int(f.size)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("format", Jcs::Int(FORMAT)),
            ("resource", Jcs::Str(self.resource.to_string())),
            ("version", Jcs::Str(self.version.to_string())),
        ])
    }

    /// The canonical payload bytes.
    pub fn canonical(&self) -> Vec<u8> {
        // Every field is inside the JCS subset by construction (ASCII names, sizes ≤ 2^53-1 checked in `new`).
        self.to_jcs()
            .to_canonical()
            .unwrap_or_default()
            .into_bytes()
    }

    /// The content address: SHA-256 of the canonical payload.
    pub fn digest(&self) -> Digest {
        Digest::of(&self.canonical())
    }

    /// Parses a canonical payload strictly.
    pub fn parse(bytes: &[u8], limits: &AssetLimits) -> Result<Self, ManifestError> {
        if bytes.len() > limits.max_envelope {
            return Err(ManifestError::TooLarge);
        }
        let v: Value = serde_json::from_slice(bytes).map_err(|_| ManifestError::Json)?;
        let top = members(
            &v,
            &["files", "format", "resource", "version"],
            "manifest members",
        )?;
        if int_of(top, "format", "format")? != FORMAT {
            return Err(ManifestError::Schema("unsupported format"));
        }
        let resource = ResourceId::new(str_of(top, "resource", "resource")?)
            .map_err(|_| ManifestError::Schema("resource name"))?;
        let version = parse_version(str_of(top, "version", "version")?)
            .ok_or(ManifestError::Schema("version"))?;
        let list = top
            .get("files")
            .and_then(Value::as_array)
            .ok_or(ManifestError::Schema("files"))?;
        if list.len() > limits.max_files {
            return Err(ManifestError::TooManyFiles);
        }
        let mut files = Vec::with_capacity(list.len());
        for f in list {
            let m = members(f, &["digest", "path", "size"], "file members")?;
            files.push(FileEntry {
                path: AssetPath::new(str_of(m, "path", "path")?)?,
                digest: Digest::parse(str_of(m, "digest", "digest")?)
                    .ok_or(ManifestError::Schema("digest"))?,
                size: int_of(m, "size", "size")?,
            });
        }
        let manifest = Self::new(resource, version, files, limits)?;
        if manifest.canonical() != bytes {
            return Err(ManifestError::NonCanonical);
        }
        Ok(manifest)
    }
}

/// DSSE pre-authentication encoding (DSSE v1 `protocol.md`).
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        payload
            .len()
            .saturating_add(payload_type.len())
            .saturating_add(32),
    );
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

/// The key id of a verifying key: lower-case hex SHA-256 of its 32 bytes `[INVENTED]`.
pub fn key_id(key: &VerifyingKey) -> String {
    Digest::of(key.as_bytes()).hex()
}

/// Keys whose signatures make a manifest servable (the operator's build key, contracts §5.7; from world config).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeys {
    keys: Vec<(String, VerifyingKey)>,
}

impl TrustedKeys {
    /// No keys (verifies nothing).
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds a key.
    pub fn with(mut self, key: VerifyingKey) -> Self {
        self.keys.push((key_id(&key), key));
        self
    }
    fn get(&self, id: &str) -> Option<&VerifyingKey> {
        self.keys.iter().find(|(k, _)| k == id).map(|(_, v)| v)
    }
}

/// Signs manifests (operator tooling: `vn build` / `vn deploy`; never held by the `assets` role).
pub struct ManifestSigner {
    key: SigningKey,
}

impl std::fmt::Debug for ManifestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestSigner")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl ManifestSigner {
    /// A signer from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }
    /// The public key verifiers pin.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
    /// The key id.
    pub fn key_id(&self) -> String {
        key_id(&self.verifying_key())
    }
    /// Signs `manifest` into a canonical DSSE envelope.
    pub fn sign(&self, manifest: &AssetManifest) -> SignedManifest {
        let payload = manifest.canonical();
        let sig = self.key.sign(&pae(PAYLOAD_TYPE, &payload));
        let envelope = Jcs::Obj(vec![
            ("payload", Jcs::Str(base64_encode(&payload))),
            ("payloadType", Jcs::Str(PAYLOAD_TYPE.to_owned())),
            (
                "signatures",
                Jcs::Arr(vec![Jcs::Obj(vec![
                    ("keyid", Jcs::Str(self.key_id())),
                    ("sig", Jcs::Str(base64_encode(&sig.to_bytes()))),
                ])]),
            ),
        ]);
        SignedManifest {
            digest: Digest::of(&payload),
            manifest: manifest.clone(),
            envelope: envelope.to_canonical().unwrap_or_default().into_bytes(),
            key_id: self.key_id(),
        }
    }
}

/// A verified manifest with its envelope as served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    /// The manifest.
    pub manifest: AssetManifest,
    /// Its content address (SHA-256 of the payload).
    pub digest: Digest,
    /// The canonical DSSE envelope bytes.
    pub envelope: Vec<u8>,
    /// The trusted key that verified it.
    pub key_id: String,
}

/// Verifies a DSSE envelope: size, schema, canonical form, payload type, `expected` digest (when given), a trusted
/// Ed25519 signature (`verify_strict`), then the canonical payload.
pub fn verify_envelope(
    bytes: &[u8],
    trusted: &TrustedKeys,
    limits: &AssetLimits,
    expected: Option<Digest>,
) -> Result<SignedManifest, ManifestError> {
    if bytes.len() > limits.max_envelope {
        return Err(ManifestError::TooLarge);
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| ManifestError::Json)?;
    let top = members(
        &v,
        &["payload", "payloadType", "signatures"],
        "envelope members",
    )?;
    let payload_type = str_of(top, "payloadType", "payloadType")?;
    let payload_b64 = str_of(top, "payload", "payload")?;
    let sigs = top
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or(ManifestError::Schema("signatures"))?;
    if sigs.is_empty() || sigs.len() > limits.max_signatures {
        return Err(ManifestError::Schema("signature count"));
    }
    let mut parsed = Vec::with_capacity(sigs.len());
    for s in sigs {
        let m = members(s, &["keyid", "sig"], "signature members")?;
        let keyid = str_of(m, "keyid", "keyid")?;
        let sig = base64_decode(str_of(m, "sig", "sig")?, 64)
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .ok_or(ManifestError::Schema("sig"))?;
        parsed.push((keyid.to_owned(), sig));
    }
    let payload =
        base64_decode(payload_b64, limits.max_envelope).ok_or(ManifestError::Schema("payload"))?;
    // Canonical envelope: re-encode what was read and compare (refuses whitespace, reordering, duplicate members).
    let again = Jcs::Obj(vec![
        ("payload", Jcs::Str(payload_b64.to_owned())),
        ("payloadType", Jcs::Str(payload_type.to_owned())),
        (
            "signatures",
            Jcs::Arr(
                parsed
                    .iter()
                    .map(|(k, s)| {
                        Jcs::Obj(vec![
                            ("keyid", Jcs::Str(k.clone())),
                            ("sig", Jcs::Str(base64_encode(s))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    if again.to_canonical().map(String::into_bytes).as_deref() != Some(bytes) {
        return Err(ManifestError::NonCanonical);
    }
    if payload_type != PAYLOAD_TYPE {
        return Err(ManifestError::PayloadType);
    }
    let digest = Digest::of(&payload);
    if expected.is_some_and(|e| e != digest) {
        return Err(ManifestError::DigestMismatch);
    }
    let pae = pae(payload_type, &payload);
    let key_id = parsed
        .iter()
        .find(|(id, sig)| {
            trusted
                .get(id)
                .is_some_and(|vk| vk.verify_strict(&pae, &Signature::from_bytes(sig)).is_ok())
        })
        .map(|(id, _)| id.clone())
        .ok_or(ManifestError::Unsigned)?;
    let manifest = AssetManifest::parse(&payload, limits)?;
    Ok(SignedManifest {
        manifest,
        digest,
        envelope: bytes.to_vec(),
        key_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, body: &[u8]) -> FileEntry {
        FileEntry {
            path: AssetPath::new(path).unwrap(),
            digest: Digest::of(body),
            size: body.len() as u64,
        }
    }

    fn manifest() -> AssetManifest {
        AssetManifest::new(
            ResourceId::new("chat").unwrap(),
            ResourceVersion {
                major: 1,
                minor: 4,
                patch: 2,
            },
            vec![
                file("ui/index.html", b"<p>hi</p>"),
                file("client.luau", b"print(1)"),
            ],
            &AssetLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn dsse_pae_vector() {
        // DSSE protocol.md example [CONFIRMED].
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    #[test]
    fn canonical_round_trip_and_sorting() {
        let m = manifest();
        let c = String::from_utf8(m.canonical()).unwrap();
        assert!(c.starts_with("{\"files\":[{\"digest\":\"sha256:"));
        assert!(
            c.find("client.luau").unwrap() < c.find("ui/index.html").unwrap(),
            "{c}"
        );
        assert!(
            c.ends_with(",\"format\":1,\"resource\":\"chat\",\"version\":\"1.4.2\"}"),
            "{c}"
        );
        assert_eq!(
            AssetManifest::parse(c.as_bytes(), &AssetLimits::default()),
            Ok(m.clone())
        );
        assert_eq!(m.file("client.luau").unwrap().size, 8);
        assert!(m.file("nope").is_none());
        assert_eq!(m.total_size(), 17);
    }

    #[test]
    fn non_canonical_payloads_are_refused() {
        let l = AssetLimits::default();
        let c = String::from_utf8(manifest().canonical()).unwrap();
        let spaced = c.replacen(":", ": ", 1);
        assert_eq!(
            AssetManifest::parse(spaced.as_bytes(), &l),
            Err(ManifestError::NonCanonical)
        );
        let reordered = c
            .replacen("{\"files\"", "{\"format\":1,\"files\"", 1)
            .replacen(",\"format\":1", "", 1);
        assert_eq!(
            AssetManifest::parse(reordered.as_bytes(), &l),
            Err(ManifestError::NonCanonical)
        );
        // A duplicate member collapses in the parser; re-encoding exposes it.
        let dup = c.replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
        assert!(AssetManifest::parse(dup.as_bytes(), &l).is_err());
        let float = c.replacen("\"format\":1", "\"format\":1.0", 1);
        assert!(AssetManifest::parse(float.as_bytes(), &l).is_err());
        let extra = c.replacen("\"format\":1", "\"format\":1,\"x\":1", 1);
        assert_eq!(
            AssetManifest::parse(extra.as_bytes(), &l),
            Err(ManifestError::Schema("manifest members"))
        );
        let lead0 = c.replacen("1.4.2", "01.4.2", 1);
        assert_eq!(
            AssetManifest::parse(lead0.as_bytes(), &l),
            Err(ManifestError::Schema("version"))
        );
    }

    #[test]
    fn duplicate_and_colliding_paths() {
        let l = AssetLimits::default();
        let r = ResourceId::new("chat").unwrap();
        let v = ResourceVersion {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let dup = vec![file("a.luau", b"1"), file("a.luau", b"2")];
        assert!(matches!(
            AssetManifest::new(r.clone(), v, dup, &l),
            Err(ManifestError::Duplicate(_))
        ));
        let case = vec![file("UI/a.png", b"1"), file("ui/A.png", b"2")];
        assert!(matches!(
            AssetManifest::new(r.clone(), v, case, &l),
            Err(ManifestError::Duplicate(_))
        ));
        let small = AssetLimits {
            max_files: 1,
            ..AssetLimits::default()
        };
        let two = vec![file("a", b"1"), file("b", b"2")];
        assert_eq!(
            AssetManifest::new(r, v, two, &small),
            Err(ManifestError::TooManyFiles)
        );
    }

    #[test]
    fn envelope_sign_and_verify() {
        let l = AssetLimits::default();
        let signer = ManifestSigner::from_seed(&[7; 32]);
        let other = ManifestSigner::from_seed(&[8; 32]);
        let m = manifest();
        let signed = signer.sign(&m);
        assert_eq!(signed.digest, m.digest());
        let trusted = TrustedKeys::new().with(signer.verifying_key());
        let ok = verify_envelope(&signed.envelope, &trusted, &l, Some(m.digest())).unwrap();
        assert_eq!(ok.manifest, m);
        assert_eq!(ok.key_id, signer.key_id());
        // Wrong key, expected digest, payload type.
        let wrong = TrustedKeys::new().with(other.verifying_key());
        assert_eq!(
            verify_envelope(&signed.envelope, &wrong, &l, None),
            Err(ManifestError::Unsigned)
        );
        assert_eq!(
            verify_envelope(&signed.envelope, &trusted, &l, Some(Digest::of(b"other"))),
            Err(ManifestError::DigestMismatch)
        );
        let text = String::from_utf8(signed.envelope.clone()).unwrap();
        let retyped = text.replace(PAYLOAD_TYPE, "application/vnd.in-toto+json");
        assert_eq!(
            verify_envelope(retyped.as_bytes(), &trusted, &l, None),
            Err(ManifestError::PayloadType)
        );
        // A signature by an untrusted key id next to a forged one under the trusted id.
        let forged = text.replace(&signer.key_id(), &other.key_id());
        assert_eq!(
            verify_envelope(forged.as_bytes(), &trusted, &l, None),
            Err(ManifestError::Unsigned)
        );
        assert_eq!(
            verify_envelope(b"{}", &trusted, &l, None),
            Err(ManifestError::Schema("envelope members"))
        );
        assert_eq!(
            verify_envelope(b"\xff", &trusted, &l, None),
            Err(ManifestError::Json)
        );
    }
}
