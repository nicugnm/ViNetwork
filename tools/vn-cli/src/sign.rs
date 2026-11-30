// SPDX-License-Identifier: MIT OR Apache-2.0
//! Operator keys and DSSE envelopes (ADR-0004 §g: "Ed25519 in DSSE"; ADR-0004 §b.6: "operator-signed attestation").
//!
//! The operator key is an Ed25519 private key in PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`, as
//! `openssl genpkey -algorithm ed25519` writes it). It is configured as a **path**, never as key material: `--key
//! <file>` or `$VN_OPERATOR_KEY_FILE` [INVENTED names] (contracts §5.7: secrets never in config, environment or argv).
//! On Unix the file must not be readable by group or others, like an SSH key.
//!
//! Envelope: `{"payload": <base64>, "payloadType": <type>, "signatures": [{"keyid": <hex SHA-256 of the raw public
//! key>, "sig": <base64 Ed25519 over PAE(type, payload)>}]}`, written as canonical JSON (the vn-assets rule).

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::codec;

/// Environment variable naming the operator key file [INVENTED].
pub const KEY_ENV: &str = "VN_OPERATOR_KEY_FILE";
/// Largest key file read [INVENTED].
const MAX_KEY_FILE: u64 = 16 * 1024;
/// Largest envelope accepted [INVENTED]: a bundle record plus base64 overhead.
pub const MAX_ENVELOPE: usize = 8 * 1024 * 1024;

/// An operator's signing key.
pub struct OperatorKey {
    key: SigningKey,
    /// Where it came from (for messages).
    pub path: PathBuf,
}

impl std::fmt::Debug for OperatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorKey")
            .field("path", &self.path)
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

/// Hex SHA-256 of a raw Ed25519 public key (the DSSE `keyid`, as vn-assets).
pub fn key_id(vk: &VerifyingKey) -> String {
    codec::hex(&codec::sha256(vk.as_bytes()))
}

impl OperatorKey {
    /// Loads the key from `path`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let meta = std::fs::metadata(path).map_err(|e| format!("operator key {shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("operator key {shown}: not a regular file"));
        }
        if meta.len() > MAX_KEY_FILE {
            return Err(format!(
                "operator key {shown}: larger than {MAX_KEY_FILE} bytes"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "operator key {shown}: readable by group or others (mode {:o}); run `chmod 600 {shown}`",
                    meta.permissions().mode() & 0o777
                ));
            }
        }
        let pem = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| format!("operator key {shown}: {e}"))?,
        );
        let node = vn_ca::NodeKey::from_pem(&pem)
            .map_err(|e| format!("operator key {shown}: not an Ed25519 PKCS#8 PEM key ({e})"))?;
        let seed = node
            .ed25519_seed()
            .map_err(|e| format!("operator key {shown}: {e}"))?;
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
            path: path.to_path_buf(),
        })
    }

    /// `--key`, else `$VN_OPERATOR_KEY_FILE`, else none.
    pub fn configured(flag: Option<&Path>) -> Result<Option<Self>, String> {
        let from_env = std::env::var_os(KEY_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        match flag.map(Path::to_path_buf).or(from_env) {
            Some(p) => Self::load(&p).map(Some),
            None => Ok(None),
        }
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The DSSE key id.
    pub fn key_id(&self) -> String {
        key_id(&self.verifying_key())
    }

    /// Signs `payload` into a canonical DSSE envelope.
    pub fn envelope(&self, payload_type: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let sig = self.key.sign(&codec::pae(payload_type, payload));
        let env = json!({
            "payload": codec::base64(payload),
            "payloadType": payload_type,
            "signatures": [{"keyid": self.key_id(), "sig": codec::base64(&sig.to_bytes())}],
        });
        codec::canonical(&env).map_err(|e| format!("envelope: {}", e.0))
    }
}

/// A parsed envelope (signatures not yet checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// `payloadType`.
    pub payload_type: String,
    /// Decoded payload.
    pub payload: Vec<u8>,
    /// `(keyid, signature)`.
    pub signatures: Vec<(String, [u8; 64])>,
}

impl Envelope {
    /// Parses an envelope (untrusted input: bounded, strict shapes).
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_ENVELOPE {
            return Err("envelope too large".into());
        }
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("envelope: {e}"))?;
        let obj = v.as_object().ok_or("envelope is not an object")?;
        if obj.len() != 3 {
            return Err("envelope needs exactly payload, payloadType and signatures".into());
        }
        let payload_type = obj
            .get("payloadType")
            .and_then(Value::as_str)
            .ok_or("envelope payloadType")?
            .to_owned();
        let payload = obj
            .get("payload")
            .and_then(Value::as_str)
            .and_then(|s| codec::unbase64(s, MAX_ENVELOPE))
            .ok_or("envelope payload is not base64")?;
        let sigs = obj
            .get("signatures")
            .and_then(Value::as_array)
            .ok_or("envelope signatures")?;
        if sigs.is_empty() || sigs.len() > 8 {
            return Err("envelope needs 1 to 8 signatures".into());
        }
        let mut signatures = Vec::with_capacity(sigs.len());
        for s in sigs {
            let keyid = s
                .get("keyid")
                .and_then(Value::as_str)
                .filter(|k| codec::parse_hex32(k).is_some())
                .ok_or("signature keyid")?;
            let sig = s
                .get("sig")
                .and_then(Value::as_str)
                .and_then(|b| codec::unbase64(b, 64))
                .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
                .ok_or("signature is not 64 base64 bytes")?;
            signatures.push((keyid.to_owned(), sig));
        }
        Ok(Self {
            payload_type,
            payload,
            signatures,
        })
    }

    /// True if one signature by `vk` verifies over PAE(type, payload).
    pub fn signed_by(&self, vk: &VerifyingKey) -> bool {
        let id = key_id(vk);
        let pae = codec::pae(&self.payload_type, &self.payload);
        self.signatures
            .iter()
            .any(|(k, sig)| *k == id && vk.verify_strict(&pae, &Signature::from_bytes(sig)).is_ok())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Writes a fresh operator key (0600) into `dir`.
    pub(crate) fn write_key(dir: &Path, name: &str) -> PathBuf {
        let k = vn_ca::NodeKey::generate().unwrap();
        let p = dir.join(name);
        std::fs::write(&p, k.private_key_pem().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    #[test]
    fn sign_parse_verify_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let key = OperatorKey::load(&write_key(dir.path(), "op.pem")).unwrap();
        let env = key.envelope("application/x-test", b"payload").unwrap();
        assert!(codec::is_canonical(&env));
        let parsed = Envelope::parse(&env).unwrap();
        assert_eq!(parsed.payload, b"payload");
        assert!(parsed.signed_by(&key.verifying_key()));
        let other = OperatorKey::load(&write_key(dir.path(), "other.pem")).unwrap();
        assert!(!parsed.signed_by(&other.verifying_key()));
        let mut retyped = parsed.clone();
        retyped.payload_type = "application/x-other".into();
        assert!(!retyped.signed_by(&key.verifying_key()));
        let mut altered = parsed;
        altered.payload = b"Payload".to_vec();
        assert!(!altered.signed_by(&key.verifying_key()));
        for bad in [
            &b"[]"[..],
            b"{\"payload\":\"\",\"payloadType\":\"t\"}",
            b"{\"payload\":\"!\",\"payloadType\":\"t\",\"signatures\":[]}",
        ] {
            assert!(Envelope::parse(bad).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn keys_readable_by_others_or_not_ed25519_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = write_key(dir.path(), "op.pem");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(OperatorKey::load(&p).unwrap_err().contains("chmod 600"));
        let junk = dir.path().join("junk.pem");
        std::fs::write(
            &junk,
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::set_permissions(&junk, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OperatorKey::load(&junk).is_err());
        assert!(OperatorKey::load(&dir.path().join("missing.pem")).is_err());
    }
}
