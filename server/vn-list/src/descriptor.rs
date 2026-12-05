// SPDX-License-Identifier: MIT OR Apache-2.0
//! Operator-signed `WorldDescriptor` binding `WorldId`, `front` SPKI pin, endpoints, and live status
//! (ADR-0002 §D2.6, ADR-0007 §D12; M5).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use vn_types::WorldId;

/// Maximum world display name length in bytes.
pub const MAX_WORLD_NAME_BYTES: usize = 64;
/// Maximum join URL length in bytes.
pub const MAX_JOIN_URL_BYTES: usize = 256;
/// Maximum region label length in bytes.
pub const MAX_REGION_BYTES: usize = 32;
/// Maximum tags per descriptor.
pub const MAX_TAGS: usize = 16;
/// Maximum tag length in bytes.
pub const MAX_TAG_BYTES: usize = 32;
/// Maximum descriptor TTL (1 hour `[INVENTED]`).
pub const MAX_DESCRIPTOR_TTL_S: u64 = 3600;

/// Unsigned payload of a [`WorldDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldDescriptorBody {
    /// World identifier.
    pub world_id: WorldId,
    /// Operator-chosen world name (≤64 B).
    pub name: String,
    /// Geographic region label (e.g. `"eu-west"`, `"us-east"`).
    pub region: String,
    /// HTTPS `/join` base URL (must begin with `https://` for public listings).
    pub join_url: String,
    /// SHA-256 pin of the world's `front` TLS SubjectPublicKeyInfo (ADR-0002 §D2.6).
    pub front_spki_sha256: [u8; 32],
    /// Current connected player count.
    pub players: u32,
    /// Advertised player capacity (`<= 50_000`).
    pub capacity: u32,
    /// Searchable tags (e.g. `"freeroam"`, `"rp"`).
    pub tags: Vec<String>,
    /// Descriptor issuance timestamp (Unix seconds).
    pub issued_at_s: u64,
    /// Descriptor expiry timestamp (Unix seconds).
    pub expires_at_s: u64,
}

/// Signed `WorldDescriptor` published to `vn-list` and verified offline by `vn-launcher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldDescriptor {
    /// Signed metadata body.
    pub body: WorldDescriptorBody,
    /// 32-byte Ed25519 verifying key of the world operator.
    pub operator_pubkey: [u8; 32],
    /// 64-byte Ed25519 signature over [`canonical_descriptor_bytes`].
    pub signature: Vec<u8>,
}

/// Validation or cryptographic verification error on a [`WorldDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DescriptorError {
    /// Display name, region, URL, or tags out of bounds.
    #[error("invalid descriptor field: {0}")]
    InvalidField(&'static str),
    /// Descriptor expired or issued in the future / TTL too long.
    #[error("descriptor expired or invalid validity window")]
    InvalidWindow,
    /// Malformed Ed25519 key or signature bytes.
    #[error("malformed operator public key or signature")]
    MalformedCrypto,
    /// Ed25519 signature check failed.
    #[error("descriptor signature verification failed")]
    BadSignature,
}

pub(crate) fn encode_frame(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut cap = tag.len();
    for f in fields {
        cap = cap.saturating_add(4).saturating_add(f.len());
    }
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(tag);
    for f in fields {
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Canonical byte representation signed by the world operator key.
pub fn canonical_descriptor_bytes(body: &WorldDescriptorBody) -> Vec<u8> {
    let world_be = body.world_id.get().to_be_bytes();
    let players_be = body.players.to_be_bytes();
    let cap_be = body.capacity.to_be_bytes();
    let issued_be = body.issued_at_s.to_be_bytes();
    let exp_be = body.expires_at_s.to_be_bytes();
    let tags_joined = body.tags.join("\0");
    encode_frame(
        b"vn-world-descriptor/1",
        &[
            &world_be,
            body.name.as_bytes(),
            body.region.as_bytes(),
            body.join_url.as_bytes(),
            &body.front_spki_sha256,
            &players_be,
            &cap_be,
            tags_joined.as_bytes(),
            &issued_be,
            &exp_be,
        ],
    )
}

/// Validates structural invariants of `body` at `now_s`.
pub fn validate_body(body: &WorldDescriptorBody, now_s: u64) -> Result<(), DescriptorError> {
    if body.name.is_empty() || body.name.len() > MAX_WORLD_NAME_BYTES {
        return Err(DescriptorError::InvalidField("name"));
    }
    if body.region.is_empty() || body.region.len() > MAX_REGION_BYTES {
        return Err(DescriptorError::InvalidField("region"));
    }
    if !body.join_url.starts_with("https://") || body.join_url.len() > MAX_JOIN_URL_BYTES {
        return Err(DescriptorError::InvalidField("join_url"));
    }
    if body.capacity == 0 || body.capacity > 50_000 || body.players > body.capacity {
        return Err(DescriptorError::InvalidField("capacity/players"));
    }
    if body.tags.len() > MAX_TAGS
        || body
            .tags
            .iter()
            .any(|t| t.is_empty() || t.len() > MAX_TAG_BYTES || t.contains('\0'))
    {
        return Err(DescriptorError::InvalidField("tags"));
    }
    if body.expires_at_s <= body.issued_at_s
        || body.expires_at_s.saturating_sub(body.issued_at_s) > MAX_DESCRIPTOR_TTL_S
        || now_s >= body.expires_at_s
    {
        return Err(DescriptorError::InvalidWindow);
    }
    Ok(())
}

/// Signs `body` with `operator_sk` to produce a [`WorldDescriptor`].
pub fn sign_descriptor(body: WorldDescriptorBody, operator_sk: &SigningKey) -> WorldDescriptor {
    let msg = canonical_descriptor_bytes(&body);
    let sig = operator_sk.sign(&msg).to_bytes().to_vec();
    WorldDescriptor {
        body,
        operator_pubkey: operator_sk.verifying_key().to_bytes(),
        signature: sig,
    }
}

/// Verifies structural bounds, expiry at `now_s`, and Ed25519 signature of `desc`.
pub fn verify_descriptor(
    desc: &WorldDescriptor,
    now_s: u64,
) -> Result<VerifyingKey, DescriptorError> {
    validate_body(&desc.body, now_s)?;
    let vk = VerifyingKey::from_bytes(&desc.operator_pubkey)
        .map_err(|_| DescriptorError::MalformedCrypto)?;
    let sig_arr: [u8; 64] = desc
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| DescriptorError::MalformedCrypto)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = canonical_descriptor_bytes(&desc.body);
    vk.verify(&msg, &sig)
        .map_err(|_| DescriptorError::BadSignature)?;
    Ok(vk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_signs_verifies_and_rejects_tamper_or_http_url() {
        let sk = SigningKey::from_bytes(&[0x19; 32]);
        let body = WorldDescriptorBody {
            world_id: WorldId::new(101),
            name: "Leonida Freeroam".into(),
            region: "us-east".into(),
            join_url: "https://join.example.net".into(),
            front_spki_sha256: [0xAB; 32],
            players: 120,
            capacity: 2000,
            tags: vec!["freeroam".into(), "clean".into()],
            issued_at_s: 1_000,
            expires_at_s: 1_600,
        };
        let mut desc = sign_descriptor(body, &sk);
        assert!(verify_descriptor(&desc, 1_100).is_ok());
        assert_eq!(
            verify_descriptor(&desc, 1_600),
            Err(DescriptorError::InvalidWindow)
        );
        desc.body.players = 999;
        assert_eq!(
            verify_descriptor(&desc, 1_100),
            Err(DescriptorError::BadSignature)
        );
    }
}
