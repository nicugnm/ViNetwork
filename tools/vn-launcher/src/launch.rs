// SPDX-License-Identifier: MIT OR Apache-2.0
//! Verified world launch handoff (contracts §5.19, ADR-0002 §D2.6; M5).
//!
//! Verifies the signed `WorldDescriptor` and binds its pinned `front_spki_sha256` and verified TUF client binary
//! digest before producing a sanitized argument vector for the client host (`vn-mock-client` today; GTA VI adapter
//! remains on hold per decision D1).

use std::path::PathBuf;

use vn_list::{DescriptorError, WorldDescriptor, verify_descriptor};
use vn_types::WorldId;

/// Errors preparing a verified world launch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LaunchError {
    /// World descriptor failed signature or window verification.
    #[error(transparent)]
    Descriptor(#[from] DescriptorError),
    /// Pinned `front_spki_sha256` differed from the operator's previously pinned key (TOFU pin mismatch).
    #[error("front SPKI pin mismatch for world {0:?}")]
    SpkiPinMismatch(WorldId),
    /// Client binary digest did not match the TUF-verified target digest.
    #[error("client binary SHA-256 mismatch against TUF targets")]
    ClientDigestMismatch,
}

/// Verified, immutable launch plan handed off to the OS process spawner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Path to the TUF-verified client host binary (`vn-mock-client`).
    pub client_binary: PathBuf,
    /// Verified SHA-256 of `client_binary`.
    pub client_sha256: [u8; 32],
    /// Target `WorldId`.
    pub world_id: WorldId,
    /// Verified HTTPS `/join` URL.
    pub join_url: String,
    /// Pinned SHA-256 of the world's `front` TLS SPKI.
    pub front_spki_sha256: [u8; 32],
    /// Sanitized CLI arguments passed to `client_binary`.
    pub args: Vec<String>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for n in [b >> 4, b & 0x0F] {
            if let Some(&c) = H.get(usize::from(n)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

/// Verifies `descriptor` at `now_s`, checks optional TOFU `expected_spki_pin` and TUF `expected_client_sha256`,
/// and returns a [`LaunchPlan`].
pub fn prepare_launch(
    descriptor: &WorldDescriptor,
    now_s: u64,
    expected_spki_pin: Option<[u8; 32]>,
    client_binary: PathBuf,
    actual_client_sha256: [u8; 32],
    expected_client_sha256: [u8; 32],
) -> Result<LaunchPlan, LaunchError> {
    verify_descriptor(descriptor, now_s)?;
    if let Some(pin) = expected_spki_pin
        && pin != descriptor.body.front_spki_sha256
    {
        return Err(LaunchError::SpkiPinMismatch(descriptor.body.world_id));
    }
    if actual_client_sha256 != expected_client_sha256 {
        return Err(LaunchError::ClientDigestMismatch);
    }
    let spki_hex = hex_encode(&descriptor.body.front_spki_sha256);
    let args = vec![
        "--world-id".into(),
        format!("{:016x}", descriptor.body.world_id.get()),
        "--join-url".into(),
        descriptor.body.join_url.clone(),
        "--front-spki-sha256".into(),
        spki_hex,
    ];
    Ok(LaunchPlan {
        client_binary,
        client_sha256: actual_client_sha256,
        world_id: descriptor.body.world_id,
        join_url: descriptor.body.join_url.clone(),
        front_spki_sha256: descriptor.body.front_spki_sha256,
        args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use vn_list::{WorldDescriptorBody, sign_descriptor};

    #[test]
    fn prepare_launch_enforces_descriptor_spki_pin_and_tuf_digest() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let spki = [0xEE; 32];
        let desc = sign_descriptor(
            WorldDescriptorBody {
                world_id: WorldId::new(77),
                name: "Test World".into(),
                region: "eu-west".into(),
                join_url: "https://join.test.example".into(),
                front_spki_sha256: spki,
                players: 10,
                capacity: 500,
                tags: vec!["freeroam".into()],
                issued_at_s: 1_000,
                expires_at_s: 1_600,
            },
            &sk,
        );
        let client_sha = [0x99; 32];
        let plan = prepare_launch(
            &desc,
            1_100,
            Some(spki),
            PathBuf::from("/usr/local/bin/vn-mock-client"),
            client_sha,
            client_sha,
        )
        .unwrap();
        assert_eq!(plan.world_id, WorldId::new(77));
        assert!(plan.args.contains(&"https://join.test.example".to_owned()));

        // Mismatched SPKI pin refused.
        assert_eq!(
            prepare_launch(
                &desc,
                1_100,
                Some([0x11; 32]),
                PathBuf::from("/usr/local/bin/vn-mock-client"),
                client_sha,
                client_sha,
            ),
            Err(LaunchError::SpkiPinMismatch(WorldId::new(77)))
        );

        // Mismatched TUF client binary digest refused.
        assert_eq!(
            prepare_launch(
                &desc,
                1_100,
                Some(spki),
                PathBuf::from("/usr/local/bin/vn-mock-client"),
                [0x88; 32],
                client_sha,
            ),
            Err(LaunchError::ClientDigestMismatch)
        );
    }
}
