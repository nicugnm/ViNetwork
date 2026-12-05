// SPDX-License-Identifier: MIT OR Apache-2.0
//! Trust-on-first-use (TOFU) world directory registry with monotonic heartbeats, delist tombstones,
//! and filtered queries (ADR-0007 §D12, contracts §5.19; M5).

use std::collections::{BTreeMap, BTreeSet};

use vn_types::WorldId;

use crate::descriptor::{DescriptorError, WorldDescriptor, verify_descriptor};

/// Errors returned by [`WorldDirectory`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryError {
    /// Underlying descriptor failed validation or signature check.
    #[error(transparent)]
    Descriptor(#[from] DescriptorError),
    /// Operator key did not match the TOFU-pinned key for this `WorldId` (hijack defense).
    #[error("operator public key mismatch for TOFU-pinned world {0:?}")]
    OperatorKeyMismatch(WorldId),
    /// Submitted descriptor `issued_at_s` was not newer than the latest accepted heartbeat (replay defense).
    #[error("stale descriptor timestamp (replay rejected)")]
    StaleTimestamp,
    /// World was administratively delisted.
    #[error("world {0:?} is delisted")]
    Delisted(WorldId),
}

/// Search / filter parameters for [`WorldDirectory::query`].
#[derive(Debug, Clone, Default)]
pub struct DirectoryQuery {
    /// Optional region exact filter.
    pub region: Option<String>,
    /// Optional tag filter.
    pub tag: Option<String>,
    /// Optional case-insensitive substring on world name.
    pub name_contains: Option<String>,
    /// Maximum returned rows.
    pub limit: usize,
}

#[derive(Debug, Clone)]
struct Entry {
    pinned_pubkey: [u8; 32],
    descriptor: WorldDescriptor,
}

/// Authoritative server list directory with TOFU pinning per `WorldId`.
#[derive(Debug, Clone, Default)]
pub struct WorldDirectory {
    entries: BTreeMap<WorldId, Entry>,
    delisted: BTreeSet<WorldId>,
}

impl WorldDirectory {
    /// Creates an empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes or refreshes a signed [`WorldDescriptor`] at `now_s`.
    /// First publication pins `operator_pubkey` for `world_id` (TOFU); subsequent updates must use the same key
    /// and strictly advance `issued_at_s`.
    pub fn publish(&mut self, desc: WorldDescriptor, now_s: u64) -> Result<(), DirectoryError> {
        verify_descriptor(&desc, now_s)?;
        let wid = desc.body.world_id;
        if self.delisted.contains(&wid) {
            return Err(DirectoryError::Delisted(wid));
        }
        if let Some(existing) = self.entries.get(&wid) {
            if existing.pinned_pubkey != desc.operator_pubkey {
                return Err(DirectoryError::OperatorKeyMismatch(wid));
            }
            if desc.body.issued_at_s <= existing.descriptor.body.issued_at_s {
                return Err(DirectoryError::StaleTimestamp);
            }
        }
        self.entries.insert(
            wid,
            Entry {
                pinned_pubkey: desc.operator_pubkey,
                descriptor: desc,
            },
        );
        Ok(())
    }

    /// Delists a world (contracts §5.19), removing it from queries and blocking future heartbeats.
    pub fn delist(&mut self, world_id: WorldId) {
        self.entries.remove(&world_id);
        self.delisted.insert(world_id);
    }

    /// Removes expired world listings at `now_s`, returning how many expired.
    pub fn prune_expired(&mut self, now_s: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, e| e.descriptor.body.expires_at_s > now_s);
        before.saturating_sub(self.entries.len())
    }

    /// Queries live (non-expired) worlds sorted by descending player count.
    pub fn query(&self, q: &DirectoryQuery, now_s: u64) -> Vec<WorldDescriptor> {
        let needle = q.name_contains.as_deref().map(str::to_ascii_lowercase);
        let mut results: Vec<WorldDescriptor> = self
            .entries
            .values()
            .filter(|e| e.descriptor.body.expires_at_s > now_s)
            .filter(|e| {
                q.region
                    .as_deref()
                    .is_none_or(|r| e.descriptor.body.region == r)
            })
            .filter(|e| {
                q.tag
                    .as_deref()
                    .is_none_or(|t| e.descriptor.body.tags.iter().any(|x| x == t))
            })
            .filter(|e| {
                needle
                    .as_deref()
                    .is_none_or(|n| e.descriptor.body.name.to_ascii_lowercase().contains(n))
            })
            .map(|e| e.descriptor.clone())
            .collect();
        results.sort_by(|a, b| {
            b.body
                .players
                .cmp(&a.body.players)
                .then_with(|| a.body.world_id.cmp(&b.body.world_id))
        });
        if q.limit > 0 {
            results.truncate(q.limit);
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{WorldDescriptorBody, sign_descriptor};
    use ed25519_dalek::SigningKey;

    fn make_desc(sk: &SigningKey, id: u64, players: u32, issued: u64) -> WorldDescriptor {
        sign_descriptor(
            WorldDescriptorBody {
                world_id: WorldId::new(id),
                name: format!("World {id}"),
                region: "eu-west".into(),
                join_url: format!("https://w{id}.example.net"),
                front_spki_sha256: [1; 32],
                players,
                capacity: 5000,
                tags: vec!["rp".into()],
                issued_at_s: issued,
                expires_at_s: issued + 300,
            },
            sk,
        )
    }

    #[test]
    fn tofu_pinning_blocks_hijack_replay_and_delisted_worlds() {
        let mut dir = WorldDirectory::new();
        let owner = SigningKey::from_bytes(&[0x11; 32]);
        let attacker = SigningKey::from_bytes(&[0x22; 32]);

        let d1 = make_desc(&owner, 7, 100, 1_000);
        dir.publish(d1.clone(), 1_010).unwrap();

        // Replay rejected.
        assert_eq!(dir.publish(d1, 1_020), Err(DirectoryError::StaleTimestamp));

        // Attacker with different key cannot hijack WorldId(7).
        let spoof = make_desc(&attacker, 7, 4000, 1_050);
        assert_eq!(
            dir.publish(spoof, 1_060),
            Err(DirectoryError::OperatorKeyMismatch(WorldId::new(7)))
        );

        // Legitimate refresh succeeds.
        let d2 = make_desc(&owner, 7, 250, 1_100);
        dir.publish(d2, 1_110).unwrap();
        let found = dir.query(&DirectoryQuery::default(), 1_120);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].body.players, 250);

        // Delisting removes and blocks re-publish.
        dir.delist(WorldId::new(7));
        assert!(dir.query(&DirectoryQuery::default(), 1_120).is_empty());
        let d3 = make_desc(&owner, 7, 300, 1_200);
        assert_eq!(
            dir.publish(d3, 1_210),
            Err(DirectoryError::Delisted(WorldId::new(7)))
        );
    }
}
