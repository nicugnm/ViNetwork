// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signed `vn-list` [`WorldDescriptor`] publisher for live worlds (ADR-0002 §D2.6, ADR-0007 §D12; M5).
//!
//! Signs live player counts, capacity, pinned `front` SPKI SHA-256, and expiry using the world operator's Ed25519
//! signing key (`secrets/list/operator.key`, mode 0600) so `vn-list` directories and `vn-launcher` clients can
//! verify world advertisements offline without trusting the directory operator.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use vn_list::{
    DescriptorError, WorldDescriptor, WorldDescriptorBody, sign_descriptor, verify_descriptor,
};
use vn_mgmt::backend::StatusReport;
use vn_types::WorldId;

/// Default signed descriptor TTL in seconds (5 minutes).
pub const DEFAULT_DESCRIPTOR_TTL_S: u64 = 300;

/// Static world advertisement fields signed on every heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListConfig {
    /// World identifier.
    pub world_id: WorldId,
    /// Operator display name (≤64 B).
    pub name: String,
    /// Geographic region label (e.g. `"eu-west"`, `"us-east"`).
    pub region: String,
    /// Public HTTPS `/join` base URL.
    pub join_url: String,
    /// SHA-256 pin of the world's `front` TLS SubjectPublicKeyInfo.
    pub front_spki_sha256: [u8; 32],
    /// Searchable tags (≤16).
    pub tags: Vec<String>,
    /// Validity window per signed descriptor (seconds; ≤3600).
    pub ttl_s: u64,
}

/// Signs live [`WorldDescriptor`] snapshots for a running `vn-server` world.
pub struct ListPublisher {
    cfg: ListConfig,
    signing_key: SigningKey,
}

impl core::fmt::Debug for ListPublisher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListPublisher")
            .field("world_id", &self.cfg.world_id)
            .field("name", &self.cfg.name)
            .finish_non_exhaustive()
    }
}

impl ListPublisher {
    /// Creates a publisher using `signing_key`.
    pub fn new(cfg: ListConfig, signing_key: SigningKey) -> Self {
        Self { cfg, signing_key }
    }

    /// Loads or creates the world operator signing key in `<world_dir>/secrets/list/operator.key` (0600).
    pub fn open(world_dir: &Path, cfg: ListConfig) -> anyhow::Result<Self> {
        let secrets = crate::roles::secrets(world_dir)?;
        let seed = crate::roles::key32(&secrets, "list", "operator.key")?;
        Ok(Self::new(cfg, SigningKey::from_bytes(&seed)))
    }

    /// Operator's 32-byte Ed25519 verifying key (published in TOFU directories).
    pub fn operator_pubkey(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Builds, signs, and self-verifies a [`WorldDescriptor`] from live player count and capacity at `now_s`.
    pub fn build_signed(
        &self,
        players: u32,
        capacity: u32,
        now_s: u64,
    ) -> Result<WorldDescriptor, DescriptorError> {
        let cap = capacity.clamp(1, 50_000);
        let clamped_players = players.min(cap);
        let ttl = self.cfg.ttl_s.clamp(1, 3600);
        let body = WorldDescriptorBody {
            world_id: self.cfg.world_id,
            name: self.cfg.name.clone(),
            region: self.cfg.region.clone(),
            join_url: self.cfg.join_url.clone(),
            front_spki_sha256: self.cfg.front_spki_sha256,
            players: clamped_players,
            capacity: cap,
            tags: self.cfg.tags.clone(),
            issued_at_s: now_s,
            expires_at_s: now_s.saturating_add(ttl),
        };
        let desc = sign_descriptor(body, &self.signing_key);
        verify_descriptor(&desc, now_s)?;
        Ok(desc)
    }

    /// Convenience helper building a signed descriptor directly from a live [`StatusReport`].
    pub fn build_from_status(
        &self,
        status: &StatusReport,
    ) -> Result<WorldDescriptor, DescriptorError> {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_secs());
        self.build_signed(status.sessions, status.capacity, now_s)
    }

    /// Spawns a periodic heartbeat task writing freshly signed [`WorldDescriptor`] JSON atomically to
    /// `out_path` when `VN_LIST_NAME` and `VN_LIST_JOIN_URL` are set in the environment (optional env vars:
    /// `VN_LIST_REGION`, `VN_LIST_TAGS`, `VN_LIST_FRONT_SPKI_SHA256`).
    pub fn spawn_if_configured<B: vn_mgmt::MgmtBackend + 'static>(
        world_dir: &Path,
        world_id: WorldId,
        out_path: std::path::PathBuf,
        backend: std::sync::Arc<B>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        let (Ok(name), Ok(join_url)) = (
            std::env::var("VN_LIST_NAME"),
            std::env::var("VN_LIST_JOIN_URL"),
        ) else {
            return;
        };
        let name = name.trim().to_owned();
        let join_url = join_url.trim().to_owned();
        if name.is_empty() || join_url.is_empty() {
            return;
        }
        let region = std::env::var("VN_LIST_REGION")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "global".to_owned());
        let tags: Vec<String> = std::env::var("VN_LIST_TAGS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .take(16)
                    .collect()
            })
            .unwrap_or_default();
        let front_spki_sha256 = std::env::var("VN_LIST_FRONT_SPKI_SHA256")
            .ok()
            .and_then(|h| crate::roles::parse_hex32(&h))
            .unwrap_or([0u8; 32]);
        let cfg = ListConfig {
            world_id,
            name,
            region,
            join_url,
            front_spki_sha256,
            tags,
            ttl_s: DEFAULT_DESCRIPTOR_TTL_S,
        };
        let publisher = match Self::open(world_dir, cfg) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list: could not open operator signing key");
                return;
            }
        };
        tracing::info!(
            path = %out_path.display(),
            "list: periodic signed WorldDescriptor heartbeat active"
        );
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop.changed() => if *stop.borrow() { break; },
                    _ = tick.tick() => {
                        if let Ok(status) = backend.status().await
                            && let Ok(desc) = publisher.build_from_status(&status)
                            && let Ok(json) = serde_json::to_vec_pretty(&desc)
                        {
                            let tmp = out_path.with_extension("json.tmp");
                            if std::fs::write(&tmp, &json).is_ok() {
                                let _ = std::fs::rename(&tmp, &out_path);
                            }
                        }
                    }
                }
            }
        });
    }
}
