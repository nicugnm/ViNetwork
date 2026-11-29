// SPDX-License-Identifier: MIT OR Apache-2.0
//! The data directory layout (ADR-0008 §D1). The directory is 0700 for the world uid and unreadable by script and
//! edge children (ADR-0001 I5); the supervisor creates it, this module only names paths and tightens modes.
//!
//! ```text
//! data/raft/      log.redb  sm.redb  snap/                 cell-manager ConsensusLog (S2)
//! data/store/     log.redb  p-000.redb … p-015.redb  snap/  one shared log DB per process, one state machine per partition
//! data/privacy/   erasures.log                             outside the store, so a restore cannot drop it
//! ```
//! Secrets live under a separate root (`secrets/<child>/`, contracts §5.7) and never inside it (S3).

use std::io;
use std::path::{Path, PathBuf};

/// Paths inside one world's data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataLayout {
    root: PathBuf,
}

impl DataLayout {
    /// The layout under `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: data_dir.into(),
        }
    }
    /// The data directory.
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// `data/raft/`.
    pub fn raft_dir(&self) -> PathBuf {
        self.root.join("raft")
    }
    /// `data/raft/log.redb`: the ConsensusLog's log.
    pub fn raft_log(&self) -> PathBuf {
        self.raft_dir().join("log.redb")
    }
    /// `data/raft/sm.redb`: the ConsensusLog's state machine.
    pub fn raft_sm(&self) -> PathBuf {
        self.raft_dir().join("sm.redb")
    }
    /// `data/store/`.
    pub fn store_dir(&self) -> PathBuf {
        self.root.join("store")
    }
    /// `data/store/log.redb`: the shared log of every hosted store partition.
    pub fn store_log(&self) -> PathBuf {
        self.store_dir().join("log.redb")
    }
    /// `data/store/p-NNN.redb`: partition `p`'s state machine.
    pub fn store_partition(&self, p: u16) -> PathBuf {
        self.store_dir().join(format!("p-{p:03}.redb"))
    }
    /// `data/privacy/erasures.log` (ADR-0008 §D9; written by M2 tooling).
    pub fn erasures_log(&self) -> PathBuf {
        self.root.join("privacy").join("erasures.log")
    }

    /// Creates `raft/`, `store/` and their `snap/` subdirectories, mode 0700 on Unix.
    pub fn create_dirs(&self) -> io::Result<()> {
        for dir in [
            self.root.clone(),
            self.raft_dir(),
            self.raft_dir().join("snap"),
            self.store_dir(),
            self.store_dir().join("snap"),
        ] {
            std::fs::create_dir_all(&dir)?;
            restrict(&dir)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn restrict(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict(_dir: &Path) -> io::Result<()> {
    // TODO(M2): Windows ACL for the world account only (contracts B10; ADR-0001 I5).
    Ok(())
}
