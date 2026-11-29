// SPDX-License-Identifier: MIT OR Apache-2.0
//! Storage errors (ADR-0008 §D2: corruption and fsync errors fail-stop the replica; nothing is skipped or retried
//! in place).

use std::fmt::Write as _;
use std::io;

/// An error of the storage layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// An I/O error from the host.
    #[error("storage I/O error: {0}")]
    Io(#[from] io::Error),
    /// The engine reported an error that is not corruption.
    #[error("storage engine error: {0}")]
    Engine(String),
    /// A record failed its integrity check, or the engine reported corruption (ADR-0008 §D2). Never skipped.
    #[error("corruption in table {table} at key {key}: {reason}")]
    Corrupted {
        /// Table the record lives in.
        table: &'static str,
        /// Hex of the record key (keys are framework-chosen, never secrets).
        key: String,
        /// What failed.
        reason: &'static str,
    },
    /// An earlier commit failed (e.g. fsync); the engine refuses every further operation until the process
    /// restarts and replays (ADR-0008 §D2: "never retried in place").
    #[error("storage is fail-stopped after an earlier failure: {0}")]
    FailStopped(String),
    /// A record exceeded its size cap.
    #[error("record of {len} bytes exceeds the cap {max}")]
    TooLarge {
        /// Actual size.
        len: usize,
        /// Cap.
        max: usize,
    },
    /// A value could not be encoded.
    #[error("encode error: {0}")]
    Encode(String),
    /// Stored bytes could not be decoded (treated as corruption by callers).
    #[error("decode error: {0}")]
    Decode(String),
}

impl StorageError {
    /// True for every error that means "the stored data is damaged" (ADR-0008 §D2 corruption class).
    pub fn is_corruption(&self) -> bool {
        matches!(self, Self::Corrupted { .. } | Self::Decode(_))
    }

    /// A corruption error for `key` in `table`.
    pub fn corrupted(table: &'static str, key: &[u8], reason: &'static str) -> Self {
        Self::Corrupted {
            table,
            key: hex(key),
            reason,
        }
    }
}

impl From<StorageError> for io::Error {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::Io(io) => io,
            StorageError::Corrupted { .. } | StorageError::Decode(_) => {
                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
            }
            other => io::Error::other(other.to_string()),
        }
    }
}

/// Lower-case hex of `bytes`, at most 64 bytes shown (keys in error messages and traces).
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().min(64).saturating_mul(2).saturating_add(3));
    for b in bytes.iter().take(64) {
        let _ = write!(s, "{b:02x}");
    }
    if bytes.len() > 64 {
        s.push_str("...");
    }
    s
}
