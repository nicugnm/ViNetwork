// SPDX-License-Identifier: MIT OR Apache-2.0
//! Asset limits. Every number is an `[INVENTED]` config default unless a source is named.

use std::time::Duration;

/// Limits of the asset store and its HTTPS server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetLimits {
    /// Largest blob (one client file).
    pub max_blob: u64,
    /// Files per manifest.
    pub max_files: usize,
    /// Sum of file sizes per manifest.
    pub max_manifest_total: u64,
    /// Largest signed manifest envelope.
    pub max_envelope: usize,
    /// Signatures per envelope.
    pub max_signatures: usize,
    /// Bytes of verified blobs kept in memory.
    pub cache_bytes: u64,
    /// Largest blob kept in the memory cache (larger ones are re-read and re-verified per request).
    pub cache_max_item: u64,
    /// Concurrent blob reads from disk (beyond it requests get 503 at once).
    pub disk_reads: usize,
    /// Concurrent HTTPS connections.
    pub max_connections: usize,
    /// Concurrent connections per source (IPv4 address; IPv6 /64). ADR-0002 §D2.6: ≤8 per source IP.
    pub per_source_connections: u32,
    /// TLS handshake deadline.
    pub tls_handshake: Duration,
    /// Deadline for a request head, which is also the keep-alive idle limit (ADR-0002 §D2.6: 30 s idle).
    pub header_read: Duration,
    /// Longest connection lifetime.
    pub connection_lifetime: Duration,
    /// Request head bytes (hyper's buffer; its minimum is 8 KiB).
    pub max_request_head: usize,
    /// Request headers.
    pub max_request_headers: usize,
}

impl Default for AssetLimits {
    fn default() -> Self {
        Self {
            max_blob: 64 << 20,
            max_files: 4096,
            max_manifest_total: 1 << 30,
            max_envelope: 2 << 20,
            max_signatures: 4,
            cache_bytes: 256 << 20,
            cache_max_item: 16 << 20,
            disk_reads: 32,
            max_connections: 4096,
            per_source_connections: 8,
            tls_handshake: Duration::from_secs(5),
            header_read: Duration::from_secs(30),
            connection_lifetime: Duration::from_secs(600),
            max_request_head: 8192,
            max_request_headers: 64,
        }
    }
}
