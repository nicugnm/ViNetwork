// SPDX-License-Identifier: MIT OR Apache-2.0
//! Front limits. Every number is an `[INVENTED]` config default unless a source is named.

use std::time::Duration;

/// Limits of the `front` HTTPS listener and its forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontLimits {
    /// Concurrent TLS connections.
    pub max_connections: usize,
    /// Concurrent connections per source (IPv4 address; IPv6 /64). ADR-0002 §D2.6: ≤8 per source IP.
    pub per_source_connections: u32,
    /// TLS handshake deadline.
    pub tls_handshake: Duration,
    /// Deadline for a request head, which is also the keep-alive idle limit (ADR-0002 §D2.6: 30 s idle).
    pub header_read: Duration,
    /// Deadline for reading a request body once the head arrived.
    pub body_read: Duration,
    /// Longest connection lifetime (then closed gracefully).
    pub connection_lifetime: Duration,
    /// Request head bytes (hyper's buffer; its minimum is 8 KiB).
    pub max_request_head: usize,
    /// Request headers.
    pub max_request_headers: usize,
    /// Largest request body (a `/join` carries a proof of ≤8 KiB, base64url ≈ 11 KiB, plus small fields).
    pub max_body: usize,
    /// Requests forwarded to `auth` at once (beyond: 503 at once, nothing queues).
    pub max_in_flight: usize,
    /// Per-source request bucket size (burst).
    pub per_source_burst: u32,
    /// Per-source sustained requests per second.
    pub per_source_rate: u32,
    /// Sources tracked by the request limiter (beyond: new sources are refused until buckets refill).
    pub max_tracked_sources: usize,
    /// How long `/join` waits for an outcome before answering *pending* (passed to `auth`).
    pub join_wait: Duration,
    /// How long one `/join/poll` waits (passed to `auth`; below the 30 s idle limit).
    pub poll_wait: Duration,
    /// Extra time `front` gives `auth` beyond the wait before answering 503.
    pub upstream_margin: Duration,
}

impl Default for FrontLimits {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            per_source_connections: 8,
            tls_handshake: Duration::from_secs(5),
            header_read: Duration::from_secs(30),
            body_read: Duration::from_secs(10),
            connection_lifetime: Duration::from_secs(600),
            max_request_head: 8192,
            max_request_headers: 64,
            max_body: 16 * 1024,
            max_in_flight: 2048,
            per_source_burst: 20,
            per_source_rate: 2,
            max_tracked_sources: 100_000,
            join_wait: Duration::from_secs(2),
            poll_wait: Duration::from_secs(20),
            upstream_margin: Duration::from_secs(5),
        }
    }
}
