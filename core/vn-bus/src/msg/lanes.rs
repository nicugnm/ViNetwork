// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-host bus lane messages (`0x25xx`; M3 WP-4).
//!
//! Replaces the single-host UDS lanes (`front ↔ auth`, `auth ↔ hooks`, `services ↔ store` idempotency) with typed,
//! role-checked bus RPCs so `front`, `auth`, `services`, `plugin-host` and `store` can sit on separate hosts.

use vn_types::ResourceId;
use vn_types::codec::{BoundedBytes, BoundedString};

use super::common::CallId;
use crate::authz::{AUTH, FRONT, HOOK_HOSTS, SERVICES_OR_PLUGIN, STORE};

/// Maximum payload carried by a front/auth, hook, or idempotency lane RPC (64 KiB).
pub const LANE_PAYLOAD_MAX: usize = 65_536;

wire_struct! {
    /// `front → auth` request over the bus (join, ticket, reconnect, health, identity).
    pub struct FrontAuthRequest {
        /// Request correlation / idempotency call id.
        pub call: CallId,
        /// Operation tag defined by `vn-front`/`vn-auth`.
        pub op: u8,
        /// Canonical JSON/binary request payload.
        pub payload: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(FrontAuthRequest {
    ty: 0x2501,
    max: LANE_PAYLOAD_MAX + 64,
    plane: Control,
    kind: request(FrontAuthResponse),
    from: FRONT,
    to: AUTH,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-4 front-to-auth bus lane",
});

wire_struct! {
    /// `auth → front` reply.
    pub struct FrontAuthResponse {
        /// Echoed call id.
        pub call: CallId,
        /// HTTP-style status code (e.g. 200, 403, 429, 503).
        pub status: u16,
        /// Response payload.
        pub payload: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(FrontAuthResponse {
    ty: 0x2502,
    max: LANE_PAYLOAD_MAX + 64,
    plane: Control,
    kind: response,
    from: AUTH,
    to: FRONT,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-4 auth-to-front bus lane",
});

wire_struct! {
    /// `auth → services|plugin-host` connection-hook invocation (J3; M3 WP-4/WP-5).
    pub struct HookCallRequest {
        /// Call id.
        pub call: CallId,
        /// Target identifier (`resource:<name>` or `plugin:<id>`).
        pub target: BoundedString<128>,
        /// Hook export name.
        pub hook: BoundedString<64>,
        /// Serialized hook input payload.
        pub payload: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(HookCallRequest {
    ty: 0x2503,
    max: LANE_PAYLOAD_MAX + 256,
    plane: Control,
    kind: request(HookCallResponse),
    from: AUTH,
    to: HOOK_HOSTS,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-4/WP-5 auth-to-hook bus lane (J3)",
});

wire_struct! {
    /// `services|plugin-host → auth` connection-hook reply.
    pub struct HookCallResponse {
        /// Echoed call id.
        pub call: CallId,
        /// Verdict status tag (0 = allow, 1 = defer, 2 = reject, 3 = error).
        pub status: u8,
        /// Serialized hook output or rejection message.
        pub payload: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(HookCallResponse {
    ty: 0x2504,
    max: LANE_PAYLOAD_MAX + 64,
    plane: Control,
    kind: response,
    from: HOOK_HOSTS,
    to: AUTH,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "M3 WP-4/WP-5 hook-to-auth bus lane (J3)",
});

wire_enum_u8! {
    /// Outcome of claiming an idempotency key in `store` (P3; M3 WP-4).
    pub enum IdemOutcome {
        /// Caller acquired the in-flight claim and should execute the operation.
        Claimed = 0,
        /// A completed reply already exists for this key (returned in `cached_reply`).
        Replay = 1,
        /// Another attempt is currently in flight; caller should wait or retry.
        InFlight = 2,
        /// Same key was previously used with a different `request_hash`.
        Conflict = 3,
    }
}

wire_struct! {
    /// `services|plugin-host → store` idempotency key claim (P3; M3 WP-4).
    pub struct IdemClaimRequest {
        /// Resource owning the idempotency namespace (checked against sender's assignment).
        pub resource: ResourceId,
        /// Opaque owner idempotency key.
        pub key: BoundedString<128>,
        /// SHA-256 of canonical request arguments.
        pub request_hash: [u8; 32],
        /// Claim TTL in milliseconds.
        pub ttl_ms: u64,
    }
}
bus_message!(IdemClaimRequest {
    ty: 0x2505,
    max: 320,
    plane: Data,
    kind: request(IdemClaimResponse),
    from: SERVICES_OR_PLUGIN,
    to: STORE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P3; M3 WP-4 distributed store-backed idempotency claim",
});

wire_struct! {
    /// `store → services|plugin-host` idempotency claim response.
    pub struct IdemClaimResponse {
        /// Claim outcome.
        pub outcome: IdemOutcome,
        /// Cached reply bytes when `outcome == IdemOutcome::Replay`.
        pub cached_reply: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(IdemClaimResponse {
    ty: 0x2506,
    max: LANE_PAYLOAD_MAX + 64,
    plane: Data,
    kind: response,
    from: STORE,
    to: SERVICES_OR_PLUGIN,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P3; M3 WP-4 distributed store-backed idempotency claim reply",
});

wire_struct! {
    /// `services|plugin-host → store` idempotency key completion or release (P3; M3 WP-4).
    pub struct IdemReleaseRequest {
        /// Resource owning the idempotency namespace (checked against sender's assignment).
        pub resource: ResourceId,
        /// Opaque owner idempotency key.
        pub key: BoundedString<128>,
        /// True to commit `reply` as the durable cached result; false to release the claim after failure.
        pub succeeded: bool,
        /// Serialized reply bytes (empty when `succeeded == false`).
        pub reply: BoundedBytes<LANE_PAYLOAD_MAX>,
    }
}
bus_message!(IdemReleaseRequest {
    ty: 0x2507,
    max: LANE_PAYLOAD_MAX + 256,
    plane: Data,
    kind: request(IdemReleaseResponse),
    from: SERVICES_OR_PLUGIN,
    to: STORE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P3; M3 WP-4 distributed store-backed idempotency release",
});

wire_struct! {
    /// `store → services|plugin-host` reply to [`IdemReleaseRequest`].
    pub struct IdemReleaseResponse {
        /// True if the completion/release was durably applied.
        pub recorded: bool,
    }
}
bus_message!(IdemReleaseResponse {
    ty: 0x2508,
    max: 16,
    plane: Data,
    kind: response,
    from: STORE,
    to: SERVICES_OR_PLUGIN,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "P3; M3 WP-4 distributed store-backed idempotency release reply",
});
