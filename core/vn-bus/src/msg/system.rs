// SPDX-License-Identifier: MIT OR Apache-2.0
//! Link-level messages: liveness and the generic error answer to any request.

use vn_types::BoundedString;

use crate::authz::ANY_ROLE;

wire_struct! {
    /// Link liveness probe.
    pub struct BusPing {
        /// Echoed nonce.
        pub nonce: u64,
    }
}
bus_message!(BusPing {
    ty: 0x1F01,
    max: 8,
    plane: Data,
    kind: request(BusPong),
    from: ANY_ROLE,
    to: ANY_ROLE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "link liveness",
});

wire_struct! {
    /// Answer to a `BusPing`.
    pub struct BusPong {
        /// The probe's nonce.
        pub nonce: u64,
    }
}
bus_message!(BusPong {
    ty: 0x1F02,
    max: 8,
    plane: Data,
    kind: response,
    from: ANY_ROLE,
    to: ANY_ROLE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "link liveness",
});

wire_enum_u8! {
    /// Generic error codes for [`BusError`].
    pub enum BusErrorCode {
        /// The handler dropped the request without answering.
        NoHandler = 0,
        /// The receiver is overloaded.
        Busy = 1,
        /// The request's deadline passed before it was handled.
        DeadlineExceeded = 2,
        /// The request was refused (handler-level authorization).
        Refused = 3,
        /// Internal error.
        Internal = 4,
    }
}

wire_struct! {
    /// The generic error answer to any request.
    pub struct BusError {
        /// Code.
        pub code: BusErrorCode,
        /// Detail (never echoes request bytes).
        pub detail: BoundedString<256>,
    }
}
bus_message!(BusError {
    ty: 0x1F03,
    max: 300,
    plane: Data,
    kind: response,
    from: ANY_ROLE,
    to: ANY_ROLE,
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "request/response with deadlines",
});
