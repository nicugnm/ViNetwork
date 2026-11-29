// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resource service and plugin calls (contracts §5.2 at-least-once with one CallId and a 20 s deadline, P3, P6, TD5;
//! ADR-0002 §D9 row 10).
//!
//! The bus binds the asserted caller context to the sender (TD5) before delivery: a script host may assert only
//! resources the assignment says it hosts, and a player only with that player's receipt or the player's authority
//! Cell; a gateway relays client-originated calls only with its own receipt for a session bound to it. Receipt
//! signature, audience, expiry and single use are verified by the callee (P6), never by the bus.

use vn_types::{
    BoundedBytes, BoundedString, Decode, DecodeError, Encode, EncodeError, FencedLease, Reader,
    ResourceId, Role, RoleSet, Writer,
};

use super::common::{CallId, CallerContext, Receipt};

/// Argument and result cap: 1 MiB `[INVENTED]` (ADR-0008 §D8 plugin results ≤1 MiB).
pub const SERVICE_PAYLOAD_MAX: usize = 1024 * 1024;

wire_struct! {
    /// A resource service or plugin call.
    pub struct ServiceCall {
        /// Stable across retries (P3).
        pub call_id: CallId,
        /// The resource that provides the service.
        pub target: ResourceId,
        /// Service name.
        pub service: BoundedString<64>,
        /// Method name.
        pub method: BoundedString<64>,
        /// Asserted caller context (bound to the sender's assignment by the bus, TD5).
        pub ctx: CallerContext,
        /// A gateway receipt, where the call acts for a player (P6).
        pub receipt: Option<Receipt>,
        /// The attested event record the receipt digests.
        pub attested_record: Option<BoundedBytes<16384>>,
        /// Fence for `fenced` methods (P4).
        pub fence: Option<FencedLease>,
        /// Arguments (IDL-encoded, validated by the callee's generated validators).
        pub args: BoundedBytes<SERVICE_PAYLOAD_MAX>,
    }
}
bus_message!(ServiceCall {
    ty: 0x1401,
    max: SERVICE_PAYLOAD_MAX + 16384 + 2048,
    plane: Data,
    kind: request(ServiceReply),
    from: RoleSet::of(&[
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
        Role::Gateway
    ]),
    to: RoleSet::of(&[Role::Services, Role::PluginHost]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: AtLeastOnce,
    clause: "contracts §5.2; P3; P6; TD5; ADR-0002 §D9 row 10",
});

/// A service result.
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceResult {
    /// Success with an IDL-encoded value.
    Ok(BoundedBytes<SERVICE_PAYLOAD_MAX>),
    /// A typed error.
    Err {
        /// Error code (IDL-defined).
        code: u16,
        /// Message.
        message: BoundedString<256>,
    },
}

impl Encode for ServiceResult {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            ServiceResult::Ok(v) => {
                w.write_u8(0)?;
                v.encode(w)
            }
            ServiceResult::Err { code, message } => {
                w.write_u8(1)?;
                code.encode(w)?;
                message.encode(w)
            }
        }
    }
}
impl<'de> Decode<'de> for ServiceResult {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        match r.read_u8()? {
            0 => Ok(ServiceResult::Ok(BoundedBytes::decode(r)?)),
            1 => Ok(ServiceResult::Err {
                code: u16::decode(r)?,
                message: BoundedString::decode(r)?,
            }),
            _ => Err(DecodeError::InvalidValue {
                what: "ServiceResult",
            }),
        }
    }
}

wire_struct! {
    /// The answer to a `ServiceCall`.
    pub struct ServiceReply {
        /// The call id.
        pub call_id: CallId,
        /// The result.
        pub result: ServiceResult,
    }
}
bus_message!(ServiceReply {
    ty: 0x1402,
    max: SERVICE_PAYLOAD_MAX + 64,
    plane: Data,
    kind: response,
    from: RoleSet::of(&[Role::Services, Role::PluginHost]),
    to: RoleSet::of(&[
        Role::CellWorker,
        Role::Services,
        Role::PluginHost,
        Role::Gateway
    ]),
    lease: none,
    stream: None,
    monotonic: false,
    delivery: Rpc,
    clause: "contracts §5.2",
});
