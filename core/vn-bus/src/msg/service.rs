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
        /// The activation key of a `placement = "keyed"` service (`services.call` `target.key`, ≤256 B; `None` for a
        /// singleton). Schema version 2 (wave 5); a version-1 body reads as `None`.
        pub key: Option<BoundedBytes<SERVICE_KEY_MAX>>,
        /// The caller's attempt under this CallId (0: the first send). A callee refuses a retry (≥1) of a CallId it
        /// does not know (P3 "never twice" across restarts and handoffs, no wall clock). Version 2; v1 reads as 0.
        pub attempt: u32,
    }
}

/// Activation key cap (`vn:services/services.service-target.key` `@vn max-len=256`).
pub const SERVICE_KEY_MAX: usize = 256;

/// Decodes a version-1 [`ServiceCall`] body (B1 N−1 window: no activation key, attempt 0).
fn service_call_v1(r: &mut Reader<'_>) -> Result<ServiceCall, DecodeError> {
    Ok(ServiceCall {
        call_id: CallId::decode(r)?,
        target: ResourceId::decode(r)?,
        service: BoundedString::decode(r)?,
        method: BoundedString::decode(r)?,
        ctx: CallerContext::decode(r)?,
        receipt: Option::<Receipt>::decode(r)?,
        attested_record: Option::<BoundedBytes<16384>>::decode(r)?,
        fence: Option::<FencedLease>::decode(r)?,
        args: BoundedBytes::decode(r)?,
        key: None,
        attempt: 0,
    })
}

bus_message!(ServiceCall v2(service_call_v1) {
    ty: 0x1401,
    max: SERVICE_PAYLOAD_MAX + 16384 + 2048 + SERVICE_KEY_MAX + 8,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::BusMessage;
    use vn_types::{SchemaVersion, Versioned};

    /// Wave 5: `ServiceCall` v2 adds the activation key and the attempt number; a version-1 body (B1 N−1 window)
    /// still decodes, as a first attempt without a key.
    #[test]
    fn a_version_1_service_call_decodes_as_a_first_attempt_without_a_key() {
        assert_eq!(ServiceCall::VERSION, SchemaVersion::new(2));
        let v2 = ServiceCall {
            call_id: CallId::from_parts(1_800_000_000_000, [1; 10]),
            target: ResourceId::new("shop").unwrap(),
            service: BoundedString::from_str_bounded("orders").unwrap(),
            method: BoundedString::from_str_bounded("place").unwrap(),
            ctx: CallerContext {
                resource: Some(ResourceId::new("shop").unwrap()),
                side: super::super::common::ScriptSide::Sim,
                actor: None,
                space: None,
            },
            receipt: None,
            attested_record: None,
            fence: None,
            args: BoundedBytes::from_slice(b"x").unwrap(),
            key: Some(BoundedBytes::from_slice(b"k").unwrap()),
            attempt: 3,
        };
        // The v1 body: every field of v2 but the two new trailing ones.
        let mut w = Writer::new(4096);
        v2.call_id.encode(&mut w).unwrap();
        v2.target.encode(&mut w).unwrap();
        v2.service.encode(&mut w).unwrap();
        v2.method.encode(&mut w).unwrap();
        v2.ctx.encode(&mut w).unwrap();
        v2.receipt.encode(&mut w).unwrap();
        v2.attested_record.encode(&mut w).unwrap();
        v2.fence.encode(&mut w).unwrap();
        v2.args.encode(&mut w).unwrap();
        let body = w.into_vec();
        let decoded = BusMessage::decode(ServiceCall::TYPE, SchemaVersion::new(1), &body).unwrap();
        let BusMessage::ServiceCall(v1) = decoded else {
            panic!("not a ServiceCall");
        };
        assert_eq!(v1.key, None);
        assert_eq!(v1.attempt, 0);
        assert_eq!(v1.args, v2.args);
        // The v2 body round-trips with both fields.
        let body2 = BusMessage::ServiceCall(v2.clone()).encode_body().unwrap();
        let back = BusMessage::decode(ServiceCall::TYPE, ServiceCall::VERSION, &body2).unwrap();
        assert_eq!(back, BusMessage::ServiceCall(v2));
    }
}
