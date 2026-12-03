// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resource service and plugin calls (contracts §5.2 at-least-once with one CallId and a 20 s deadline, P3, P6, TD5;
//! ADR-0002 §D9 row 10).
//!
//! The bus binds the asserted caller context to the sender (TD5) before delivery: a script host may assert only
//! resources the assignment says it hosts, only the side its certificate's roles give (B12), and a player only with
//! that player's receipt or the player's authority Cell; a gateway relays client-originated calls only with its own
//! receipt for a session bound to it. Receipt signature, declaring resource, audience, expiry and single use are
//! verified by the callee (P6), never by the bus.
//!
//! **Version 3** (contracts revision 4.4, B1 clean break before the first release: no version-1 or version-2
//! reader): the receipt is a v2 [`Receipt`] (it names the declaring resource), the attested record is ≤512 B, and
//! the call carries the caller's owner idempotency key [`ServiceCall::idem`] (P3).

use vn_types::{
    BoundedBytes, BoundedString, Decode, DecodeError, Encode, EncodeError, FencedLease,
    MessageType, Reader, ResourceId, Role, RoleSet, SchemaVersion, Writer,
};

use super::common::{CallId, CallerContext, RECEIPT_RECORD_MAX, Receipt};

/// Argument and result cap: 1 MiB `[INVENTED]` (ADR-0008 §D8 plugin results ≤1 MiB).
pub const SERVICE_PAYLOAD_MAX: usize = 1024 * 1024;
/// Owner idempotency key cap (`vn:types/core.idem-key` `@vn max-len=64`).
pub const IDEM_KEY_MAX: usize = 64;

wire_struct! {
    /// A resource service or plugin call (schema version 3).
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
        /// A gateway receipt (v2), carried where the call acts for a player (P6): spent by a `receipt=` callee,
        /// otherwise only evidence of the acting player.
        pub receipt: Option<Receipt>,
        /// The attested event record the receipt digests (≤512 B).
        pub attested_record: Option<BoundedBytes<RECEIPT_RECORD_MAX>>,
        /// Fence for `fenced` methods (P4).
        pub fence: Option<FencedLease>,
        /// Arguments (IDL-encoded, validated by the callee's generated validators).
        pub args: BoundedBytes<SERVICE_PAYLOAD_MAX>,
        /// The activation key of a `placement = "keyed"` service (`services.call` `target.key`, ≤256 B; `None` for a
        /// singleton).
        pub key: Option<BoundedBytes<SERVICE_KEY_MAX>>,
        /// The caller's attempt under this CallId (0: the first send). A callee refuses a retry (≥1) of a CallId it
        /// does not know (P3 "never twice" across restarts and handoffs, no wall clock).
        pub attempt: u32,
        /// The caller's owner idempotency key (`opts.idem`, e.g. `vn.durableKey(...)`, ≤64 B), present only when it
        /// differs from the CallId (contracts P3 revision 4.4): the receiving host claims it durably, scoped to
        /// (calling resource, target, key), as the last check before the effect. `None`: the CallId is the key and
        /// no durable record is taken.
        pub idem: Option<BoundedString<IDEM_KEY_MAX>>,
    }
}

/// Activation key cap (`vn:services/services.service-target.key` `@vn max-len=256`).
pub const SERVICE_KEY_MAX: usize = 256;

/// The `ServiceCall` type id.
const SERVICE_CALL_TYPE: u16 = 0x1401;

/// The canonical text form of a CallId (32 lowercase hex digits, as `ctx.callId` shows it to scripts).
pub fn call_id_text(id: &CallId) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

impl ServiceCall {
    /// The owner idempotency key, if the call carries one (never empty, never the CallId's text form).
    pub fn owner_key(&self) -> Option<&str> {
        self.idem.as_ref().map(|k| k.as_str())
    }
}

// Version 3 with no reader for versions 1 and 2 (contracts revision 4.4 B1 exception before the first release): an
// older body is refused with `UnsupportedVersion`, never misread. Written out here because the catalogue macro's
// breaking form is version 2 only. `spec/net.md` N-A1: cap 1 MiB + 2,048 B; an `idem` that is empty or equals the
// CallId's canonical text is refused at decode (one spelling per key: a sender omits it instead).
impl vn_types::Versioned for ServiceCall {
    const TYPE: MessageType = MessageType::new(SERVICE_CALL_TYPE);
    const VERSION: SchemaVersion = SchemaVersion::new(3);
    const MAX_ENCODED_LEN: usize = SERVICE_PAYLOAD_MAX + 2048;
    fn decode_body(version: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        if version != <Self as vn_types::Versioned>::VERSION {
            return Err(DecodeError::UnsupportedVersion {
                ty: SERVICE_CALL_TYPE,
                got: version.get(),
                current: 3,
            });
        }
        let m = <Self as Decode<'_>>::decode(r)?;
        if let Some(k) = &m.idem
            && (k.as_str().is_empty() || k.as_str() == call_id_text(&m.call_id))
        {
            return Err(DecodeError::InvalidValue {
                what: "ServiceCall.idem",
            });
        }
        Ok(m)
    }
}

impl crate::authz::Routed for ServiceCall {
    const RULE: crate::authz::Rule = crate::authz::Rule {
        ty: MessageType::new(SERVICE_CALL_TYPE),
        name: "ServiceCall",
        plane: crate::authz::Plane::Data,
        kind: crate::authz::Kind::Request {
            response: <ServiceReply as vn_types::Versioned>::TYPE,
        },
        // `spec/net.md` N-A1 (B12): a plugin host asserts no script side, so it never sends a `ServiceCall`.
        senders: RoleSet::of(&[Role::CellWorker, Role::Services, Role::Gateway]),
        receivers: RoleSet::of(&[Role::Services, Role::PluginHost]),
        lease: crate::authz::LeaseRule::None,
        stream: crate::authz::StreamClass::None,
        monotonic: false,
        delivery: crate::authz::Delivery::AtLeastOnce,
        clause: "contracts §5.2; P3; P6; TD5; B12; ADR-0002 §D9 row 10",
        addressed: false,
    };
}

impl crate::msg::Request for ServiceCall {
    type Response = ServiceReply;
}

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
    use crate::frame::{FrameHeader, RpcMeta, TraceContext};
    use crate::identity::PeerIdentity;
    use crate::msg::common::{Actor, ScriptSide};
    use crate::msg::{BodyCtx, BusMessage};
    use crate::testing::{SAMPLE_WORLD, StaticViews, sample_receipt};
    use crate::{AuthzViews, Denial};
    use std::sync::Arc;
    use vn_types::{NodeId, PlayerId, SessionId, Tick, Versioned};

    fn sample(idem: Option<&str>) -> ServiceCall {
        ServiceCall {
            call_id: CallId::from_parts(1_800_000_000_000, [1; 10]),
            target: ResourceId::new("shop").unwrap(),
            service: BoundedString::from_str_bounded("orders").unwrap(),
            method: BoundedString::from_str_bounded("place").unwrap(),
            ctx: CallerContext {
                resource: Some(ResourceId::new("shop").unwrap()),
                side: ScriptSide::Sim,
                actor: None,
                space: None,
            },
            receipt: None,
            attested_record: None,
            fence: None,
            args: BoundedBytes::from_slice(b"x").unwrap(),
            key: Some(BoundedBytes::from_slice(b"k").unwrap()),
            attempt: 3,
            idem: idem.map(|k| BoundedString::from_str_bounded(k).unwrap()),
        }
    }

    /// Contracts revision 4.4 (R0-1, R0-2): `ServiceCall` v3 carries the owner idempotency key and a v2 receipt;
    /// versions 1 and 2 are refused (clean break, no N−1 reader), never misread.
    #[test]
    fn version_3_carries_the_owner_key_and_older_bodies_are_refused() {
        assert_eq!(ServiceCall::VERSION, SchemaVersion::new(3));
        for idem in [None, Some("dk:lease-7:epoch-2:slot-1")] {
            let m = sample(idem);
            let body = BusMessage::ServiceCall(m.clone()).encode_body().unwrap();
            let back = BusMessage::decode(ServiceCall::TYPE, ServiceCall::VERSION, &body).unwrap();
            assert_eq!(back, BusMessage::ServiceCall(m));
            for old in [1, 2] {
                assert!(matches!(
                    BusMessage::decode(ServiceCall::TYPE, SchemaVersion::new(old), &body),
                    Err(DecodeError::UnsupportedVersion { got, current: 3, .. }) if got == old
                ));
            }
        }
        // The key is bounded like `vn:types/core.idem-key` (≤64 B); an empty key or the CallId's own text form is
        // refused at decode (net.md N-A1: a sender omits `idem` instead).
        assert!(BoundedString::<IDEM_KEY_MAX>::from_str_bounded(&"k".repeat(65)).is_err());
        let mut same = sample(None);
        let text = call_id_text(&same.call_id);
        assert_eq!(text.len(), 32);
        for bad in ["", text.as_str()] {
            same.idem = Some(BoundedString::from_str_bounded(bad).unwrap());
            let body = BusMessage::ServiceCall(same.clone()).encode_body().unwrap();
            assert!(matches!(
                BusMessage::decode(ServiceCall::TYPE, ServiceCall::VERSION, &body),
                Err(DecodeError::InvalidValue {
                    what: "ServiceCall.idem"
                })
            ));
        }
        // A plugin host no longer sends `ServiceCall` (B12: it asserts no script side).
        assert!(
            !<ServiceCall as crate::authz::Routed>::RULE
                .senders
                .contains(Role::PluginHost)
        );
        // The worst case still fits the declared cap.
        let mut big = sample(Some(&"k".repeat(64)));
        big.args = BoundedBytes::new(vec![7; SERVICE_PAYLOAD_MAX]).unwrap();
        big.key = Some(BoundedBytes::new(vec![1; SERVICE_KEY_MAX]).unwrap());
        big.attested_record = Some(BoundedBytes::new(vec![2; RECEIPT_RECORD_MAX]).unwrap());
        let mut r = sample_receipt(
            NodeId::new(20),
            SessionId::new(5).unwrap(),
            PlayerId::new(6).unwrap(),
        );
        r.event_type = BoundedString::from_str_bounded(&"e".repeat(160)).unwrap();
        r.audience = BoundedString::from_str_bounded(&"a".repeat(128)).unwrap();
        r.resource = ResourceId::new(&"r".repeat(64)).unwrap();
        big.receipt = Some(r);
        big.ctx.resource = Some(ResourceId::new(&"s".repeat(64)).unwrap());
        big.ctx.actor = Some(Actor::Player(PlayerId::new((1 << 53) - 1).unwrap()));
        big.ctx.space = Some(vn_types::SpaceRef::BASE);
        big.target = ResourceId::new(&"t".repeat(64)).unwrap();
        big.service = BoundedString::from_str_bounded(&"v".repeat(64)).unwrap();
        big.method = BoundedString::from_str_bounded(&"m".repeat(64)).unwrap();
        big.fence = Some(vn_types::FencedLease {
            resource: ResourceId::new(&"f".repeat(64)).unwrap(),
            key: vn_types::LeaseKey::new(&"l".repeat(vn_types::LeaseKey::MAX_LEN)).unwrap(),
            epoch: vn_types::FenceEpoch::new(u64::MAX),
        });
        let body = BusMessage::ServiceCall(big).encode_body().unwrap();
        assert!(body.len() <= ServiceCall::MAX_ENCODED_LEN, "{}", body.len());
    }

    fn identity(node: u32, roles: &[Role]) -> PeerIdentity {
        PeerIdentity::for_roles(SAMPLE_WORLD, NodeId::new(node), RoleSet::of(roles)).unwrap()
    }

    fn check(
        sender: &PeerIdentity,
        views: &Arc<StaticViews>,
        m: &ServiceCall,
    ) -> Result<(), Denial> {
        let local = identity(99, &[Role::Services]);
        let header = FrameHeader {
            ty: ServiceCall::TYPE,
            ver: ServiceCall::VERSION,
            tick: Tick::new(1),
            lease: None,
            to: None,
            trace: TraceContext::NONE,
            rpc: RpcMeta::Request {
                corr: 1,
                deadline_ms: 1000,
            },
        };
        let views = AuthzViews::from_one(views.clone());
        BusMessage::ServiceCall(m.clone()).check_body(&BodyCtx {
            local: &local,
            sender,
            header: &header,
            views: &views,
        })
    }

    /// B12 (contracts revision 4.4, W6secu-9): the asserted side follows the sender certificate's roles —
    /// `cell-worker` → sim, `services` → service, a node holding both may assert either; a plugin host asserts no
    /// script side. Before the fix a services node could assert `sim` (and a sim child `service`), passing
    /// `callers=self-service` / `self-sim` at the callee.
    #[test]
    fn b12_the_asserted_side_follows_the_senders_roles() {
        let views = Arc::new(StaticViews::new());
        let shop = ResourceId::new("shop").unwrap();
        for n in [10, 30, 40, 50] {
            views.host_resource(NodeId::new(n), shop.clone());
        }
        let cw = identity(10, &[Role::CellWorker]);
        let svc = identity(30, &[Role::Services]);
        let both = identity(40, &[Role::CellWorker, Role::Services]);
        let plugins = identity(50, &[Role::PluginHost]);
        let call = |side| {
            let mut m = sample(None);
            m.ctx.side = side;
            m
        };
        let b12 = |r: Result<(), Denial>| matches!(r, Err(Denial::Assignment { what }) if what.starts_with("B12"));
        // Allowed: the side each role gives.
        assert_eq!(check(&cw, &views, &call(ScriptSide::Sim)), Ok(()));
        assert_eq!(check(&svc, &views, &call(ScriptSide::Service)), Ok(()));
        assert_eq!(check(&both, &views, &call(ScriptSide::Sim)), Ok(()));
        assert_eq!(check(&both, &views, &call(ScriptSide::Service)), Ok(()));
        // Refused (`bus.assignment_denied`, B12): a side none of the sender's roles gives.
        assert!(b12(check(&svc, &views, &call(ScriptSide::Sim))));
        assert!(b12(check(&cw, &views, &call(ScriptSide::Service))));
        assert!(b12(check(&plugins, &views, &call(ScriptSide::Sim))));
        assert!(b12(check(&plugins, &views, &call(ScriptSide::Service))));
        // A script host never asserts the client side.
        assert!(check(&cw, &views, &call(ScriptSide::Client)).is_err());
        // The other TD5 checks still apply: an actor the sender does not hold is refused.
        let mut m = call(ScriptSide::Sim);
        m.ctx.actor = Some(Actor::Player(PlayerId::new(6).unwrap()));
        assert!(check(&cw, &views, &m).is_err());
    }
}
