// SPDX-License-Identifier: MIT OR Apache-2.0
//! CONTROL-channel message envelope, the message-type registry and the transport-level CONTROL messages
//! (ADR-0002 rev 4 §D3, §D5 "CONTROL messages", §D8; contracts §3.3 B1).
//!
//! A CONTROL (or any reliable-channel framework) message is `| type u16 | ver u8 | body |`; readers accept the
//! current schema version N and N−1 (B1) through [`vn_types::codec::decode_versioned`].
//!
//! # Type ids
//!
//! Ids come from the global registry ([`crate::registry`]): transport CONTROL is `0x0001..=0x00FF`, replication
//! CONTROL ([`crate::replctl`]) `0x0100..=0x01FF`, CLAIMS `0x0200..=0x02FF`, bus messages `0x1000..=0x2FFF`
//! (never on the client wire) and IDL script events `0x3000..=0x6FFF`.

use vn_types::codec::{
    DecodeError, EncodeError, MessageType, Reader, SchemaVersion, Versioned, Writer,
};
use vn_types::{BoundedString, Decode, Encode};

use crate::error::ProtoError;
use crate::vnr::ROUTE_TICKET_BYTES;

/// Bytes of the `type u16 | ver u8` envelope.
pub const ENVELOPE_BYTES: usize = 3;

/// Range of transport control types ([`crate::registry::TRANSPORT`]).
pub const TRANSPORT_RANGE: core::ops::RangeInclusive<u16> =
    crate::registry::TRANSPORT.start..=crate::registry::TRANSPORT.end;
/// Range of replication control types ([`crate::registry::REPLICATION_CONTROL`], [`crate::replctl`]).
pub const REPLICATION_RANGE: core::ops::RangeInclusive<u16> =
    crate::registry::REPLICATION_CONTROL.start..=crate::registry::REPLICATION_CONTROL.end;
/// Range reserved for CLAIMS ([`crate::registry::CLAIMS`]).
pub const CLAIMS_RANGE: core::ops::RangeInclusive<u16> =
    crate::registry::CLAIMS.start..=crate::registry::CLAIMS.end;
/// Range reserved for bus messages ([`crate::registry::BUS`]); never valid on the client wire.
pub const BUS_RANGE: core::ops::RangeInclusive<u16> =
    crate::registry::BUS.start..=crate::registry::BUS.end;
/// Range of IDL-generated script events ([`crate::registry::SCRIPT_EVENTS`], M2).
pub const SCRIPT_EVENT_RANGE: core::ops::RangeInclusive<u16> =
    crate::registry::SCRIPT_EVENTS.start..=crate::registry::SCRIPT_EVENTS.end;

/// Transport message type ids.
pub mod types {
    use vn_types::codec::MessageType;
    /// `Hello` (C→S).
    pub const HELLO: MessageType = MessageType::new(0x0001);
    /// `Welcome` (S→C).
    pub const WELCOME: MessageType = MessageType::new(0x0002);
    /// `RouteTicket` (S→C).
    pub const ROUTE_TICKET: MessageType = MessageType::new(0x0003);
    /// `RelaySet` (S→C) — M3 (attack-time relay replacement, T6).
    pub const RELAY_SET: MessageType = MessageType::new(0x0004);
    /// `Drain` (S→C).
    pub const DRAIN: MessageType = MessageType::new(0x0005);
    /// `Kick` (S→C).
    pub const KICK: MessageType = MessageType::new(0x0006);
}

/// A decoded envelope: message type, schema version and the body bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Message type.
    pub ty: MessageType,
    /// Schema version of the body.
    pub version: SchemaVersion,
    /// Body.
    pub body: &'a [u8],
}

/// Splits a reliable message into its envelope.
pub fn open_envelope(msg: &[u8]) -> Result<Envelope<'_>, ProtoError> {
    let mut r = Reader::new(msg);
    let ty = MessageType::new(r.read_u16()?);
    let version = SchemaVersion::new(r.read_u8()?);
    let body = r.read_slice(r.remaining())?;
    Ok(Envelope { ty, version, body })
}

/// Encodes a versioned message with its envelope.
pub fn seal_envelope<T: Versioned>(msg: &T) -> Result<Vec<u8>, ProtoError> {
    let mut w = Writer::new(T::MAX_ENCODED_LEN.saturating_add(ENVELOPE_BYTES));
    w.write_u16(T::TYPE.get())?;
    w.write_u8(T::VERSION.get())?;
    msg.encode(&mut w)?;
    Ok(w.into_vec())
}

/// Decodes the body of `env` as `T`, checking the type id and the B1 version window.
pub fn decode_message<T: Versioned>(env: &Envelope<'_>) -> Result<T, ProtoError> {
    if env.ty != T::TYPE {
        return Err(ProtoError::Decode(DecodeError::UnknownMessageType(
            env.ty.get(),
        )));
    }
    Ok(vn_types::codec::decode_versioned::<T>(
        env.version,
        env.body,
    )?)
}

/// `Hello{minor, features, build, adapter id+ver, schema hash}` (C→S, first CONTROL message, §D3). The gateway
/// checks it against the `/join` record (T4) before SessionBind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Protocol minor version the client speaks.
    pub proto_minor: u16,
    /// Features the client supports.
    pub features: u64,
    /// Client build number, compared with the TUF-signed floor (§D8) [INVENTED width].
    pub build: u32,
    /// Game adapter id (e.g. `mock`).
    pub adapter_id: BoundedString<32>,
    /// Game adapter version.
    pub adapter_version: u32,
    /// Hash of the client's component schema; a mismatch gets the schema over BULK or a deny.
    pub schema_hash: [u8; 32],
}

impl Encode for Hello {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.proto_minor)?;
        w.write_u64(self.features)?;
        w.write_u32(self.build)?;
        self.adapter_id.encode(w)?;
        w.write_u32(self.adapter_version)?;
        w.write_raw(&self.schema_hash)
    }
}

impl Versioned for Hello {
    const TYPE: MessageType = types::HELLO;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2 + 8 + 4 + 1 + 32 + 4 + 32;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            proto_minor: r.read_u16()?,
            features: r.read_u64()?,
            build: r.read_u32()?,
            adapter_id: BoundedString::decode(r)?,
            adapter_version: r.read_u32()?,
            schema_hash: r.read_array()?,
        })
    }
}

/// Deployment profile announced in `Welcome` (release clients warn on `dev` and grant it no consent-tier
/// capability, §D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Profile {
    /// Production.
    Release = 0,
    /// Development.
    Dev = 1,
}

/// `Welcome{features, tick, budget, route_ticket(gen 0), profile}` (S→C, §D3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// Negotiated minor version.
    pub proto_minor: u16,
    /// Negotiated features.
    pub features: u64,
    /// Current server tick (wire form).
    pub tick: u32,
    /// Downstream budget in units of 16 B/s.
    pub down_bps_div16: u16,
    /// Owner update rate.
    pub up_hz: u8,
    /// Sealed route ticket (generation 0).
    pub route_ticket: [u8; ROUTE_TICKET_BYTES],
    /// Deployment profile.
    pub profile: Profile,
}

impl Welcome {
    /// The route ticket, or `None` when the server runs without REBIND (an all-zero ticket, `[INVENTED]`).
    pub fn ticket(&self) -> Option<&[u8; ROUTE_TICKET_BYTES]> {
        self.route_ticket
            .iter()
            .any(|&b| b != 0)
            .then_some(&self.route_ticket)
    }
}

impl Encode for Welcome {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.proto_minor)?;
        w.write_u64(self.features)?;
        w.write_u32(self.tick)?;
        w.write_u16(self.down_bps_div16)?;
        w.write_u8(self.up_hz)?;
        w.write_raw(&self.route_ticket)?;
        w.write_u8(self.profile as u8)
    }
}

impl Versioned for Welcome {
    const TYPE: MessageType = types::WELCOME;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2 + 8 + 4 + 2 + 1 + ROUTE_TICKET_BYTES + 1;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            proto_minor: r.read_u16()?,
            features: r.read_u64()?,
            tick: r.read_u32()?,
            down_bps_div16: r.read_u16()?,
            up_hz: r.read_u8()?,
            route_ticket: r.read_array()?,
            profile: match r.read_u8()? {
                0 => Profile::Release,
                1 => Profile::Dev,
                _ => {
                    return Err(DecodeError::InvalidValue {
                        what: "Welcome.profile",
                    });
                }
            },
        })
    }
}

/// `RouteTicket{ticket}` (S→C after each promotion, §D2.5 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTicketMsg {
    /// The sealed route ticket.
    pub ticket: [u8; ROUTE_TICKET_BYTES],
}

impl Encode for RouteTicketMsg {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_raw(&self.ticket)
    }
}

impl Versioned for RouteTicketMsg {
    const TYPE: MessageType = types::ROUTE_TICKET;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = ROUTE_TICKET_BYTES;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            ticket: r.read_array()?,
        })
    }
}

/// `Drain{retry_after}` (S→C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drain {
    /// Seconds before the client should reconnect through `auth`.
    pub retry_after_secs: u16,
}

impl Encode for Drain {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u16(self.retry_after_secs)
    }
}

impl Versioned for Drain {
    const TYPE: MessageType = types::DRAIN;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 2;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            retry_after_secs: r.read_u16()?,
        })
    }
}

/// Kick reasons [INVENTED codes].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KickReason {
    /// Kicked by the owner or an operator.
    Kicked = 0,
    /// Client build below the floor (`DENIED{update_required}`, §D8).
    UpdateRequired = 1,
    /// Inbound caps exceeded for 10 s (§5.11).
    CapExceeded = 2,
    /// Protocol violation.
    ProtocolViolation = 3,
    /// Quarantined after an attributed fault (contracts §5.14 Q2).
    Quarantined = 4,
    /// Session bound elsewhere (T12) or refused.
    SessionRefused = 5,
    /// Server shutting down.
    Shutdown = 6,
}

impl KickReason {
    fn from_u8(v: u8) -> Result<Self, DecodeError> {
        Ok(match v {
            0 => KickReason::Kicked,
            1 => KickReason::UpdateRequired,
            2 => KickReason::CapExceeded,
            3 => KickReason::ProtocolViolation,
            4 => KickReason::Quarantined,
            5 => KickReason::SessionRefused,
            6 => KickReason::Shutdown,
            _ => {
                return Err(DecodeError::InvalidValue {
                    what: "Kick.reason",
                });
            }
        })
    }
}

/// `Kick{reason}` (S→C), with an optional operator message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kick {
    /// Reason code.
    pub reason: KickReason,
    /// Human-readable text (owner-supplied; clients render it as plain text).
    pub message: BoundedString<256>,
}

impl Encode for Kick {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_u8(self.reason as u8)?;
        self.message.encode(w)
    }
}

impl Versioned for Kick {
    const TYPE: MessageType = types::KICK;
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 1 + 2 + 256;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            reason: KickReason::from_u8(r.read_u8()?)?,
            message: BoundedString::decode(r)?,
        })
    }
}

// Spawn/Despawn/OwnershipGrant/Revoke/Correction live in `crate::replctl`; TODO(M2): Teleport, and the CLAIMS
// messages under CLAIMS_RANGE (ADR-0003 §D8).
// TODO(M3): RelaySet{relays, epoch} for attack-time relay replacement (contracts §5.7 T6, ADR-0002 §D2.4).

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn hello_round_trip() {
        let h = Hello {
            proto_minor: 0,
            features: 3,
            build: 1200,
            adapter_id: BoundedString::try_from("mock").unwrap(),
            adapter_version: 1,
            schema_hash: [7; 32],
        };
        let bytes = seal_envelope(&h).unwrap();
        let env = open_envelope(&bytes).unwrap();
        assert_eq!(env.ty, types::HELLO);
        assert_eq!(decode_message::<Hello>(&env).unwrap(), h);
        assert!(decode_message::<Welcome>(&env).is_err());
    }

    #[test]
    fn version_window_b1() {
        let d = Drain {
            retry_after_secs: 5,
        };
        let mut bytes = seal_envelope(&d).unwrap();
        bytes[2] = 0; // N-1 accepted
        assert!(decode_message::<Drain>(&open_envelope(&bytes).unwrap()).is_ok());
        bytes[2] = 2; // N+1 refused
        assert!(decode_message::<Drain>(&open_envelope(&bytes).unwrap()).is_err());
    }

    #[test]
    fn welcome_and_kick_round_trip() {
        let w = Welcome {
            proto_minor: 0,
            features: 0,
            tick: 99,
            down_bps_div16: 2048,
            up_hz: 20,
            route_ticket: [5; 74],
            profile: Profile::Dev,
        };
        let env_bytes = seal_envelope(&w).unwrap();
        assert_eq!(
            decode_message::<Welcome>(&open_envelope(&env_bytes).unwrap()).unwrap(),
            w
        );
        assert_eq!(w.ticket(), Some(&[5; 74]));
        let no_ticket = Welcome {
            route_ticket: [0; 74],
            ..w.clone()
        };
        assert_eq!(no_ticket.ticket(), None);
        let k = Kick {
            reason: KickReason::CapExceeded,
            message: BoundedString::try_from("slow down").unwrap(),
        };
        let b = seal_envelope(&k).unwrap();
        assert_eq!(
            decode_message::<Kick>(&open_envelope(&b).unwrap()).unwrap(),
            k
        );
    }

    proptest! {
        #[test]
        fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(env) = open_envelope(&data) {
                let _ = decode_message::<Hello>(&env);
                let _ = decode_message::<Welcome>(&env);
                let _ = decode_message::<Kick>(&env);
                let _ = decode_message::<Drain>(&env);
                let _ = decode_message::<RouteTicketMsg>(&env);
            }
        }
    }
}
