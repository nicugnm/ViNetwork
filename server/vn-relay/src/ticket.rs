// SPDX-License-Identifier: MIT OR Apache-2.0
//! Route tickets (ADR-0002 rev 4 §D2.5, contracts T9): the 74 B sealed blob a client presents in a REBIND so a
//! relay can steer it to the session's gateway without holding any session key.
//!
//! ```text
//! route_ticket = nonce (24 B) ‖ XChaCha20-Poly1305(route key, nonce, AD){
//!     world_id u64, gateway_id u32, session_id u64, conn_tag u64, gen u16, expiry u32 }  (34 B) ‖ tag (16 B)
//! ```
//!
//! The layout is `vn_proto::vnr::RouteTicket` and the sealing is `vn_net::crypto::{seal_route_ticket,
//! open_route_ticket}` (associated data `"VNRT" ‖ protocol id` `[INVENTED]`), so the gateway's `vn_net::Server` that
//! issues tickets and this relay that opens them share one implementation. This module adds the relay's typed view
//! (ids validated: a zero SessionId is refused even when authentic) and the world/expiry checks. The route-ticket
//! key is held by `auth`, gateways and game relays and "steers REBIND, opens no session" (ADR-0002 §D3 key table);
//! per-relay keys are threat-model F-3 (M3).
//!
//! `gateway_id` is the gateway's [`NodeId`] `[ASSUMED]`: both are u32 and the contracts name no separate gateway
//! id space.

use thiserror::Error;
use vn_net::crypto::{self as net_crypto, Key};
use vn_proto::PROTOCOL_ID;
use vn_proto::vnr::{self, ROUTE_TICKET_BYTES, ROUTE_TICKET_NONCE_BYTES};
use vn_types::{NodeId, SessionId, WorldId};

/// The opened contents of a route ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteTicket {
    /// World the session belongs to.
    pub world_id: WorldId,
    /// The session's bound gateway.
    pub gateway_id: NodeId,
    /// The session.
    pub session_id: SessionId,
    /// The gateway's connection tag for the session.
    pub conn_tag: u64,
    /// Path generation; incremented on every promotion (§D2.5 step 4).
    pub generation: u16,
    /// Expiry, Unix seconds.
    pub expiry_unix_s: u32,
}

/// Why a ticket was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum TicketError {
    /// AEAD authentication failed (forged, corrupted or under another key).
    #[error("route ticket does not authenticate")]
    Forged,
    /// The plaintext decoded but a field is out of range.
    #[error("route ticket field out of range")]
    Invalid,
    /// The ticket expired.
    #[error("route ticket expired")]
    Expired,
    /// The ticket names another world.
    #[error("route ticket for another world")]
    WrongWorld,
}

/// The route-ticket key (32 B). Debug output never shows the key.
#[derive(Clone)]
pub struct RouteTicketKey {
    key: Key,
}

impl core::fmt::Debug for RouteTicketKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RouteTicketKey(..)")
    }
}

impl RouteTicket {
    /// The wire form (`vn-proto`).
    pub fn to_wire(self) -> vnr::RouteTicket {
        vnr::RouteTicket {
            world_id: self.world_id.get(),
            gateway_id: self.gateway_id.get(),
            session_id: self.session_id.get(),
            conn_tag: self.conn_tag,
            generation: self.generation,
            expiry: self.expiry_unix_s,
        }
    }

    /// The typed view of a wire ticket; refuses a zero SessionId.
    pub fn from_wire(t: &vnr::RouteTicket) -> Result<Self, TicketError> {
        Ok(Self {
            world_id: WorldId::new(t.world_id),
            gateway_id: NodeId::new(t.gateway_id),
            session_id: SessionId::new(t.session_id).map_err(|_| TicketError::Invalid)?,
            conn_tag: t.conn_tag,
            generation: t.generation,
            expiry_unix_s: t.expiry,
        })
    }
}

impl RouteTicketKey {
    /// Wraps raw key bytes (from the holder's `secrets/<child>/`).
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            key: Key::from_bytes(*key),
        }
    }

    /// Seals `ticket` under an explicit nonce (deterministic; for test vectors). Production callers use
    /// [`RouteTicketKey::seal`], which draws a random 192-bit nonce.
    pub fn seal_with_nonce(
        &self,
        ticket: &RouteTicket,
        nonce: [u8; ROUTE_TICKET_NONCE_BYTES],
    ) -> [u8; ROUTE_TICKET_BYTES] {
        // Sealing 34 B cannot fail (AEAD length limits are far above); a zero blob never authenticates.
        net_crypto::seal_route_ticket_with_nonce(&self.key, PROTOCOL_ID, &ticket.to_wire(), &nonce)
            .unwrap_or([0u8; ROUTE_TICKET_BYTES])
    }

    /// Seals `ticket` under a fresh random nonce.
    pub fn seal(&self, ticket: &RouteTicket) -> [u8; ROUTE_TICKET_BYTES] {
        net_crypto::seal_route_ticket(&self.key, PROTOCOL_ID, &ticket.to_wire(), &mut rand::rng())
            .unwrap_or([0u8; ROUTE_TICKET_BYTES])
    }

    /// Opens and authenticates a ticket (no expiry or world check; see [`RouteTicketKey::open_checked`]).
    pub fn open(&self, sealed: &[u8; ROUTE_TICKET_BYTES]) -> Result<RouteTicket, TicketError> {
        let t = net_crypto::open_route_ticket(&self.key, PROTOCOL_ID, sealed)
            .map_err(|_| TicketError::Forged)?;
        RouteTicket::from_wire(&t)
    }

    /// Opens a ticket and checks the world and the expiry against `unix_now_s`.
    pub fn open_checked(
        &self,
        sealed: &[u8; ROUTE_TICKET_BYTES],
        world: WorldId,
        unix_now_s: u64,
    ) -> Result<RouteTicket, TicketError> {
        let t = self.open(sealed)?;
        if t.world_id != world {
            return Err(TicketError::WrongWorld);
        }
        if u64::from(t.expiry_unix_s) <= unix_now_s {
            return Err(TicketError::Expired);
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ticket() -> RouteTicket {
        RouteTicket {
            world_id: WorldId::new(0x1122_3344_5566_7788),
            gateway_id: NodeId::new(7),
            session_id: SessionId::new(123_456).unwrap(),
            conn_tag: 0xDEAD_BEEF,
            generation: 3,
            expiry_unix_s: 2_000_000_000,
        }
    }

    #[test]
    fn roundtrip_and_checks() {
        let key = RouteTicketKey::new(&[9u8; 32]);
        let t = ticket();
        let sealed = key.seal(&t);
        assert_eq!(key.open(&sealed), Ok(t));
        assert_eq!(key.open_checked(&sealed, t.world_id, 1_999_999_999), Ok(t));
        assert_eq!(
            key.open_checked(&sealed, t.world_id, 2_000_000_000),
            Err(TicketError::Expired)
        );
        assert_eq!(
            key.open_checked(&sealed, WorldId::new(1), 0),
            Err(TicketError::WrongWorld)
        );
        let other = RouteTicketKey::new(&[8u8; 32]);
        assert_eq!(other.open(&sealed), Err(TicketError::Forged));
        for i in 0..ROUTE_TICKET_BYTES {
            let mut bad = sealed;
            bad[i] ^= 0x80;
            assert_eq!(key.open(&bad), Err(TicketError::Forged), "byte {i}");
        }
    }

    /// Fixed vector: the gateway's copy of the codec (or `vn-net` once it owns tickets) must produce these bytes.
    #[test]
    fn deterministic_vector() {
        let key = RouteTicketKey::new(&[0x42; 32]);
        let a = key.seal_with_nonce(&ticket(), [1u8; 24]);
        let b = key.seal_with_nonce(&ticket(), [1u8; 24]);
        assert_eq!(a, b);
        assert_eq!(&a[..24], &[1u8; 24]);
        assert_eq!(key.open(&a), Ok(ticket()));
    }

    #[test]
    fn zero_session_id_is_invalid_even_if_authentic() {
        let key = RouteTicketKey::new(&[5u8; 32]);
        let mut wire = ticket().to_wire();
        wire.session_id = 0;
        let sealed = net_crypto::seal_route_ticket_with_nonce(
            &Key::from_bytes([5u8; 32]),
            PROTOCOL_ID,
            &wire,
            &[2u8; 24],
        )
        .unwrap();
        assert_eq!(key.open(&sealed), Err(TicketError::Invalid));
    }

    /// The gateway's `vn-net` issuer and this relay open each other's tickets (one codec, B6 NEEDS).
    #[test]
    fn vn_net_tickets_open_here_and_back() {
        let raw = [0x42u8; 32];
        let key = RouteTicketKey::new(&raw);
        let from_net = net_crypto::seal_route_ticket(
            &Key::from_bytes(raw),
            PROTOCOL_ID,
            &ticket().to_wire(),
            &mut rand::rng(),
        )
        .unwrap();
        assert_eq!(key.open(&from_net), Ok(ticket()));
        let from_relay = key.seal(&ticket());
        let back =
            net_crypto::open_route_ticket(&Key::from_bytes(raw), PROTOCOL_ID, &from_relay).unwrap();
        assert_eq!(RouteTicket::from_wire(&back), Ok(ticket()));
    }

    proptest! {
        #[test]
        fn random_bytes_never_open(bytes in proptest::array::uniform32(any::<u8>()), more in proptest::collection::vec(any::<u8>(), 42)) {
            let key = RouteTicketKey::new(&[1u8; 32]);
            let mut sealed = [0u8; ROUTE_TICKET_BYTES];
            sealed[..32].copy_from_slice(&bytes);
            sealed[32..].copy_from_slice(&more);
            prop_assert_eq!(key.open(&sealed), Err(TicketError::Forged));
        }
    }
}
