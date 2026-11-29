// SPDX-License-Identifier: MIT OR Apache-2.0
//! Route tickets (ADR-0002 rev 4 §D2.5, contracts T9): the 74 B sealed blob a client presents in a REBIND so a
//! relay can steer it to the session's gateway without holding any session key.
//!
//! ```text
//! route_ticket = nonce (24 B) ‖ XChaCha20-Poly1305(route key, nonce, AD){
//!     world_id u64, gateway_id u32, session_id u64, conn_tag u64, gen u16, expiry u32 }  (34 B) ‖ tag (16 B)
//! ```
//!
//! Little-endian fields (ADR-0002 §D5). The associated data is `"VNRT" ‖ protocol id` `[INVENTED]` (binds the
//! ticket to the protocol major; `spec/net.md` will carry the vectors). The route-ticket key is held by `auth`,
//! gateways and game relays and "steers REBIND, opens no session" (ADR-0002 §D3 key table); per-relay keys are
//! threat-model F-3 (M3).
//!
//! `gateway_id` is the gateway's [`NodeId`] `[ASSUMED]`: both are u32 and the contracts name no separate gateway
//! id space.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use rand::Rng;
use thiserror::Error;
use vn_types::{NodeId, SessionId, WorldId};

use crate::classify::{PROTOCOL_ID, ROUTE_TICKET_LEN};

const NONCE_LEN: usize = 24;
const PLAIN_LEN: usize = 34;
const TAG_LEN: usize = 16;
const _: () = assert!(NONCE_LEN + PLAIN_LEN + TAG_LEN == ROUTE_TICKET_LEN);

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
    cipher: XChaCha20Poly1305,
}

impl core::fmt::Debug for RouteTicketKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RouteTicketKey(..)")
    }
}

fn associated_data() -> [u8; 12] {
    let mut ad = [0u8; 12];
    let (tag, proto) = ad.split_at_mut(4);
    tag.copy_from_slice(b"VNRT");
    proto.copy_from_slice(&PROTOCOL_ID.to_le_bytes());
    ad
}

impl RouteTicket {
    fn to_plain(self) -> [u8; PLAIN_LEN] {
        let mut p = [0u8; PLAIN_LEN];
        let parts: [&[u8]; 6] = [
            &self.world_id.get().to_le_bytes(),
            &self.gateway_id.get().to_le_bytes(),
            &self.session_id.get().to_le_bytes(),
            &self.conn_tag.to_le_bytes(),
            &self.generation.to_le_bytes(),
            &self.expiry_unix_s.to_le_bytes(),
        ];
        let mut off = 0usize;
        for part in parts {
            let end = off.saturating_add(part.len());
            if let Some(dst) = p.get_mut(off..end) {
                dst.copy_from_slice(part);
            }
            off = end;
        }
        p
    }

    fn from_plain(p: &[u8; PLAIN_LEN]) -> Result<Self, TicketError> {
        let mut r = vn_types::Reader::new(p);
        let mut field = || -> Result<RouteTicket, vn_types::DecodeError> {
            Ok(RouteTicket {
                world_id: WorldId::new(r.read_u64()?),
                gateway_id: NodeId::new(r.read_u32()?),
                session_id: SessionId::new(r.read_u64()?)?,
                conn_tag: r.read_u64()?,
                generation: r.read_u16()?,
                expiry_unix_s: r.read_u32()?,
            })
        };
        field().map_err(|_| TicketError::Invalid)
    }
}

impl RouteTicketKey {
    /// Wraps raw key bytes (from the holder's `secrets/<child>/`).
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(&(*key).into()),
        }
    }

    /// Seals `ticket` under an explicit nonce (deterministic; for test vectors). Production callers use
    /// [`RouteTicketKey::seal`], which draws a random 192-bit nonce.
    pub fn seal_with_nonce(
        &self,
        ticket: &RouteTicket,
        nonce: [u8; NONCE_LEN],
    ) -> [u8; ROUTE_TICKET_LEN] {
        let mut out = [0u8; ROUTE_TICKET_LEN];
        let mut plain = ticket.to_plain();
        let xnonce = XNonce::from(nonce);
        let tag = self.cipher.encrypt_inout_detached(
            &xnonce,
            &associated_data(),
            plain.as_mut_slice().into(),
        );
        let (n, rest) = out.split_at_mut(NONCE_LEN);
        n.copy_from_slice(&nonce);
        let (c, t) = rest.split_at_mut(PLAIN_LEN);
        c.copy_from_slice(&plain);
        match tag {
            Ok(tag) => t.copy_from_slice(tag.as_slice()),
            // Encryption of 34 B cannot fail (length limits are far above); a zero tag never authenticates.
            Err(_) => t.fill(0),
        }
        out
    }

    /// Seals `ticket` under a fresh random nonce.
    pub fn seal(&self, ticket: &RouteTicket) -> [u8; ROUTE_TICKET_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        self.seal_with_nonce(ticket, nonce)
    }

    /// Opens and authenticates a ticket (no expiry or world check; see [`RouteTicketKey::open_checked`]).
    pub fn open(&self, sealed: &[u8; ROUTE_TICKET_LEN]) -> Result<RouteTicket, TicketError> {
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let (cipher, tag) = rest.split_at(PLAIN_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| TicketError::Forged)?;
        let mut plain: [u8; PLAIN_LEN] = cipher.try_into().map_err(|_| TicketError::Forged)?;
        let tag = Tag::try_from(tag).map_err(|_| TicketError::Forged)?;
        self.cipher
            .decrypt_inout_detached(
                &XNonce::from(nonce),
                &associated_data(),
                plain.as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| TicketError::Forged)?;
        RouteTicket::from_plain(&plain)
    }

    /// Opens a ticket and checks the world and the expiry against `unix_now_s`.
    pub fn open_checked(
        &self,
        sealed: &[u8; ROUTE_TICKET_LEN],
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
        for i in 0..ROUTE_TICKET_LEN {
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
        // Build a plaintext with session_id = 0 by hand and seal it.
        let key = RouteTicketKey::new(&[5u8; 32]);
        let mut plain = ticket().to_plain();
        plain[12..20].fill(0);
        let mut buf = plain;
        let nonce = XNonce::from([2u8; 24]);
        let tag = key
            .cipher
            .encrypt_inout_detached(&nonce, &associated_data(), buf.as_mut_slice().into())
            .unwrap();
        let mut sealed = [0u8; ROUTE_TICKET_LEN];
        sealed[..24].copy_from_slice(&[2u8; 24]);
        sealed[24..58].copy_from_slice(&buf);
        sealed[58..].copy_from_slice(tag.as_slice());
        assert_eq!(key.open(&sealed), Err(TicketError::Invalid));
    }

    proptest! {
        #[test]
        fn random_bytes_never_open(bytes in proptest::array::uniform32(any::<u8>()), more in proptest::collection::vec(any::<u8>(), 42)) {
            let key = RouteTicketKey::new(&[1u8; 32]);
            let mut sealed = [0u8; ROUTE_TICKET_LEN];
            sealed[..32].copy_from_slice(&bytes);
            sealed[32..].copy_from_slice(&more);
            prop_assert_eq!(key.open(&sealed), Err(TicketError::Forged));
        }
    }
}
