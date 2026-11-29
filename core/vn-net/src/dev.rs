// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loopback-only connect tokens for development and tests (wave-1 NEEDS of the client core and the bots).
//!
//! In a deployment only `auth` mints connect tokens (contracts §5.7 T1), with `vn_auth::ConnectTokenIssuer`, which
//! seals with the same code ([`crate::crypto::generate_connect_token`], [`vn_proto::netcode::VnUserData`],
//! [`vn_proto::PROTOCOL_ID`]). [`DevTokenMint`] exists so a client, a bot or a test can reach a local gateway without
//! running `auth`: it refuses every address that is not loopback, so a dev key can never admit a remote client.

use std::net::SocketAddr;

use rand::Rng;
use vn_proto::PROTOCOL_ID;
use vn_proto::netcode::{AddressList, CONNECT_TOKEN_BYTES, VnUserData};
use vn_types::{SessionId, WorldId};

use crate::crypto::{ConnectTokenParams, Key, TokenError, generate_connect_token};

/// Why a dev token was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DevTokenError {
    /// A server address is not loopback.
    #[error("dev tokens list loopback addresses only")]
    NotLoopback,
    /// Encoding or sealing failed.
    #[error(transparent)]
    Token(#[from] TokenError),
}

/// Mints connect tokens for loopback servers under a dev connect-token key.
#[derive(Clone)]
pub struct DevTokenMint {
    key: Key,
    world: WorldId,
    /// Gateway group written into the user data.
    pub group: u32,
    /// Protocol minor written into the user data.
    pub proto_minor: u16,
    /// Token lifetime in seconds (30, ADR-0002 §D3).
    pub lifetime_secs: u64,
    /// netcode timeout in seconds (10, ADR-0002 §D3).
    pub timeout_secs: i32,
}

impl core::fmt::Debug for DevTokenMint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevTokenMint")
            .field("world", &self.world)
            .finish_non_exhaustive()
    }
}

impl DevTokenMint {
    /// A mint for `world` sealing under `key` (give the same key to the server's `connect_token_keys`).
    pub fn new(key: Key, world: WorldId) -> Self {
        Self {
            key,
            world,
            group: 0,
            proto_minor: vn_proto::PROTOCOL_MINOR,
            lifetime_secs: 30,
            timeout_secs: 10,
        }
    }

    /// A 2,048-byte connect token for `session` listing `servers` (1..=32 loopback addresses), created at
    /// `unix_now_secs`.
    pub fn mint<R: Rng + ?Sized>(
        &self,
        session: SessionId,
        servers: &[SocketAddr],
        unix_now_secs: u64,
        rng: &mut R,
    ) -> Result<[u8; CONNECT_TOKEN_BYTES], DevTokenError> {
        if servers.iter().any(|a| !a.ip().is_loopback()) {
            return Err(DevTokenError::NotLoopback);
        }
        let user = VnUserData {
            world_id: self.world,
            session_id: session,
            proto_minor: self.proto_minor,
            group: self.group,
        };
        let params = ConnectTokenParams {
            protocol_id: PROTOCOL_ID,
            create_timestamp: unix_now_secs,
            expire_timestamp: unix_now_secs.saturating_add(self.lifetime_secs),
            timeout_seconds: self.timeout_secs,
            client_id: session.get(),
            server_addresses: AddressList::new(servers.to_vec()).map_err(TokenError::from)?,
            user_data: user.encode(),
        };
        let token = generate_connect_token(&self.key, &params, rng)?;
        Ok(token.encode().map_err(TokenError::from)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn loopback_only_and_decodable() {
        let mint = DevTokenMint::new(Key::from_bytes([7; 32]), WorldId::new(5));
        let mut rng = StdRng::seed_from_u64(1);
        let s = SessionId::new(9).unwrap();
        let local: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let bytes = mint.mint(s, &[local], 1_800_000_000, &mut rng).unwrap();
        let token = vn_proto::netcode::ConnectToken::decode(&bytes).unwrap();
        assert_eq!(token.protocol_id, PROTOCOL_ID);
        assert_eq!(token.expire_timestamp, 1_800_000_030);
        assert_eq!(token.server_addresses.as_slice(), &[local]);
        let remote: SocketAddr = "198.51.100.1:40000".parse().unwrap();
        assert_eq!(
            mint.mint(s, &[local, remote], 1_800_000_000, &mut rng),
            Err(DevTokenError::NotLoopback)
        );
        assert!(mint.mint(s, &[], 1_800_000_000, &mut rng).is_err());
    }
}
