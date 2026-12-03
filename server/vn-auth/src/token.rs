// SPDX-License-Identifier: MIT OR Apache-2.0
//! The connect-token issuer (contracts rev 3 §5.7 T1, T3, T4, T7, T8; ADR-0002 §D3 "Token").
//!
//! - `auth` alone issues connect tokens (T1). Client id = SessionId; expiry 30 s; timeout 10 s; addresses = the
//!   account's relay subset (T6) — never gateways.
//! - User data carries `world_id, session_id, proto_minor, group` and **nothing else**: no privileges, entitlement
//!   or account ids (T4). The layout is fixed ([`TokenUserData`]), so no caller can smuggle other bytes into it.
//! - Sealing uses the current connect-token key of a [`KeyRing`]; gateways open with the accept set (T3).
//!
//! The protocol id ([`vn_proto::PROTOCOL_ID`], ADR-0002 §D8), the user-data layout ([`vn_proto::netcode::VnUserData`],
//! magic `VNU1`) and the sealing ([`crate::netcode`], on `vn-net`'s AEAD) are the transport's own, so every token
//! this issuer seals opens at the gateway's `vn_net::Server` (wave-1 hand-off: the old `"VINETWK1"` id never did).

use std::net::SocketAddr;
use std::time::Duration;

use vn_proto::netcode::VnUserData;
use vn_types::{SessionId, UnixMillis, WorldId};
use zeroize::Zeroizing;

use crate::keys::{
    ConnectToken as ConnectTokenPurpose, KeyGeneration, KeyRing, RngError, RotationEvent,
    RotationPolicy, os_random,
};
use crate::netcode::{
    self, CONNECT_TOKEN_BYTES, ConnectToken, KEY_BYTES, MAC_BYTES, NONCE_BYTES,
    PrivateConnectToken, TokenError, USER_DATA_BYTES,
};

/// ViNetwork's netcode protocol id: `vn_proto::PROTOCOL_ID` (`0x564E4554_0001_0000`, "VNET" major 1, ADR-0002 §D8).
pub const VN_PROTOCOL_ID: u64 = vn_proto::PROTOCOL_ID;
/// Token lifetime (ADR-0002 §D3: expiry 30 s).
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(30);
/// netcode timeout (ADR-0002 §D3: timeout 10 s).
pub const TOKEN_TIMEOUT_SECONDS: u32 = 10;
/// Token addresses (T6: the top three of the account's relay pool).
pub const MAX_TOKEN_ADDRESSES: usize = 3;
/// User-data magic (`vn_proto::netcode::VN_USER_DATA_MAGIC`).
pub const USER_DATA_MAGIC: [u8; 4] = vn_proto::netcode::VN_USER_DATA_MAGIC;

/// Fixed user-data layout (T4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenUserData {
    /// The world (checked by the gateway against its own).
    pub world: WorldId,
    /// The session (also the netcode client id).
    pub session: SessionId,
    /// Negotiated protocol minor (ADR-0002 §D8).
    pub proto_minor: u16,
    /// Gateway group the token is valid for (T3: keys per gateway group).
    pub group: u32,
}

impl From<VnUserData> for TokenUserData {
    fn from(u: VnUserData) -> Self {
        Self {
            world: u.world_id,
            session: u.session_id,
            proto_minor: u.proto_minor,
            group: u.group,
        }
    }
}

impl From<TokenUserData> for VnUserData {
    fn from(u: TokenUserData) -> Self {
        Self {
            world_id: u.world,
            session_id: u.session,
            proto_minor: u.proto_minor,
            group: u.group,
        }
    }
}

impl TokenUserData {
    /// Encodes to the 256-byte netcode user data (`vn_proto::netcode::VnUserData`'s layout).
    pub fn encode(&self) -> [u8; USER_DATA_BYTES] {
        VnUserData::from(*self).encode()
    }

    /// Decodes; refuses a wrong magic, an invalid SessionId or non-zero padding.
    pub fn decode(bytes: &[u8; USER_DATA_BYTES]) -> Result<Self, TokenError> {
        VnUserData::decode(bytes)
            .map(Self::from)
            .map_err(|e| match e {
                vn_proto::ProtoError::Invalid("user data magic") => TokenError::Version,
                _ => TokenError::Length,
            })
    }
}

/// Issuer configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenIssuerConfig {
    /// netcode protocol id.
    pub protocol_id: u64,
    /// Token lifetime (30 s).
    pub lifetime: Duration,
    /// netcode timeout seconds (10); must be > 0 (negative values disable timeouts in netcode: never issued).
    pub timeout_seconds: u32,
    /// Gateway group this issuer's key ring serves.
    pub group: u32,
    /// Key rotation policy (T3).
    pub rotation: RotationPolicy,
}

impl Default for TokenIssuerConfig {
    fn default() -> Self {
        Self {
            protocol_id: VN_PROTOCOL_ID,
            lifetime: TOKEN_LIFETIME,
            timeout_seconds: TOKEN_TIMEOUT_SECONDS,
            group: 0,
            rotation: RotationPolicy::CONNECT_TOKEN,
        }
    }
}

/// What to put in a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRequest {
    /// Session (client id).
    pub session: SessionId,
    /// Public addresses the client dials (relay listener slots, T6): 1..=3.
    pub public_addresses: Vec<SocketAddr>,
    /// Addresses as the gateway sees them (netcode "internal" addresses); same length as `public_addresses`.
    pub internal_addresses: Vec<SocketAddr>,
    /// Negotiated protocol minor.
    pub proto_minor: u16,
}

/// An issued token.
pub struct IssuedToken {
    /// The 2048-byte public connect token for the client.
    pub bytes: Zeroizing<[u8; CONNECT_TOKEN_BYTES]>,
    /// Session.
    pub session: SessionId,
    /// Expiry (UTC, whole seconds as in the token).
    pub expires: UnixMillis,
    /// The private part's tag: what `SessionBind{token_hmac}` must present (T4, ADR-0002 §D3).
    pub mac: [u8; MAC_BYTES],
    /// The sealing key's generation (logs only; netcode carries no key id).
    pub key_generation: KeyGeneration,
}

impl core::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("session", &self.session)
            .field("expires", &self.expires)
            .field("key_generation", &self.key_generation)
            .finish_non_exhaustive()
    }
}

/// An opened token (gateway-side reference result).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedToken {
    /// The private part.
    pub private: PrivateConnectToken,
    /// Its decoded user data.
    pub user: TokenUserData,
    /// Generation of the key that opened it.
    pub key_generation: KeyGeneration,
}

/// Issuance failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IssueError {
    /// Token encoding failed.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// RNG failure.
    #[error(transparent)]
    Rng(#[from] RngError),
    /// Bad request (address counts).
    #[error("invalid token request: {0}")]
    Request(&'static str),
    /// Invalid configuration.
    #[error("invalid issuer configuration: {0}")]
    Config(&'static str),
}

/// The connect-token issuer of one gateway group.
#[derive(Debug)]
pub struct ConnectTokenIssuer {
    world: WorldId,
    config: TokenIssuerConfig,
    keys: KeyRing<ConnectTokenPurpose>,
}

fn unix_secs(t: UnixMillis) -> u64 {
    t.get() / 1000
}

impl ConnectTokenIssuer {
    /// A new issuer with a fresh key ring (token keys are generated per boot, §5.7).
    pub fn new(
        world: WorldId,
        config: TokenIssuerConfig,
        now: UnixMillis,
    ) -> Result<Self, IssueError> {
        Self::check(&config)?;
        Ok(Self {
            world,
            config,
            keys: KeyRing::new(config.rotation, now)?,
        })
    }

    /// An issuer whose current key is `key`, a key kept for this world boot (an `auth` restart must keep sealing
    /// with the key its running gateways accept; §5.7 still gives every boot a fresh key).
    pub fn with_key(
        world: WorldId,
        config: TokenIssuerConfig,
        key: &[u8; crate::keys::KEY_BYTES],
        now: UnixMillis,
    ) -> Result<Self, IssueError> {
        Self::check(&config)?;
        Ok(Self {
            world,
            config,
            keys: KeyRing::with_current(
                config.rotation,
                crate::keys::Key::from_bytes(*key, KeyGeneration(1)),
                now,
            ),
        })
    }

    /// An issuer whose key ring is `state` (an `auth` restart within one world boot, W6code-7/9: the ring continues
    /// with every key the gateways hold and its rotation schedule).
    pub fn with_ring_state(
        world: WorldId,
        config: TokenIssuerConfig,
        state: &crate::keys::RingState,
    ) -> Result<Self, IssueError> {
        Self::check(&config)?;
        Ok(Self {
            world,
            config,
            keys: KeyRing::from_state(config.rotation, state),
        })
    }

    fn check(config: &TokenIssuerConfig) -> Result<(), IssueError> {
        if config.timeout_seconds == 0 || i32::try_from(config.timeout_seconds).is_err() {
            return Err(IssueError::Config(
                "timeout_seconds must be in 1..=i32::MAX",
            ));
        }
        if config.lifetime < Duration::from_secs(1) {
            return Err(IssueError::Config("lifetime must be ≥1 s"));
        }
        if config.rotation.overlap < config.lifetime {
            return Err(IssueError::Config(
                "rotation overlap must cover the token lifetime",
            ));
        }
        Ok(())
    }

    /// The key ring (export the accept set to the gateway group after every rotation event).
    pub fn keys(&self) -> &KeyRing<ConnectTokenPurpose> {
        &self.keys
    }

    /// Advances key rotation.
    pub fn rotate_if_due(&mut self, now: UnixMillis) -> Result<Vec<RotationEvent>, IssueError> {
        Ok(self.keys.rotate_if_due(now)?)
    }

    /// Emergency rotation: every outstanding token becomes void.
    pub fn revoke_all(&mut self, now: UnixMillis) -> Result<KeyGeneration, IssueError> {
        Ok(self.keys.rotate_now_and_revoke(now)?)
    }

    /// Issues a token.
    pub fn issue(&self, req: &TokenRequest, now: UnixMillis) -> Result<IssuedToken, IssueError> {
        if req.public_addresses.is_empty() || req.public_addresses.len() > MAX_TOKEN_ADDRESSES {
            return Err(IssueError::Request("1..=3 addresses (T6)"));
        }
        if req.internal_addresses.len() != req.public_addresses.len() {
            return Err(IssueError::Request(
                "internal and public address counts differ",
            ));
        }
        let mut c2s = Zeroizing::new([0u8; KEY_BYTES]);
        let mut s2c = Zeroizing::new([0u8; KEY_BYTES]);
        let mut nonce = [0u8; NONCE_BYTES];
        os_random(&mut c2s[..])?;
        os_random(&mut s2c[..])?;
        os_random(&mut nonce)?;
        let user = TokenUserData {
            world: self.world,
            session: req.session,
            proto_minor: req.proto_minor,
            group: self.config.group,
        };
        // Validated in `new`: fits in i32.
        let timeout = i32::try_from(self.config.timeout_seconds).unwrap_or(i32::MAX);
        let private = PrivateConnectToken {
            client_id: req.session.get(),
            timeout_seconds: timeout,
            server_addresses: req.internal_addresses.clone(),
            client_to_server_key: *c2s,
            server_to_client_key: *s2c,
            user_data: user.encode(),
        };
        let create = unix_secs(now);
        let expire = create.saturating_add(self.config.lifetime.as_secs());
        let key = self.keys.current();
        let mut sealed = private.write()?;
        netcode::seal_private_token(&mut sealed, key, &nonce, self.config.protocol_id, expire)?;
        let public = ConnectToken {
            protocol_id: self.config.protocol_id,
            create_timestamp: create,
            expire_timestamp: expire,
            nonce,
            private_data: *sealed,
            timeout_seconds: timeout,
            server_addresses: req.public_addresses.clone(),
            client_to_server_key: *c2s,
            server_to_client_key: *s2c,
        };
        let mac = public.private_mac();
        Ok(IssuedToken {
            bytes: public.write()?,
            session: req.session,
            expires: UnixMillis::new(expire.saturating_mul(1000)),
            mac,
            key_generation: key.generation(),
        })
    }

    /// Gateway-side reference: opens the private part of `token` with the accept set, checks expiry, world and
    /// group. `core/vn-net` implements the same steps on the wire request (crate-level NEEDS).
    pub fn open(&self, token: &[u8], now: UnixMillis) -> Result<OpenedToken, TokenError> {
        let public = ConnectToken::read(token)?;
        if public.protocol_id != self.config.protocol_id {
            return Err(TokenError::Unauthentic);
        }
        if unix_secs(now) >= public.expire_timestamp {
            return Err(TokenError::Expired);
        }
        for key in self.keys.accepting() {
            if let Ok(private) = netcode::open_private_token(
                &public.private_data,
                key,
                &public.nonce,
                public.protocol_id,
                public.expire_timestamp,
            ) {
                let user = TokenUserData::decode(&private.user_data)?;
                if user.world != self.world
                    || user.group != self.config.group
                    || user.session.get() != private.client_id
                {
                    return Err(TokenError::Unauthentic);
                }
                return Ok(OpenedToken {
                    private,
                    user,
                    key_generation: key.generation(),
                });
            }
        }
        Err(TokenError::Unauthentic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Key, RouteTicket};

    const T0: UnixMillis = UnixMillis::new(1_764_400_000_000);

    fn req() -> TokenRequest {
        TokenRequest {
            session: SessionId::new(77).unwrap(),
            public_addresses: vec!["198.51.100.1:40000".parse().unwrap()],
            internal_addresses: vec!["10.0.0.1:40000".parse().unwrap()],
            proto_minor: 1,
        }
    }

    #[test]
    fn user_data_round_trip_and_strictness() {
        let u = TokenUserData {
            world: WorldId::new(9),
            session: SessionId::new(5).unwrap(),
            proto_minor: 2,
            group: 3,
        };
        let enc = u.encode();
        assert_eq!(TokenUserData::decode(&enc), Ok(u));
        let mut bad = enc;
        bad[200] = 1; // T4: nothing beyond the fixed fields
        assert!(TokenUserData::decode(&bad).is_err());
        let mut bad = enc;
        bad[0] = b'X';
        assert!(TokenUserData::decode(&bad).is_err());
        let mut zero_session = enc;
        zero_session[12..20].fill(0);
        assert!(TokenUserData::decode(&zero_session).is_err());
    }

    #[test]
    fn seal_open_expiry() {
        let iss =
            ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), T0).unwrap();
        let t = iss.issue(&req(), T0).unwrap();
        assert_eq!(t.expires, UnixMillis::new(T0.get() + 30_000));
        let opened = iss.open(&t.bytes[..], T0).unwrap();
        assert_eq!(opened.private.client_id, 77);
        assert_eq!(opened.private.timeout_seconds, 10);
        assert_eq!(opened.private.server_addresses, req().internal_addresses);
        assert_eq!(opened.user.session, SessionId::new(77).unwrap());
        let public = ConnectToken::read(&t.bytes[..]).unwrap();
        assert_eq!(
            public.server_addresses,
            req().public_addresses,
            "tokens list relays (T6)"
        );
        assert_eq!(public.private_mac(), t.mac);
        assert_eq!(
            public.client_to_server_key,
            opened.private.client_to_server_key
        );
        // Expired at 30 s.
        assert_eq!(
            iss.open(&t.bytes[..], UnixMillis::new(T0.get() + 30_000)),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn tamper_is_detected() {
        let iss =
            ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), T0).unwrap();
        let t = iss.issue(&req(), T0).unwrap();
        // Flip one byte in the sealed private part, the nonce and the authenticated expiry.
        for i in [
            13 + 8 + 8 + 8 + 3,
            13 + 8 + 8 + 8 + 24 + 100,
            13 + 8 + 8 + 1,
        ] {
            let mut b = *t.bytes;
            b[i] ^= 0x40;
            assert!(iss.open(&b[..], T0).is_err(), "byte {i}");
        }
    }

    #[test]
    fn other_world_group_or_issuer_refused() {
        let a = ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), T0).unwrap();
        let b = ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), T0).unwrap();
        let t = a.issue(&req(), T0).unwrap();
        assert_eq!(
            b.open(&t.bytes[..], T0),
            Err(TokenError::Unauthentic),
            "independent per-boot keys"
        );
        // Key separation: the same bytes sealed under a route-ticket key never open as a token.
        let route = Key::<RouteTicket>::generate(KeyGeneration(1)).unwrap();
        let mut buf = req_private();
        netcode::seal_raw(&mut buf, route.expose(), &[0; 24], VN_PROTOCOL_ID, 10).unwrap();
        for k in a.keys().accepting() {
            assert!(netcode::open_private_token(&buf, k, &[0; 24], VN_PROTOCOL_ID, 10).is_err());
        }
    }

    fn req_private() -> Zeroizing<[u8; 1024]> {
        PrivateConnectToken {
            client_id: 77,
            timeout_seconds: 10,
            server_addresses: vec!["10.0.0.1:1".parse().unwrap()],
            client_to_server_key: [1; 32],
            server_to_client_key: [2; 32],
            user_data: [0; 256],
        }
        .write()
        .unwrap()
    }

    #[test]
    fn rotation_keeps_outstanding_tokens_valid_then_destroys() {
        let cfg = TokenIssuerConfig {
            rotation: RotationPolicy {
                period: Duration::from_secs(100),
                lead: Duration::from_secs(10),
                overlap: Duration::from_secs(40),
            },
            ..TokenIssuerConfig::default()
        };
        let mut iss = ConnectTokenIssuer::new(WorldId::new(1), cfg, T0).unwrap();
        let t_before = UnixMillis::new(T0.get() + 95_000);
        iss.rotate_if_due(t_before).unwrap(); // prepared
        let old = iss.issue(&req(), t_before).unwrap();
        let t_rot = UnixMillis::new(T0.get() + 100_000);
        iss.rotate_if_due(t_rot).unwrap(); // activated
        let new = iss.issue(&req(), t_rot).unwrap();
        assert_ne!(old.key_generation, new.key_generation);
        assert!(iss.open(&old.bytes[..], t_rot).is_ok(), "overlap");
        assert!(iss.open(&new.bytes[..], t_rot).is_ok());
        iss.rotate_if_due(UnixMillis::new(T0.get() + 140_000))
            .unwrap(); // destroyed
        assert_eq!(iss.keys().accepting().count(), 1);
        // Emergency rotation voids everything outstanding.
        let t_now = UnixMillis::new(T0.get() + 141_000);
        let fresh = iss.issue(&req(), t_now).unwrap();
        iss.revoke_all(t_now).unwrap();
        assert_eq!(
            iss.open(&fresh.bytes[..], t_now),
            Err(TokenError::Unauthentic)
        );
    }

    #[test]
    fn request_and_config_validation() {
        assert!(
            ConnectTokenIssuer::new(
                WorldId::new(1),
                TokenIssuerConfig {
                    timeout_seconds: 0,
                    ..TokenIssuerConfig::default()
                },
                T0
            )
            .is_err()
        );
        let iss =
            ConnectTokenIssuer::new(WorldId::new(1), TokenIssuerConfig::default(), T0).unwrap();
        let mut r = req();
        r.public_addresses = vec!["1.1.1.1:1".parse().unwrap(); 4];
        r.internal_addresses = r.public_addresses.clone();
        assert!(matches!(iss.issue(&r, T0), Err(IssueError::Request(_))));
        let mut r = req();
        r.internal_addresses.clear();
        assert!(matches!(iss.issue(&r, T0), Err(IssueError::Request(_))));
    }
}
