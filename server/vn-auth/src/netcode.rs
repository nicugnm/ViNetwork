// SPDX-License-Identifier: MIT OR Apache-2.0
//! netcode 1.03 connect tokens, byte-exact with the reference implementation (ADR-0002 §D1 "netcode 1.03 exactly
//! … `netcode.c` is the byte-exact oracle", F1).
//!
//! Facts `[CONFIRMED](https://github.com/mas-bandwidth/netcode/blob/main/STANDARD.md and netcode.c, fetched
//! 2026-11-29)`:
//! - little-endian everywhere; version info `"NETCODE 1.03\0"` (13 bytes);
//! - private token: `client_id u64 | timeout_seconds u32 | num_server_addresses u32 ∈ [1,32] | addresses |
//!   client_to_server_key 32 | server_to_client_key 32 | user_data 256 | zero pad to 1024`; an address is
//!   `type u8 (1 = IPv4: 4 × u8, 2 = IPv6: 8 × u16) | port u16`;
//! - sealing: libsodium `crypto_aead_xchacha20poly1305_ietf_encrypt` over the first 1008 bytes, tag in the last 16,
//!   associated data `version_info | protocol_id u64 | expire_timestamp u64`, a random 24-byte nonce per token;
//! - public token (2048 bytes): `version_info | protocol_id | create_timestamp | expire_timestamp | nonce 24 |
//!   private 1024 | timeout_seconds u32 | num_server_addresses u32 | addresses | c2s key | s2c key | zero pad`.
//!
//! The known-answer test in `tests/netcode_vector.rs` was produced by compiling the reference `netcode.c` against
//! the system libsodium and calling its own `netcode_write_connect_token_private` and
//! `netcode_encrypt_connect_token_private`.
//!
//! Since wave 2 the byte layouts are `vn-proto`'s ([`vn_proto::netcode`]) and the AEAD is `vn-net`'s
//! ([`vn_net::crypto::seal_x`] / [`vn_net::crypto::open_x`] with [`vn_proto::netcode::private_token_associated_data`]),
//! so the issuer here and the gateway's opener (`vn_net::Server`) share one implementation; this module keeps
//! `auth`'s purpose-typed keys and its `Vec`-based token types on top. Every decoder is total and bounded (I0).

use std::net::SocketAddr;

use vn_proto::ProtoError;
use vn_proto::netcode::{self as wire, AddressList};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{ConnectToken as ConnectTokenPurpose, Key};

/// `"NETCODE 1.03"` with its NUL terminator.
pub const VERSION_INFO: [u8; 13] = vn_proto::NETCODE_VERSION_INFO;
/// Public connect token size.
pub const CONNECT_TOKEN_BYTES: usize = wire::CONNECT_TOKEN_BYTES;
/// Private connect token size (sealed, tag included).
pub const PRIVATE_TOKEN_BYTES: usize = wire::CONNECT_TOKEN_PRIVATE_BYTES;
/// AEAD tag size.
pub const MAC_BYTES: usize = wire::MAC_BYTES;
/// Key size.
pub const KEY_BYTES: usize = wire::KEY_BYTES;
/// User data size.
pub const USER_DATA_BYTES: usize = wire::USER_DATA_BYTES;
/// Connect token nonce size (XChaCha20).
pub const NONCE_BYTES: usize = wire::CONNECT_TOKEN_NONCE_BYTES;
/// Most server addresses per token.
pub const MAX_SERVERS: usize = wire::MAX_SERVER_ADDRESSES;

const SEALED_BODY: usize = wire::CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES;

/// A token could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The address count is outside `[1, 32]`.
    #[error("server address count must be in [1, 32]")]
    AddressCount,
    /// An address type byte is not 1 or 2.
    #[error("unknown address type")]
    AddressType,
    /// The buffer is too short or too long.
    #[error("token length")]
    Length,
    /// The version info does not match.
    #[error("token version info mismatch")]
    Version,
    /// AEAD verification failed (wrong key, wrong associated data or tampering).
    #[error("token does not authenticate")]
    Unauthentic,
    /// The token expired.
    #[error("token expired")]
    Expired,
}

/// The private part of a connect token (decrypted form). Keys are zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateConnectToken {
    /// netcode client id (ViNetwork: the SessionId).
    pub client_id: u64,
    /// Timeout in seconds (negative disables, dev only in netcode; ViNetwork issues 10).
    pub timeout_seconds: i32,
    /// Server addresses as the server sees them (1..=32).
    pub server_addresses: Vec<SocketAddr>,
    /// Root key client → server.
    pub client_to_server_key: [u8; KEY_BYTES],
    /// Root key server → client.
    pub server_to_client_key: [u8; KEY_BYTES],
    /// User data (ViNetwork layout in [`crate::token::TokenUserData`]).
    pub user_data: [u8; USER_DATA_BYTES],
}

impl core::fmt::Debug for PrivateConnectToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateConnectToken")
            .field("client_id", &self.client_id)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("server_addresses", &self.server_addresses)
            .finish_non_exhaustive()
    }
}

impl Drop for PrivateConnectToken {
    fn drop(&mut self) {
        self.client_to_server_key.zeroize();
        self.server_to_client_key.zeroize();
    }
}

fn map_proto(e: ProtoError) -> TokenError {
    match e {
        ProtoError::VersionMismatch => TokenError::Version,
        ProtoError::Invalid("server address count") => TokenError::AddressCount,
        ProtoError::Invalid("server address type") => TokenError::AddressType,
        _ => TokenError::Length,
    }
}

fn addresses(list: &[SocketAddr]) -> Result<AddressList, TokenError> {
    AddressList::new(list.to_vec()).map_err(|_| TokenError::AddressCount)
}

impl PrivateConnectToken {
    fn to_wire(&self) -> Result<wire::PrivateConnectToken, TokenError> {
        Ok(wire::PrivateConnectToken {
            client_id: self.client_id,
            timeout_seconds: self.timeout_seconds,
            server_addresses: addresses(&self.server_addresses)?,
            client_to_server_key: self.client_to_server_key,
            server_to_client_key: self.server_to_client_key,
            user_data: self.user_data,
        })
    }

    fn from_wire(t: &wire::PrivateConnectToken) -> Self {
        Self {
            client_id: t.client_id,
            timeout_seconds: t.timeout_seconds,
            server_addresses: t.server_addresses.as_slice().to_vec(),
            client_to_server_key: t.client_to_server_key,
            server_to_client_key: t.server_to_client_key,
            user_data: t.user_data,
        }
    }

    /// Writes the plaintext layout into a zero-padded 1024-byte buffer (last 16 bytes left zero for the tag).
    pub fn write(&self) -> Result<Zeroizing<[u8; PRIVATE_TOKEN_BYTES]>, TokenError> {
        let w = self.to_wire()?;
        let mut buf = Zeroizing::new(w.encode().map_err(map_proto)?);
        if let Some(tag) = buf.get_mut(SEALED_BODY..) {
            tag.fill(0);
        }
        Ok(buf)
    }

    /// Reads a decrypted private token (the trailing tag bytes are ignored).
    pub fn read(buf: &[u8; PRIVATE_TOKEN_BYTES]) -> Result<Self, TokenError> {
        let body: &[u8; SEALED_BODY] =
            buf.first_chunk::<SEALED_BODY>().ok_or(TokenError::Length)?;
        let t = wire::PrivateConnectToken::decode(body).map_err(map_proto)?;
        Ok(Self::from_wire(&t))
    }
}

/// Seals a private token buffer in place (netcode `netcode_encrypt_connect_token_private`), with a connect-token key.
pub fn seal_private_token(
    buf: &mut [u8; PRIVATE_TOKEN_BYTES],
    key: &Key<ConnectTokenPurpose>,
    nonce: &[u8; NONCE_BYTES],
    protocol_id: u64,
    expire_timestamp: u64,
) -> Result<(), TokenError> {
    seal_raw(buf, key.expose(), nonce, protocol_id, expire_timestamp)
}

pub(crate) fn seal_raw(
    buf: &mut [u8; PRIVATE_TOKEN_BYTES],
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    protocol_id: u64,
    expire_timestamp: u64,
) -> Result<(), TokenError> {
    let ad = wire::private_token_associated_data(protocol_id, expire_timestamp);
    let key = vn_net::crypto::Key::from_bytes(*key);
    let (body, tag_dst) = buf.split_at_mut(SEALED_BODY);
    let tag = vn_net::crypto::seal_x(&key, nonce, &ad, body).map_err(|_| TokenError::Length)?;
    tag_dst.copy_from_slice(&tag);
    Ok(())
}

/// Opens a sealed private token with one key (netcode `netcode_decrypt_connect_token_private` + read).
pub fn open_private_token(
    sealed: &[u8; PRIVATE_TOKEN_BYTES],
    key: &Key<ConnectTokenPurpose>,
    nonce: &[u8; NONCE_BYTES],
    protocol_id: u64,
    expire_timestamp: u64,
) -> Result<PrivateConnectToken, TokenError> {
    open_raw(sealed, key.expose(), nonce, protocol_id, expire_timestamp)
}

pub(crate) fn open_raw(
    sealed: &[u8; PRIVATE_TOKEN_BYTES],
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    protocol_id: u64,
    expire_timestamp: u64,
) -> Result<PrivateConnectToken, TokenError> {
    let key = vn_net::crypto::Key::from_bytes(*key);
    let (opened, _tag) = vn_net::crypto::open_private_token(
        core::slice::from_ref(&key),
        protocol_id,
        expire_timestamp,
        nonce,
        sealed,
    )
    .map_err(|e| match e {
        vn_net::crypto::TokenError::Malformed(p) => map_proto(p),
        _ => TokenError::Unauthentic,
    })?;
    Ok(PrivateConnectToken::from_wire(&opened))
}

/// The public connect token handed to the client.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectToken {
    /// Protocol id.
    pub protocol_id: u64,
    /// Creation (Unix seconds).
    pub create_timestamp: u64,
    /// Expiry (Unix seconds).
    pub expire_timestamp: u64,
    /// The per-token nonce.
    pub nonce: [u8; NONCE_BYTES],
    /// The sealed private part.
    pub private_data: [u8; PRIVATE_TOKEN_BYTES],
    /// Timeout seconds.
    pub timeout_seconds: i32,
    /// Public server addresses (ViNetwork: relay listener slots, T6).
    pub server_addresses: Vec<SocketAddr>,
    /// Root key client → server.
    pub client_to_server_key: [u8; KEY_BYTES],
    /// Root key server → client.
    pub server_to_client_key: [u8; KEY_BYTES],
}

impl core::fmt::Debug for ConnectToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectToken")
            .field("protocol_id", &self.protocol_id)
            .field("expire_timestamp", &self.expire_timestamp)
            .field("server_addresses", &self.server_addresses)
            .finish_non_exhaustive()
    }
}

impl Drop for ConnectToken {
    fn drop(&mut self) {
        self.client_to_server_key.zeroize();
        self.server_to_client_key.zeroize();
    }
}

impl ConnectToken {
    /// Writes the 2048-byte public token (netcode `netcode_write_connect_token`).
    pub fn write(&self) -> Result<Zeroizing<[u8; CONNECT_TOKEN_BYTES]>, TokenError> {
        let t = wire::ConnectToken {
            protocol_id: self.protocol_id,
            create_timestamp: self.create_timestamp,
            expire_timestamp: self.expire_timestamp,
            nonce: self.nonce,
            encrypted_private: self.private_data,
            timeout_seconds: self.timeout_seconds,
            server_addresses: addresses(&self.server_addresses)?,
            client_to_server_key: self.client_to_server_key,
            server_to_client_key: self.server_to_client_key,
        };
        Ok(Zeroizing::new(t.encode().map_err(map_proto)?))
    }

    /// Reads a public token (client side, tests). Exactly 2048 bytes.
    pub fn read(bytes: &[u8]) -> Result<Self, TokenError> {
        let t = wire::ConnectToken::decode(bytes).map_err(map_proto)?;
        Ok(Self {
            protocol_id: t.protocol_id,
            create_timestamp: t.create_timestamp,
            expire_timestamp: t.expire_timestamp,
            nonce: t.nonce,
            private_data: t.encrypted_private,
            timeout_seconds: t.timeout_seconds,
            server_addresses: t.server_addresses.as_slice().to_vec(),
            client_to_server_key: t.client_to_server_key,
            server_to_client_key: t.server_to_client_key,
        })
    }

    /// The private part's tag (netcode's "private connect token hmac": the gateway history key, and what
    /// `SessionBind{token_hmac}` carries, ADR-0002 §D3).
    pub fn private_mac(&self) -> [u8; MAC_BYTES] {
        let mut mac = [0u8; MAC_BYTES];
        if let Some(t) = self.private_data.get(SEALED_BODY..) {
            mac.copy_from_slice(t);
        }
        mac
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyGeneration;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn sample() -> PrivateConnectToken {
        PrivateConnectToken {
            client_id: 0x0011_2233_4455_6677,
            timeout_seconds: 10,
            server_addresses: vec![
                "203.0.113.7:40000".parse().unwrap(),
                "[2001:db8::1:2]:40001".parse().unwrap(),
            ],
            client_to_server_key: core::array::from_fn(|i| i as u8),
            server_to_client_key: core::array::from_fn(|i| 0x80 + i as u8),
            user_data: core::array::from_fn(|i| 255 - i as u8),
        }
    }

    #[test]
    fn seal_open_round_trip() {
        let key = Key::<ConnectTokenPurpose>::generate(KeyGeneration(1)).unwrap();
        let nonce = [9u8; NONCE_BYTES];
        let mut buf = sample().write().unwrap();
        seal_private_token(&mut buf, &key, &nonce, 77, 1000).unwrap();
        let opened = open_private_token(&buf, &key, &nonce, 77, 1000).unwrap();
        assert_eq!(opened, sample());
    }

    #[test]
    fn tamper_wrong_key_and_wrong_ad_fail() {
        let key = Key::<ConnectTokenPurpose>::generate(KeyGeneration(1)).unwrap();
        let other = Key::<ConnectTokenPurpose>::generate(KeyGeneration(2)).unwrap();
        let nonce = [9u8; NONCE_BYTES];
        let mut buf = sample().write().unwrap();
        seal_private_token(&mut buf, &key, &nonce, 77, 1000).unwrap();
        assert_eq!(
            open_private_token(&buf, &other, &nonce, 77, 1000),
            Err(TokenError::Unauthentic)
        );
        // The expiry and protocol id are authenticated (associated data).
        assert_eq!(
            open_private_token(&buf, &key, &nonce, 77, 1001),
            Err(TokenError::Unauthentic)
        );
        assert_eq!(
            open_private_token(&buf, &key, &nonce, 78, 1000),
            Err(TokenError::Unauthentic)
        );
        let mut n2 = nonce;
        n2[0] ^= 1;
        assert_eq!(
            open_private_token(&buf, &key, &n2, 77, 1000),
            Err(TokenError::Unauthentic)
        );
        for i in [0usize, 500, SEALED_BODY, PRIVATE_TOKEN_BYTES - 1] {
            let mut t = *buf;
            t[i] ^= 0x01;
            assert_eq!(
                open_private_token(&t, &key, &nonce, 77, 1000),
                Err(TokenError::Unauthentic),
                "byte {i}"
            );
        }
    }

    #[test]
    fn address_bounds() {
        let mut t = sample();
        t.server_addresses.clear();
        assert_eq!(t.write().map(|_| ()), Err(TokenError::AddressCount));
        t.server_addresses = vec!["[::1]:1".parse().unwrap(); 32];
        assert!(
            t.write().is_ok(),
            "32 IPv6 addresses fit (32 × 19 + 336 ≤ 1008)"
        );
        t.server_addresses.push("127.0.0.1:1".parse().unwrap());
        assert_eq!(t.write().map(|_| ()), Err(TokenError::AddressCount));
    }

    #[test]
    fn public_token_round_trip() {
        let t = ConnectToken {
            protocol_id: 5,
            create_timestamp: 100,
            expire_timestamp: 130,
            nonce: [3; NONCE_BYTES],
            private_data: core::array::from_fn(|i| i as u8),
            timeout_seconds: 10,
            server_addresses: vec!["127.0.0.1:40000".parse().unwrap()],
            client_to_server_key: [1; 32],
            server_to_client_key: [2; 32],
        };
        let bytes = t.write().unwrap();
        assert_eq!(&bytes[..13], b"NETCODE 1.03\0");
        assert_eq!(ConnectToken::read(&bytes[..]).unwrap(), t);
        assert_eq!(
            t.private_mac(),
            core::array::from_fn(|i| (SEALED_BODY + i) as u8)
        );
        let mut bad = *bytes;
        bad[8] = b'2';
        assert_eq!(
            ConnectToken::read(&bad[..]).map(|_| ()),
            Err(TokenError::Version)
        );
        assert_eq!(
            ConnectToken::read(&bytes[..100]).map(|_| ()),
            Err(TokenError::Length)
        );
    }

    proptest! {
        #[test]
        fn prop_private_read_total(bytes in proptest::collection::vec(any::<u8>(), PRIVATE_TOKEN_BYTES)) {
            let arr: [u8; PRIVATE_TOKEN_BYTES] = bytes.try_into().unwrap();
            let _ = PrivateConnectToken::read(&arr);
        }

        #[test]
        fn prop_public_read_total(bytes in proptest::collection::vec(any::<u8>(), 0..2100)) {
            let _ = ConnectToken::read(&bytes);
        }

        #[test]
        fn prop_round_trip(client_id in any::<u64>(), timeout in any::<i32>(),
                           v4 in proptest::collection::vec((any::<u32>(), any::<u16>()), 1..16),
                           ud in proptest::collection::vec(any::<u8>(), USER_DATA_BYTES)) {
            let t = PrivateConnectToken {
                client_id,
                timeout_seconds: timeout,
                server_addresses: v4.iter().map(|&(ip, p)| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), p))).collect(),
                client_to_server_key: [7; 32],
                server_to_client_key: [8; 32],
                user_data: ud.try_into().unwrap(),
            };
            let buf = t.write().unwrap();
            prop_assert_eq!(PrivateConnectToken::read(&buf).unwrap(), t);
        }
    }
}
