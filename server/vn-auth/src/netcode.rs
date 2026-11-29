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
//! The gateway-side opener lives here too ([`open_private_token`]) as the reference for `core/vn-net` (B2 forbids
//! `vn-gateway` depending on this crate; see the crate-level NEEDS). Every decoder is total and bounded (I0).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{ConnectToken as ConnectTokenPurpose, Key};

/// `"NETCODE 1.03"` with its NUL terminator.
pub const VERSION_INFO: [u8; 13] = *b"NETCODE 1.03\0";
/// Public connect token size.
pub const CONNECT_TOKEN_BYTES: usize = 2048;
/// Private connect token size (sealed, tag included).
pub const PRIVATE_TOKEN_BYTES: usize = 1024;
/// AEAD tag size.
pub const MAC_BYTES: usize = 16;
/// Key size.
pub const KEY_BYTES: usize = 32;
/// User data size.
pub const USER_DATA_BYTES: usize = 256;
/// Connect token nonce size (XChaCha20).
pub const NONCE_BYTES: usize = 24;
/// Most server addresses per token.
pub const MAX_SERVERS: usize = 32;

const SEALED_BODY: usize = PRIVATE_TOKEN_BYTES - MAC_BYTES;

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

/// Bounded little-endian writer over a fixed buffer.
struct Cursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn put(&mut self, bytes: &[u8]) -> Result<(), TokenError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(TokenError::Length)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(TokenError::Length)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Bounded little-endian reader.
struct Input<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Input<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], TokenError> {
        let end = self.pos.checked_add(n).ok_or(TokenError::Length)?;
        let s = self.buf.get(self.pos..end).ok_or(TokenError::Length)?;
        self.pos = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], TokenError> {
        let s = self.take(N)?;
        <[u8; N]>::try_from(s).map_err(|_| TokenError::Length)
    }
    fn u8(&mut self) -> Result<u8, TokenError> {
        Ok(u8::from_le_bytes(self.array()?))
    }
    fn u16(&mut self) -> Result<u16, TokenError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, TokenError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, TokenError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

fn write_addresses(c: &mut Cursor<'_>, addrs: &[SocketAddr]) -> Result<(), TokenError> {
    if addrs.is_empty() || addrs.len() > MAX_SERVERS {
        return Err(TokenError::AddressCount);
    }
    let n = u32::try_from(addrs.len()).map_err(|_| TokenError::AddressCount)?;
    c.put(&n.to_le_bytes())?;
    for a in addrs {
        match a {
            SocketAddr::V4(v4) => {
                c.put(&[1])?;
                c.put(&v4.ip().octets())?;
                c.put(&v4.port().to_le_bytes())?;
            }
            SocketAddr::V6(v6) => {
                c.put(&[2])?;
                for seg in v6.ip().segments() {
                    c.put(&seg.to_le_bytes())?;
                }
                c.put(&v6.port().to_le_bytes())?;
            }
        }
    }
    Ok(())
}

fn read_addresses(r: &mut Input<'_>) -> Result<Vec<SocketAddr>, TokenError> {
    let n = r.u32()?;
    let n = usize::try_from(n).map_err(|_| TokenError::AddressCount)?;
    if n == 0 || n > MAX_SERVERS {
        return Err(TokenError::AddressCount);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        match r.u8()? {
            1 => {
                let o: [u8; 4] = r.array()?;
                let port = r.u16()?;
                out.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(o), port)));
            }
            2 => {
                let mut segs = [0u16; 8];
                for s in &mut segs {
                    *s = r.u16()?;
                }
                let port = r.u16()?;
                out.push(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(segs),
                    port,
                    0,
                    0,
                )));
            }
            _ => return Err(TokenError::AddressType),
        }
    }
    Ok(out)
}

impl PrivateConnectToken {
    /// Writes the plaintext layout into a zero-padded 1024-byte buffer (last 16 bytes left zero for the tag).
    pub fn write(&self) -> Result<Zeroizing<[u8; PRIVATE_TOKEN_BYTES]>, TokenError> {
        let mut buf = Zeroizing::new([0u8; PRIVATE_TOKEN_BYTES]);
        {
            let body = buf.get_mut(..SEALED_BODY).ok_or(TokenError::Length)?;
            let mut c = Cursor::new(body);
            c.put(&self.client_id.to_le_bytes())?;
            c.put(&self.timeout_seconds.to_le_bytes())?;
            write_addresses(&mut c, &self.server_addresses)?;
            c.put(&self.client_to_server_key)?;
            c.put(&self.server_to_client_key)?;
            c.put(&self.user_data)?;
        }
        Ok(buf)
    }

    /// Reads a decrypted private token (the trailing tag bytes are ignored).
    pub fn read(buf: &[u8; PRIVATE_TOKEN_BYTES]) -> Result<Self, TokenError> {
        let body = buf.get(..SEALED_BODY).ok_or(TokenError::Length)?;
        let mut r = Input::new(body);
        let client_id = r.u64()?;
        let timeout_seconds = i32::from_le_bytes(r.array()?);
        let server_addresses = read_addresses(&mut r)?;
        let client_to_server_key = r.array()?;
        let server_to_client_key = r.array()?;
        let user_data = r.array()?;
        Ok(Self {
            client_id,
            timeout_seconds,
            server_addresses,
            client_to_server_key,
            server_to_client_key,
            user_data,
        })
    }
}

fn associated_data(protocol_id: u64, expire_timestamp: u64) -> [u8; 29] {
    let mut ad = [0u8; 29];
    let mut c = Cursor::new(&mut ad);
    // 13 + 8 + 8 = 29 bytes exactly; the writes cannot fail.
    let _ = c.put(&VERSION_INFO);
    let _ = c.put(&protocol_id.to_le_bytes());
    let _ = c.put(&expire_timestamp.to_le_bytes());
    ad
}

fn cipher(key: &[u8; KEY_BYTES]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key).into())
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
    let ad = associated_data(protocol_id, expire_timestamp);
    let (body, tag_dst) = buf.split_at_mut(SEALED_BODY);
    let tag = cipher(key)
        .encrypt_inout_detached(&(*nonce).into(), &ad, body.into())
        .map_err(|_| TokenError::Length)?;
    tag_dst.copy_from_slice(tag.as_slice());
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
    let ad = associated_data(protocol_id, expire_timestamp);
    let mut buf = Zeroizing::new(*sealed);
    let (body, tag) = buf.split_at_mut(SEALED_BODY);
    let tag = chacha20poly1305::Tag::try_from(&*tag).map_err(|_| TokenError::Length)?;
    cipher(key)
        .decrypt_inout_detached(&(*nonce).into(), &ad, body.into(), &tag)
        .map_err(|_| TokenError::Unauthentic)?;
    PrivateConnectToken::read(&buf)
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
        let mut buf = Zeroizing::new([0u8; CONNECT_TOKEN_BYTES]);
        {
            let mut c = Cursor::new(&mut buf[..]);
            c.put(&VERSION_INFO)?;
            c.put(&self.protocol_id.to_le_bytes())?;
            c.put(&self.create_timestamp.to_le_bytes())?;
            c.put(&self.expire_timestamp.to_le_bytes())?;
            c.put(&self.nonce)?;
            c.put(&self.private_data)?;
            c.put(&self.timeout_seconds.to_le_bytes())?;
            write_addresses(&mut c, &self.server_addresses)?;
            c.put(&self.client_to_server_key)?;
            c.put(&self.server_to_client_key)?;
        }
        Ok(buf)
    }

    /// Reads a public token (client side, tests). Exactly 2048 bytes.
    pub fn read(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() != CONNECT_TOKEN_BYTES {
            return Err(TokenError::Length);
        }
        let mut r = Input::new(bytes);
        let version: [u8; 13] = r.array()?;
        if version != VERSION_INFO {
            return Err(TokenError::Version);
        }
        let protocol_id = r.u64()?;
        let create_timestamp = r.u64()?;
        let expire_timestamp = r.u64()?;
        let nonce = r.array()?;
        let private_data = r.array()?;
        let timeout_seconds = i32::from_le_bytes(r.array()?);
        let server_addresses = read_addresses(&mut r)?;
        let client_to_server_key = r.array()?;
        let server_to_client_key = r.array()?;
        Ok(Self {
            protocol_id,
            create_timestamp,
            expire_timestamp,
            nonce,
            private_data,
            timeout_seconds,
            server_addresses,
            client_to_server_key,
            server_to_client_key,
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
