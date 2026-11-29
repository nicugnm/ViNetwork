// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cryptography of netcode 1.03 and the ViNetwork extensions (ADR-0002 rev 4 §D1, §D2.5, §D3; contracts §5.7).
//!
//! | Use | Primitive | Key |
//! |---|---|---|
//! | private connect token | XChaCha20-Poly1305, AD = version, protocol id, expiry | connect-token key (`auth` + gateway group, T3) |
//! | challenge token | ChaCha20-Poly1305, nonce = challenge sequence, no AD | random per server start |
//! | per-connection packet keys | HChaCha20(token root key, client salt ‖ server nonce) | per attempt (F1) |
//! | packets | ChaCha20-Poly1305 IETF, nonce = sequence, AD = version, protocol id, prefix [, server nonce] | per-connection keys |
//! | route ticket (VN-E2) | XChaCha20-Poly1305, AD = `"VNRT"` ‖ protocol id [INVENTED; same as `vn-relay`'s ticket codec] | route-ticket key |
//!
//! Only RustCrypto pure-Rust implementations are used (no `unsafe` here). Key material is wiped on drop
//! ([`Key`] implements `ZeroizeOnDrop`), and secret comparisons are constant-time.

use chacha20poly1305::aead::array::Array;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use vn_proto::netcode::{
    self, AddressList, CHALLENGE_TOKEN_BYTES, CHALLENGE_TOKEN_PLAINTEXT_BYTES, CLIENT_SALT_BYTES,
    CONNECT_TOKEN_NONCE_BYTES, CONNECT_TOKEN_PRIVATE_BYTES, CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES,
    ChallengeToken, ConnectToken, KEY_BYTES, MAC_BYTES, PrivateConnectToken, SERVER_NONCE_BYTES,
    USER_DATA_BYTES,
};
use vn_proto::vnr::{
    ROUTE_TICKET_BYTES, ROUTE_TICKET_NONCE_BYTES, ROUTE_TICKET_PLAINTEXT_BYTES, RouteTicket,
};

/// A 256-bit symmetric key, wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_BYTES]);

impl Key {
    /// Wraps raw key bytes.
    pub const fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random key.
    pub fn generate<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let mut k = [0u8; KEY_BYTES];
        rng.fill_bytes(&mut k);
        Self(k)
    }

    /// The raw bytes (for sealing into tokens; never log them).
    pub const fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Eq for Key {}

/// An AEAD operation failed: the tag did not verify (tampered, wrong key, wrong nonce or wrong AD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("authentication failed")]
pub struct AuthError;

/// Constant-time equality for secret byte strings of equal length (challenge values, tags).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Derives a per-connection packet key: `HChaCha20(root, client_salt ‖ server_nonce)` with the default sigma
/// constant (netcode 1.03 "Connection Key Derivation").
pub fn derive_connection_key(
    root: &[u8; KEY_BYTES],
    client_salt: &[u8; CLIENT_SALT_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
) -> Key {
    let mut input = [0u8; 16];
    let (a, b) = input.split_at_mut(CLIENT_SALT_BYTES);
    a.copy_from_slice(client_salt);
    b.copy_from_slice(server_nonce);
    let mut root_arr = Array::from(*root);
    let input_arr = Array::from(input);
    let mut out = chacha20::hchacha::<chacha20::R20>(&root_arr, &input_arr);
    let mut key = [0u8; KEY_BYTES];
    key.copy_from_slice(out.as_slice());
    root_arr.zeroize();
    out.zeroize();
    Key(key)
}

fn tag_array(tag: &[u8; MAC_BYTES]) -> chacha20poly1305::Tag {
    Array::from(*tag)
}

/// Seals `buf` in place with ChaCha20-Poly1305 (IETF, 96-bit nonce) and returns the tag.
pub fn seal(
    key: &Key,
    nonce: &[u8; 12],
    ad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; MAC_BYTES], AuthError> {
    let cipher = ChaCha20Poly1305::new(&Array::from(key.0));
    let tag = cipher
        .encrypt_inout_detached(&Array::from(*nonce), ad, buf.into())
        .map_err(|_| AuthError)?;
    let mut out = [0u8; MAC_BYTES];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

/// Opens `buf` in place with ChaCha20-Poly1305; on failure `buf` content is unspecified.
pub fn open(
    key: &Key,
    nonce: &[u8; 12],
    ad: &[u8],
    buf: &mut [u8],
    tag: &[u8; MAC_BYTES],
) -> Result<(), AuthError> {
    let cipher = ChaCha20Poly1305::new(&Array::from(key.0));
    cipher
        .decrypt_inout_detached(&Array::from(*nonce), ad, buf.into(), &tag_array(tag))
        .map_err(|_| AuthError)
}

/// Seals `buf` in place with XChaCha20-Poly1305 (192-bit nonce) and returns the tag.
pub fn seal_x(
    key: &Key,
    nonce: &[u8; 24],
    ad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; MAC_BYTES], AuthError> {
    let cipher = XChaCha20Poly1305::new(&Array::from(key.0));
    let tag = cipher
        .encrypt_inout_detached(&Array::from(*nonce), ad, buf.into())
        .map_err(|_| AuthError)?;
    let mut out = [0u8; MAC_BYTES];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

/// Opens `buf` in place with XChaCha20-Poly1305.
pub fn open_x(
    key: &Key,
    nonce: &[u8; 24],
    ad: &[u8],
    buf: &mut [u8],
    tag: &[u8; MAC_BYTES],
) -> Result<(), AuthError> {
    let cipher = XChaCha20Poly1305::new(&Array::from(key.0));
    cipher
        .decrypt_inout_detached(&Array::from(*nonce), ad, buf.into(), &tag_array(tag))
        .map_err(|_| AuthError)
}

// ---------------------------------------------------------------------------------------------------------------
// Connect tokens (issued by `auth`, T1)
// ---------------------------------------------------------------------------------------------------------------

/// Inputs of a connect token (contracts §5.7 T1-T4; ADR-0002 §D3: expiry 30 s, timeout 10 s, three relays).
#[derive(Debug, Clone)]
pub struct ConnectTokenParams {
    /// Protocol id ([`vn_proto::PROTOCOL_ID`]).
    pub protocol_id: u64,
    /// Issue time, unix seconds.
    pub create_timestamp: u64,
    /// Expiry, unix seconds.
    pub expire_timestamp: u64,
    /// Connection timeout in seconds.
    pub timeout_seconds: i32,
    /// Client id (= SessionId).
    pub client_id: u64,
    /// Server (relay) addresses.
    pub server_addresses: AddressList,
    /// User data (no privileges, T4).
    pub user_data: [u8; USER_DATA_BYTES],
}

/// A token could not be produced or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The sealed part did not authenticate under any configured key.
    #[error("connect token does not authenticate")]
    Auth,
    /// The opened bytes are malformed.
    #[error(transparent)]
    Malformed(#[from] vn_proto::ProtoError),
    /// Parameters are inconsistent (e.g. expiry before creation).
    #[error("invalid token parameters: {0}")]
    Params(&'static str),
}

/// Generates a connect token: fresh root keys and nonce, private part sealed under `key` (T1: `auth` only).
pub fn generate_connect_token<R: Rng + ?Sized>(
    key: &Key,
    params: &ConnectTokenParams,
    rng: &mut R,
) -> Result<ConnectToken, TokenError> {
    if params.create_timestamp > params.expire_timestamp {
        return Err(TokenError::Params("expiry before creation"));
    }
    let mut c2s = [0u8; KEY_BYTES];
    let mut s2c = [0u8; KEY_BYTES];
    rng.fill_bytes(&mut c2s);
    rng.fill_bytes(&mut s2c);
    let mut nonce = [0u8; CONNECT_TOKEN_NONCE_BYTES];
    rng.fill_bytes(&mut nonce);
    let private = PrivateConnectToken {
        client_id: params.client_id,
        timeout_seconds: params.timeout_seconds,
        server_addresses: params.server_addresses.clone(),
        client_to_server_key: c2s,
        server_to_client_key: s2c,
        user_data: params.user_data,
    };
    let encrypted_private = seal_private_token(
        key,
        params.protocol_id,
        params.expire_timestamp,
        &nonce,
        &private,
    )?;
    let token = ConnectToken {
        protocol_id: params.protocol_id,
        create_timestamp: params.create_timestamp,
        expire_timestamp: params.expire_timestamp,
        nonce,
        encrypted_private,
        timeout_seconds: params.timeout_seconds,
        server_addresses: params.server_addresses.clone(),
        client_to_server_key: c2s,
        server_to_client_key: s2c,
    };
    c2s.zeroize();
    s2c.zeroize();
    Ok(token)
}

/// Seals a private connect token (1,008 bytes sealed, 16-byte tag at the end).
pub fn seal_private_token(
    key: &Key,
    protocol_id: u64,
    expire_timestamp: u64,
    nonce: &[u8; CONNECT_TOKEN_NONCE_BYTES],
    private: &PrivateConnectToken,
) -> Result<[u8; CONNECT_TOKEN_PRIVATE_BYTES], TokenError> {
    let mut buf = private.encode()?;
    let ad = netcode::private_token_associated_data(protocol_id, expire_timestamp);
    let (body, tag_slot) = buf.split_at_mut(CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES);
    let tag = seal_x(key, nonce, &ad, body).map_err(|_| TokenError::Auth)?;
    tag_slot.copy_from_slice(&tag);
    Ok(buf)
}

/// Opens a private connect token under the first of `keys` that authenticates it (current key, then the
/// overlapping previous key, T3). Returns the token and the tag (the history key).
pub fn open_private_token(
    keys: &[Key],
    protocol_id: u64,
    expire_timestamp: u64,
    nonce: &[u8; CONNECT_TOKEN_NONCE_BYTES],
    encrypted: &[u8; CONNECT_TOKEN_PRIVATE_BYTES],
) -> Result<(PrivateConnectToken, [u8; MAC_BYTES]), TokenError> {
    let ad = netcode::private_token_associated_data(protocol_id, expire_timestamp);
    let (body, tag) = encrypted.split_at(CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES);
    let body: &[u8; CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES] =
        body.try_into().map_err(|_| TokenError::Auth)?;
    let tag: &[u8; MAC_BYTES] = tag.try_into().map_err(|_| TokenError::Auth)?;
    for key in keys {
        let mut plain = *body;
        if open_x(key, nonce, &ad, &mut plain, tag).is_ok() {
            let result = PrivateConnectToken::decode(&plain);
            plain.zeroize();
            return Ok((result?, *tag));
        }
    }
    Err(TokenError::Auth)
}

/// Seals a challenge token with the server's challenge key under `sequence`.
pub fn seal_challenge_token(
    key: &Key,
    sequence: u64,
    token: &ChallengeToken,
) -> Result<[u8; CHALLENGE_TOKEN_BYTES], AuthError> {
    let mut buf = token.encode();
    let (body, tag_slot) = buf.split_at_mut(CHALLENGE_TOKEN_PLAINTEXT_BYTES);
    let tag = seal(key, &netcode::sequence_nonce(sequence), &[], body)?;
    tag_slot.copy_from_slice(&tag);
    Ok(buf)
}

/// Opens a challenge token.
pub fn open_challenge_token(
    key: &Key,
    sequence: u64,
    encrypted: &[u8; CHALLENGE_TOKEN_BYTES],
) -> Result<ChallengeToken, TokenError> {
    let (body, tag) = encrypted.split_at(CHALLENGE_TOKEN_PLAINTEXT_BYTES);
    let mut plain: [u8; CHALLENGE_TOKEN_PLAINTEXT_BYTES] =
        body.try_into().map_err(|_| TokenError::Auth)?;
    let tag: &[u8; MAC_BYTES] = tag.try_into().map_err(|_| TokenError::Auth)?;
    open(
        key,
        &netcode::sequence_nonce(sequence),
        &[],
        &mut plain,
        tag,
    )
    .map_err(|_| TokenError::Auth)?;
    let t = ChallengeToken::decode(&plain);
    plain.zeroize();
    Ok(t?)
}

// ---------------------------------------------------------------------------------------------------------------
// Route tickets (VN-E2, §D2.5)
// ---------------------------------------------------------------------------------------------------------------

fn route_ticket_ad(protocol_id: u64) -> [u8; 12] {
    let mut ad = [0u8; 12];
    let (tag, pid) = ad.split_at_mut(4);
    tag.copy_from_slice(b"VNRT");
    pid.copy_from_slice(&protocol_id.to_le_bytes());
    ad
}

/// Seals a route ticket: `nonce 24 | ciphertext 34 | tag 16`.
pub fn seal_route_ticket<R: Rng + ?Sized>(
    key: &Key,
    protocol_id: u64,
    ticket: &RouteTicket,
    rng: &mut R,
) -> Result<[u8; ROUTE_TICKET_BYTES], AuthError> {
    let mut nonce = [0u8; ROUTE_TICKET_NONCE_BYTES];
    rng.fill_bytes(&mut nonce);
    seal_route_ticket_with_nonce(key, protocol_id, ticket, &nonce)
}

/// Seals a route ticket under an explicit 192-bit nonce (test vectors; production uses [`seal_route_ticket`],
/// which draws a random nonce: a repeated nonce under one key breaks the AEAD).
pub fn seal_route_ticket_with_nonce(
    key: &Key,
    protocol_id: u64,
    ticket: &RouteTicket,
    nonce: &[u8; ROUTE_TICKET_NONCE_BYTES],
) -> Result<[u8; ROUTE_TICKET_BYTES], AuthError> {
    let nonce = *nonce;
    let mut body = ticket.encode();
    let tag = seal_x(key, &nonce, &route_ticket_ad(protocol_id), &mut body)?;
    let mut out = [0u8; ROUTE_TICKET_BYTES];
    let (n, rest) = out.split_at_mut(ROUTE_TICKET_NONCE_BYTES);
    n.copy_from_slice(&nonce);
    let (c, t) = rest.split_at_mut(ROUTE_TICKET_PLAINTEXT_BYTES);
    c.copy_from_slice(&body);
    t.copy_from_slice(&tag);
    Ok(out)
}

/// Opens a route ticket (expiry is checked by the caller).
pub fn open_route_ticket(
    key: &Key,
    protocol_id: u64,
    sealed: &[u8; ROUTE_TICKET_BYTES],
) -> Result<RouteTicket, AuthError> {
    let (nonce, rest) = sealed
        .split_first_chunk::<ROUTE_TICKET_NONCE_BYTES>()
        .ok_or(AuthError)?;
    let (body, tag) = rest
        .split_first_chunk::<ROUTE_TICKET_PLAINTEXT_BYTES>()
        .ok_or(AuthError)?;
    let tag: &[u8; MAC_BYTES] = tag.try_into().map_err(|_| AuthError)?;
    let mut plain = *body;
    open_x(key, nonce, &route_ticket_ad(protocol_id), &mut plain, tag)?;
    Ok(RouteTicket::decode(&plain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use vn_proto::PROTOCOL_ID;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(7)
    }

    /// draft-irtf-cfrg-xchacha-03 §2.2.1 HChaCha20 test vector [CONFIRMED](
    /// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2.1, 2026-11-29).
    #[test]
    fn hchacha20_test_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let input: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let salt: [u8; 8] = input[..8].try_into().unwrap();
        let nonce: [u8; 8] = input[8..].try_into().unwrap();
        let out = derive_connection_key(&key, &salt, &nonce);
        let expected: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(out.as_bytes(), &expected);
    }

    #[test]
    fn packet_seal_open_and_tamper() {
        let k = Key::generate(&mut rng());
        let ad = netcode::AssociatedData::new(PROTOCOL_ID, 0x15, None);
        let mut buf = *b"hello payload";
        let tag = seal(&k, &netcode::sequence_nonce(1), ad.as_bytes(), &mut buf).unwrap();
        let mut ok = buf;
        open(
            &k,
            &netcode::sequence_nonce(1),
            ad.as_bytes(),
            &mut ok,
            &tag,
        )
        .unwrap();
        assert_eq!(&ok, b"hello payload");
        // wrong sequence, wrong AD, wrong key, flipped bit
        let mut b = buf;
        assert!(open(&k, &netcode::sequence_nonce(2), ad.as_bytes(), &mut b, &tag).is_err());
        let ad2 = netcode::AssociatedData::new(PROTOCOL_ID, 0x14, None);
        let mut b = buf;
        assert!(
            open(
                &k,
                &netcode::sequence_nonce(1),
                ad2.as_bytes(),
                &mut b,
                &tag
            )
            .is_err()
        );
        let k2 = Key::generate(&mut rng());
        let mut b = buf;
        assert!(
            open(
                &k2,
                &netcode::sequence_nonce(1),
                ad.as_bytes(),
                &mut b,
                &tag
            )
            .is_ok()
                == (k2 == k)
        );
        let mut b = buf;
        b[0] ^= 1;
        assert!(open(&k, &netcode::sequence_nonce(1), ad.as_bytes(), &mut b, &tag).is_err());
    }

    fn params() -> ConnectTokenParams {
        ConnectTokenParams {
            protocol_id: PROTOCOL_ID,
            create_timestamp: 1000,
            expire_timestamp: 1030,
            timeout_seconds: 10,
            client_id: 55,
            server_addresses: AddressList::new(vec!["127.0.0.1:40000".parse().unwrap()]).unwrap(),
            user_data: [9; 256],
        }
    }

    #[test]
    fn connect_token_round_trip_and_key_rotation() {
        let mut r = rng();
        let old = Key::generate(&mut r);
        let cur = Key::generate(&mut r);
        let tok = generate_connect_token(&cur, &params(), &mut r).unwrap();
        let bytes = tok.encode().unwrap();
        let back = ConnectToken::decode(&bytes).unwrap();
        let (private, _tag) = open_private_token(
            &[old.clone(), cur.clone()],
            PROTOCOL_ID,
            back.expire_timestamp,
            &back.nonce,
            &back.encrypted_private,
        )
        .unwrap();
        assert_eq!(private.client_id, 55);
        assert_eq!(private.client_to_server_key, back.client_to_server_key);
        // Only the old key: refused. Expiry is bound by the AD.
        assert!(
            open_private_token(
                &[old],
                PROTOCOL_ID,
                back.expire_timestamp,
                &back.nonce,
                &back.encrypted_private
            )
            .is_err()
        );
        assert!(
            open_private_token(
                std::slice::from_ref(&cur),
                PROTOCOL_ID,
                back.expire_timestamp + 1,
                &back.nonce,
                &back.encrypted_private
            )
            .is_err()
        );
        assert!(
            open_private_token(
                &[cur],
                PROTOCOL_ID ^ 1,
                back.expire_timestamp,
                &back.nonce,
                &back.encrypted_private
            )
            .is_err()
        );
    }

    #[test]
    fn challenge_and_route_tickets() {
        let mut r = rng();
        let k = Key::generate(&mut r);
        let ct = ChallengeToken {
            client_id: 3,
            user_data: [1; 256],
        };
        let enc = seal_challenge_token(&k, 77, &ct).unwrap();
        assert_eq!(open_challenge_token(&k, 77, &enc).unwrap(), ct);
        assert!(open_challenge_token(&k, 78, &enc).is_err());
        let rt = RouteTicket {
            world_id: 1,
            gateway_id: 2,
            session_id: 3,
            conn_tag: 4,
            generation: 5,
            expiry: 6,
        };
        let sealed = seal_route_ticket(&k, PROTOCOL_ID, &rt, &mut r).unwrap();
        assert_eq!(open_route_ticket(&k, PROTOCOL_ID, &sealed).unwrap(), rt);
        let mut bad = sealed;
        bad[30] ^= 1;
        assert!(open_route_ticket(&k, PROTOCOL_ID, &bad).is_err());
    }

    #[test]
    fn keys_redacted_in_debug() {
        let k = Key::from_bytes([0xAB; 32]);
        assert_eq!(format!("{k:?}"), "Key(<redacted>)");
    }
}
