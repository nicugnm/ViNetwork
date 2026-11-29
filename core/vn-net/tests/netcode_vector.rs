// SPDX-License-Identifier: MIT OR Apache-2.0
//! Byte-exact netcode 1.03 private connect token against the reference `netcode.c` (ADR-0002 §D1: "`netcode.c` is
//! the byte-exact oracle"). The vector is the one `vn-auth` recorded on 2026-11-29 from the reference writer and
//! encryptor linked against libsodium 1.0.18 (driver in `server/vn-auth/tests/netcode_vector.rs`); the copy here
//! checks `vn-proto`'s layout and `vn-net`'s sealing, which `vn-auth`'s issuer now uses.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use vn_net::crypto::{Key, open_private_token, seal_private_token};
use vn_proto::netcode::{
    AddressList, CONNECT_TOKEN_PRIVATE_BYTES, CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES,
    PrivateConnectToken,
};

const VECTOR: &str = include_str!("vectors/netcode103_private_token.txt");
const PROTOCOL_ID: u64 = 0x1122_3344_5566_7788;
const EXPIRE: u64 = 1_764_400_000;

fn line(tag: &str) -> [u8; CONNECT_TOKEN_PRIVATE_BYTES] {
    let hex = VECTOR
        .lines()
        .find_map(|l| l.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')))
        .expect("vector line");
    assert_eq!(hex.len(), 2 * CONNECT_TOKEN_PRIVATE_BYTES);
    let mut out = [0u8; CONNECT_TOKEN_PRIVATE_BYTES];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn inputs() -> (PrivateConnectToken, Key, [u8; 24]) {
    let t = PrivateConnectToken {
        client_id: 0x0011_2233_4455_6677,
        timeout_seconds: 10,
        server_addresses: AddressList::new(vec![
            "203.0.113.7:40000".parse().unwrap(),
            "[2001:db8::1:2]:40001".parse().unwrap(),
        ])
        .unwrap(),
        client_to_server_key: core::array::from_fn(|i| i as u8),
        server_to_client_key: core::array::from_fn(|i| 0x80 + i as u8),
        user_data: core::array::from_fn(|i| 255 - i as u8),
    };
    let key = Key::from_bytes(core::array::from_fn(|i| 0x40 + i as u8));
    let nonce = core::array::from_fn(|i| 0xA0 + i as u8);
    (t, key, nonce)
}

#[test]
fn plaintext_layout_matches_reference() {
    let (t, _, _) = inputs();
    let enc = t.encode().unwrap();
    // The reference writes the plaintext into the first 1,008 bytes; the last 16 are the tag slot.
    assert_eq!(
        &enc[..CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES],
        &line("PLAIN")[..CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES]
    );
}

#[test]
fn sealed_bytes_match_reference() {
    let (t, key, nonce) = inputs();
    let sealed = seal_private_token(&key, PROTOCOL_ID, EXPIRE, &nonce, &t).unwrap();
    assert_eq!(&sealed[..], &line("SEALED")[..]);
}

#[test]
fn reference_token_opens() {
    let (t, key, nonce) = inputs();
    let sealed = line("SEALED");
    let (opened, tag) = open_private_token(&[key], PROTOCOL_ID, EXPIRE, &nonce, &sealed).unwrap();
    assert_eq!(opened, t);
    assert_eq!(&tag[..], &sealed[CONNECT_TOKEN_PRIVATE_PLAINTEXT_BYTES..]);
    let mut bad = sealed;
    bad[5] ^= 1;
    assert!(open_private_token(&[inputs().1], PROTOCOL_ID, EXPIRE, &nonce, &bad).is_err());
}
