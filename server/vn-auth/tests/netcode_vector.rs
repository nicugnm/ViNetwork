// SPDX-License-Identifier: MIT OR Apache-2.0
//! Byte-exact compatibility with the netcode 1.03 reference (ADR-0002 §D1: "`netcode.c` is the byte-exact oracle").
//!
//! The vector in `vectors/netcode103_private_token.txt` was produced on 2026-11-29 by compiling the reference
//! `netcode.c` (github.com/mas-bandwidth/netcode, `main`) against the system libsodium 1.0.18 with this driver and
//! calling the reference's own writer and encryptor:
//!
//! ```c
//! #include "netcode.c"
//! int main(void) {
//!     sodium_init();
//!     struct netcode_connect_token_private_t t; memset(&t, 0, sizeof t);
//!     t.client_id = 0x0011223344556677ULL; t.timeout_seconds = 10; t.num_server_addresses = 2;
//!     netcode_parse_address("203.0.113.7:40000", &t.server_addresses[0]);
//!     netcode_parse_address("[2001:db8::1:2]:40001", &t.server_addresses[1]);
//!     for (int i = 0; i < 32; i++) { t.client_to_server_key[i] = i; t.server_to_client_key[i] = 0x80 + i; }
//!     for (int i = 0; i < 256; i++) t.user_data[i] = 255 - i;
//!     uint8_t buf[1024]; netcode_write_connect_token_private(&t, buf, sizeof buf);       // -> PLAIN
//!     uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = 0x40 + i;
//!     uint8_t nonce[24]; for (int i = 0; i < 24; i++) nonce[i] = 0xA0 + i;
//!     netcode_encrypt_connect_token_private(buf, sizeof buf, NETCODE_VERSION_INFO,
//!                                           0x1122334455667788ULL, 1764400000ULL, nonce, key); // -> SEALED
//! }
//! ```

use vn_auth::keys::{ConnectToken, Key, KeyGeneration};
use vn_auth::netcode::{
    PRIVATE_TOKEN_BYTES, PrivateConnectToken, open_private_token, seal_private_token,
};

const VECTOR: &str = include_str!("vectors/netcode103_private_token.txt");

fn line(tag: &str) -> [u8; PRIVATE_TOKEN_BYTES] {
    let hex = VECTOR
        .lines()
        .find_map(|l| l.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')))
        .expect("vector line");
    assert_eq!(hex.len(), 2 * PRIVATE_TOKEN_BYTES);
    let mut out = [0u8; PRIVATE_TOKEN_BYTES];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn inputs() -> (PrivateConnectToken, Key<ConnectToken>, [u8; 24]) {
    let t = PrivateConnectToken {
        client_id: 0x0011_2233_4455_6677,
        timeout_seconds: 10,
        server_addresses: vec![
            "203.0.113.7:40000".parse().unwrap(),
            "[2001:db8::1:2]:40001".parse().unwrap(),
        ],
        client_to_server_key: core::array::from_fn(|i| i as u8),
        server_to_client_key: core::array::from_fn(|i| 0x80 + i as u8),
        user_data: core::array::from_fn(|i| 255 - i as u8),
    };
    let key = Key::from_bytes(core::array::from_fn(|i| 0x40 + i as u8), KeyGeneration(1));
    let nonce = core::array::from_fn(|i| 0xA0 + i as u8);
    (t, key, nonce)
}

#[test]
fn plaintext_layout_matches_reference() {
    let (t, _, _) = inputs();
    assert_eq!(&t.write().unwrap()[..], &line("PLAIN")[..]);
}

#[test]
fn sealed_bytes_match_reference() {
    let (t, key, nonce) = inputs();
    let mut buf = t.write().unwrap();
    seal_private_token(&mut buf, &key, &nonce, 0x1122_3344_5566_7788, 1_764_400_000).unwrap();
    assert_eq!(&buf[..], &line("SEALED")[..]);
}

#[test]
fn reference_token_opens() {
    let (t, key, nonce) = inputs();
    let sealed = line("SEALED");
    let opened =
        open_private_token(&sealed, &key, &nonce, 0x1122_3344_5566_7788, 1_764_400_000).unwrap();
    assert_eq!(opened, t);
}
