// SPDX-License-Identifier: MIT OR Apache-2.0
//! Byte-exact netcode 1.03 handshake and packets against the reference `netcode.c` (ADR-0002 §D1: "`netcode.c` is the
//! byte-exact oracle"; threat model §10 FZ-2 "differential vs `netcode.c`"). The vectors in
//! `vectors/netcode103_packets.txt` pin, for fixed keys, nonces and sequences: the challenge token (plain and
//! sealed), the connection request, and every encrypted packet type at sequence numbers of 1, 2, 3, 4, 5 and 8 wire
//! bytes, including the server-nonce header of denied and challenge packets and a 1,200-byte payload. `vn-proto`'s
//! writers and `vn-net`'s sealing must produce the same bytes; `vn-net`'s readers must open the reference bytes and
//! refuse every single-bit change.
//!
//! # Regenerating the vectors (no root needed)
//!
//! ```text
//! mkdir dl-sodium sodium-root dl-netcode && cd dl-sodium && apt-get download libsodium23 libsodium-dev
//! for d in *.deb; do dpkg -x "$d" ../sodium-root; done; cd ../dl-netcode
//! C=1f29a32226fde0575397cb7e2da64c97592add27   # or a newer main; record it in the vector header
//! for f in netcode.c netcode.h LICENCE; do curl -sSfLO https://raw.githubusercontent.com/mas-bandwidth/netcode/$C/$f; done
//! cd .. && gcc -O1 -w -Idl-netcode -Isodium-root/usr/include gen_vectors.c \
//!     sodium-root/usr/lib/x86_64-linux-gnu/libsodium.a -lm -o gen_vectors && ./gen_vectors
//! ```
//!
//! `netcode.c` (BSD-3-Clause) is only compiled into the throwaway driver below and never enters the repository.
//! `gen_vectors.c` (our code, the same licence as this file):
//!
//! ```c
//! // SPDX-License-Identifier: MIT OR Apache-2.0
//! // Known-answer vectors for FZ-2 (threat model §10): calls the reference netcode.c writers and encryptors and prints
//! // one "TAG hex" line per vector. Build: gcc -O1 -I<netcode dir> -I<sodium include> gen_vectors.c <libsodium.a>
//! #include "netcode.c"
//!
//! static void hex(const char *tag, const uint8_t *b, int n) {
//!     printf("%s ", tag);
//!     for (int i = 0; i < n; i++) printf("%02x", b[i]);
//!     printf("\n");
//! }
//!
//! static const uint64_t PROTOCOL = 0x1122334455667788ULL;
//! static const uint64_t EXPIRE = 1764400000ULL;
//!
//! static void enc(const char *tag, void *packet, uint64_t seq, uint8_t *key) {
//!     uint8_t buf[NETCODE_MAX_PACKET_BYTES];
//!     int n = netcode_write_packet(packet, buf, sizeof buf, seq, key, PROTOCOL);
//!     if (n <= 0) { fprintf(stderr, "write %s failed\n", tag); exit(1); }
//!     // Self-check on a copy (the reader decrypts in place): the reference reader accepts its own packet.
//!     uint8_t copy[NETCODE_MAX_PACKET_BYTES];
//!     memcpy(copy, buf, (size_t) n);
//!     uint64_t got_seq = 0;
//!     uint8_t allowed[NETCODE_CONNECTION_NUM_PACKETS];
//!     memset(allowed, 1, sizeof allowed);
//!     void *back = netcode_read_packet(copy, n, &got_seq, key, PROTOCOL, EXPIRE - 10, 0, NULL, allowed, NULL, NULL, NULL);
//!     if (!back || got_seq != seq) { fprintf(stderr, "read back %s failed\n", tag); exit(1); }
//!     free(back);
//!     hex(tag, buf, n);
//! }
//!
//! int main(void) {
//!     if (sodium_init() < 0) return 1;
//!     uint8_t key[32], ct_key[32], tok_key[32];
//!     for (int i = 0; i < 32; i++) { key[i] = 0x60 + i; ct_key[i] = 0x20 + i; tok_key[i] = 0x40 + i; }
//!     uint8_t server_nonce[NETCODE_SERVER_NONCE_BYTES];
//!     for (int i = 0; i < NETCODE_SERVER_NONCE_BYTES; i++) server_nonce[i] = 0xC0 + i;
//!
//!     // Challenge token: client id + user data, sealed with the challenge key at sequence 0x42.
//!     struct netcode_challenge_token_t ct;
//!     ct.client_id = 0x0011223344556677ULL;
//!     for (int i = 0; i < NETCODE_USER_DATA_BYTES; i++) ct.user_data[i] = 255 - i;
//!     uint8_t ctbuf[NETCODE_CHALLENGE_TOKEN_BYTES];
//!     netcode_write_challenge_token(&ct, ctbuf, sizeof ctbuf);
//!     hex("CT_PLAIN", ctbuf, NETCODE_CHALLENGE_TOKEN_BYTES);
//!     if (netcode_encrypt_challenge_token(ctbuf, sizeof ctbuf, 0x42, ct_key) != NETCODE_OK) return 2;
//!     hex("CT_SEALED", ctbuf, NETCODE_CHALLENGE_TOKEN_BYTES);
//!
//!     // Connection request (type 0, not encrypted): the private token sealed as in netcode103_private_token.txt.
//!     struct netcode_connect_token_private_t t;
//!     memset(&t, 0, sizeof t);
//!     t.client_id = 0x0011223344556677ULL; t.timeout_seconds = 10; t.num_server_addresses = 2;
//!     netcode_parse_address("203.0.113.7:40000", &t.server_addresses[0]);
//!     netcode_parse_address("[2001:db8::1:2]:40001", &t.server_addresses[1]);
//!     for (int i = 0; i < 32; i++) { t.client_to_server_key[i] = i; t.server_to_client_key[i] = 0x80 + i; }
//!     for (int i = 0; i < 256; i++) t.user_data[i] = 255 - i;
//!     struct netcode_connection_request_packet_t req;
//!     memset(&req, 0, sizeof req);
//!     req.packet_type = NETCODE_CONNECTION_REQUEST_PACKET;
//!     memcpy(req.version_info, NETCODE_VERSION_INFO, NETCODE_VERSION_INFO_BYTES);
//!     req.protocol_id = PROTOCOL;
//!     req.connect_token_expire_timestamp = EXPIRE;
//!     for (int i = 0; i < NETCODE_CONNECT_TOKEN_NONCE_BYTES; i++) req.connect_token_nonce[i] = 0xA0 + i;
//!     netcode_write_connect_token_private(&t, req.connect_token_data, NETCODE_CONNECT_TOKEN_PRIVATE_BYTES);
//!     if (netcode_encrypt_connect_token_private(req.connect_token_data, NETCODE_CONNECT_TOKEN_PRIVATE_BYTES,
//!             NETCODE_VERSION_INFO, PROTOCOL, EXPIRE, req.connect_token_nonce, tok_key) != NETCODE_OK) return 3;
//!     for (int i = 0; i < NETCODE_CONNECT_SALT_BYTES; i++) req.client_salt[i] = 0xD0 + i;
//!     {
//!         uint8_t buf[NETCODE_MAX_PACKET_BYTES];
//!         int n = netcode_write_packet(&req, buf, sizeof buf, 0, key, PROTOCOL);
//!         hex("REQUEST", buf, n);
//!     }
//!
//!     // Encrypted packets (types 1..6) under `key`, at sequences of every encoded width.
//!     struct netcode_connection_denied_packet_t denied;
//!     denied.packet_type = NETCODE_CONNECTION_DENIED_PACKET;
//!     memcpy(denied.server_nonce, server_nonce, sizeof server_nonce);
//!     enc("DENIED_S8000000000000001", &denied, 0x8000000000000001ULL, key);
//!
//!     struct netcode_connection_challenge_packet_t ch;
//!     ch.packet_type = NETCODE_CONNECTION_CHALLENGE_PACKET;
//!     memcpy(ch.server_nonce, server_nonce, sizeof server_nonce);
//!     ch.challenge_token_sequence = 0x42;
//!     memcpy(ch.challenge_token_data, ctbuf, NETCODE_CHALLENGE_TOKEN_BYTES);
//!     enc("CHALLENGE_S8000000000000002", &ch, 0x8000000000000002ULL, key);
//!
//!     struct netcode_connection_response_packet_t rsp;
//!     rsp.packet_type = NETCODE_CONNECTION_RESPONSE_PACKET;
//!     rsp.challenge_token_sequence = 0x42;
//!     memcpy(rsp.challenge_token_data, ctbuf, NETCODE_CHALLENGE_TOKEN_BYTES);
//!     enc("RESPONSE_S5", &rsp, 5, key);
//!
//!     struct netcode_connection_keep_alive_packet_t ka;
//!     ka.packet_type = NETCODE_CONNECTION_KEEP_ALIVE_PACKET;
//!     ka.client_index = 7; ka.max_clients = 256;
//!     enc("KEEPALIVE_S0", &ka, 0, key);
//!     enc("KEEPALIVE_S1234", &ka, 0x1234, key);
//!
//!     struct netcode_connection_payload_packet_t *p1 = netcode_create_payload_packet(1, NULL, NULL);
//!     p1->payload_data[0] = 0x5A;
//!     enc("PAYLOAD1_S10203", p1, 0x010203, key);
//!     free(p1);
//!     struct netcode_connection_payload_packet_t *pmax = netcode_create_payload_packet(NETCODE_MAX_PAYLOAD_BYTES, NULL, NULL);
//!     for (int i = 0; i < NETCODE_MAX_PAYLOAD_BYTES; i++) pmax->payload_data[i] = (uint8_t) (i * 7 + 3);
//!     enc("PAYLOAD1200_SFFFFFFFF", pmax, 0xFFFFFFFFULL, key);
//!     free(pmax);
//!
//!     struct netcode_connection_disconnect_packet_t dc;
//!     dc.packet_type = NETCODE_CONNECTION_DISCONNECT_PACKET;
//!     enc("DISCONNECT_S102030405", &dc, 0x0102030405ULL, key);
//!     enc("DISCONNECT_S0102030405060708", &dc, 0x0102030405060708ULL, key);
//!     return 0;
//! }
//! ```
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use vn_net::crypto::{Key, open_challenge_token, seal_challenge_token, seal_private_token};
use vn_net::packet::{open_packet, seal_packet};
use vn_proto::netcode::{
    self, AddressList, CHALLENGE_TOKEN_BYTES, ChallengeBody, ChallengeToken, KeepAliveBody,
    PacketType, PrivateConnectToken, Receiver, SERVER_NONCE_BYTES,
};

const VECTORS: &str = include_str!("vectors/netcode103_packets.txt");
const PROTOCOL_ID: u64 = 0x1122_3344_5566_7788;
const EXPIRE: u64 = 1_764_400_000;
const CHALLENGE_SEQUENCE: u64 = 0x42;

fn vector(tag: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')))
        .unwrap_or_else(|| panic!("vector {tag}"));
    assert_eq!(hex.len() % 2, 0, "{tag}");
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn packet_key() -> Key {
    Key::from_bytes(core::array::from_fn(|i| 0x60 + i as u8))
}

fn challenge_key() -> Key {
    Key::from_bytes(core::array::from_fn(|i| 0x20 + i as u8))
}

fn server_nonce() -> [u8; SERVER_NONCE_BYTES] {
    core::array::from_fn(|i| 0xC0 + i as u8)
}

fn challenge_token() -> ChallengeToken {
    ChallengeToken {
        client_id: 0x0011_2233_4455_6677,
        user_data: core::array::from_fn(|i| 255 - i as u8),
    }
}

fn sealed_challenge_token() -> [u8; CHALLENGE_TOKEN_BYTES] {
    vector("CT_SEALED").try_into().unwrap()
}

fn challenge_body() -> Vec<u8> {
    ChallengeBody {
        token_sequence: CHALLENGE_SEQUENCE,
        encrypted_token: sealed_challenge_token(),
    }
    .encode()
    .to_vec()
}

/// One encrypted vector: tag, type, sequence, server nonce, plaintext body, the side that reads it.
type Case = (
    &'static str,
    PacketType,
    u64,
    Option<[u8; SERVER_NONCE_BYTES]>,
    Vec<u8>,
    Receiver,
);

/// Every encrypted vector.
fn encrypted_cases() -> Vec<Case> {
    let ka = KeepAliveBody {
        client_index: 7,
        max_clients: 256,
    }
    .encode()
    .to_vec();
    let big: Vec<u8> = (0..1200u32).map(|i| (i * 7 + 3) as u8).collect();
    vec![
        (
            "DENIED_S8000000000000001",
            PacketType::ConnectionDenied,
            0x8000_0000_0000_0001,
            Some(server_nonce()),
            Vec::new(),
            Receiver::Client,
        ),
        (
            "CHALLENGE_S8000000000000002",
            PacketType::ConnectionChallenge,
            0x8000_0000_0000_0002,
            Some(server_nonce()),
            challenge_body(),
            Receiver::Client,
        ),
        (
            "RESPONSE_S5",
            PacketType::ConnectionResponse,
            5,
            None,
            challenge_body(),
            Receiver::Server,
        ),
        (
            "KEEPALIVE_S0",
            PacketType::KeepAlive,
            0,
            None,
            ka.clone(),
            Receiver::Server,
        ),
        (
            "KEEPALIVE_S1234",
            PacketType::KeepAlive,
            0x1234,
            None,
            ka,
            Receiver::Client,
        ),
        (
            "PAYLOAD1_S10203",
            PacketType::Payload,
            0x01_0203,
            None,
            vec![0x5A],
            Receiver::Server,
        ),
        (
            "PAYLOAD1200_SFFFFFFFF",
            PacketType::Payload,
            0xFFFF_FFFF,
            None,
            big,
            Receiver::Client,
        ),
        (
            "DISCONNECT_S102030405",
            PacketType::Disconnect,
            0x01_0203_0405,
            None,
            Vec::new(),
            Receiver::Server,
        ),
        (
            "DISCONNECT_S0102030405060708",
            PacketType::Disconnect,
            0x0102_0304_0506_0708,
            None,
            Vec::new(),
            Receiver::Client,
        ),
    ]
}

#[test]
fn challenge_token_matches_reference() {
    let t = challenge_token();
    assert_eq!(&t.encode()[..], &vector("CT_PLAIN")[..]);
    let sealed = seal_challenge_token(&challenge_key(), CHALLENGE_SEQUENCE, &t).unwrap();
    assert_eq!(&sealed[..], &vector("CT_SEALED")[..]);
    let opened = open_challenge_token(
        &challenge_key(),
        CHALLENGE_SEQUENCE,
        &sealed_challenge_token(),
    )
    .unwrap();
    assert_eq!(opened, t);
    // Wrong sequence (the nonce) or a flipped bit: refused.
    assert!(
        open_challenge_token(
            &challenge_key(),
            CHALLENGE_SEQUENCE + 1,
            &sealed_challenge_token()
        )
        .is_err()
    );
    let mut bad = sealed_challenge_token();
    bad[CHALLENGE_TOKEN_BYTES - 1] ^= 0x80;
    assert!(open_challenge_token(&challenge_key(), CHALLENGE_SEQUENCE, &bad).is_err());
}

#[test]
fn connection_request_matches_reference() {
    let token = PrivateConnectToken {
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
    let token_key = Key::from_bytes(core::array::from_fn(|i| 0x40 + i as u8));
    let nonce: [u8; 24] = core::array::from_fn(|i| 0xA0 + i as u8);
    let salt: [u8; 8] = core::array::from_fn(|i| 0xD0 + i as u8);
    let sealed = seal_private_token(&token_key, PROTOCOL_ID, EXPIRE, &nonce, &token).unwrap();
    let ours = netcode::write_connection_request(PROTOCOL_ID, EXPIRE, &nonce, &sealed, &salt);
    let reference = vector("REQUEST");
    assert_eq!(reference.len(), netcode::CONNECTION_REQUEST_BYTES);
    assert_eq!(&ours[..], &reference[..]);
    let parsed = netcode::parse_connection_request(&reference, PROTOCOL_ID).unwrap();
    assert_eq!(
        (
            parsed.expire_timestamp,
            parsed.token_nonce,
            parsed.encrypted_private,
            parsed.client_salt
        ),
        (EXPIRE, &nonce, &sealed, salt)
    );
    assert!(netcode::parse_connection_request(&reference, PROTOCOL_ID ^ 1).is_err());
}

#[test]
fn encrypted_packets_match_reference_byte_for_byte() {
    for (tag, ty, seq, nonce, body, _) in encrypted_cases() {
        let ours = seal_packet(&packet_key(), PROTOCOL_ID, ty, seq, nonce.as_ref(), &body)
            .unwrap_or_else(|| panic!("{tag}: seal"));
        assert_eq!(ours, vector(tag), "{tag}");
        assert_eq!(ours[0], netcode::prefix_byte(ty, seq), "{tag}: prefix byte");
    }
}

#[test]
fn reference_packets_open_and_every_bit_flip_is_refused() {
    for (tag, ty, seq, _, body, receiver) in encrypted_cases() {
        let wire = vector(tag);
        let pkt =
            netcode::parse_encrypted(&wire, receiver).unwrap_or_else(|e| panic!("{tag}: {e}"));
        assert_eq!((pkt.packet_type, pkt.sequence), (ty, seq), "{tag}");
        let opened =
            open_packet(&packet_key(), PROTOCOL_ID, &pkt).unwrap_or_else(|| panic!("{tag}"));
        assert_eq!(opened.as_slice(), &body[..], "{tag}");
        // The wrong protocol id is associated data: refused.
        assert!(
            open_packet(&packet_key(), PROTOCOL_ID ^ 1, &pkt).is_none(),
            "{tag}"
        );
        // Every single-bit change after the prefix byte is refused (by the parser or by the AEAD). The prefix byte
        // selects the type and the sequence width, so a change there must not open under the original type either.
        for i in 0..wire.len() {
            for bit in 0..8 {
                let mut m = wire.clone();
                m[i] ^= 1 << bit;
                let opened = netcode::parse_encrypted(&m, receiver).ok().and_then(|p| {
                    open_packet(&packet_key(), PROTOCOL_ID, &p)
                        .map(|b| (p.packet_type, p.sequence, b.as_slice().to_vec()))
                });
                assert!(
                    opened.is_none(),
                    "{tag}: byte {i} bit {bit} still opens: {:?}",
                    opened.map(|(t, s, _)| (t, s))
                );
            }
        }
    }
}

#[test]
fn the_other_side_never_reads_a_packet_meant_for_one_side() {
    for (tag, ty, _, _, _, receiver) in encrypted_cases() {
        let other = match receiver {
            Receiver::Server => Receiver::Client,
            Receiver::Client => Receiver::Server,
        };
        let wire = vector(tag);
        let both = matches!(
            ty,
            PacketType::KeepAlive | PacketType::Payload | PacketType::Disconnect
        );
        assert_eq!(
            netcode::parse_encrypted(&wire, other).is_ok(),
            both,
            "{tag}: {other:?}"
        );
    }
}
