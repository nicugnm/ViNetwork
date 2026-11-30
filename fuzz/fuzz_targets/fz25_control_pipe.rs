// SPDX-License-Identifier: MIT OR Apache-2.0
//! FZ-25 (threat model §10, gate M1): the supervisor control pipes (`vn-server` `control`; ADR-0001 rev 4 §4 I5).
//!
//! The supervisor decodes what a possibly compromised child writes on its control socket, and a child decodes
//! the supervisor's messages. Oracle "fixed format only": `Msg::decode` is total, refuses anything above
//! `MAX_MESSAGE`, and accepts a byte string only if it is exactly the encoding of the message it decodes to
//! (decode∘encode is the identity: no trailing bytes, no alternative encodings); every decoded message re-encodes
//! and decodes to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vn_server::control::{MAX_MESSAGE, Msg};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Msg::decode(data) else {
        return;
    };
    if data.len() > MAX_MESSAGE {
        panic!("decoded a {} byte message above MAX_MESSAGE", data.len());
    }
    let enc = m.encode();
    if enc != data {
        panic!(
            "non-canonical control message accepted: {m:?}\n in: {:02x?}\nout: {:02x?}",
            &data[..data.len().min(64)],
            &enc[..enc.len().min(64)]
        );
    }
    match Msg::decode(&enc) {
        Ok(again) if again == m => {}
        other => panic!("re-decode differs: {other:?} vs {m:?}"),
    }
});
