// SPDX-License-Identifier: MIT OR Apache-2.0
//! The in-process bus (contracts §3.3 B4, B5).
//!
//! Two [`Bus`] endpoints in one process are joined by a pair of bounded channels that carry **encoded frames**:
//! every message is serialized by the sender and decoded and authorized by the receiver exactly as on the UDS bus
//! (`bus.serialize = always`). The receiver attaches the sender's [`PeerIdentity`] — the identity its certificate
//! would carry — so receiver-side authorization is identical. Identity does not protect against code in the same
//! address space; trust domains do (B4), which is why production runs every domain in its own child.
// TODO(M2): an owned-value fast path (B5 "in-process delivery moves owned values") behind the same API, enabled only
// after serialize-always parity is proven in CI (contracts §3.3 B5; ADR-0001 rev 4 §4 I5 cost gate).

use crate::identity::{ExpectedPeer, PeerIdentity, PeerRefused, admit_peer};
use crate::link::{Bus, Link};
use crate::transport::{Sink, Source, TransportKind};

/// Connects two buses of the same process. Returns `(a's link to b, b's link to a)`.
pub fn connect(a: &Bus, b: &Bus) -> Result<(Link, Link), PeerRefused> {
    connect_expect(a, b, &ExpectedPeer::any(), &ExpectedPeer::any())
}

/// Connects two buses, checking each side's expectation of the other (`a` expects `expect_b` and vice versa).
pub fn connect_expect(
    a: &Bus,
    b: &Bus,
    expect_b: &ExpectedPeer,
    expect_a: &ExpectedPeer,
) -> Result<(Link, Link), PeerRefused> {
    let id_a: PeerIdentity = *a.local();
    let id_b: PeerIdentity = *b.local();
    admit_peer(&id_a, &id_b, a.deny_list(), expect_b)?;
    admit_peer(&id_b, &id_a, b.deny_list(), expect_a)?;
    // Hand over each side's certificate key as the mTLS handshake would.
    if let Some(k) = b.local_key() {
        let _ = a.peer_keys().insert(id_b.node(), k);
    }
    if let Some(k) = a.local_key() {
        let _ = b.peer_keys().insert(id_a.node(), k);
    }
    let (tx_ab, rx_ab) = tokio::sync::mpsc::channel(a.config().wire_frames.max(1));
    let (tx_ba, rx_ba) = tokio::sync::mpsc::channel(b.config().wire_frames.max(1));
    let la = a.attach(
        id_b,
        TransportKind::InProcess,
        Sink::Channel(tx_ab),
        Source::Channel {
            rx: rx_ba,
            max_frame_len: a.config().max_frame_len,
        },
    );
    let lb = b.attach(
        id_a,
        TransportKind::InProcess,
        Sink::Channel(tx_ba),
        Source::Channel {
            rx: rx_ab,
            max_frame_len: b.config().max_frame_len,
        },
    );
    Ok((la, lb))
}
