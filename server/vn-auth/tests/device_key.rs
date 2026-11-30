// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `device-key` provider end to end (contracts §5.20 J1): a client keypair signs the `auth` challenge (nonce ‖
//! WorldId ‖ resume key); the proof can be neither replayed nor re-bound.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::{Client, WORLD, build};
use ed25519_dalek::Signer;
use vn_auth::identity::{IdentityError, device_key_message};
use vn_auth::{Denial, JoinOutcome};
use vn_types::WorldId;

fn denied(o: JoinOutcome) -> Denial {
    match o {
        JoinOutcome::Denied(d) => d,
        JoinOutcome::Admitted(g) => panic!("admitted {:?}", g.session),
    }
}

#[tokio::test]
async fn a_device_key_join_is_admitted_and_keeps_its_player_id() {
    let (svc, _) = build(|_| {}, None);
    let mut a = Client::new(1, 2);
    let g1 = a.join(&svc).await;
    assert!(g1.first_join);
    assert!(svc.open_token(&g1.token.bytes[..]).is_ok());
    // Same device key, new resume key: same PlayerId, not a first join.
    let mut a2 = Client::new(1, 3);
    let g2 = a2.join(&svc).await;
    assert_eq!(g2.player, g1.player);
    assert!(!g2.first_join);
    // Another device: another PlayerId.
    let mut b = Client::new(4, 5);
    assert_ne!(b.join(&svc).await.player, g1.player);
}

#[tokio::test]
async fn a_replayed_challenge_is_refused() {
    let (svc, _) = build(|_| {}, None);
    let c = Client::new(1, 2);
    let req = c.join_request(svc.nonce().unwrap());
    assert!(matches!(
        svc.join(req.clone(), None).await,
        JoinOutcome::Admitted(_)
    ));
    assert!(matches!(
        denied(svc.join(req, None).await),
        Denial::Nonce(_)
    ));
}

/// A compromised `front` sees the proof and tries to bind its own resume key to the victim's identity (T5): the
/// signature covers the resume key, so the identity check fails.
#[tokio::test]
async fn a_proof_cannot_be_rebound_to_another_resume_key() {
    let (svc, _) = build(|_| {}, None);
    let c = Client::new(1, 2);
    let mut req = c.join_request(svc.nonce().unwrap());
    req.resume_key = common::key(66).verifying_key().to_bytes();
    assert_eq!(
        denied(svc.join(req, None).await),
        Denial::Identity(IdentityError::Invalid)
    );
}

#[tokio::test]
async fn proofs_for_another_world_nonce_or_signer_are_refused() {
    let (svc, _) = build(|_| {}, None);
    let c = Client::new(1, 2);
    let nonce = svc.nonce().unwrap();
    let rk = c.resume.verifying_key().to_bytes();
    // Signed for another world.
    let msg = device_key_message(&nonce, WorldId::new(WORLD.get() + 1), &rk);
    let mut req = c.join_request(nonce);
    req.proof[32..].copy_from_slice(&c.device.sign(&msg).to_bytes());
    assert_eq!(
        denied(svc.join(req, None).await),
        Denial::Identity(IdentityError::Invalid)
    );
    // Signed over another (outstanding) nonce.
    let n1 = svc.nonce().unwrap();
    let n2 = svc.nonce().unwrap();
    let mut req = c.join_request(n2);
    req.nonce = n1;
    assert_eq!(
        denied(svc.join(req, None).await),
        Denial::Identity(IdentityError::Invalid)
    );
    // Claims one device key, signed by another.
    let mut req = c.join_request(svc.nonce().unwrap());
    let impostor = common::key(9);
    let msg = device_key_message(&req.nonce, WORLD, &req.resume_key);
    req.proof[32..].copy_from_slice(&impostor.sign(&msg).to_bytes());
    assert_eq!(
        denied(svc.join(req, None).await),
        Denial::Identity(IdentityError::Invalid)
    );
}

#[tokio::test]
async fn a_resume_nonce_does_not_satisfy_a_join() {
    let (svc, _) = build(|_| {}, None);
    let c = Client::new(1, 2);
    let req = c.join_request(svc.resume_nonce().unwrap());
    assert!(matches!(
        denied(svc.join(req, None).await),
        Denial::Nonce(_)
    ));
}
