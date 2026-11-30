// SPDX-License-Identifier: MIT OR Apache-2.0
//! Proof-of-possession resume (contracts §5.7 T5; ADR-0002 §D3; threat model F-2, T-34, TMR-6) and the session
//! lifecycle (T4secu-4, T4code-21): sessions end, linger, resume to another gateway, and never pile up.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::{Client, build, key};
use ed25519_dalek::Signer;
use vn_auth::resume::resume_message;
use vn_auth::session::ResumeRefusal;
use vn_auth::{
    Denial, EvictionReason, GatewayId, JoinOutcome, ResumeDenial, ResumeOutcome, SessionEffect,
    SessionStatus,
};

const GW1: GatewayId = GatewayId(11);
const GW2: GatewayId = GatewayId(12);

fn refused(o: ResumeOutcome) -> ResumeDenial {
    match o {
        ResumeOutcome::Denied(d) => d,
        ResumeOutcome::Resumed(g) => panic!("resumed {:?}", g.session),
    }
}

fn records(fx: &[SessionEffect]) -> Vec<(u64, SessionStatus)> {
    fx.iter()
        .filter_map(|e| match e {
            SessionEffect::Record(c) => Some((c.session.get(), c.status)),
            SessionEffect::Evict(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn resume_after_disconnect_gives_a_fresh_token_for_the_same_session() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    let bound = svc
        .session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    assert_eq!(bound.record.status, SessionStatus::Active);
    assert!(svc.session_closed(g.session, GW1));
    assert_eq!(
        records(&svc.drain_effects()),
        vec![(g.session.get(), SessionStatus::Linger)]
    );
    let r = c.resume(&svc, 3);
    assert_eq!(r.session, g.session, "same SessionId");
    assert_eq!(r.player, g.player);
    let opened = svc.open_token(&r.token.bytes[..]).unwrap();
    assert_eq!(opened.user.session, g.session);
    // The old token's MAC no longer binds; the new one binds on another gateway.
    assert!(
        svc.session_bind(g.session, GW2, &g.token.mac, common::BUILD)
            .is_err()
    );
    assert_eq!(
        svc.session_bind(g.session, GW2, &r.token.mac, common::BUILD)
            .unwrap()
            .player,
        g.player
    );
    assert_eq!(svc.bound_gateway(g.session), Some(GW2));
    // And the client can resume again with the next key (keys rotate on every resume).
    svc.session_closed(g.session, GW2);
    let r2 = c.resume(&svc, 4);
    assert_eq!(r2.session, g.session);
}

/// The resume-proof negative test (contracts §6 M2): every replay or substitution a compromised `front` could
/// attempt with what it saw fails.
#[tokio::test]
async fn pop_resume_replay_attempts_all_fail() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    svc.session_closed(g.session, GW1);
    let next = key(3);
    let captured = c.resume_request(svc.resume_nonce().unwrap(), &next);

    // 1. Swap the next key for the attacker's: the signature covers it.
    let mut swapped = captured.clone();
    swapped.next_key = key(66).verifying_key().to_bytes();
    assert_eq!(refused(svc.resume(swapped)), ResumeDenial::Signature);

    // 2. Sign with a key the attacker holds: not the session's resume key.
    let mut forged = captured.clone();
    forged.nonce = svc.resume_nonce().unwrap();
    let msg = resume_message(&c.ticket_id, common::WORLD, &forged.nonce, &forged.next_key);
    forged.signature = key(66).sign(&msg).to_bytes();
    assert_eq!(refused(svc.resume(forged)), ResumeDenial::Signature);

    // 3. Re-use the captured signature with a fresh nonce: the signature covers the nonce.
    let mut renonced = captured.clone();
    renonced.nonce = svc.resume_nonce().unwrap();
    assert_eq!(refused(svc.resume(renonced)), ResumeDenial::Signature);

    // 4. The tampered attempt in step 1 spent the nonce it carried (availability only: `front` could drop the
    //    request anyway), so the captured request itself is now refused ...
    assert!(matches!(
        refused(svc.resume(captured.clone())),
        ResumeDenial::Nonce(_)
    ));
    // ... but the ticket survived every failed attempt: the client retries with a fresh nonce and resumes.
    let honest = c.resume_request(svc.resume_nonce().unwrap(), &next);
    let ResumeOutcome::Resumed(r) = svc.resume(honest.clone()) else {
        panic!("honest resume refused");
    };
    assert_eq!(r.session, g.session);

    // 5. Replay the honest request byte for byte: the nonce is spent.
    assert!(matches!(
        refused(svc.resume(honest)),
        ResumeDenial::Nonce(_)
    ));

    // 6. Replay the old ticket with a fresh nonce, correctly signed by the old key (an attacker who also stole the
    //    old resume key, or a confused client): the ticket is single use.
    let mut old = captured.clone();
    old.nonce = svc.resume_nonce().unwrap();
    old.next_key = key(77).verifying_key().to_bytes();
    let msg = resume_message(&c.ticket_id, common::WORLD, &old.nonce, &old.next_key);
    old.signature = c.resume.sign(&msg).to_bytes();
    assert_eq!(
        refused(svc.resume(old)),
        ResumeDenial::Session(ResumeRefusal::NotResumable)
    );
    // Once the new token binds, the old ticket is still spent.
    svc.session_bind(g.session, GW2, &r.token.mac, common::BUILD)
        .unwrap();
    let mut old = captured;
    old.nonce = svc.resume_nonce().unwrap();
    old.next_key = key(78).verifying_key().to_bytes();
    let msg = resume_message(&c.ticket_id, common::WORLD, &old.nonce, &old.next_key);
    old.signature = c.resume.sign(&msg).to_bytes();
    assert_eq!(
        refused(svc.resume(old)),
        ResumeDenial::Session(ResumeRefusal::TicketSpent)
    );
    assert_eq!(ResumeDenial::Signature.wire_reason(), "refused");
}

#[tokio::test]
async fn nonces_tickets_and_keys_are_checked() {
    let (svc, clock) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    // A join nonce does not satisfy a resume.
    let req = c.resume_request(svc.nonce().unwrap(), &key(3));
    assert!(matches!(refused(svc.resume(req)), ResumeDenial::Nonce(_)));
    // A tampered ticket.
    let mut req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    req.ticket[50] ^= 1;
    assert!(matches!(refused(svc.resume(req)), ResumeDenial::Ticket(_)));
    // A truncated ticket, a weak or unchanged next key.
    let mut req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    req.ticket.pop();
    assert!(matches!(
        refused(svc.resume(req)),
        ResumeDenial::BadRequest(_)
    ));
    let mut req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    let mut weak = [0u8; 32];
    weak[0] = 1;
    req.next_key = weak;
    assert!(matches!(
        refused(svc.resume(req)),
        ResumeDenial::BadRequest(_)
    ));
    let same = c.resume.clone();
    let req = c.resume_request(svc.resume_nonce().unwrap(), &same);
    assert!(matches!(
        refused(svc.resume(req)),
        ResumeDenial::BadRequest(_)
    ));
    // A ticket from another world's auth.
    let (other, _) = build(|cfg| cfg.world = vn_types::WorldId::new(1), None);
    let req = c.resume_request(other.resume_nonce().unwrap(), &key(3));
    assert!(matches!(
        refused(other.resume(req)),
        ResumeDenial::Ticket(_)
    ));
    // An expired ticket (24 h).
    clock.advance(Duration::from_secs(24 * 3600));
    let req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    assert!(matches!(
        refused(svc.resume(req)),
        ResumeDenial::Ticket(vn_auth::resume::TicketError::Expired)
    ));
}

#[tokio::test]
async fn resuming_an_active_session_evicts_its_old_gateway() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    let _ = c.resume(&svc, 3);
    let fx = svc.drain_effects();
    assert!(fx.contains(&SessionEffect::Evict(vn_auth::Eviction {
        session: g.session,
        gateway: GW1,
        reason: EvictionReason::Resumed,
    })));
    assert_eq!(records(&fx), vec![(g.session.get(), SessionStatus::Linger)]);
    assert_eq!(
        svc.bound_gateway(g.session),
        None,
        "GW1's inputs are no longer accepted"
    );
}

/// TMR-6 runbook: when `front` is suspect, the resume-ticket key is revoked and every outstanding ticket is void.
#[tokio::test]
async fn revoking_the_resume_ticket_key_voids_outstanding_tickets() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    svc.revoke_resume_tickets().unwrap();
    let req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    assert_eq!(
        refused(svc.resume(req)),
        ResumeDenial::Ticket(vn_auth::resume::TicketError::UnknownKey)
    );
    // A fresh /join works and its ticket resumes.
    let mut c2 = Client::new(1, 5);
    let g2 = c2.join(&svc).await;
    svc.session_bind(g2.session, GW1, &g2.token.mac, common::BUILD)
        .unwrap();
    assert_eq!(c2.resume(&svc, 6).session, g2.session);
}

#[tokio::test]
async fn daily_ticket_key_rotation_keeps_outstanding_tickets_valid() {
    let (svc, clock) = build(|cfg| cfg.gateway_ttl = None, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    // 23 h later the client resumes (fresh 24 h ticket), then the daily rotation happens.
    clock.advance(Duration::from_secs(23 * 3600));
    let r = c.resume(&svc, 3);
    svc.session_bind(g.session, GW2, &r.token.mac, common::BUILD)
        .unwrap();
    clock.advance(Duration::from_secs(3600));
    let report = svc.tick();
    assert!(
        report
            .resume_rotation
            .iter()
            .any(|e| matches!(e, vn_auth::keys::RotationEvent::Activated(_))),
        "{:?}",
        report.resume_rotation
    );
    assert_eq!(
        c.resume(&svc, 4).session,
        g.session,
        "overlap keeps the ticket valid"
    );
}

#[tokio::test]
async fn lingering_ends_and_then_resume_and_bind_are_refused() {
    let (svc, clock) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    svc.gateway_seen(GW1);
    svc.session_closed(g.session, GW1);
    svc.drain_effects();
    clock.advance(Duration::from_secs(29));
    assert_eq!(svc.tick().expired, 0);
    clock.advance(Duration::from_secs(1));
    assert_eq!(svc.tick().expired, 1);
    assert_eq!(
        records(&svc.drain_effects()),
        vec![(g.session.get(), SessionStatus::Closed)]
    );
    let req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    assert_eq!(
        refused(svc.resume(req)),
        ResumeDenial::Session(ResumeRefusal::NoSession)
    );
    assert_eq!(svc.load().0, 0, "the capacity slot is free");
}

#[tokio::test]
async fn a_kicked_session_cannot_resume() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    assert!(svc.kick(g.session));
    let req = c.resume_request(svc.resume_nonce().unwrap(), &key(3));
    assert_eq!(
        refused(svc.resume(req)),
        ResumeDenial::Session(ResumeRefusal::NoSession)
    );
}

/// T4secu-4 regression: sessions must end. Before the fix `auth`'s table only grew (SessionClosed was dropped and
/// no session ever ended), so a world with room for 3 sessions refused the 4th join forever.
#[tokio::test]
async fn closed_sessions_free_their_rows_so_the_table_never_fills() {
    let (svc, clock) = build(
        |cfg| {
            cfg.max_sessions = 3;
            cfg.capacity.max_players = 3;
            cfg.issuance.joins_per_account = 1_000;
            cfg.issuance.joins_per_ip = 1_000;
        },
        None,
    );
    for round in 0..10u8 {
        let mut c = Client::new(100 + round, 2);
        let g = c.join(&svc).await;
        svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
            .unwrap();
        svc.gateway_seen(GW1);
        assert!(svc.session_closed(g.session, GW1));
        clock.advance(Duration::from_secs(31));
        svc.gateway_seen(GW1);
        svc.tick();
    }
    assert_eq!(svc.session_count(), 0);
    assert_eq!(svc.load().0, 0);
}

/// T4secu-4: a token that is never used does not hold a row or a slot forever.
#[tokio::test]
async fn an_unused_token_frees_its_session_after_the_bind_deadline() {
    let (svc, clock) = build(|cfg| cfg.capacity.max_players = 1, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    let mut other = Client::new(3, 4);
    let req = other.join_request(svc.nonce().unwrap());
    assert_eq!(
        match svc.join(req, None).await {
            JoinOutcome::Denied(d) => d.wire_reason(),
            JoinOutcome::Admitted(_) => "admitted",
        },
        "world_full"
    );
    clock.advance(Duration::from_secs(41)); // token 30 s + bind grace 10 s
    assert_eq!(svc.tick().expired, 1);
    assert!(
        svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
            .is_err(),
        "too late"
    );
    other.join(&svc).await;
    // Unbound sessions were never published, so nothing is published for them.
    assert!(svc.drain_effects().is_empty());
}

/// T4code-21 regression: a session bound to a gateway that died must be able to move to the restarted gateway
/// (another NodeId). Before the fix nothing ever released it.
#[tokio::test]
async fn sessions_of_a_lost_gateway_linger_and_resume_onto_its_replacement() {
    let (svc, _) = build(|_| {}, None);
    let mut c = Client::new(1, 2);
    let g = c.join(&svc).await;
    svc.session_bind(g.session, GW1, &g.token.mac, common::BUILD)
        .unwrap();
    assert_eq!(svc.gateway_lost(GW1), 1);
    assert_eq!(
        records(&svc.drain_effects()),
        vec![(g.session.get(), SessionStatus::Linger)]
    );
    let r = c.resume(&svc, 3);
    let replacement = GatewayId(99);
    assert!(
        svc.session_bind(g.session, replacement, &r.token.mac, common::BUILD)
            .is_ok()
    );
    assert_eq!(svc.bound_gateway(g.session), Some(replacement));
}

#[tokio::test]
async fn gateway_liveness_backstop_and_reconcile() {
    let (svc, clock) = build(|_| {}, None);
    let mut a = Client::new(1, 2);
    let mut b = Client::new(3, 4);
    let ga = a.join(&svc).await;
    let gb = b.join(&svc).await;
    svc.session_bind(ga.session, GW1, &ga.token.mac, common::BUILD)
        .unwrap();
    svc.session_bind(gb.session, GW2, &gb.token.mac, common::BUILD)
        .unwrap();
    // GW2 reports it no longer has b's session (its SessionClosed was lost).
    let live: HashSet<_> = HashSet::new();
    assert_eq!(svc.gateway_sessions(GW2, &live), 1);
    // GW1 goes silent: after its TTL its sessions linger.
    clock.advance(Duration::from_secs(31));
    svc.gateway_seen(GW2);
    let report = svc.tick();
    assert_eq!(report.gateways_lost, vec![GW1]);
    assert_eq!(svc.bound_gateway(ga.session), None);
    // A gateway can only close its own sessions.
    let mut c = Client::new(5, 6);
    let gc = c.join(&svc).await;
    svc.session_bind(gc.session, GW2, &gc.token.mac, common::BUILD)
        .unwrap();
    assert!(!svc.session_closed(gc.session, GW1));
    assert_eq!(svc.bound_gateway(gc.session), Some(GW2));
}

#[tokio::test]
async fn a_newer_join_supersedes_the_accounts_oldest_session() {
    let (svc, _) = build(|cfg| cfg.max_sessions_per_account = 1, None);
    let mut first = Client::new(1, 2);
    let g1 = first.join(&svc).await;
    svc.session_bind(g1.session, GW1, &g1.token.mac, common::BUILD)
        .unwrap();
    // The same device key joins again (another PC with the same identity, or a crash and rejoin).
    let mut again = Client::new(1, 3);
    let g2 = again.join(&svc).await;
    let fx = svc.drain_effects();
    assert!(fx.contains(&SessionEffect::Evict(vn_auth::Eviction {
        session: g1.session,
        gateway: GW1,
        reason: EvictionReason::Superseded,
    })));
    assert_eq!(
        records(&fx),
        vec![(g1.session.get(), SessionStatus::Closed)]
    );
    assert_eq!(svc.session_count(), 1);
    assert!(
        svc.session_bind(g2.session, GW1, &g2.token.mac, common::BUILD)
            .is_ok()
    );
    // The superseded session's ticket no longer resumes.
    let req = first.resume_request(svc.resume_nonce().unwrap(), &key(9));
    assert_eq!(
        refused(svc.resume(req)),
        ResumeDenial::Session(ResumeRefusal::NoSession)
    );
    let _ = Denial::Unavailable;
}
