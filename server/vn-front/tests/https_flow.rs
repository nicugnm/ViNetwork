// SPDX-License-Identifier: MIT OR Apache-2.0
//! `/join` and `/resume` end to end over real HTTPS (contracts §5.7 T5, §5.20 J1-J4; ADR-0002 §D3): a real `front`
//! forwarding to a real `auth`. Covers admission, SessionClosed → linger → proof-of-possession resume onto another
//! gateway, every replay or substitution a compromised `front` could try with what it saw (the M2 resume-proof
//! negative test, TMR-6), deferral answered at login by polling, `world_full` with a retry hint, and the runbook
//! revocation of resume tickets.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Player, auth, b64, front_api, key, relaxed, unb64};
use http::StatusCode;
use serde_json::json;
use vn_auth::hook::{ConnectionHook, HookDecision, HookError, HookRequest, Message, PendingJoin};
use vn_auth::identity::BoxFuture;
use vn_auth::netcode::ConnectToken;
use vn_auth::session::GatewayId;
use vn_types::SessionId;

const GW1: GatewayId = GatewayId(11);
const GW2: GatewayId = GatewayId(12);

fn mac_of(token: &[u8]) -> [u8; 16] {
    ConnectToken::read(token).unwrap().private_mac()
}

#[tokio::test]
async fn join_then_session_closed_then_pop_resume_onto_another_gateway() {
    let (svc, clock) = auth(|_| {}, None);
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let mut p = Player::new(1, 2);
    let joined = p.join(&mut c).await;
    // The connect token is the real netcode token for this session.
    let token = unb64(&joined.body["connect_token"]);
    assert_eq!(token.len(), 2048);
    let opened = svc.open_token(&token).unwrap();
    assert_eq!(opened.user.session.get(), p.session);
    let session = SessionId::new(p.session).unwrap();
    assert_eq!(
        joined.body["player"].as_u64().unwrap(),
        svc.session_bind(session, GW1, &mac_of(&token), common::BUILD)
            .unwrap()
            .player
            .get()
    );
    // The gateway reports SessionClosed: the session lingers (it is not forgotten, and not yet closed).
    assert!(svc.session_closed(session, GW1));
    assert_eq!(svc.bound_gateway(session), None);
    clock.advance(Duration::from_secs(5));
    // Proof-of-possession resume: fresh nonce, signature by the current resume key over the next key.
    let n = c.nonce("/v1/resume/nonce").await;
    let next = key(3);
    let r = c.post("/v1/resume", &p.resume_body(&n, &next)).await;
    assert_eq!(r.status, StatusCode::OK, "{r:?}");
    assert_eq!(r.body["status"], "resumed");
    assert_eq!(
        r.body["session"].as_u64(),
        Some(p.session),
        "same SessionId"
    );
    assert_eq!(r.body["player"], joined.body["player"]);
    let fresh = unb64(&r.body["connect_token"]);
    assert_ne!(fresh, token, "a fresh connect token");
    p.adopt(&r.body, Some(next));
    // The old token no longer binds; the fresh one binds on the replacement gateway.
    assert!(
        svc.session_bind(session, GW2, &mac_of(&token), common::BUILD)
            .is_err()
    );
    svc.session_bind(session, GW2, &mac_of(&fresh), common::BUILD)
        .unwrap();
    assert_eq!(svc.bound_gateway(session), Some(GW2));
    // Keys rotate on every resume: the client resumes again with the next key.
    svc.session_closed(session, GW2);
    let n = c.nonce("/v1/resume/nonce").await;
    let r = c.post("/v1/resume", &p.resume_body(&n, &key(4))).await;
    assert_eq!(r.status, StatusCode::OK, "{r:?}");
}

#[tokio::test]
async fn pop_resume_replays_and_substitutions_seen_at_front_all_fail() {
    let (svc, _clock) = auth(|_| {}, None);
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let mut p = Player::new(1, 2);
    // Everything a compromised `front` sees: the join body, the resume body, and both answers.
    let n0 = c.nonce("/v1/join/nonce").await;
    let seen_join = p.join_body(&n0);
    let joined = c.post("/v1/join", &seen_join).await;
    assert_eq!(joined.status, StatusCode::OK, "{joined:?}");
    p.adopt(&joined.body, None);
    let session = SessionId::new(p.session).unwrap();
    svc.session_bind(
        session,
        GW1,
        &mac_of(&unb64(&joined.body["connect_token"])),
        common::BUILD,
    )
    .unwrap();
    svc.session_closed(session, GW1);

    let n1 = c.nonce("/v1/resume/nonce").await;
    let rk1 = key(3);
    let seen_resume = p.resume_body(&n1, &rk1);
    let ok = c.post("/v1/resume", &seen_resume).await;
    assert_eq!(ok.status, StatusCode::OK, "{ok:?}");
    let old_ticket = p.ticket.clone();
    p.adopt(&ok.body, Some(rk1));
    // The client reconnects through another gateway and later drops again, so the session is resumable (LINGER)
    // while the attacker tries: every refusal below is the proof's, not the session phase's.
    svc.session_bind(
        session,
        GW2,
        &mac_of(&unb64(&ok.body["connect_token"])),
        common::BUILD,
    )
    .unwrap();
    svc.session_closed(session, GW2);

    // 1. Replaying the exact resume body: the nonce is single use.
    let r = c.post("/v1/resume", &seen_resume).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "nonce");

    // 2. The same body with a fresh nonce the attacker fetched: the signature covers the nonce.
    let n2 = c.nonce("/v1/resume/nonce").await;
    let mut fresh_nonce = seen_resume.clone();
    fresh_nonce["nonce"] = json!(b64(&n2));
    let r = c.post("/v1/resume", &fresh_nonce).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "refused");

    // 3. Substituting the attacker's own next key under the client's signature.
    let attacker = key(66);
    let n3 = c.nonce("/v1/resume/nonce").await;
    let mut swapped = p.resume_body(&n3, &key(5));
    swapped["next_key"] = json!(b64(&attacker.verifying_key().to_bytes()));
    let r = c.post("/v1/resume", &swapped).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "refused");

    // 4. The spent ticket, signed by a key the attacker owns.
    let mut thief = Player::new(66, 66);
    thief.ticket = old_ticket;
    thief.ticket_id = unb64(&joined.body["ticket_id"]).try_into().unwrap();
    let n4 = c.nonce("/v1/resume/nonce").await;
    let r = c
        .post("/v1/resume", &thief.resume_body(&n4, &key(67)))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");

    // 5. The current ticket (it passed through `front` in the answer) signed by the attacker's key: no
    //    possession of the resume key, no resume (TMR-6: nothing to take over after cleanup).
    let mut thief = Player::new(66, 66);
    thief.ticket = p.ticket.clone();
    thief.ticket_id = p.ticket_id;
    let n5 = c.nonce("/v1/resume/nonce").await;
    let r = c
        .post("/v1/resume", &thief.resume_body(&n5, &key(68)))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");

    // 6. A join nonce never satisfies a resume.
    let nj = c.nonce("/v1/join/nonce").await;
    let r = c.post("/v1/resume", &p.resume_body(&nj, &key(7))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "nonce");

    // 7. Replaying the join body seen at `front`: its nonce is spent; with a fresh nonce, or re-bound to the
    //    attacker's resume key, the identity proof no longer verifies (J1).
    let r = c.post("/v1/join", &seen_join).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "nonce");
    let nj2 = c.nonce("/v1/join/nonce").await;
    let mut renonced = seen_join.clone();
    renonced["nonce"] = json!(b64(&nj2));
    let r = c.post("/v1/join", &renonced).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "identity");
    let nj3 = c.nonce("/v1/join/nonce").await;
    let mut rebound = seen_join.clone();
    rebound["nonce"] = json!(b64(&nj3));
    rebound["resume_key"] = json!(b64(&attacker.verifying_key().to_bytes()));
    let r = c.post("/v1/join", &rebound).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "identity");

    // The legitimate client still resumes: none of the attempts burnt its ticket.
    let n = c.nonce("/v1/resume/nonce").await;
    let r = c.post("/v1/resume", &p.resume_body(&n, &key(8))).await;
    assert_eq!(r.status, StatusCode::OK, "{r:?}");
    assert_eq!(r.body["session"].as_u64(), Some(p.session));
}

#[tokio::test]
async fn revoking_the_resume_ticket_key_voids_outstanding_tickets_over_https() {
    let (svc, _clock) = auth(|_| {}, None);
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let mut p = Player::new(1, 2);
    let joined = p.join(&mut c).await;
    let session = SessionId::new(p.session).unwrap();
    svc.session_bind(
        session,
        GW1,
        &mac_of(&unb64(&joined.body["connect_token"])),
        common::BUILD,
    )
    .unwrap();
    svc.session_closed(session, GW1);
    // Runbook: `front` is suspect (TMR-6).
    svc.revoke_resume_tickets().unwrap();
    let n = c.nonce("/v1/resume/nonce").await;
    let r = c.post("/v1/resume", &p.resume_body(&n, &key(3))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "refused");
    // The client goes through `/join` again.
    let mut again = Player::new(1, 9);
    again.join(&mut c).await;
}

/// Defers with a message, updates it, then answers.
struct Deferring {
    step: Duration,
    answer: HookDecision,
}

impl ConnectionHook for Deferring {
    fn on_request(
        &self,
        _req: HookRequest,
        join: PendingJoin,
    ) -> BoxFuture<'static, Result<HookDecision, HookError>> {
        let (step, answer) = (self.step, self.answer.clone());
        Box::pin(async move {
            join.defer(Message::text("Checking the whitelist"));
            tokio::time::sleep(step).await;
            join.update(Message::text("Almost there"));
            tokio::time::sleep(step).await;
            Ok(answer)
        })
    }
}

#[tokio::test]
async fn a_deferred_join_answers_pending_at_login_then_admits_by_polling() {
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        step: Duration::from_millis(700),
        answer: HookDecision::Accept,
    });
    let (svc, _clock) = auth(|_| {}, Some(hook));
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let mut p = Player::new(1, 2);
    let n = c.nonce("/v1/join/nonce").await;
    let r = c.post("/v1/join", &p.join_body(&n)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{r:?}");
    assert_eq!(r.body["status"], "pending");
    assert_eq!(r.body["progress"]["kind"], "deferred");
    assert_eq!(r.body["progress"]["message"], "Checking the whitelist");
    let join_id = r.body["join_id"].clone();
    assert_eq!(unb64(&join_id).len(), 16);
    // Polls return on a change: the updated message, then the admission.
    let mut messages = Vec::new();
    let admitted = loop {
        let r = c
            .post("/v1/join/poll", &json!({ "join_id": join_id }))
            .await;
        match r.status {
            StatusCode::ACCEPTED => {
                if let Some(m) = r.body["progress"]["message"].as_str() {
                    messages.push(m.to_owned());
                }
            }
            StatusCode::OK => break r,
            s => panic!("unexpected {s}: {r:?}"),
        }
        assert!(messages.len() < 20, "never admitted");
    };
    assert!(messages.iter().any(|m| m == "Almost there"), "{messages:?}");
    assert_eq!(admitted.body["status"], "admitted");
    p.adopt(&admitted.body, None);
    assert!(
        svc.open_token(&unb64(&admitted.body["connect_token"]))
            .is_ok()
    );
    // Collected once: the id is a single-use bearer secret.
    let r = c
        .post("/v1/join/poll", &json!({ "join_id": join_id }))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{r:?}");
    assert_eq!(r.body["reason"], "unknown_join");
}

#[tokio::test]
async fn a_deferred_join_can_end_in_the_owners_denial_message() {
    let hook: Arc<dyn ConnectionHook> = Arc::new(Deferring {
        step: Duration::from_millis(300),
        answer: HookDecision::Deny(Message::text("Whitelist only")),
    });
    let (svc, _clock) = auth(|_| {}, Some(hook));
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let p = Player::new(1, 2);
    let n = c.nonce("/v1/join/nonce").await;
    let r = c.post("/v1/join", &p.join_body(&n)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{r:?}");
    let join_id = r.body["join_id"].clone();
    let denied = loop {
        let r = c
            .post("/v1/join/poll", &json!({ "join_id": join_id }))
            .await;
        if r.status != StatusCode::ACCEPTED {
            break r;
        }
    };
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{denied:?}");
    assert_eq!(denied.body["reason"], "denied");
    assert_eq!(denied.body["message"], "Whitelist only");
    assert_eq!(svc.load(), (0, 0, 0), "the slot was released");
}

#[tokio::test]
async fn a_full_world_answers_world_full_with_a_retry_hint() {
    let (svc, _clock) = auth(
        |c| {
            c.capacity.max_players = 1;
            c.capacity.retry_after = Duration::from_millis(14_500);
        },
        None,
    );
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    Player::new(1, 2).join(&mut c).await;
    let second = Player::new(3, 4);
    let n = c.nonce("/v1/join/nonce").await;
    let r = c.post("/v1/join", &second.join_body(&n)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{r:?}");
    assert_eq!(r.body["reason"], "world_full");
    assert_eq!(r.body["retry_after_ms"], 14_500);
    assert_eq!(
        r.headers.get(http::header::RETRY_AFTER).unwrap(),
        "15",
        "rounded up to whole seconds"
    );
}

#[tokio::test]
async fn unknown_join_ids_and_spent_join_nonces_are_refused() {
    let (svc, _clock) = auth(|_| {}, None);
    let h = Harness::with_auth(relaxed(), front_api(&svc)).await;
    let mut c = h.connect().await;
    let r = c
        .post("/v1/join/poll", &json!({ "join_id": b64(&[7; 16]) }))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{r:?}");
    let p = Player::new(1, 2);
    let n = c.nonce("/v1/join/nonce").await;
    let body = p.join_body(&n);
    assert_eq!(c.post("/v1/join", &body).await.status, StatusCode::OK);
    let r = c.post("/v1/join", &body).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{r:?}");
    assert_eq!(r.body["reason"], "nonce");
    // Responses are never cached and never sniffed.
    assert_eq!(
        r.headers.get(http::header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        r.headers.get(http::header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert!(
        r.headers
            .get(http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}
