// SPDX-License-Identifier: MIT OR Apache-2.0
//! The HTTPS wire API: strict JSON request bodies parsed into [`crate::upstream`] values, and JSON responses.
//!
//! Parsing is total and bounded: the body is already capped by the server; every object refuses unknown and
//! duplicate fields; binary fields are strict base64url without padding with exact (or capped) decoded lengths;
//! strings are checked for length and character set. Nothing here panics on hostile input (fuzz target FZ-16).

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::upstream::{
    Admission, ForwardedJoin, ForwardedResume, IssuedNonce, JoinReply, Progress, Refusal,
    ResumeReply,
};

/// Longest provider id (mirrors `auth`'s bound).
pub const MAX_PROVIDER: usize = 64;
/// Largest decoded proof (mirrors `auth`'s 8 KiB bound).
pub const MAX_PROOF: usize = 8 * 1024;
/// Longest client build string.
pub const MAX_BUILD: usize = 64;
/// Largest decoded resume ticket accepted for forwarding (`auth` checks the exact length).
pub const MAX_TICKET: usize = 256;
/// Suggested poll interval when a reply is pending (ms) `[INVENTED]`.
pub const POLL_AFTER_MS: u64 = 1000;

/// Why a request body was refused (always HTTP 400 with `reason: "bad_request"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("bad request: {0}")]
pub struct ApiError(pub &'static str);

fn b64_exact<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N], ApiError> {
    if s.len() > N.div_ceil(3).saturating_mul(4) {
        return Err(ApiError(what));
    }
    let v = URL_SAFE_NO_PAD.decode(s).map_err(|_| ApiError(what))?;
    v.try_into().map_err(|_| ApiError(what))
}

fn b64_capped(s: &str, max: usize, what: &'static str) -> Result<Vec<u8>, ApiError> {
    if s.len() > max.div_ceil(3).saturating_mul(4) {
        return Err(ApiError(what));
    }
    let v = URL_SAFE_NO_PAD.decode(s).map_err(|_| ApiError(what))?;
    if v.is_empty() || v.len() > max {
        return Err(ApiError(what));
    }
    Ok(v)
}

/// base64url without padding.
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinBody {
    provider: String,
    proof: String,
    nonce: String,
    resume_key: String,
    build: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PollBody {
    join_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeBody {
    ticket: String,
    next_key: String,
    nonce: String,
    signature: String,
}

fn valid_provider(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PROVIDER
        && p.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

fn valid_build(b: &str) -> bool {
    !b.is_empty() && b.len() <= MAX_BUILD && b.bytes().all(|c| c.is_ascii_graphic())
}

/// Parses a `POST /v1/join` body.
pub fn parse_join(body: &[u8]) -> Result<ForwardedJoin, ApiError> {
    let b: JoinBody = serde_json::from_slice(body).map_err(|_| ApiError("join body"))?;
    if !valid_provider(&b.provider) {
        return Err(ApiError("provider"));
    }
    if !valid_build(&b.build) {
        return Err(ApiError("build"));
    }
    Ok(ForwardedJoin {
        proof: b64_capped(&b.proof, MAX_PROOF, "proof")?,
        nonce: b64_exact::<32>(&b.nonce, "nonce")?,
        resume_key: b64_exact::<32>(&b.resume_key, "resume_key")?,
        provider: b.provider,
        build: b.build,
    })
}

/// Parses a `POST /v1/join/poll` body.
pub fn parse_poll(body: &[u8]) -> Result<[u8; 16], ApiError> {
    let b: PollBody = serde_json::from_slice(body).map_err(|_| ApiError("poll body"))?;
    b64_exact::<16>(&b.join_id, "join_id")
}

/// Parses a `POST /v1/resume` body.
pub fn parse_resume(body: &[u8]) -> Result<ForwardedResume, ApiError> {
    let b: ResumeBody = serde_json::from_slice(body).map_err(|_| ApiError("resume body"))?;
    Ok(ForwardedResume {
        ticket: b64_capped(&b.ticket, MAX_TICKET, "ticket")?,
        next_key: b64_exact::<32>(&b.next_key, "next_key")?,
        nonce: b64_exact::<32>(&b.nonce, "nonce")?,
        signature: b64_exact::<64>(&b.signature, "signature")?,
    })
}

/// A rendered response: status, JSON body and an optional `Retry-After` (whole seconds, rounded up).
#[derive(Debug, Clone, PartialEq)]
pub struct Rendered {
    /// HTTP status.
    pub status: StatusCode,
    /// JSON body.
    pub body: Value,
    /// `Retry-After` seconds.
    pub retry_after: Option<u64>,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn ceil_secs(d: Duration) -> u64 {
    d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0))
}

/// The HTTP status for a refusal reason.
pub fn status_for(reason: &str) -> StatusCode {
    match reason {
        "bad_request" => StatusCode::BAD_REQUEST,
        "nonce" | "identity" | "refused" => StatusCode::UNAUTHORIZED,
        "denied" => StatusCode::FORBIDDEN,
        "unknown_join" | "not_found" => StatusCode::NOT_FOUND,
        "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Only reasons `front` knows reach the client; anything else becomes `unavailable`.
const KNOWN_REASONS: [&str; 10] = [
    "bad_request",
    "rate_limited",
    "nonce",
    "identity",
    "world_full",
    "denied",
    "retry",
    "refused",
    "unavailable",
    "unknown_join",
];

/// Longest message `front` relays (J3: plain text ≤512 B; `auth` already enforces it, this is defence in depth
/// against an upstream that does not).
pub const MAX_MESSAGE: usize = 512;

/// `m` cut to at most [`MAX_MESSAGE`] bytes on a character boundary, without control characters other than
/// newline and tab (plain text; the client core renders it as text, never as markup).
pub fn bounded_message(m: &str) -> String {
    let mut out = String::with_capacity(m.len().min(MAX_MESSAGE));
    for c in m.chars() {
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > MAX_MESSAGE {
            break;
        }
        out.push(c);
    }
    out
}

/// Renders a refusal.
pub fn render_refusal(r: &Refusal) -> Rendered {
    let reason = KNOWN_REASONS
        .iter()
        .find(|k| **k == r.reason)
        .copied()
        .unwrap_or("unavailable");
    let mut body = serde_json::Map::new();
    body.insert("status".into(), json!("denied"));
    body.insert("reason".into(), json!(reason));
    if let Some(m) = &r.message {
        body.insert("message".into(), json!(bounded_message(m)));
    }
    if let Some(d) = r.retry_after {
        body.insert("retry_after_ms".into(), json!(millis(d)));
    }
    Rendered {
        status: status_for(reason),
        body: Value::Object(body),
        retry_after: r.retry_after.map(ceil_secs),
    }
}

/// A front-side refusal (before or instead of forwarding).
pub fn front_error(status: StatusCode, reason: &'static str) -> Rendered {
    Rendered {
        status,
        body: json!({"status": "error", "reason": reason}),
        retry_after: None,
    }
}

fn admission(status: &'static str, a: &Admission) -> Value {
    json!({
        "status": status,
        "session": a.session,
        "player": a.player,
        "connect_token": b64(&a.connect_token),
        "resume_ticket": b64(&a.resume_ticket),
        "ticket_id": b64(&a.ticket_id),
        "ticket_expires_ms": a.ticket_expires_ms,
    })
}

fn progress(p: &Progress) -> Value {
    match p {
        Progress::Checking => json!({"kind": "checking"}),
        Progress::Deferred(m) => json!({"kind": "deferred", "message": bounded_message(m)}),
        Progress::Waitlisted { position } => json!({"kind": "waitlisted", "position": position}),
    }
}

/// Renders a nonce.
pub fn render_nonce(n: &IssuedNonce) -> Rendered {
    Rendered {
        status: StatusCode::OK,
        body: json!({"nonce": b64(&n.value), "expires_in_ms": millis(n.expires_in)}),
        retry_after: None,
    }
}

/// Renders the signed receipt key set (P6): `{"format": "vn-receipt-keyset/1", "signed": <base64>}` `[INVENTED]`
/// layout; `signed` is the encoded `ReceiptKeySet` bus message an owner backend verifies with
/// `vn_receipt::KeySet::verify` against the world's attestation root (`run/attestation-root.pub`).
pub fn render_receipt_keys(signed: &[u8]) -> Rendered {
    Rendered {
        status: StatusCode::OK,
        body: json!({"format": "vn-receipt-keyset/1", "signed": b64(signed)}),
        retry_after: None,
    }
}

/// Renders a join reply.
pub fn render_join(r: &JoinReply) -> Rendered {
    match r {
        JoinReply::Admitted(a) => Rendered {
            status: StatusCode::OK,
            body: admission("admitted", a),
            retry_after: None,
        },
        JoinReply::Pending {
            join_id,
            progress: p,
        } => Rendered {
            status: StatusCode::ACCEPTED,
            body: json!({
                "status": "pending",
                "join_id": b64(join_id),
                "progress": progress(p),
                "poll_after_ms": POLL_AFTER_MS,
            }),
            retry_after: None,
        },
        JoinReply::Denied(d) => render_refusal(d),
        JoinReply::UnknownJoin => render_refusal(&Refusal {
            reason: "unknown_join".into(),
            message: None,
            retry_after: None,
        }),
    }
}

/// Renders a resume reply.
pub fn render_resume(r: &ResumeReply) -> Rendered {
    match r {
        ResumeReply::Resumed(a) => Rendered {
            status: StatusCode::OK,
            body: admission("resumed", a),
            retry_after: None,
        },
        ResumeReply::Denied(d) => render_refusal(d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn join_json(extra: &str) -> String {
        format!(
            r#"{{"provider":"device-key","proof":"{}","nonce":"{}","resume_key":"{}","build":"vn/1.0"{extra}}}"#,
            b64(&[1; 96]),
            b64(&[2; 32]),
            b64(&[3; 32])
        )
    }

    #[test]
    fn join_bodies_parse_strictly() {
        let j = parse_join(join_json("").as_bytes()).unwrap();
        assert_eq!(j.provider, "device-key");
        assert_eq!(j.proof, vec![1; 96]);
        assert_eq!(j.nonce, [2; 32]);
        assert_eq!(j.resume_key, [3; 32]);
        assert!(
            parse_join(join_json(r#","admin":true"#).as_bytes()).is_err(),
            "unknown field"
        );
        assert!(
            parse_join(join_json(r#","build":"x""#).as_bytes()).is_err(),
            "duplicate field"
        );
        let bad_nonce = join_json("").replace(&b64(&[2; 32]), &b64(&[2; 31]));
        assert_eq!(parse_join(bad_nonce.as_bytes()), Err(ApiError("nonce")));
        let padded = join_json("").replace(&b64(&[3; 32]), &format!("{}=", b64(&[3; 32])));
        assert_eq!(parse_join(padded.as_bytes()), Err(ApiError("resume_key")));
        let bad_provider = join_json("").replace("device-key", "Device Key");
        assert_eq!(
            parse_join(bad_provider.as_bytes()),
            Err(ApiError("provider"))
        );
        let bad_build = join_json("").replace("vn/1.0", "vn 1.0");
        assert_eq!(parse_join(bad_build.as_bytes()), Err(ApiError("build")));
        let huge = join_json("").replace(&b64(&[1; 96]), &b64(&vec![1; MAX_PROOF + 1]));
        assert_eq!(parse_join(huge.as_bytes()), Err(ApiError("proof")));
        let empty = join_json("").replace(&b64(&[1; 96]), "");
        assert_eq!(parse_join(empty.as_bytes()), Err(ApiError("proof")));
        assert!(parse_join(b"[]").is_err());
        assert!(parse_join(b"").is_err());
    }

    #[test]
    fn poll_and_resume_bodies_parse_strictly() {
        let p = format!(r#"{{"join_id":"{}"}}"#, b64(&[9; 16]));
        assert_eq!(parse_poll(p.as_bytes()), Ok([9; 16]));
        assert!(parse_poll(br#"{"join_id":"AAAA"}"#).is_err());
        let r = format!(
            r#"{{"ticket":"{}","next_key":"{}","nonce":"{}","signature":"{}"}}"#,
            b64(&[1; 121]),
            b64(&[2; 32]),
            b64(&[3; 32]),
            b64(&[4; 64])
        );
        let parsed = parse_resume(r.as_bytes()).unwrap();
        assert_eq!(parsed.ticket.len(), 121);
        assert_eq!(parsed.signature, [4; 64]);
        let no_sig = r.replace(&format!(r#","signature":"{}""#, b64(&[4; 64])), "");
        assert!(parse_resume(no_sig.as_bytes()).is_err());
    }

    #[test]
    fn refusals_render_with_status_and_retry_after() {
        let r = render_refusal(&Refusal {
            reason: "world_full".into(),
            message: None,
            retry_after: Some(Duration::from_millis(14_500)),
        });
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.retry_after, Some(15));
        assert_eq!(r.body["retry_after_ms"], 14_500);
        let r = render_refusal(&Refusal {
            reason: "something-internal".into(),
            message: Some("<script>".into()),
            retry_after: None,
        });
        assert_eq!(
            r.body["reason"], "unavailable",
            "unknown reasons never leak"
        );
        assert_eq!(r.body["message"], "<script>", "plain text, JSON-escaped");
        assert_eq!(status_for("denied"), StatusCode::FORBIDDEN);
        assert_eq!(status_for("refused"), StatusCode::UNAUTHORIZED);
        assert_eq!(status_for("rate_limited"), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn relayed_messages_are_bounded_plain_text() {
        assert_eq!(bounded_message("Whitelist only"), "Whitelist only");
        assert_eq!(bounded_message("a\u{0}b\u{1b}[31mc\nd\te"), "ab[31mc\nd\te");
        let long = bounded_message(&"é".repeat(400));
        assert!(long.len() <= MAX_MESSAGE);
        assert_eq!(
            long.chars().count(),
            MAX_MESSAGE / 2,
            "cut on a character boundary"
        );
        let r = render_join(&JoinReply::Pending {
            join_id: [1; 16],
            progress: Progress::Deferred("x".repeat(2000)),
        });
        assert_eq!(
            r.body["progress"]["message"].as_str().unwrap().len(),
            MAX_MESSAGE
        );
    }

    proptest! {
        #[test]
        fn parsers_are_total(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse_join(&bytes);
            let _ = parse_poll(&bytes);
            let _ = parse_resume(&bytes);
        }

        #[test]
        fn json_shaped_garbage_never_panics(s in "\\{(\"[a-z_]{1,12}\":\"[A-Za-z0-9_=+/-]{0,90}\",?){0,6}\\}") {
            let _ = parse_join(s.as_bytes());
            let _ = parse_resume(s.as_bytes());
        }
    }
}
