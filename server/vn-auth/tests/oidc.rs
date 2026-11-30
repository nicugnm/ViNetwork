// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `oidc` identity provider (contracts §5.20 J1; T5): ID-token validation against expired, wrong-audience,
//! wrong-issuer, re-bound and forged tokens; JWKS sources (owner-provided, fetched, discovery, key rotation,
//! refresh rate limit); an RS256 token signed independently by Python `cryptography`; and an end-to-end `/join`.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair};
use serde_json::{Value, json};
use vn_auth::identity::{BoxFuture, IdentityError, Profile, ProofContext, ProviderRegistry};
use vn_auth::join::{ManualClock, StaticAddresses};
use vn_auth::nonce::AuthNonce;
use vn_auth::oidc::{
    FetchedJwks, HttpsFetcher, JwksCachePolicy, JwksError, JwksLocation, JwksSource, JwsAlg,
    OidcConfig, OidcError, OidcProvider, StaticJwks, oidc_nonce,
};
use vn_auth::{JoinConfig, JoinDeps, JoinOutcome, JoinRequest, JoinService, MemoryDirectory};
use vn_types::{UnixMillis, WorldId};

const ISSUER: &str = "https://id.example.test";
const CLIENT: &str = "vn-world-client";
const WORLD: WorldId = WorldId::new(0xABCD);
const NOW_S: i64 = 1_800_000_000;
const NOW: UnixMillis = UnixMillis::new(1_800_000_000_000);

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// A test issuer with ES256, RS256 and EdDSA keys.
struct Issuer {
    rng: SystemRandom,
    es: EcdsaKeyPair,
    rsa: RsaKeyPair,
    ed: ed25519_dalek::SigningKey,
}

fn vector() -> HashMap<String, String> {
    include_str!("vectors/oidc_rs256.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once(": ").unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

impl Issuer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
        let es = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let der = STANDARD.decode(&vector()["pkcs8_b64"]).unwrap();
        let rsa = RsaKeyPair::from_pkcs8(&der).unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        Self { rng, es, rsa, ed }
    }

    fn jwk_es(&self, kid: &str) -> Value {
        let p = self.es.public_key().as_ref();
        json!({"kty":"EC","crv":"P-256","kid":kid,"use":"sig","x":b64(&p[1..33]),"y":b64(&p[33..65])})
    }

    fn jwk_rsa(&self, kid: &str) -> Value {
        let v: Value = serde_json::from_str(&vector()["jwks"]).unwrap();
        let mut k = v["keys"][0].clone();
        k["kid"] = json!(kid);
        k
    }

    fn jwk_ed(&self, kid: &str) -> Value {
        json!({"kty":"OKP","crv":"Ed25519","kid":kid,"x":b64(&self.ed.verifying_key().to_bytes())})
    }

    fn jwks(&self) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"keys":[self.jwk_es("es-1"), self.jwk_rsa("rsa-1"), self.jwk_ed("ed-1")]}),
        )
        .unwrap()
    }

    /// Signs `header.claims` with the key the header's `alg` names (unknown algs get an empty signature).
    fn sign(&self, header: &Value, claims: &Value) -> String {
        let si = format!(
            "{}.{}",
            b64(&serde_json::to_vec(header).unwrap()),
            b64(&serde_json::to_vec(claims).unwrap())
        );
        let sig = match header["alg"].as_str() {
            Some("ES256") => self
                .es
                .sign(&self.rng, si.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
            Some("RS256") => {
                let mut s = vec![0u8; self.rsa.public().modulus_len()];
                self.rsa
                    .sign(
                        &signature::RSA_PKCS1_SHA256,
                        &self.rng,
                        si.as_bytes(),
                        &mut s,
                    )
                    .unwrap();
                s
            }
            Some("EdDSA") => {
                use ed25519_dalek::Signer;
                self.ed.sign(si.as_bytes()).to_bytes().to_vec()
            }
            _ => vec![1],
        };
        format!("{si}.{}", b64(&sig))
    }
}

struct Join {
    nonce: AuthNonce,
    rk: [u8; 32],
}

impl Join {
    fn new(seed: u8) -> Self {
        Self {
            nonce: AuthNonce([seed; 32]),
            rk: ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        }
    }
    fn ctx(&self, now: UnixMillis) -> ProofContext<'_> {
        ProofContext {
            world: WORLD,
            nonce: &self.nonce,
            resume_key: &self.rk,
            peer: "203.0.113.9".parse::<IpAddr>().unwrap(),
            profile: Profile::Production,
            now,
        }
    }
    fn oidc_nonce(&self) -> String {
        oidc_nonce(&self.nonce, WORLD, &self.rk)
    }
}

fn claims(j: &Join) -> Value {
    json!({
        "iss": ISSUER, "sub": "user-1", "aud": CLIENT, "exp": NOW_S + 300, "iat": NOW_S - 5,
        "nonce": j.oidc_nonce(), "email": "p@example.test", "email_verified": true
    })
}

fn header(alg: &str, kid: &str) -> Value {
    json!({"alg": alg, "kid": kid, "typ": "JWT"})
}

fn config() -> OidcConfig {
    let mut c = OidcConfig::new(ISSUER, CLIENT);
    c.algorithms = vec![JwsAlg::Rs256, JwsAlg::Es256, JwsAlg::EdDsa];
    c.claims = vec!["email".into(), "email_verified".into()];
    c
}

fn provider(iss: &Issuer) -> OidcProvider {
    OidcProvider::new(
        config(),
        Arc::new(StaticJwks::from_json(&iss.jwks()).unwrap()),
    )
    .unwrap()
}

async fn check(p: &OidcProvider, j: &Join, token: &str) -> Result<String, OidcError> {
    p.check(&j.ctx(NOW), token.as_bytes())
        .await
        .map(|v| v.subject)
}

#[tokio::test]
async fn valid_tokens_of_every_algorithm_verify_and_carry_configured_claims() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    for (alg, kid) in [("ES256", "es-1"), ("RS256", "rsa-1"), ("EdDSA", "ed-1")] {
        let t = iss.sign(&header(alg, kid), &claims(&j));
        let v = p.check(&j.ctx(NOW), t.as_bytes()).await.unwrap();
        assert_eq!(v.subject, "user-1", "{alg}");
        let keys: Vec<&str> = v.claims.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, ["email", "email_verified"], "{alg}");
        assert_eq!(v.claims[1].value, "true");
    }
    // Without a kid, the single compatible key is used.
    let t = iss.sign(&json!({"alg":"ES256"}), &claims(&j));
    assert_eq!(check(&p, &j, &t).await.unwrap(), "user-1");
}

#[tokio::test]
async fn expired_tokens_are_refused_with_the_expired_class() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    let mut c = claims(&j);
    c["exp"] = json!(NOW_S - 61); // beyond the 60 s leeway
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Expired));
    assert_eq!(OidcError::Expired.identity_error(), IdentityError::Expired);
    // Inside the leeway it still verifies.
    c["exp"] = json!(NOW_S - 30);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert!(check(&p, &j, &t).await.is_ok());
    // An old token (iat beyond max_age + leeway) is refused as too old even if exp is far away.
    let mut c = claims(&j);
    c["iat"] = json!(NOW_S - 700);
    c["exp"] = json!(NOW_S + 3600);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::TooOld));
    // Issued in the future, or not yet valid.
    let mut c = claims(&j);
    c["iat"] = json!(NOW_S + 120);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::NotYetValid));
    let mut c = claims(&j);
    c["nbf"] = json!(NOW_S + 120);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::NotYetValid));
}

#[tokio::test]
async fn wrong_audience_and_authorized_party_are_refused() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    let mut c = claims(&j);
    c["aud"] = json!("another-world-client");
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Audience));
    // Several audiences: azp must name this world's client.
    c["aud"] = json!([CLIENT, "other"]);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::AuthorizedParty));
    c["azp"] = json!("other");
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::AuthorizedParty));
    c["azp"] = json!(CLIENT);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert!(check(&p, &j, &t).await.is_ok());
    c["aud"] = json!([]);
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Audience));
}

#[tokio::test]
async fn wrong_issuer_is_refused() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    for bad in [
        "https://evil.example.test",
        "https://id.example.test/",
        "http://id.example.test",
    ] {
        let mut c = claims(&j);
        c["iss"] = json!(bad);
        let t = iss.sign(&header("ES256", "es-1"), &c);
        assert_eq!(check(&p, &j, &t).await, Err(OidcError::Issuer), "{bad}");
    }
}

/// J1 / T5: the nonce binds the ID token to this join's auth nonce, this world and this resume key, so a token
/// seen at `front` cannot be replayed for another join nor re-bound to the attacker's resume key.
#[tokio::test]
async fn tokens_are_bound_to_the_join_nonce_world_and_resume_key() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    let t = iss.sign(&header("ES256", "es-1"), &claims(&j));
    assert!(check(&p, &j, &t).await.is_ok());
    // Another join (fresh auth nonce) with the same token.
    let other_nonce = Join {
        nonce: AuthNonce([9; 32]),
        rk: j.rk,
    };
    assert_eq!(check(&p, &other_nonce, &t).await, Err(OidcError::Nonce));
    // The same nonce but an attacker's resume key (a compromised front swapping rk).
    let swapped = Join {
        nonce: j.nonce,
        rk: Join::new(2).rk,
    };
    assert_eq!(check(&p, &swapped, &t).await, Err(OidcError::Nonce));
    // Another world.
    let mut ctx = j.ctx(NOW);
    ctx.world = WorldId::new(1);
    assert_eq!(
        p.check(&ctx, t.as_bytes()).await.map(|_| ()),
        Err(OidcError::Nonce)
    );
    // No nonce at all.
    let mut c = claims(&j);
    c.as_object_mut().unwrap().remove("nonce");
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Nonce));
}

#[tokio::test]
async fn algorithm_confusion_and_header_injection_are_refused() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    let c = claims(&j);
    // alg none, HMAC (with the RSA modulus as the "secret", the classic confusion), unknown algs.
    for alg in ["none", "HS256", "RS512", "PS256", "es256"] {
        let t = iss.sign(&json!({"alg": alg, "kid": "rsa-1"}), &c);
        assert_eq!(check(&p, &j, &t).await, Err(OidcError::Algorithm), "{alg}");
    }
    // `none` with an empty signature part is malformed before anything else.
    let t = format!(
        "{}.{}.",
        b64(br#"{"alg":"none"}"#),
        b64(&serde_json::to_vec(&c).unwrap())
    );
    assert!(matches!(
        check(&p, &j, &t).await,
        Err(OidcError::Malformed(_))
    ));
    // An algorithm the owner did not enable.
    let only_rs = OidcProvider::new(
        OidcConfig::new(ISSUER, CLIENT),
        Arc::new(StaticJwks::from_json(&iss.jwks()).unwrap()),
    )
    .unwrap();
    let t = iss.sign(&header("EdDSA", "ed-1"), &c);
    assert_eq!(check(&only_rs, &j, &t).await, Err(OidcError::Algorithm));
    // A key of one type named for another algorithm.
    let t = iss.sign(&header("ES256", "rsa-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::UnknownKey));
    // Embedded keys and critical extensions.
    for (k, v) in [
        ("jwk", iss.jwk_es("x")),
        ("jku", json!("https://evil.example/jwks")),
        ("x5u", json!("https://evil.example/cert")),
        ("x5c", json!(["AAAA"])),
        ("crit", json!(["exp"])),
        ("crit", Value::Null),
        ("b64", json!(false)),
    ] {
        let mut h = header("ES256", "es-1");
        h[k] = v;
        let t = iss.sign(&h, &c);
        assert!(
            matches!(check(&p, &j, &t).await, Err(OidcError::Malformed(_))),
            "{k}"
        );
    }
    // Access tokens and other JWT types are not ID tokens.
    let mut h = header("ES256", "es-1");
    h["typ"] = json!("at+jwt");
    let t = iss.sign(&h, &c);
    assert!(matches!(
        check(&p, &j, &t).await,
        Err(OidcError::Malformed(_))
    ));
}

#[tokio::test]
async fn forged_tampered_and_malformed_tokens_are_refused() {
    let iss = Issuer::new();
    let p = provider(&iss);
    let j = Join::new(1);
    let t = iss.sign(&header("ES256", "es-1"), &claims(&j));
    // Swap the payload for one naming another subject, keeping the signature.
    let mut evil = claims(&j);
    evil["sub"] = json!("admin");
    let parts: Vec<&str> = t.split('.').collect();
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        b64(&serde_json::to_vec(&evil).unwrap()),
        parts[2]
    );
    assert_eq!(check(&p, &j, &forged).await, Err(OidcError::Signature));
    // Signed by a key the issuer does not publish, under a published kid.
    let other = Issuer::new();
    let t2 = other.sign(&header("ES256", "es-1"), &claims(&j));
    assert_eq!(check(&p, &j, &t2).await, Err(OidcError::Signature));
    // Duplicate claim names (parser differentials) are refused even when signed.
    let si = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&header("EdDSA", "ed-1")).unwrap()),
        b64(format!(
            r#"{{"iss":"{ISSUER}","sub":"user-1","sub":"admin","aud":"{CLIENT}","exp":{},"iat":{},"nonce":"{}"}}"#,
            NOW_S + 300,
            NOW_S,
            j.oidc_nonce()
        )
        .as_bytes())
    );
    let sig = {
        use ed25519_dalek::Signer;
        iss.ed.sign(si.as_bytes()).to_bytes()
    };
    let dup = format!("{si}.{}", b64(&sig));
    assert!(matches!(
        check(&p, &j, &dup).await,
        Err(OidcError::Malformed(_))
    ));
    for bad in [
        "",
        "a.b",
        "a.b.c.d",
        "..",
        "!!!.b.c",
        &format!("{}.{}.{}", parts[0], parts[1], "%%%"),
        &format!("{}=.{}.{}", parts[0], parts[1], parts[2]),
    ] {
        assert!(
            matches!(check(&p, &j, bad).await, Err(OidcError::Malformed(_))),
            "{bad:?}"
        );
    }
    // Subject bounds.
    let mut c = claims(&j);
    c["sub"] = json!("");
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Subject));
    c["sub"] = json!("x".repeat(256));
    let t = iss.sign(&header("ES256", "es-1"), &c);
    assert_eq!(check(&p, &j, &t).await, Err(OidcError::Subject));
}

/// The RS256 token in `tests/vectors/oidc_rs256.txt` was produced by Python `cryptography` (not ring): our
/// verifier accepts it, binds it to the recorded join and rejects a one-character change.
#[tokio::test]
async fn independent_rs256_vector_verifies() {
    let v = vector();
    let mut cfg = OidcConfig::new(v["issuer"].clone(), v["client_id"].clone());
    cfg.claims = vec!["email".into()];
    let p = OidcProvider::new(
        cfg,
        Arc::new(StaticJwks::from_json(v["jwks"].as_bytes()).unwrap()),
    )
    .unwrap();
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let nonce = AuthNonce(hex(&v["auth_nonce_hex"]).try_into().unwrap());
    let rk: [u8; 32] = hex(&v["resume_key_hex"]).try_into().unwrap();
    let world = WorldId::new(v["world"].parse().unwrap());
    assert_eq!(
        oidc_nonce(&nonce, world, &rk),
        v["oidc_nonce"],
        "nonce derivation agrees with Python"
    );
    let ctx = ProofContext {
        world,
        nonce: &nonce,
        resume_key: &rk,
        peer: "203.0.113.9".parse().unwrap(),
        profile: Profile::Production,
        now: UnixMillis::new(v["now_ms"].parse().unwrap()),
    };
    let ok = p.check(&ctx, v["token"].as_bytes()).await.unwrap();
    assert_eq!(ok.subject, "user-123");
    assert_eq!(ok.claims[0].value, "player@example.test");
    let mut bad = v["token"].clone().into_bytes();
    let i = bad.len() - 5;
    bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        p.check(&ctx, &bad).await.map(|_| ()),
        Err(OidcError::Signature)
    );
}

/// A fake `egress`: serves documents by URL and counts fetches.
#[derive(Default)]
struct FakeEgress {
    docs: Mutex<HashMap<String, Vec<u8>>>,
    fetches: AtomicUsize,
}

impl HttpsFetcher for FakeEgress {
    fn get(&self, url: &str, max_bytes: usize) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let r = self
            .docs
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| format!("404 {url}"))
            .and_then(|b| {
                if b.len() > max_bytes {
                    Err("too large".into())
                } else {
                    Ok(b)
                }
            });
        Box::pin(async move { r })
    }
}

#[tokio::test]
async fn fetched_jwks_follows_issuer_key_rotation_with_a_rate_limited_refresh() {
    let iss = Issuer::new();
    let egress = Arc::new(FakeEgress::default());
    let clock = Arc::new(ManualClock::new(NOW));
    let disc = format!("{ISSUER}/.well-known/openid-configuration");
    let jwks_url = format!("{ISSUER}/keys");
    egress.docs.lock().unwrap().insert(
        disc,
        serde_json::to_vec(&json!({"issuer": ISSUER, "jwks_uri": jwks_url})).unwrap(),
    );
    // At first the issuer publishes only its EdDSA key.
    egress.docs.lock().unwrap().insert(
        jwks_url.clone(),
        serde_json::to_vec(&json!({"keys":[iss.jwk_ed("ed-1")]})).unwrap(),
    );
    let src = Arc::new(
        FetchedJwks::new(
            ISSUER,
            JwksLocation::Discovery,
            egress.clone(),
            JwksCachePolicy::default(),
            clock.clone(),
        )
        .unwrap(),
    );
    let p = OidcProvider::new(config(), src.clone()).unwrap();
    let j = Join::new(1);
    let t_ed = iss.sign(&header("EdDSA", "ed-1"), &claims(&j));
    assert!(check(&p, &j, &t_ed).await.is_ok());
    assert_eq!(egress.fetches.load(Ordering::SeqCst), 2, "discovery + jwks");
    // Cached: no fetch for the next token.
    assert!(check(&p, &j, &t_ed).await.is_ok());
    assert_eq!(egress.fetches.load(Ordering::SeqCst), 2);
    // The issuer rotates in a new key. Within the refresh interval an unknown kid does not refetch.
    egress.docs.lock().unwrap().insert(
        jwks_url.clone(),
        serde_json::to_vec(&json!({"keys":[iss.jwk_ed("ed-1"), iss.jwk_es("es-2")]})).unwrap(),
    );
    let t_es = iss.sign(&header("ES256", "es-2"), &claims(&j));
    assert_eq!(check(&p, &j, &t_es).await, Err(OidcError::UnknownKey));
    assert_eq!(
        egress.fetches.load(Ordering::SeqCst),
        2,
        "refresh is rate-limited"
    );
    // After the interval the unknown kid triggers exactly one refresh, which finds the new key.
    clock.advance(Duration::from_secs(61));
    let mut c = claims(&j);
    c["iat"] = json!(NOW_S + 60);
    c["exp"] = json!(NOW_S + 400);
    let t_es = iss.sign(&header("ES256", "es-2"), &c);
    let ctx_j = j.ctx(clock_now(&clock));
    assert!(p.check(&ctx_j, t_es.as_bytes()).await.is_ok());
    assert_eq!(
        egress.fetches.load(Ordering::SeqCst),
        3,
        "one JWKS refetch (discovery cached)"
    );
    // Random kids cannot make auth hammer the issuer.
    for i in 0..20 {
        let t = iss.sign(&header("ES256", &format!("random-{i}")), &c);
        assert_eq!(
            p.check(&ctx_j, t.as_bytes()).await.map(|_| ()),
            Err(OidcError::UnknownKey)
        );
    }
    assert_eq!(egress.fetches.load(Ordering::SeqCst), 3);
}

fn clock_now(c: &ManualClock) -> UnixMillis {
    use vn_auth::join::Clock;
    c.now()
}

#[tokio::test]
async fn jwks_outages_serve_the_last_good_set_and_discovery_checks_the_issuer() {
    let iss = Issuer::new();
    let egress = Arc::new(FakeEgress::default());
    let clock = Arc::new(ManualClock::new(NOW));
    let jwks_url = format!("{ISSUER}/keys");
    egress
        .docs
        .lock()
        .unwrap()
        .insert(jwks_url.clone(), iss.jwks());
    let src = FetchedJwks::new(
        ISSUER,
        JwksLocation::Uri(jwks_url.clone()),
        egress.clone(),
        JwksCachePolicy::default(),
        clock.clone(),
    )
    .unwrap();
    assert_eq!(src.keys(false).await.unwrap().len(), 3);
    // The issuer goes down; after the TTL the refetch fails and the last good set is still served.
    egress.docs.lock().unwrap().clear();
    clock.advance(Duration::from_secs(3601));
    assert_eq!(src.keys(false).await.unwrap().len(), 3);
    // ... but not beyond stale_if_error.
    clock.advance(Duration::from_secs(24 * 3600));
    assert!(matches!(
        src.keys(false).await,
        Err(JwksError::Unavailable(_))
    ));
    // Discovery naming another issuer is refused; so are non-https locations.
    let egress2 = Arc::new(FakeEgress::default());
    egress2.docs.lock().unwrap().insert(
        format!("{ISSUER}/.well-known/openid-configuration"),
        serde_json::to_vec(&json!({"issuer": "https://evil.example.test", "jwks_uri": jwks_url}))
            .unwrap(),
    );
    let src2 = FetchedJwks::new(
        ISSUER,
        JwksLocation::Discovery,
        egress2,
        JwksCachePolicy::default(),
        clock.clone(),
    )
    .unwrap();
    assert!(matches!(
        src2.keys(false).await,
        Err(JwksError::Discovery(_))
    ));
    assert!(
        FetchedJwks::new(
            "http://id.example.test",
            JwksLocation::Discovery,
            egress.clone(),
            JwksCachePolicy::default(),
            clock.clone()
        )
        .is_err()
    );
    assert!(
        FetchedJwks::new(
            ISSUER,
            JwksLocation::Uri("http://id.example.test/keys".into()),
            egress,
            JwksCachePolicy::default(),
            clock
        )
        .is_err()
    );
}

/// End to end through the J2 pipeline: an OIDC `/join` is admitted, and the same ID token cannot be replayed.
#[tokio::test]
async fn oidc_join_end_to_end_and_no_replay() {
    let iss = Issuer::new();
    let clock = Arc::new(ManualClock::new(NOW));
    let mut providers = ProviderRegistry::new(Profile::Production);
    providers.enable(Arc::new(provider(&iss))).unwrap();
    let deps = JoinDeps {
        clock: clock.clone(),
        providers,
        directory: Arc::new(MemoryDirectory::ephemeral(100).unwrap()),
        addresses: Arc::new(StaticAddresses(vec![(
            "198.51.100.1:40000".parse().unwrap(),
            "10.0.0.1:40000".parse().unwrap(),
        )])),
        hook: None,
        waitlist_hook: None,
        session_floor: 0,
    };
    let svc = JoinService::new(JoinConfig::new(WORLD, Profile::Production), deps).unwrap();
    let nonce = svc.nonce().unwrap();
    let rk = Join::new(7).rk;
    let j = Join { nonce, rk };
    let t = iss.sign(&header("ES256", "es-1"), &claims(&j));
    let req = JoinRequest {
        provider: "oidc".into(),
        proof: t.clone().into_bytes(),
        nonce,
        resume_key: rk,
        build: "vn-client/1.0.0".into(),
        peer: "203.0.113.9".parse().unwrap(),
    };
    let JoinOutcome::Admitted(g) = svc.join(req.clone(), None).await else {
        panic!("not admitted");
    };
    assert!(svc.open_token(&g.token.bytes[..]).is_ok());
    // The same request again: the nonce is spent.
    let JoinOutcome::Denied(d) = svc.join(req, None).await else {
        panic!("replay admitted");
    };
    assert_eq!(d.wire_reason(), "nonce");
    // The same token with a fresh nonce: bound to the old nonce, refused.
    let fresh = svc.nonce().unwrap();
    let req = JoinRequest {
        provider: "oidc".into(),
        proof: t.into_bytes(),
        nonce: fresh,
        resume_key: rk,
        build: "vn-client/1.0.0".into(),
        peer: "203.0.113.9".parse().unwrap(),
    };
    let JoinOutcome::Denied(d) = svc.join(req, None).await else {
        panic!("re-bound token admitted");
    };
    assert_eq!(d.wire_reason(), "identity");
}
