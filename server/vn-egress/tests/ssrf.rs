// SPDX-License-Identifier: MIT OR Apache-2.0
//! SSRF bypass attempts and caps against a real local HTTPS server (contracts §5.12; threat model T-23, F-6;
//! FZ-20 oracle: private, mapped and NAT64 forms refused; SNI = Host).
//!
//! Every test asserts, through the recording connector, that the broker never dialled a refused address.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{PUBLIC_A, PUBLIC_B, RoutingConnector, ScriptedResolver, https_server, pki};
use http::Method;
use vn_egress::net::BoxFuture;
use vn_egress::{
    AddrClass, AddressRule, Approval, BrokerConfig, Caller, Credential, CredentialStore,
    Destination, EgressBroker, EgressError, EgressPolicy, FenceAdmission, HttpRequest,
    NoLeaseAuthority, Principal, PrincipalPolicy, RawGrant, Secret,
};
use vn_types::{FenceEpoch, FencedLease, LeaseKey, ResourceId};

const NAMES: &[&str] = &[
    "api.example.com",
    "other.example.com",
    "rebind.example.com",
    "mixed.example.com",
    "internal.example.com",
];

fn res(n: &str) -> Principal {
    Principal::Resource(ResourceId::new(n).unwrap())
}

fn plugin(n: &str) -> Principal {
    Principal::Plugin(ResourceId::new(n).unwrap())
}

struct Harness {
    broker: EgressBroker,
    resolver: Arc<ScriptedResolver>,
    connector: Arc<RoutingConnector>,
}

impl Harness {
    fn dialled_ips(&self) -> Vec<IpAddr> {
        self.connector
            .dialled()
            .iter()
            .map(SocketAddr::ip)
            .collect()
    }
    fn assert_only_public_dialled(&self) {
        for ip in self.dialled_ips() {
            assert_eq!(
                vn_egress::addr::classify(ip),
                AddrClass::Public,
                "broker dialled refused address {ip}"
            );
        }
    }
}

async fn harness_with(
    policy: EgressPolicy,
    creds: CredentialStore,
    fence: Arc<dyn FenceAdmission>,
    config: BrokerConfig,
) -> Harness {
    let pki = pki(NAMES);
    let server = https_server(&pki).await;
    let resolver = Arc::new(ScriptedResolver::default());
    resolver.set("api.example.com", &[&[PUBLIC_A]]);
    resolver.set("other.example.com", &[&[PUBLIC_B]]);
    let connector = Arc::new(RoutingConnector::new(server));
    let config = BrokerConfig {
        roots: Some(pki.roots.clone()),
        ..config
    };
    let broker = EgressBroker::with_seams(
        config,
        policy,
        creds,
        resolver.clone(),
        connector.clone(),
        fence,
    )
    .unwrap();
    Harness {
        broker,
        resolver,
        connector,
    }
}

fn default_policy(dests: Vec<Destination>) -> EgressPolicy {
    let mut p = EgressPolicy::default();
    p.set(res("shop"), PrincipalPolicy::allow(dests)).unwrap();
    p
}

async fn harness(dests: Vec<Destination>) -> Harness {
    harness_with(
        default_policy(dests),
        CredentialStore::new(),
        Arc::new(NoLeaseAuthority),
        BrokerConfig::default(),
    )
    .await
}

fn dest(s: &str) -> Destination {
    Destination::parse(s).unwrap()
}

fn shop() -> Caller {
    Caller::new(res("shop"))
}

fn body_str(b: &Bytes) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test]
async fn allow_listed_https_works_and_sni_equals_host() {
    let h = harness(vec![dest("https://api.example.com")]).await;
    let r = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://API.example.com./echo"))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let echo = body_str(&r.body);
    assert!(echo.contains("host: api.example.com\n"), "{echo}");
    assert_eq!(h.dialled_ips(), vec![PUBLIC_A.parse::<IpAddr>().unwrap()]);
    assert_eq!(h.connector.dialled()[0].port(), 443);
}

#[tokio::test]
async fn not_allow_listed_never_resolves_or_dials() {
    let h = harness(vec![dest("https://api.example.com")]).await;
    for url in [
        "https://other.example.com/ok",
        "https://api.example.com:8443/ok",
        "https://evil.example/ok",
        "https://8.8.8.8/",
    ] {
        let e = h
            .broker
            .fetch(&shop(), HttpRequest::get(url))
            .await
            .unwrap_err();
        assert!(matches!(e, EgressError::NotAllowed { .. }), "{url}: {e:?}");
    }
    let e = h
        .broker
        .fetch(
            &Caller::new(res("nobody")),
            HttpRequest::get("https://api.example.com/ok"),
        )
        .await
        .unwrap_err();
    assert_eq!(e, EgressError::NoCapability);
    assert!(h.resolver.lookups.lock().unwrap().is_empty());
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn dns_rebinding_never_reaches_the_second_answer() {
    let h = harness(vec![dest("https://rebind.example.com")]).await;
    // First answer public, every later answer loopback / metadata (classic rebinding).
    h.resolver.set(
        "rebind.example.com",
        &[&[PUBLIC_A], &["127.0.0.1"], &["169.254.169.254"]],
    );
    let ok = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://rebind.example.com/ok"))
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
    // One lookup per hop: the connection used the pinned, checked address.
    assert_eq!(h.resolver.lookup_count("rebind.example.com"), 1);
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://rebind.example.com/ok"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::Loopback,
                ..
            }
        ),
        "{e:?}"
    );
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://rebind.example.com/ok"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::Metadata,
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(h.dialled_ips(), vec![PUBLIC_A.parse::<IpAddr>().unwrap()]);
    h.assert_only_public_dialled();
}

#[tokio::test]
async fn mixed_answers_are_refused_whole() {
    let h = harness(vec![dest("https://mixed.example.com")]).await;
    h.resolver
        .set("mixed.example.com", &[&[PUBLIC_A, "10.0.0.7"]]);
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://mixed.example.com/ok"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::Private,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn ipv6_mapped_and_translated_answers_are_refused() {
    let h = harness(vec![dest("https://internal.example.com")]).await;
    let cases: &[(&str, AddrClass)] = &[
        ("::ffff:127.0.0.1", AddrClass::Ipv4Mapped),
        ("::ffff:169.254.169.254", AddrClass::Ipv4Mapped),
        ("::ffff:8.8.8.8", AddrClass::Ipv4Mapped),
        ("::ffff:0:a00:1", AddrClass::Ipv4Mapped),
        ("::10.0.0.1", AddrClass::Ipv4Compatible),
        ("64:ff9b::7f00:1", AddrClass::Nat64),
        ("64:ff9b::a9fe:a9fe", AddrClass::Nat64),
        ("64:ff9b:1::a00:1", AddrClass::Nat64),
        ("2002:7f00:1::1", AddrClass::SixToFour),
        ("2001:0:4136:e378:8000:63bf:80ff:fffe", AddrClass::Teredo),
        ("::1", AddrClass::Loopback),
        ("::", AddrClass::Unspecified),
        ("fe80::1", AddrClass::LinkLocal),
        ("fd00:ec2::254", AddrClass::Metadata),
        ("fc00::1", AddrClass::UniqueLocal),
        ("ff02::1", AddrClass::Multicast),
    ];
    for (ip, class) in cases {
        h.resolver.set("internal.example.com", &[&[ip]]);
        let e = h
            .broker
            .fetch(&shop(), HttpRequest::get("https://internal.example.com/ok"))
            .await
            .unwrap_err();
        assert_eq!(
            e,
            EgressError::DeniedAddress {
                ip: ip.parse().unwrap(),
                class: *class
            },
            "{ip}"
        );
    }
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn literal_private_and_mapped_urls_are_refused_even_when_allow_listed() {
    // An operator mistake: IP literals of refused classes in the allow-list. The address rule still wins.
    let literals = [
        ("https://127.0.0.1", AddrClass::Loopback),
        ("https://169.254.169.254", AddrClass::Metadata),
        ("https://168.63.129.16", AddrClass::Metadata),
        ("https://10.1.2.3", AddrClass::Private),
        ("https://0.0.0.0", AddrClass::Unspecified),
        ("https://[::ffff:127.0.0.1]", AddrClass::Ipv4Mapped),
        ("https://[::ffff:7f00:1]", AddrClass::Ipv4Mapped),
        ("https://[64:ff9b::a9fe:a9fe]", AddrClass::Nat64),
        ("https://[2002:a9fe:a9fe::]", AddrClass::SixToFour),
        ("https://[::1]", AddrClass::Loopback),
    ];
    let h = harness(literals.iter().map(|(u, _)| dest(u)).collect()).await;
    for (url, class) in literals {
        let e = h
            .broker
            .fetch(&shop(), HttpRequest::get(format!("{url}/ok")))
            .await
            .unwrap_err();
        assert!(
            matches!(e, EgressError::DeniedAddress { class: c, .. } if c == class),
            "{url}: {e:?}"
        );
    }
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn decimal_hex_octal_and_short_ipv4_hosts_are_refused() {
    // They cannot even be allow-listed ...
    for entry in [
        "https://2130706433",
        "https://0x7f000001",
        "https://0177.0.0.1",
        "https://127.1",
        "https://0x7f.1",
        "https://017700000001",
        "https://2852039166", // 169.254.169.254
    ] {
        assert!(Destination::parse(entry).is_err(), "{entry} parsed");
    }
    // ... and requests using them are refused before policy, DNS or connect.
    let h = harness(vec![dest("https://api.example.com")]).await;
    for url in [
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0177.0.0.1/",
        "https://127.1/",
        "https://2852039166/latest/meta-data/",
        "https://api.example.com@2130706433/",
        "https://api.example.com:443@127.0.0.1/",
    ] {
        let e = h
            .broker
            .fetch(&shop(), HttpRequest::get(url))
            .await
            .unwrap_err();
        assert!(matches!(e, EgressError::Url(_)), "{url}: {e:?}");
    }
    assert!(h.resolver.lookups.lock().unwrap().is_empty());
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn redirects_are_off_by_default() {
    let h = harness(vec![dest("https://api.example.com")]).await;
    let r = h
        .broker
        .fetch(
            &shop(),
            HttpRequest::get("https://api.example.com/redirect?to=http://169.254.169.254/latest"),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 302);
    assert_eq!(r.redirects, 0);
    assert_eq!(h.connector.dialled().len(), 1);
}

#[tokio::test]
async fn every_redirect_hop_is_rechecked() {
    let h = harness(vec![
        dest("https://api.example.com").with_redirects(3),
        dest("https://other.example.com"),
        dest("https://internal.example.com"),
    ])
    .await;
    h.resolver.set("internal.example.com", &[&["192.168.1.10"]]);
    type Check = fn(&EgressError) -> bool;
    let cases: &[(&str, Check)] = &[
        // https → http downgrade to metadata
        ("http://169.254.169.254/latest/meta-data", |e| {
            *e == EgressError::PlainHttp
        }),
        // metadata over https, not allow-listed
        ("https://169.254.169.254/latest", |e| {
            matches!(e, EgressError::NotAllowed { .. })
        }),
        // allow-listed name that resolves privately
        ("https://internal.example.com/ok", |e| {
            matches!(
                e,
                EgressError::DeniedAddress {
                    class: AddrClass::Private,
                    ..
                }
            )
        }),
        // not allow-listed name
        ("https://evil.example/ok", |e| {
            matches!(e, EgressError::NotAllowed { .. })
        }),
        // decimal IP in Location
        ("https://2130706433/", |e| {
            matches!(e, EgressError::BadRedirect(_))
        }),
        // userinfo in Location
        ("https://api.example.com%40127.0.0.1/", |e| {
            matches!(e, EgressError::BadRedirect(_))
        }),
        ("https://x@other.example.com/ok", |e| {
            matches!(e, EgressError::BadRedirect(_))
        }),
        // mapped IPv6 literal in Location
        ("https://[::ffff:127.0.0.1]/", |e| {
            matches!(e, EgressError::NotAllowed { .. })
        }),
    ];
    for (to, check) in cases {
        let enc: String = to
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let e = h
            .broker
            .fetch(
                &shop(),
                HttpRequest::get(format!("https://api.example.com/redirect?to={enc}")),
            )
            .await
            .unwrap_err();
        assert!(check(&e), "redirect to {to}: {e:?}");
    }
    h.assert_only_public_dialled();
    // An allowed chain is followed and re-resolved per hop.
    let ok = h
        .broker
        .fetch(
            &shop(),
            HttpRequest::get(
                "https://api.example.com/redirect?to=https%3A%2F%2Fother.example.com%2Fok",
            ),
        )
        .await
        .unwrap();
    assert_eq!((ok.status, ok.redirects), (200, 1));
    assert_eq!(ok.url, "https://other.example.com/ok");
    assert_eq!(h.resolver.lookup_count("other.example.com"), 1);
}

#[tokio::test]
async fn redirect_loops_are_capped() {
    let h = harness(vec![dest("https://api.example.com").with_redirects(2)]).await;
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://api.example.com/loop"))
        .await
        .unwrap_err();
    assert_eq!(e, EgressError::TooManyRedirects);
    assert_eq!(h.connector.dialled().len(), 3);
}

#[tokio::test]
async fn credentials_are_injected_per_hop_and_never_caller_chosen() {
    let mut creds = CredentialStore::new();
    let api = vn_egress::url::parse_origin("https://api.example.com").unwrap();
    creds
        .insert(
            res("shop"),
            api,
            Credential::Bearer(Secret::new("tok-shop")),
        )
        .unwrap();
    let h = harness_with(
        default_policy(vec![
            dest("https://api.example.com").with_redirects(2),
            dest("https://other.example.com"),
        ]),
        creds,
        Arc::new(NoLeaseAuthority),
        BrokerConfig::default(),
    )
    .await;
    let r = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://api.example.com/echo"))
        .await
        .unwrap();
    assert!(body_str(&r.body).contains("authorization: Bearer tok-shop\n"));
    // A caller may not set the injected header, Host, framing or framework headers.
    for name in [
        "Authorization",
        "Host",
        "Transfer-Encoding",
        "Content-Length",
        "Connection",
        "VN-Fence",
        "Proxy-Foo",
    ] {
        let mut req = HttpRequest::get("https://api.example.com/echo");
        req.headers.push((name.into(), b"x".to_vec()));
        let e = h.broker.fetch(&shop(), req).await.unwrap_err();
        assert!(matches!(e, EgressError::ReservedHeader(_)), "{name}: {e:?}");
    }
    // Header injection through values is refused.
    let mut req = HttpRequest::get("https://api.example.com/echo");
    req.headers
        .push(("x-a".into(), b"1\r\nAuthorization: Bearer stolen".to_vec()));
    assert!(matches!(
        h.broker.fetch(&shop(), req).await.unwrap_err(),
        EgressError::BadHeader(_)
    ));
    // A redirect to another origin: no credential there, and the caller's cookie is dropped.
    let mut req = HttpRequest::get(
        "https://api.example.com/redirect?to=https%3A%2F%2Fother.example.com%2Fecho",
    );
    req.headers.push(("cookie".into(), b"session=1".to_vec()));
    let r = h.broker.fetch(&shop(), req).await.unwrap();
    let echo = body_str(&r.body);
    assert!(echo.contains("host: other.example.com\n"), "{echo}");
    assert!(!echo.contains("authorization"), "{echo}");
    assert!(!echo.contains("cookie"), "{echo}");
    // Another resource gets no credential for the same origin.
    let mut p = default_policy(vec![dest("https://api.example.com")]);
    p.set(
        res("other"),
        PrincipalPolicy::allow([dest("https://api.example.com")]),
    )
    .unwrap();
    h.broker.set_policy(p);
    let r = h
        .broker
        .fetch(
            &Caller::new(res("other")),
            HttpRequest::get("https://api.example.com/echo"),
        )
        .await
        .unwrap();
    assert!(!body_str(&r.body).contains("authorization"));
}

#[tokio::test]
async fn see_other_turns_post_into_get() {
    let h = harness(vec![dest("https://api.example.com").with_redirects(1)]).await;
    let mut req = HttpRequest::get("https://api.example.com/redirect303");
    req.method = Method::POST;
    req.body = Bytes::from_static(b"payload");
    let r = h.broker.fetch(&shop(), req).await.unwrap();
    let echo = body_str(&r.body);
    assert!(echo.starts_with("method: GET\nbody-len: 0\n"), "{echo}");
}

#[tokio::test]
async fn size_and_time_caps() {
    let h = harness(vec![
        dest("https://api.example.com").with_response_cap(1 << 20),
        dest("https://other.example.com").with_timeout(Duration::from_millis(300)),
    ])
    .await;
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://api.example.com/big"))
        .await
        .unwrap_err();
    assert_eq!(e, EgressError::ResponseTooLarge);
    let t0 = std::time::Instant::now();
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://other.example.com/stall"))
        .await
        .unwrap_err();
    assert_eq!(e, EgressError::Timeout);
    assert!(t0.elapsed() < Duration::from_secs(3));
    // The caller's own deadline can only shorten the destination's.
    let mut req = HttpRequest::get("https://api.example.com/stall");
    req.timeout = Some(Duration::from_millis(200));
    assert_eq!(
        h.broker.fetch(&shop(), req).await.unwrap_err(),
        EgressError::Timeout
    );
    let mut req = HttpRequest::get("https://api.example.com/echo");
    req.method = Method::POST;
    req.body = Bytes::from(vec![0u8; (1 << 20) + 1]);
    assert_eq!(
        h.broker.fetch(&shop(), req).await.unwrap_err(),
        EgressError::RequestTooLarge
    );
    for m in [Method::CONNECT, Method::TRACE] {
        let mut req = HttpRequest::get("https://api.example.com/ok");
        req.method = m;
        assert_eq!(
            h.broker.fetch(&shop(), req).await.unwrap_err(),
            EgressError::BadMethod
        );
    }
}

#[tokio::test]
async fn rate_and_in_flight_limits_fail_at_once() {
    let mut p = EgressPolicy::default();
    p.set(
        res("shop"),
        PrincipalPolicy {
            rate_per_s: 1,
            burst: 2,
            ..PrincipalPolicy::allow([dest("https://api.example.com")])
        },
    )
    .unwrap();
    let h = harness_with(
        p,
        CredentialStore::new(),
        Arc::new(NoLeaseAuthority),
        BrokerConfig::default(),
    )
    .await;
    for _ in 0..2 {
        h.broker
            .fetch(&shop(), HttpRequest::get("https://api.example.com/ok"))
            .await
            .unwrap();
    }
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://api.example.com/ok"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, EgressError::RateLimited { retry_after_ms } if retry_after_ms > 0 && retry_after_ms <= 1000)
    );
}

#[tokio::test]
async fn certificate_must_match_the_allow_listed_name() {
    // `wrong.example.com` is allow-listed and resolves publicly, but the server's certificate does not cover it.
    let h = harness(vec![dest("https://wrong.example.com")]).await;
    h.resolver.set("wrong.example.com", &[&[PUBLIC_A]]);
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://wrong.example.com/ok"))
        .await
        .unwrap_err();
    assert!(matches!(e, EgressError::Tls(_)), "{e:?}");
}

struct AdmitAll;
impl FenceAdmission for AdmitAll {
    fn admit<'a>(&'a self, _c: &'a Caller, _l: &'a FencedLease) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

fn lease(resource: &str) -> FencedLease {
    FencedLease {
        resource: ResourceId::new(resource).unwrap(),
        key: LeaseKey::new("heist/vault 1").unwrap(),
        epoch: FenceEpoch::new(7),
    }
}

#[tokio::test]
async fn fenced_calls_need_admission_and_carry_the_fence() {
    let h = harness(vec![dest("https://api.example.com")]).await;
    let mut req = HttpRequest::get("https://api.example.com/echo");
    req.fence = Some(lease("shop"));
    assert_eq!(
        h.broker.fetch(&shop(), req).await.unwrap_err(),
        EgressError::StaleLease
    );
    let h = harness_with(
        default_policy(vec![dest("https://api.example.com")]),
        CredentialStore::new(),
        Arc::new(AdmitAll),
        BrokerConfig::default(),
    )
    .await;
    let mut req = HttpRequest::get("https://api.example.com/echo");
    req.fence = Some(lease("shop"));
    req.idempotency_key = Some("k-1".into());
    req.receipt = Some(Bytes::from_static(&[0xfb, 0xff]));
    let r = h.broker.fetch(&shop(), req).await.unwrap();
    let echo = body_str(&r.body);
    assert!(
        echo.contains("vn-fence: shop/heist%2Fvault%201;epoch=7\n"),
        "{echo}"
    );
    assert!(echo.contains("idempotency-key: k-1\n"), "{echo}");
    assert!(echo.contains("vn-receipt: -_8\n"), "{echo}");
    // Another resource's lease is refused even by an admitting authority.
    let mut req = HttpRequest::get("https://api.example.com/echo");
    req.fence = Some(lease("bank"));
    assert_eq!(
        h.broker.fetch(&shop(), req).await.unwrap_err(),
        EgressError::StaleLease
    );
}

#[tokio::test]
async fn resources_never_get_raw_sockets_plugins_only_with_grants() {
    let mut p = default_policy(vec![dest("https://api.example.com")]);
    let private = Approval {
        private: true,
        loopback: false,
    };
    p.set(
        plugin("pg"),
        PrincipalPolicy {
            raw: vec![
                RawGrant::parse("db.internal.example:5432", private).unwrap(),
                RawGrant::parse("noapproval.example:5432", Approval::default()).unwrap(),
            ],
            ..PrincipalPolicy::default()
        },
    )
    .unwrap();
    let h = harness_with(
        p,
        CredentialStore::new(),
        Arc::new(NoLeaseAuthority),
        BrokerConfig::default(),
    )
    .await;
    h.resolver.set("db.internal.example", &[&["10.0.0.5"]]);
    h.resolver.set("noapproval.example", &[&["10.0.0.6"]]);
    // TD3: a resource principal has no raw path at all.
    assert_eq!(
        h.broker
            .connect_raw(&shop(), "api.example.com:443")
            .await
            .unwrap_err(),
        EgressError::NotPermitted
    );
    let pg = Caller::new(plugin("pg"));
    let s = h
        .broker
        .connect_raw(&pg, "db.internal.example:5432")
        .await
        .unwrap();
    drop(s);
    assert_eq!(h.dialled_ips(), vec!["10.0.0.5".parse::<IpAddr>().unwrap()]);
    let e = h
        .broker
        .connect_raw(&pg, "noapproval.example:5432")
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::Private,
                ..
            }
        ),
        "{e:?}"
    );
    let e = h
        .broker
        .connect_raw(&pg, "db.internal.example:5433")
        .await
        .unwrap_err();
    assert!(matches!(e, EgressError::NotAllowed { .. }), "{e:?}");
    // Approved-private never opens metadata or link-local.
    h.resolver
        .set("db.internal.example", &[&["169.254.169.254"]]);
    let e = h
        .broker
        .connect_raw(&pg, "db.internal.example:5432")
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::Metadata,
                ..
            }
        ),
        "{e:?}"
    );
}

#[tokio::test]
async fn operator_blocks_cover_cluster_addresses() {
    let mut p = EgressPolicy::new(
        AddressRule {
            extra_denied: vec!["93.184.215.0/24".parse().unwrap()],
        },
        false,
    );
    p.set(
        res("shop"),
        PrincipalPolicy::allow([dest("https://api.example.com")]),
    )
    .unwrap();
    let h = harness_with(
        p,
        CredentialStore::new(),
        Arc::new(NoLeaseAuthority),
        BrokerConfig::default(),
    )
    .await;
    let e = h
        .broker
        .fetch(&shop(), HttpRequest::get("https://api.example.com/ok"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            EgressError::DeniedAddress {
                class: AddrClass::ExtraDenied,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(h.connector.dialled().is_empty());
}

#[tokio::test]
async fn plain_http_only_with_the_dev_switch() {
    let server = common::http_server().await;
    let resolver = Arc::new(ScriptedResolver::default());
    resolver.set("api.example.com", &[&[PUBLIC_A]]);
    let connector = Arc::new(RoutingConnector::new(server));
    let mut p = EgressPolicy::new(AddressRule::default(), true);
    p.set(
        res("shop"),
        PrincipalPolicy::allow([dest("http://api.example.com")]),
    )
    .unwrap();
    let broker = EgressBroker::with_seams(
        BrokerConfig::default(),
        p,
        CredentialStore::new(),
        resolver,
        connector.clone(),
        Arc::new(NoLeaseAuthority),
    )
    .unwrap();
    let r = broker
        .fetch(&shop(), HttpRequest::get("http://api.example.com/ok"))
        .await
        .unwrap();
    assert_eq!(r.body, Bytes::from_static(b"hello"));
    assert_eq!(connector.dialled()[0].port(), 80);
    let mut strict = EgressPolicy::default();
    assert!(
        strict
            .set(
                res("shop"),
                PrincipalPolicy::allow([dest("http://api.example.com")])
            )
            .is_err()
    );
}
