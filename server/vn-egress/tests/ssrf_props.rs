// SPDX-License-Identifier: MIT OR Apache-2.0
//! Property tests of the SSRF oracle (contracts §5.12; threat model T-23; FZ-20): whatever DNS answers and URL hosts
//! an attacker controls, the broker only ever dials public addresses it took from the one answer it checked, and a
//! single refused address refuses the whole hop.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use common::{RoutingConnector, ScriptedResolver, https_server, pki};
use proptest::prelude::*;
use vn_egress::addr::classify;
use vn_egress::{
    AddrClass, BrokerConfig, Caller, CredentialStore, Destination, EgressBroker, EgressError,
    EgressPolicy, HttpRequest, NoLeaseAuthority, Principal, PrincipalPolicy,
};
use vn_types::ResourceId;

const NAME: &str = "api.example.com";

/// Addresses an attacker's DNS might return: cloud metadata, loopback, private, CGNAT, link-local, multicast,
/// broadcast, unspecified and every IPv6 wrapper of them (mapped, translated, compatible, NAT64, 6to4, Teredo).
const HOSTILE: &[&str] = &[
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.10",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:0:a00:1",
    "::127.0.0.1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::a00:1",
    "2002:7f00:1::",
    "2001::1",
    "fe80::1",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
];
const PUBLIC: &[&str] = &[
    "93.184.215.14",
    "151.101.1.69",
    "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
];

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        3 => prop::sample::select(HOSTILE).prop_map(|s| s.parse().unwrap()),
        2 => prop::sample::select(PUBLIC).prop_map(|s| s.parse().unwrap()),
        1 => any::<u32>().prop_map(|n| IpAddr::V4(Ipv4Addr::from(n))),
        1 => any::<u128>().prop_map(|n| IpAddr::V6(Ipv6Addr::from(n))),
    ]
}

struct H {
    broker: EgressBroker,
    resolver: Arc<ScriptedResolver>,
    connector: Arc<RoutingConnector>,
}

async fn harness() -> H {
    let pki = pki(&[NAME]);
    let server = https_server(&pki).await;
    let resolver = Arc::new(ScriptedResolver::default());
    let connector = Arc::new(RoutingConnector::new(server));
    let mut policy = EgressPolicy::default();
    let shop = Principal::Resource(ResourceId::new("shop").unwrap());
    policy
        .set(
            shop,
            PrincipalPolicy::allow([Destination::parse(&format!("https://{NAME}"))
                .unwrap()
                .with_redirects(2)]),
        )
        .unwrap();
    let config = BrokerConfig {
        roots: Some(pki.roots.clone()),
        ..BrokerConfig::default()
    };
    let broker = EgressBroker::with_seams(
        config,
        policy,
        CredentialStore::new(),
        resolver.clone(),
        connector.clone(),
        Arc::new(NoLeaseAuthority),
    )
    .unwrap();
    H {
        broker,
        resolver,
        connector,
    }
}

fn caller() -> Caller {
    Caller::new(Principal::Resource(ResourceId::new("shop").unwrap()))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(160))]

    /// DNS answers (first and rebinding second) are attacker-chosen; the broker dials only public addresses from the
    /// first answer, and only if every address in it is public.
    #[test]
    fn only_checked_public_addresses_are_ever_dialled(
        first in proptest::collection::vec(arb_ip(), 1..6),
        second in proptest::collection::vec(arb_ip(), 1..6),
        path in prop::sample::select(&["/ok", "/redirect?to=/ok", "/redirect?to=https://api.example.com/ok"][..]),
    ) {
        let rt = rt();
        rt.block_on(async {
            let h = harness().await;
            let to_s = |v: &[IpAddr]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
            let (a, b) = (to_s(&first), to_s(&second));
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            let b: Vec<&str> = b.iter().map(String::as_str).collect();
            h.resolver.set(NAME, &[&a, &b]);
            let result = h.broker.fetch(&caller(), HttpRequest::get(format!("https://{NAME}{path}"))).await;
            let dialled: Vec<IpAddr> = h.connector.dialled().iter().map(SocketAddr::ip).collect();
            for ip in &dialled {
                prop_assert_eq!(classify(*ip), AddrClass::Public, "dialled {}", ip);
            }
            let first_public = first.iter().all(|ip| classify(*ip) == AddrClass::Public);
            if first_public {
                // The first hop dialled an address from the first answer.
                prop_assert!(dialled.first().is_some_and(|ip| first.contains(ip)), "{:?} not from {:?}", dialled, first);
            } else {
                prop_assert!(dialled.is_empty(), "dialled {:?} from a refused answer {:?}", dialled, first);
                let refused = matches!(result, Err(EgressError::DeniedAddress { .. }));
                prop_assert!(refused, "{:?}", result);
            }
            // A redirect hop re-resolves: if it reached the second answer, that one was checked whole too.
            if dialled.len() > 1 {
                prop_assert!(second.iter().all(|ip| classify(*ip) == AddrClass::Public), "second answer {:?}", second);
            }
            Ok(())
        })?;
    }

    /// Attacker-shaped hosts (numeric forms, userinfo, ports, brackets, percent escapes) never reach DNS or a dial
    /// unless they are exactly the allow-listed name.
    #[test]
    fn hostile_hosts_never_resolve_or_dial(host in "[0-9a-fx.:@%\\[\\]]{1,24}|0x[0-9a-f]{1,8}|[0-9]{1,10}|api\\.example\\.com[@:.%][a-z0-9.:]{0,12}") {
        let rt = rt();
        rt.block_on(async {
            let h = harness().await;
            h.resolver.set(NAME, &[&["93.184.215.14"]]);
            let r = h.broker.fetch(&caller(), HttpRequest::get(format!("https://{host}/ok"))).await;
            let dialled = h.connector.dialled();
            let lookups = h.resolver.lookups.lock().unwrap().clone();
            // Whatever the outcome, DNS saw only the exact allow-listed name (a success means the URL normalised to
            // that origin, e.g. an explicit ":443").
            prop_assert!(lookups.iter().all(|l| l == NAME), "{} resolved {:?} ({:?})", host, lookups, r);
            if lookups.is_empty() {
                prop_assert!(dialled.is_empty(), "{} dialled without a lookup", host);
            }
            for ip in dialled.iter().map(SocketAddr::ip) {
                prop_assert_eq!(classify(ip), AddrClass::Public);
            }
            Ok(())
        })?;
    }
}
