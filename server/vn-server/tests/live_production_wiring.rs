// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end integration tests verifying live production wiring inside `vn-server` (Batch 2):
//! - Co-located `vn-voice` SFU (`VoiceEdge`) with dual-side V6 audibility & zero cross-layer leaks (ADR-0011)
//! - Persistent `vn-kv` redb hosting across restarts (P9; ADR-0008 §D7)
//! - Live `vn-egress` SSRF defense (`EgressRuntime`; P7/P8)
//! - Live `DevCluster` with `Mgmt` `MapMirror` (`bounds_m` + `layer`), `cluster.*` ops (`HostEnrollBook` /
//!   `HostGrantBook`), ADR-0007 HTTP `/mgmt/v1/health` + `/mgmt/v1/metrics`, and signed `vn-list` `WorldDescriptor`!

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vn_bus::msg::CallId;
use vn_egress::{BrokerConfig, CredentialStore, EgressPolicy, HttpRequest};
use vn_kv::{KvLimits, KvPrincipal, KvWrite, WriteRequest};
use vn_list::{DirectoryQuery, WorldDirectory};
use vn_mgmt::backend::{
    ClusterEnrollRequest, ClusterRelayAddRequest, ClusterVoterRequest, MgmtBackend,
};
use vn_server::config::{Overrides, Profile};
use vn_server::dev;
use vn_server::edge::voice::{VoiceCounters, VoiceEdge};
use vn_server::egress_child::EgressRuntime;
use vn_server::list_heartbeat::{DEFAULT_DESCRIPTOR_TTL_S, ListConfig, ListPublisher};
use vn_server::roles;
use vn_types::{PlayerId, ResourceId, SpaceId, Vec3, WorldId};
use vn_voice::{ClientVoiceChunk, ProximityState, ServerVoiceChunk, VoiceConfig, block_token};

#[test]
fn live_edge_voice_sfu_enforces_v6_layer_isolation_and_blocks() {
    let k_block = [0x42u8; 32];
    let mut voice = VoiceEdge::new(VoiceConfig::default(), k_block);
    let counters = VoiceCounters::default();

    let layer0 = SpaceId::new(1).unwrap();
    let layer1 = SpaceId::new(2).unwrap();
    let alice = PlayerId::new(10).unwrap();
    let bob_same = PlayerId::new(11).unwrap();
    let carol_other_layer = PlayerId::new(12).unwrap();

    voice.upsert_player(
        alice,
        ProximityState {
            space: layer0,
            position: Vec3::new(0.0, 0.0, 0.0),
            range_m: 15.0,
            hidden_or_spectator: false,
            server_muted: false,
            server_deafened: false,
        },
    );
    voice.upsert_player(
        bob_same,
        ProximityState {
            space: layer0,
            position: Vec3::new(4.0, 0.0, 0.0),
            range_m: 15.0,
            hidden_or_spectator: false,
            server_muted: false,
            server_deafened: false,
        },
    );
    voice.upsert_player(
        carol_other_layer,
        ProximityState {
            space: layer1,
            position: Vec3::new(0.0, 0.0, 0.0), // exact same coords, different layer!
            range_m: 15.0,
            hidden_or_spectator: false,
            server_muted: false,
            server_deafened: false,
        },
    );

    let mut valid_frame = vec![0xAA; 48];
    valid_frame[0] = 9 << 3; // RFC 6716 20 ms mono code 0
    let chunk = ClientVoiceChunk {
        slot_mask: 0b0001,
        start: true,
        end: false,
        seq: 1,
        frames: vec![valid_frame],
    };
    let wire = chunk.encode().unwrap();

    let out = voice
        .route_client_chunk(alice, &wire, 1_000, &counters)
        .expect("valid voice chunk routes");
    assert_eq!(
        out.len(),
        1,
        "only same-layer listener receives proximity audio"
    );
    assert_eq!(out[0].0, bob_same);
    let decoded = ServerVoiceChunk::decode(&out[0].1).expect("server voice chunk decodes");
    assert_eq!(decoded.sources.len(), 1);
    assert_eq!(decoded.sources[0].seq, 1);
    assert_eq!(counters.chunks_in.load(Ordering::Relaxed), 1);
    assert_eq!(counters.chunks_out.load(Ordering::Relaxed), 1);

    // Invalid Opus TOC byte is rejected at wire decode without decoding audio.
    let mut bad_wire = wire.clone();
    bad_wire[5] = 0x07; // stereo + multi-frame -> invalid TOC
    assert!(
        voice
            .route_client_chunk(alice, &bad_wire, 1_020, &counters)
            .is_err()
    );
    assert_eq!(counters.rejected.load(Ordering::Relaxed), 1);

    // Unlinkable block token silences alice for bob.
    let tok = block_token(&k_block, bob_same, alice);
    voice.add_block_token(bob_same, tok);
    let chunk2 = ClientVoiceChunk {
        slot_mask: 0b0001,
        start: false,
        end: true,
        seq: 2,
        frames: chunk.frames,
    };
    let out2 = voice
        .route_client_chunk(alice, &chunk2.encode().unwrap(), 1_040, &counters)
        .unwrap();
    assert!(out2.is_empty(), "blocked speaker produces zero packets");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_kv_persists_across_restarts_and_egress_blocks_ssrf() {
    let tmp = tempfile::tempdir().unwrap();
    let tag = [0x7Bu8; 32];
    let res = ResourceId::new("metrics").unwrap();
    let principal = KvPrincipal::new(res.clone());

    {
        let kv = roles::kv::open(tmp.path(), tag, KvLimits::default()).unwrap();
        let req = WriteRequest {
            namespace: res.clone(),
            write: KvWrite::Set {
                key: b"hello".to_vec(),
                value: b"world".to_vec(),
            },
            if_version: None,
            fence: None,
            call_id: CallId::from_parts(vn_types::UnixMillis::now().get(), [1u8; 10]),
        };
        kv.write(&principal, req).await.expect("kv write succeeds");
        let got = kv
            .get(&principal, &res, b"hello")
            .await
            .unwrap()
            .expect("entry present");
        assert_eq!(got.value, b"world");
        kv.shutdown();
    }

    // Reopen persistent redb on the same directory and verify durability.
    let kv2 = roles::kv::open(tmp.path(), tag, KvLimits::default()).unwrap();
    let got2 = kv2
        .get(&principal, &res, b"hello")
        .await
        .unwrap()
        .expect("entry survived restart");
    assert_eq!(got2.value, b"world");
    kv2.shutdown();

    // Verify live EgressRuntime refuses SSRF metadata IP and raw loopback connect.
    let egress = EgressRuntime::new(
        BrokerConfig::default(),
        EgressPolicy::default(),
        CredentialStore::default(),
    )
    .unwrap();
    let mut ssrf = HttpRequest::get("http://169.254.169.254/latest/meta-data/");
    ssrf.timeout = Some(Duration::from_secs(1));
    assert!(egress.resource_http(&res, ssrf).await.is_err());
    assert!(egress.plugin_connect(&res, "127.0.0.1:22").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_dev_cluster_wires_mgmt_leases_cluster_ops_http_metrics_and_list_publisher() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = vn_server::config::resolve(
        tmp.path(),
        &Overrides {
            profile: Some(Profile::Dev),
            bind: Some("127.0.0.1:0".parse().unwrap()),
            workers: Some(2),
            ..Overrides::default()
        },
    )
    .unwrap();

    let cluster = dev::start(&cfg).await.expect("dev cluster starts");

    // Wait briefly for cm to lease Cells into MapMirror.
    let mut leased = 0;
    for _ in 0..40 {
        leased = cluster.leased_cells();
        if leased > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(leased > 0, "cm leased cells into live MapMirror");
    assert!(cluster.kv.is_some(), "dev cluster opened persistent vn-kv");

    // Query live management UDS via MgmtClient: leases carry real bounds_m and layer!
    let sock = cfg.mgmt_socket();
    let (status, leases, nodes, enroll, relay, voter_add, voter_rem) =
        tokio::task::spawn_blocking(move || {
            let mut client = vn_mgmt::MgmtClient::connect(&sock, Duration::from_secs(5))
                .expect("mgmt client connects");
            let status = client.status().expect("status");
            let leases = client.leases(None).expect("leases");
            let nodes = client.cluster_nodes_list().expect("cluster.nodes.list");
            let enroll = client
                .cluster_enroll(&ClusterEnrollRequest {
                    roles: vec!["cell-worker".to_owned()],
                    host_key: None,
                    ttl_secs: Some(300),
                })
                .expect("cluster.enroll");
            let relay = client
                .cluster_relays_add(&ClusterRelayAddRequest {
                    endpoint: "relay1.example.invalid:30120".to_owned(),
                    fingerprint_sha256: "aa".repeat(32),
                    region: Some("eu-west".to_owned()),
                })
                .expect("cluster.relays.add");
            let voter_add = client
                .cluster_voters_add(&ClusterVoterRequest {
                    group: "cm".to_owned(),
                    node: 99,
                })
                .expect("cluster.voters.add");
            let voter_rem = client
                .cluster_voters_remove(&ClusterVoterRequest {
                    group: "cm".to_owned(),
                    node: 99,
                })
                .expect("cluster.voters.remove");
            (status, leases, nodes, enroll, relay, voter_add, voter_rem)
        })
        .await
        .unwrap();

    assert!(!leases.cells.is_empty());
    assert!(
        leases
            .cells
            .iter()
            .all(|c| c.bounds_m.is_some() && c.layer == Some(0)),
        "live leases carry integer-metre bounds_m and layer=0"
    );
    assert!(!nodes.hosts.is_empty(), "local CA host registered");
    assert!(enroll.join_bundle.starts_with("vnjoin1_"));
    vn_ca::host_enroll::JoinBundle::parse(&enroll.join_bundle).expect("join bundle parses cleanly");
    assert!(relay.added);
    assert!(voter_add.voters.contains(&99));
    assert!(!voter_rem.voters.contains(&99));

    // Verify persistent hash-chained run/mgmt/audit.jsonl was written & verifies offline!
    let audit_path = cfg.mgmt_socket().parent().unwrap().join("audit.jsonl");
    let audit_raw = std::fs::read_to_string(&audit_path).expect("audit.jsonl created");
    let audit_count = vn_mgmt::verify_audit_chain(&audit_raw, &[], None, None)
        .expect("live audit.jsonl hash chain valid");
    assert!(
        audit_count >= 5,
        "expected login + audited cluster ops in audit.jsonl, got {audit_count}"
    );

    // Bind ADR-0007 MgmtHttpServer over real TCP and query /mgmt/v1/health + /mgmt/v1/metrics.
    let (http_stop_tx, http_stop_rx) = tokio::sync::watch::channel(false);
    let backend = Arc::new(roles::mgmt::LocalBackend::new(roles::mgmt::LocalView {
        world: cluster.world,
        profile: cfg.profile,
        public: false,
        started: std::time::Instant::now(),
        clock: None,
        auth: Some(cluster.auth.clone()),
        workers: cluster.workers.clone(),
        edge: Some(cluster.edge.clone()),
        map: Some(cluster.map.clone()),
        children: Arc::new(Vec::new),
        capacity: 10_000,
        reload: None,
        load: None,
        backup: None,
        kick: None,
        cluster: Some(cluster.cluster.clone()),
    }));
    assert!(backend.status().await.is_ok());
    let http_addr = roles::mgmt::spawn_http(
        cluster.world,
        "127.0.0.1:0".parse().unwrap(),
        backend,
        http_stop_rx,
    )
    .await
    .expect("http mgmt server binds");

    // 1. Unauthenticated /mgmt/v1/health returns 200 OK.
    let mut health_stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    health_stream
        .write_all(b"GET /mgmt/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut health_resp = String::new();
    health_stream
        .read_to_string(&mut health_resp)
        .await
        .unwrap();
    assert!(
        health_resp.contains("200 OK"),
        "health returned 200: {health_resp}"
    );

    // 2. Unauthenticated /mgmt/v1/metrics enforces ADR-0007 PoP (RFC 9457 401 problem+json).
    let mut stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    stream
        .write_all(b"GET /mgmt/v1/metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.contains("401 Unauthorized") && resp.contains("application/problem+json"),
        "ADR-0007 PoP enforced on /mgmt/v1/metrics: {resp}"
    );
    let _ = http_stop_tx.send(true);

    // Sign a live WorldDescriptor from status and register it into vn-list WorldDirectory (TOFU).
    let list_pub = ListPublisher::open(
        tmp.path(),
        ListConfig {
            world_id: WorldId::new(cluster.world.get()),
            name: "ViNetwork Live Test".to_owned(),
            region: "eu-west".to_owned(),
            join_url: "https://join.example.invalid/join".to_owned(),
            front_spki_sha256: [0x11; 32],
            tags: vec!["freeroam".to_owned()],
            ttl_s: DEFAULT_DESCRIPTOR_TTL_S,
        },
    )
    .expect("list publisher opens");
    let desc = list_pub
        .build_from_status(&status)
        .expect("signed descriptor valid");
    let mut dir = WorldDirectory::new();
    dir.publish(desc.clone(), desc.body.issued_at_s)
        .expect("TOFU directory accepts live signed descriptor");
    let found = dir.query(&DirectoryQuery::default(), desc.body.issued_at_s);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].body.world_id, cluster.world);

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_udp_voice_chunk_routes_to_nearby_client_and_drops_far_client() {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use vn_net::{Client, ClientConfig, ClientEvent, ClientState, DevTokenMint};
    use vn_proto::channel::ChannelId;
    use vn_proto::vnp::{Chunk, chunk_type};
    use vn_types::SessionId;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = vn_server::config::resolve(
        tmp.path(),
        &Overrides {
            profile: Some(Profile::Dev),
            bind: Some("127.0.0.1:0".parse().unwrap()),
            workers: Some(2),
            ..Overrides::default()
        },
    )
    .unwrap();
    let cluster = dev::start(&cfg).await.expect("dev cluster starts");

    // Wait for every Cell to be leased.
    for _ in 0..80 {
        if cluster.leased_cells() >= cluster.world_map.cell_count() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Pick 3 SessionIds from World::placement: speaker + nearby listener (< 10 m) + far listener (> 100 m).
    let sid_a = SessionId::new(1001).unwrap();
    let pos_a = cluster.world_map.placement(sid_a);
    let dist_xy = |p: Vec3, q: Vec3| ((p.x - q.x).powi(2) + (p.y - q.y).powi(2)).sqrt();
    let sid_near = (1002u64..10_000)
        .filter_map(|n| SessionId::new(n).ok())
        .find(|&s| dist_xy(pos_a, cluster.world_map.placement(s)) < 10.0)
        .expect("found nearby spawn session");
    let sid_far = (1002u64..10_000)
        .filter_map(|n| SessionId::new(n).ok())
        .find(|&s| dist_xy(pos_a, cluster.world_map.placement(s)) > 100.0)
        .expect("found far spawn session");

    let mint = DevTokenMint::new(
        vn_net::crypto::Key::from_bytes(cluster.token_key),
        cluster.world,
    );
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let hello = vn_proto::control::seal_envelope(&vn_proto::control::Hello {
        proto_minor: vn_proto::PROTOCOL_MINOR,
        features: 0,
        build: 1,
        adapter_id: vn_types::BoundedString::try_from("mock").unwrap(),
        adapter_version: 1,
        schema_hash: [0; 32],
    })
    .unwrap();

    struct Peer {
        sock: std::net::UdpSocket,
        client: Client,
        hello_sent: bool,
        welcomed: bool,
        voice_rx: Vec<Vec<u8>>,
    }
    let make_peer = |sid: SessionId, seed: u8| {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let tok = mint
            .mint(
                sid,
                &[cluster.addr],
                now_unix,
                &mut StdRng::seed_from_u64(u64::from(seed)),
            )
            .unwrap();
        let mut ccfg = ClientConfig::new(vn_proto::PROTOCOL_ID);
        ccfg.rng_seed = Some([seed; 32]);
        let mut client = Client::new(ccfg);
        client
            .connect_bytes(std::time::Instant::now(), &tok)
            .unwrap();
        Peer {
            sock,
            client,
            hello_sent: false,
            welcomed: false,
            voice_rx: Vec::new(),
        }
    };

    let mut peers = [
        make_peer(sid_a, 1),
        make_peer(sid_near, 2),
        make_peer(sid_far, 3),
    ];

    let mut buf = [0u8; 2048];
    let mut pump = |peers: &mut [Peer; 3]| {
        let now = std::time::Instant::now();
        for p in peers.iter_mut() {
            while let Ok((n, from)) = p.sock.recv_from(&mut buf) {
                p.client.handle_datagram(now, from, &buf[..n]);
            }
            p.client.update(now);
            while let Some(ev) = p.client.poll_event() {
                match ev {
                    ClientEvent::Connected { .. } if !p.hello_sent => {
                        p.client.send(ChannelId::Control, &hello).unwrap();
                        p.hello_sent = true;
                    }
                    ClientEvent::Message {
                        channel: ChannelId::Control,
                        data,
                    } => {
                        if let Ok(env) = vn_proto::control::open_envelope(&data)
                            && env.ty == vn_proto::control::types::WELCOME
                        {
                            p.welcomed = true;
                        }
                    }
                    ClientEvent::Chunk {
                        chunk_type: chunk_type::VOICE,
                        body,
                    } => p.voice_rx.push(body),
                    _ => {}
                }
            }
            while let Some(tx) = p.client.poll_transmit() {
                let _ = p.sock.send_to(&tx.data, tx.to);
            }
            let _ = p.client.state() == ClientState::Connected;
        }
    };

    // Drive handshake + bind + Welcome for all 3 real encrypted UDP clients.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !peers.iter().all(|p| p.welcomed) && std::time::Instant::now() < deadline {
        pump(&mut peers);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        peers.iter().all(|p| p.welcomed),
        "all 3 real encrypted UDP clients bound and received Welcome"
    );

    // Wait one 5 Hz voice position sync window (250 ms) so authoritative positions are synced too.
    let sync_end = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < sync_end {
        pump(&mut peers);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Speaker (peers[0]) sends a valid RFC 6716 20 ms mono Opus payload inside VNP 0x0A VOICE.
    let mut valid_frame = vec![0x5Au8; 40];
    valid_frame[0] = 9 << 3;
    let wire = ClientVoiceChunk {
        slot_mask: 0b0001,
        start: true,
        end: true,
        seq: 7,
        frames: vec![valid_frame.clone()],
    }
    .encode()
    .unwrap();
    peers[0]
        .client
        .send_chunk(&Chunk::Voice(&wire), false)
        .expect("client queues 0x0A VOICE chunk");

    let rx_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while peers[1].voice_rx.is_empty() && std::time::Instant::now() < rx_deadline {
        pump(&mut peers);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Keep pumping briefly to verify far client truly receives nothing.
    let quiet_end = std::time::Instant::now() + Duration::from_millis(200);
    while std::time::Instant::now() < quiet_end {
        pump(&mut peers);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        peers[1].voice_rx.len(),
        1,
        "nearby listener received exactly 1 forwarded 0x0A VOICE chunk over encrypted UDP"
    );
    let decoded = ServerVoiceChunk::decode(&peers[1].voice_rx[0]).expect("valid ServerVoiceChunk");
    assert_eq!(decoded.sources.len(), 1);
    assert_eq!(decoded.sources[0].seq, 7);
    assert_eq!(decoded.sources[0].frames, vec![valid_frame]);
    assert!(
        peers[0].voice_rx.is_empty(),
        "speaker does not receive its own voice echo"
    );
    assert!(
        peers[2].voice_rx.is_empty(),
        "far client (> 100 m) receives zero voice packets (V6 proximity isolation)"
    );
    assert_eq!(cluster.edge.voice.chunks_in.load(Ordering::Relaxed), 1);
    assert_eq!(cluster.edge.voice.chunks_out.load(Ordering::Relaxed), 1);
    assert_eq!(cluster.edge.voice.rejected.load(Ordering::Relaxed), 0);

    cluster.shutdown();
}
