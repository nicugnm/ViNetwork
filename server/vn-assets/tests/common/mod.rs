// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers: a test PKI, a published resource, a running HTTPS listener and a minimal HTTPS client.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use vn_assets::{
    AssetLimits, AssetService, AssetStore, CertResolver, ClientFile, HttpsServer, ManifestSigner,
    SignedManifest, TrustedKeys, publish, server_config,
};
use vn_types::{ResourceId, ResourceVersion};

pub const NAME: &str = "assets.world.test";

pub struct Pki {
    pub roots: rustls::RootCertStore,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// A CA and one leaf valid for `names`.
pub fn pki(names: &[&str]) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "vn-assets test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_params =
        rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    Pki {
        roots,
        chain: vec![leaf.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

pub fn signer() -> ManifestSigner {
    ManifestSigner::from_seed(&[42; 32])
}

pub fn version(major: u32, minor: u32, patch: u32) -> ResourceVersion {
    ResourceVersion {
        major,
        minor,
        patch,
    }
}

pub fn files() -> Vec<ClientFile> {
    vec![
        ClientFile::new("client/main.luau", b"local x = 1\nreturn x\n".to_vec()),
        ClientFile::new("ui/index.html", b"<!doctype html><p>hud</p>".to_vec()),
        ClientFile::new(
            "ui/img/logo.png",
            (0..=255u8).cycle().take(70_000).collect::<Vec<u8>>(),
        ),
    ]
}

pub struct World {
    pub dir: tempfile::TempDir,
    pub store: Arc<AssetStore>,
    pub service: Arc<AssetService>,
    pub signed: SignedManifest,
}

pub fn world_with(limits: AssetLimits) -> World {
    let dir = tempfile::tempdir().unwrap();
    let s = signer();
    let store = Arc::new(
        AssetStore::open(
            dir.path(),
            limits,
            TrustedKeys::new().with(s.verifying_key()),
        )
        .unwrap(),
    );
    let signed = publish(
        &store,
        &s,
        ResourceId::new("hud").unwrap(),
        version(1, 2, 3),
        &files(),
    )
    .unwrap();
    let service = Arc::new(AssetService::new(store.clone()));
    World {
        dir,
        store,
        service,
        signed,
    }
}

pub fn world() -> World {
    world_with(AssetLimits::default())
}

pub struct Running {
    pub addr: SocketAddr,
    pub stop: watch::Sender<bool>,
    pub task: tokio::task::JoinHandle<std::io::Result<()>>,
    pub server: Arc<HttpsServer>,
    pub resolver: Arc<CertResolver>,
}

pub async fn serve(service: Arc<AssetService>, pki: &Pki, limits: AssetLimits) -> Running {
    let key = CertResolver::certified_key(pki.chain.clone(), pki.key.clone_key()).unwrap();
    let resolver = Arc::new(CertResolver::new(key));
    let cfg = server_config(resolver.clone()).unwrap();
    let server = Arc::new(HttpsServer::new(service, cfg, limits));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    Running {
        addr,
        stop,
        task,
        server,
        resolver,
    }
}

pub fn client_config(roots: &rustls::RootCertStore, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

pub type Tls = tokio_rustls::client::TlsStream<TcpStream>;

pub async fn tls_connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> std::io::Result<Tls> {
    let tcp = TcpStream::connect(addr).await?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    connector
        .connect(ServerName::try_from(NAME.to_owned()).unwrap(), tcp)
        .await
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

/// One request over a fresh TLS connection.
pub async fn request(
    addr: SocketAddr,
    roots: &rustls::RootCertStore,
    req: Request<Empty<Bytes>>,
) -> Reply {
    let tls = tls_connect(addr, client_config(roots, &[b"http/1.1"]))
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
    let driver = tokio::spawn(conn);
    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .unwrap()
        .unwrap();
    let (parts, body) = resp.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    driver.abort();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body,
    }
}

pub fn get(path: &str) -> Request<Empty<Bytes>> {
    Request::builder()
        .uri(path)
        .header("host", NAME)
        .body(Empty::new())
        .unwrap()
}
