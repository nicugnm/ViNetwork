// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test harness: a local HTTPS server, a scripted resolver and a recording connector.
//!
//! The broker validates resolved addresses as usual; the [`RoutingConnector`] records every address the broker
//! asked for and then connects to the local test server instead. So tests see exactly which (checked) addresses the
//! broker would have dialled, while the HTTP/TLS exchange is real.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use vn_egress::net::BoxFuture;
use vn_egress::{Connector, Resolver};

pub const PUBLIC_A: &str = "93.184.215.14";
pub const PUBLIC_B: &str = "151.101.1.69";

pub struct Pki {
    pub roots: rustls::RootCertStore,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// A CA and one leaf valid for the given DNS names.
pub fn pki(names: &[&str]) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "vn-egress test CA");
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

async fn route(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let mut echo = String::new();
    for (n, v) in req.headers() {
        echo.push_str(&format!(
            "{}: {}\n",
            n,
            String::from_utf8_lossy(v.as_bytes())
        ));
    }
    let method = req.method().clone();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let resp = match path.as_str() {
        "/ok" => Response::new(Full::new(Bytes::from_static(b"hello"))),
        "/echo" => Response::new(Full::new(Bytes::from(format!(
            "method: {method}\nbody-len: {}\n{echo}",
            body.len()
        )))),
        "/big" => Response::new(Full::new(Bytes::from(vec![b'x'; 2 << 20]))),
        "/big-chunked" => {
            // No Content-Length known up front is simulated by a big body; Limited catches it either way.
            Response::new(Full::new(Bytes::from(vec![b'y'; 3 << 20])))
        }
        "/stall" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Response::new(Full::new(Bytes::new()))
        }
        "/redirect" => {
            let to = query.strip_prefix("to=").unwrap_or("/ok");
            let to = percent_decode(to);
            Response::builder()
                .status(StatusCode::FOUND)
                .header("location", to)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "/redirect303" => Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header("location", "/echo")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/loop" => Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header("location", "/loop")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    };
    Ok(resp)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap();
            out.push(h);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Starts the HTTPS test server; returns its loopback address.
pub async fn https_server(pki: &Pki) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.chain.clone(), pki.key.clone_key())
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), hyper::service::service_fn(route))
                    .await;
            });
        }
    });
    addr
}

/// A plain-HTTP test server (for the dev-only `allow_plain_http` path).
pub async fn http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), hyper::service::service_fn(route))
                    .await;
            });
        }
    });
    addr
}

/// DNS answers by name; each lookup pops the next answer, the last one repeats.
#[derive(Default)]
pub struct ScriptedResolver {
    answers: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
    pub lookups: Mutex<Vec<String>>,
}

impl ScriptedResolver {
    pub fn set(&self, host: &str, answers: &[&[&str]]) {
        let v = answers
            .iter()
            .map(|a| a.iter().map(|s| s.parse().unwrap()).collect())
            .collect();
        self.answers.lock().unwrap().insert(host.to_owned(), v);
    }
    pub fn lookup_count(&self, host: &str) -> usize {
        self.lookups
            .lock()
            .unwrap()
            .iter()
            .filter(|h| *h == host)
            .count()
    }
}

impl Resolver for ScriptedResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.lookups.lock().unwrap().push(host.to_owned());
            let mut map = self.answers.lock().unwrap();
            let Some(list) = map.get_mut(host) else {
                return Err(io::Error::new(io::ErrorKind::NotFound, "nxdomain"));
            };
            if list.len() > 1 {
                Ok(list.remove(0))
            } else {
                Ok(list.first().cloned().unwrap_or_default())
            }
        })
    }
}

/// Records every address the broker dialled and connects to the test server instead.
pub struct RoutingConnector {
    pub to: SocketAddr,
    pub dialled: Mutex<Vec<SocketAddr>>,
}

impl RoutingConnector {
    pub fn new(to: SocketAddr) -> Self {
        Self {
            to,
            dialled: Mutex::new(Vec::new()),
        }
    }
    pub fn dialled(&self) -> Vec<SocketAddr> {
        self.dialled.lock().unwrap().clone()
    }
}

impl Connector for RoutingConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            self.dialled.lock().unwrap().push(addr);
            TcpStream::connect(self.to).await
        })
    }
}
