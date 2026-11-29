// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay-link control session (ADR-0002 rev 4 §D2.2; contracts B6, B11, §5.7).
//!
//! TCP + TLS 1.3 with mutual authentication under the world's CA (rustls with the `ring` provider only, see the
//! workspace manifest). **The site always dials**: a gateway connects to the relay; a relay only accepts and never
//! contacts the site. The relay has **no control-plane RPCs**: the session carries only a hello exchange, keep-alives,
//! signed snapshots (membership, allow-map) and deny entries, all of which the relay verifies itself.
//!
//! After the handshake both ends derive the link key from the TLS exporter
//! ([`LinkKey::from_tls`](crate::link::LinkKey::from_tls)), so the UDP data link is keyed per session and the key
//! never exists outside the two processes.
//!
//! Control frames: `len u32 ‖ type u16 ‖ body`, little-endian, `len` = 2 + body length ≤ 2 MiB + 64 `[INVENTED]`.
//! ALPN `vn-relay-link/1` `[INVENTED]`.
//!
//! Peer authorization (B4: receivers check role and domain from the certificate) is delegated to a
//! [`PeerAuthorizer`] because the certificate extension that carries `(world, node, roles, domain)` is `vn-ca`'s to
//! define. TODO(M3): a `vn-ca`-backed authorizer that requires role `gateway` (or `front` for web relays), domain
//! `edge` and NodeId = the claimed gateway id (contracts B11).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vn_types::NodeId;

use crate::link::{LinkKey, RelayId};
use crate::snapshot::MAX_SNAPSHOT_BYTES;

/// ALPN protocol of the control session.
pub const ALPN: &[u8] = b"vn-relay-link/1";
/// Control protocol version carried in Hello/Welcome.
pub const CONTROL_VERSION: u8 = 1;
/// Largest control frame body.
pub const MAX_CONTROL_BODY: usize = MAX_SNAPSHOT_BYTES + 64;

/// Errors of the control session.
#[derive(Debug, Error)]
pub enum ControlError {
    /// TLS configuration or handshake failure.
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Malformed or oversized control frame.
    #[error("malformed control frame: {0}")]
    Malformed(&'static str),
    /// Peer not authorized for the claimed identity.
    #[error("peer not authorized")]
    Unauthorized,
    /// Handshake or read deadline passed.
    #[error("control session timed out")]
    Timeout,
    /// ALPN mismatch.
    #[error("wrong ALPN")]
    Alpn,
    /// Incompatible control version.
    #[error("incompatible control version {0}")]
    Version(u8),
}

/// The certificate chain, private key and world roots of one end.
#[derive(Debug)]
pub struct ControlIdentity {
    /// End-entity certificate first.
    pub chain: Vec<CertificateDer<'static>>,
    /// The private key.
    pub key: PrivateKeyDer<'static>,
    /// The world's trust anchors.
    pub roots: Arc<RootCertStore>,
}

/// Decides whether a peer certificate may act as the claimed gateway.
pub trait PeerAuthorizer: Send + Sync {
    /// `end_entity` already chains to the world roots (rustls verified it).
    fn authorize(&self, end_entity: &CertificateDer<'_>, gateway: NodeId) -> bool;
}

/// Accepts any peer that chains to the world roots. **Development and tests only**; see the module docs.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChainOnlyAuthorizer;

impl PeerAuthorizer for ChainOnlyAuthorizer {
    fn authorize(&self, _end_entity: &CertificateDer<'_>, _gateway: NodeId) -> bool {
        true
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS acceptor for the relay end: TLS 1.3 only, client certificates required.
pub fn relay_acceptor(id: &ControlIdentity) -> Result<TlsAcceptor, ControlError> {
    let p = provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(id.roots.clone(), p.clone())
        .build()
        .map_err(|e| ControlError::Tls(rustls::Error::General(e.to_string())))?;
    let mut cfg = ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(id.chain.clone(), id.key.clone_key())?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// TLS connector for the gateway end: TLS 1.3 only, presents its certificate.
pub fn gateway_connector(id: &ControlIdentity) -> Result<TlsConnector, ControlError> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(id.roots.clone())
        .with_client_auth_cert(id.chain.clone(), id.key.clone_key())?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    /// Gateway → relay, first frame: who dials.
    Hello {
        /// Control version.
        version: u8,
        /// The dialling gateway.
        gateway: NodeId,
    },
    /// Relay → gateway, answer to Hello.
    Welcome {
        /// Control version.
        version: u8,
        /// The relay.
        relay: RelayId,
    },
    /// Liveness (either direction).
    KeepAlive,
    /// A signed snapshot (membership or allow-map), verified by the relay.
    Snapshot(Vec<u8>),
    /// T10 deny entry for `(IP, port)` (post-validation failures only).
    Deny {
        /// The address.
        addr: SocketAddr,
        /// Seconds.
        ttl_s: u16,
    },
}

const T_HELLO: u16 = 1;
const T_WELCOME: u16 = 2;
const T_KEEPALIVE: u16 = 3;
const T_SNAPSHOT: u16 = 4;
const T_DENY: u16 = 5;

impl ControlMessage {
    fn encode(&self) -> (u16, Vec<u8>) {
        match self {
            ControlMessage::Hello { version, gateway } => {
                let mut b = vec![*version];
                b.extend_from_slice(&gateway.get().to_le_bytes());
                (T_HELLO, b)
            }
            ControlMessage::Welcome { version, relay } => {
                let mut b = vec![*version];
                b.extend_from_slice(&relay.0.to_le_bytes());
                (T_WELCOME, b)
            }
            ControlMessage::KeepAlive => (T_KEEPALIVE, Vec::new()),
            ControlMessage::Snapshot(s) => (T_SNAPSHOT, s.clone()),
            ControlMessage::Deny { addr, ttl_s } => {
                let mut b = Vec::with_capacity(21);
                match addr.ip() {
                    IpAddr::V4(v4) => {
                        b.push(4);
                        b.extend_from_slice(&v4.octets());
                        b.extend_from_slice(&[0u8; 12]);
                    }
                    IpAddr::V6(v6) => {
                        b.push(6);
                        b.extend_from_slice(&v6.octets());
                    }
                }
                b.extend_from_slice(&addr.port().to_le_bytes());
                b.extend_from_slice(&ttl_s.to_le_bytes());
                (T_DENY, b)
            }
        }
    }

    fn decode(ty: u16, body: &[u8]) -> Result<Self, ControlError> {
        let mut r = vn_types::Reader::new(body);
        let m = |_| ControlError::Malformed("body");
        let msg = match ty {
            T_HELLO => ControlMessage::Hello {
                version: r.read_u8().map_err(m)?,
                gateway: NodeId::new(r.read_u32().map_err(m)?),
            },
            T_WELCOME => ControlMessage::Welcome {
                version: r.read_u8().map_err(m)?,
                relay: RelayId(r.read_u16().map_err(m)?),
            },
            T_KEEPALIVE => ControlMessage::KeepAlive,
            T_SNAPSHOT => {
                let s = r.read_slice(r.remaining()).map_err(m)?;
                ControlMessage::Snapshot(s.to_vec())
            }
            T_DENY => {
                let fam = r.read_u8().map_err(m)?;
                let a: [u8; 16] = r.read_array().map_err(m)?;
                let port = r.read_u16().map_err(m)?;
                let ttl_s = r.read_u16().map_err(m)?;
                let ip = match fam {
                    4 => {
                        let (v4, rest) = a.split_at(4);
                        if rest.iter().any(|b| *b != 0) {
                            return Err(ControlError::Malformed("deny address"));
                        }
                        let o: [u8; 4] = v4
                            .try_into()
                            .map_err(|_| ControlError::Malformed("deny address"))?;
                        IpAddr::V4(Ipv4Addr::from(o))
                    }
                    6 => IpAddr::V6(Ipv6Addr::from(a)),
                    _ => return Err(ControlError::Malformed("deny family")),
                };
                ControlMessage::Deny {
                    addr: SocketAddr::new(ip, port),
                    ttl_s,
                }
            }
            _ => return Err(ControlError::Malformed("unknown type")),
        };
        r.finish()
            .map_err(|_| ControlError::Malformed("trailing bytes"))?;
        Ok(msg)
    }
}

/// Writes one control frame.
pub async fn write_message<S: AsyncWrite + Unpin>(
    s: &mut S,
    msg: &ControlMessage,
) -> Result<(), ControlError> {
    let (ty, body) = msg.encode();
    if body.len() > MAX_CONTROL_BODY {
        return Err(ControlError::Malformed("body too large"));
    }
    let len = u32::try_from(body.len().saturating_add(2))
        .map_err(|_| ControlError::Malformed("length"))?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(6));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&ty.to_le_bytes());
    frame.extend_from_slice(&body);
    s.write_all(&frame).await?;
    s.flush().await?;
    Ok(())
}

/// Reads one control frame. The length is checked before any allocation.
pub async fn read_message<S: AsyncRead + Unpin>(s: &mut S) -> Result<ControlMessage, ControlError> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await?;
    let len =
        usize::try_from(u32::from_le_bytes(len)).map_err(|_| ControlError::Malformed("length"))?;
    if !(2..=MAX_CONTROL_BODY.saturating_add(2)).contains(&len) {
        return Err(ControlError::Malformed("length"));
    }
    let mut ty = [0u8; 2];
    s.read_exact(&mut ty).await?;
    let mut body = vec![0u8; len.saturating_sub(2)];
    s.read_exact(&mut body).await?;
    ControlMessage::decode(u16::from_le_bytes(ty), &body)
}

/// A control session the relay accepted.
#[derive(Debug)]
pub struct AcceptedLink<IO> {
    /// The authenticated gateway.
    pub gateway: NodeId,
    /// The data-link key of this session.
    pub key: LinkKey,
    /// The TLS stream for further control frames.
    pub stream: tokio_rustls::server::TlsStream<IO>,
}

/// A control session a gateway dialled.
#[derive(Debug)]
pub struct DialedLink<IO> {
    /// The relay.
    pub relay: RelayId,
    /// The data-link key of this session.
    pub key: LinkKey,
    /// The TLS stream for further control frames.
    pub stream: tokio_rustls::client::TlsStream<IO>,
}

/// Relay end: TLS handshake, Hello → authorize → Welcome, key export. Bounded by `deadline`.
pub async fn accept_link<IO>(
    acceptor: &TlsAcceptor,
    io: IO,
    relay: RelayId,
    authorizer: &dyn PeerAuthorizer,
    deadline: Duration,
) -> Result<AcceptedLink<IO>, ControlError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        let mut stream = acceptor.accept(io).await?;
        let (_, conn) = stream.get_ref();
        if conn.alpn_protocol() != Some(ALPN) {
            return Err(ControlError::Alpn);
        }
        let ControlMessage::Hello { version, gateway } = read_message(&mut stream).await? else {
            return Err(ControlError::Malformed("expected Hello"));
        };
        if version != CONTROL_VERSION {
            return Err(ControlError::Version(version));
        }
        let (_, conn) = stream.get_ref();
        let ee = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(ControlError::Unauthorized)?;
        if !authorizer.authorize(ee, gateway) {
            return Err(ControlError::Unauthorized);
        }
        let key = LinkKey::from_tls(conn, relay, gateway)?;
        write_message(
            &mut stream,
            &ControlMessage::Welcome {
                version: CONTROL_VERSION,
                relay,
            },
        )
        .await?;
        Ok(AcceptedLink {
            gateway,
            key,
            stream,
        })
    };
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| ControlError::Timeout)?
}

/// Gateway end: TLS handshake to the relay named `server_name`, Hello, Welcome, key export.
pub async fn dial_link<IO>(
    connector: &TlsConnector,
    io: IO,
    server_name: ServerName<'static>,
    gateway: NodeId,
    deadline: Duration,
) -> Result<DialedLink<IO>, ControlError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        let mut stream = connector.connect(server_name, io).await?;
        let (_, conn) = stream.get_ref();
        if conn.alpn_protocol() != Some(ALPN) {
            return Err(ControlError::Alpn);
        }
        write_message(
            &mut stream,
            &ControlMessage::Hello {
                version: CONTROL_VERSION,
                gateway,
            },
        )
        .await?;
        let ControlMessage::Welcome { version, relay } = read_message(&mut stream).await? else {
            return Err(ControlError::Malformed("expected Welcome"));
        };
        if version != CONTROL_VERSION {
            return Err(ControlError::Version(version));
        }
        let (_, conn) = stream.get_ref();
        let key = LinkKey::from_tls(conn, relay, gateway)?;
        Ok(DialedLink { relay, key, stream })
    };
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| ControlError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::ListenerSlot;
    use crate::link::{Direction, LinkKind, LinkOpener, LinkSealer};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    struct Pki {
        root_der: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    fn pki() -> Pki {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Pki {
            root_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    fn identity(pki: &Pki, name: &str) -> ControlIdentity {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&key, &pki.issuer).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(pki.root_der.clone()).unwrap();
        ControlIdentity {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            roots: Arc::new(roots),
        }
    }

    #[tokio::test]
    async fn mtls_session_derives_equal_link_keys() {
        let pki = pki();
        let relay_id = identity(&pki, "relay-1.vn.internal");
        let gw_id = identity(&pki, "gateway-7.vn.internal");
        let acceptor = relay_acceptor(&relay_id).unwrap();
        let connector = gateway_connector(&gw_id).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_link(
                &acceptor,
                tcp,
                RelayId(1),
                &ChainOnlyAuthorizer,
                Duration::from_secs(5),
            )
            .await
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut dialed = dial_link(
            &connector,
            tcp,
            ServerName::try_from("relay-1.vn.internal").unwrap(),
            NodeId::new(7),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut accepted = server.await.unwrap().unwrap();
        assert_eq!(accepted.gateway, NodeId::new(7));
        assert_eq!(dialed.relay, RelayId(1));
        assert_eq!(accepted.key, dialed.key);
        // A frame sealed by the relay with its key opens at the gateway with its key.
        let mut s = LinkSealer::new(&accepted.key, Direction::RelayToGateway, RelayId(1));
        let mut o = LinkOpener::new(&dialed.key, Direction::RelayToGateway, RelayId(1));
        let mut buf = Vec::new();
        s.seal(
            LinkKind::DataUp,
            ListenerSlot(0),
            0,
            Some("203.0.113.1:5".parse().unwrap()),
            b"ping",
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            o.open(&buf, "127.0.0.1:1".parse().unwrap()).unwrap().inner,
            b"ping"
        );
        // Control frames flow both ways after the handshake.
        write_message(&mut dialed.stream, &ControlMessage::Snapshot(vec![1, 2, 3]))
            .await
            .unwrap();
        assert_eq!(
            read_message(&mut accepted.stream).await.unwrap(),
            ControlMessage::Snapshot(vec![1, 2, 3])
        );
        let deny = ControlMessage::Deny {
            addr: "[2001:db8::1]:9".parse().unwrap(),
            ttl_s: 60,
        };
        write_message(&mut dialed.stream, &deny).await.unwrap();
        assert_eq!(read_message(&mut accepted.stream).await.unwrap(), deny);
    }

    struct DenyAll;
    impl PeerAuthorizer for DenyAll {
        fn authorize(&self, _: &CertificateDer<'_>, _: NodeId) -> bool {
            false
        }
    }

    async fn handshake_fails(
        relay: &ControlIdentity,
        gateway: ControlIdentity,
        deny: bool,
    ) -> bool {
        let acceptor = relay_acceptor(relay).unwrap();
        let connector = gateway_connector(&gateway).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let authz: &dyn PeerAuthorizer = if deny { &DenyAll } else { &ChainOnlyAuthorizer };
            accept_link(&acceptor, tcp, RelayId(1), authz, Duration::from_secs(5)).await
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = dial_link(
            &connector,
            tcp,
            ServerName::try_from("relay-1.vn.internal").unwrap(),
            NodeId::new(7),
            Duration::from_secs(5),
        )
        .await;
        server.await.unwrap().is_err()
    }

    #[tokio::test]
    async fn foreign_ca_and_unauthorized_peers_are_refused() {
        let world = pki();
        let other = pki();
        let relay_id = identity(&world, "relay-1.vn.internal");
        // A gateway certificate from another CA (trusting the world root so it can verify the relay).
        let mut foreign = identity(&other, "gateway-7.vn.internal");
        let mut roots = RootCertStore::empty();
        roots.add(world.root_der.clone()).unwrap();
        foreign.roots = Arc::new(roots);
        assert!(handshake_fails(&relay_id, foreign, false).await);
        // A world certificate the authorizer refuses.
        assert!(handshake_fails(&relay_id, identity(&world, "gateway-8.vn.internal"), true).await);
        // Control: the same world certificate with the permissive authorizer succeeds.
        assert!(
            !handshake_fails(&relay_id, identity(&world, "gateway-9.vn.internal"), false).await
        );
    }

    #[test]
    fn control_decode_never_panics() {
        for ty in 0..8u16 {
            for len in 0..40usize {
                let body = vec![0xFFu8; len];
                let _ = ControlMessage::decode(ty, &body);
            }
        }
    }
}
