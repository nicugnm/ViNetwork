// SPDX-License-Identifier: MIT OR Apache-2.0
//! mTLS for every bus link, UDS included (contracts §3.3 B6; ADR-0002 §D9; ADR-0001 rev 4 §4 I5).
//!
//! - TLS 1.3 only, rustls with the `ring` provider (ADR-0001 rev 4 §11: no aws-lc), ALPN `vn-bus/2` (net.md N-A2:
//!   the 57-byte frame header; a `vn-bus/1` peer fails the handshake), no SNI, no
//!   session resumption (child certificates are per spawn; every link re-authenticates).
//! - **Both** ends validate the peer chain against the world's trust anchors with the same client-auth verifier
//!   (rustls `WebPkiClientVerifier`), so node certificates need the `clientAuth` EKU and no DNS name; identity is the
//!   single `vn://` URI SAN ([`crate::identity`]). The dialling side therefore uses a custom `ServerCertVerifier` that
//!   delegates chain and signature checks to that verifier and skips host-name matching, which has no meaning here.
//! - After the handshake the link admits the peer only if its world equals ours (B9), it is not deny-listed (B11) and
//!   it matches the supervisor's expectation for the descriptor (node and roles).
//!
//! Certificates come from `vn-ca` through [`CredentialSource`] (child certificates per spawn, ≤24 h). This crate never
//! reads key files itself.

use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::identity::{ExpectedPeer, IdentityError, PeerIdentity, PeerRefused, admit_peer};
use crate::link::{Bus, Link};
use crate::security::{SecurityEvent, SecurityEventKind};
use crate::transport::{Sink, Source, StreamSource, TransportKind};

/// ALPN protocol id of the bus.
pub const ALPN: &[u8] = b"vn-bus/2";

/// A node's certificate chain (leaf first) and private key.
#[derive(Debug)]
pub struct NodeCredentials {
    /// Certificate chain, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// Private key.
    pub key: PrivateKeyDer<'static>,
}

impl Clone for NodeCredentials {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl NodeCredentials {
    /// Parses a PEM chain and a PEM private key (PKCS#8, SEC1 or PKCS#1).
    pub fn from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let chain = CertificateDer::pem_slice_iter(chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TlsError::Pem(e.to_string()))?;
        let key =
            PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TlsError::Pem(e.to_string()))?;
        if chain.is_empty() {
            return Err(TlsError::NoCertificate);
        }
        Ok(Self { chain, key })
    }
}

/// Where a node gets its credentials and the world's trust anchors (implemented by `vn-ca`'s client side and by the
/// supervisor's per-spawn hand-off; tests generate certificates with rcgen).
pub trait CredentialSource: Send + Sync {
    /// The current node credentials.
    fn node_credentials(&self) -> Result<NodeCredentials, TlsError>;
    /// The world's trust anchors (the offline root, or the intermediate the operator pins).
    fn trust_anchors(&self) -> Result<Vec<CertificateDer<'static>>, TlsError>;
}

/// TLS configuration errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// The chain is empty.
    #[error("no certificate in the chain")]
    NoCertificate,
    /// No trust anchors.
    #[error("no trust anchors")]
    NoTrustAnchors,
    /// The local certificate's identity is invalid.
    #[error("local certificate identity: {0}")]
    Identity(#[from] IdentityError),
    /// rustls refused the configuration.
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
    /// The verifier could not be built.
    #[error("verifier: {0}")]
    Verifier(String),
    /// PEM parsing failed.
    #[error("pem: {0}")]
    Pem(String),
}

/// The certificate-verifier hook (B6, B11): a receiver-side check of the peer's certificate chain that runs after
/// rustls verified the chain against the trust anchors and before the peer is admitted. `vn-ca` implements it with
/// its issuance-profile checks (Ed25519, canonical encoding, lifetime, EKU), the trust bundle and the NodeId deny
/// list; `vn-server` plugs it in with [`BusTls::with_peer_verifier`]. The bus cannot depend on `vn-ca` (B2), hence
/// the trait.
pub trait PeerCertVerifier: Send + Sync {
    /// Checks `chain` (leaf first, DER) of a peer whose certificate identity parsed as `identity`. An error closes
    /// the link and raises `bus.cert_invalid`.
    fn verify_peer(
        &self,
        chain: &[CertificateDer<'_>],
        identity: &PeerIdentity,
    ) -> Result<(), PeerCertRejected>;
}

/// Why a [`PeerCertVerifier`] refused a peer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("peer certificate refused: {reason}")]
pub struct PeerCertRejected {
    /// Human-readable reason (no secrets).
    pub reason: String,
    /// True if the refusal is a revocation (deny list), reported as `bus.cert_revoked`.
    pub revoked: bool,
}

/// Client and server TLS configurations for one node identity.
#[derive(Clone)]
pub struct BusTls {
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    local: PeerIdentity,
    local_key: Option<[u8; 32]>,
    verifier: Option<Arc<dyn PeerCertVerifier>>,
}

impl core::fmt::Debug for BusTls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BusTls")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl BusTls {
    /// Builds the configurations; the local identity is read from the leaf certificate.
    pub fn new(
        creds: NodeCredentials,
        anchors: &[CertificateDer<'static>],
    ) -> Result<Self, TlsError> {
        let leaf = creds.chain.first().ok_or(TlsError::NoCertificate)?;
        let local = PeerIdentity::from_certificate_der(leaf)?;
        let local_key = crate::identity::extract_ed25519_public_key(leaf).ok();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        for a in anchors {
            roots.add(a.clone())?;
        }
        if roots.is_empty() {
            return Err(TlsError::NoTrustAnchors);
        }
        let roots = Arc::new(roots);
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|e| TlsError::Verifier(e.to_string()))?;

        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(creds.chain.clone(), creds.key.clone_key())?;
        server.alpn_protocols = vec![ALPN.to_vec()];
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ChainVerifier { inner: verifier }))
            .with_client_auth_cert(creds.chain, creds.key)?;
        client.alpn_protocols = vec![ALPN.to_vec()];
        client.enable_sni = false;
        client.resumption = rustls::client::Resumption::disabled();

        Ok(Self {
            server: Arc::new(server),
            client: Arc::new(client),
            local,
            local_key,
            verifier: None,
        })
    }

    /// Adds the receiver-side certificate hook (`vn-ca`'s verifier; B6, B11).
    pub fn with_peer_verifier(mut self, verifier: Arc<dyn PeerCertVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// The Ed25519 public key of the local certificate, if it is Ed25519.
    pub fn local_key(&self) -> Option<[u8; 32]> {
        self.local_key
    }

    /// Builds from a [`CredentialSource`].
    pub fn from_source(src: &dyn CredentialSource) -> Result<Self, TlsError> {
        let anchors = src.trust_anchors()?;
        Self::new(src.node_credentials()?, &anchors)
    }

    /// The identity in the local certificate.
    pub fn local_identity(&self) -> &PeerIdentity {
        &self.local
    }
}

/// Server-certificate verification for bus links: the client-auth chain check, no host-name matching.
#[derive(Debug)]
struct ChainVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ServerCertVerifier for ChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
            .map(|_| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Which TLS role this end of a descriptor plays (the supervisor decides when it creates the pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsSide {
    /// Initiates the handshake.
    Client,
    /// Accepts the handshake.
    Server,
}

/// Link setup failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LinkError {
    /// The TLS identity is not the bus's identity (a wiring bug).
    #[error("TLS identity {tls} differs from bus identity {bus}")]
    LocalIdentityMismatch {
        /// From the certificate.
        tls: PeerIdentity,
        /// From the bus.
        bus: PeerIdentity,
    },
    /// The handshake failed (certificate chain, signature, protocol).
    #[error("handshake: {0}")]
    Handshake(io::Error),
    /// The handshake did not finish in time.
    #[error("handshake timed out")]
    HandshakeTimeout,
    /// The peer presented no certificate.
    #[error("peer presented no certificate")]
    NoPeerCertificate,
    /// ALPN did not select `vn-bus/2`.
    #[error("ALPN mismatch")]
    Alpn,
    /// The peer's certificate identity is invalid.
    #[error("peer identity: {0}")]
    Identity(#[from] IdentityError),
    /// The peer was refused (world, deny list, expectation).
    #[error(transparent)]
    Refused(#[from] PeerRefused),
    /// The certificate hook refused the peer.
    #[error(transparent)]
    PeerCert(#[from] PeerCertRejected),
    /// I/O setup error.
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

/// Runs the mTLS handshake on `io`, admits the peer and attaches the link to `bus`.
pub async fn establish<IO>(
    bus: &Bus,
    tls: &BusTls,
    io: IO,
    side: TlsSide,
    expected: ExpectedPeer,
    transport: TransportKind,
) -> Result<Link, LinkError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if tls.local != *bus.local() {
        return Err(LinkError::LocalIdentityMismatch {
            tls: tls.local,
            bus: *bus.local(),
        });
    }
    let timeout = bus.config().handshake_timeout;
    let stream: tokio_rustls::TlsStream<IO> = match side {
        TlsSide::Client => {
            let connector = TlsConnector::from(tls.client.clone());
            let name = ServerName::try_from("vn-bus.invalid")
                .map_err(|_| LinkError::Handshake(io::Error::other("server name")))?;
            let s = tokio::time::timeout(timeout, connector.connect(name, io))
                .await
                .map_err(|_| LinkError::HandshakeTimeout)?
                .map_err(LinkError::Handshake)?;
            tokio_rustls::TlsStream::Client(s)
        }
        TlsSide::Server => {
            let acceptor = TlsAcceptor::from(tls.server.clone());
            let s = tokio::time::timeout(timeout, acceptor.accept(io))
                .await
                .map_err(|_| LinkError::HandshakeTimeout)?
                .map_err(LinkError::Handshake)?;
            tokio_rustls::TlsStream::Server(s)
        }
    };
    let (alpn_ok, chain) = {
        let (_, conn) = stream.get_ref();
        (
            conn.alpn_protocol() == Some(ALPN),
            conn.peer_certificates()
                .map(|c| c.iter().map(|d| d.clone().into_owned()).collect::<Vec<_>>())
                .unwrap_or_default(),
        )
    };
    if !alpn_ok {
        return Err(LinkError::Alpn);
    }
    let leaf = chain.first().ok_or(LinkError::NoPeerCertificate)?;
    let peer = match PeerIdentity::from_certificate_der(leaf) {
        Ok(p) => p,
        Err(e) => {
            bus.emit(SecurityEvent::new(
                SecurityEventKind::CertInvalid,
                "B6",
                None,
                vn_types::RoleSet::EMPTY,
                None,
                e.to_string(),
            ));
            return Err(e.into());
        }
    };
    if let Some(v) = &tls.verifier
        && let Err(e) = v.verify_peer(&chain, &peer)
    {
        let kind = if e.revoked {
            SecurityEventKind::CertRevoked
        } else {
            SecurityEventKind::CertInvalid
        };
        bus.emit(SecurityEvent::new(
            kind,
            "B6/B11 certificate hook",
            Some(peer.node()),
            peer.roles(),
            None,
            e.reason.clone(),
        ));
        return Err(LinkError::PeerCert(e));
    }
    if let Err(e) = admit_peer(bus.local(), &peer, bus.deny_list(), &expected) {
        let kind = match e {
            PeerRefused::DenyListed(_) => SecurityEventKind::CertRevoked,
            _ => SecurityEventKind::CertInvalid,
        };
        bus.emit(SecurityEvent::new(
            kind,
            "B6/B9/B11",
            Some(peer.node()),
            peer.roles(),
            None,
            e.to_string(),
        ));
        return Err(e.into());
    }
    // The peer's Offer-signing key is the key of the certificate it authenticated with (A3, C6).
    match crate::identity::extract_ed25519_public_key(leaf) {
        Ok(key) => {
            if !bus.peer_keys().insert(peer.node(), key) {
                bus.emit(SecurityEvent::new(
                    SecurityEventKind::CertInvalid,
                    "B11 one key per NodeId",
                    Some(peer.node()),
                    peer.roles(),
                    None,
                    "a known NodeId presented a different key".to_owned(),
                ));
                return Err(LinkError::Identity(IdentityError::BadCertificate(
                    "a known NodeId presented a different key",
                )));
            }
        }
        Err(e) => tracing::debug!(peer = %peer, error = %e, "peer certificate has no Ed25519 key"),
    }
    if let Some(k) = tls.local_key {
        bus.set_local_key(k);
    }
    let max = bus.config().max_frame_len;
    let (r, w) = tokio::io::split(stream);
    Ok(bus.attach(
        peer,
        transport,
        Sink::Stream(Box::new(w)),
        Source::Stream(StreamSource::new(Box::new(r), max)),
    ))
}
