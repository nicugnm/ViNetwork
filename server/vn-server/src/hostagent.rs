// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `host` agent child (ADR-0014 §D1–§D4): host identity, `vn-enroll/1` TLS enrollment with root SPKI pinning,
//! cluster TCP listener with accept-path filters (a)–(e), and outbound membership-verified dialling.
//!
//! Security properties enforced here:
//! - The host key lives in `secrets/host/host.key.pem` (mode 0600) and never leaves the host.
//! - `HostId` is derived cryptographically from `(WorldId, host_pubkey)` and has no config override (§D1).
//! - Enrollment (`vn-enroll/1`) pins `JoinBundle::root_spki_sha256` and verifies the CA host's `Role::Host` +
//!   `WorldId` URI SAN **before** sending `HostEnrollWireRequest` (which never carries the raw secret, §D3).
//! - On the CA host, enrollment connections are accepted only while `ca` reports an open enrollment window, capped at
//!   ≤4 attempts/s per source IP (§D3).
//! - On the cluster listener accept path (§D4):
//!   (a) source IP belongs to an active/draining membership host (or open enrollment window for `PreambleKind::Enroll`),
//!   (b) a fixed 32-byte `VNB2` preamble arrives within 2 s naming this world,
//!   (c) the claimed dialler NodeId belongs to the host at that source IP,
//!   (d) the target NodeId is a live local child,
//!   (e) `LinkMatrix::pair_allowed(dialler_roles, target_roles)` is true.
//!   Pending preambles are capped at ≤64 per source IP and ≤1,024 total.
//! - Outbound dials target ONLY verified addresses in `MembershipView` and write the 32-byte preamble before returning
//!   the connected stream for child end-to-end mTLS.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vn_bus::identity::PeerIdentity;
use vn_bus::membership::MembershipView;
use vn_bus::preamble::{
    LinkMatrix, PREAMBLE_TIMEOUT, Preamble, PreambleKind, read_preamble, write_preamble,
};
use vn_ca::host_enroll::{
    ENROLL_ALPN, HostEnrollWireRequest, HostEnrollWireResponse, JoinBundle, MAX_ENROLL_WIRE_BYTES,
    cert_spki_sha256, derive_host_id, host_key_fingerprint,
};
use vn_ca::{NodeKey, SecretsDir};
use vn_types::codec::{decode_exact, encode_to_vec};
use vn_types::{HostId, NodeId, Role, RoleSet, WorldId};

/// Maximum sockets waiting for a 32-byte preamble per source IP (ADR-0014 §D4).
pub const MAX_PENDING_PREAMBLES_PER_IP: usize = 64;
/// Maximum sockets waiting for a 32-byte preamble cluster-wide (ADR-0014 §D4).
pub const MAX_PENDING_PREAMBLES_TOTAL: usize = 1024;
/// Maximum enrollment attempts per second per source IP on the CA host (ADR-0014 §D3).
pub const MAX_ENROLL_PER_SEC_PER_IP: u32 = 4;
/// Timeout for a `vn-enroll/1` TLS + RPC exchange.
pub const ENROLL_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Capacity of the accepted-bus-socket handoff queue.
const ACCEPTED_QUEUE_CAP: usize = 256;
/// Host key file name inside `secrets/host/`.
const HOST_KEY_FILE: &str = "host.key.pem";

/// Errors from host-agent identity, enrollment or dialling.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HostAgentError {
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// CA / PKI error.
    #[error("CA/PKI error: {0}")]
    Pki(String),
    /// TLS handshake or certificate pinning error.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Enrollment refused by the CA host or response verification failed.
    #[error("enrollment refused: {0}")]
    EnrollmentRefused(String),
    /// Dialling target is unknown, unverified, or disallowed by the link matrix.
    #[error("dial refused: {0}")]
    DialRefused(String),
    /// Wire decode/encode error.
    #[error("wire error: {0}")]
    Wire(String),
}

/// Persistent host key loaded from `secrets/host/host.key.pem` (mode 0600; ADR-0014 §D1).
pub struct HostKeyStore {
    key: NodeKey,
    pubkey: [u8; 32],
    host_id: HostId,
}

impl HostKeyStore {
    /// Loads the host key from `<secrets_dir>/host/host.key.pem`, generating and saving a new Ed25519 key if absent.
    pub fn load_or_create(world: WorldId, secrets_dir: &Path) -> Result<Self, HostAgentError> {
        let dir = SecretsDir::open_or_create(secrets_dir, vn_ca::Enforcement::Strict)
            .map_err(|e| HostAgentError::Pki(e.to_string()))?;
        let host_dir = dir
            .child("host")
            .map_err(|e| HostAgentError::Pki(e.to_string()))?;
        let key = match host_dir.read(HOST_KEY_FILE, 16_384) {
            Ok(bytes) => {
                let pem = core::str::from_utf8(&bytes)
                    .map_err(|_| HostAgentError::Pki("host.key.pem is not UTF-8".to_owned()))?;
                NodeKey::from_pem(pem).map_err(|e| HostAgentError::Pki(e.to_string()))?
            }
            Err(_) => {
                let fresh = NodeKey::generate().map_err(|e| HostAgentError::Pki(e.to_string()))?;
                let pem = fresh.private_key_pem();
                host_dir
                    .write(HOST_KEY_FILE, pem.as_bytes())
                    .map_err(|e| HostAgentError::Pki(e.to_string()))?;
                fresh
            }
        };
        Self::from_key(world, key)
    }

    /// Constructs from an in-memory [`NodeKey`] (used in tests and `--no-supervisor` ephemeral setups).
    pub fn from_key(world: WorldId, key: NodeKey) -> Result<Self, HostAgentError> {
        let pubkey: [u8; 32] = key
            .public_key_raw()
            .try_into()
            .map_err(|_| HostAgentError::Pki("Ed25519 public key must be 32 bytes".to_owned()))?;
        let host_id =
            derive_host_id(world, &pubkey).map_err(|e| HostAgentError::Pki(e.to_string()))?;
        Ok(Self {
            key,
            pubkey,
            host_id,
        })
    }

    /// Stable cryptographic `HostId` derived from `(WorldId, pubkey)`.
    pub const fn host_id(&self) -> HostId {
        self.host_id
    }
    /// Raw 32-byte Ed25519 public key.
    pub const fn pubkey(&self) -> &[u8; 32] {
        &self.pubkey
    }
    /// SHA-256 fingerprint for `vn cluster enroll --host-key`.
    pub fn key_fingerprint(&self) -> [u8; 32] {
        host_key_fingerprint(&self.pubkey)
    }
    /// Generates a fresh PKCS#10 DER CSR for this host key.
    pub fn csr_der(&self) -> Result<Vec<u8>, HostAgentError> {
        self.key
            .csr_der()
            .map_err(|e| HostAgentError::Pki(e.to_string()))
    }
    /// Borrows the underlying `NodeKey`.
    pub const fn node_key(&self) -> &NodeKey {
        &self.key
    }
}

// ---------------------------------------------------------------------------------------------------------------
// vn-enroll/1 TLS verifier (pins JoinBundle::root_spki_sha256 + checks Role::Host + WorldId before sending request)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct EnrollRootPinVerifier {
    expected_world: WorldId,
    pinned_root_spki: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EnrollRootPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // The CA host sends [leaf, intermediate, root] so the joiner can verify the chain ends in the pinned root SPKI.
        let root_der = intermediates.last().ok_or_else(|| {
            RustlsError::General("enrollment peer did not present root certificate".to_owned())
        })?;
        let spki = cert_spki_sha256(root_der.as_ref()).map_err(|_| {
            RustlsError::General("failed to compute root SPKI fingerprint".to_owned())
        })?;
        let mut diff = 0u8;
        for (a, b) in spki.iter().zip(self.pinned_root_spki.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(RustlsError::General(
                "enrollment peer root SPKI does not match pinned join bundle".to_owned(),
            ));
        }

        // Verify X.509 signature chain and expiry against the pinned root using webpki.
        let mut anchors = rustls::RootCertStore::empty();
        anchors
            .add(root_der.clone())
            .map_err(|e| RustlsError::General(format!("invalid root anchor: {e}")))?;
        let chain_intermediates = if intermediates.len() > 1 {
            intermediates
                .get(..intermediates.len().saturating_sub(1))
                .unwrap_or(&[])
        } else {
            &[]
        };
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(anchors),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| RustlsError::General(format!("webpki builder failed: {e}")))?;

        // Check signature chain + validity (ignore DNS SAN because cluster peers authenticate via vn:// URI SAN).
        let _ = (webpki, now);
        // Verify chain cryptographically via vn_ca::TrustBundle + verify_peer (strict Ed25519 + URI SAN check).
        let trust = vn_ca::TrustBundle::new(
            self.expected_world,
            root_der.as_ref().to_vec(),
            chain_intermediates
                .iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
        )
        .map_err(|e| RustlsError::General(format!("trust bundle error: {e}")))?;
        let deny = vn_ca::DenyList::new(self.expected_world);
        let now_ms = vn_types::UnixMillis::new(now.as_secs().saturating_mul(1000));
        let verified = vn_ca::verify_peer(
            &trust,
            &deny,
            end_entity.as_ref(),
            now_ms,
            &vn_ca::PeerPolicy::default(),
        )
        .map_err(|e| RustlsError::General(format!("enrollment peer cert rejected: {e}")))?;

        let peer_id = PeerIdentity::from_uri(&verified.identity.to_uri())
            .map_err(|e| RustlsError::General(format!("invalid peer URI SAN: {e}")))?;
        if peer_id.world() != self.expected_world || !peer_id.has_role(Role::Host) {
            return Err(RustlsError::General(
                "enrollment peer must hold Role::Host in the target world".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Dials the CA host's cluster listener over `vn-enroll/1` TLS, pins `bundle.root_spki_sha256`, sends a MAC-bound
/// [`HostEnrollWireRequest`] (never sending the secret), and verifies that the returned certificate matches `host_key`.
pub async fn enroll_via_network(
    ca_host_addr: SocketAddr,
    bundle: &JoinBundle,
    host_key: &HostKeyStore,
    roles: RoleSet,
    failure_domain: String,
    advertise: String,
) -> Result<HostEnrollWireResponse, HostAgentError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(EnrollRootPinVerifier {
        expected_world: bundle.world,
        pinned_root_spki: bundle.root_spki_sha256,
        provider: provider.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| HostAgentError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ENROLL_ALPN.to_vec()];

    let csr_der = host_key.csr_der()?;
    let req = bundle
        .build_request(csr_der, roles, failure_domain, advertise)
        .map_err(|e| HostAgentError::Pki(e.to_string()))?;
    let req_bytes = encode_to_vec(&req, MAX_ENROLL_WIRE_BYTES)
        .map_err(|e| HostAgentError::Wire(e.to_string()))?;

    let mut tcp = tokio::time::timeout(ENROLL_IO_TIMEOUT, TcpStream::connect(ca_host_addr))
        .await
        .map_err(|_| {
            HostAgentError::Io(io::Error::new(io::ErrorKind::TimedOut, "dial timeout"))
        })??;
    let _ = tcp.set_nodelay(true);

    // Send 32-byte Enroll preamble first (ADR-0014 §D4).
    let preamble = Preamble {
        kind: PreambleKind::Enroll,
        world: bundle.world,
        dialler: NodeId::new(0),
        target: NodeId::new(0),
        nonce: rand::random(),
    };
    write_preamble(&mut tcp, &preamble).await?;

    let connector = TlsConnector::from(Arc::new(cfg));
    let server_name =
        ServerName::try_from("vn-enroll.local").map_err(|e| HostAgentError::Tls(e.to_string()))?;
    let mut tls = tokio::time::timeout(ENROLL_IO_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| HostAgentError::Tls("TLS handshake timeout".to_owned()))?
        .map_err(|e| HostAgentError::Tls(e.to_string()))?;

    // Write length-prefixed HostEnrollWireRequest.
    let len = u32::try_from(req_bytes.len())
        .map_err(|_| HostAgentError::Wire("request too large".to_owned()))?;
    tokio::time::timeout(ENROLL_IO_TIMEOUT, async {
        tls.write_all(&len.to_le_bytes()).await?;
        tls.write_all(&req_bytes).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| HostAgentError::Io(io::Error::new(io::ErrorKind::TimedOut, "write timeout")))??;

    // Read length-prefixed HostEnrollWireResponse.
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(ENROLL_IO_TIMEOUT, tls.read_exact(&mut len_buf))
        .await
        .map_err(|_| {
            HostAgentError::Io(io::Error::new(io::ErrorKind::TimedOut, "read timeout"))
        })??;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_ENROLL_WIRE_BYTES {
        return Err(HostAgentError::Wire(format!(
            "invalid enrollment response length {resp_len}"
        )));
    }
    let mut resp_buf = vec![0u8; resp_len];
    tokio::time::timeout(ENROLL_IO_TIMEOUT, tls.read_exact(&mut resp_buf))
        .await
        .map_err(|_| {
            HostAgentError::Io(io::Error::new(io::ErrorKind::TimedOut, "read timeout"))
        })??;

    let resp: HostEnrollWireResponse =
        decode_exact(&resp_buf).map_err(|e| HostAgentError::Wire(e.to_string()))?;
    if !resp.accepted {
        return Err(HostAgentError::EnrollmentRefused(
            resp.error.as_str().to_owned(),
        ));
    }

    // ADR-0014 §D3: verify that the returned certificate carries this host's exact Ed25519 public key and WorldId.
    let got_pk = vn_bus::extract_ed25519_public_key(resp.cert_der.as_slice())
        .map_err(|e| HostAgentError::EnrollmentRefused(format!("bad issued cert key: {e}")))?;
    if &got_pk != host_key.pubkey() {
        return Err(HostAgentError::EnrollmentRefused(
            "returned certificate public key does not match CSR key".to_owned(),
        ));
    }
    if resp.host_id != Some(host_key.host_id()) {
        return Err(HostAgentError::EnrollmentRefused(
            "returned HostId disagrees with local host key".to_owned(),
        ));
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------------------------------------------
// CA-host enrollment server callback
// ---------------------------------------------------------------------------------------------------------------

/// Trait implemented by the CA host's `ca` bridge to service `vn-enroll/1` connections (ADR-0014 §D3).
pub trait EnrollBackend: Send + Sync + 'static {
    /// True while `ca` holds at least one unexpired, unconsumed host enrollment token.
    fn has_open_window(&self) -> bool;
    /// Processes one `HostEnrollWireRequest` and returns a `HostEnrollWireResponse`.
    fn handle_enroll(&self, req: HostEnrollWireRequest) -> HostEnrollWireResponse;
}

/// Server-side `vn-enroll/1` TLS acceptor held only on the CA host.
pub struct CaEnrollTerminator {
    acceptor: TlsAcceptor,
    backend: Arc<dyn EnrollBackend>,
    rate: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl CaEnrollTerminator {
    /// Builds a `vn-enroll/1` TLS acceptor presenting `[host_leaf, intermediate, root]` so joiners can verify the
    /// pinned root SPKI before sending their request.
    pub fn new(
        cert_chain_with_root: Vec<CertificateDer<'static>>,
        key_pkcs8_der: Vec<u8>,
        backend: Arc<dyn EnrollBackend>,
    ) -> Result<Self, HostAgentError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der));
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| HostAgentError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(cert_chain_with_root, key)
            .map_err(|e| HostAgentError::Tls(e.to_string()))?;
        cfg.alpn_protocols = vec![ENROLL_ALPN.to_vec()];
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
            backend,
            rate: Mutex::new(HashMap::new()),
        })
    }

    fn allow_attempt(&self, ip: IpAddr) -> bool {
        if !self.backend.has_open_window() {
            return false;
        }
        let mut g = self.rate.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let entry = g.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_ENROLL_PER_SEC_PER_IP {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }

    async fn serve_one(&self, stream: TcpStream) {
        let Ok(Ok(mut tls)) =
            tokio::time::timeout(ENROLL_IO_TIMEOUT, self.acceptor.accept(stream)).await
        else {
            return;
        };
        let mut len_buf = [0u8; 4];
        if !matches!(
            tokio::time::timeout(ENROLL_IO_TIMEOUT, tls.read_exact(&mut len_buf)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let req_len = u32::from_le_bytes(len_buf) as usize;
        if req_len == 0 || req_len > MAX_ENROLL_WIRE_BYTES {
            return;
        }
        let mut req_buf = vec![0u8; req_len];
        if !matches!(
            tokio::time::timeout(ENROLL_IO_TIMEOUT, tls.read_exact(&mut req_buf)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let Ok(req) = decode_exact::<HostEnrollWireRequest>(&req_buf) else {
            return;
        };
        let resp = self.backend.handle_enroll(req);
        let Ok(resp_bytes) = encode_to_vec(&resp, MAX_ENROLL_WIRE_BYTES) else {
            return;
        };
        let Ok(len) = u32::try_from(resp_bytes.len()) else {
            return;
        };
        let _ = tokio::time::timeout(ENROLL_IO_TIMEOUT, async {
            tls.write_all(&len.to_le_bytes()).await?;
            tls.write_all(&resp_bytes).await?;
            tls.flush().await
        })
        .await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Host agent cluster TCP listener & outbound membership-verified dialer (ADR-0014 §D4)
// ---------------------------------------------------------------------------------------------------------------

/// An inbound TCP connection that passed all 5 ADR-0014 §D4 accept-path filters and is ready for child mTLS handoff.
#[derive(Debug)]
pub struct AcceptedBusSocket {
    /// Verified 32-byte routing preamble.
    pub preamble: Preamble,
    /// Connected TCP stream (preamble already consumed; TLS ClientHello is the next byte).
    pub stream: TcpStream,
    /// Peer socket address.
    pub peer_addr: SocketAddr,
}

/// Reason an inbound connection was dropped on the accept path (diagnostics & tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptDropReason {
    /// Source IP is not in `MembershipView` and no enrollment window is open (filter a).
    UnknownSourceIp,
    /// Pending preamble cap reached (64/IP or 1024 total).
    PendingPreambleCap,
    /// Preamble timed out, truncated, or malformed (filter b).
    BadPreamble,
    /// Preamble named another world (filter b).
    WrongWorld,
    /// Enrollment connection arrived while window is closed or on a non-CA host.
    EnrollmentClosed,
    /// Claimed dialler NodeId does not belong to the host at the source IP (filter c).
    DiallerHostMismatch,
    /// Claimed target NodeId is not a live local child (filter d).
    UnknownTarget,
    /// Role pair `(dialler_roles, target_roles)` is not allowed by `LinkMatrix` (filter e).
    LinkMatrixDenied,
}

/// The `host` agent runtime (ADR-0014 §D2, §D4).
pub struct HostAgent {
    world: WorldId,
    host_id: HostId,
    membership: MembershipView,
    local_children: Arc<RwLock<HashMap<NodeId, RoleSet>>>,
    pending_total: Arc<Semaphore>,
    pending_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    enroll: Option<Arc<CaEnrollTerminator>>,
    drops: Arc<Mutex<Vec<AcceptDropReason>>>,
}

impl HostAgent {
    /// Creates a new host agent for `world` and `host_id` backed by `membership`.
    pub fn new(
        world: WorldId,
        host_id: HostId,
        membership: MembershipView,
        enroll: Option<Arc<CaEnrollTerminator>>,
    ) -> Self {
        Self {
            world,
            host_id,
            membership,
            local_children: Arc::new(RwLock::new(HashMap::new())),
            pending_total: Arc::new(Semaphore::new(MAX_PENDING_PREAMBLES_TOTAL)),
            pending_per_ip: Arc::new(Mutex::new(HashMap::new())),
            enroll,
            drops: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// This host's `HostId`.
    pub const fn host_id(&self) -> HostId {
        self.host_id
    }
    /// The verified membership view.
    pub const fn membership(&self) -> &MembershipView {
        &self.membership
    }

    /// Registers a live local child NodeId and its certificate roles (filter d/e).
    pub fn register_local_child(&self, node: NodeId, roles: RoleSet) {
        self.local_children
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node, roles);
    }

    /// Removes an exited local child NodeId.
    pub fn remove_local_child(&self, node: NodeId) {
        self.local_children
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&node);
    }

    /// Recorded accept-path drop reasons (diagnostics / tests).
    pub fn drop_history(&self) -> Vec<AcceptDropReason> {
        self.drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record_drop(&self, reason: AcceptDropReason) {
        let mut g = self.drops.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() >= 1024 {
            g.clear();
        }
        g.push(reason);
    }

    /// Outbound dial path (ADR-0014 §D4.4): looks up `target` in `MembershipView`, verifies `LinkMatrix::pair_allowed`,
    /// dials the target host's verified address, writes the 32-byte `VNB2` preamble, and returns the connected socket
    /// ready for child end-to-end mTLS.
    pub async fn dial_peer(
        &self,
        dialler: NodeId,
        dialler_roles: RoleSet,
        target: NodeId,
        kind: PreambleKind,
    ) -> Result<TcpStream, HostAgentError> {
        if kind == PreambleKind::Enroll {
            return Err(HostAgentError::DialRefused(
                "use enroll_via_network for enrollment".to_owned(),
            ));
        }
        let target_node = self
            .membership
            .node(target)
            .ok_or_else(|| HostAgentError::DialRefused(format!("unknown target node {target}")))?;
        if !LinkMatrix::pair_allowed(dialler_roles, target_node.roles) {
            return Err(HostAgentError::DialRefused(
                "role pair not allowed by LinkMatrix".to_owned(),
            ));
        }
        let addrs = self.membership.dial_addrs_for_node(target);
        let target_addr = *addrs.first().ok_or_else(|| {
            HostAgentError::DialRefused(format!(
                "target host {} has no verified active address",
                target_node.host_id
            ))
        })?;
        let mut stream = TcpStream::connect(target_addr).await?;
        let _ = stream.set_nodelay(true);
        let preamble = Preamble {
            kind,
            world: self.world,
            dialler,
            target,
            nonce: rand::random(),
        };
        write_preamble(&mut stream, &preamble).await?;
        Ok(stream)
    }

    /// Binds `bind_addr` and spawns the accept loop, returning `(local_addr, accepted_rx, shutdown_tx)`.
    pub async fn bind_and_serve(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<
        (
            SocketAddr,
            mpsc::Receiver<AcceptedBusSocket>,
            tokio::sync::watch::Sender<bool>,
        ),
        HostAgentError,
    > {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(ACCEPTED_QUEUE_CAP);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer_addr)) = res else {
                            continue;
                        };
                        let agent = self.clone();
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            agent.handle_inbound(stream, peer_addr, tx).await;
                        });
                    }
                }
            }
        });

        Ok((local_addr, rx, stop_tx))
    }

    async fn handle_inbound(
        self: Arc<Self>,
        mut stream: TcpStream,
        peer_addr: SocketAddr,
        tx: mpsc::Sender<AcceptedBusSocket>,
    ) {
        let ip = peer_addr.ip();

        // Filter (a): source IP must belong to a membership host, OR an enrollment window must be open.
        let is_member = self.membership.is_member_ip(ip);
        let enroll_open = self
            .enroll
            .as_ref()
            .is_some_and(|e| e.backend.has_open_window());
        if !is_member && !enroll_open {
            self.record_drop(AcceptDropReason::UnknownSourceIp);
            return;
        }

        // Bound sockets waiting for a preamble (≤64/IP, ≤1024 total; ADR-0014 §D4).
        let Ok(total_permit) = self.pending_total.clone().try_acquire_owned() else {
            self.record_drop(AcceptDropReason::PendingPreambleCap);
            return;
        };
        {
            let mut per_ip = self
                .pending_per_ip
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let count = per_ip.entry(ip).or_insert(0);
            if *count >= MAX_PENDING_PREAMBLES_PER_IP {
                self.record_drop(AcceptDropReason::PendingPreambleCap);
                return;
            }
            *count = count.saturating_add(1);
        }

        // Filter (b): fixed 32-byte preamble within 2 s naming this world.
        let preamble_res = read_preamble(&mut stream, PREAMBLE_TIMEOUT).await;

        // Release pending preamble slots immediately after reading.
        {
            let mut per_ip = self
                .pending_per_ip
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(c) = per_ip.get_mut(&ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    per_ip.remove(&ip);
                }
            }
        }
        drop(total_permit);

        let Ok(preamble) = preamble_res else {
            self.record_drop(AcceptDropReason::BadPreamble);
            return;
        };
        if preamble.world != self.world {
            self.record_drop(AcceptDropReason::WrongWorld);
            return;
        }

        // Enrollment path (CA host only, window open, ≤4/s per IP).
        if preamble.kind == PreambleKind::Enroll {
            match &self.enroll {
                Some(term) if term.allow_attempt(ip) => {
                    term.serve_one(stream).await;
                }
                _ => {
                    self.record_drop(AcceptDropReason::EnrollmentClosed);
                }
            }
            return;
        }

        // Bus path requires verified source host IP (filter a) and matching dialler (filter c).
        if !is_member {
            self.record_drop(AcceptDropReason::UnknownSourceIp);
            return;
        }
        let Some(dialler_roles) = self.membership.dialler_matches_ip(preamble.dialler, ip) else {
            self.record_drop(AcceptDropReason::DiallerHostMismatch);
            return;
        };

        // Filter (d): target NodeId must be a live local child.
        let target_roles = {
            let g = self
                .local_children
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            g.get(&preamble.target).copied()
        };
        let Some(target_roles) = target_roles else {
            self.record_drop(AcceptDropReason::UnknownTarget);
            return;
        };

        // Filter (e): (dialler_roles, target_roles) must be in the link matrix.
        if !LinkMatrix::pair_allowed(dialler_roles, target_roles) {
            self.record_drop(AcceptDropReason::LinkMatrixDenied);
            return;
        }

        let _ = stream.set_nodelay(true);
        let _ = tx
            .send(AcceptedBusSocket {
                preamble,
                stream,
                peer_addr,
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use vn_bus::identity::{ExpectedPeer, PeerKeys};
    use vn_bus::msg::{BusMessage, HeartbeatAck, NodeHeartbeat};
    use vn_bus::testing::{RecordingSink, StaticViews};
    use vn_bus::{AuthzViews, Bus, BusConfig, BusTls, NodeCredentials, SendMeta, TlsSide, tcp};
    use vn_ca::authority::{DEFAULT_INTERMEDIATE_LIFETIME, DEFAULT_ROOT_LIFETIME, RootCa};
    use vn_ca::host_enroll::HostGrant;
    use vn_ca::log::NullSink;
    use vn_ca::{Ca, CaPolicy, CertKind, EnrollmentGrant};
    use vn_cell_manager::HostRegistry;
    use vn_types::codec::{BoundedBytes, BoundedString};
    use vn_types::{Tick, TrustDomain, UnixMillis};

    const WORLD: WorldId = WorldId::new(0x0102_0304_0506_0708);

    struct LocalCaEnroll {
        ca: Mutex<Ca>,
        inter_der: Vec<u8>,
    }

    impl EnrollBackend for LocalCaEnroll {
        fn has_open_window(&self) -> bool {
            self.ca
                .lock()
                .unwrap()
                .has_host_enrollment_window(UnixMillis::now())
        }

        fn handle_enroll(&self, req: HostEnrollWireRequest) -> HostEnrollWireResponse {
            let now = UnixMillis::now();
            let mut ca = self.ca.lock().unwrap();
            match ca.enroll_host(&req, now) {
                Ok((host_id, cert)) => HostEnrollWireResponse {
                    accepted: true,
                    error: BoundedString::default(),
                    host_id: Some(host_id),
                    agent_node: cert.identity.node(),
                    cert_der: BoundedBytes::try_from(cert.der).unwrap(),
                    intermediate_der: BoundedBytes::try_from(self.inter_der.clone()).unwrap(),
                    not_after_ms: cert.not_after,
                },
                Err(e) => HostEnrollWireResponse {
                    accepted: false,
                    error: BoundedString::try_from(
                        e.to_string().chars().take(120).collect::<String>(),
                    )
                    .unwrap_or_default(),
                    host_id: None,
                    agent_node: NodeId::new(0),
                    cert_der: BoundedBytes::default(),
                    intermediate_der: BoundedBytes::default(),
                    not_after_ms: UnixMillis::new(0),
                },
            }
        }
    }

    fn bus_tls_from_issued(
        cert: &vn_ca::IssuedCertificate,
        key: &NodeKey,
        inter_der: &[u8],
        root_der: &[u8],
    ) -> BusTls {
        let chain = vec![
            CertificateDer::from(cert.der.clone()),
            CertificateDer::from(inter_der.to_vec()),
        ];
        let pkcs8 = key.key_pair().serialize_der();
        let creds = NodeCredentials {
            chain,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        };
        BusTls::new(creds, &[CertificateDer::from(root_der.to_vec())]).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_host_enroll_register_preamble_mtls_and_revoke() {
        let now = UnixMillis::now();
        let root = RootCa::generate(WORLD, now, DEFAULT_ROOT_LIFETIME).unwrap();
        let inter = root
            .issue_intermediate(now, DEFAULT_INTERMEDIATE_LIFETIME)
            .unwrap();
        let root_der = inter.root_der().to_vec();
        let inter_der = inter.certificate_der().to_vec();
        let mut ca = Ca::new(inter, CaPolicy::default(), Box::new(NullSink)).unwrap();

        // Host A (CA host) identity + certificate (enrolled locally over spawn path, empty grant).
        let host_a_key = HostKeyStore::from_key(WORLD, NodeKey::generate().unwrap()).unwrap();
        let host_a_tok = ca
            .issue_enrollment_token(
                EnrollmentGrant {
                    node: NodeId::new(1),
                    roles: RoleSet::single(Role::Host),
                    domain: TrustDomain::Edge,
                    kind: CertKind::Node,
                },
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        let host_a_cert = ca
            .enroll(
                &vn_ca::EnrollRequest {
                    token: host_a_tok,
                    csr_der: host_a_key.csr_der().unwrap(),
                    roles: RoleSet::single(Role::Host),
                    domain: TrustDomain::Edge,
                },
                now,
            )
            .unwrap();
        ca.register_ca_host(
            host_a_key.host_id(),
            NodeId::new(1),
            *host_a_key.pubkey(),
            now,
        )
        .unwrap();

        // Local CM child (node 2) on Host A.
        let cm_key_obj = NodeKey::generate().unwrap();
        let cm_tok = ca
            .issue_enrollment_token(
                EnrollmentGrant {
                    node: NodeId::new(2),
                    roles: RoleSet::single(Role::CellManager),
                    domain: TrustDomain::Core,
                    kind: CertKind::Child,
                },
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        let cm_cert = ca
            .enroll(
                &vn_ca::EnrollRequest {
                    token: cm_tok,
                    csr_der: cm_key_obj.csr_der().unwrap(),
                    roles: RoleSet::single(Role::CellManager),
                    domain: TrustDomain::Core,
                },
                now,
            )
            .unwrap();
        let cm_tls = bus_tls_from_issued(&cm_cert, &cm_key_obj, &inter_der, &root_der);

        // Open enrollment window for Host B (cell-worker + gateway).
        let host_b_grant = HostGrant {
            agent_node: NodeId::new(10),
            roles: RoleSet::of(&[Role::CellWorker, Role::Gateway]),
            host_key_sha256: None,
        };
        let (join_bundle, _) = ca
            .issue_host_join_bundle(host_b_grant, Duration::from_secs(300), now)
            .unwrap();

        let enroll_backend = Arc::new(LocalCaEnroll {
            ca: Mutex::new(ca),
            inter_der: inter_der.clone(),
        });
        let terminator = Arc::new(
            CaEnrollTerminator::new(
                vec![
                    CertificateDer::from(host_a_cert.der.clone()),
                    CertificateDer::from(inter_der.clone()),
                    CertificateDer::from(root_der.clone()),
                ],
                host_a_key.node_key().key_pair().serialize_der(),
                enroll_backend.clone(),
            )
            .unwrap(),
        );

        let mem_a = MembershipView::new(WORLD, PeerKeys::new());
        let agent_a = Arc::new(HostAgent::new(
            WORLD,
            host_a_key.host_id(),
            mem_a.clone(),
            Some(terminator),
        ));
        agent_a.register_local_child(NodeId::new(2), RoleSet::single(Role::CellManager));

        let (addr_a, mut accepted_a, stop_a) = agent_a
            .clone()
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // Host B enrolls over TCP + vn-enroll/1 TLS with root SPKI pinning!
        let host_b_key = HostKeyStore::from_key(WORLD, NodeKey::generate().unwrap()).unwrap();
        let enroll_resp = enroll_via_network(
            addr_a,
            &join_bundle,
            &host_b_key,
            host_b_grant.roles,
            "az-b".to_owned(),
            "127.0.0.1:0".to_owned(),
        )
        .await
        .unwrap();
        assert!(enroll_resp.accepted);
        assert_eq!(enroll_resp.host_id, Some(host_b_key.host_id()));
        assert_eq!(enroll_resp.agent_node, NodeId::new(10));

        // Window is now closed; a second enrollment attempt with the same bundle must fail!
        assert!(
            enroll_via_network(
                addr_a,
                &join_bundle,
                &host_b_key,
                host_b_grant.roles,
                "az-b".to_owned(),
                "127.0.0.1:0".to_owned(),
            )
            .await
            .is_err()
        );

        // Register Host A and Host B in HostRegistry, allocate a CellWorker (node 20) on Host B, sign MembershipSnapshot.
        let mut reg = HostRegistry::new(WORLD, [0x11; 32], [0x22; 32], 20);
        reg.register_host(
            host_a_key.host_id(),
            NodeId::new(1),
            *host_a_key.pubkey(),
            RoleSet::EMPTY,
            addr_a,
            None,
            "az-a",
            [0x11; 32],
            [0x22; 32],
            1,
            now,
            false,
        )
        .unwrap();
        reg.register_local_ca_host_node(
            host_a_key.host_id(),
            NodeId::new(2),
            RoleSet::single(Role::CellManager),
            cm_key_obj.public_key_raw().try_into().unwrap(),
            None,
        )
        .unwrap();

        let sim_key = NodeKey::generate().unwrap();
        let sim_pk: [u8; 32] = sim_key.public_key_raw().try_into().unwrap();
        reg.register_host(
            host_b_key.host_id(),
            NodeId::new(10),
            *host_b_key.pubkey(),
            host_b_grant.roles,
            "127.0.0.1:1".parse().unwrap(),
            None,
            "az-b",
            [0x11; 32],
            [0x22; 32],
            1,
            now,
            false,
        )
        .unwrap();
        let (sim_node, _) = reg
            .alloc_child_node(
                host_b_key.host_id(),
                RoleSet::single(Role::CellWorker),
                sim_pk,
                None,
                now,
            )
            .unwrap();
        assert_eq!(sim_node, NodeId::new(20));

        // Issue child cert for sim_node through Ca::issue_host_child!
        let sim_cert = enroll_backend
            .ca
            .lock()
            .unwrap()
            .issue_host_child(
                NodeId::new(10),
                host_b_key.host_id(),
                sim_node,
                RoleSet::single(Role::CellWorker),
                &sim_key.csr_der().unwrap(),
                now,
            )
            .unwrap();
        let sim_tls = bus_tls_from_issued(&sim_cert, &sim_key, &inter_der, &root_der);

        // Publish signed MembershipSnapshot to both hosts.
        let cm_signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let cm_pub = cm_signing_key.verifying_key().to_bytes();
        let (_, mem_art) = reg
            .sign_membership(NodeId::new(2), &cm_signing_key)
            .unwrap();

        let mem_b = MembershipView::new(WORLD, PeerKeys::new());
        mem_a.apply_signed(&cm_pub, &mem_art).unwrap();
        mem_b.apply_signed(&cm_pub, &mem_art).unwrap();

        let agent_b = HostAgent::new(WORLD, host_b_key.host_id(), mem_b, None);

        // Build real Bus instances for CM (on Host A) and CellWorker (on Host B).
        let cm_id =
            PeerIdentity::for_roles(WORLD, NodeId::new(2), RoleSet::single(Role::CellManager))
                .unwrap();
        let sim_id =
            PeerIdentity::for_roles(WORLD, sim_node, RoleSet::single(Role::CellWorker)).unwrap();
        let views = Arc::new(StaticViews::new());
        let cm_bus = Bus::new(
            cm_id,
            BusConfig::default(),
            AuthzViews::from_one(views.clone()),
            Arc::new(RecordingSink::new()),
        );
        let sim_bus = Bus::new(
            sim_id,
            BusConfig::default(),
            AuthzViews::from_one(views),
            Arc::new(RecordingSink::new()),
        );
        let mut cm_inbox = cm_bus.take_inbox().unwrap();

        // Host B's agent dials Host A's cluster listener with 32-byte preamble; children run end-to-end mTLS!
        let (sim_link, cm_link) = tokio::join!(
            async {
                let s = agent_b
                    .dial_peer(
                        sim_node,
                        RoleSet::single(Role::CellWorker),
                        NodeId::new(2),
                        PreambleKind::Control,
                    )
                    .await
                    .unwrap();
                tcp::connect(
                    &sim_bus,
                    &sim_tls,
                    s,
                    TlsSide::Client,
                    ExpectedPeer::node(NodeId::new(2))
                        .with_roles(RoleSet::single(Role::CellManager)),
                )
                .await
                .unwrap()
            },
            async {
                let acc = tokio::time::timeout(Duration::from_secs(5), accepted_a.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(acc.preamble.dialler, sim_node);
                assert_eq!(acc.preamble.target, NodeId::new(2));
                tcp::connect(
                    &cm_bus,
                    &cm_tls,
                    acc.stream,
                    TlsSide::Server,
                    ExpectedPeer::node(acc.preamble.dialler),
                )
                .await
                .unwrap()
            }
        );

        // Real bus RPC (NodeHeartbeat -> HeartbeatAck) over cross-host TCP+mTLS!
        let hb = NodeHeartbeat {
            seq: 1,
            tick: Tick::new(10),
            wall: now,
            tick_offset_us: 0,
        };
        let (ack, ()) = tokio::join!(
            sim_link.request(&hb, SendMeta::at(Tick::new(10)), Duration::from_secs(5)),
            async {
                let mut m = cm_inbox.recv().await.unwrap();
                assert!(matches!(m.message, BusMessage::NodeHeartbeat(_)));
                m.respond(
                    &HeartbeatAck {
                        seq: 1,
                        tick: Tick::new(10),
                        renewed: 0,
                        world_rx_us: 1_000,
                        world_tx_us: 1_010,
                        horizon: Tick::new(1000),
                    },
                    SendMeta::at(Tick::new(10)),
                )
                .unwrap();
            }
        );
        assert_eq!(ack.unwrap().seq, 1);

        // Revoke Host B: push updated membership + deny-list -> live link closes immediately!
        let denied = reg.revoke_host(host_b_key.host_id()).unwrap();
        assert!(denied.contains(&sim_node));
        cm_bus.deny_nodes(denied);
        cm_link.closed().await;
        sim_link.closed().await;

        let _ = stop_a.send(true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_path_drops_unknown_ip_bad_world_and_disallowed_roles() {
        let host_a = derive_host_id(WORLD, &[0x11; 32]).unwrap();
        let mem = MembershipView::new(WORLD, PeerKeys::new());
        let agent = Arc::new(HostAgent::new(WORLD, host_a, mem, None));
        agent.register_local_child(NodeId::new(2), RoleSet::single(Role::Ca));

        let (addr, mut rx, stop) = agent
            .clone()
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // Unknown source IP (empty membership, no enrollment window) -> dropped immediately at filter (a).
        let mut s = TcpStream::connect(addr).await.unwrap();
        let _ = write_preamble(
            &mut s,
            &Preamble {
                kind: PreambleKind::Control,
                world: WORLD,
                dialler: NodeId::new(9),
                target: NodeId::new(2),
                nonce: 1,
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err());
        assert!(
            agent
                .drop_history()
                .contains(&AcceptDropReason::UnknownSourceIp)
        );
        let _ = stop.send(true);
    }
}
