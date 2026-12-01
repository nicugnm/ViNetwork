// SPDX-License-Identifier: MIT OR Apache-2.0
//! **Test double** of the assets origin (feature `dev-server`): a manifest signer and a loopback HTTPS server that
//! speak the vn-assets protocol the client verifies ([`crate::assets`]).
//!
//! Not a server crate and not `vn-assets`: it exists so the client's download, verification, cache and script
//! loading run end to end over real TLS until `vn-server run` serves assets (wave-2 hand-off). The manifest format
//! (DSSE v1 envelope over the RFC 8785 payload, Ed25519) is the one [`crate::assets::verify`] pins against a golden
//! vector produced by `vn-assets`.
//!
//! - [`ManifestSigner`] builds the canonical payload and the signed envelope of a [`DevResource`];
//! - [`AssetsDouble`] serves `GET /v1/manifests/sha256/<hex>` and `GET /v1/blobs/sha256/<hex>` over TLS 1.2+/1.3 on
//!   `127.0.0.1`, with a certificate from a throw-away CA ([`AssetsDouble::ca_pem`] is the client's trust anchor);
//!   one request per connection, bounded heads, per-connection timeouts. Objects can be replaced at run time
//!   ([`AssetsDouble::put`]) so tests can serve tampered bytes.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use vn_types::ResourceId;

use crate::assets::verify::{
    FileEntry, PAYLOAD_TYPE, base64_encode, check_collisions, check_path, hex, key_id, pae, sha256,
};
use crate::script::RESOURCE_MANIFEST;
use crate::scriptwire::ResourceEntry;

/// Largest request head the double reads [INVENTED].
pub const MAX_REQUEST_HEAD: usize = 8 * 1024;
/// Per-connection I/O timeout [INVENTED].
pub const CONN_TIMEOUT: Duration = Duration::from_secs(5);
/// Most files read from a resource directory [INVENTED].
pub const MAX_DIR_FILES: usize = 512;
/// Largest file read from a resource directory [INVENTED].
pub const MAX_DIR_FILE: u64 = 4 << 20;

/// One resource version to publish: name, `major.minor.patch` and files by path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevResource {
    /// Resource name.
    pub name: ResourceId,
    /// `major.minor.patch`.
    pub version: String,
    /// Files by resource path (the vn-assets path grammar).
    pub files: BTreeMap<String, Vec<u8>>,
}

impl DevResource {
    /// A resource from in-memory files.
    pub fn new(name: &str, version: &str, files: &[(&str, &[u8])]) -> Result<DevResource, String> {
        Ok(DevResource {
            name: ResourceId::new(name).map_err(|e| e.to_string())?,
            version: version.to_owned(),
            files: files
                .iter()
                .map(|(p, b)| ((*p).to_owned(), b.to_vec()))
                .collect(),
        })
    }

    /// A resource from a directory: every regular file under `dir` (paths relative to it, `/`-separated); the name
    /// and version come from its `vn-resource.toml` (`[resource] name`, `version`).
    pub fn from_dir(dir: &Path) -> Result<DevResource, String> {
        let mut files = BTreeMap::new();
        read_dir_into(dir, "", &mut files, 0)?;
        let text = files
            .get(RESOURCE_MANIFEST)
            .ok_or_else(|| format!("{} has no {RESOURCE_MANIFEST}", dir.display()))?;
        let text =
            core::str::from_utf8(text).map_err(|_| format!("{RESOURCE_MANIFEST} is not UTF-8"))?;
        let m = vn_runtime_core::manifest::Manifest::parse(text)
            .map_err(|e| format!("{RESOURCE_MANIFEST}: {e}"))?;
        Ok(DevResource {
            name: m.name.clone(),
            version: m.version.to_string(),
            files,
        })
    }
}

fn read_dir_into(
    dir: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Err(format!("{}: nested too deeply", dir.display()));
    }
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(format!("{}: non-UTF-8 file name", dir.display()));
        };
        if name.starts_with('.') {
            continue;
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        if ty.is_dir() {
            read_dir_into(&entry.path(), &path, out, depth.saturating_add(1))?;
        } else if ty.is_file() {
            if out.len() >= MAX_DIR_FILES {
                return Err(format!("more than {MAX_DIR_FILES} files"));
            }
            let len = entry.metadata().map_err(|e| e.to_string())?.len();
            if len > MAX_DIR_FILE {
                return Err(format!("{path}: larger than {MAX_DIR_FILE} bytes"));
            }
            let bytes = std::fs::read(entry.path()).map_err(|e| format!("{path}: {e}"))?;
            out.insert(path, bytes);
        }
    }
    Ok(())
}

/// A signed resource version: its manifest envelope and digest, ready to publish and list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResource {
    /// The resource.
    pub name: ResourceId,
    /// The DSSE envelope (`/v1/manifests/sha256/<digest>`).
    pub envelope: Vec<u8>,
    /// SHA-256 of the canonical payload (the manifest's content address, named in the resource list).
    pub digest: [u8; 32],
    /// The files (`/v1/blobs/sha256/<sha256 of each>`).
    pub files: BTreeMap<String, Vec<u8>>,
}

impl SignedResource {
    /// The resource-list entry, with the operator's client capability approvals.
    pub fn entry(&self, approved: &[&str]) -> ResourceEntry {
        ResourceEntry {
            name: self.name.clone(),
            manifest: self.digest,
            approved: approved.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

/// Signs asset manifests with one Ed25519 key (the operator build key of a dev world).
pub struct ManifestSigner {
    key: SigningKey,
}

impl core::fmt::Debug for ManifestSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ManifestSigner")
            .field("key_id", &key_id(&self.key.verifying_key()))
            .finish()
    }
}

impl ManifestSigner {
    /// A signer from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> ManifestSigner {
        ManifestSigner {
            key: SigningKey::from_bytes(&seed),
        }
    }

    /// The raw public key (what clients trust).
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Sign `res`: the canonical payload lists every file sorted by path bytes with its SHA-256 and size.
    pub fn sign(&self, res: &DevResource) -> Result<SignedResource, String> {
        let mut entries = Vec::with_capacity(res.files.len());
        for (path, body) in &res.files {
            check_path(path).map_err(|e| format!("{path}: {e}"))?;
            entries.push(FileEntry {
                path: path.clone(),
                digest: sha256(body),
                size: u64::try_from(body.len()).map_err(|e| e.to_string())?,
            });
        }
        check_collisions(&entries).map_err(|e| e.to_string())?;
        let parts: Vec<&str> = res.version.split('.').collect();
        if parts.len() != 3 || !parts.iter().all(|p| p.parse::<u32>().is_ok()) {
            return Err(format!(
                "version {:?} is not major.minor.patch",
                res.version
            ));
        }
        // BTreeMap order is byte order for String keys: the canonical file order.
        let mut p = String::from("{\"files\":[");
        for (i, f) in entries.iter().enumerate() {
            if i > 0 {
                p.push(',');
            }
            // Paths match [A-Za-z0-9._/-] (check_path), resource names and versions need no escaping either.
            p.push_str(&format!(
                "{{\"digest\":\"sha256:{}\",\"path\":\"{}\",\"size\":{}}}",
                hex(&f.digest),
                f.path,
                f.size
            ));
        }
        p.push_str(&format!(
            "],\"format\":1,\"resource\":\"{}\",\"version\":\"{}\"}}",
            res.name, res.version
        ));
        let sig = self.key.sign(&pae(PAYLOAD_TYPE, p.as_bytes()));
        let envelope = format!(
            "{{\"payload\":\"{}\",\"payloadType\":\"{PAYLOAD_TYPE}\",\"signatures\":[{{\"keyid\":\"{}\",\"sig\":\"{}\"}}]}}",
            base64_encode(p.as_bytes()),
            key_id(&self.key.verifying_key()),
            base64_encode(&sig.to_bytes())
        );
        Ok(SignedResource {
            name: res.name.clone(),
            envelope: envelope.into_bytes(),
            digest: sha256(p.as_bytes()),
            files: res.files.clone(),
        })
    }
}

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// The loopback HTTPS assets double.
pub struct AssetsDouble {
    addr: SocketAddr,
    ca_pem: String,
    objects: Objects,
    requests: Arc<AtomicU64>,
    connections: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl core::fmt::Debug for AssetsDouble {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssetsDouble")
            .field("addr", &self.addr)
            .field("requests", &self.requests.load(Ordering::Relaxed))
            .field("connections", &self.connections.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn tls_config() -> Result<(Arc<ServerConfig>, String), String> {
    let e = |w: &str, x: &dyn core::fmt::Display| format!("{w}: {x}");
    let ca_key = rcgen::KeyPair::generate().map_err(|x| e("CA key", &x))?;
    let mut ca_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|x| e("CA params", &x))?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "vn-client-core assets double CA");
    let ca = ca_params
        .self_signed(&ca_key)
        .map_err(|x| e("CA cert", &x))?;
    let leaf_key = rcgen::KeyPair::generate().map_err(|x| e("leaf key", &x))?;
    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .map_err(|x| e("leaf params", &x))?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .map_err(|x| e("leaf cert", &x))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|x| e("TLS versions", &x))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .map_err(|x| e("TLS cert", &x))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), ca.pem()))
}

impl AssetsDouble {
    /// Bind `127.0.0.1:0` and serve until dropped.
    pub fn spawn() -> io::Result<AssetsDouble> {
        let (cfg, ca_pem) = tls_config().map_err(io::Error::other)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let objects: Objects = Arc::new(Mutex::new(BTreeMap::new()));
        let requests = Arc::new(AtomicU64::new(0));
        let connections = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Counters {
            requests: requests.clone(),
            connections: connections.clone(),
        };
        let (o2, s2) = (objects.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("vn-assets-double".into())
            .spawn(move || accept_loop(&listener, &cfg, &o2, &counters, &s2))?;
        Ok(AssetsDouble {
            addr,
            ca_pem,
            objects,
            requests,
            connections,
            stop,
            thread: Some(thread),
        })
    }

    /// `https://127.0.0.1:<port>`.
    pub fn origin(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// The PEM certificate of the double's CA (the client's trust anchor for this origin).
    pub fn ca_pem(&self) -> Vec<u8> {
        self.ca_pem.as_bytes().to_vec()
    }

    /// Requests served so far (any status).
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// TCP connections accepted so far, whether or not a request followed (the private-origin tests assert that
    /// nothing ever dialled the double).
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// Serve `bytes` at `path` (replacing what was there).
    pub fn put(&self, path: &str, bytes: Vec<u8>) {
        if let Ok(mut o) = self.objects.lock() {
            o.insert(path.to_owned(), bytes);
        }
    }

    /// Publish a signed resource: its envelope and every file.
    pub fn publish(&self, res: &SignedResource) {
        self.put(
            &format!("/v1/manifests/sha256/{}", hex(&res.digest)),
            res.envelope.clone(),
        );
        for body in res.files.values() {
            self.put(
                &format!("/v1/blobs/sha256/{}", hex(&sha256(body))),
                body.clone(),
            );
        }
    }
}

impl Drop for AssetsDouble {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The double's counters, shared with its accept thread.
struct Counters {
    requests: Arc<AtomicU64>,
    connections: Arc<AtomicU64>,
}

fn accept_loop(
    listener: &TcpListener,
    cfg: &Arc<ServerConfig>,
    objects: &Objects,
    counters: &Counters,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                counters.connections.fetch_add(1, Ordering::Relaxed);
                // The client's asset worker makes one request at a time, so connections are served in turn.
                let _ = serve_conn(tcp, cfg, objects, &counters.requests);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
    }
}

fn serve_conn(
    tcp: TcpStream,
    cfg: &Arc<ServerConfig>,
    objects: &Objects,
    requests: &AtomicU64,
) -> io::Result<()> {
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(CONN_TIMEOUT))?;
    tcp.set_write_timeout(Some(CONN_TIMEOUT))?;
    let conn = ServerConnection::new(cfg.clone()).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, tcp);
    let started = Instant::now();
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let end = loop {
        if started.elapsed() > CONN_TIMEOUT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(buf.get(..n).unwrap_or(&[]));
        if let Some(p) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if head.len() > MAX_REQUEST_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
    };
    requests.fetch_add(1, Ordering::Relaxed);
    let text = String::from_utf8_lossy(head.get(..end).unwrap_or(&[]));
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let body = match method {
        "GET" => objects.lock().ok().and_then(|o| o.get(path).cloned()),
        _ => None,
    };
    let mut resp = Vec::new();
    match body {
        Some(b) => {
            resp.extend_from_slice(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    b.len()
                )
                .as_bytes(),
            );
            resp.extend_from_slice(&b);
        }
        None => resp.extend_from_slice(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
    }
    tls.write_all(&resp)?;
    tls.conn.send_close_notify();
    tls.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::verify::{TrustedKeys, VerifyLimits, verify_envelope};
    use crate::assets::{Fetch, HttpsFetch, PrivateOrigins};

    #[test]
    fn signed_manifests_verify_and_the_double_serves_them_over_tls() {
        let signer = ManifestSigner::from_seed([7; 32]);
        let res = DevResource::new(
            "hello",
            "1.2.3",
            &[
                ("vn-resource.toml", b"x"),
                ("client/main.luau", b"print(1)"),
            ],
        )
        .unwrap();
        let signed = signer.sign(&res).unwrap();
        let trusted = TrustedKeys::from_raw(&[signer.public_key()]).0;
        let m = verify_envelope(
            &signed.envelope,
            &trusted,
            &VerifyLimits::default(),
            &signed.digest,
        )
        .unwrap();
        assert_eq!(
            (m.resource.as_str(), m.version.as_str(), m.files.len()),
            ("hello", "1.2.3", 2)
        );

        let double = AssetsDouble::spawn().unwrap();
        double.publish(&signed);
        // A development host: pinned anchors plus the explicit dev flag (the double is on loopback).
        let fetch = HttpsFetch::new(Some(&double.ca_pem()))
            .unwrap()
            .with_private_origins(PrivateOrigins::DevJobs);
        let cancel = AtomicBool::new(false);
        let path = format!("/v1/manifests/sha256/{}", hex(&signed.digest));
        let got = fetch
            .get(&double.origin(), &path, 1 << 20, true, &cancel)
            .unwrap();
        assert_eq!(got, signed.envelope);
        assert!(matches!(
            fetch.get(
                &double.origin(),
                "/v1/blobs/sha256/00",
                1 << 20,
                true,
                &cancel
            ),
            Err(crate::assets::https::FetchError::NotFound)
        ));
        // Without the double's CA the origin is not trusted (web PKI roots only).
        let untrusted = HttpsFetch::new(None)
            .unwrap()
            .with_private_origins(PrivateOrigins::DevJobs);
        assert!(
            untrusted
                .get(&double.origin(), &path, 1 << 20, true, &cancel)
                .is_err()
        );
        assert!(double.requests() >= 2);
    }

    #[test]
    fn the_signer_refuses_bad_paths_and_versions() {
        let signer = ManifestSigner::from_seed([7; 32]);
        for files in [
            &[("../x", &b""[..])][..],
            &[("a/./b", &b""[..])][..],
            &[("ui", &b""[..]), ("ui/a", &b""[..])][..],
        ] {
            let r = DevResource::new("x", "1.0.0", files).unwrap();
            assert!(signer.sign(&r).is_err(), "{files:?}");
        }
        let r = DevResource::new("x", "1.0", &[("a", b"")]).unwrap();
        assert!(signer.sign(&r).is_err());
    }
}
