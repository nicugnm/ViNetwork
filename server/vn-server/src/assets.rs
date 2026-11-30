// SPDX-License-Identifier: MIT OR Apache-2.0
//! The world's client bundles on `vn-assets` (contracts §3.1 `assets`, ADR-0002 §D9, ADR-0004 §g): every resource
//! with a client side is published into the content-addressed store under `<world>/assets/` with a signed manifest,
//! served over HTTPS, and named in the `ResourceList` clients get after `Welcome` (by manifest digest).
//!
//! **Dev origin (`[INVENTED]` until `front` serves assets):** the dev profile serves the store itself on a loopback
//! HTTPS listener with a per-run certificate from a throw-away CA, and signs manifests with a per-world dev key in
//! `secrets/assets/manifest.key`. A dev client trusts both through files the server writes into `run/dev/`:
//!
//! | File | What |
//! |---|---|
//! | `run/dev/assets-ca.pem` | the run's CA certificate (`vn-mock-client --assets-ca`) |
//! | `run/dev/assets-manifest.pub` | the manifest key, 64 hex digits (`vn-mock-client --manifest-key`) |
//! | `run/dev/assets.origin` | `https://127.0.0.1:<port>` |
//!
//! Production worlds name an operator-run origin and key in world config (`TODO(M2)`: `front` forwarding, the
//! session-signed resource list of contracts §5.7); until then only the dev origin exists.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::watch;
use vn_assets::{
    AssetLimits, AssetService, AssetStore, CertResolver, ClientFile, HttpsServer, ManifestSigner,
    TrustedKeys,
};
use vn_runtime_core::Side;
use vn_runtime_core::wire::{ResourceEntry, ResourceList};

use crate::resources::WorldResources;

/// A running assets origin.
pub struct AssetsOrigin {
    origin: String,
    store: Arc<AssetStore>,
    signer: ManifestSigner,
    /// The run's CA (PEM).
    pub ca_pem: String,
    /// The manifest key.
    pub manifest_key: [u8; 32],
    /// The files written for dev clients.
    pub files: Vec<PathBuf>,
}

impl core::fmt::Debug for AssetsOrigin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssetsOrigin")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

fn dev_pki() -> anyhow::Result<(String, CertResolver)> {
    let ca_key = rcgen::KeyPair::generate()?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "vn-server dev assets CA");
    let ca = ca_params.self_signed(&ca_key)?;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
    let key = CertResolver::certified_key(
        vec![CertificateDer::from(leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .map_err(|e| anyhow::anyhow!("assets certificate: {e}"))?;
    Ok((ca.pem(), CertResolver::new(key)))
}

/// Writes a non-secret file for dev clients (0644), never through a planted link.
pub(crate) fn write_public(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Not secret (a public key, a CA certificate, an origin), but written like the dev token key: a fresh file,
    // never through a planted link (crate::dev::write_token_key's rule).
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".assets.{:016x}.tmp", rand::random::<u64>()));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o644)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let mut f = o.open(&tmp)?;
        if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

impl AssetsOrigin {
    /// Opens the store under `<world>/assets/`, binds the dev HTTPS listener on `bind` (the edge's address: loopback
    /// unless `--lan`) and writes the dev client trust files into `run/dev/`. The manifest key persists in
    /// `secrets/assets/manifest.key`. Serves until `stop`.
    pub async fn start_dev(
        world_dir: &Path,
        run_dir: &Path,
        bind: SocketAddr,
        stop: watch::Receiver<bool>,
    ) -> anyhow::Result<Arc<Self>> {
        let secrets = crate::roles::secrets(world_dir)?;
        let seed = crate::roles::key32(&secrets, "assets", "manifest.key")?;
        let listener = std::net::TcpListener::bind(bind)?;
        Self::start(world_dir, run_dir, listener, &seed, stop).await
    }

    /// Like [`AssetsOrigin::start_dev`] on an already bound `listener` with the manifest signing `seed` (the edge
    /// child binds before its sandbox closes TCP binds, and keeps a per-boot key: it has no access to
    /// `secrets/assets/`).
    pub async fn start(
        world_dir: &Path,
        run_dir: &Path,
        listener: std::net::TcpListener,
        seed: &[u8; 32],
        stop: watch::Receiver<bool>,
    ) -> anyhow::Result<Arc<Self>> {
        let signer = ManifestSigner::from_seed(seed);
        let store = Arc::new(AssetStore::open(
            world_dir.join("assets"),
            AssetLimits::default(),
            TrustedKeys::new().with(signer.verifying_key()),
        )?);
        let (ca_pem, resolver) = dev_pki()?;
        let tls = vn_assets::server_config(Arc::new(resolver))
            .map_err(|e| anyhow::anyhow!("assets TLS: {e}"))?;
        let server = Arc::new(HttpsServer::new(
            Arc::new(AssetService::new(store.clone())),
            tls,
            AssetLimits::default(),
        ));
        listener.set_nonblocking(true)?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let mut addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(e) = server.serve(listener, stop).await {
                tracing::error!(error = %e, "assets origin failed");
            }
        });
        // A wildcard bind (`--lan`) is reached on loopback by local clients (the certificate names 127.0.0.1).
        if addr.ip().is_unspecified() {
            addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
        }
        let origin = format!("https://{addr}");
        let manifest_key = signer.verifying_key().to_bytes();
        let dev = run_dir.join("dev");
        let files = vec![
            dev.join("assets-ca.pem"),
            dev.join("assets-manifest.pub"),
            dev.join("assets.origin"),
        ];
        write_public(&files[0], ca_pem.as_bytes())?;
        write_public(
            &files[1],
            format!("{}\n", crate::roles::hex32(&manifest_key)).as_bytes(),
        )?;
        write_public(&files[2], format!("{origin}\n").as_bytes())?;
        tracing::info!(%origin, "assets origin (dev) serving client bundles");
        Ok(Arc::new(Self {
            origin,
            store,
            signer,
            ca_pem,
            manifest_key,
            files,
        }))
    }

    /// The origin clients fetch from.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Publishes every client side of `res` and returns the sealed `ResourceList` (load order).
    pub fn publish(&self, res: &WorldResources) -> Result<Option<Vec<u8>>, String> {
        let mut entries = Vec::new();
        for r in &res.resources {
            let Some(files) = r.client_files() else {
                continue;
            };
            let files: Vec<ClientFile> = files
                .into_iter()
                .map(|(p, b)| ClientFile::new(p, b))
                .collect();
            let signed = vn_assets::publish(
                &self.store,
                &self.signer,
                r.name().clone(),
                r.manifest.version,
                &files,
            )
            .map_err(|e| format!("publishing {}: {e}", r.name()))?;
            let approved: Vec<String> = res
                .approvals
                .get(r.name())
                .map(|a| {
                    a.capabilities
                        .iter()
                        .filter(|c| c.allowed_on(Side::Client))
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            tracing::info!(resource = %r.name(), manifest = %signed.digest.hex(), files = files.len(), "client bundle published");
            entries.push(ResourceEntry {
                name: r.name().clone(),
                manifest: *signed.digest.as_bytes(),
                approved,
            });
        }
        let list = ResourceList {
            origin: self.origin.clone(),
            resources: entries,
        };
        vn_runtime_core::wire::seal_resource_list(&list)
            .map(Some)
            .map_err(|e| e.0)
    }

    /// Removes the dev trust files (shutdown).
    pub fn remove_files(&self) {
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
    }
}
