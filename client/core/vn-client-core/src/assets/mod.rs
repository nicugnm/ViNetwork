// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client asset download: HTTPS, signed manifests, per-file hashes and a local cache (vn-assets protocol; contracts
//! §3.1 `assets`, §5.7 session-signed resource list, ADR-0002 §D9, threat model FZ-21).
//!
//! The server names each resource by its **manifest digest** (the `ResourceList`, [`crate::scriptwire`]); the client
//! fetches `GET /v1/manifests/sha256/<hex>` and `GET /v1/blobs/sha256/<hex>` (the vn-assets routes, `[INVENTED]`
//! there) from the HTTPS origin the server gave, verifies the envelope ([`verify`]), checks every file's SHA-256 and
//! size, and keeps verified bytes in the [`cache`]. Integrity rests on the trusted manifest keys and the digest, not
//! on the origin, so any static host or CDN can serve the files.
//!
//! Downloads run on one worker thread ([`AssetPipeline`]); the game thread only submits jobs and polls results at
//! the safe point (never blocks). Jobs and results travel over bounded channels; the worker contains panics and is
//! cancelled and joined on drop (≤ one socket read slice, [`https::READ_SLICE`]).

pub mod cache;
pub mod https;
pub mod verify;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::thread::JoinHandle;

use vn_types::ResourceId;

use self::cache::{AssetCache, Lookup};
use self::https::{FetchError, Origin};
use self::verify::{TrustedKeys, VerifiedManifest, VerifyLimits, hex, verify_envelope};

/// Queued jobs and results [INVENTED].
pub const QUEUE: usize = 64;

/// Who lets the client dial an assets origin on a non-public address (loopback, private, link-local, …;
/// [`https::is_public`]). W3secu-2, contracts §5.12 address rule, threat model T-36: **the server's word is never
/// enough.** A world's `dev` profile comes from the server's `Welcome`, so a hostile public world could announce it
/// and name an origin that resolves into the player's own machine or LAN (host and port probing from player PCs).
/// The job's [`FetchJob::allow_private`] is therefore only honoured when the host, on the player's side, decided so
/// too, with an explicit flag: `VN_CORE_SCRIPTS_FLAG_ALLOW_PRIVATE_DEV_ORIGINS` in `vn_core_scripts_config.flags`
/// (C ABI 1.3), [`crate::script::ScriptsConfig::allow_private_dev_origins`] in Rust. Nothing else implies it: not
/// pinned trust anchors (a host that pins the roots of the worlds it joins is not thereby a development host), not
/// the game server's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateOrigins {
    /// Only public addresses are dialled, whatever the job says. The default of every [`HttpsFetch`], with the web
    /// PKI roots or pinned anchors alike.
    Never,
    /// Jobs that ask for a private origin ([`private_origin_allowed`]) may dial one: the host set its explicit dev
    /// flag (development hosts pointed at a dev world, e.g. `vn-mock-client --dev-server` or `--server`).
    DevJobs,
}

/// The client-side rule for [`FetchJob::allow_private`] (W3secu-2): a private assets origin only for a dev world
/// (`world_dev`, from `Welcome`) **and** when either the host set its explicit dev flag (`host_dev`) or the game
/// server the client is connected to is itself on the player's own machine or local network (`game_server`,
/// [`is_local_network`]: then the world already runs inside that network). A dev profile from any other server
/// address is refused, including a public IPv4 address seen through a dual-stack socket (`::ffff:a.b.c.d`) or a
/// NAT64 prefix, and shared (CGNAT), documentation or reserved space, which are not public but not the player's
/// network either.
///
/// This decides what a job **asks** for; the transport adds its own gate. [`HttpsFetch`] honours the request only
/// under [`PrivateOrigins::DevJobs`], i.e. with the same host flag, so over HTTPS a private origin needs a dev world
/// and the host flag; a local game server alone does not unlock it (a hostile peer on a LAN or overlay network could
/// otherwise make the client probe the rest of that network).
pub fn private_origin_allowed(
    world_dev: bool,
    host_dev: bool,
    game_server: Option<IpAddr>,
) -> bool {
    world_dev && (host_dev || game_server.is_some_and(is_local_network))
}

/// Loopback, RFC 1918 private and link-local IPv4; loopback, unique-local (`fc00::/7`) and link-local (`fe80::/10`)
/// IPv6; an IPv4-mapped IPv6 address is judged as its IPv4 address. Everything else, including addresses that are
/// merely not public ([`https::is_public`]), is not a local network.
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xFE00) == 0xFC00 || (s0 & 0xFFC0) == 0xFE80
        }
    }
}

/// Fetches bytes from an origin (HTTPS in production; an in-memory map in tests).
pub trait Fetch: Send + Sync {
    /// GET `path` (≤ `max` bytes). `allow_private`: the job asks for an origin on non-public addresses (dev worlds
    /// only, [`https::is_public`]); a transport honours it only as far as its host allows ([`PrivateOrigins`]).
    fn get(
        &self,
        origin: &str,
        path: &str,
        max: u64,
        allow_private: bool,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, FetchError>;
}

/// [`Fetch`] over HTTPS ([`https::get`]).
pub struct HttpsFetch {
    cfg: Arc<rustls::ClientConfig>,
    private: PrivateOrigins,
}

impl HttpsFetch {
    /// With the web PKI roots (`None`) or the given PEM trust anchors, and [`PrivateOrigins::Never`] in both cases: a
    /// client never dials into its own machine or network whatever a server announces, until its host sets the dev
    /// flag ([`HttpsFetch::with_private_origins`]). Pinned anchors decide which certificates are trusted, not which
    /// addresses may be dialled (W3secu-2).
    pub fn new(roots_pem: Option<&[u8]>) -> Result<HttpsFetch, FetchError> {
        Ok(HttpsFetch {
            cfg: https::client_config(roots_pem)?,
            private: PrivateOrigins::Never,
        })
    }

    /// Sets the private-origin decision: the host's explicit dev flag, never anything the server sent.
    #[must_use]
    pub fn with_private_origins(mut self, private: PrivateOrigins) -> HttpsFetch {
        self.private = private;
        self
    }

    /// The private-origin decision in force.
    pub fn private_origins(&self) -> PrivateOrigins {
        self.private
    }
}

impl Fetch for HttpsFetch {
    fn get(
        &self,
        origin: &str,
        path: &str,
        max: u64,
        allow_private: bool,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, FetchError> {
        let o = Origin::parse(origin)?;
        let allow_private = allow_private && self.private == PrivateOrigins::DevJobs;
        https::get(&self.cfg, &o, path, max, allow_private, cancel)
    }
}

/// An in-memory origin (tests, and hosts that ship assets with the client): path → bytes.
#[derive(Debug, Default, Clone)]
pub struct MemFetch {
    /// Served objects by request path.
    pub objects: BTreeMap<String, Vec<u8>>,
}

impl MemFetch {
    /// Serve a manifest envelope under its payload digest.
    pub fn add_manifest(&mut self, digest: &[u8; 32], envelope: Vec<u8>) {
        self.objects
            .insert(format!("/v1/manifests/sha256/{}", hex(digest)), envelope);
    }
    /// Serve a blob under its digest.
    pub fn add_blob(&mut self, bytes: Vec<u8>) {
        let d = verify::sha256(&bytes);
        self.objects
            .insert(format!("/v1/blobs/sha256/{}", hex(&d)), bytes);
    }
}

impl Fetch for MemFetch {
    fn get(
        &self,
        _origin: &str,
        path: &str,
        max: u64,
        _allow_private: bool,
        _cancel: &AtomicBool,
    ) -> Result<Vec<u8>, FetchError> {
        let b = self.objects.get(path).ok_or(FetchError::NotFound)?;
        if u64::try_from(b.len()).unwrap_or(u64::MAX) > max {
            return Err(FetchError::TooLarge);
        }
        Ok(b.clone())
    }
}

/// Everything the worker needs.
pub struct AssetConfig {
    /// Keys trusted to sign manifests.
    pub trusted: TrustedKeys,
    /// The transport.
    pub fetch: Box<dyn Fetch>,
    /// The local cache, if any.
    pub cache: Option<AssetCache>,
    /// Caps.
    pub limits: VerifyLimits,
}

/// One resource to fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchJob {
    /// The resource.
    pub resource: ResourceId,
    /// Its manifest digest.
    pub manifest: [u8; 32],
    /// HTTPS origin.
    pub origin: String,
    /// The job asks for an origin on non-public addresses (dev worlds only). Set it with
    /// [`private_origin_allowed`], never from the server's profile alone; [`HttpsFetch`] additionally honours it only
    /// when its host allows ([`PrivateOrigins`]).
    pub allow_private: bool,
}

/// A finished job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Every file verified.
    Ready {
        /// The job.
        job: FetchJob,
        /// The verified manifest.
        manifest: VerifiedManifest,
        /// Verified file bytes by path.
        files: BTreeMap<String, Vec<u8>>,
        /// Bytes downloaded for this job.
        downloaded: u64,
        /// Objects served from the cache.
        cache_hits: u64,
    },
    /// The job failed.
    Failed {
        /// The job.
        job: FetchJob,
        /// Why.
        error: String,
        /// An integrity check failed (signature, digest, size, path): a security-relevant refusal.
        integrity: bool,
    },
}

/// Fetch and verify one resource (synchronously; the worker's body).
pub fn run_job(cfg: &AssetConfig, job: &FetchJob, cancel: &AtomicBool) -> FetchOutcome {
    let fail = |error: String, integrity: bool| FetchOutcome::Failed {
        job: job.clone(),
        error,
        integrity,
    };
    if cfg.trusted.is_empty() {
        return fail("no trusted manifest keys are configured".into(), true);
    }
    let mut downloaded = 0u64;
    let mut cache_hits = 0u64;
    let max_env = u64::try_from(cfg.limits.max_envelope).unwrap_or(u64::MAX);
    let cached = cfg
        .cache
        .as_ref()
        .map_or(Lookup::Miss, |c| c.get(&job.manifest, false, max_env));
    let from_cache = match cached {
        Lookup::Hit(b) => {
            match verify_envelope(&b, &cfg.trusted, &cfg.limits, &job.manifest) {
                Ok(m) => Some(m),
                Err(_) => {
                    // A stored envelope that no longer verifies (key rotation, tampering): refetch.
                    if let Some(c) = &cfg.cache {
                        c.remove(&job.manifest);
                    }
                    None
                }
            }
        }
        Lookup::Miss | Lookup::Corrupt => None,
    };
    let manifest = match from_cache {
        Some(m) => {
            cache_hits = cache_hits.saturating_add(1);
            m
        }
        None => {
            let path = format!("/v1/manifests/sha256/{}", hex(&job.manifest));
            let env = match cfg
                .fetch
                .get(&job.origin, &path, max_env, job.allow_private, cancel)
            {
                Ok(b) => b,
                Err(e) => return fail(format!("manifest: {e}"), false),
            };
            downloaded = downloaded.saturating_add(u64::try_from(env.len()).unwrap_or(u64::MAX));
            let m = match verify_envelope(&env, &cfg.trusted, &cfg.limits, &job.manifest) {
                Ok(m) => m,
                Err(e) => return fail(format!("manifest refused: {e}"), true),
            };
            if let Some(c) = &cfg.cache {
                let _ = c.put(&job.manifest, &env);
            }
            m
        }
    };
    if manifest.resource != job.resource {
        return fail(
            format!(
                "manifest is for resource {}, the server named {}",
                manifest.resource, job.resource
            ),
            true,
        );
    }
    let mut files = BTreeMap::new();
    for f in &manifest.files {
        if cancel.load(Ordering::Relaxed) {
            return fail("cancelled".into(), false);
        }
        let hit = cfg
            .cache
            .as_ref()
            .map_or(Lookup::Miss, |c| c.get(&f.digest, true, f.size));
        let bytes = match hit {
            Lookup::Hit(b) if manifest.check_file(f, &b).is_ok() => {
                cache_hits = cache_hits.saturating_add(1);
                b
            }
            _ => {
                let path = format!("/v1/blobs/sha256/{}", hex(&f.digest));
                let b = match cfg
                    .fetch
                    .get(&job.origin, &path, f.size, job.allow_private, cancel)
                {
                    Ok(b) => b,
                    Err(e) => return fail(format!("{}: {e}", f.path), false),
                };
                downloaded = downloaded.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX));
                if let Err(e) = manifest.check_file(f, &b) {
                    return fail(e.to_string(), true);
                }
                if let Some(c) = &cfg.cache {
                    let _ = c.put(&f.digest, &b);
                }
                b
            }
        };
        files.insert(f.path.clone(), bytes);
    }
    FetchOutcome::Ready {
        job: job.clone(),
        manifest,
        files,
        downloaded,
        cache_hits,
    }
}

/// The download worker.
pub struct AssetPipeline {
    tx: Option<SyncSender<FetchJob>>,
    rx: Receiver<FetchOutcome>,
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl core::fmt::Debug for AssetPipeline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssetPipeline").finish_non_exhaustive()
    }
}

impl AssetPipeline {
    /// Start the worker.
    pub fn spawn(cfg: AssetConfig) -> std::io::Result<AssetPipeline> {
        let (tx, jobs) = sync_channel::<FetchJob>(QUEUE);
        let (done, rx) = sync_channel::<FetchOutcome>(QUEUE);
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let thread = std::thread::Builder::new()
            .name("vn-assets".into())
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    if c2.load(Ordering::Relaxed) {
                        return;
                    }
                    let out = catch_unwind(AssertUnwindSafe(|| run_job(&cfg, &job, &c2)))
                        .unwrap_or_else(|_| FetchOutcome::Failed {
                            job: job.clone(),
                            error: "the asset worker panicked on this job".into(),
                            integrity: false,
                        });
                    if done.send(out).is_err() {
                        return;
                    }
                }
            })?;
        Ok(AssetPipeline {
            tx: Some(tx),
            rx,
            cancel,
            thread: Some(thread),
        })
    }

    /// Queue a job; gives it back when the queue is full.
    pub fn submit(&self, job: FetchJob) -> Result<(), FetchJob> {
        match self.tx.as_ref() {
            Some(tx) => tx.try_send(job).map_err(|e| match e {
                TrySendError::Full(j) | TrySendError::Disconnected(j) => j,
            }),
            None => Err(job),
        }
    }

    /// Finished jobs (at most `max`), never blocking.
    pub fn poll(&self, max: usize) -> Vec<FetchOutcome> {
        let mut out = Vec::new();
        while out.len() < max {
            match self.rx.try_recv() {
                Ok(o) => out.push(o),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        out
    }
}

impl Drop for AssetPipeline {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.tx = None;
        // Unblock a worker stuck on a full result queue.
        while self.rx.try_recv().is_ok() {}
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::verify::{sha256, tests::sign};

    fn job(name: &str, digest: [u8; 32]) -> FetchJob {
        FetchJob {
            resource: ResourceId::new(name).unwrap(),
            manifest: digest,
            origin: "https://assets.test".into(),
            allow_private: false,
        }
    }

    fn mem_origin(seed: [u8; 32], files: &[(&str, &[u8])]) -> (MemFetch, [u8; 32], [u8; 32]) {
        let (env, digest, pk) = sign(seed, "hello", files);
        let mut m = MemFetch::default();
        m.add_manifest(&digest, env);
        for (_, b) in files {
            m.add_blob(b.to_vec());
        }
        (m, digest, pk)
    }

    #[test]
    fn fetches_verifies_and_caches() {
        let files: &[(&str, &[u8])] = &[("main.luau", b"print(1)"), ("ui/a.txt", b"hi")];
        let (mem, digest, pk) = mem_origin([3; 32], files);
        let dir = std::env::temp_dir().join(format!("vn-client-assets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = AssetCache::open(&dir, cache::DEFAULT_MAX_BYTES).unwrap();
        let cfg = AssetConfig {
            trusted: TrustedKeys::from_raw(&[pk]).0,
            fetch: Box::new(mem.clone()),
            cache: Some(cache.clone()),
            limits: VerifyLimits::default(),
        };
        let cancel = AtomicBool::new(false);
        let FetchOutcome::Ready {
            files: got,
            downloaded,
            cache_hits,
            ..
        } = run_job(&cfg, &job("hello", digest), &cancel)
        else {
            panic!("first fetch failed");
        };
        assert_eq!(
            got.get("main.luau").map(Vec::as_slice),
            Some(&b"print(1)"[..])
        );
        assert!(downloaded > 0);
        assert_eq!(cache_hits, 0);
        // Second run: everything from the cache, nothing downloaded (the origin is now empty).
        let cfg2 = AssetConfig {
            fetch: Box::new(MemFetch::default()),
            ..cfg
        };
        let FetchOutcome::Ready {
            downloaded,
            cache_hits,
            ..
        } = run_job(&cfg2, &job("hello", digest), &cancel)
        else {
            panic!("cached fetch failed");
        };
        assert_eq!((downloaded, cache_hits), (0, 3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_swapped_blobs_wrong_resource_and_untrusted_keys() {
        let files: &[(&str, &[u8])] = &[("main.luau", b"print(1)")];
        let (mut mem, digest, pk) = mem_origin([3; 32], files);
        let cancel = AtomicBool::new(false);
        // The origin serves other bytes under the blob's digest.
        let path = format!("/v1/blobs/sha256/{}", hex(&sha256(b"print(1)")));
        mem.objects.insert(path, b"print(2)".to_vec());
        let cfg = AssetConfig {
            trusted: TrustedKeys::from_raw(&[pk]).0,
            fetch: Box::new(mem.clone()),
            cache: None,
            limits: VerifyLimits::default(),
        };
        assert!(matches!(
            run_job(&cfg, &job("hello", digest), &cancel),
            FetchOutcome::Failed {
                integrity: true,
                ..
            }
        ));
        // A valid manifest for another resource.
        let (mem, digest, pk) = mem_origin([3; 32], files);
        let cfg = AssetConfig {
            trusted: TrustedKeys::from_raw(&[pk]).0,
            fetch: Box::new(mem.clone()),
            cache: None,
            limits: VerifyLimits::default(),
        };
        assert!(matches!(
            run_job(&cfg, &job("other", digest), &cancel),
            FetchOutcome::Failed {
                integrity: true,
                ..
            }
        ));
        // No trusted key matches.
        let cfg = AssetConfig {
            trusted: TrustedKeys::from_raw(&[[9; 32]]).0,
            ..cfg
        };
        assert!(matches!(
            run_job(&cfg, &job("hello", digest), &cancel),
            FetchOutcome::Failed {
                integrity: true,
                ..
            }
        ));
    }

    #[test]
    fn pipeline_runs_jobs_off_thread() {
        let (mem, digest, pk) = mem_origin([4; 32], &[("main.luau", b"x")]);
        let p = AssetPipeline::spawn(AssetConfig {
            trusted: TrustedKeys::from_raw(&[pk]).0,
            fetch: Box::new(mem),
            cache: None,
            limits: VerifyLimits::default(),
        })
        .unwrap();
        p.submit(job("hello", digest)).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let out = loop {
            let o = p.poll(8);
            if !o.is_empty() || std::time::Instant::now() > deadline {
                break o;
            }
            std::thread::yield_now();
        };
        assert!(
            matches!(out.as_slice(), [FetchOutcome::Ready { .. }]),
            "{out:?}"
        );
    }

    #[test]
    fn private_origin_rule_never_takes_the_servers_word_alone() {
        let public: IpAddr = "1.1.1.1".parse().unwrap();
        let lan: IpAddr = "192.168.1.10".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let v6_public: IpAddr = "2606:4700::1111".parse().unwrap();
        // W3secu-2: Welcome{dev} from a public game server, no host flag: refused.
        assert!(!private_origin_allowed(true, false, Some(public)));
        assert!(!private_origin_allowed(true, false, Some(v6_public)));
        assert!(!private_origin_allowed(true, false, None));
        // The game server itself is on loopback or the LAN: the world already runs there.
        assert!(private_origin_allowed(true, false, Some(loopback)));
        assert!(private_origin_allowed(true, false, Some(lan)));
        // The host's explicit dev flag.
        assert!(private_origin_allowed(true, true, Some(public)));
        // Production worlds never, whatever the host or server address.
        for (host_dev, server) in [(false, Some(loopback)), (true, Some(lan)), (true, None)] {
            assert!(!private_origin_allowed(false, host_dev, server));
        }
        // Not public, but not the player's network either: a public IPv4 seen through a dual-stack socket or a
        // NAT64 prefix, shared (CGNAT) and documentation space. Refused without the host's flag.
        for s in [
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "100.64.0.1",
            "198.51.100.7",
            "2001:db8::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!private_origin_allowed(true, false, Some(ip)), "{s}");
        }
        // Local forms, also when IPv4-mapped.
        for s in [
            "::ffff:192.168.1.10",
            "::ffff:127.0.0.1",
            "::1",
            "fd00::5",
            "fe80::1",
            "169.254.3.4",
            "10.0.0.2",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(private_origin_allowed(true, false, Some(ip)), "{s}");
        }
    }

    /// W3secu-2 regression: a server announcing `dev` (the job asks for a private origin) and naming an origin on
    /// the player's own machine. A client with the web PKI roots refuses before opening any connection. Before the fix
    /// `HttpsFetch` dialled whatever the job allowed, so the listener saw a TCP connection.
    #[test]
    fn a_dev_claim_never_makes_a_web_pki_client_dial_a_private_origin() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let fetch = HttpsFetch::new(None).unwrap();
        assert_eq!(fetch.private_origins(), PrivateOrigins::Never);
        let cancel = AtomicBool::new(false);
        let r = fetch.get(&origin, "/v1/manifests/sha256/00", 1024, true, &cancel);
        assert!(
            matches!(&r, Err(FetchError::Origin(m)) if m.contains("non-public")),
            "{r:?}"
        );
        // Through the pipeline as the script host submits it: refused, and not an integrity failure.
        let (_, digest, pk) = mem_origin([3; 32], &[("main.luau", b"print(1)")]);
        let cfg = AssetConfig {
            trusted: TrustedKeys::from_raw(&[pk]).0,
            fetch: Box::new(HttpsFetch::new(None).unwrap()),
            cache: None,
            limits: VerifyLimits::default(),
        };
        let out = run_job(
            &cfg,
            &FetchJob {
                origin: origin.clone(),
                allow_private: true,
                ..job("hello", digest)
            },
            &cancel,
        );
        assert!(
            matches!(&out, FetchOutcome::Failed { error, integrity: false, .. } if error.contains("non-public")),
            "{out:?}"
        );
        // Nothing ever connected: a completed connect would be waiting in the backlog.
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("the client connected to the private origin: {other:?}"),
        }
    }

    /// W3secu-2 regression (wave 5): pinned trust anchors alone never let a dev job dial a private origin; only the
    /// host's explicit dev flag ([`PrivateOrigins::DevJobs`]) does, and then only for jobs that ask. Before the fix
    /// `HttpsFetch::new(Some(roots))` inferred `DevJobs`, so a host that pinned its roots dialled whatever origin a
    /// server claiming `dev` named.
    #[cfg(feature = "dev-server")]
    #[test]
    fn pinned_roots_alone_never_dial_a_private_origin_only_the_host_flag_does() {
        let double = crate::devassets::AssetsDouble::spawn().unwrap();
        let cancel = AtomicBool::new(false);
        let path = "/v1/blobs/sha256/00";
        // Pinned anchors, no host flag: a dev job is refused before connecting.
        let pinned = HttpsFetch::new(Some(&double.ca_pem())).unwrap();
        assert_eq!(pinned.private_origins(), PrivateOrigins::Never);
        let r = pinned.get(&double.origin(), path, 1 << 20, true, &cancel);
        assert!(
            matches!(&r, Err(FetchError::Origin(m)) if m.contains("non-public")),
            "{r:?}"
        );
        assert_eq!(double.connections(), 0, "nothing dialled the origin");
        // The host's dev flag: a dev job reaches the loopback double (its 404 is an answer).
        let dev = HttpsFetch::new(Some(&double.ca_pem()))
            .unwrap()
            .with_private_origins(PrivateOrigins::DevJobs);
        assert_eq!(
            dev.get(&double.origin(), path, 1 << 20, true, &cancel),
            Err(FetchError::NotFound)
        );
        let (reached, dialled) = (double.requests(), double.connections());
        assert!(reached >= 1 && dialled >= 1);
        // A production job under the host flag: refused before connecting.
        assert!(matches!(
            dev.get(&double.origin(), path, 1 << 20, false, &cancel),
            Err(FetchError::Origin(_))
        ));
        assert_eq!(
            (double.requests(), double.connections()),
            (reached, dialled)
        );
    }
}
