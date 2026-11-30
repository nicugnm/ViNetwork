// SPDX-License-Identifier: MIT OR Apache-2.0
//! TLS for `front` (contracts §5.7 T11; ADR-0002 §D2.6): rustls with the ring provider, the workspace's safe
//! default versions (TLS 1.3; rustls is built without TLS 1.2), no client authentication, ALPN `http/1.1` only (so a
//! ClientHello offering only `acme-tls/1` is refused: no TLS-ALPN-01 on serving paths). The certificate comes from
//! ACME DNS-01 or operator PKI (`front` holds only the certificate and key; never the DNS API credential) and is
//! replaceable at runtime.

use std::sync::{Arc, PoisonError, RwLock};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// The certificate `front` presents; replaceable (renewals).
#[derive(Debug)]
pub struct CertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl CertResolver {
    /// A resolver presenting `key`.
    pub fn new(key: CertifiedKey) -> Self {
        Self {
            current: RwLock::new(Arc::new(key)),
        }
    }

    /// Builds a certified key from a DER chain (leaf first) and its private key, checking that they match.
    pub fn certified_key(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<CertifiedKey, rustls::Error> {
        CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
    }

    /// Replaces the certificate; new handshakes use it.
    pub fn set(&self, key: CertifiedKey) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(key);
        tracing::info!("front HTTPS certificate replaced");
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

/// The rustls server configuration for `front`.
pub fn server_config(
    resolver: Arc<CertResolver>,
) -> Result<Arc<rustls::ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
