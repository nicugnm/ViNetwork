// SPDX-License-Identifier: MIT OR Apache-2.0
//! TLS for `front` (contracts §5.7 T11; ADR-0002 §D2.6): rustls with the ring provider, the workspace's safe
//! default versions (TLS 1.3; rustls is built without TLS 1.2), no client authentication, ALPN `http/1.1` only (so a
//! ClientHello offering only `acme-tls/1` is refused: no TLS-ALPN-01 on serving paths). The certificate comes from
//! ACME DNS-01 or operator PKI (`front` holds only the certificate and key; never the DNS API credential) and is
//! replaceable at runtime.

use std::sync::{Arc, PoisonError, RwLock};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Most certificates in a chain `[INVENTED]`.
pub const MAX_CHAIN: usize = 8;
/// Largest PEM input accepted (chain or key) `[INVENTED]`.
pub const MAX_PEM_BYTES: usize = 256 * 1024;

/// A certificate or TLS configuration problem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// The PEM input is empty, too large, unreadable or holds too many certificates.
    #[error("invalid PEM: {0}")]
    Pem(&'static str),
    /// rustls refused the key, the chain or the configuration (e.g. key and leaf do not match).
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
}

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
    ) -> Result<CertifiedKey, TlsError> {
        if chain.is_empty() || chain.len() > MAX_CHAIN {
            return Err(TlsError::Pem("certificate chain length"));
        }
        Ok(CertifiedKey::from_der(
            chain,
            key,
            &rustls::crypto::ring::default_provider(),
        )?)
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

/// Loads a certified key from PEM: `chain_pem` holds the leaf first, then intermediates; `key_pem` holds one
/// PKCS#8, PKCS#1 or SEC1 private key. The key must match the leaf.
pub fn load_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey, TlsError> {
    if chain_pem.len() > MAX_PEM_BYTES || key_pem.len() > MAX_PEM_BYTES {
        return Err(TlsError::Pem("too large"));
    }
    let mut chain = Vec::new();
    for c in CertificateDer::pem_slice_iter(chain_pem) {
        let c = c.map_err(|_| TlsError::Pem("certificate"))?;
        if chain.len() >= MAX_CHAIN {
            return Err(TlsError::Pem("certificate chain length"));
        }
        chain.push(c);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| TlsError::Pem("private key"))?;
    CertResolver::certified_key(chain, key)
}

/// The rustls server configuration for `front`.
pub fn server_config(resolver: Arc<CertResolver>) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No session tickets or resumption state worth keeping: every request is a fresh, short exchange.
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> (String, String) {
        let c = rcgen::generate_simple_self_signed(vec!["front.test".to_owned()]).unwrap();
        (c.cert.pem(), c.signing_key.serialize_pem())
    }

    #[test]
    fn pem_loading_checks_inputs() {
        let (cert, key) = self_signed();
        assert!(load_pem(cert.as_bytes(), key.as_bytes()).is_ok());
        assert!(matches!(
            load_pem(b"", key.as_bytes()),
            Err(TlsError::Pem("certificate chain length"))
        ));
        assert!(matches!(
            load_pem(cert.as_bytes(), b"not a key"),
            Err(TlsError::Pem("private key"))
        ));
        let (_, other_key) = self_signed();
        assert!(
            matches!(
                load_pem(cert.as_bytes(), other_key.as_bytes()),
                Err(TlsError::Rustls(_))
            ),
            "key must match the leaf"
        );
        let many = cert.repeat(MAX_CHAIN + 1);
        assert!(matches!(
            load_pem(many.as_bytes(), key.as_bytes()),
            Err(TlsError::Pem("certificate chain length"))
        ));
        let huge = vec![b'A'; MAX_PEM_BYTES + 1];
        assert!(matches!(
            load_pem(&huge, key.as_bytes()),
            Err(TlsError::Pem("too large"))
        ));
    }

    #[test]
    fn config_offers_only_http1_alpn() {
        let (cert, key) = self_signed();
        let r = Arc::new(CertResolver::new(
            load_pem(cert.as_bytes(), key.as_bytes()).unwrap(),
        ));
        let cfg = server_config(r).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
