// SPDX-License-Identifier: MIT OR Apache-2.0
//! Live `vn:kv/kv` (P9) and `vn:http/http` (P7) script host bindings for `sim` and `services` executors.
//!
//! Bridges the IDL-generated async [`vn_api::kv::kv::Host`] and [`vn_api::http::http::Host`] traits directly onto
//! the live persistent [`vn_kv::KvService`] (redb `kv.redb`, keyed-BLAKE3 envelopes, P3 CallId dedupe, CAS,
//! quotas, rate limits) and the live SSRF-safe [`crate::egress_child::EgressRuntime`] (`vn-egress`).

use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use vn_bus::msg::CallId;
use vn_egress::{EgressError, HttpRequest};
use vn_kv::{
    IfVersion, KvError as StoreKvErr, KvPrincipal, KvService, KvWrite, Outcome, WriteRequest,
};
use vn_runtime_core::host::CallerContext;
use vn_runtime_core::vn_api;
use vn_runtime_core::vn_api::http::http as vhttp;
use vn_runtime_core::vn_api::kv::kv as vkv;
use vn_runtime_core::vn_api::support::HostFuture;
use vn_types::{FenceEpoch, FencedLease, LeaseKey, ResourceId, UnixMillis};

use crate::egress_child::EgressRuntime;

fn ready<T: Send + 'static>(v: T) -> HostFuture<T> {
    Box::pin(async move { v })
}

fn call_id_from_idem(ctx: &CallerContext, idem: Option<&str>) -> CallId {
    let now_ms = UnixMillis::now().get();
    let mut h = Sha256::new();
    h.update(b"vn-kv-callid/1\0");
    h.update(ctx.resource().as_str().as_bytes());
    h.update(b"\0");
    if let Some(k) = idem {
        h.update(b"idem:");
        h.update(k.as_bytes());
    } else {
        h.update(b"call:");
        h.update(ctx.call_id().as_u128().to_le_bytes());
        let nonce: u64 = rand::random();
        h.update(nonce.to_le_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    let mut tail = [0u8; 10];
    if let Some(slice) = digest.get(..10) {
        tail.copy_from_slice(slice);
    }
    CallId::from_parts(now_ms, tail)
}

fn convert_fence(ctx: &CallerContext, l: &vn_api::types::core::Lease) -> Option<FencedLease> {
    let key = LeaseKey::new(&l.key).ok()?;
    Some(FencedLease {
        resource: ctx.resource().clone(),
        key,
        epoch: FenceEpoch::new(l.epoch.0),
    })
}

fn target_namespace(ctx: &CallerContext, of: Option<&str>) -> Result<ResourceId, vkv::KvError> {
    match of {
        Some(raw) => ResourceId::new(raw).map_err(|_| vkv::KvError::NotPermitted),
        None => Ok(ctx.resource().clone()),
    }
}

fn map_kv_err(e: StoreKvErr) -> vkv::KvError {
    match e {
        StoreKvErr::CasMismatch { current } => {
            vkv::KvError::Conflict(vkv::KvVersion(current.unwrap_or(0)))
        }
        StoreKvErr::StaleLease { .. } => vkv::KvError::StaleLease,
        StoreKvErr::QuotaExceeded(_) | StoreKvErr::StoreFull => vkv::KvError::Quota,
        StoreKvErr::RateLimited { .. } => vkv::KvError::RateLimited,
        StoreKvErr::KvDisabled => vkv::KvError::Disabled,
        StoreKvErr::Denied => vkv::KvError::NotPermitted,
        StoreKvErr::Invalid(msg) if msg.contains("large") || msg.contains("length") => {
            vkv::KvError::TooLarge
        }
        _ => vkv::KvError::Other,
    }
}

/// Live `vn:kv/kv` host backed by persistent [`KvService`].
#[derive(Debug)]
pub struct LiveKvHost {
    kv: Arc<KvService>,
    rt: Option<tokio::runtime::Handle>,
}

impl LiveKvHost {
    /// Creates a new host bound to `kv` and the current tokio runtime handle.
    pub fn new(kv: Arc<KvService>) -> Self {
        Self {
            kv,
            rt: tokio::runtime::Handle::try_current().ok(),
        }
    }
}

impl vkv::Host<CallerContext> for LiveKvHost {
    fn get(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::ReadOpts>,
    ) -> HostFuture<Result<Option<vkv::Entry>, vkv::KvError>> {
        let Some(rt) = self.rt.clone() else {
            return ready(Err(vkv::KvError::Other));
        };
        let ns = match target_namespace(ctx, opts.as_ref().and_then(|o| o.of.as_deref())) {
            Ok(n) => n,
            Err(e) => return ready(Err(e)),
        };
        let principal = KvPrincipal::new(ctx.resource().clone());
        let kv = self.kv.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = kv
                .get(&principal, &ns, key.as_bytes())
                .await
                .map(|opt| {
                    opt.map(|e| vkv::Entry {
                        value: e.value,
                        version: vkv::KvVersion(e.version),
                    })
                })
                .map_err(map_kv_err);
            let _ = tx.send(res);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(vkv::KvError::Other)) })
    }

    fn set(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        value: Vec<u8>,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<vkv::KvVersion, vkv::KvError>> {
        let Some(rt) = self.rt.clone() else {
            return ready(Err(vkv::KvError::Other));
        };
        let o = opts.unwrap_or_default();
        let ns = match target_namespace(ctx, o.of.as_deref()) {
            Ok(n) => n,
            Err(e) => return ready(Err(e)),
        };
        let if_version = o.if_version.map(|v| {
            if v.0 == 0 {
                IfVersion::Absent
            } else {
                IfVersion::Is(v.0)
            }
        });
        let fence = match o.fence.as_ref() {
            Some(l) => match convert_fence(ctx, l) {
                Some(f) => Some(f),
                None => return ready(Err(vkv::KvError::StaleLease)),
            },
            None => None,
        };
        let req = WriteRequest {
            namespace: ns,
            write: KvWrite::Set {
                key: key.into_bytes(),
                value,
            },
            if_version,
            fence,
            call_id: call_id_from_idem(ctx, o.idem.as_ref().map(|i| i.0.as_str())),
        };
        let principal = KvPrincipal::new(ctx.resource().clone());
        let kv = self.kv.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = kv
                .write(&principal, req)
                .await
                .map(|out| match out {
                    Outcome::Set { version } => vkv::KvVersion(version),
                    Outcome::Deleted { .. } => vkv::KvVersion(0),
                })
                .map_err(map_kv_err);
            let _ = tx.send(res);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(vkv::KvError::Other)) })
    }

    fn delete(
        &self,
        ctx: &CallerContext,
        key: vkv::KvKey,
        opts: Option<vkv::WriteOpts>,
    ) -> HostFuture<Result<bool, vkv::KvError>> {
        let Some(rt) = self.rt.clone() else {
            return ready(Err(vkv::KvError::Other));
        };
        let o = opts.unwrap_or_default();
        let ns = match target_namespace(ctx, o.of.as_deref()) {
            Ok(n) => n,
            Err(e) => return ready(Err(e)),
        };
        let fence = match o.fence.as_ref() {
            Some(l) => match convert_fence(ctx, l) {
                Some(f) => Some(f),
                None => return ready(Err(vkv::KvError::StaleLease)),
            },
            None => None,
        };
        let req = WriteRequest {
            namespace: ns,
            write: KvWrite::Delete {
                key: key.into_bytes(),
            },
            if_version: None,
            fence,
            call_id: call_id_from_idem(ctx, o.idem.as_ref().map(|i| i.0.as_str())),
        };
        let principal = KvPrincipal::new(ctx.resource().clone());
        let kv = self.kv.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = kv
                .write(&principal, req)
                .await
                .map(|out| matches!(out, Outcome::Deleted { existed: true }))
                .map_err(map_kv_err);
            let _ = tx.send(res);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(vkv::KvError::Other)) })
    }

    fn list(
        &self,
        ctx: &CallerContext,
        prefix: vkv::KvKey,
        opts: Option<vkv::ListOpts>,
    ) -> HostFuture<Result<vkv::Page, vkv::KvError>> {
        let Some(rt) = self.rt.clone() else {
            return ready(Err(vkv::KvError::Other));
        };
        let o = opts.unwrap_or_default();
        let ns = match target_namespace(ctx, o.of.as_deref()) {
            Ok(n) => n,
            Err(e) => return ready(Err(e)),
        };
        let limit = usize::try_from(o.limit.unwrap_or(100)).unwrap_or(100);
        let cursor = o.cursor.map(String::into_bytes);
        let principal = KvPrincipal::new(ctx.resource().clone());
        let kv = self.kv.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = kv
                .list(&principal, &ns, prefix.as_bytes(), cursor.as_deref(), limit)
                .await
                .map(|p| vkv::Page {
                    keys: p
                        .entries
                        .into_iter()
                        .map(|(k, _)| String::from_utf8_lossy(&k).into_owned())
                        .collect(),
                    cursor: p
                        .next_cursor
                        .map(|c| String::from_utf8_lossy(&c).into_owned()),
                })
                .map_err(map_kv_err);
            let _ = tx.send(res);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(vkv::KvError::Other)) })
    }
}

fn map_http_err(e: EgressError) -> vhttp::HttpError {
    match e {
        EgressError::NoCapability
        | EgressError::NotAllowed { .. }
        | EgressError::PlainHttp
        | EgressError::DeniedAddress { .. } => vhttp::HttpError::DestinationDenied,
        EgressError::Timeout => vhttp::HttpError::Timeout,
        EgressError::RequestTooLarge | EgressError::ResponseTooLarge => vhttp::HttpError::TooLarge,
        EgressError::Tls(_) => vhttp::HttpError::Tls,
        EgressError::Dns(_) | EgressError::Connect(_) => vhttp::HttpError::Connect,
        EgressError::RateLimited { .. } | EgressError::Busy => vhttp::HttpError::RateLimited,
        EgressError::StaleLease => vhttp::HttpError::StaleLease,
        _ => vhttp::HttpError::Other,
    }
}

/// Live `vn:http/http` host backed by SSRF-safe [`EgressRuntime`] (`vn-egress`).
pub struct LiveHttpHost {
    egress: Arc<EgressRuntime>,
    rt: Option<tokio::runtime::Handle>,
}

impl core::fmt::Debug for LiveHttpHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LiveHttpHost").finish_non_exhaustive()
    }
}

impl LiveHttpHost {
    /// Creates a new host bound to `egress` and the current tokio runtime handle.
    pub fn new(egress: Arc<EgressRuntime>) -> Self {
        Self {
            egress,
            rt: tokio::runtime::Handle::try_current().ok(),
        }
    }
}

impl vhttp::Host<CallerContext> for LiveHttpHost {
    fn fetch(
        &self,
        ctx: &CallerContext,
        url: String,
        opts: Option<vhttp::FetchOpts>,
    ) -> HostFuture<Result<vhttp::Response, vhttp::HttpError>> {
        let Some(rt) = self.rt.clone() else {
            return ready(Err(vhttp::HttpError::Other));
        };
        let o = opts.unwrap_or_default();
        let method = match o.method.unwrap_or(vhttp::Method::Get) {
            vhttp::Method::Get => "GET",
            vhttp::Method::Head => "HEAD",
            vhttp::Method::Post => "POST",
            vhttp::Method::Put => "PUT",
            vhttp::Method::Patch => "PATCH",
            vhttp::Method::Delete => "DELETE",
        };
        let headers: Vec<(String, Vec<u8>)> = o
            .headers
            .unwrap_or_default()
            .into_iter()
            .map(|h| (h.name, h.value.into_bytes()))
            .collect();
        let mut req =
            match HttpRequest::from_parts(method, url, headers, o.body.unwrap_or_default()) {
                Ok(r) => r,
                Err(e) => return ready(Err(map_http_err(e))),
            };
        req.timeout = o.timeout_ms.map(|ms| Duration::from_millis(u64::from(ms)));
        req.idempotent = o.idempotent.unwrap_or(false);
        req.idempotency_key = o.idem.map(|i| i.0);
        req.fence = match o.fence.as_ref() {
            Some(l) => match convert_fence(ctx, l) {
                Some(f) => Some(f),
                None => return ready(Err(vhttp::HttpError::StaleLease)),
            },
            None => None,
        };
        req.set_receipt(o.receipt.map(|r| r.0));
        let resource = ctx.resource().clone();
        let egress = self.egress.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = egress
                .resource_http(&resource, req)
                .await
                .map(|r| vhttp::Response {
                    status: r.status,
                    headers: r
                        .headers
                        .into_iter()
                        .map(|(name, v)| vhttp::Header {
                            name,
                            value: String::from_utf8_lossy(&v).into_owned(),
                        })
                        .collect(),
                    body: r.body.to_vec(),
                })
                .map_err(map_http_err);
            let _ = tx.send(res);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(vhttp::HttpError::Other)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vn_egress::{BrokerConfig, CredentialStore, EgressPolicy};
    use vn_kv::KvLimits;
    use vn_runtime_core::vn_api::http::http::Host as _;
    use vn_runtime_core::vn_api::kv::kv::Host as _;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_kv_and_http_hosts_round_trip_and_block_ssrf() {
        let dir = tempfile::tempdir().unwrap();
        let tag = [0x33u8; 32];
        let kv = crate::roles::kv::open(dir.path(), tag, KvLimits::default()).unwrap();
        let kv_host = LiveKvHost::new(kv.clone());
        let res = ResourceId::new("alpha").unwrap();
        let mut id_gen = vn_runtime_core::idem::CallIdGen::new(1);
        let ctx = CallerContext::new(
            res.clone(),
            vn_runtime_core::Side::Sim,
            vn_types::NodeId::new(1),
            id_gen.next(UnixMillis::now().get()),
            vn_runtime_core::host::TraceId(1),
        );

        let v1 = kv_host
            .set(&ctx, "k1".into(), b"hello".to_vec(), None)
            .await
            .expect("kv.set");
        assert_eq!(v1.0, 1);

        let entry = kv_host
            .get(&ctx, "k1".into(), None)
            .await
            .expect("kv.get")
            .expect("present");
        assert_eq!(entry.value, b"hello");
        assert_eq!(entry.version.0, 1);

        // CAS conflict when expected version != 1.
        let cas_err = kv_host
            .set(
                &ctx,
                "k1".into(),
                b"nope".to_vec(),
                Some(vkv::WriteOpts {
                    if_version: Some(vkv::KvVersion(99)),
                    ..Default::default()
                }),
            )
            .await;
        assert!(matches!(
            cas_err,
            Err(vkv::KvError::Conflict(vkv::KvVersion(1)))
        ));

        let page = kv_host.list(&ctx, "k".into(), None).await.expect("kv.list");
        assert_eq!(page.keys, vec!["k1".to_owned()]);

        assert!(
            kv_host
                .delete(&ctx, "k1".into(), None)
                .await
                .expect("kv.delete")
        );
        assert!(
            kv_host
                .get(&ctx, "k1".into(), None)
                .await
                .expect("kv.get")
                .is_none()
        );
        kv.shutdown();

        // Live SSRF refusal via vn-egress.
        let egress = Arc::new(
            EgressRuntime::new(
                BrokerConfig::default(),
                EgressPolicy::default(),
                CredentialStore::default(),
            )
            .unwrap(),
        );
        let http_host = LiveHttpHost::new(egress);
        let err = http_host
            .fetch(
                &ctx,
                "http://169.254.169.254/latest/meta-data/".into(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err, vhttp::HttpError::DestinationDenied);
    }
}
