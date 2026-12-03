// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn:services/services#call` for sim executors: a resource service call over the bus (contracts §5.2: at least
//! once under one CallId, 20 s deadline; P3, P4, P6).
//!
//! The call goes to the services node (the bus peer with role `services`; a cluster of one has one) as a
//! `ServiceCall` carrying the caller context the bus binds to this node (TD5), the receipt envelope's receipt and
//! attested record (P6: `opts.receipt`, else the entry's receipt, so a handler of an `@vn attest` event forwards its
//! receipt by default), and the fence (`opts.fence`, P4) with the acting entity and its Space. Retryable answers
//! (`NotHolder`, `StaleLease`, `Overloaded`, `Faulted`) and transport failures are retried with the same CallId
//! until the deadline; the services node dedupes (P3).
//!
//! The call runs as a task on the process's tokio runtime; the executor polls a oneshot for its result at its next
//! pump (≤ one tick later).
//!
//! **Keys and attempts:** `ServiceCall` v2 carries `target.key` and the attempt number: an unknown outcome (no answer
//! in time) counts as an attempt, an explicit "not run" answer does not (P3).
//!
//! **Plugins** (`vn:services/plugins#call`): the same `ServiceCall` to the plugin-host role (`crate::plugins`), with
//! `target` = the plugin id and `service` = the interface name, no activation key.

use std::time::{Duration, Instant};

use vn_bus::msg::{Actor, CallerContext as BusCaller, ScriptSide, ServiceCall, ServiceResult};
use vn_bus::{Bus, SendMeta};
use vn_runtime_core::host::CallerContext;
use vn_runtime_core::vn_api;
use vn_runtime_core::vn_api::support::HostFuture;
use vn_types::{BoundedBytes, BoundedString, FenceEpoch, FencedLease, LeaseKey, Role};

use vn_api::services::call::{CallError, CallOpts};
use vn_api::services::services::ServiceTarget;

use crate::roles::services::code;

/// The overall deadline of one call (contracts §5.2).
pub const CALL_DEADLINE: Duration = Duration::from_secs(20);
/// One attempt's timeout (then the same CallId is sent again) `[INVENTED]`.
pub const ATTEMPT: Duration = Duration::from_secs(2);
/// Pause before retrying a retryable answer `[INVENTED]`.
const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// The `vn:services` host of one executor.
pub struct ServiceCalls {
    bus: Bus,
    rt: Option<tokio::runtime::Handle>,
    side: ScriptSide,
}

impl core::fmt::Debug for ServiceCalls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceCalls").finish_non_exhaustive()
    }
}

impl ServiceCalls {
    /// A host sending from `bus` (call from a thread that entered the tokio runtime).
    pub fn new(bus: Bus, side: ScriptSide) -> Self {
        Self {
            bus,
            rt: tokio::runtime::Handle::try_current().ok(),
            side,
        }
    }
}

fn node_with(bus: &Bus, role: Role) -> Option<vn_types::NodeId> {
    bus.links()
        .iter()
        .filter(|l| l.peer().has_role(role))
        .map(|l| l.peer().node())
        .max_by_key(|n| n.get())
}

fn map_code(c: u16, message: &str) -> CallError {
    match c {
        code::NOT_PERMITTED | code::UNKNOWN_SERVICE | code::UNKNOWN_METHOD => {
            CallError::NotPermitted
        }
        code::DEADLINE => CallError::Timeout,
        code::INVALID_ARGUMENTS => CallError::InvalidArguments,
        // P3 revision 4.4: the owner key was used before (final), or the calling resource is over its claim rate.
        code::DUPLICATE => CallError::Duplicate,
        code::IDEM_UNAVAILABLE => CallError::Unavailable,
        code::RECEIPT_REJECTED => CallError::ReceiptRejected,
        code::FENCE_REFUSED => CallError::StaleLease,
        code::NOT_HOLDER | code::STALE_LEASE | code::OVERLOADED | code::FAULTED => {
            CallError::Unavailable
        }
        // The handler's own error: its case name, when it is one of the framework's.
        code::APP => match message {
            "timeout" => CallError::Timeout,
            "not-permitted" => CallError::NotPermitted,
            "unavailable" => CallError::Unavailable,
            "invalid-arguments" => CallError::InvalidArguments,
            "invalid-result" => CallError::InvalidResult,
            "stale-lease" => CallError::StaleLease,
            "receipt-rejected" => CallError::ReceiptRejected,
            "duplicate" => CallError::Duplicate,
            _ => CallError::Other,
        },
        _ => CallError::Other,
    }
}

fn now_ms() -> u64 {
    vn_types::UnixMillis::now().get()
}

impl vn_api::services::services::Host<CallerContext> for ServiceCalls {
    fn call(
        &self,
        ctx: &CallerContext,
        target: ServiceTarget,
        method: String,
        args: Vec<u8>,
        opts: Option<CallOpts>,
    ) -> HostFuture<Result<Vec<u8>, CallError>> {
        let ready = vn_runtime_core::calls::ready;
        let key = match target.key.filter(|k| !k.is_empty()).map(BoundedBytes::new) {
            None => None,
            Some(Ok(k)) => Some(k),
            Some(Err(_)) => return ready(Err(CallError::InvalidArguments)),
        };
        self.send(
            Role::Services,
            ctx,
            &target.resource,
            &target.service,
            method,
            args,
            opts,
            key,
        )
    }
}

impl vn_api::services::plugins::Host<CallerContext> for ServiceCalls {
    fn call(
        &self,
        ctx: &CallerContext,
        target: vn_api::services::plugins::PluginTarget,
        method: String,
        args: Vec<u8>,
        opts: Option<CallOpts>,
    ) -> HostFuture<Result<Vec<u8>, CallError>> {
        // The plugin id travels as the call's target (a valid id is a valid resource name); the grant was checked by
        // the runtime's plugin guard and is checked again by the plugin host.
        self.send(
            Role::PluginHost,
            ctx,
            &target.plugin,
            &target.service,
            method,
            args,
            opts,
            None,
        )
    }
}

impl ServiceCalls {
    /// One call to the node holding `role`, at least once under one CallId until the deadline.
    #[allow(clippy::too_many_arguments)]
    fn send(
        &self,
        role: Role,
        ctx: &CallerContext,
        target: &str,
        service: &str,
        method: String,
        args: Vec<u8>,
        opts: Option<CallOpts>,
        key: Option<BoundedBytes<{ vn_bus::msg::SERVICE_KEY_MAX }>>,
    ) -> HostFuture<Result<Vec<u8>, CallError>> {
        let ready = vn_runtime_core::calls::ready;
        let (Ok(resource), Ok(service), Ok(method), Ok(args)) = (
            vn_types::ResourceId::new(target),
            BoundedString::from_str_bounded(service),
            BoundedString::from_str_bounded(&method),
            BoundedBytes::new(args),
        ) else {
            return ready(Err(CallError::InvalidArguments));
        };
        let opts = opts.unwrap_or(CallOpts {
            idem: None,
            fence: None,
            receipt: None,
        });
        // P6: an explicit receipt, else the entry's (a handler of an attested event forwards it by default).
        let envelope = opts
            .receipt
            .map(|r| r.0)
            .or_else(|| ctx.receipt().map(|r| r.as_bytes().to_vec()));
        let (receipt, attested_record) = match envelope {
            Some(bytes) => match vn_receipt::ReceiptEnvelope::decode(&bytes) {
                Ok(env) => match BoundedBytes::new(env.record) {
                    Ok(rec) => (Some(env.receipt), Some(rec)),
                    Err(_) => return ready(Err(CallError::ReceiptRejected)),
                },
                Err(_) => return ready(Err(CallError::ReceiptRejected)),
            },
            None => (None, None),
        };
        // P4: the fence names this resource's lease; the acting entity and its Space are the TD5-bound actor.
        let fence = match opts.fence {
            Some(l) => match LeaseKey::new(&l.key) {
                Ok(key) => Some(FencedLease {
                    resource: ctx.resource().clone(),
                    key,
                    epoch: FenceEpoch::new(l.epoch.0),
                }),
                Err(_) => return ready(Err(CallError::InvalidArguments)),
            },
            None => None,
        };
        // The asserted actor is a claim the receiver verifies (contracts P6 revision 4.4 "Evidence"): the service runtime
        // and the plugin host set `ctx.player` only from a receipt that passes their spend or evidence check and names
        // this player; a hand-built envelope here gains nothing.
        let actor = if fence.is_some() {
            ctx.entity().map(Actor::Entity)
        } else {
            receipt.as_ref().map(|r| Actor::Player(r.player))
        };
        let tail: [u8; 10] = rand::random();
        let call_id = vn_bus::msg::CallId::from_parts(now_ms(), tail);
        // P3 (revision 4.4): an owner key (`opts.idem` other than this call's CallId) travels in the call; the
        // receiving host claims it durably as the last check before the effect. The CallId itself is never sent as
        // `idem` (`spec/net.md` N-A1: one spelling per key).
        let idem = match opts.idem.map(|k| k.0) {
            None => None,
            Some(k) if k.is_empty() || k == vn_bus::msg::call_id_text(&call_id) => None,
            Some(k) => match BoundedString::from_str_bounded(&k) {
                Ok(b) => Some(b),
                Err(_) => return ready(Err(CallError::InvalidArguments)),
            },
        };
        let msg = ServiceCall {
            call_id,
            target: resource,
            service,
            method,
            ctx: BusCaller {
                resource: Some(ctx.resource().clone()),
                side: self.side,
                actor,
                // Every M2 entity is in the base Space (no Space moves before the M4 placer).
                space: ctx.space().or(Some(vn_types::SpaceRef::BASE)),
            },
            receipt,
            attested_record,
            fence,
            args,
            key,
            attempt: 0,
            idem,
        };
        let Some(rt) = self.rt.clone() else {
            return ready(Err(CallError::Unavailable));
        };
        let bus = self.bus.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let end = Instant::now() + CALL_DEADLINE;
            let mut msg = msg;
            let r = loop {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break Err(CallError::Timeout);
                }
                let Some(node) = node_with(&bus, role) else {
                    tokio::time::sleep(RETRY_PAUSE.min(left)).await;
                    continue;
                };
                let Some(link) = bus.link_to(node) else {
                    tokio::time::sleep(RETRY_PAUSE.min(left)).await;
                    continue;
                };
                // P3: one send per attempt under one CallId. An explicit "not run" answer (not the holder,
                // overloaded, faulted) is retried at the same attempt; an unknown outcome (no answer) counts as an
                // attempt, so the callee refuses the retry if it does not remember the call (it may have run).
                match link
                    .request(&msg, SendMeta::default(), ATTEMPT.min(left))
                    .await
                {
                    Ok(reply) => match reply.result {
                        ServiceResult::Ok(v) => break Ok(v.as_slice().to_vec()),
                        ServiceResult::Err { code: c, message } => {
                            if code::retryable(c) && !left.is_zero() {
                                tokio::time::sleep(RETRY_PAUSE.min(left)).await;
                                continue;
                            }
                            break Err(map_code(c, message.as_str()));
                        }
                    },
                    Err(e) => {
                        tracing::debug!(error = %e, attempt = msg.attempt, "services.call: no answer");
                        msg.attempt = msg.attempt.saturating_add(1);
                        if Instant::now() >= end {
                            break Err(CallError::Timeout);
                        }
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                }
            };
            let _ = tx.send(r);
        });
        Box::pin(async move { rx.await.unwrap_or(Err(CallError::Unavailable)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_codes_map_to_the_wit_call_errors() {
        assert!(matches!(
            map_code(code::RECEIPT_REJECTED, "P6.single_use"),
            CallError::ReceiptRejected
        ));
        assert!(matches!(
            map_code(code::FENCE_REFUSED, ""),
            CallError::StaleLease
        ));
        assert!(matches!(
            map_code(code::NOT_PERMITTED, ""),
            CallError::NotPermitted
        ));
        assert!(matches!(
            map_code(code::INVALID_ARGUMENTS, ""),
            CallError::InvalidArguments
        ));
        assert!(matches!(
            map_code(code::APP, "stale-lease"),
            CallError::StaleLease
        ));
        assert!(matches!(
            map_code(code::APP, "my-own-case"),
            CallError::Other
        ));
        for c in [
            code::NOT_HOLDER,
            code::STALE_LEASE,
            code::OVERLOADED,
            code::FAULTED,
        ] {
            assert!(code::retryable(c));
        }
        assert!(!code::retryable(code::RECEIPT_REJECTED));
        assert!(!code::retryable(code::BEHIND_WATERMARK));
    }
}
