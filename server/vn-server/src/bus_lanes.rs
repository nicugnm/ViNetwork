// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-host bus lane adapters (`0x25xx`; M3 WP-4 & WP-5):
//!
//! - `front ↔ auth` (`FrontAuthRequest` / `FrontAuthResponse`, `0x2501`/`0x2502`)
//! - `auth ↔ hooks` (`HookCallRequest` / `HookCallResponse`, `0x2503`/`0x2504`, supporting both `resource:<name>`
//!   on `services` and `plugin:<id>` on `plugin-host`)
//! - `services | plugin-host ↔ store` distributed idempotency (`IdemClaimRequest` / `IdemReleaseRequest`,
//!   `0x2505`..`0x2508`)

use std::time::Duration;

use vn_bus::msg::{
    CallId, FrontAuthRequest, FrontAuthResponse, HookCallRequest, HookCallResponse,
    IdemClaimRequest, IdemClaimResponse, IdemOutcome, IdemReleaseRequest, IdemReleaseResponse,
    LANE_PAYLOAD_MAX,
};
use vn_bus::{Bus, SendMeta};
use vn_types::codec::{BoundedBytes, BoundedString};
use vn_types::{NodeId, ResourceId, Tick};

/// Default bus lane RPC timeout.
pub const DEFAULT_LANE_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned by cross-host bus lane clients.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BusLaneError {
    /// No active bus link to the peer holding the target role.
    #[error("no bus link to peer {0}")]
    NoLink(NodeId),
    /// Payload exceeds the 64 KiB lane cap.
    #[error("lane payload exceeds {LANE_PAYLOAD_MAX} bytes")]
    PayloadTooLarge,
    /// Bus RPC failure or timeout.
    #[error("bus RPC failed: {0}")]
    Rpc(String),
}

fn random_call_id() -> CallId {
    let mut r = [0u8; 10];
    for b in &mut r {
        *b = rand::random();
    }
    CallId::from_parts(vn_types::UnixMillis::now().get(), r)
}

/// Cross-host `front → auth` bus client (`0x2501` / `0x2502`).
#[derive(Debug, Clone)]
pub struct BusFrontAuthClient {
    bus: Bus,
    auth_node: NodeId,
    timeout: Duration,
}

impl BusFrontAuthClient {
    /// Creates a client targeting `auth_node` over `bus`.
    pub fn new(bus: Bus, auth_node: NodeId) -> Self {
        Self {
            bus,
            auth_node,
            timeout: DEFAULT_LANE_TIMEOUT,
        }
    }

    /// Sends one `front → auth` operation over the mTLS bus.
    pub async fn call(&self, op: u8, payload: Vec<u8>) -> Result<FrontAuthResponse, BusLaneError> {
        let link = self
            .bus
            .link_to(self.auth_node)
            .ok_or(BusLaneError::NoLink(self.auth_node))?;
        let bounded = BoundedBytes::<LANE_PAYLOAD_MAX>::try_from(payload)
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let req = FrontAuthRequest {
            call: random_call_id(),
            op,
            payload: bounded,
        };
        link.request(&req, SendMeta::at(Tick::ZERO), self.timeout)
            .await
            .map_err(|e| BusLaneError::Rpc(e.to_string()))
    }
}

/// Cross-host `auth → services | plugin-host` connection-hook caller (`0x2503` / `0x2504`; J3).
#[derive(Debug, Clone)]
pub struct BusHookClient {
    bus: Bus,
    timeout: Duration,
}

impl BusHookClient {
    /// Creates a hook caller over `bus`.
    pub fn new(bus: Bus) -> Self {
        Self {
            bus,
            timeout: DEFAULT_LANE_TIMEOUT,
        }
    }

    /// Invokes a connection hook (`resource:<name>` on `services`, or `plugin:<id>` on `plugin-host`).
    pub async fn invoke(
        &self,
        target_node: NodeId,
        target_name: &str,
        hook_name: &str,
        payload: Vec<u8>,
    ) -> Result<HookCallResponse, BusLaneError> {
        let link = self
            .bus
            .link_to(target_node)
            .ok_or(BusLaneError::NoLink(target_node))?;
        let target = BoundedString::<128>::try_from(target_name.to_owned())
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let hook = BoundedString::<64>::try_from(hook_name.to_owned())
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let bounded = BoundedBytes::<LANE_PAYLOAD_MAX>::try_from(payload)
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let req = HookCallRequest {
            call: random_call_id(),
            target,
            hook,
            payload: bounded,
        };
        link.request(&req, SendMeta::at(Tick::ZERO), self.timeout)
            .await
            .map_err(|e| BusLaneError::Rpc(e.to_string()))
    }
}

/// Cross-host `services | plugin-host → store` distributed idempotency client (`0x2505`..`0x2508`; P3).
#[derive(Debug, Clone)]
pub struct BusIdemClient {
    bus: Bus,
    store_node: NodeId,
    timeout: Duration,
}

impl BusIdemClient {
    /// Creates an idempotency client targeting `store_node` over `bus`.
    pub fn new(bus: Bus, store_node: NodeId) -> Self {
        Self {
            bus,
            store_node,
            timeout: DEFAULT_LANE_TIMEOUT,
        }
    }

    /// Claims `(resource, key)` in `store` with `request_hash` and `ttl_ms`.
    pub async fn claim(
        &self,
        resource: ResourceId,
        key: &str,
        request_hash: [u8; 32],
        ttl_ms: u64,
    ) -> Result<IdemClaimResponse, BusLaneError> {
        let link = self
            .bus
            .link_to(self.store_node)
            .ok_or(BusLaneError::NoLink(self.store_node))?;
        let key_s = BoundedString::<128>::try_from(key.to_owned())
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let req = IdemClaimRequest {
            resource,
            key: key_s,
            request_hash,
            ttl_ms,
        };
        link.request(&req, SendMeta::at(Tick::ZERO), self.timeout)
            .await
            .map_err(|e| BusLaneError::Rpc(e.to_string()))
    }

    /// Commits a completed reply (`succeeded == true`) or releases an abandoned claim (`succeeded == false`).
    pub async fn release(
        &self,
        resource: ResourceId,
        key: &str,
        succeeded: bool,
        reply: Vec<u8>,
    ) -> Result<IdemReleaseResponse, BusLaneError> {
        let link = self
            .bus
            .link_to(self.store_node)
            .ok_or(BusLaneError::NoLink(self.store_node))?;
        let key_s = BoundedString::<128>::try_from(key.to_owned())
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let reply_b = BoundedBytes::<LANE_PAYLOAD_MAX>::try_from(reply)
            .map_err(|_| BusLaneError::PayloadTooLarge)?;
        let req = IdemReleaseRequest {
            resource,
            key: key_s,
            succeeded,
            reply: reply_b,
        };
        link.request(&req, SendMeta::at(Tick::ZERO), self.timeout)
            .await
            .map_err(|e| BusLaneError::Rpc(e.to_string()))
    }
}

/// In-memory / store-backed idempotency handler for `IdemClaimRequest` and `IdemReleaseRequest` on `store`.
#[derive(Debug, Default)]
pub struct StoreIdemServer {
    entries: std::collections::HashMap<(String, String), IdemEntry>,
}

#[derive(Debug, Clone)]
enum IdemEntry {
    InFlight {
        request_hash: [u8; 32],
    },
    Completed {
        request_hash: [u8; 32],
        reply: Vec<u8>,
    },
}

impl StoreIdemServer {
    /// Creates an empty idempotency server table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes an [`IdemClaimRequest`].
    pub fn handle_claim(&mut self, req: &IdemClaimRequest) -> IdemClaimResponse {
        let k = (
            req.resource.as_str().to_owned(),
            req.key.as_str().to_owned(),
        );
        match self.entries.get(&k) {
            None => {
                self.entries.insert(
                    k,
                    IdemEntry::InFlight {
                        request_hash: req.request_hash,
                    },
                );
                IdemClaimResponse {
                    outcome: IdemOutcome::Claimed,
                    cached_reply: BoundedBytes::default(),
                }
            }
            Some(IdemEntry::InFlight { request_hash }) => {
                let outcome = if *request_hash == req.request_hash {
                    IdemOutcome::InFlight
                } else {
                    IdemOutcome::Conflict
                };
                IdemClaimResponse {
                    outcome,
                    cached_reply: BoundedBytes::default(),
                }
            }
            Some(IdemEntry::Completed {
                request_hash,
                reply,
            }) => {
                if *request_hash != req.request_hash {
                    return IdemClaimResponse {
                        outcome: IdemOutcome::Conflict,
                        cached_reply: BoundedBytes::default(),
                    };
                }
                let cached_reply =
                    BoundedBytes::<LANE_PAYLOAD_MAX>::try_from(reply.clone()).unwrap_or_default();
                IdemClaimResponse {
                    outcome: IdemOutcome::Replay,
                    cached_reply,
                }
            }
        }
    }

    /// Processes an [`IdemReleaseRequest`].
    pub fn handle_release(&mut self, req: &IdemReleaseRequest) -> IdemReleaseResponse {
        let k = (
            req.resource.as_str().to_owned(),
            req.key.as_str().to_owned(),
        );
        if !req.succeeded {
            self.entries.remove(&k);
            return IdemReleaseResponse { recorded: true };
        }
        if let Some(entry) = self.entries.get_mut(&k)
            && let IdemEntry::InFlight { request_hash } = *entry
        {
            *entry = IdemEntry::Completed {
                request_hash,
                reply: req.reply.as_slice().to_vec(),
            };
            return IdemReleaseResponse { recorded: true };
        }
        IdemReleaseResponse { recorded: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use vn_bus::msg::BusMessage;
    use vn_bus::testing::{RecordingSink, StaticViews};
    use vn_bus::{AuthzViews, BusConfig, PeerIdentity, inproc};
    use vn_types::{Role, RoleSet, WorldId};

    const WORLD: WorldId = WorldId::new(0x1234_5678_9abc_def0);

    fn make_bus(node: u32, role: Role, views: Arc<StaticViews>) -> (Bus, vn_bus::Inbox) {
        let id = PeerIdentity::for_roles(WORLD, NodeId::new(node), RoleSet::single(role)).unwrap();
        let bus = Bus::new(
            id,
            BusConfig::default(),
            AuthzViews::from_one(views),
            Arc::new(RecordingSink::new()),
        );
        let inbox = bus.take_inbox().unwrap();
        (bus, inbox)
    }

    #[tokio::test]
    async fn front_auth_plugin_hook_and_store_idem_round_trip_over_bus() {
        let views = Arc::new(StaticViews::new());
        let shop = ResourceId::new("core-shop").unwrap();
        views.host_resource(NodeId::new(3), shop.clone());

        let (front_bus, _fi) = make_bus(1, Role::Front, views.clone());
        let (auth_bus, mut auth_inbox) = make_bus(2, Role::Auth, views.clone());
        let (svc_bus, _si) = make_bus(3, Role::Services, views.clone());
        let (plugin_bus, mut plugin_inbox) = make_bus(4, Role::PluginHost, views.clone());
        let (store_bus, mut store_inbox) = make_bus(5, Role::Store, views.clone());

        inproc::connect(&front_bus, &auth_bus).unwrap();
        inproc::connect(&auth_bus, &plugin_bus).unwrap();
        inproc::connect(&svc_bus, &store_bus).unwrap();

        // 1. front -> auth bus lane
        let front_cli = BusFrontAuthClient::new(front_bus, NodeId::new(2));
        let (resp, ()) = tokio::join!(front_cli.call(1, b"join-req".to_vec()), async {
            let mut m = auth_inbox.recv().await.unwrap();
            let BusMessage::FrontAuthRequest(req) = &m.message else {
                panic!("expected FrontAuthRequest");
            };
            m.respond(
                &FrontAuthResponse {
                    call: req.call,
                    status: 200,
                    payload: BoundedBytes::try_from(b"admitted".to_vec()).unwrap(),
                },
                SendMeta::at(Tick::ZERO),
            )
            .unwrap();
        });
        let resp = resp.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.payload.as_slice(), b"admitted");

        // 2. auth -> plugin-host J3 connection hook over bus!
        let hook_cli = BusHookClient::new(auth_bus);
        let (h_resp, ()) = tokio::join!(
            hook_cli.invoke(
                NodeId::new(4),
                "plugin:anticheat",
                "on_connect",
                b"{}".to_vec()
            ),
            async {
                let mut m = plugin_inbox.recv().await.unwrap();
                let BusMessage::HookCallRequest(req) = &m.message else {
                    panic!("expected HookCallRequest");
                };
                assert_eq!(req.target.as_str(), "plugin:anticheat");
                m.respond(
                    &HookCallResponse {
                        call: req.call,
                        status: 0,
                        payload: BoundedBytes::try_from(b"allow".to_vec()).unwrap(),
                    },
                    SendMeta::at(Tick::ZERO),
                )
                .unwrap();
            }
        );
        assert_eq!(h_resp.unwrap().status, 0);

        // 3. services -> store distributed idempotency claim -> release -> replay -> conflict!
        let idem_cli = BusIdemClient::new(svc_bus, NodeId::new(5));
        let mut store_srv = StoreIdemServer::new();

        let store_task = tokio::spawn(async move {
            for _ in 0..4 {
                let mut m = store_inbox.recv().await.unwrap();
                match &m.message {
                    BusMessage::IdemClaimRequest(req) => {
                        let ans = store_srv.handle_claim(req);
                        m.respond(&ans, SendMeta::at(Tick::ZERO)).unwrap();
                    }
                    BusMessage::IdemReleaseRequest(req) => {
                        let ans = store_srv.handle_release(req);
                        m.respond(&ans, SendMeta::at(Tick::ZERO)).unwrap();
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        });

        let c1 = idem_cli
            .claim(shop.clone(), "order:1", [0x11; 32], 60_000)
            .await
            .unwrap();
        assert_eq!(c1.outcome, IdemOutcome::Claimed);

        let r1 = idem_cli
            .release(shop.clone(), "order:1", true, b"ok-receipt".to_vec())
            .await
            .unwrap();
        assert!(r1.recorded);

        // Replay with same request hash returns cached reply!
        let c2 = idem_cli
            .claim(shop.clone(), "order:1", [0x11; 32], 60_000)
            .await
            .unwrap();
        assert_eq!(c2.outcome, IdemOutcome::Replay);
        assert_eq!(c2.cached_reply.as_slice(), b"ok-receipt");

        // Same key with DIFFERENT request hash returns Conflict!
        let c3 = idem_cli
            .claim(shop.clone(), "order:1", [0x22; 32], 60_000)
            .await
            .unwrap();
        assert_eq!(c3.outcome, IdemOutcome::Conflict);

        store_task.await.unwrap();
    }
}
