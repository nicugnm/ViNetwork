// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `egress` child runtime wrapper (ADR-0014 §D2; contracts P7 `http`, P8 plugin `connect`, §5.12 SSRF).
//!
//! Runs `vn_egress::EgressBroker` inside `ChildKind::Egress` on every host whose script children hold outbound
//! HTTP or plugin raw-socket grants. Brokered descriptors never cross host boundaries (ADR-0014 §D2).

use vn_egress::broker::BuildError;
use vn_egress::{
    BrokerConfig, Caller, CredentialStore, EgressBroker, EgressError, EgressPolicy, HttpRequest,
    HttpResponse, Principal,
};
use vn_types::ResourceId;

/// Live egress broker service hosted by `ChildKind::Egress`.
pub struct EgressRuntime {
    broker: EgressBroker,
}

impl EgressRuntime {
    /// Starts an egress broker with `cfg`, `policy`, and `credentials`.
    pub fn new(
        cfg: BrokerConfig,
        policy: EgressPolicy,
        credentials: CredentialStore,
    ) -> Result<Self, BuildError> {
        Ok(Self {
            broker: EgressBroker::new(cfg, policy, credentials)?,
        })
    }

    /// Executes a P7 outbound HTTP request on behalf of `resource` through the full SSRF / allow-list / pinning
    /// pipeline (`vn-egress`).
    pub async fn resource_http(
        &self,
        resource: &ResourceId,
        req: HttpRequest,
    ) -> Result<HttpResponse, EgressError> {
        let caller = Caller::new(Principal::Resource(resource.clone()));
        self.broker.fetch(&caller, req).await
    }

    /// Brokers a P8 raw TCP socket for an approved native `plugin_id` (`host:port`).
    pub async fn plugin_connect(
        &self,
        plugin_id: &ResourceId,
        host_port: &str,
    ) -> Result<tokio::net::TcpStream, EgressError> {
        let caller = Caller::new(Principal::Plugin(plugin_id.clone()));
        self.broker.connect_raw(&caller, host_port).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn egress_runtime_refuses_ungranted_ssrf_targets_and_plugin_raw_connect() {
        let rt = EgressRuntime::new(
            BrokerConfig::default(),
            EgressPolicy::default(),
            CredentialStore::default(),
        )
        .unwrap();
        let res = ResourceId::new("shop").unwrap();
        let plug = ResourceId::new("unapproved").unwrap();

        let mut req = HttpRequest::get("http://169.254.169.254/latest/meta-data/");
        req.timeout = Some(Duration::from_secs(1));
        assert!(rt.resource_http(&res, req).await.is_err());

        assert!(rt.plugin_connect(&plug, "127.0.0.1:80").await.is_err());
    }
}
