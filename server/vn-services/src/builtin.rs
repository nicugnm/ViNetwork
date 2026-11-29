// SPDX-License-Identifier: MIT OR Apache-2.0
//! The built-in test service `vn.test/echo` (framework plumbing only; no gameplay, D11).
//!
//! Methods:
//! - `echo` (sim, service, client, mgmt): returns its arguments;
//! - `count` (sim, service, mgmt; mutating): increments the key's in-memory counter, returns it as u64 LE — shows
//!   one activation per key and strictly sequential turns;
//! - `fault` (mgmt only; present only when built with [`EchoService::with_fault_method`]): panics inside the turn,
//!   for the I1 containment and fault-injection suites (ADR-0001 rev 4 §6 T1).

use crate::call::{CallerKind, Callers, ServiceError};
use crate::partition::ServiceName;
use crate::registry::{Activation, MethodSpec, ServiceFactory, ServiceSpec, TurnContext};

/// The service name.
pub const ECHO_SERVICE: &str = "vn.test/echo";

/// Factory of `vn.test/echo`.
#[derive(Debug, Clone)]
pub struct EchoService {
    spec: ServiceSpec,
    fault_method: bool,
}

impl EchoService {
    /// The service with the default P (1024).
    pub fn new() -> Option<Self> {
        Self::build(false, None)
    }

    /// The service with `partitions` partitions.
    pub fn with_partitions(partitions: u16) -> Option<Self> {
        Self::build(false, Some(partitions))
    }

    /// The service including the `fault` method (tests and fault injection only).
    pub fn with_fault_method(partitions: u16) -> Option<Self> {
        Self::build(true, Some(partitions))
    }

    fn build(fault_method: bool, partitions: Option<u16>) -> Option<Self> {
        let name = ServiceName::new(ECHO_SERVICE).ok()?;
        let mut methods = vec![
            MethodSpec {
                name: "echo".into(),
                callers: Callers::of(&[
                    CallerKind::Sim,
                    CallerKind::Service,
                    CallerKind::Client,
                    CallerKind::Mgmt,
                ]),
                mutating: false,
            },
            MethodSpec {
                name: "count".into(),
                callers: Callers::of(&[CallerKind::Sim, CallerKind::Service, CallerKind::Mgmt]),
                mutating: true,
            },
        ];
        if fault_method {
            methods.push(MethodSpec {
                name: "fault".into(),
                callers: Callers::of(&[CallerKind::Mgmt]),
                mutating: false,
            });
        }
        let mut spec = ServiceSpec::new(name, methods);
        if let Some(p) = partitions {
            spec.partitions = p;
        }
        Some(Self { spec, fault_method })
    }
}

struct EchoActivation {
    count: u64,
    fault_method: bool,
}

impl Activation for EchoActivation {
    fn turn(
        &mut self,
        _ctx: &TurnContext<'_>,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, ServiceError> {
        match method {
            "echo" => Ok(args.to_vec()),
            "count" => {
                self.count = self.count.saturating_add(1);
                Ok(self.count.to_le_bytes().to_vec())
            }
            "fault" if self.fault_method => {
                // Deliberate: the containment test needs a turn that panics. Only reachable when the service was
                // built with `with_fault_method` and only by management callers.
                #[allow(clippy::panic)]
                {
                    panic!("vn.test/echo: injected fault")
                }
            }
            _ => Err(ServiceError::UnknownMethod),
        }
    }
}

impl ServiceFactory for EchoService {
    fn spec(&self) -> &ServiceSpec {
        &self.spec
    }

    fn activate(&self, _key: &[u8]) -> Box<dyn Activation> {
        Box::new(EchoActivation {
            count: 0,
            fault_method: self.fault_method,
        })
    }
}
