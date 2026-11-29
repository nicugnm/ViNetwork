// SPDX-License-Identifier: MIT OR Apache-2.0
//! Service registration (contracts rev 3 §5.4 keyed services; ADR-0006 methods with allowed callers).
//!
//! At M1 services are Rust factories registered by the host (the built-in test service). TODO(M2): resource
//! service executors (Luau/TS, ADR-0004) register through the same [`ServiceFactory`] with IDL-generated specs and
//! validators; plugin services (P8) at M3.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use thiserror::Error;

use crate::call::{CallId, CallerContext, Callers, MAX_ARGS, MAX_METHOD, ServiceError};
use crate::partition::{DEFAULT_PARTITIONS, PartitionId, ServiceName};

/// One method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSpec {
    /// Name.
    pub name: String,
    /// Allowed callers.
    pub callers: Callers,
    /// Mutating (IDL `mutating`; fenced operations at M2).
    pub mutating: bool,
}

/// A keyed service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Name.
    pub name: ServiceName,
    /// P (fixed at first deploy).
    pub partitions: u16,
    /// Methods.
    pub methods: Vec<MethodSpec>,
    /// Largest arguments.
    pub max_args: usize,
    /// Queued calls per key.
    pub mailbox: usize,
}

impl ServiceSpec {
    /// A spec with the default P (1024), 4 KB arguments and a 64-call mailbox `[INVENTED]`.
    pub fn new(name: ServiceName, methods: Vec<MethodSpec>) -> Self {
        Self {
            name,
            partitions: DEFAULT_PARTITIONS,
            methods,
            max_args: 4096,
            mailbox: 64,
        }
    }

    /// The method named `m`.
    pub fn method(&self, m: &str) -> Option<&MethodSpec> {
        self.methods.iter().find(|x| x.name == m)
    }
}

/// What one turn sees.
#[derive(Debug)]
pub struct TurnContext<'a> {
    /// The activation key.
    pub key: &'a [u8],
    /// The caller (asserted, P6).
    pub caller: &'a CallerContext,
    /// The call id (handlers dedupe on it for external effects, P3).
    pub call_id: CallId,
    /// The partition.
    pub partition: PartitionId,
}

/// One activation: the state of one key. Turns are strictly sequential (non-reentrant): the host never runs two
/// turns of one activation at once and a handler has no way to call back into its own host.
pub trait Activation: Send {
    /// Runs one turn.
    fn turn(
        &mut self,
        ctx: &TurnContext<'_>,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, ServiceError>;
}

/// Creates activations for one service.
pub trait ServiceFactory: Send + Sync {
    /// The spec.
    fn spec(&self) -> &ServiceSpec;
    /// A fresh activation for `key` (also after a faulted turn discarded the previous one).
    fn activate(&self, key: &[u8]) -> Box<dyn Activation>;
}

/// Why a registration was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RegistryError {
    /// Already registered.
    #[error("service already registered")]
    Duplicate,
    /// P is zero.
    #[error("partition count must be positive")]
    NoPartitions,
    /// No methods, a duplicate method, an over-long method name or no callers.
    #[error("invalid method list")]
    Methods,
    /// Arguments cap above the host maximum, or a zero mailbox.
    #[error("invalid limits")]
    Limits,
}

/// Registered services.
#[derive(Default, Clone)]
pub struct ServiceRegistry {
    services: HashMap<ServiceName, Arc<dyn ServiceFactory>>,
}

impl core::fmt::Debug for ServiceRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.services.keys()).finish()
    }
}

impl ServiceRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a factory after validating its spec.
    pub fn register(&mut self, f: Arc<dyn ServiceFactory>) -> Result<(), RegistryError> {
        let spec = f.spec();
        if self.services.contains_key(&spec.name) {
            return Err(RegistryError::Duplicate);
        }
        if spec.partitions == 0 {
            return Err(RegistryError::NoPartitions);
        }
        let mut names = HashSet::new();
        let methods_ok = !spec.methods.is_empty()
            && spec.methods.iter().all(|m| {
                !m.name.is_empty()
                    && m.name.len() <= MAX_METHOD
                    && m.callers != Callers::default()
                    && names.insert(&m.name)
            });
        if !methods_ok {
            return Err(RegistryError::Methods);
        }
        if spec.max_args > MAX_ARGS || spec.mailbox == 0 {
            return Err(RegistryError::Limits);
        }
        let name = spec.name.clone();
        tracing::info!(target: "vn::services", service = %name, partitions = spec.partitions, "service registered");
        self.services.insert(name, f);
        Ok(())
    }

    /// The factory of `name`.
    pub fn get(&self, name: &ServiceName) -> Option<&Arc<dyn ServiceFactory>> {
        self.services.get(name)
    }

    /// Registered names.
    pub fn names(&self) -> Vec<ServiceName> {
        let mut v: Vec<ServiceName> = self.services.keys().cloned().collect();
        v.sort();
        v
    }
}
