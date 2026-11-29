// SPDX-License-Identifier: MIT OR Apache-2.0
//! Resource sides (contracts §5.1), VM units and the server profile (contracts §3.2).

use core::fmt;

/// Where resource code runs (contracts §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    /// The client executor in `vn-client-core`.
    Client,
    /// A cell worker's sim executor.
    Sim,
    /// A service executor (async only).
    Service,
    /// Pure code compiled into the other sides; never an executor of its own.
    Shared,
}

impl Side {
    /// The manifest and API name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Side::Client => "client",
            Side::Sim => "sim",
            Side::Service => "service",
            Side::Shared => "shared",
        }
    }
    /// Parses a side name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "client" => Some(Side::Client),
            "sim" => Some(Side::Sim),
            "service" => Some(Side::Service),
            "shared" => Some(Side::Shared),
            _ => None,
        }
    }
    /// Server sides run inside script children (contracts §3.2); the client side runs on players' machines.
    pub const fn is_server(self) -> bool {
        matches!(self, Side::Sim | Side::Service)
    }
}

impl fmt::Display for Side {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The unit one VM serves: one per (resource, executor) (contracts A6). A service executor hosts one VM per declared
/// service of the resource (`[sides.service.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VmUnit {
    /// The client side.
    Client,
    /// The sim side.
    Sim,
    /// One named service.
    Service(String),
}

impl VmUnit {
    /// The side this unit runs.
    pub fn side(&self) -> Side {
        match self {
            VmUnit::Client => Side::Client,
            VmUnit::Sim => Side::Sim,
            VmUnit::Service(_) => Side::Service,
        }
    }
}

impl fmt::Display for VmUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VmUnit::Client => f.write_str("client"),
            VmUnit::Sim => f.write_str("sim"),
            VmUnit::Service(name) => write!(f, "service:{name}"),
        }
    }
}

/// Server profile (contracts §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Profile {
    /// Signed resources only; `script.eval` needs first-party provenance.
    #[default]
    Production,
    /// `vn dev`: hot reload, unsigned resources, `script.eval`, auto-approval of requested capabilities.
    Dev,
}
