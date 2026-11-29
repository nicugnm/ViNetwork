// SPDX-License-Identifier: MIT OR Apache-2.0
//! Exports between resources (ADR-0004 §d.1, ADR-0006 §2 `export`, `callers`).
//!
//! Exports are synchronous inside one executor, typed, guarded by a `callers` ACL, and reachable only through a
//! declared dependency: scripts import the owner's generated module (`@gen/<owner>`), never look one up by a string
//! chosen at run time. Each call crosses VMs by value ([`crate::value::Value`]); heaps are never shared.
//!
//! TODO(M2-idl): declarations come from the owner's WIT `export` interfaces; until `vn-idl` exists the owner VM
//! registers them at start (`vn.exports.register(name, fn, { callers = {...} })`).

use std::collections::{BTreeMap, BTreeSet};

use vn_types::ResourceId;

use crate::capability::{Capability, EffectiveCaps};
use crate::error::{ErrorKind, VnError};
use crate::side::Side;

/// One `callers` entry (ADR-0006 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallerAcl {
    /// `self` (the export default): the owner itself.
    SelfOnly,
    /// `self-sim`: the owner's sim side.
    SelfSim,
    /// `self-service`: the owner's service side.
    SelfService,
    /// `dependents`: resources that declare a dependency on the owner.
    Dependents,
    /// `granted`: resources with a `svc:<owner>.<iface>/<fn>` grant.
    Granted,
    /// `any-resource` (lint warning).
    AnyResource,
}

impl CallerAcl {
    /// Parses an ACL entry.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "self" => Some(CallerAcl::SelfOnly),
            "self-sim" => Some(CallerAcl::SelfSim),
            "self-service" => Some(CallerAcl::SelfService),
            "dependents" => Some(CallerAcl::Dependents),
            "granted" => Some(CallerAcl::Granted),
            "any-resource" => Some(CallerAcl::AnyResource),
            _ => None,
        }
    }
}

/// A declared export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDecl {
    /// The interface name used for `svc:` grants (`[INVENTED]` default: `exports`).
    pub interface: String,
    /// Function name.
    pub name: String,
    /// Who may call.
    pub callers: BTreeSet<CallerAcl>,
}

/// Who is calling.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    /// The calling resource.
    pub resource: &'a ResourceId,
    /// Its side.
    pub side: Side,
    /// Its declared dependencies.
    pub dependencies: &'a BTreeSet<ResourceId>,
    /// Its bound capabilities.
    pub caps: &'a EffectiveCaps,
}

/// Maximum exports per resource (`[INVENTED]`).
pub const MAX_EXPORTS: usize = 256;

/// The executor's export table.
#[derive(Debug, Default)]
pub struct ExportRegistry {
    by_owner: BTreeMap<ResourceId, BTreeMap<String, ExportDecl>>,
}

impl ExportRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }
    /// Declares an export of `owner`. An empty `callers` set means `self`.
    pub fn declare(&mut self, owner: &ResourceId, mut decl: ExportDecl) -> Result<(), VnError> {
        if decl.name.is_empty()
            || decl.name.len() > 64
            || !decl
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(VnError::validation("export names are [A-Za-z0-9_]{1,64}"));
        }
        if decl.callers.is_empty() {
            decl.callers.insert(CallerAcl::SelfOnly);
        }
        let table = self.by_owner.entry(owner.clone()).or_default();
        if table.len() >= MAX_EXPORTS && !table.contains_key(&decl.name) {
            return Err(VnError::denied("too many exports"));
        }
        table.insert(decl.name.clone(), decl);
        Ok(())
    }
    /// Drops every export of a resource (stop, reload, taint: the new VM re-declares).
    pub fn forget(&mut self, owner: &ResourceId) {
        self.by_owner.remove(owner);
    }
    /// The names `owner` exports (what `@gen/<owner>` exposes).
    pub fn names(&self, owner: &ResourceId) -> Vec<String> {
        self.by_owner
            .get(owner)
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default()
    }
    /// Authorizes a call of `owner.name` by `caller`.
    pub fn authorize(
        &self,
        caller: &Caller<'_>,
        owner: &ResourceId,
        name: &str,
    ) -> Result<&ExportDecl, VnError> {
        let decl = self
            .by_owner
            .get(owner)
            .and_then(|t| t.get(name))
            .ok_or_else(|| {
                VnError::new(ErrorKind::NotFound, format!("{owner} has no export {name}"))
            })?;
        let same = caller.resource == owner;
        let ok = decl.callers.iter().any(|acl| match acl {
            CallerAcl::SelfOnly => same,
            CallerAcl::SelfSim => same && caller.side == Side::Sim,
            CallerAcl::SelfService => same && caller.side == Side::Service,
            CallerAcl::Dependents => caller.dependencies.contains(owner),
            CallerAcl::Granted => caller.caps.has(&Capability::Svc {
                resource: owner.clone(),
                service: decl.interface.clone(),
                method: decl.name.clone(),
            }),
            CallerAcl::AnyResource => true,
        });
        // A cross-resource call always needs the declared dependency (no lookup by string, ADR-0004 §d.1), except
        // for `granted` and `any-resource`, which name the caller by grant or not at all.
        let dep_ok = same
            || caller.dependencies.contains(owner)
            || decl.callers.contains(&CallerAcl::Granted)
            || decl.callers.contains(&CallerAcl::AnyResource);
        if ok && dep_ok {
            Ok(decl)
        } else {
            Err(VnError::denied(format!(
                "{} may not call {owner}.{name}",
                caller.resource
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> ResourceId {
        ResourceId::new(s).unwrap()
    }
    fn decl(name: &str, callers: &[CallerAcl]) -> ExportDecl {
        ExportDecl {
            interface: "exports".into(),
            name: name.into(),
            callers: callers.iter().copied().collect(),
        }
    }

    #[test]
    fn acl_rules() {
        let (map, app, stranger) = (rid("map"), rid("app"), rid("stranger"));
        let mut reg = ExportRegistry::new();
        reg.declare(&map, decl("route", &[CallerAcl::Dependents]))
            .unwrap();
        reg.declare(&map, decl("internal", &[])).unwrap();
        reg.declare(&map, decl("granted", &[CallerAcl::Granted]))
            .unwrap();
        assert!(reg.declare(&map, decl("bad name", &[])).is_err());
        let deps: BTreeSet<_> = [map.clone()].into_iter().collect();
        let none = BTreeSet::new();
        let caps = EffectiveCaps::none(Side::Sim);
        let app_caller = Caller {
            resource: &app,
            side: Side::Sim,
            dependencies: &deps,
            caps: &caps,
        };
        let stranger_caller = Caller {
            resource: &stranger,
            side: Side::Sim,
            dependencies: &none,
            caps: &caps,
        };
        let self_caller = Caller {
            resource: &map,
            side: Side::Sim,
            dependencies: &none,
            caps: &caps,
        };
        assert!(reg.authorize(&app_caller, &map, "route").is_ok());
        assert!(reg.authorize(&stranger_caller, &map, "route").is_err());
        assert!(
            reg.authorize(&app_caller, &map, "internal").is_err(),
            "default is self"
        );
        assert!(reg.authorize(&self_caller, &map, "internal").is_ok());
        assert!(reg.authorize(&app_caller, &map, "missing").is_err());
        assert!(reg.authorize(&stranger_caller, &map, "granted").is_err());
        let grant = EffectiveCaps::from_caps(
            Side::Sim,
            [Capability::parse("svc:map.exports/granted").unwrap()],
        );
        let granted_caller = Caller {
            resource: &stranger,
            side: Side::Sim,
            dependencies: &none,
            caps: &grant,
        };
        assert!(reg.authorize(&granted_caller, &map, "granted").is_ok());
        assert_eq!(reg.names(&map), ["granted", "internal", "route"]);
        reg.forget(&map);
        assert!(reg.names(&map).is_empty());
    }
}
