// SPDX-License-Identifier: MIT OR Apache-2.0
//! The dependency DAG (ADR-0004 §g): load order follows dependencies, cycles fail, dependents stop first, one version
//! per resource (N/N−1 only inside a rolling switch, see [`crate::reload::VersionRegistry`]).
//!
//! Ordering is deterministic: among resources whose dependencies are satisfied, the smallest name loads first.

use std::collections::{BTreeMap, BTreeSet};

use vn_types::{ResourceId, ResourceVersion};

use crate::manifest::Manifest;

/// The dependency graph failed to resolve.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphError {
    /// A dependency is not part of the world.
    #[error("{resource} depends on {dependency}, which is not loaded")]
    Missing {
        /// The dependent.
        resource: ResourceId,
        /// The missing dependency.
        dependency: ResourceId,
    },
    /// A dependency's version does not satisfy the range.
    #[error("{resource} needs {dependency} {required}, found {found}")]
    Version {
        /// The dependent.
        resource: ResourceId,
        /// The dependency.
        dependency: ResourceId,
        /// The range.
        required: String,
        /// The loaded version.
        found: ResourceVersion,
    },
    /// A plugin package is missing or has the wrong version.
    #[error("{resource} needs plugin {plugin} {required}")]
    Plugin {
        /// The dependent.
        resource: ResourceId,
        /// The plugin id.
        plugin: String,
        /// The range.
        required: String,
    },
    /// A dependency cycle.
    #[error("dependency cycle: {}", path.iter().map(ResourceId::as_str).collect::<Vec<_>>().join(" -> "))]
    Cycle {
        /// The cycle, first element repeated at the end.
        path: Vec<ResourceId>,
    },
    /// Two manifests for one resource.
    #[error("{0} is listed twice (one version per resource)")]
    Duplicate(ResourceId),
}

/// The resolved order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    /// Start order: every resource after its dependencies.
    pub start: Vec<ResourceId>,
}

impl LoadPlan {
    /// Stop order: dependents first (the reverse of the start order).
    pub fn stop(&self) -> Vec<ResourceId> {
        self.start.iter().rev().cloned().collect()
    }
}

fn to_semver(v: ResourceVersion) -> semver::Version {
    semver::Version::new(u64::from(v.major), u64::from(v.minor), u64::from(v.patch))
}

/// Resolves the world's resources. `plugins` maps plugin ids to the versions of their WIT packages present.
pub fn resolve(
    manifests: &[&Manifest],
    plugins: &BTreeMap<String, semver::Version>,
) -> Result<LoadPlan, GraphError> {
    let mut by_id: BTreeMap<&ResourceId, &Manifest> = BTreeMap::new();
    for m in manifests {
        if by_id.insert(&m.name, m).is_some() {
            return Err(GraphError::Duplicate(m.name.clone()));
        }
    }
    for m in manifests {
        for (dep, req) in &m.dependencies {
            let found = by_id.get(dep).ok_or_else(|| GraphError::Missing {
                resource: m.name.clone(),
                dependency: dep.clone(),
            })?;
            if !req.matches(&to_semver(found.version)) {
                return Err(GraphError::Version {
                    resource: m.name.clone(),
                    dependency: dep.clone(),
                    required: req.to_string(),
                    found: found.version,
                });
            }
        }
        for (plugin, req) in &m.plugin_dependencies {
            if !plugins.get(plugin).is_some_and(|v| req.matches(v)) {
                return Err(GraphError::Plugin {
                    resource: m.name.clone(),
                    plugin: plugin.clone(),
                    required: req.to_string(),
                });
            }
        }
    }
    // Kahn's algorithm with an ordered ready set.
    let mut remaining: BTreeMap<&ResourceId, BTreeSet<&ResourceId>> = by_id
        .iter()
        .map(|(id, m)| (*id, m.dependencies.keys().collect()))
        .collect();
    let mut start = Vec::with_capacity(remaining.len());
    loop {
        let ready: Option<&ResourceId> = remaining
            .iter()
            .find(|(_, deps)| deps.is_empty())
            .map(|(id, _)| *id);
        let Some(next) = ready else { break };
        remaining.remove(next);
        for deps in remaining.values_mut() {
            deps.remove(next);
        }
        start.push(next.clone());
    }
    if !remaining.is_empty() {
        return Err(GraphError::Cycle {
            path: find_cycle(&remaining),
        });
    }
    Ok(LoadPlan { start })
}

fn find_cycle(remaining: &BTreeMap<&ResourceId, BTreeSet<&ResourceId>>) -> Vec<ResourceId> {
    // Every remaining node has an unresolved dependency inside `remaining`; walk until a node repeats.
    let Some(first) = remaining.keys().next() else {
        return Vec::new();
    };
    let mut path: Vec<&ResourceId> = vec![first];
    let mut cur = *first;
    for _ in 0..=remaining.len() {
        let Some(next) = remaining
            .get(cur)
            .and_then(|deps| deps.iter().find(|d| remaining.contains_key(*d)))
        else {
            break;
        };
        if let Some(pos) = path.iter().position(|p| p == next) {
            let mut cycle: Vec<ResourceId> = path.iter().skip(pos).map(|p| (*p).clone()).collect();
            cycle.push((*next).clone());
            return cycle;
        }
        path.push(next);
        cur = next;
    }
    path.into_iter().cloned().collect()
}

/// Every resource that (transitively) depends on `id`, in stop order (dependents first).
pub fn dependents(manifests: &[&Manifest], id: &ResourceId) -> Vec<ResourceId> {
    let mut found: BTreeSet<ResourceId> = BTreeSet::new();
    let mut frontier = vec![id.clone()];
    while let Some(cur) = frontier.pop() {
        for m in manifests {
            if m.dependencies.contains_key(&cur) && found.insert(m.name.clone()) {
                frontier.push(m.name.clone());
            }
        }
    }
    let subset: Vec<&Manifest> = manifests
        .iter()
        .copied()
        .filter(|m| found.contains(&m.name))
        .collect();
    // Order the subset among itself; dependencies outside it are already satisfied.
    let mut remaining: BTreeMap<&ResourceId, BTreeSet<&ResourceId>> = subset
        .iter()
        .map(|m| {
            (
                &m.name,
                m.dependencies
                    .keys()
                    .filter(|d| found.contains(*d))
                    .collect(),
            )
        })
        .collect();
    let mut start = Vec::new();
    while let Some(next) = remaining
        .iter()
        .find(|(_, d)| d.is_empty())
        .map(|(id, _)| *id)
    {
        remaining.remove(next);
        for d in remaining.values_mut() {
            d.remove(next);
        }
        start.push(next.clone());
    }
    start.reverse();
    start
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, version: &str, deps: &[(&str, &str)]) -> Manifest {
        let mut text = format!(
            "[resource]\nname = \"{name}\"\nversion = \"{version}\"\napi = \"1.0\"\n[sides.sim]\nentry = \"m.luau\"\n[dependencies]\n"
        );
        for (d, r) in deps {
            text.push_str(&format!("\"{d}\" = \"{r}\"\n"));
        }
        Manifest::parse(&text).unwrap()
    }

    fn ids(v: &[ResourceId]) -> Vec<&str> {
        v.iter().map(ResourceId::as_str).collect()
    }

    #[test]
    fn order_is_dependencies_first_and_deterministic() {
        let a = manifest("app", "1.0.0", &[("lib", "^1"), ("util", "^2")]);
        let l = manifest("lib", "1.3.0", &[("util", ">=2.0.0")]);
        let u = manifest("util", "2.1.0", &[]);
        let z = manifest("zed", "1.0.0", &[]);
        let plan = resolve(&[&a, &z, &l, &u], &BTreeMap::new()).unwrap();
        assert_eq!(ids(&plan.start), ["util", "lib", "app", "zed"]);
        assert_eq!(ids(&plan.stop()), ["zed", "app", "lib", "util"]);
        assert_eq!(ids(&dependents(&[&a, &l, &u, &z], &u.name)), ["app", "lib"]);
    }

    #[test]
    fn failures() {
        let a = manifest("a", "1.0.0", &[("b", "^1")]);
        let b = manifest("b", "1.0.0", &[("c", "^1")]);
        let c = manifest("c", "1.0.0", &[("a", "^1")]);
        match resolve(&[&a, &b, &c], &BTreeMap::new()) {
            Err(GraphError::Cycle { path }) => {
                assert_eq!(path.first(), path.last());
                assert_eq!(path.len(), 4);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            resolve(&[&a], &BTreeMap::new()),
            Err(GraphError::Missing { .. })
        ));
        let b2 = manifest("b", "2.0.0", &[]);
        assert!(matches!(
            resolve(&[&a, &b2], &BTreeMap::new()),
            Err(GraphError::Version { .. })
        ));
        assert!(matches!(
            resolve(&[&b2, &b2], &BTreeMap::new()),
            Err(GraphError::Duplicate(_))
        ));
        let p = manifest("p", "1.0.0", &[("plugin:acme-bank", "^1.1")]);
        assert!(matches!(
            resolve(&[&p], &BTreeMap::new()),
            Err(GraphError::Plugin { .. })
        ));
        let plugins: BTreeMap<_, _> =
            [("acme-bank".to_owned(), semver::Version::new(1, 2, 0))].into();
        assert!(resolve(&[&p], &plugins).is_ok());
    }
}
