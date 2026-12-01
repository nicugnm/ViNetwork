// SPDX-License-Identifier: MIT OR Apache-2.0
//! `schema.json`: the resource's IR fragment inside its bundle (ADR-0006 revision 4.2, "H2: service declarations").
//!
//! `vn build` writes it for every resource with a schema; it replaces the interim `services.json`. It holds the
//! resource's own WIT package as IR (services with `callers`, `mutating`, `fenced`, `receipt=`, `receipt-bind`, argument
//! types and tags; events, components, state records) plus every type of another package it reaches (for example
//! `vn:types/core.entity-id`), so the service runtime can read the method declarations ([`SchemaFile::services`]) and
//! validate call arguments ([`crate::validate::Validator::validate_args`] on [`SchemaFile::api`]) without the SDK's
//! WIT. The bundle record lists it with its SHA-256 like every other bundle file, so the operator's signature covers it.
//!
//! Layout (`format = "vn-schema/1"` `[INVENTED]`): `{ "format", "package", "schema_hash", "ordinals", "api" }` where
//! `api` is an `api.json` document ([`Api`]) holding the fragment. `schema_hash` and `ordinals` are the package's entry
//! in an `api.lock.json` built from the fragment (resource packages have no checked-in lock yet, so the ordinals are
//! 1-based in declaration order).
//!
//! A bundle is third-party input to the server: [`SchemaFile::parse`] is size-capped, panic-free and checks the
//! envelope before anything reads the IR.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::IrError;
use crate::ir::{
    Api, Function, IR_FORMAT, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef,
};

/// The bundle-relative path of the file.
pub const SCHEMA_FILE: &str = "schema.json";
/// The format tag `[INVENTED]`.
pub const FORMAT: &str = "vn-schema/1";
/// Largest `schema.json` a reader accepts `[INVENTED]`.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Most named types of other packages one fragment carries (the plugin unit bound, [`crate::plugin::MAX_UNIT_TYPES`]).
pub const MAX_DEPENDENCY_TYPES: usize = crate::plugin::MAX_UNIT_TYPES;

/// `schema.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SchemaFile {
    /// [`FORMAT`].
    pub format: String,
    /// The resource's own package (`<namespace>:<name>`; its module id is the resource name).
    pub package: String,
    /// `sha256:<hex>` over the package's lock items and ordinals (the `api.lock.json` schema hash).
    pub schema_hash: String,
    /// Wire ordinals of the package's schema records (net events, components, state records, UI messages).
    #[serde(default)]
    pub ordinals: BTreeMap<String, u32>,
    /// The fragment: the package and, as `external` packages, the types of other packages it reaches.
    pub api: Api,
}

/// Why a `schema.json` was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SchemaFileError {
    /// Larger than [`MAX_BYTES`].
    #[error("schema.json is larger than {MAX_BYTES} bytes")]
    TooLarge,
    /// Not JSON of this layout.
    #[error("schema.json: {0}")]
    Malformed(String),
    /// Another format or IR version.
    #[error("schema.json: unsupported format {0}")]
    Format(String),
}

/// How a resource service is placed (`@vn service placement=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placement {
    /// No `placement=` tag: the manifest's `[sides.service.<name>]` decides.
    Unspecified,
    /// One activation world-wide.
    Singleton,
    /// One activation per key of the named type (`None` if `key=` does not resolve).
    Keyed {
        /// The key type.
        key: Option<TypeRef>,
    },
}

/// One method of a resource service, as its WIT declares it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodDecl {
    /// The WIT function name (kebab-case), the `method` of `services.call` and of `iface#method` paths.
    pub name: String,
    /// `iface#method`, the path [`crate::validate::Validator::validate_args`] takes.
    pub path: String,
    /// The `callers=` ACL entries in order (`self`, `self-sim`, `self-service`, `dependents`, `granted`,
    /// `any-resource`); empty if the tag is missing (the lint refuses that for services).
    pub callers: Vec<String>,
    /// `mutating` (P3).
    pub mutating: bool,
    /// `fenced` (P4).
    pub fenced: bool,
    /// `receipt=<event>` (P6): the attested event's type path.
    pub receipt: Option<String>,
    /// The `receipt-bind(...)` text, verbatim (`$key` and `$player` are reserved paths, ADR-0006 rev 4.2).
    pub receipt_bind: Option<String>,
}

/// One resource service: a `@vn service` interface of the package. Its name is the interface name, which equals the
/// manifest's `[sides.service.<name>]` (`vn build` refuses a mismatch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDecl {
    /// The interface name = the service name.
    pub name: String,
    /// The interface path (`<ns>:<pkg>/<iface>`).
    pub interface: String,
    /// The WIT placement.
    pub placement: Placement,
    /// The methods in declaration order (free functions).
    pub methods: Vec<MethodDecl>,
}

impl SchemaFile {
    /// The file for `package` of `api`: its fragment ([`fragment`]) with the lock entry computed by the caller (the
    /// lock lives in the `vn-idl` toolchain).
    pub fn new(
        api: &Api,
        package: &str,
        schema_hash: String,
        ordinals: BTreeMap<String, u32>,
    ) -> Result<SchemaFile, IrError> {
        Ok(SchemaFile {
            format: FORMAT.to_string(),
            package: package.to_string(),
            schema_hash,
            ordinals,
            api: fragment(api, package)?,
        })
    }

    /// Reads untrusted `schema.json` bytes: size cap, JSON (serde_json's recursion limit bounds the nesting), format,
    /// IR version, and the package present as the one non-external, non-framework package.
    pub fn parse(bytes: &[u8]) -> Result<SchemaFile, SchemaFileError> {
        if bytes.len() > MAX_BYTES {
            return Err(SchemaFileError::TooLarge);
        }
        let f: SchemaFile =
            serde_json::from_slice(bytes).map_err(|e| SchemaFileError::Malformed(e.to_string()))?;
        if f.format != FORMAT {
            return Err(SchemaFileError::Format(f.format));
        }
        if f.api.format != IR_FORMAT {
            return Err(SchemaFileError::Format(format!("ir {}", f.api.format)));
        }
        let own: Vec<&Package> = f.api.packages.iter().filter(|p| !p.external).collect();
        match own.as_slice() {
            [p] if p.name == f.package && !p.framework => {}
            _ => {
                return Err(SchemaFileError::Malformed(format!(
                    "the fragment must hold exactly one own package, {}",
                    f.package
                )));
            }
        }
        Ok(f)
    }

    /// Serializes the file (stable: struct field order, sorted maps, IR declaration order).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// The resource's own package.
    pub fn own(&self) -> Option<&Package> {
        self.api
            .packages
            .iter()
            .find(|p| p.name == self.package && !p.external)
    }

    /// The `@vn service` interfaces of the package as service declarations, in package order.
    pub fn services(&self) -> Vec<ServiceDecl> {
        self.own().map(services_of).unwrap_or_default()
    }
}

/// The service declarations of `p`'s `@vn service` interfaces.
pub fn services_of(p: &Package) -> Vec<ServiceDecl> {
    p.interfaces
        .iter()
        .filter(|i| i.tags.has("service"))
        .map(|i| ServiceDecl {
            name: i.name.clone(),
            interface: i.path.clone(),
            placement: placement_of(i),
            methods: crate::plugin::service_functions(i)
                .into_iter()
                .map(|f| method_of(i, f))
                .collect(),
        })
        .collect()
}

fn placement_of(i: &Interface) -> Placement {
    match i.tags.value("placement") {
        Some("singleton") => Placement::Singleton,
        Some("keyed") => Placement::Keyed {
            key: i.tags.value("key").and_then(|k| {
                if let Some(u) = i.uses.iter().find(|u| u.name == k) {
                    return Some(u.target.clone());
                }
                i.find_type(k).map(|_| TypeRef {
                    iface: i.path.clone(),
                    name: k.to_string(),
                })
            }),
        },
        _ => Placement::Unspecified,
    }
}

fn method_of(i: &Interface, f: &Function) -> MethodDecl {
    MethodDecl {
        name: f.name.clone(),
        path: format!("{}#{}", i.path, f.name),
        callers: f
            .tags
            .value("callers")
            .map(|c| {
                c.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        mutating: f.tags.has("mutating"),
        fenced: f.tags.has("fenced"),
        receipt: f.tags.value("receipt").map(str::to_string),
        receipt_bind: f.tags.args("receipt-bind").map(|a| a.trim().to_string()),
    }
}

/// The fragment of `api` for `package`: the package itself (complete) and, as `external` packages with one interface
/// per used interface, exactly the named types of other packages it reaches (transitively, with their tags; docs and
/// functions dropped). Packages keep `api`'s dependency order. Bounded by [`MAX_DEPENDENCY_TYPES`].
pub fn fragment(api: &Api, package: &str) -> Result<Api, IrError> {
    let index = Index::new(api);
    let own = api
        .packages
        .iter()
        .find(|p| p.name == package && !p.external)
        .ok_or_else(|| IrError::Resolve(format!("package {package} is not loaded")))?;
    let own_ifaces: BTreeSet<&str> = own.interfaces.iter().map(|i| i.path.as_str()).collect();
    let mut queue: Vec<TypeRef> = Vec::new();
    for i in &own.interfaces {
        queue.extend(i.uses.iter().map(|u| u.target.clone()));
        for t in &i.types {
            type_refs(t, &mut queue);
        }
        for f in &i.functions {
            fn_refs(f, &mut queue);
        }
    }
    let mut needed: BTreeSet<TypeRef> = BTreeSet::new();
    while let Some(r) = queue.pop() {
        if own_ifaces.contains(r.iface.as_str()) || needed.contains(&r) {
            continue;
        }
        if needed.len() >= MAX_DEPENDENCY_TYPES {
            return Err(IrError::Limit(format!(
                "{package} reaches more than {MAX_DEPENDENCY_TYPES} types of other packages"
            )));
        }
        let def = index
            .ty(&r)
            .ok_or_else(|| IrError::Resolve(format!("unknown type {}", r.path())))?;
        type_refs(def, &mut queue);
        needed.insert(r);
    }
    let mut packages = Vec::new();
    for p in &api.packages {
        if p.name == own.name && !p.external {
            packages.push(own.clone());
            continue;
        }
        let interfaces: Vec<Interface> = p
            .interfaces
            .iter()
            .filter_map(|i| {
                let types: Vec<TypeDef> = i
                    .types
                    .iter()
                    .filter(|t| {
                        needed.contains(&TypeRef {
                            iface: i.path.clone(),
                            name: t.name.clone(),
                        })
                    })
                    .map(|t| TypeDef {
                        docs: String::new(),
                        ..t.clone()
                    })
                    .collect();
                (!types.is_empty()).then(|| Interface {
                    name: i.name.clone(),
                    path: i.path.clone(),
                    tags: i.tags.clone(),
                    gate: i.gate.clone(),
                    types,
                    ..Interface::default()
                })
            })
            .collect();
        if !interfaces.is_empty() {
            packages.push(Package {
                name: p.name.clone(),
                namespace: p.namespace.clone(),
                short: p.short.clone(),
                version: p.version.clone(),
                framework: p.framework,
                external: true,
                interfaces,
                ..Package::default()
            });
        }
    }
    Ok(Api {
        format: IR_FORMAT,
        packages,
    })
}

fn ty_refs(ty: &Ty, out: &mut Vec<TypeRef>) {
    ty.walk(&mut |t| {
        if let Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } = t {
            out.push(r#ref.clone());
        }
    });
}

fn fn_refs(f: &Function, out: &mut Vec<TypeRef>) {
    for p in &f.params {
        ty_refs(&p.ty, out);
    }
    if let Some(r) = &f.result {
        ty_refs(r, out);
    }
}

fn type_refs(t: &TypeDef, out: &mut Vec<TypeRef>) {
    match &t.kind {
        TypeKind::Alias { target } => ty_refs(target, out),
        TypeKind::Record { fields } => fields.iter().for_each(|f| ty_refs(&f.ty, out)),
        TypeKind::Variant { cases } => cases
            .iter()
            .filter_map(|c| c.ty.as_ref())
            .for_each(|t| ty_refs(t, out)),
        TypeKind::Resource { methods } => methods.iter().for_each(|m| fn_refs(m, out)),
        TypeKind::Enum { .. } | TypeKind::Flags { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_files_are_refused_without_panics() {
        assert_eq!(
            SchemaFile::parse(&vec![b' '; MAX_BYTES + 1]),
            Err(SchemaFileError::TooLarge)
        );
        assert!(matches!(
            SchemaFile::parse(b"{"),
            Err(SchemaFileError::Malformed(_))
        ));
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(SchemaFile::parse(deep.as_bytes()).is_err());
        let other = r#"{"format":"vn-schema/9","package":"a:b","schema_hash":"","api":{"format":1,"packages":[]}}"#;
        assert_eq!(
            SchemaFile::parse(other.as_bytes()),
            Err(SchemaFileError::Format("vn-schema/9".into()))
        );
        let empty = r#"{"format":"vn-schema/1","package":"a:b","schema_hash":"","api":{"format":1,"packages":[]}}"#;
        assert!(matches!(
            SchemaFile::parse(empty.as_bytes()),
            Err(SchemaFileError::Malformed(_))
        ));
        let ir = r#"{"format":"vn-schema/1","package":"a:b","schema_hash":"","api":{"format":7,"packages":[]}}"#;
        assert_eq!(
            SchemaFile::parse(ir.as_bytes()),
            Err(SchemaFileError::Format("ir 7".into()))
        );
    }

    #[test]
    fn a_missing_package_or_dangling_type_is_an_error() {
        let api = Api {
            format: IR_FORMAT,
            packages: vec![Package {
                name: "a:b".into(),
                interfaces: vec![Interface {
                    name: "i".into(),
                    path: "a:b/i".into(),
                    types: vec![TypeDef {
                        name: "t".into(),
                        docs: String::new(),
                        tags: Default::default(),
                        gate: Default::default(),
                        kind: TypeKind::Alias {
                            target: Ty::named("x:y/z", "gone"),
                        },
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        assert!(matches!(fragment(&api, "a:c"), Err(IrError::Resolve(_))));
        assert_eq!(
            fragment(&api, "a:b"),
            Err(IrError::Resolve("unknown type x:y/z.gone".into()))
        );
    }
}
