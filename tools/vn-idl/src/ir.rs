// SPDX-License-Identifier: MIT OR Apache-2.0
//! The language-neutral IR (`api.json`, ADR-0006 §5 "versioned `api.json`"). Every generator reads
//! only this model; the WIT front end ([`crate::front`]) is the only code that knows wit-parser, so a
//! KDL front end could replace it (ADR-0006 Decision, §9 fail path) without touching generators.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::tags::Tags;

/// IR format version written into `api.json`; bump on any incompatible IR change.
pub const IR_FORMAT: u32 = 1;

/// The whole API: every loaded package, in dependency order.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Api {
    pub format: u32,
    pub packages: Vec<Package>,
}

/// Feature gate of an item (WIT `@since` / `@unstable` / `@deprecated`, W02, W09).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gate", rename_all = "kebab-case")]
pub enum Gate {
    #[default]
    None,
    Stable {
        since: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deprecated: Option<String>,
    },
    Unstable {
        feature: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deprecated: Option<String>,
    },
}

impl Gate {
    pub fn is_none(&self) -> bool {
        matches!(self, Gate::None)
    }
    pub fn since(&self) -> Option<&str> {
        match self {
            Gate::Stable { since, .. } => Some(since),
            _ => None,
        }
    }
    pub fn deprecated(&self) -> Option<&str> {
        match self {
            Gate::Stable { deprecated, .. } | Gate::Unstable { deprecated, .. } => {
                deprecated.as_deref()
            }
            Gate::None => None,
        }
    }
    pub fn unstable_feature(&self) -> Option<&str> {
        match self {
            Gate::Unstable { feature, .. } => Some(feature),
            _ => None,
        }
    }
    /// Short text for docs and comments.
    pub fn describe(&self) -> String {
        let mut s = match self {
            Gate::None => "ungated".to_string(),
            Gate::Stable { since, .. } => format!("since {since}"),
            Gate::Unstable { feature, .. } => format!("unstable (feature `{feature}`)"),
        };
        if let Some(d) = self.deprecated() {
            s.push_str(&format!(", deprecated since {d}"));
        }
        s
    }
}

/// A WIT package.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Package {
    /// `namespace:name`, without version.
    pub name: String,
    pub namespace: String,
    /// The name part (`types` for `vn:types`).
    pub short: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    /// True for `vn:*` packages (one version train, every item gated).
    pub framework: bool,
    /// True if the package was loaded only as a dependency (not generated).
    #[serde(default)]
    pub external: bool,
    pub interfaces: Vec<Interface>,
    pub worlds: Vec<World>,
}

/// A WIT interface: the capability unit (ADR-0006 §1).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    /// `namespace:package/interface`.
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    #[serde(default, skip_serializing_if = "Gate::is_none")]
    pub gate: Gate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<Use>,
    pub types: Vec<TypeDef>,
    pub functions: Vec<Function>,
    /// Sides whose world imports or exports this interface (`client`, `sim`, `service`, `shared`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sides: BTreeSet<String>,
    /// How worlds bind it: `import` (host API), `export` (script dispatch), or empty (resource schemas).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
}

impl Interface {
    /// Capability id (ADR-0006 §1: `@vn capability=<id>`, default the interface name).
    pub fn capability(&self) -> &str {
        self.tags.value("capability").unwrap_or(&self.name)
    }
    /// Script-facing namespace (camelCase), or `None` for `@vn root` interfaces.
    pub fn namespace(&self) -> Option<String> {
        if self.tags.has("root") {
            None
        } else {
            Some(crate::names::camel(
                self.tags.value("namespace").unwrap_or(&self.name),
            ))
        }
    }
    pub fn is_server_only(&self) -> bool {
        self.tags.has("server-only")
    }
    pub fn find_type(&self, name: &str) -> Option<&TypeDef> {
        self.types.iter().find(|t| t.name == name)
    }
    pub fn find_function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }
}

/// A `use` of a type from another interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Use {
    /// Local name (differs from `target.name` under `use x.{a as b}`).
    pub name: String,
    pub target: TypeRef,
}

/// A reference to a named type: the defining interface path plus the type name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TypeRef {
    pub iface: String,
    pub name: String,
}

impl TypeRef {
    /// `vn:types/core.entity-id`.
    pub fn path(&self) -> String {
        format!("{}.{}", self.iface, self.name)
    }
}

/// A named type definition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TypeDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    #[serde(default, skip_serializing_if = "Gate::is_none")]
    pub gate: Gate,
    pub kind: TypeKind,
}

/// The shape of a named type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TypeKind {
    Alias { target: Ty },
    Record { fields: Vec<Field> },
    Variant { cases: Vec<Case> },
    Enum { cases: Vec<EnumCase> },
    Flags { flags: Vec<EnumCase> },
    Resource { methods: Vec<Function> },
}

impl TypeKind {
    pub fn word(&self) -> &'static str {
        match self {
            TypeKind::Alias { .. } => "type",
            TypeKind::Record { .. } => "record",
            TypeKind::Variant { .. } => "variant",
            TypeKind::Enum { .. } => "enum",
            TypeKind::Flags { .. } => "flags",
            TypeKind::Resource { .. } => "resource",
        }
    }
}

/// A record field.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    pub ty: Ty,
}

/// A variant case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ty: Option<Ty>,
}

/// An enum case or a flag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumCase {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
}

/// A type expression.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum Ty {
    Bool,
    U8,
    U16,
    U32,
    U64,
    S8,
    S16,
    S32,
    S64,
    F32,
    F64,
    Char,
    String,
    List {
        elem: Box<Ty>,
    },
    Option {
        inner: Box<Ty>,
    },
    Result {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ok: Option<Box<Ty>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        err: Option<Box<Ty>>,
    },
    Tuple {
        items: Vec<Ty>,
    },
    Named {
        r#ref: TypeRef,
    },
    Own {
        r#ref: TypeRef,
    },
    Borrow {
        r#ref: TypeRef,
    },
    /// A WIT construct outside the profile (map, future, stream, fixed-length list, error-context).
    Unsupported {
        what: String,
    },
}

impl Ty {
    pub fn named(iface: &str, name: &str) -> Ty {
        Ty::Named {
            r#ref: TypeRef {
                iface: iface.to_string(),
                name: name.to_string(),
            },
        }
    }
    pub fn is_int(&self) -> bool {
        matches!(
            self,
            Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::S8 | Ty::S16 | Ty::S32 | Ty::S64
        )
    }
    pub fn is_float(&self) -> bool {
        matches!(self, Ty::F32 | Ty::F64)
    }
    pub fn is_64(&self) -> bool {
        matches!(self, Ty::U64 | Ty::S64)
    }
    pub fn is_bytes(&self) -> bool {
        matches!(self, Ty::List { elem } if **elem == Ty::U8)
    }
    /// Canonical WIT-like text, used by the lock file, the diff and the schema hash.
    pub fn canonical(&self) -> String {
        match self {
            Ty::Bool => "bool".into(),
            Ty::U8 => "u8".into(),
            Ty::U16 => "u16".into(),
            Ty::U32 => "u32".into(),
            Ty::U64 => "u64".into(),
            Ty::S8 => "s8".into(),
            Ty::S16 => "s16".into(),
            Ty::S32 => "s32".into(),
            Ty::S64 => "s64".into(),
            Ty::F32 => "f32".into(),
            Ty::F64 => "f64".into(),
            Ty::Char => "char".into(),
            Ty::String => "string".into(),
            Ty::List { elem } => format!("list<{}>", elem.canonical()),
            Ty::Option { inner } => format!("option<{}>", inner.canonical()),
            Ty::Result { ok, err } => {
                let o = ok.as_ref().map_or("_".to_string(), |t| t.canonical());
                let e = err.as_ref().map_or("_".to_string(), |t| t.canonical());
                format!("result<{o}, {e}>")
            }
            Ty::Tuple { items } => {
                format!(
                    "tuple<{}>",
                    items
                        .iter()
                        .map(Ty::canonical)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            Ty::Named { r#ref } => r#ref.path(),
            Ty::Own { r#ref } => format!("own<{}>", r#ref.path()),
            Ty::Borrow { r#ref } => format!("borrow<{}>", r#ref.path()),
            Ty::Unsupported { what } => format!("unsupported<{what}>"),
        }
    }
    /// Visit this type and every nested type expression.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Ty)) {
        f(self);
        match self {
            Ty::List { elem } => elem.walk(f),
            Ty::Option { inner } => inner.walk(f),
            Ty::Result { ok, err } => {
                if let Some(t) = ok {
                    t.walk(f);
                }
                if let Some(t) = err {
                    t.walk(f);
                }
            }
            Ty::Tuple { items } => items.iter().for_each(|t| t.walk(f)),
            _ => {}
        }
    }
}

/// How a function is bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FnKind {
    #[default]
    Free,
    Method,
    Static,
    Constructor,
}

impl FnKind {
    fn is_free(&self) -> bool {
        matches!(self, FnKind::Free)
    }
}

/// A function or resource method.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Function {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    #[serde(default, skip_serializing_if = "Gate::is_none")]
    pub gate: Gate,
    #[serde(default, skip_serializing_if = "FnKind::is_free")]
    pub kind: FnKind,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_async: bool,
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Ty>,
}

impl Function {
    pub fn param(&self, name: &str) -> Option<&Param> {
        self.params.iter().find(|p| p.name == name)
    }
    /// The function's `result<T, E>` error type if it returns one.
    pub fn error_ty(&self) -> Option<&Ty> {
        match &self.result {
            Some(Ty::Result { err, .. }) => err.as_deref(),
            _ => None,
        }
    }
    pub fn returns_result(&self) -> bool {
        matches!(self.result, Some(Ty::Result { .. }))
    }
    /// `@vn errors=value`: results as values instead of throws (ADR-0006 §1).
    pub fn errors_as_values(&self) -> bool {
        self.tags.value("errors") == Some("value")
    }
    /// `@vn handler=<param>:<iface>.<fn>` parsed as (param, iface, fn).
    pub fn handler(&self) -> Option<(&str, &str, &str)> {
        let v = self.tags.value("handler")?;
        let (param, target) = v.split_once(':')?;
        let (iface, func) = target.rsplit_once('.')?;
        Some((param, iface, func))
    }
}

/// A function parameter (WIT parameters carry no docs, so their tags come from
/// `/// @vn param=<name> ...` lines on the function).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub ty: Ty,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
}

/// A WIT world: a side (`vn:api/client|sim|service|shared`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct World {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub docs: String,
    #[serde(default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    #[serde(default, skip_serializing_if = "Gate::is_none")]
    pub gate: Gate,
    pub imports: Vec<WorldItem>,
    pub exports: Vec<WorldItem>,
}

/// An interface a world imports or exports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldItem {
    pub iface: String,
    #[serde(default, skip_serializing_if = "Gate::is_none")]
    pub gate: Gate,
    /// True if wit-parser added it while elaborating the world (a dependency of another item).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub implicit: bool,
}

/// Lookup tables over an [`Api`].
pub struct Index<'a> {
    pub api: &'a Api,
    ifaces: BTreeMap<&'a str, (&'a Package, &'a Interface)>,
}

impl<'a> Index<'a> {
    pub fn new(api: &'a Api) -> Index<'a> {
        let mut ifaces = BTreeMap::new();
        for p in &api.packages {
            for i in &p.interfaces {
                ifaces.insert(i.path.as_str(), (p, i));
            }
        }
        Index { api, ifaces }
    }
    pub fn iface(&self, path: &str) -> Option<&'a Interface> {
        self.ifaces.get(path).map(|(_, i)| *i)
    }
    pub fn package_of(&self, iface_path: &str) -> Option<&'a Package> {
        self.ifaces.get(iface_path).map(|(p, _)| *p)
    }
    pub fn ty(&self, r: &TypeRef) -> Option<&'a TypeDef> {
        self.iface(&r.iface)?.find_type(&r.name)
    }
    /// Resolve `pkg/iface.type` text.
    pub fn ty_path(&self, path: &str) -> Option<(&'a Interface, &'a TypeDef)> {
        let (iface, name) = path.rsplit_once('.')?;
        let i = self.iface(iface)?;
        Some((i, i.find_type(name)?))
    }
    /// Follow alias chains to the first non-alias type, with the alias tags met on the way
    /// (outermost first). Bounded, so a cycle cannot hang.
    pub fn unalias(&self, ty: &'a Ty) -> (&'a Ty, Vec<&'a TypeDef>) {
        let mut cur = ty;
        let mut seen = Vec::new();
        for _ in 0..32 {
            let Ty::Named { r#ref } = cur else { break };
            let Some(def) = self.ty(r#ref) else { break };
            let TypeKind::Alias { target } = &def.kind else {
                break;
            };
            seen.push(def);
            cur = target;
        }
        (cur, seen)
    }
    pub fn world(&self, path: &str) -> Option<&'a World> {
        self.api
            .packages
            .iter()
            .flat_map(|p| p.worlds.iter())
            .find(|w| w.path == path)
    }
    pub fn interfaces(&self) -> impl Iterator<Item = (&'a Package, &'a Interface)> + '_ {
        self.ifaces.values().copied()
    }
}

impl Api {
    pub fn package(&self, name: &str) -> Option<&Package> {
        self.packages.iter().find(|p| p.name == name)
    }
    /// Serialize as pretty, stable JSON (`api.json`).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }
    pub fn from_json(s: &str) -> Result<Api, serde_json::Error> {
        serde_json::from_str(s)
    }
}
