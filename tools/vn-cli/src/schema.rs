// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a resource's WIT schema compiles into inside its bundle (ADR-0006 §5 `@gen/<resource>`; contracts §5.3 P1):
//!
//! - `<side>/gen/<resource>.luau`: the generated glue of the resource's own package (schema values for its events,
//!   components and state records), the module `require("@gen/<resource>")` loads on every side;
//! - `events.json` (`vn_runtime_core::declared`, format `vn-events/1` `[INVENTED]`): every `@vn net-event` record with
//!   its direction, rate, burst, size and field validators, which the server's executors, the gateway and the client
//!   core read so they all validate the same declarations;
//! - `schema.json` (`vn_idl::bundle`, format `vn-schema/1` `[INVENTED]`; ADR-0006 revision 4.2): the package's IR
//!   fragment with its service declarations (`callers`, `mutating`, `fenced`, `receipt=`, `receipt-bind`), argument
//!   types and tags and record ordinals, from which the service runtime reads declarations and validators. It retires
//!   the interim `services.json`. [`check_services`] holds it against the manifest's `[sides.service.<name>]` tables.
//!
//! Field types the runtime's validators cannot express yet (vectors, variants, tuples, flags, 64-bit integers outside
//! the safe range without `range=`) are refused here with a build error naming the field, rather than shipped
//! unvalidated.

use vn_idl::bundle::{Placement as WitPlacement, SchemaFile};
use vn_idl::codegen::model::{Constraints, Grants, effective};
use vn_idl::ir::{Api, Index, Interface, Package, Ty, TypeDef, TypeKind};
use vn_runtime_core::manifest::{Manifest, Placement};
use vn_runtime_core::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};

/// Largest safe integer (2^53 − 1).
const SAFE_INT: i128 = 9_007_199_254_740_991;
/// Deepest field type the build walks (matches `vn_runtime_core::declared::MAX_TYPE_DEPTH`).
const MAX_DEPTH: usize = vn_runtime_core::declared::MAX_TYPE_DEPTH;

/// The compiled schema of one resource.
#[derive(Debug, Clone, PartialEq)]
pub struct SchemaOut {
    /// The module id (`<ns>-<name>`, equal to the resource name).
    pub module: String,
    /// The `gen/<module>.luau` glue.
    pub glue: String,
    /// The declared net events, in WIT order.
    pub events: Vec<EventSchema>,
    /// `schema.json`: the package's IR fragment and its service declarations.
    pub schema: SchemaFile,
}

impl SchemaOut {
    /// The bundle path of the glue inside a side tree.
    pub fn glue_path(&self) -> String {
        format!("gen/{}.luau", self.module)
    }
}

/// Compiles the resource's own package of `api` (already loaded and linted by [`crate::typings`]).
pub fn compile(api: &Api, grants: &Grants) -> Result<Option<SchemaOut>, String> {
    let own: Vec<&Package> = api
        .packages
        .iter()
        .filter(|p| !p.framework && !p.external)
        .collect();
    let p = match own.as_slice() {
        [] => return Ok(None),
        [p] => *p,
        _ => return Err("a resource schema declares exactly one package".into()),
    };
    let module = vn_idl::names::package_module_id(&p.name);
    let want = format!("luau/gen/{module}.luau");
    let glue = vn_idl::codegen::luau::generate_with(api, grants)
        .into_iter()
        .find(|(path, _)| *path == want)
        .map(|(_, text)| text)
        .ok_or_else(|| format!("vn-idl produced no {want}"))?;
    let index = Index::new(api);
    let mut events = Vec::new();
    for i in &p.interfaces {
        for t in &i.types {
            if t.tags.has("net-event") {
                events.push(event(&index, i, t)?);
            }
        }
    }
    let schema = vn_idl::schema_file(api, &p.name).map_err(|e| format!("schema.json: {e}"))?;
    Ok(Some(SchemaOut {
        module,
        glue,
        events,
        schema,
    }))
}

/// The manifest's service sides against the schema's `@vn service` interfaces (the declarations the service runtime
/// reads from `schema.json`): the same names, and the same placement and key kind where the WIT states them. Every
/// finding is a build error: a service side without declarations cannot be served.
pub fn check_services(manifest: &Manifest, schema: Option<&SchemaFile>) -> Vec<String> {
    let mut errors = Vec::new();
    let decls = schema.map(SchemaFile::services).unwrap_or_default();
    for (name, side) in &manifest.services {
        let Some(d) = decls.iter().find(|d| d.name == *name) else {
            errors.push(match schema {
                Some(_) => format!(
                    "[sides.service.{name}] has no `@vn service` interface `{name}` in the schema; its methods \
                     (callers, mutating, fenced, receipt=) are declared there (ADR-0006 revision 4.2)"
                ),
                None => format!(
                    "[sides.service.{name}] needs a schema: declare a `@vn service` interface `{name}` with its methods \
                     (callers, mutating, fenced, receipt=) and name the file in the manifest's `schema`"
                ),
            });
            continue;
        };
        match (&d.placement, &side.placement) {
            (WitPlacement::Unspecified, _) | (WitPlacement::Singleton, Placement::Singleton) => {}
            (WitPlacement::Keyed { key }, Placement::Keyed { key: kind }) => {
                let base = key.as_ref().and_then(|r| {
                    schema.and_then(|s| {
                        let ix = Index::new(&s.api);
                        let def = ix.ty(r)?;
                        Some(match &def.kind {
                            TypeKind::Alias { target } => ix.unalias(target).0.clone(),
                            _ => Ty::Named { r#ref: r.clone() },
                        })
                    })
                });
                let wit_kind = match &base {
                    Some(Ty::String) => Some("string"),
                    Some(t) if t.is_int() => Some("safe-int"),
                    Some(_) => None,
                    // An unresolved `key=` is a lint error already reported.
                    None => Some(kind.as_str()),
                };
                if wit_kind != Some(kind.as_str()) {
                    errors.push(format!(
                        "[sides.service.{name}] key = \"{kind}\" but `{}` is keyed by {}",
                        d.interface,
                        base.as_ref().map_or_else(|| "?".to_owned(), Ty::canonical)
                    ));
                }
            }
            (w, m) => errors.push(format!(
                "[sides.service.{name}] placement is {} but `{}` declares {}",
                match m {
                    Placement::Singleton => "singleton",
                    Placement::Keyed { .. } => "keyed",
                },
                d.interface,
                match w {
                    WitPlacement::Singleton => "placement=singleton",
                    _ => "placement=keyed",
                }
            )),
        }
    }
    for d in &decls {
        if !manifest.services.contains_key(&d.name) {
            errors.push(format!(
                "`{}` is a `@vn service` but the manifest has no [sides.service.{}]",
                d.interface, d.name
            ));
        }
    }
    errors
}

fn parse_rate(s: &str) -> Option<u32> {
    s.strip_suffix("/s")?.parse().ok()
}

fn event(index: &Index<'_>, i: &Interface, t: &TypeDef) -> Result<EventSchema, String> {
    let name = format!("{}.{}", i.path, t.name);
    let at = |why: String| format!("{name}: {why}");
    let dir_s = t.tags.value("dir").ok_or_else(|| at("no dir=".into()))?;
    let dir = vn_runtime_core::declared::parse_dir(dir_s)
        .filter(|d| *d != Direction::Local)
        .ok_or_else(|| at(format!("unknown dir={dir_s}")))?;
    let rate = match t.tags.value("rate") {
        Some(r) => parse_rate(r).ok_or_else(|| at(format!("rate={r} is not <n>/s")))?,
        None => 0,
    };
    let burst = match t.tags.value("burst") {
        Some(b) => b
            .parse()
            .map_err(|_| at(format!("burst={b} is not a count")))?,
        None => 0,
    };
    let max_bytes = t
        .tags
        .value("max-bytes")
        .ok_or_else(|| at("no max-bytes=".into()))?
        .parse::<usize>()
        .map_err(|_| at("max-bytes is not a count".into()))?;
    let TypeKind::Record { fields } = &t.kind else {
        return Err(at("a net-event is a record".into()));
    };
    let mut out = Vec::with_capacity(fields.len());
    for f in fields {
        let ty = field_type(index, &f.ty, &f.tags, 0)
            .map_err(|e| at(format!("field {}: {e}", f.name)))?;
        out.push(Field::new(&vn_idl::names::camel(&f.name), ty));
    }
    let record = RecordSchema::new(&t.name, out);
    let mut e = EventSchema::new(&name, dir, rate, burst, max_bytes, record)
        .map_err(|e| at(e.to_string()))?;
    if t.tags.has("attest") {
        let audience = t
            .tags
            .value("audience")
            .ok_or_else(|| at("attest needs audience=".into()))?;
        e = e.with_attest(audience).map_err(|e| at(e.to_string()))?;
    }
    Ok(e)
}

fn int_range(base: &Ty, cons: &Constraints, aliases: &[&TypeDef]) -> (i64, i64) {
    let (mut lo, mut hi): (i128, i128) = match base {
        Ty::U8 => (0, 255),
        Ty::U16 => (0, 65_535),
        Ty::U32 => (0, 4_294_967_295),
        Ty::S8 => (-128, 127),
        Ty::S16 => (-32_768, 32_767),
        Ty::S32 => (-2_147_483_648, 2_147_483_647),
        _ => (-SAFE_INT, SAFE_INT),
    };
    if aliases.iter().any(|a| a.tags.has("entity-id")) {
        lo = lo.max(1);
    }
    if let Some(r) = cons.range() {
        #[allow(clippy::cast_possible_truncation)]
        let (rl, rh) = (r.min.ceil() as i128, r.max.floor() as i128);
        lo = lo.max(rl);
        hi = hi.min(rh);
    }
    lo = lo.max(-SAFE_INT);
    hi = hi.min(SAFE_INT);
    (
        i64::try_from(lo).unwrap_or(i64::MIN),
        i64::try_from(hi).unwrap_or(i64::MAX),
    )
}

fn field_type(
    index: &Index<'_>,
    ty: &Ty,
    tags: &vn_idl::tags::Tags,
    depth: usize,
) -> Result<FieldType, String> {
    if depth > MAX_DEPTH {
        return Err("types nest too deep".into());
    }
    // Ids are recognised by their alias before unaliasing (they are safe-int aliases of u64).
    if let Ty::Named { r#ref } = ty
        && r#ref.iface == "vn:types/core"
    {
        match r#ref.name.as_str() {
            "entity-id" => return Ok(FieldType::EntityId),
            "player-id" => return Ok(FieldType::PlayerId),
            _ => {}
        }
    }
    let (base, cons, aliases) = effective(index, ty, tags);
    let len = |what: &str| {
        cons.max_len
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("{what} needs max-len="))
    };
    let d = depth.saturating_add(1);
    Ok(match base {
        Ty::Bool => FieldType::Bool,
        t if t.is_int() => {
            let (min, max) = int_range(t, &cons, &aliases);
            FieldType::Int { min, max }
        }
        Ty::F32 | Ty::F64 => {
            let r = cons.range();
            FieldType::Number {
                min: r.map(|r| r.min),
                max: r.map(|r| r.max),
                allow_nonfinite: cons.allow_nonfinite,
            }
        }
        Ty::String => FieldType::String {
            max_len: len("string")?,
        },
        Ty::List { elem } if **elem == Ty::U8 => FieldType::Bytes {
            max_len: len("list<u8>")?,
        },
        Ty::List { elem } => FieldType::List {
            elem: Box::new(field_type(index, elem, &vn_idl::tags::EMPTY_TAGS, d)?),
            max_len: len("list")?,
        },
        Ty::Option { inner } => FieldType::Optional(Box::new(field_type(index, inner, tags, d)?)),
        Ty::Named { r#ref } => {
            let def = index
                .ty(r#ref)
                .ok_or_else(|| format!("unknown type {}", r#ref.path()))?;
            if def.tags.has("native-type") {
                // `vec3` and friends marshal as VM-native values (a Luau `vector`), not records.
                return Err(format!(
                    "{} is a native type with no runtime validator yet (TODO(M2-idl))",
                    r#ref.path()
                ));
            }
            match &def.kind {
                TypeKind::Enum { cases } => {
                    FieldType::Enum(cases.iter().map(|c| c.name.clone()).collect())
                }
                TypeKind::Record { fields } => {
                    let mut out = Vec::with_capacity(fields.len());
                    for f in fields {
                        out.push(Field::new(
                            &vn_idl::names::camel(&f.name),
                            field_type(index, &f.ty, &f.tags, d)?,
                        ));
                    }
                    FieldType::Record(RecordSchema::new(&def.name, out))
                }
                k => {
                    return Err(format!(
                        "{} ({}) has no runtime validator yet (TODO(M2-idl))",
                        r#ref.path(),
                        k.word()
                    ));
                }
            }
        }
        other => {
            return Err(format!(
                "{} has no runtime validator yet (TODO(M2-idl))",
                other.canonical()
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(wit: &str) -> Api {
        let sdk = crate::sdk::Sdk::locate(None).unwrap();
        let mut sources = vn_idl::front::read_dir(&sdk.api_dir(), "api", false).unwrap();
        sources.push(vn_idl::front::Source {
            name: "resource/schema.wit".into(),
            text: wit.to_owned(),
            external: false,
        });
        vn_idl::front::load(&sources).unwrap().api
    }

    #[test]
    fn net_events_compile_to_runtime_declarations_and_glue() {
        let a = api(
            "package acme:app@0.1.0;\ninterface types {\n  use vn:types/core@0.1.1.{player-id};\n\
             /// @vn net-event dir=client->sim rate=2/s burst=4 max-bytes=64\n  record say {\n    /// @vn max-len=40\n    text: string,\n\
                 /// @vn range=0..3\n    pick: u8,\n  }\n\
             /// @vn net-event dir=sim->client max-bytes=96\n  record line {\n    who: player-id,\n    loud: option<bool>,\n  }\n\
             /// @vn component replicate=none persist=false max-bytes=16 space-change=keep\n  record tag {\n    /// @vn range=0..9\n    n: u8,\n  }\n}\n",
        );
        let out = compile(&a, &Grants::all()).unwrap().unwrap();
        assert_eq!(out.module, "acme-app");
        assert!(
            out.glue
                .contains("prelude.schema(\"acme:app/types.say\", \"net-event\")")
        );
        assert!(out.glue.contains("\"component\""));
        assert_eq!(out.events.len(), 2, "components are not net events");
        let say = &out.events[0];
        assert_eq!(say.name, "acme:app/types.say");
        assert_eq!(say.dir, Direction::ClientToSim);
        assert_eq!((say.rate_per_s, say.burst, say.max_bytes), (2, 4, 64));
        assert_eq!(
            say.record.fields,
            vec![
                Field::new("text", FieldType::String { max_len: 40 }),
                Field::new("pick", FieldType::Int { min: 0, max: 3 }),
            ]
        );
        let line = &out.events[1];
        assert_eq!(line.dir, Direction::SimToClient);
        assert_eq!(
            line.record.fields,
            vec![
                Field::new("who", FieldType::PlayerId),
                Field::new("loud", FieldType::Optional(Box::new(FieldType::Bool))),
            ]
        );
        // The declarations survive the bundle file format.
        let j = vn_runtime_core::declared::to_json(&out.events).unwrap();
        assert_eq!(
            vn_runtime_core::declared::parse(j.as_bytes()).unwrap(),
            out.events
        );
    }

    /// A manifest with the service sides `services` (`name`, `placement`, `key`).
    fn manifest(services: &[(&str, &str, Option<&str>)]) -> Manifest {
        let mut t = String::from(
            "[resource]\nname = \"acme-app\"\nversion = \"0.1.0\"\napi = \"0.1\"\nschema = \"schema.wit\"\n\
             [sides.sim]\nentry = \"src/sim/main.luau\"\n",
        );
        for (name, placement, key) in services {
            t.push_str(&format!(
                "[sides.service.{name}]\nentry = \"src/service/{name}.luau\"\nplacement = \"{placement}\"\n"
            ));
            if let Some(k) = key {
                t.push_str(&format!("key = \"{k}\"\n"));
            }
        }
        Manifest::parse(&t).unwrap()
    }

    const SERVICES: &str = "package acme:app@0.1.0;\n\
         /// @vn service placement=keyed key=order-id\ninterface orders {\n  /// @vn max-len=32\n  type order-id = string;\n\
           /// @vn mutating callers=self-sim,dependents\n  /// @vn param=n range=1..9\n  place: async func(id: order-id, n: u8);\n\
           /// @vn callers=self\n  peek: async func(id: order-id) -> u8;\n}\n\
         /// @vn service placement=singleton\ninterface clock {\n  /// @vn callers=any-resource\n  now: async func() -> u32;\n}\n";

    #[test]
    fn schema_json_carries_the_service_declarations() {
        let a = api(SERVICES);
        let out = compile(&a, &Grants::all()).unwrap().unwrap();
        let file = &out.schema;
        assert_eq!(file.package, "acme:app");
        let decls = file.services();
        let names: Vec<&str> = decls.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["orders", "clock"]);
        let place = &decls[0].methods[0];
        assert_eq!(place.path, "acme:app/orders#place");
        assert_eq!(place.callers, vec!["self-sim", "dependents"]);
        assert!(place.mutating && !place.fenced);
        // The file the bundle carries reads back to the same declarations.
        let back = SchemaFile::parse(file.to_json().unwrap().as_bytes()).unwrap();
        assert_eq!(back.services(), decls);
        let ok = manifest(&[
            ("orders", "keyed", Some("string")),
            ("clock", "singleton", None),
        ]);
        assert_eq!(check_services(&ok, Some(file)), Vec::<String>::new());
    }

    #[test]
    fn service_sides_must_match_their_declarations() {
        let a = api(SERVICES);
        let file = compile(&a, &Grants::all()).unwrap().unwrap().schema;
        let one = |m: &Manifest, schema: Option<&SchemaFile>, want: &str| {
            let e = check_services(m, schema);
            assert!(e.iter().any(|x| x.contains(want)), "{want}: {e:?}");
        };
        // A WIT service the manifest lacks, and a manifest service the WIT lacks.
        one(
            &manifest(&[("orders", "keyed", Some("string"))]),
            Some(&file),
            "`acme:app/clock` is a `@vn service` but the manifest has no [sides.service.clock]",
        );
        one(
            &manifest(&[
                ("orders", "keyed", Some("string")),
                ("clock", "singleton", None),
                ("extra", "singleton", None),
            ]),
            Some(&file),
            "[sides.service.extra] has no `@vn service` interface `extra`",
        );
        // Service sides without a schema have no declarations.
        one(
            &manifest(&[("clock", "singleton", None)]),
            None,
            "[sides.service.clock] needs a schema",
        );
        // Placement and key kind.
        one(
            &manifest(&[("orders", "singleton", None), ("clock", "singleton", None)]),
            Some(&file),
            "[sides.service.orders] placement is singleton but `acme:app/orders` declares placement=keyed",
        );
        one(
            &manifest(&[
                ("orders", "keyed", Some("safe-int")),
                ("clock", "singleton", None),
            ]),
            Some(&file),
            "[sides.service.orders] key = \"safe-int\" but `acme:app/orders` is keyed by string",
        );
        // No services anywhere: nothing to check.
        assert!(check_services(&manifest(&[]), None).is_empty());
    }

    #[test]
    fn unsupported_event_fields_are_build_errors() {
        let a = api(
            "package acme:app@0.1.0;\ninterface types {\n  use vn:types/core@0.1.1.{vec3};\n\
             /// @vn net-event dir=sim->client max-bytes=96\n  record at {\n    pos: vec3,\n  }\n}\n",
        );
        let e = compile(&a, &Grants::all()).unwrap_err();
        assert!(e.contains("acme:app/types.at: field pos"), "{e}");
    }
}
