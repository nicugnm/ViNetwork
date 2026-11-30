// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a resource's WIT schema compiles into inside its bundle (ADR-0006 §5 `@gen/<resource>`; contracts §5.3 P1):
//!
//! - `<side>/gen/<resource>.luau`: the generated glue of the resource's own package (schema values for its events,
//!   components and state records), the module `require("@gen/<resource>")` loads on every side;
//! - `events.json` (`vn_runtime_core::declared`, format `vn-events/1` `[INVENTED]`): every `@vn net-event` record with
//!   its direction, rate, burst, size and field validators, which the server's executors, the gateway and the client
//!   core read so they all validate the same declarations.
//!
//! Field types the runtime's validators cannot express yet (vectors, variants, tuples, flags, 64-bit integers outside
//! the safe range without `range=`) are refused here with a build error naming the field, rather than shipped
//! unvalidated.

use vn_idl::codegen::model::{Constraints, Grants, effective};
use vn_idl::ir::{Api, Index, Interface, Package, Ty, TypeDef, TypeKind};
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
    Ok(Some(SchemaOut {
        module,
        glue,
        events,
    }))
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
            "package acme:app@0.1.0;\ninterface types {\n  use vn:types/core@0.1.0.{player-id};\n\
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

    #[test]
    fn unsupported_event_fields_are_build_errors() {
        let a = api(
            "package acme:app@0.1.0;\ninterface types {\n  use vn:types/core@0.1.0.{vec3};\n\
             /// @vn net-event dir=sim->client max-bytes=96\n  record at {\n    pos: vec3,\n  }\n}\n",
        );
        let e = compile(&a, &Grants::all()).unwrap_err();
        assert!(e.contains("acme:app/types.at: field pos"), "{e}");
    }
}
