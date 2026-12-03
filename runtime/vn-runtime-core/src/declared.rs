// SPDX-License-Identifier: MIT OR Apache-2.0
//! A resource's declared net events as they ship inside its bundle: `events.json` (format `vn-events/1`,
//! `[INVENTED]` until `spec/runtime.md` names one).
//!
//! `vn build` compiles the resource's WIT schema (every `@vn net-event` record) into this file, so the server's
//! executors, the gateway and the client core all validate the same declarations ([`crate::executor::LoadRequest`]
//! `events`). The file is part of the bundle record, so it is covered by the bundle digest, the operator signature and
//! the asset manifest like every other file. TODO(M2-idl): replace with the IDL's compiled schema once `vn build` passes
//! the resource IR to the runtime.
//!
//! ```json
//! {"format":"vn-events/1","events":[{"name":"acme:shop/types.buy","dir":"client->sim","rate":1,"burst":3,
//!   "max_bytes":64,"attest":null,"record":{"name":"buy","fields":[{"name":"item","ty":{"int":{"min":0,"max":9}}}]}}]}
//! ```
//!
//! Field types: `"bool"`, `"entity-id"`, `"player-id"`, `{"number":{"min","max","allow_nonfinite"}}`,
//! `{"int":{"min","max"}}`, `{"string":{"max_len"}}`, `{"bytes":{"max_len"}}`, `{"enum":[...]}`,
//! `{"list":{"elem","max_len"}}`, `{"optional":<type>}`, `{"record":{"name","fields"}}`.
//!
//! The file is untrusted input (it arrives with downloaded assets on clients): the parser is bounded (size, count,
//! nesting) and every event passes [`EventSchema::new`]'s lint rules again.

use serde::{Deserialize, Serialize};

use crate::schema::{Direction, EventSchema, Field, FieldType, RecordSchema};

/// The file name inside a bundle (and inside a client resource's assets).
pub const EVENTS_FILE: &str = "events.json";
/// The format tag.
pub const FORMAT: &str = "vn-events/1";
/// Largest file read `[INVENTED]`.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// Most events per resource `[INVENTED]`.
pub const MAX_EVENTS: usize = 256;
/// Deepest field-type nesting `[INVENTED]`.
pub const MAX_TYPE_DEPTH: usize = 8;
/// Most fields per record `[INVENTED]`.
pub const MAX_FIELDS: usize = 64;

/// Why a declaration file was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{EVENTS_FILE}: {0}")]
pub struct DeclaredError(pub String);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    events: Vec<Event>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    name: String,
    dir: String,
    rate: u32,
    burst: u32,
    max_bytes: usize,
    attest: Option<String>,
    record: Record,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    name: String,
    fields: Vec<FieldOut>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldOut {
    name: String,
    ty: Ty,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Ty {
    Bool,
    EntityId,
    PlayerId,
    Number {
        min: Option<f64>,
        max: Option<f64>,
        allow_nonfinite: bool,
    },
    Int {
        min: i64,
        max: i64,
    },
    String {
        max_len: usize,
    },
    Bytes {
        max_len: usize,
    },
    Enum(Vec<String>),
    List {
        elem: Box<Ty>,
        max_len: usize,
    },
    Optional(Box<Ty>),
    Record(Record),
}

/// The spelling of a direction in the file (the WIT `dir=` value; local events are not declared here).
pub const fn dir_name(d: Direction) -> &'static str {
    match d {
        Direction::ClientToSim => "client->sim",
        Direction::ClientToService => "client->service",
        Direction::SimToClient => "sim->client",
        Direction::ServiceToClient => "service->client",
        Direction::Local => "local",
    }
}

/// Parses a WIT `dir=` value.
pub fn parse_dir(s: &str) -> Option<Direction> {
    Some(match s {
        "client->sim" => Direction::ClientToSim,
        "client->service" => Direction::ClientToService,
        "sim->client" => Direction::SimToClient,
        "service->client" => Direction::ServiceToClient,
        "local" => Direction::Local,
        _ => return None,
    })
}

fn ty_out(t: &FieldType, depth: usize) -> Result<Ty, DeclaredError> {
    if depth > MAX_TYPE_DEPTH {
        return Err(DeclaredError("field types nest too deep".into()));
    }
    let d = depth.saturating_add(1);
    Ok(match t {
        FieldType::Bool => Ty::Bool,
        FieldType::EntityId => Ty::EntityId,
        FieldType::PlayerId => Ty::PlayerId,
        FieldType::Number {
            min,
            max,
            allow_nonfinite,
        } => Ty::Number {
            min: *min,
            max: *max,
            allow_nonfinite: *allow_nonfinite,
        },
        FieldType::Int { min, max } => Ty::Int {
            min: *min,
            max: *max,
        },
        FieldType::String { max_len } => Ty::String { max_len: *max_len },
        FieldType::Bytes { max_len } => Ty::Bytes { max_len: *max_len },
        FieldType::Enum(c) => Ty::Enum(c.clone()),
        FieldType::List { elem, max_len } => Ty::List {
            elem: Box::new(ty_out(elem, d)?),
            max_len: *max_len,
        },
        FieldType::Optional(i) => Ty::Optional(Box::new(ty_out(i, d)?)),
        FieldType::Record(r) => Ty::Record(record_out(r, d)?),
    })
}

fn record_out(r: &RecordSchema, depth: usize) -> Result<Record, DeclaredError> {
    Ok(Record {
        name: r.name.clone(),
        fields: r
            .fields
            .iter()
            .map(|f| {
                Ok(FieldOut {
                    name: f.name.clone(),
                    ty: ty_out(&f.ty, depth)?,
                })
            })
            .collect::<Result<_, DeclaredError>>()?,
    })
}

fn ty_in(t: Ty, depth: usize) -> Result<FieldType, DeclaredError> {
    if depth > MAX_TYPE_DEPTH {
        return Err(DeclaredError("field types nest too deep".into()));
    }
    let d = depth.saturating_add(1);
    Ok(match t {
        Ty::Bool => FieldType::Bool,
        Ty::EntityId => FieldType::EntityId,
        Ty::PlayerId => FieldType::PlayerId,
        Ty::Number {
            min,
            max,
            allow_nonfinite,
        } => {
            if min.is_some_and(|m| !m.is_finite()) || max.is_some_and(|m| !m.is_finite()) {
                return Err(DeclaredError("number bounds must be finite".into()));
            }
            FieldType::Number {
                min,
                max,
                allow_nonfinite,
            }
        }
        Ty::Int { min, max } => FieldType::Int { min, max },
        Ty::String { max_len } => FieldType::String { max_len },
        Ty::Bytes { max_len } => FieldType::Bytes { max_len },
        Ty::Enum(c) => {
            if c.is_empty() || c.len() > MAX_FIELDS {
                return Err(DeclaredError("an enum has 1..=64 cases".into()));
            }
            FieldType::Enum(c)
        }
        Ty::List { elem, max_len } => FieldType::List {
            elem: Box::new(ty_in(*elem, d)?),
            max_len,
        },
        Ty::Optional(i) => FieldType::Optional(Box::new(ty_in(*i, d)?)),
        Ty::Record(r) => FieldType::Record(record_in(r, d)?),
    })
}

fn record_in(r: Record, depth: usize) -> Result<RecordSchema, DeclaredError> {
    if r.fields.len() > MAX_FIELDS {
        return Err(DeclaredError(format!(
            "record {} has more than {MAX_FIELDS} fields",
            r.name
        )));
    }
    let mut fields = Vec::with_capacity(r.fields.len());
    for f in r.fields {
        if f.name.is_empty() || fields.iter().any(|x: &Field| x.name == f.name) {
            return Err(DeclaredError(format!(
                "record {}: empty or duplicate field {:?}",
                r.name, f.name
            )));
        }
        // ADR-0006 revision 4.3 §8 "one spelling": the script wire spells a field as the generated binding does (the
        // camelCase of its WIT name), so a declared field name never contains `-` and validators accept that one
        // spelling only, at every depth.
        if f.name.contains('-') {
            return Err(DeclaredError(format!(
                "record {}: field {:?} is not in the script spelling (camelCase)",
                r.name, f.name
            )));
        }
        fields.push(Field {
            name: f.name,
            ty: ty_in(f.ty, depth)?,
        });
    }
    Ok(RecordSchema::new(&r.name, fields))
}

/// Writes the declarations (deterministic: the caller's order, fields in declaration order).
pub fn to_json(events: &[EventSchema]) -> Result<String, DeclaredError> {
    let f = File {
        format: FORMAT.to_owned(),
        events: events
            .iter()
            .map(|e| {
                Ok(Event {
                    name: e.name.clone(),
                    dir: dir_name(e.dir).to_owned(),
                    rate: e.rate_per_s,
                    burst: e.burst,
                    max_bytes: e.max_bytes,
                    attest: e.attest.clone(),
                    record: record_out(&e.record, 0)?,
                })
            })
            .collect::<Result<_, DeclaredError>>()?,
    };
    serde_json::to_string(&f).map_err(|e| DeclaredError(e.to_string()))
}

/// Parses `events.json` (untrusted): bounded, every event re-linted by [`EventSchema::new`].
pub fn parse(bytes: &[u8]) -> Result<Vec<EventSchema>, DeclaredError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(DeclaredError(format!("larger than {MAX_FILE_BYTES} bytes")));
    }
    let f: File = serde_json::from_slice(bytes).map_err(|e| DeclaredError(e.to_string()))?;
    if f.format != FORMAT {
        return Err(DeclaredError(format!(
            "format {:?}, want {FORMAT}",
            f.format
        )));
    }
    if f.events.len() > MAX_EVENTS {
        return Err(DeclaredError(format!("more than {MAX_EVENTS} events")));
    }
    let mut out: Vec<EventSchema> = Vec::with_capacity(f.events.len());
    for e in f.events {
        if out.iter().any(|x| x.name == e.name) {
            return Err(DeclaredError(format!("{} is declared twice", e.name)));
        }
        let dir = parse_dir(&e.dir)
            .filter(|d| *d != Direction::Local)
            .ok_or_else(|| DeclaredError(format!("{}: unknown direction {:?}", e.name, e.dir)))?;
        let record = record_in(e.record, 0)?;
        let mut s = EventSchema::new(&e.name, dir, e.rate, e.burst, e.max_bytes, record)
            .map_err(|x| DeclaredError(x.to_string()))?;
        if let Some(a) = e.attest {
            s = s
                .with_attest(&a)
                .map_err(|x| DeclaredError(x.to_string()))?;
        }
        out.push(s);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chat() -> EventSchema {
        EventSchema::new(
            "example:freeroam-luau/types.chat-say",
            Direction::ClientToSim,
            1,
            3,
            160,
            RecordSchema::new(
                "chat-say",
                vec![Field::new("text", FieldType::String { max_len: 140 })],
            ),
        )
        .unwrap()
    }

    fn line() -> EventSchema {
        EventSchema::new(
            "example:freeroam-luau/types.chat-line",
            Direction::SimToClient,
            0,
            0,
            224,
            RecordSchema::new(
                "chat-line",
                vec![
                    Field::new("speaker", FieldType::PlayerId),
                    Field::new("text", FieldType::String { max_len: 140 }),
                    Field::new("system", FieldType::Bool),
                    Field::new(
                        "tags",
                        FieldType::Optional(Box::new(FieldType::List {
                            elem: Box::new(FieldType::Enum(vec!["a".into(), "b".into()])),
                            max_len: 4,
                        })),
                    ),
                ],
            ),
        )
        .unwrap()
    }

    #[test]
    fn declarations_round_trip() {
        let ev = vec![chat(), line()];
        let j = to_json(&ev).unwrap();
        assert_eq!(parse(j.as_bytes()).unwrap(), ev);
        assert_eq!(to_json(&parse(j.as_bytes()).unwrap()).unwrap(), j, "stable");
    }

    #[test]
    fn hostile_declarations_are_refused() {
        let j = to_json(&[chat()]).unwrap();
        // Unknown field, wrong format, duplicate event, bad direction.
        assert!(parse(j.replace("\"rate\"", "\"rat\"").as_bytes()).is_err());
        assert!(parse(j.replace(FORMAT, "vn-events/9").as_bytes()).is_err());
        let twice = to_json(&[chat(), chat()]).unwrap();
        assert!(parse(twice.as_bytes()).is_err(), "{twice}");
        assert!(parse(j.replace("client->sim", "client->moon").as_bytes()).is_err());
        assert!(parse(j.replace("client->sim", "local").as_bytes()).is_err());
        // The client->* lint runs again: no rate.
        assert!(parse(j.replace("\"rate\":1", "\"rate\":0").as_bytes()).is_err());
        // Size cap and nesting.
        assert!(parse(&vec![b' '; MAX_FILE_BYTES + 1]).is_err());
        let mut ty = String::from("\"bool\"");
        for _ in 0..=MAX_TYPE_DEPTH + 1 {
            ty = format!("{{\"optional\":{ty}}}");
        }
        let deep = format!(
            "{{\"format\":\"{FORMAT}\",\"events\":[{{\"name\":\"a\",\"dir\":\"sim->client\",\"rate\":0,\"burst\":0,\
             \"max_bytes\":8,\"attest\":null,\"record\":{{\"name\":\"a\",\"fields\":[{{\"name\":\"x\",\"ty\":{ty}}}]}}}}]}}"
        );
        assert!(parse(deep.as_bytes()).is_err());
        // Garbage never panics.
        for b in [&b"{"[..], b"[]", b"null", b"\xff\xfe"] {
            assert!(parse(b).is_err());
        }
    }
}
