// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wire schemas of KV requests from script hosts to `store` (contracts §3.3 B1, §5.14 fuzz target "KV requests";
//! threat model FZ-14).
//!
//! Bounded, canonical `vn-types` codecs that never panic on hostile bytes. The type ids `0x1501`/`0x1502` are
//! `[INVENTED]` and provisional until the bus catalogue (`vn-bus`, a `0x15xx` "kv" family) adopts them. The caller
//! is **not** in the body: the receiving bus binds the principal from the sender's assignment (TD5, B4) and passes
//! it to [`KvService::handle`].

use vn_bus::msg::CallId;
use vn_types::{
    Decode, DecodeError, Encode, EncodeError, FencedLease, MessageType, Reader, ResourceId,
    SchemaVersion, Versioned, Writer,
};

use crate::core::{Entry, IfVersion, KvWrite, Page, WriteRequest};
use crate::dedupe::Outcome;
use crate::error::{KvError, Quota};
use crate::service::{KvPrincipal, KvService};

/// Longest key or prefix on the wire (P9: 256 B).
pub const MAX_KEY: usize = 256;
/// Largest value on the wire (P9: 16 KiB).
pub const MAX_VALUE: usize = 16 * 1024;
/// Most entries in one page (ADR-0008 §D7: 100).
pub const MAX_PAGE: usize = 100;

/// A KV operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvOp {
    /// `get(key)`.
    Get {
        /// Key.
        key: Vec<u8>,
    },
    /// `set(key, value, {ifVersion, fence})`.
    Set {
        /// Key.
        key: Vec<u8>,
        /// Value.
        value: Vec<u8>,
        /// CAS.
        if_version: Option<IfVersion>,
        /// Fence.
        fence: Option<FencedLease>,
    },
    /// `delete(key, {ifVersion, fence})`.
    Delete {
        /// Key.
        key: Vec<u8>,
        /// CAS.
        if_version: Option<IfVersion>,
        /// Fence.
        fence: Option<FencedLease>,
    },
    /// `list(prefix, {cursor, limit})`.
    List {
        /// Prefix.
        prefix: Vec<u8>,
        /// Cursor from the previous page.
        cursor: Option<Vec<u8>>,
        /// Page size.
        limit: u16,
    },
}

/// A request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvRequest {
    /// Call id (dedupe key of writes, P3).
    pub call_id: CallId,
    /// Target namespace (the caller's own unless a `kv:` grant covers it).
    pub namespace: ResourceId,
    /// Operation.
    pub op: KvOp,
}

fn enc_if(w: &mut Writer, v: &Option<IfVersion>) -> Result<(), EncodeError> {
    match v {
        None => w.write_u8(0),
        Some(IfVersion::Absent) => w.write_u8(1),
        Some(IfVersion::Is(n)) => {
            w.write_u8(2)?;
            w.write_u64(*n)
        }
    }
}

fn dec_if(r: &mut Reader<'_>) -> Result<Option<IfVersion>, DecodeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(IfVersion::Absent)),
        2 => Ok(Some(IfVersion::Is(r.read_u64()?))),
        _ => Err(DecodeError::InvalidValue { what: "if_version" }),
    }
}

fn dec_key(r: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
    let k = r.read_bytes(MAX_KEY)?;
    if k.is_empty() {
        return Err(DecodeError::InvalidValue { what: "empty key" });
    }
    Ok(k.to_vec())
}

impl Encode for KvRequest {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.call_id.encode(w)?;
        self.namespace.encode(w)?;
        match &self.op {
            KvOp::Get { key } => {
                w.write_u8(0)?;
                w.write_bytes(key, MAX_KEY)
            }
            KvOp::Set {
                key,
                value,
                if_version,
                fence,
            } => {
                w.write_u8(1)?;
                w.write_bytes(key, MAX_KEY)?;
                w.write_bytes(value, MAX_VALUE)?;
                enc_if(w, if_version)?;
                fence.encode(w)
            }
            KvOp::Delete {
                key,
                if_version,
                fence,
            } => {
                w.write_u8(2)?;
                w.write_bytes(key, MAX_KEY)?;
                enc_if(w, if_version)?;
                fence.encode(w)
            }
            KvOp::List {
                prefix,
                cursor,
                limit,
            } => {
                w.write_u8(3)?;
                w.write_bytes(prefix, MAX_KEY)?;
                match cursor {
                    None => w.write_u8(0)?,
                    Some(c) => {
                        w.write_u8(1)?;
                        w.write_bytes(c, MAX_KEY)?;
                    }
                }
                w.write_u16(*limit)
            }
        }
    }
}

impl<'de> Decode<'de> for KvRequest {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let call_id = CallId::decode(r)?;
        let namespace = ResourceId::decode(r)?;
        let op = match r.read_u8()? {
            0 => KvOp::Get { key: dec_key(r)? },
            1 => KvOp::Set {
                key: dec_key(r)?,
                value: r.read_bytes(MAX_VALUE)?.to_vec(),
                if_version: dec_if(r)?,
                fence: Option::<FencedLease>::decode(r)?,
            },
            2 => KvOp::Delete {
                key: dec_key(r)?,
                if_version: dec_if(r)?,
                fence: Option::<FencedLease>::decode(r)?,
            },
            3 => {
                let prefix = r.read_bytes(MAX_KEY)?.to_vec();
                let cursor = match r.read_u8()? {
                    0 => None,
                    1 => Some(r.read_bytes(MAX_KEY)?.to_vec()),
                    t => return Err(DecodeError::InvalidOptionTag(t)),
                };
                let limit = r.read_u16()?;
                if limit == 0 || usize::from(limit) > MAX_PAGE {
                    return Err(DecodeError::InvalidValue { what: "page limit" });
                }
                KvOp::List {
                    prefix,
                    cursor,
                    limit,
                }
            }
            _ => return Err(DecodeError::InvalidValue { what: "kv op" }),
        };
        Ok(Self {
            call_id,
            namespace,
            op,
        })
    }
}

impl Versioned for KvRequest {
    const TYPE: MessageType = MessageType::new(0x1501);
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize = 16 + 65 + 1 + 3 + MAX_KEY + 3 + MAX_VALUE + 9 + 1 + 260;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode(r)
    }
}

/// A successful reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvReply {
    /// `get` result.
    Value(Option<Entry>),
    /// `set`/`delete` result.
    Written(Outcome),
    /// `list` result.
    Page(Page),
}

/// A response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvResponse {
    /// The request's call id.
    pub call_id: CallId,
    /// Result.
    pub result: Result<KvReply, KvError>,
}

/// Wire error codes `[INVENTED]` numbering.
fn error_code(e: &KvError) -> (u8, u64) {
    match e {
        KvError::RateLimited { retry_after_ms } => (1, *retry_after_ms),
        KvError::QuotaExceeded(q) => (
            2,
            match q {
                Quota::Bytes => 0,
                Quota::Keys => 1,
                Quota::World => 2,
            },
        ),
        KvError::StaleLease { floor } => (3, *floor),
        KvError::Expired => (4, 0),
        KvError::KvDisabled => (5, 0),
        KvError::StoreFull => (6, 0),
        KvError::CasMismatch { current } => (7, current.map_or(0, |v| v.saturating_add(1))),
        KvError::Denied => (8, 0),
        KvError::Invalid(_) => (9, 0),
        KvError::Unavailable(_) => (10, 0),
    }
}

fn error_from(code: u8, detail: u64) -> Result<KvError, DecodeError> {
    Ok(match code {
        1 => KvError::RateLimited {
            retry_after_ms: detail,
        },
        2 => KvError::QuotaExceeded(match detail {
            0 => Quota::Bytes,
            1 => Quota::Keys,
            2 => Quota::World,
            _ => return Err(DecodeError::InvalidValue { what: "quota" }),
        }),
        3 => KvError::StaleLease { floor: detail },
        4 => KvError::Expired,
        5 => KvError::KvDisabled,
        6 => KvError::StoreFull,
        7 => KvError::CasMismatch {
            current: detail.checked_sub(1),
        },
        8 => KvError::Denied,
        9 => KvError::Invalid("refused by store"),
        10 => KvError::Unavailable("store unavailable".into()),
        _ => return Err(DecodeError::InvalidValue { what: "kv error" }),
    })
}

impl Encode for KvResponse {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.call_id.encode(w)?;
        match &self.result {
            Err(e) => {
                let (c, d) = error_code(e);
                w.write_u8(1)?;
                w.write_u8(c)?;
                w.write_u64(d)
            }
            Ok(reply) => {
                w.write_u8(0)?;
                match reply {
                    KvReply::Value(v) => {
                        w.write_u8(0)?;
                        match v {
                            None => w.write_u8(0),
                            Some(e) => {
                                w.write_u8(1)?;
                                w.write_u64(e.version)?;
                                w.write_bytes(&e.value, MAX_VALUE)
                            }
                        }
                    }
                    KvReply::Written(o) => {
                        w.write_u8(1)?;
                        match o {
                            Outcome::Set { version } => {
                                w.write_u8(0)?;
                                w.write_u64(*version)
                            }
                            Outcome::Deleted { existed } => {
                                w.write_u8(1)?;
                                w.write_bool(*existed)
                            }
                        }
                    }
                    KvReply::Page(p) => {
                        w.write_u8(2)?;
                        w.write_seq_len(p.entries.len(), MAX_PAGE)?;
                        for (k, e) in &p.entries {
                            w.write_bytes(k, MAX_KEY)?;
                            w.write_u64(e.version)?;
                            w.write_bytes(&e.value, MAX_VALUE)?;
                        }
                        match &p.next_cursor {
                            None => w.write_u8(0),
                            Some(c) => {
                                w.write_u8(1)?;
                                w.write_bytes(c, MAX_KEY)
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<'de> Decode<'de> for KvResponse {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        let call_id = CallId::decode(r)?;
        let result = match r.read_u8()? {
            1 => {
                let c = r.read_u8()?;
                let d = r.read_u64()?;
                Err(error_from(c, d)?)
            }
            0 => Ok(match r.read_u8()? {
                0 => KvReply::Value(match r.read_u8()? {
                    0 => None,
                    1 => Some(Entry {
                        version: r.read_u64()?,
                        value: r.read_bytes(MAX_VALUE)?.to_vec(),
                    }),
                    t => return Err(DecodeError::InvalidOptionTag(t)),
                }),
                1 => KvReply::Written(match r.read_u8()? {
                    0 => Outcome::Set {
                        version: r.read_u64()?,
                    },
                    1 => Outcome::Deleted {
                        existed: r.read_bool()?,
                    },
                    _ => return Err(DecodeError::InvalidValue { what: "outcome" }),
                }),
                2 => {
                    let n = r.read_seq_len(MAX_PAGE)?;
                    let mut entries = Vec::with_capacity(n.min(r.remaining()));
                    for _ in 0..n {
                        let k = r.read_bytes(MAX_KEY)?.to_vec();
                        let version = r.read_u64()?;
                        let value = r.read_bytes(MAX_VALUE)?.to_vec();
                        entries.push((k, Entry { value, version }));
                    }
                    let next_cursor = match r.read_u8()? {
                        0 => None,
                        1 => Some(r.read_bytes(MAX_KEY)?.to_vec()),
                        t => return Err(DecodeError::InvalidOptionTag(t)),
                    };
                    KvReply::Page(Page {
                        entries,
                        next_cursor,
                    })
                }
                _ => return Err(DecodeError::InvalidValue { what: "kv reply" }),
            }),
            _ => return Err(DecodeError::InvalidValue { what: "kv result" }),
        };
        Ok(Self { call_id, result })
    }
}

impl Versioned for KvResponse {
    const TYPE: MessageType = MessageType::new(0x1502);
    const VERSION: SchemaVersion = SchemaVersion::new(1);
    const MAX_ENCODED_LEN: usize =
        16 + 3 + MAX_PAGE * (3 + MAX_KEY + 8 + 3 + MAX_VALUE) + 3 + MAX_KEY;
    fn decode_body(_v: SchemaVersion, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode(r)
    }
}

impl KvService {
    /// Serves one decoded request for the bus-bound `principal` (the store-side handler).
    pub async fn handle(&self, principal: &KvPrincipal, req: KvRequest) -> KvResponse {
        let call_id = req.call_id;
        let ns = req.namespace;
        let result = match req.op {
            KvOp::Get { key } => self.get(principal, &ns, &key).await.map(KvReply::Value),
            KvOp::List {
                prefix,
                cursor,
                limit,
            } => self
                .list(
                    principal,
                    &ns,
                    &prefix,
                    cursor.as_deref(),
                    usize::from(limit),
                )
                .await
                .map(KvReply::Page),
            KvOp::Set {
                key,
                value,
                if_version,
                fence,
            } => self
                .write(
                    principal,
                    WriteRequest {
                        namespace: ns,
                        write: KvWrite::Set { key, value },
                        if_version,
                        fence,
                        call_id,
                    },
                )
                .await
                .map(KvReply::Written),
            KvOp::Delete {
                key,
                if_version,
                fence,
            } => self
                .write(
                    principal,
                    WriteRequest {
                        namespace: ns,
                        write: KvWrite::Delete { key },
                        if_version,
                        fence,
                        call_id,
                    },
                )
                .await
                .map(KvReply::Written),
        };
        KvResponse { call_id, result }
    }
}
