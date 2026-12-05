// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frames between the plugin host and a plugin-host child (ADR-0001 rev 4 §2: "called through the same generated
//! function table over IPC").
//!
//! A frame is a `u32` little-endian body length, then the body: one kind byte and the fields in the canonical
//! encoding ([`crate::wire`]). The host writes [`ToWorker`] frames and reads [`FromWorker`] frames; the child the
//! reverse. Plugin library images travel as sealed memfd descriptors in `SCM_RIGHTS` ancillary data attached to
//! the first byte of their [`ToWorker::Load`] frame (one descriptor per dependency, then the library), so the
//! child never opens a path.
//!
//! The host treats every [`FromWorker`] frame as hostile: decoding is bounded ([`MAX_FRAME`], per-field caps) and
//! panic-free, and a malformed frame ends the child.
//!
//! **Seal (ADR-0013 §D1).** After the worker answered every [`ToWorker::Load`], the host sends [`ToWorker::Seal`]: the
//! worker forbids new executable memory for the rest of its life (a second seccomp filter), runs the self-test and
//! answers [`FromWorker::Sealed`]; the host routes no [`ToWorker::Call`] before `Sealed { ok: true }` (an
//! `exec_memory` worker is never sealed). Host and worker always come from the same build (vn-server's child mode or
//! `vn-plugin-host`'s `vn-plugin-worker`), so the frames carry no version of their own and the plugin ABI
//! ([`crate::abi::ABI_VERSION`], `vn_plugin.h`, plugin to worker) is unchanged: a worker that does not know `Seal`
//! refuses the frame and closes the channel, which fails the boot closed.

use crate::wire::{Reader, Wire, WireError, Writer};

/// Maximum frame body: a 16 MiB result plus headroom for the context [INVENTED].
pub const MAX_FRAME: usize = crate::wire::MAX_MESSAGE + 64 * 1024;
/// Maximum identifier or name in a frame (plugin ids, interface paths, function names).
pub const MAX_NAME: usize = 256;
/// Maximum log message bytes (longer messages are truncated by the sender, refused by the receiver).
pub const MAX_LOG: usize = 4096;
/// Maximum services in one plugin.
pub const MAX_SERVICES: usize = 64;
/// Maximum functions in one service.
pub const MAX_FUNCTIONS: usize = 1024;
/// Maximum preloaded dependencies of one plugin.
pub const MAX_DEPS: usize = 16;

/// Errors decoding a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The body did not decode.
    Wire(WireError),
    /// Unknown frame kind.
    Kind(u8),
    /// A field exceeded its cap.
    Cap(&'static str),
    /// The length prefix exceeds [`MAX_FRAME`] or is zero.
    Length(usize),
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::Wire(e) => write!(f, "malformed frame: {e}"),
            FrameError::Kind(k) => write!(f, "unknown frame kind {k:#04x}"),
            FrameError::Cap(w) => write!(f, "frame field over its cap: {w}"),
            FrameError::Length(n) => write!(f, "bad frame length {n}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<WireError> for FrameError {
    fn from(e: WireError) -> Self {
        FrameError::Wire(e)
    }
}

/// The verified-player part of a caller context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedWire {
    /// PlayerId.
    pub player: u64,
    /// Event type.
    pub event_type: String,
    /// Canonical event record.
    pub event: Vec<u8>,
}

/// An owned caller context (`vn_call_ctx` without pointers).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallCtxWire {
    /// `VN_SIDE_*`.
    pub side: u32,
    /// Calling resource.
    pub resource: String,
    /// Calling node.
    pub node: u32,
    /// Acting player.
    pub player: Option<u64>,
    /// Acting entity.
    pub entity: Option<u64>,
    /// Space id (0 if none).
    pub space_id: u64,
    /// `VN_SPACE_*`.
    pub space_kind: u32,
    /// Session.
    pub session: Option<u64>,
    /// CallId text.
    pub call_id: String,
    /// Idempotency key.
    pub idem: String,
    /// Admitted fence `(key, epoch)`.
    pub fence: Option<(String, u64)>,
    /// Verified receipt.
    pub attested: Option<AttestedWire>,
    /// Milliseconds to the deadline at dispatch.
    pub deadline_ms: u32,
    /// Delivery attempt (0 first).
    pub attempt: u32,
}

impl Wire for AttestedWire {
    const MIN: usize = 16;
    fn encode(&self, w: &mut Writer) {
        w.u64(self.player);
        w.str(&self.event_type);
        w.bytes(&self.event);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(AttestedWire {
            player: r.u64()?,
            event_type: r.str()?.to_owned(),
            event: r.bytes()?.to_vec(),
        })
    }
}

impl Wire for CallCtxWire {
    const MIN: usize = 40;
    fn encode(&self, w: &mut Writer) {
        w.u32(self.side);
        w.str(&self.resource);
        w.u32(self.node);
        self.player.encode(w);
        self.entity.encode(w);
        w.u64(self.space_id);
        w.u32(self.space_kind);
        self.session.encode(w);
        w.str(&self.call_id);
        w.str(&self.idem);
        self.fence.encode(w);
        self.attested.encode(w);
        w.u32(self.deadline_ms);
        w.u32(self.attempt);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(CallCtxWire {
            side: r.u32()?,
            resource: String::decode(r)?,
            node: r.u32()?,
            player: Option::decode(r)?,
            entity: Option::decode(r)?,
            space_id: r.u64()?,
            space_kind: r.u32()?,
            session: Option::decode(r)?,
            call_id: String::decode(r)?,
            idem: String::decode(r)?,
            fence: Option::decode(r)?,
            attested: Option::decode(r)?,
            deadline_ms: r.u32()?,
            attempt: r.u32()?,
        })
    }
}

/// One service as the child read it from the plugin's table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDesc {
    /// Interface path.
    pub iface: String,
    /// `sha256:<hex>` the plugin was generated from.
    pub schema_hash: String,
    /// Function names in table order.
    pub functions: Vec<String>,
}

/// Paths the child exposes to a plugin through its configuration (the sandbox, not the child, enforces them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadConfig {
    /// `data/plugins/<id>/` if declared.
    pub data_dir: Option<String>,
    /// `secrets/plugins/<id>/` if declared.
    pub secrets_dir: Option<String>,
}

/// The seal step that failed (ADR-0013 §D2): the worker reports the first; every one is fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealCheck {
    /// The seal filter could not be installed on every thread (TSYNC), or the platform has no seal.
    Install,
    /// `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS)` succeeded.
    MmapExec,
    /// `mprotect` of a fresh read-write page to `PROT_READ | PROT_EXEC` succeeded (or the page could not be mapped).
    MprotectExec,
    /// `pkey_mprotect` of that page with `PROT_EXEC` succeeded.
    PkeyMprotectExec,
    /// `memfd_create` succeeded (the way to an executable mapping of a fresh memfd).
    MemfdExec,
    /// The process runs with `READ_IMPLIES_EXEC`, or could switch it on (a readable mapping would be executable
    /// without `PROT_EXEC` in the call the filter sees).
    ReadImpliesExec,
    /// An executable mapping made before the seal could still change (writable, shared, a memfd that is not a
    /// verified sealed image, or a file the worker might write; W8secu-1), or the mappings could not be read.
    ExecMappings,
}

impl SealCheck {
    /// Every check, in the order the worker runs them.
    pub const ALL: [SealCheck; 7] = [
        SealCheck::Install,
        SealCheck::MmapExec,
        SealCheck::MprotectExec,
        SealCheck::PkeyMprotectExec,
        SealCheck::MemfdExec,
        SealCheck::ReadImpliesExec,
        SealCheck::ExecMappings,
    ];

    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            SealCheck::Install => 1,
            SealCheck::MmapExec => 2,
            SealCheck::MprotectExec => 3,
            SealCheck::PkeyMprotectExec => 4,
            SealCheck::MemfdExec => 5,
            SealCheck::ReadImpliesExec => 6,
            SealCheck::ExecMappings => 7,
        }
    }

    /// The check of a wire code.
    pub fn from_code(c: u8) -> Option<SealCheck> {
        SealCheck::ALL.into_iter().find(|k| k.code() == c)
    }

    /// The name in logs and security events.
    pub const fn name(self) -> &'static str {
        match self {
            SealCheck::Install => "install",
            SealCheck::MmapExec => "mmap-exec",
            SealCheck::MprotectExec => "mprotect-exec",
            SealCheck::PkeyMprotectExec => "pkey-mprotect-exec",
            SealCheck::MemfdExec => "memfd-exec",
            SealCheck::ReadImpliesExec => "read-implies-exec",
            SealCheck::ExecMappings => "exec-mappings",
        }
    }
}

impl core::fmt::Display for SealCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Host to child.
#[derive(Clone, Debug, PartialEq)]
pub enum ToWorker {
    /// First frame: the host's ABI version.
    Hello {
        /// `ABI_VERSION`.
        abi: u32,
    },
    /// Load a plugin from the descriptors attached to this frame: `deps.len()` dependency images in preload
    /// order, then the library image. Each must be a sealed memfd whose SHA-256 equals the given digest.
    Load {
        /// Host-chosen slot.
        slot: u32,
        /// Plugin id.
        plugin_id: String,
        /// Expected digest of the library.
        sha256: [u8; 32],
        /// Expected digests of the dependencies, in preload order.
        deps: Vec<[u8; 32]>,
        /// Paths for the plugin.
        config: LoadConfig,
    },
    /// Invoke one function.
    Call {
        /// Host sequence number (the completion token).
        seq: u64,
        /// Plugin slot.
        slot: u32,
        /// Service index (the order of [`FromWorker::Loaded`]).
        service: u32,
        /// Function index within the service.
        func: u32,
        /// Caller context.
        ctx: CallCtxWire,
        /// Canonical arguments (already validated by the host).
        args: Vec<u8>,
    },
    /// The result of a [`FromWorker::HostCall`].
    HostReply {
        /// The host call's sequence number.
        hseq: u64,
        /// Status.
        status: i32,
        /// Canonical result.
        data: Vec<u8>,
    },
    /// Liveness probe; answered by the child's dispatcher thread (so a hung `invoke` is detected).
    Ping {
        /// Echoed.
        nonce: u64,
    },
    /// Shut the plugins down and exit.
    Shutdown,
    /// Every assigned plugin was loaded: forbid new executable memory from now on, run the self-test and answer
    /// [`FromWorker::Sealed`]; refuse every later [`ToWorker::Load`] (ADR-0013 §D1).
    Seal,
}

/// Child to host.
#[derive(Clone, Debug, PartialEq)]
pub enum FromWorker {
    /// Answer to [`ToWorker::Hello`].
    HelloAck {
        /// The child's ABI version.
        abi: u32,
        /// The child's pid.
        pid: u32,
    },
    /// A plugin loaded.
    Loaded {
        /// Slot.
        slot: u32,
        /// The plugin's ABI version.
        abi: u32,
        /// The plugin's id.
        id: String,
        /// The plugin's version.
        version: String,
        /// Its services.
        services: Vec<ServiceDesc>,
    },
    /// A load failed (the child stays up).
    LoadFailed {
        /// Slot.
        slot: u32,
        /// Status.
        status: i32,
        /// Why.
        reason: String,
    },
    /// A call finished.
    Reply {
        /// The call's sequence number.
        seq: u64,
        /// Status.
        status: i32,
        /// Canonical result (empty unless OK).
        data: Vec<u8>,
    },
    /// A plugin called a host function.
    HostCall {
        /// Host-call sequence number.
        hseq: u64,
        /// Plugin slot.
        slot: u32,
        /// `<interface>#<function>`.
        func: String,
        /// Canonical arguments.
        args: Vec<u8>,
    },
    /// A plugin log line.
    Log {
        /// Slot.
        slot: u32,
        /// `VN_LOG_*`.
        level: u32,
        /// Message (UTF-8, at most [`MAX_LOG`] bytes).
        msg: String,
    },
    /// Answer to [`ToWorker::Ping`].
    Pong {
        /// Echoed.
        nonce: u64,
    },
    /// Answer to [`ToWorker::Seal`]: `ok` only if the seal filter is in force on every thread and every self-test
    /// probe failed as it must; otherwise the first failed check (the worker exits after sending it).
    Sealed {
        /// The seal is in force.
        ok: bool,
        /// The first failed check (`None` exactly when `ok`).
        failed: Option<SealCheck>,
    },
}

fn capped_str(r: &mut Reader<'_>, cap: usize, what: &'static str) -> Result<String, FrameError> {
    let s = r.str()?;
    if s.len() > cap {
        return Err(FrameError::Cap(what));
    }
    Ok(s.to_owned())
}

fn digest(r: &mut Reader<'_>) -> Result<[u8; 32], FrameError> {
    let b = r.take(32)?;
    let mut d = [0u8; 32];
    d.copy_from_slice(b);
    Ok(d)
}

fn opt_str(r: &mut Reader<'_>, what: &'static str) -> Result<Option<String>, FrameError> {
    match r.tag8(2)? {
        0 => Ok(None),
        _ => Ok(Some(capped_str(r, 4096, what)?)),
    }
}

fn frame(kind: u8, body: impl FnOnce(&mut Writer)) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::with_limit(MAX_FRAME.saturating_add(4));
    w.u32(0);
    w.u8(kind);
    body(&mut w);
    let mut v = w.finish()?;
    let n = u32::try_from(v.len().saturating_sub(4)).map_err(|_| WireError::TooLarge)?;
    if let Some(head) = v.get_mut(..4) {
        head.copy_from_slice(&n.to_le_bytes());
    }
    Ok(v)
}

impl ToWorker {
    /// The frame (length prefix included).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            ToWorker::Hello { abi } => frame(0x01, |w| w.u32(*abi)),
            ToWorker::Load {
                slot,
                plugin_id,
                sha256,
                deps,
                config,
            } => frame(0x02, |w| {
                w.u32(*slot);
                w.str(plugin_id);
                w.raw(sha256);
                w.len_prefix(deps.len());
                for d in deps {
                    w.raw(d);
                }
                config.data_dir.encode(w);
                config.secrets_dir.encode(w);
            }),
            ToWorker::Call {
                seq,
                slot,
                service,
                func,
                ctx,
                args,
            } => frame(0x03, |w| {
                w.u64(*seq);
                w.u32(*slot);
                w.u32(*service);
                w.u32(*func);
                ctx.encode(w);
                w.bytes(args);
            }),
            ToWorker::HostReply { hseq, status, data } => frame(0x04, |w| {
                w.u64(*hseq);
                w.i32(*status);
                w.bytes(data);
            }),
            ToWorker::Ping { nonce } => frame(0x05, |w| w.u64(*nonce)),
            ToWorker::Shutdown => frame(0x06, |_| {}),
            ToWorker::Seal => frame(0x07, |_| {}),
        }
    }

    /// Decodes a frame body (without the length prefix).
    pub fn decode(body: &[u8]) -> Result<ToWorker, FrameError> {
        let mut r = Reader::new(body);
        let v = match r.u8()? {
            0x01 => ToWorker::Hello { abi: r.u32()? },
            0x02 => {
                let slot = r.u32()?;
                let plugin_id = capped_str(&mut r, MAX_NAME, "plugin id")?;
                let sha256 = digest(&mut r)?;
                let n = r.count(32)?;
                if n > MAX_DEPS {
                    return Err(FrameError::Cap("dependencies"));
                }
                let mut deps = Vec::with_capacity(n);
                for _ in 0..n {
                    deps.push(digest(&mut r)?);
                }
                let config = LoadConfig {
                    data_dir: opt_str(&mut r, "data dir")?,
                    secrets_dir: opt_str(&mut r, "secrets dir")?,
                };
                ToWorker::Load {
                    slot,
                    plugin_id,
                    sha256,
                    deps,
                    config,
                }
            }
            0x03 => ToWorker::Call {
                seq: r.u64()?,
                slot: r.u32()?,
                service: r.u32()?,
                func: r.u32()?,
                ctx: CallCtxWire::decode(&mut r)?,
                args: r.bytes()?.to_vec(),
            },
            0x04 => ToWorker::HostReply {
                hseq: r.u64()?,
                status: r.i32()?,
                data: r.bytes()?.to_vec(),
            },
            0x05 => ToWorker::Ping { nonce: r.u64()? },
            0x06 => ToWorker::Shutdown,
            0x07 => ToWorker::Seal,
            k => return Err(FrameError::Kind(k)),
        };
        r.finish()?;
        Ok(v)
    }

    /// How many descriptors travel with this frame.
    pub fn fd_count(&self) -> usize {
        match self {
            ToWorker::Load { deps, .. } => deps.len().saturating_add(1),
            _ => 0,
        }
    }
}

impl FromWorker {
    /// The frame (length prefix included).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            FromWorker::HelloAck { abi, pid } => frame(0x81, |w| {
                w.u32(*abi);
                w.u32(*pid);
            }),
            FromWorker::Loaded {
                slot,
                abi,
                id,
                version,
                services,
            } => frame(0x82, |w| {
                w.u32(*slot);
                w.u32(*abi);
                w.str(id);
                w.str(version);
                w.len_prefix(services.len());
                for s in services {
                    w.str(&s.iface);
                    w.str(&s.schema_hash);
                    w.len_prefix(s.functions.len());
                    for f in &s.functions {
                        w.str(f);
                    }
                }
            }),
            FromWorker::LoadFailed {
                slot,
                status,
                reason,
            } => frame(0x83, |w| {
                w.u32(*slot);
                w.i32(*status);
                w.str(reason);
            }),
            FromWorker::Reply { seq, status, data } => frame(0x84, |w| {
                w.u64(*seq);
                w.i32(*status);
                w.bytes(data);
            }),
            FromWorker::HostCall {
                hseq,
                slot,
                func,
                args,
            } => frame(0x85, |w| {
                w.u64(*hseq);
                w.u32(*slot);
                w.str(func);
                w.bytes(args);
            }),
            FromWorker::Log { slot, level, msg } => frame(0x86, |w| {
                w.u32(*slot);
                w.u32(*level);
                w.str(msg);
            }),
            FromWorker::Pong { nonce } => frame(0x87, |w| w.u64(*nonce)),
            FromWorker::Sealed { ok, failed } => frame(0x88, |w| {
                w.u8(u8::from(*ok));
                w.u8(failed.map_or(0, SealCheck::code));
            }),
        }
    }

    /// Decodes a frame body (without the length prefix). Hostile input: bounded and panic-free.
    pub fn decode(body: &[u8]) -> Result<FromWorker, FrameError> {
        let mut r = Reader::new(body);
        let v = match r.u8()? {
            0x81 => FromWorker::HelloAck {
                abi: r.u32()?,
                pid: r.u32()?,
            },
            0x82 => {
                let slot = r.u32()?;
                let abi = r.u32()?;
                let id = capped_str(&mut r, MAX_NAME, "plugin id")?;
                let version = capped_str(&mut r, MAX_NAME, "plugin version")?;
                let n = r.count(12)?;
                if n > MAX_SERVICES {
                    return Err(FrameError::Cap("services"));
                }
                let mut services = Vec::with_capacity(n);
                for _ in 0..n {
                    let iface = capped_str(&mut r, MAX_NAME, "interface")?;
                    let schema_hash = capped_str(&mut r, MAX_NAME, "schema hash")?;
                    let m = r.count(4)?;
                    if m > MAX_FUNCTIONS {
                        return Err(FrameError::Cap("functions"));
                    }
                    let mut functions = Vec::with_capacity(m);
                    for _ in 0..m {
                        functions.push(capped_str(&mut r, MAX_NAME, "function")?);
                    }
                    services.push(ServiceDesc {
                        iface,
                        schema_hash,
                        functions,
                    });
                }
                FromWorker::Loaded {
                    slot,
                    abi,
                    id,
                    version,
                    services,
                }
            }
            0x83 => FromWorker::LoadFailed {
                slot: r.u32()?,
                status: r.i32()?,
                reason: capped_str(&mut r, MAX_LOG, "reason")?,
            },
            0x84 => FromWorker::Reply {
                seq: r.u64()?,
                status: r.i32()?,
                data: r.bytes()?.to_vec(),
            },
            0x85 => FromWorker::HostCall {
                hseq: r.u64()?,
                slot: r.u32()?,
                func: capped_str(&mut r, MAX_NAME, "host function")?,
                args: r.bytes()?.to_vec(),
            },
            0x86 => FromWorker::Log {
                slot: r.u32()?,
                level: r.u32()?,
                msg: capped_str(&mut r, MAX_LOG, "log message")?,
            },
            0x87 => FromWorker::Pong { nonce: r.u64()? },
            0x88 => {
                let ok = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError::Cap("sealed flag")),
                };
                let failed = match r.u8()? {
                    0 => None,
                    c => Some(SealCheck::from_code(c).ok_or(FrameError::Cap("seal check"))?),
                };
                // "ok" with a failed check, or a failure without its check, is no answer the host can trust.
                if ok == failed.is_some() {
                    return Err(FrameError::Cap("sealed answer"));
                }
                FromWorker::Sealed { ok, failed }
            }
            k => return Err(FrameError::Kind(k)),
        };
        r.finish()?;
        Ok(v)
    }
}

/// Splits complete frames off the front of a receive buffer.
#[derive(Debug, Default)]
pub struct FrameBuf {
    buf: Vec<u8>,
}

impl FrameBuf {
    /// An empty buffer.
    pub fn new() -> FrameBuf {
        FrameBuf::default()
    }

    /// Appends received bytes.
    pub fn push(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Bytes buffered.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True if nothing is buffered.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The next complete frame body, `Ok(None)` if more bytes are needed, or an error for a bad length (the
    /// stream is then unusable).
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let Some(head) = self.buf.get(..4) else {
            return Ok(None);
        };
        let mut n = [0u8; 4];
        n.copy_from_slice(head);
        let n =
            usize::try_from(u32::from_le_bytes(n)).map_err(|_| FrameError::Length(usize::MAX))?;
        if n == 0 || n > MAX_FRAME {
            return Err(FrameError::Length(n));
        }
        let end = n.saturating_add(4);
        let Some(body) = self.buf.get(4..end) else {
            return Ok(None);
        };
        let body = body.to_vec();
        self.buf.drain(..end);
        Ok(Some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn round_to(m: ToWorker) {
        let f = m.encode().unwrap();
        let mut fb = FrameBuf::new();
        fb.push(&f);
        let body = fb.next_frame().unwrap().unwrap();
        assert_eq!(ToWorker::decode(&body).unwrap(), m);
        assert!(fb.is_empty());
    }

    fn round_from(m: FromWorker) {
        let f = m.encode().unwrap();
        let mut fb = FrameBuf::new();
        fb.push(&f);
        let body = fb.next_frame().unwrap().unwrap();
        assert_eq!(FromWorker::decode(&body).unwrap(), m);
    }

    #[test]
    fn every_frame_round_trips() {
        round_to(ToWorker::Hello { abi: 0x10000 });
        round_to(ToWorker::Load {
            slot: 3,
            plugin_id: "acme-db".into(),
            sha256: [7; 32],
            deps: vec![[1; 32], [2; 32]],
            config: LoadConfig {
                data_dir: Some("/w/data/plugins/acme-db".into()),
                secrets_dir: None,
            },
        });
        round_to(ToWorker::Call {
            seq: 9,
            slot: 1,
            service: 2,
            func: 3,
            ctx: CallCtxWire {
                resource: "shop".into(),
                player: Some(5),
                fence: Some(("k".into(), 4)),
                attested: Some(AttestedWire {
                    player: 5,
                    event_type: "acme:shop/types.buy".into(),
                    event: vec![1, 2],
                }),
                ..CallCtxWire::default()
            },
            args: vec![1, 2, 3],
        });
        round_to(ToWorker::HostReply {
            hseq: 1,
            status: -2,
            data: vec![],
        });
        round_to(ToWorker::Ping { nonce: 77 });
        round_to(ToWorker::Shutdown);
        round_to(ToWorker::Seal);
        round_from(FromWorker::HelloAck { abi: 1, pid: 42 });
        round_from(FromWorker::Loaded {
            slot: 0,
            abi: 0x10000,
            id: "p".into(),
            version: "1.0.0".into(),
            services: vec![ServiceDesc {
                iface: "a:b/c".into(),
                schema_hash: "sha256:00".into(),
                functions: vec!["f".into(), "g".into()],
            }],
        });
        round_from(FromWorker::LoadFailed {
            slot: 0,
            status: -9,
            reason: "abi".into(),
        });
        round_from(FromWorker::Reply {
            seq: 1,
            status: 0,
            data: vec![0, 1],
        });
        round_from(FromWorker::HostCall {
            hseq: 2,
            slot: 0,
            func: "vn:connect/hooks#pending-join.defer".into(),
            args: vec![],
        });
        round_from(FromWorker::Log {
            slot: 0,
            level: 3,
            msg: "hi".into(),
        });
        round_from(FromWorker::Pong { nonce: 1 });
        round_from(FromWorker::Sealed {
            ok: true,
            failed: None,
        });
        for c in SealCheck::ALL {
            round_from(FromWorker::Sealed {
                ok: false,
                failed: Some(c),
            });
            assert_eq!(SealCheck::from_code(c.code()), Some(c));
        }
    }

    /// ADR-0013 §D1: a `Sealed` answer is exactly "ok" or "failed with its check"; anything else is a malformed frame
    /// (the host kills the worker), never read as a seal in force.
    #[test]
    fn a_contradictory_or_unknown_sealed_answer_is_malformed() {
        for body in [
            &[0x88, 1, 2][..], // ok with a failed check
            &[0x88, 0, 0],     // failed without its check
            &[0x88, 2, 0],     // not a flag
            &[0x88, 0, 0xEE],  // unknown check
            &[0x88, 1],        // truncated
            &[0x88, 1, 0, 0],  // trailing byte
        ] {
            assert!(FromWorker::decode(body).is_err(), "{body:?}");
        }
        assert_eq!(
            FromWorker::decode(&[0x88, 1, 0]),
            Ok(FromWorker::Sealed {
                ok: true,
                failed: None
            })
        );
        assert_eq!(SealCheck::from_code(0), None);
        assert_eq!(ToWorker::decode(&[0x07]), Ok(ToWorker::Seal));
    }

    #[test]
    fn frame_buffer_waits_for_whole_frames_and_refuses_bad_lengths() {
        let f = FromWorker::Pong { nonce: 1 }.encode().unwrap();
        let mut fb = FrameBuf::new();
        fb.push(&f[..5]);
        assert_eq!(fb.next_frame().unwrap(), None);
        fb.push(&f[5..]);
        assert!(fb.next_frame().unwrap().is_some());
        let mut bad = FrameBuf::new();
        bad.push(&[0xFF, 0xFF, 0xFF, 0x7F, 0]);
        assert!(matches!(bad.next_frame(), Err(FrameError::Length(_))));
        let mut zero = FrameBuf::new();
        zero.push(&[0, 0, 0, 0]);
        assert!(matches!(zero.next_frame(), Err(FrameError::Length(0))));
    }

    #[test]
    fn caps_are_enforced_on_decode() {
        let mut w = Writer::new();
        w.u8(0x86);
        w.u32(0);
        w.u32(1);
        w.str(&"x".repeat(MAX_LOG + 1));
        let body = w.finish().unwrap();
        assert_eq!(
            FromWorker::decode(&body),
            Err(FrameError::Cap("log message"))
        );
        assert_eq!(FromWorker::decode(&[0x42]), Err(FrameError::Kind(0x42)));
    }

    proptest! {
        #[test]
        fn hostile_child_frames_never_panic(b in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = FromWorker::decode(&b);
            let _ = ToWorker::decode(&b);
            let mut fb = FrameBuf::new();
            fb.push(&b);
            let _ = fb.next_frame();
        }
    }
}
