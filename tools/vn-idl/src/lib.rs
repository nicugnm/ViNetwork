// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vn-idl`: the ViNetwork API IDL toolchain (ADR-0006 rev 4.1; contracts rev 3 §4.1, §5.3, §5.13).
//!
//! Pipeline: WIT sources -> [`front`] (wit-parser 0.263) -> [`ir::Api`] (`api.json`) -> [`lint`]
//! (the ADR-0006 §2 gate) -> generators in [`codegen`] (Rust host traits and validators, TypeScript
//! `.d.ts` for TSTL, Luau `.d.luau` types and glue, Markdown docs) and [`diff`] (the versioning gate
//! against `api.lock.json`). [`validate`] is the IR-driven validator gateways and hosts run on
//! dynamic schemas (resource and plugin packages loaded at run time).
//!
//! WIT text can be third-party input (resource schemas), so the front end, tags, lint, validator
//! and diff follow the ingress rules of ADR-0001 §4 I0: no panics on input, bounded work.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

pub mod codegen;
pub mod diff;
pub mod front;
pub mod lint;

// The IR, the tag model, the case rules and the run-time validator live in the runtime crate `vn-idl-ir` (so the
// plugin host role and vn-plugin do not link this toolchain, contracts §3.3 B2); they keep their `vn_idl::` paths.
pub use vn_idl_ir::{bundle, ir, names, tags, validate};

use std::path::Path;

/// The script sides, in the order generators emit them (contracts §5.1).
pub const SIDES: &[&str] = &["client", "sim", "service", "shared"];
/// Maximum bytes of one `.wit` source [INVENTED].
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of `.wit` sources in one load [INVENTED].
pub const MAX_SOURCES: usize = 512;
/// The crate version, stamped into generated headers.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Errors of the toolchain (not lint findings, which are [`lint::Diagnostic`]s).
#[derive(Debug, thiserror::Error)]
pub enum IdlError {
    #[error("{0}: {1}")]
    Io(String, String),
    #[error("WIT parse error: {0}")]
    Parse(String),
    #[error("WIT resolve error: {0}")]
    Resolve(String),
    #[error("{0}")]
    Panic(String),
    #[error("limit exceeded: {0}")]
    Limit(String),
    #[error("lock file: {0}")]
    Lock(String),
    #[error("json: {0}")]
    Json(String),
}

impl From<vn_idl_ir::IrError> for IdlError {
    fn from(e: vn_idl_ir::IrError) -> Self {
        match e {
            vn_idl_ir::IrError::Resolve(s) => IdlError::Resolve(s),
            vn_idl_ir::IrError::Limit(s) => IdlError::Limit(s),
        }
    }
}

/// Load the WIT files of `dirs` (each `(dir, label, external)`) into the IR.
pub fn load_dirs(dirs: &[(&Path, &str, bool)]) -> Result<front::Loaded, IdlError> {
    let mut sources = Vec::new();
    for (dir, label, external) in dirs {
        sources.extend(front::read_dir(dir, label, *external)?);
    }
    front::load(&sources)
}

/// The bundle `schema.json` of `package` (ADR-0006 revision 4.2): its IR fragment ([`bundle::fragment`]) plus the
/// package's lock entry (schema hash and record ordinals) built from that fragment.
pub fn schema_file(api: &ir::Api, package: &str) -> Result<bundle::SchemaFile, IdlError> {
    let fragment = bundle::fragment(api, package)?;
    let lock = diff::Lock::build(&fragment, None);
    let entry = lock
        .packages
        .get(package)
        .ok_or_else(|| IdlError::Resolve(format!("package {package} is not loaded")))?;
    Ok(bundle::SchemaFile {
        format: bundle::FORMAT.to_string(),
        package: package.to_string(),
        schema_hash: entry.schema_hash.clone(),
        ordinals: entry.ordinals.clone(),
        api: fragment,
    })
}
