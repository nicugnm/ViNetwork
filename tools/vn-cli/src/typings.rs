// SPDX-License-Identifier: MIT OR Apache-2.0
//! Per-resource typings and the resource-schema check (ADR-0006 §5: "per-resource typings filtered by capability";
//! §10: `@gen/<resource>` typings from WIT).
//!
//! `sdk/api` plus the resource's `schema` (when it declares one) go through vn-idl's front end and lint gate; then
//! vn-idl generates the TypeScript declarations with only the capabilities the manifest requests (baseline interfaces
//! are always present). A TS resource that calls an API it did not request therefore fails to type-check in
//! `vn check` and `vn build`, the same way the member is absent at run time.
//!
//! Naming rule: a resource's own WIT package `<ns>:<name>` is the module `@gen/<ns>-<name>`, so it must equal the
//! resource name (`acme:shop` ↔ resource `acme-shop`, ADR-0004 §e, ADR-0006 §5 `@gen/<resource>`).

use std::collections::BTreeSet;
use std::path::Path;

use vn_idl::codegen::model::Grants;
use vn_idl::front::Source;
use vn_idl::lint::Severity;
use vn_runtime_core::capability::Capability;

use crate::diag::Diags;
use crate::resource::Resource;
use crate::sdk::Sdk;

/// The grant set the typings are generated for: every requested capability id, plus `plugins` when a `plugin:` service
/// is requested (the generic `vn:services/plugins` interface).
pub fn grants(res: &Resource) -> BTreeSet<String> {
    let mut g = BTreeSet::new();
    for c in &res.manifest.request.capabilities {
        g.insert(c.to_string());
        if matches!(c, Capability::Plugin { .. }) {
            g.insert("plugins".to_owned());
        }
    }
    g
}

/// Loads `sdk/api` and the resource schema and lints them. Returns the loaded API (or the findings).
fn load(sdk: &Sdk, res: &Resource, diags: &mut Diags) -> Option<vn_idl::front::Loaded> {
    let mut sources = match vn_idl::front::read_dir(&sdk.api_dir(), "api", false) {
        Ok(s) => s,
        Err(e) => {
            diags.error(None, format!("SDK API {}: {e}", sdk.api_dir().display()));
            return None;
        }
    };
    let schema = res.manifest.schema.as_ref().map(|s| s.as_str().to_owned());
    if let Some(path) = &schema {
        let Some(bytes) = res.file(path) else {
            diags.error(
                Some(path),
                "the manifest names this schema but the file does not exist",
            );
            return None;
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            diags.error(Some(path), "not valid UTF-8");
            return None;
        };
        sources.push(Source {
            name: format!("resource/{path}"),
            text: text.to_owned(),
            external: false,
        });
    }
    let loaded = match vn_idl::front::load(&sources) {
        Ok(l) => l,
        Err(e) => {
            diags.error(schema.as_deref(), format!("WIT: {e}"));
            return None;
        }
    };
    let mut failed = false;
    for d in vn_idl::lint::lint(&loaded) {
        let line = format!("{}[{}] {}: {}", "lint", d.code, d.item, d.message);
        match d.severity {
            Severity::Error => {
                failed = true;
                diags.error(schema.as_deref(), line);
            }
            Severity::Warning => diags.warning(schema.as_deref(), line),
        }
    }
    let own: Vec<&vn_idl::ir::Package> = loaded
        .api
        .packages
        .iter()
        .filter(|p| !p.framework && !p.external)
        .collect();
    if let Some(path) = &schema {
        let want = res.manifest.name.as_str();
        match own.as_slice() {
            [p] if vn_idl::names::package_module_id(&p.name) == want => {}
            [p] => {
                failed = true;
                diags.error(
                    Some(path),
                    format!(
                        "package {} is the module @gen/{}, but the resource is {want}: name the package {} \
                         (resource names with a schema are <namespace>-<name>)",
                        p.name,
                        vn_idl::names::package_module_id(&p.name),
                        want.replacen('-', ":", 1)
                    ),
                );
            }
            [] => {
                failed = true;
                diags.error(Some(path), "the schema declares no package of its own");
            }
            _ => {
                failed = true;
                diags.error(Some(path), "a resource schema declares exactly one package");
            }
        }
    }
    if failed { None } else { Some(loaded) }
}

/// Compiles the resource schema into its bundle outputs ([`crate::schema`]): `Some(None)` without a schema, `None`
/// (with findings) when it does not load, lint or compile.
pub fn compile_schema(
    sdk: &Sdk,
    res: &Resource,
    diags: &mut Diags,
) -> Option<Option<crate::schema::SchemaOut>> {
    let Some(path) = res.manifest.schema.as_ref().map(|s| s.as_str().to_owned()) else {
        return Some(None);
    };
    let loaded = load(sdk, res, diags)?;
    match crate::schema::compile(&loaded.api, &Grants::only(grants(res))) {
        Ok(out) => Some(out),
        Err(e) => {
            diags.error(Some(&path), format!("schema: {e}"));
            None
        }
    }
}

/// Writes the per-resource TypeScript declarations into `out` (a `ts/` tree: `lib.vn.d.ts`, `types.d.ts`,
/// `<side>.d.ts`, `gen/<resource>.d.ts`). Returns false (with findings) if the schema does not load or lint clean.
pub fn write_ts(sdk: &Sdk, res: &Resource, out: &Path, diags: &mut Diags) -> bool {
    let Some(loaded) = load(sdk, res, diags) else {
        return false;
    };
    let files = match vn_idl::codegen::generate_typings(&loaded.api, &Grants::only(grants(res))) {
        Ok(f) => f,
        Err(e) => {
            diags.error(None, format!("typings: {e}"));
            return false;
        }
    };
    for (rel, text) in files {
        let Some(ts) = rel.strip_prefix("ts/") else {
            continue;
        };
        if ts.split('/').any(|s| s.is_empty() || s == "..") {
            diags.error(None, format!("typings: refusing generated path {rel}"));
            return false;
        }
        let p = out.join(ts);
        if let Some(parent) = p.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            diags.error(None, format!("{}: {e}", parent.display()));
            return false;
        }
        if let Err(e) = std::fs::write(&p, text) {
            diags.error(None, format!("{}: {e}", p.display()));
            return false;
        }
    }
    true
}
