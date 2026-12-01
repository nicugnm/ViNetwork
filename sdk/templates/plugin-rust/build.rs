// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generates the plugin's Rust bindings from `wit/` at build time with the vn-idl plugin generator (the same code
//! as `vn-idl plugin`), so they cannot drift from the WIT. `VN_SDK_API` points at the SDK's `api/` directory
//! (default: this repository's `sdk/api`).

use std::path::PathBuf;

fn fail(msg: String) -> ! {
    println!("cargo:warning={msg}");
    std::process::exit(1);
}

fn main() {
    println!("cargo:rerun-if-changed=wit");
    println!("cargo:rerun-if-env-changed=VN_SDK_API");
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sdk_api = std::env::var_os("VN_SDK_API")
        .map(PathBuf::from)
        .unwrap_or_else(|| here.join("../../api"));
    let wit = here.join("wit");
    let loaded = vn_idl::load_dirs(&[
        (sdk_api.as_path(), "sdk/api", true),
        (wit.as_path(), "wit", false),
    ])
    .unwrap_or_else(|e| fail(format!("loading the WIT: {e}")));
    let files = vn_idl::codegen::plugin::generate_with(
        &loaded.api,
        "::vn_plugin_sdk::rt",
        Some("acme_garage_plugin"),
    )
    .unwrap_or_else(|e| fail(format!("generating the bindings: {e}")));
    let Some((_, text)) = files
        .iter()
        .find(|(p, _)| p.starts_with("rust/") && p.ends_with(".rs"))
    else {
        fail("the WIT defines no `@vn plugin-service` interface".to_string())
    };
    // `include!` takes items only: drop the module's inner docs and attributes (lib.rs re-applies the attributes).
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("//!") && !l.starts_with("#!["))
        .flat_map(|l| [l, "\n"])
        .collect();
    let out = PathBuf::from(
        std::env::var_os("OUT_DIR").unwrap_or_else(|| fail("OUT_DIR unset".to_string())),
    );
    if let Err(e) = std::fs::write(out.join("acme_garage.rs"), body) {
        fail(format!("writing the bindings: {e}"));
    }
}
