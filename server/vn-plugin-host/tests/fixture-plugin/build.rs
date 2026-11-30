// SPDX-License-Identifier: MIT OR Apache-2.0
//! Derives the probe's schema hash and function table from wit/probe.wit with vn-idl (the same functions the
//! plugin host uses), so the fixture always matches the IR the tests pin.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=wit/probe.wit");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("wit");
    let loaded = match vn_idl::load_dirs(&[(dir.as_path(), "probe", false)]) {
        Ok(l) => l,
        Err(e) => {
            println!("cargo:warning=probe.wit: {e}");
            std::process::exit(1);
        }
    };
    let api = &loaded.api;
    let hash = match vn_idl::codegen::plugin::interface_hash(api, "acme:probe/probe") {
        Ok(h) => h,
        Err(e) => {
            println!("cargo:warning=schema hash: {e}");
            std::process::exit(1);
        }
    };
    let ix = vn_idl::ir::Index::new(api);
    let Some(iface) = ix.iface("acme:probe/probe") else {
        println!("cargo:warning=acme:probe/probe missing");
        std::process::exit(1);
    };
    let fns: Vec<String> = vn_idl::codegen::plugin::Unit::functions(iface)
        .into_iter()
        .map(|f| format!("{:?}", f.name))
        .collect();
    let out = format!(
        "/// Schema hash of `acme:probe/probe`.\npub const SCHEMA_HASH: &str = {hash:?};\n\
         /// Function table of `acme:probe/probe`.\npub const FUNCTIONS: &[&str] = &[{}];\n",
        fns.join(", ")
    );
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        std::process::exit(1);
    };
    if let Err(e) = std::fs::write(Path::new(&out_dir).join("probe.rs"), out) {
        println!("cargo:warning=write: {e}");
        std::process::exit(1);
    }
}
