// SPDX-License-Identifier: MIT OR Apache-2.0
//! Drives a garage plugin built from `sdk/templates/plugin-rust` or `sdk/templates/plugin-cpp` through the real plugin
//! host, in a worker child and in-process: the same binary over the same table, with the host's IR validators on every
//! argument and result. A cross-language check of the generated codecs (C++ plugin, Rust host).
//!
//! ```text
//! cargo build -p vn-plugin-host --bins --examples
//! target/debug/examples/garage <libacme_garage.so> [<vn-plugin-worker>]
//! ```
//! The worker binary defaults to `vn-plugin-worker` next to the example's profile directory. Linux only.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::run() {
        eprintln!("garage: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("garage: the plugin host is Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use vn_idl::validate::Value;
    use vn_plugin::schema::Schema;
    use vn_plugin_host::image::SealedImage;
    use vn_plugin_host::{
        CallRequest, Caller, CommandSpawner, Grants, Isolation, Manifest, PluginHost, PluginSpec,
        PluginStatus,
    };

    const IFACE: &str = "acme:garage/garage";

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn api() -> Result<vn_idl::ir::Api, String> {
        let root = repo();
        let sdk = root.join("sdk/api");
        let wit = root.join("sdk/templates/plugin-rust/wit");
        vn_idl::load_dirs(&[
            (sdk.as_path(), "sdk/api", true),
            (wit.as_path(), "wit", false),
        ])
        .map(|l| l.api)
        .map_err(|e| e.to_string())
    }

    fn vehicle(plate: &str) -> Value {
        Value::Record(vec![
            ("plate".into(), Value::Str(plate.as_bytes().to_vec())),
            ("model".into(), Value::Int(7)),
            ("fuel".into(), Value::Int(500)),
        ])
    }

    fn call(
        h: &PluginHost,
        s: &Schema,
        func: &str,
        args: &[Value],
        idem: &str,
    ) -> Result<String, String> {
        let path = format!("{IFACE}#{func}");
        let bytes = s.encode_args(&path, args).map_err(|e| e.to_string())?;
        let mut req = CallRequest::new(
            Caller::Resource("garage-ui".into()),
            "acme-garage",
            IFACE,
            func,
            bytes,
        );
        req.ctx.player = Some(42);
        req.ctx.idem = idem.into();
        let out = h
            .call(req)
            .wait_timeout(Duration::from_secs(10))
            .ok_or("no answer within 10 s")?
            .map_err(|e| e.to_string())?;
        let v = s.decode_result(&path, &out).map_err(|e| e.to_string())?;
        Ok(format!("{v:?}"))
    }

    pub fn run() -> Result<(), String> {
        let mut args = std::env::args_os().skip(1);
        let so = PathBuf::from(
            args.next()
                .ok_or("usage: garage <plugin.so> [<vn-plugin-worker>]")?,
        );
        let worker = match args.next() {
            Some(w) => PathBuf::from(w),
            None => {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                exe.ancestors()
                    .skip(1)
                    .find(|a| a.join("vn-plugin-worker").is_file())
                    .map(|a| a.join("vn-plugin-worker"))
                    .ok_or("vn-plugin-worker not found next to the example; pass its path")?
            }
        };
        let sha = SealedImage::open(&so, "acme-garage")
            .map_err(|e| e.to_string())?
            .sha256();
        let schema = Schema::new(api()?);
        for iso in [Isolation::Process, Isolation::InProcess] {
            let mut g = Grants::new();
            g.grant_all("garage-ui", ["plugin:acme-garage/garage"])
                .map_err(|e| e.to_string())?;
            let h = PluginHost::builder(api()?)
                .spawner(Arc::new(CommandSpawner::new(&worker)))
                .grants(g)
                .plugin(PluginSpec {
                    manifest: Manifest {
                        id: "acme-garage".into(),
                        version: "0.1.0".into(),
                        provides: vec![IFACE.into()],
                        ..Manifest::default()
                    },
                    path: so.clone(),
                    sha256: sha,
                    deps: vec![],
                    isolation: iso,
                    group: None,
                })
                .build()
                .map_err(|e| e.to_string())?;
            let states = h.start();
            println!("{iso:?}: {states:?}");
            if states.first().map(|s| &s.1) != Some(&PluginStatus::Ready) {
                return Err(format!("{iso:?}: plugin not ready"));
            }
            println!(
                "  park AB12      -> {}",
                call(&h, &schema, "park", &[vehicle("AB12")], "k1")?
            );
            println!(
                "  park AB12 retry-> {}",
                call(&h, &schema, "park", &[vehicle("AB12")], "k1")?
            );
            println!(
                "  park AB12 new  -> {}",
                call(&h, &schema, "park", &[vehicle("AB12")], "k2")?
            );
            println!(
                "  vehicles       -> {}",
                call(&h, &schema, "vehicles", &[], "")?
            );
            println!(
                "  take AB12      -> {}",
                call(&h, &schema, "take", &[Value::Str(b"AB12".to_vec())], "k3")?
            );
            // The host's validators refuse a plate over `max-len=8` before the plugin runs.
            let refused = call(&h, &schema, "park", &[vehicle("TOO-LONG-1")], "k4");
            println!("  park TOO-LONG-1-> {refused:?}");
            if refused.is_ok() {
                return Err("an argument over max-len reached the plugin".into());
            }
            let info = h.plugins();
            println!(
                "  monitor: {:?}",
                info.first().map(|i| (&i.label, i.pid, i.malformed))
            );
        }
        Ok(())
    }
}
