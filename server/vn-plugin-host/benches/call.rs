// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hot path of a plugin call: the schema codec and validators (every argument and result), and a full call
//! in-process and through a worker child (IPC round trip). Linux only (the plugin host is; see the crate docs).

#[cfg(target_os = "linux")]
#[path = "../tests/common/fixture.rs"]
mod fixture;

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use criterion::Criterion;
    use vn_plugin::schema::Schema;
    use vn_plugin::wire::to_bytes;
    use vn_plugin_host::image::SealedImage;
    use vn_plugin_host::{
        CallRequest, Caller, CommandSpawner, Grants, Isolation, Manifest, PluginHost, PluginSpec,
        PluginStatus,
    };

    use crate::fixture::fixture_so;

    const IFACE: &str = "acme:probe/probe";

    fn api() -> vn_idl::ir::Api {
        let wit = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture-plugin/wit");
        vn_idl::load_dirs(&[(wit.as_path(), "probe", false)])
            .expect("wit")
            .api
    }

    fn host(isolation: Isolation, dir: &Path) -> PluginHost {
        let so = dir.join(format!("libprobe-{isolation:?}.so"));
        std::fs::copy(fixture_so(), &so).expect("copy");
        let sha = SealedImage::open(&so, "probe").expect("open").sha256();
        let mut g = Grants::new();
        g.grant_all("bench", ["plugin:probe/probe"]).expect("grant");
        let h = PluginHost::builder(api())
            .spawner(Arc::new(CommandSpawner::new(env!(
                "CARGO_BIN_EXE_vn-plugin-worker"
            ))))
            .grants(g)
            .plugin(PluginSpec {
                manifest: Manifest {
                    id: "probe".into(),
                    version: "0.1.0".into(),
                    provides: vec![IFACE.into()],
                    ..Manifest::default()
                },
                path: so,
                sha256: sha,
                deps: vec![],
                isolation,
                group: None,
            })
            .build()
            .expect("build");
        assert_eq!(h.start(), vec![("probe".to_string(), PluginStatus::Ready)]);
        h
    }

    pub fn bench(c: &mut Criterion) {
        let schema = Schema::new(api());
        let args = to_bytes(&"hello plugin".to_string()).expect("enc");
        c.bench_function("schema/check_args_echo", |b| {
            b.iter(|| {
                schema
                    .check_args("acme:probe/probe#echo", &args, false)
                    .expect("valid")
            })
        });
        c.bench_function("schema/check_result_echo", |b| {
            b.iter(|| {
                schema
                    .check_result("acme:probe/probe#echo", &args)
                    .expect("valid")
            })
        });
        let dir = tempfile::tempdir().expect("tmp");
        for iso in [Isolation::InProcess, Isolation::Process] {
            let h = host(iso, dir.path());
            let name = format!(
                "call/echo_{}",
                if iso == Isolation::Process {
                    "worker_ipc"
                } else {
                    "in_process"
                }
            );
            c.bench_function(&name, |b| {
                b.iter(|| {
                    h.call(CallRequest::new(
                        Caller::Resource("bench".into()),
                        "probe",
                        IFACE,
                        "echo",
                        args.clone(),
                    ))
                    .wait_timeout(Duration::from_secs(10))
                    .expect("resolved")
                    .expect("ok")
                })
            });
        }
    }

    criterion::criterion_group!(benches, bench);
}

#[cfg(target_os = "linux")]
criterion::criterion_main!(linux::benches);

#[cfg(not(target_os = "linux"))]
fn main() {}
