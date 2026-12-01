// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generated fuzz harnesses, one per plugin entry point (contracts §5.13 "`vn plugin fuzz` runs a generated harness
//! per entry point", ADR-0006 §5 M3 and §8, threat model FZ-11).
//!
//! Per function `<iface>#<fn>` of every service of a unit:
//! - `cpp/<iface>__<fn>.cpp`: a libFuzzer target (`LLVMFuzzerTestOneInput`) that queries the plugin linked into it,
//!   feeds the input as the function's canonical arguments through the plugin's own table, and aborts if a successful
//!   completion does not decode as the declared result type or if a completion has a non-negative error status.
//!   Built with `-DVN_FUZZ_STANDALONE` it is a replay driver over files (no libFuzzer needed, e.g. with g++-14).
//! - `rust/fuzz_targets/<iface>__<fn>.rs`: the same check as a cargo-fuzz target over a Rust plugin crate.
//! - `corpus/<iface>__<fn>/zero`: the smallest valid argument encoding (every value zero, empty or the first case).
//!
//! Plugins decode arguments with generated decoders that must refuse malformed input without crashing: that is what
//! the harnesses exercise. A crash, sanitizer report or abort is a finding.

use std::fmt::Write as _;

use super::c::min_size;
use super::{Unit, rust};
use crate::IdlError;
use crate::codegen::model::header_lines;
use crate::ir::{Api, Ty};
use crate::names;

fn stem(iface: &str, func: &str) -> String {
    let name = iface.rsplit_once('/').map_or(iface, |(_, n)| n);
    format!("{}__{}", names::snake(name), names::snake(func))
}

/// Every harness file of `unit`, relative to `fuzz/<id>/`.
pub fn harnesses(
    unit: &Unit<'_>,
    api: &Api,
    rust_crate: &str,
) -> Result<Vec<(String, String)>, IdlError> {
    let _ = api;
    let mut files = Vec::new();
    let pkg_header = if unit.name == "vn_plugin" {
        None
    } else {
        Some(format!("{}.hpp", super::c::file_stem(unit)))
    };
    let mut targets = Vec::new();
    for s in &unit.services {
        for f in Unit::functions(s) {
            let st = stem(&s.path, &f.name);
            targets.push(st.clone());
            let result_cpp = f.result.as_ref().map(cpp_type);
            files.push((
                format!("cpp/{st}.cpp"),
                cpp_harness(
                    unit,
                    &s.path,
                    &f.name,
                    result_cpp.as_deref(),
                    pkg_header.as_deref(),
                ),
            ));
            let result_rs = f
                .result
                .as_ref()
                .map(|t| rust::abs_type(unit, &format!("{rust_crate}::bindings"), t));
            files.push((
                format!("rust/fuzz_targets/{st}.rs"),
                rust_target(unit, &s.path, &f.name, rust_crate, result_rs.as_deref()),
            ));
            let zero: usize = f
                .params
                .iter()
                .fold(0usize, |a, p| a.saturating_add(min_size(unit, &p.ty, 0)));
            files.push((format!("corpus/{st}/zero"), "\0".repeat(zero)));
        }
    }
    files.push((
        "rust/Cargo.toml".to_string(),
        cargo_toml(unit, rust_crate, &targets),
    ));
    Ok(files)
}

fn cpp_type(t: &Ty) -> String {
    super::cpp::type_of(t)
}

fn cpp_harness(
    unit: &Unit<'_>,
    iface: &str,
    func: &str,
    result: Option<&str>,
    pkg_header: Option<&str>,
) -> String {
    let mut o = String::new();
    for l in header_lines(&format!("libFuzzer harness for `{iface}#{func}` (FZ-11).")) {
        let _ = writeln!(o, "// {l}");
    }
    let _ = writeln!(o, "//");
    let _ = writeln!(
        o,
        "// Link the plugin under test (objects, static or shared library) into this harness:"
    );
    let _ = writeln!(
        o,
        "//   clang++ -std=c++23 -fsanitize=fuzzer,address,undefined -I<abi> -I<generated> {}.cpp <plugin> -o fuzz",
        stem(iface, func)
    );
    let _ = writeln!(
        o,
        "//   g++-14 -std=c++23 -DVN_FUZZ_STANDALONE -I<abi> -I<generated> {}.cpp <plugin> -o replay  (replays files)",
        stem(iface, func)
    );
    let _ = writeln!(o, "// Package `{}`.", unit.package);
    let _ = writeln!(o, "#include \"vn_plugin.hpp\"");
    if let Some(h) = pkg_header {
        let _ = writeln!(o, "#include \"{h}\"");
    }
    let _ = writeln!(
        o,
        "\n#include <cstdio>\n#include <cstdlib>\n#include <fstream>\n#include <iterator>\n"
    );
    let _ = writeln!(
        o,
        "extern \"C\" const vn_plugin_v1* vn_plugin_query_v1(std::uint32_t host_abi_version, const vn_host_v1* host) noexcept;\n"
    );
    let _ = writeln!(o, "namespace {{\n");
    let _ = writeln!(
        o,
        "constexpr std::string_view kIface = \"{iface}\";\nconstexpr std::string_view kFn = \"{func}\";\n"
    );
    let _ = writeln!(
        o,
        "std::string_view view(vn_str s) {{ return s.ptr != nullptr ? std::string_view(s.ptr, s.len) : std::string_view(); }}\n"
    );
    let _ = writeln!(
        o,
        "void on_complete(void*, std::uint64_t, vn_status status, const std::uint8_t* data, std::size_t len) noexcept {{"
    );
    let _ = writeln!(
        o,
        "    if (status > 0) std::abort(); // statuses are 0 or negative"
    );
    let _ = writeln!(o, "    if (status != VN_OK) return;");
    match result {
        Some(t) => {
            let _ = writeln!(
                o,
                "    // A successful result must decode as the declared result type (ADR-0006 sec. 8)."
            );
            let _ = writeln!(
                o,
                "    if (!::vn::wire::decode<{t}>(std::span<const std::uint8_t>(data, len))) std::abort();"
            );
        }
        None => {
            let _ = writeln!(
                o,
                "    (void)data;\n    if (len != 0) std::abort(); // the function returns nothing"
            );
        }
    }
    let _ = writeln!(o, "}}\n");
    let _ = writeln!(
        o,
        "struct Target {{\n    const vn_service_v1* svc = nullptr;\n    std::uint32_t fn = 0;\n    Target() {{"
    );
    let _ = writeln!(
        o,
        "        static vn_host_v1 host{{}};\n        host.struct_size = static_cast<std::uint32_t>(sizeof(host));\n        host.abi_version = VN_PLUGIN_ABI_VERSION;"
    );
    let _ = writeln!(
        o,
        "        host.log = [](void*, std::uint32_t, const char*, std::size_t) noexcept {{}};"
    );
    let _ = writeln!(
        o,
        "        host.call = [](void*, const vn_call_ctx*, vn_str, const std::uint8_t*, std::size_t, vn_sink) noexcept -> vn_status {{ return VN_E_DENIED; }};"
    );
    let _ = writeln!(
        o,
        "        const vn_plugin_v1* p = vn_plugin_query_v1(VN_PLUGIN_ABI_VERSION, &host);\n        if (p == nullptr) std::abort();"
    );
    let _ = writeln!(
        o,
        "        for (std::uint32_t i = 0; i < p->service_count && svc == nullptr; ++i) {{"
    );
    let _ = writeln!(
        o,
        "            const vn_service_v1* s = p->services[i];\n            if (s == nullptr || view(s->iface) != kIface) continue;"
    );
    let _ = writeln!(
        o,
        "            for (std::uint32_t k = 0; k < s->fn_count; ++k) {{\n                if (view(s->fn_names[k]) == kFn) {{\n                    svc = s;\n                    fn = k;\n                    break;\n                }}\n            }}\n        }}"
    );
    let _ = writeln!(
        o,
        "        if (svc == nullptr || svc->invoke == nullptr) {{\n            std::fprintf(stderr, \"plugin does not implement %s#%s\\n\", kIface.data(), kFn.data());\n            std::abort();\n        }}\n    }}\n}};\n"
    );
    let _ = writeln!(o, "}} // namespace\n");
    let _ = writeln!(
        o,
        "extern \"C\" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {{"
    );
    let _ = writeln!(
        o,
        "    static Target t;\n    vn_call_ctx ctx{{}};\n    ctx.struct_size = static_cast<std::uint32_t>(sizeof(ctx));\n    ctx.side = VN_SIDE_SIM;"
    );
    let _ = writeln!(
        o,
        "    ctx.resource = VN_STR(\"fuzz\");\n    ctx.call_id = VN_STR(\"fuzz-call\");\n    ctx.idem = VN_STR(\"fuzz-idem\");\n    ctx.deadline_ms = 20000;"
    );
    let _ = writeln!(
        o,
        "    vn_completion done{{nullptr, 1, &on_complete}};\n    const vn_status st = t.svc->invoke(t.svc->self, t.fn, &ctx, data, size, done);"
    );
    let _ = writeln!(o, "    if (st > 0) std::abort();\n    return 0;\n}}\n");
    let _ = writeln!(
        o,
        "#ifdef VN_FUZZ_STANDALONE\nint main(int argc, char** argv) {{\n    int n = 0;\n    for (int i = 1; i < argc; ++i) {{"
    );
    let _ = writeln!(
        o,
        "        std::ifstream in(argv[i], std::ios::binary);\n        if (!in) {{\n            std::fprintf(stderr, \"cannot read %s\\n\", argv[i]);\n            return 2;\n        }}"
    );
    let _ = writeln!(
        o,
        "        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());"
    );
    let _ = writeln!(
        o,
        "        LLVMFuzzerTestOneInput(bytes.data(), bytes.size());\n        ++n;\n    }}\n    std::printf(\"replayed %d input(s)\\n\", n);\n    return 0;\n}}\n#endif"
    );
    o
}

fn rust_target(
    unit: &Unit<'_>,
    iface: &str,
    func: &str,
    rust_crate: &str,
    result: Option<&str>,
) -> String {
    let mut o = String::new();
    for l in header_lines(&format!("cargo-fuzz target for `{iface}#{func}` (FZ-11).")) {
        let _ = writeln!(o, "// {l}");
    }
    let _ = writeln!(
        o,
        "// Package `{}`; plugin crate `{rust_crate}` (bindings mounted at `{rust_crate}::bindings`).",
        unit.package
    );
    let _ = writeln!(o, "#![no_main]\n");
    let _ = writeln!(o, "libfuzzer_sys::fuzz_target!(|data: &[u8]| {{");
    let check = match result {
        Some(t) => format!("|bytes: &[u8]| vn_plugin_sdk::rt::from_bytes::<{t}>(bytes).is_ok()"),
        None => "|bytes: &[u8]| bytes.is_empty()".to_string(),
    };
    let _ = writeln!(
        o,
        "    vn_plugin_sdk::fuzz::run({rust_crate}::vn_plugin_query_v1, {}, {}, data, {check});",
        names::quote(iface),
        names::quote(func)
    );
    let _ = writeln!(o, "}});");
    o
}

fn cargo_toml(unit: &Unit<'_>, rust_crate: &str, targets: &[String]) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# SPDX-License-Identifier: MIT OR Apache-2.0");
    let _ = writeln!(
        o,
        "# @generated by vn-idl {} from WIT (ADR-0006); do not edit. cargo-fuzz targets of `{}`.",
        crate::VERSION,
        unit.package
    );
    let _ = writeln!(
        o,
        "# Copy next to the plugin crate as fuzz/Cargo.toml (`cargo +nightly fuzz run <target>`); a standalone workspace."
    );
    let _ = writeln!(
        o,
        "[package]\nname = \"{}-fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\nlicense = \"MIT OR Apache-2.0\"\n",
        rust_crate.replace('_', "-")
    );
    let _ = writeln!(o, "[package.metadata]\ncargo-fuzz = true\n");
    let _ = writeln!(o, "[workspace]\n");
    let _ = writeln!(
        o,
        "[dependencies]\n# (MIT OR Apache-2.0) AND NCSA\nlibfuzzer-sys = \"0.4.13\"\nvn-plugin-sdk = {{ path = \"../../../../runtime/vn-plugin-sdk\" }}\n{} = {{ path = \"..\" }}\n",
        rust_crate.replace('_', "-")
    );
    for t in targets {
        let _ = writeln!(
            o,
            "[[bin]]\nname = \"{t}\"\npath = \"fuzz_targets/{t}.rs\"\ntest = false\ndoc = false\nbench = false\n"
        );
    }
    o
}
