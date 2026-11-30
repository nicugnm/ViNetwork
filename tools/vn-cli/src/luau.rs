// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Luau check every chunk of a bundle passes in `vn build` (ADR-0004 §b.6 "compiles every chunk with the pinned
//! Luau compiler under the §h caps", X14): first a bytecode refusal, then the runtime's own ingestion rules
//! (`vn_runtime_luau::ingest::check_source`: source only, no NUL, ≤1 MB, nesting ≤200), then a full compile with the
//! Luau compiler the runtime links (mlua, Luau only), so syntax errors and the 200-local / 255-register limits fail the
//! build instead of the node. The bytecode is discarded: bundles carry source only (F07).
//!
//! The bytecode refusal is this tool's own: Luau source never starts with a control byte other than whitespace,
//! while Luau bytecode starts with its version byte (3 to 14 for the pinned Luau 0.748, so not always below `\t`) and
//! PUC-Lua bytecode with ESC.

/// True if `source` starts like compiled bytecode rather than text: a control byte other than the Lua whitespace
/// `\t`, `\n`, `\v`, `\f`, `\r`.
pub fn looks_like_bytecode(source: &[u8]) -> bool {
    source.first().is_some_and(|&b| {
        (b < 0x20 && !matches!(b, b'\t' | b'\n' | 0x0b | 0x0c | b'\r')) || b == 0x7f
    })
}

/// Checks one chunk. `name` is used in the message.
pub fn check_chunk(name: &str, source: &[u8]) -> Result<(), String> {
    if looks_like_bytecode(source) {
        return Err(format!(
            "{name}: bytecode is never accepted, only Luau source"
        ));
    }
    vn_runtime_luau::ingest::check_source(name, source).map_err(|e| e.to_string())?;
    mlua::chunk::Compiler::new()
        .compile(source)
        .map(drop)
        .map_err(|e| match e {
            mlua::Error::SyntaxError { message, .. } => message,
            other => other.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_luau_passes() {
        assert!(
            check_chunk(
                "ok.luau",
                b"local x: number = 1\nreturn function() return x + 1 end\n"
            )
            .is_ok()
        );
        assert!(check_chunk("interp.luau", b"local n = 2\nreturn `n = {n}`\n").is_ok());
        assert!(
            check_chunk("ws.luau", b"\t\r\n\x0b\x0creturn 1\n").is_ok(),
            "leading whitespace is source"
        );
    }

    #[test]
    fn syntax_errors_fail() {
        let e = check_chunk("bad.luau", b"local function f(\nreturn 1\n").unwrap_err();
        assert!(!e.is_empty());
        assert!(check_chunk("bad2.luau", b"if x then\n").is_err());
    }

    #[test]
    fn bytecode_nul_and_deep_nesting_fail() {
        // Real bytecode from the pinned Luau compiler: its first byte is the bytecode version (14 for Luau 0.748).
        let bytecode = mlua::chunk::Compiler::new().compile("return 1").unwrap();
        let e = check_chunk("bc.luau", &bytecode).unwrap_err();
        assert!(e.contains("bytecode"), "{e}");
        // Every bytecode version byte the format allows, and PUC-Lua's ESC signature.
        for v in 0u8..=0x1f {
            let named = matches!(v, b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
            assert_eq!(looks_like_bytecode(&[v, b'x']), !named, "first byte {v:#x}");
        }
        assert!(
            check_chunk("puc.luau", b"\x1bLua")
                .unwrap_err()
                .contains("bytecode")
        );
        assert!(check_chunk("nul.luau", b"return 1\0").is_err());
        let deep = format!("return {}1{}", "(".repeat(300), ")".repeat(300));
        assert!(
            check_chunk("deep.luau", deep.as_bytes())
                .unwrap_err()
                .contains("nesting")
        );
    }

    /// `n` live locals in one function: each is initialised by a call and read at the end. At optimisation level 1
    /// (mlua's default, on nodes too) Luau folds constant locals and drops locals that are never read, so neither of
    /// those would take a register.
    fn live_locals(n: usize) -> String {
        let mut src = String::from("local function f(...)\n");
        for i in 0..n {
            src.push_str(&format!("    local v{i} = select({i}, ...)\n"));
        }
        src.push_str("    return {");
        for i in 0..n {
            src.push_str(&format!("v{i}, "));
        }
        src.push_str("}\nend\nreturn f\n");
        src
    }

    #[test]
    fn more_than_200_locals_fail_like_on_a_node() {
        // X14: Luau allows at most 200 live locals per function; the build must refuse what a node would refuse.
        let e = check_chunk("locals.luau", live_locals(201).as_bytes()).unwrap_err();
        assert!(e.contains("limit 200"), "{e}");
        assert!(check_chunk("locals-ok.luau", live_locals(200).as_bytes()).is_ok());
        // The node's loader (mlua's default compiler) refuses the same chunk.
        let lua = mlua::Lua::new();
        assert!(lua.load(live_locals(201)).into_function().is_err());
        assert!(lua.load(live_locals(200)).into_function().is_ok());
    }
}
