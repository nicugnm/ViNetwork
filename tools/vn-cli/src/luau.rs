// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Luau check every chunk of a bundle passes in `vn build` (ADR-0004 §b.6 "compiles every chunk with the pinned
//! Luau compiler under the §h caps", X14): first the runtime's own ingestion rules
//! (`vn_runtime_luau::ingest::check_source`: source only, no NUL, ≤1 MB, nesting ≤200), then a full compile with the
//! Luau compiler the runtime links (mlua, Luau only), so syntax errors and the 200-local / 255-register limits fail the
//! build instead of the node. The bytecode is discarded: bundles carry source only (F07).

/// Checks one chunk. `name` is used in the message.
pub fn check_chunk(name: &str, source: &[u8]) -> Result<(), String> {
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
        assert!(check_chunk("ok.luau", b"local x: number = 1\nreturn function() return x + 1 end\n").is_ok());
        assert!(check_chunk("interp.luau", b"local n = 2\nreturn `n = {n}`\n").is_ok());
    }

    #[test]
    fn syntax_errors_fail() {
        let e = check_chunk("bad.luau", b"local function f(\nreturn 1\n").unwrap_err();
        assert!(!e.is_empty());
        assert!(check_chunk("bad2.luau", b"if x then\n").is_err());
    }

    #[test]
    fn bytecode_nul_and_deep_nesting_fail() {
        assert!(check_chunk("bc.luau", b"\x1bLua").unwrap_err().contains("bytecode"));
        assert!(check_chunk("nul.luau", b"return 1\0").is_err());
        let deep = format!("return {}1{}", "(".repeat(300), ")".repeat(300));
        assert!(check_chunk("deep.luau", deep.as_bytes()).unwrap_err().contains("nesting"));
    }

    #[test]
    fn more_than_200_locals_fail_like_on_a_node() {
        // X14: Luau allows at most 200 live locals per function; the build must refuse what a node would refuse.
        let mut src = String::new();
        for i in 0..201 {
            src.push_str(&format!("local v{i} = {i}\n"));
        }
        src.push_str("return v0\n");
        assert!(check_chunk("locals.luau", src.as_bytes()).is_err());
        let mut ok = String::new();
        for i in 0..150 {
            ok.push_str(&format!("local v{i} = {i}\n"));
        }
        assert!(check_chunk("locals-ok.luau", ok.as_bytes()).is_ok());
    }
}
