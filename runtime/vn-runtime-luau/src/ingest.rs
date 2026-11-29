// SPDX-License-Identifier: MIT OR Apache-2.0
//! Source ingestion (contracts §5.17, ADR-0004 §h "Ingestion"): what must hold before a module reaches the Luau
//! compiler.
//!
//! - **Source only, never bytecode** (F07, S-LUAUSB): a chunk whose first byte is below `\t` is how Luau bytecode
//!   starts, so it is refused here, and every load also runs in text-only mode (`ChunkMode::Text`), which makes the
//!   loader refuse bytecode a second time. NUL bytes are refused anywhere.
//! - **Nesting ≤ 200 by a linear pre-pass.** [`max_nesting`] scans once, skipping strings, long strings, comments and
//!   interpolated strings, and counts open brackets plus open blocks (`function`, `do`, `repeat` and statement
//!   `if`). Luau's own parser refuses nesting beyond 1000 cleanly (LM15), so this pass is defence in depth; its one
//!   approximation (an `if` *expression* nested directly in a `then`/`else` branch counts as a block) can only
//!   over-count, never let deeper code through.
//! - Size caps (1 MB per module, 16 MB per bundle) are enforced by [`vn_runtime_core::bundle::Bundle`].

use vn_runtime_core::error::VnError;
use vn_runtime_core::limits::{MODULE_MAX_BYTES, SOURCE_MAX_NESTING};

/// Checks one module's source against the ingestion rules (not the compiler: that runs next, in memory).
pub fn check_source(name: &str, src: &[u8]) -> Result<(), VnError> {
    if src.len() > MODULE_MAX_BYTES {
        return Err(VnError::validation(format!(
            "{name}: module exceeds {MODULE_MAX_BYTES} bytes"
        )));
    }
    if src.first().is_some_and(|b| *b < b'\t') {
        return Err(VnError::denied(format!(
            "{name}: bytecode is never accepted, only Luau source"
        )));
    }
    if src.contains(&0) {
        return Err(VnError::validation(format!("{name}: NUL bytes in source")));
    }
    let depth = max_nesting(src, SOURCE_MAX_NESTING);
    if depth > SOURCE_MAX_NESTING {
        return Err(VnError::validation(format!(
            "{name}: nesting deeper than {SOURCE_MAX_NESTING}"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Prev {
    /// Start of input or after `;`: statement position.
    Start,
    /// After something that ends an expression (name, literal, `)`, `]`, `}`, `end`): a new statement may follow.
    Value,
    /// After an operator, `=`, `(`, `,`, `return`, ...: an expression follows.
    Op,
    /// After `then`, `else`, `do`, `repeat`: a block (statement) follows.
    Block,
}

/// The deepest bracket-plus-block nesting of `src`, scanning at most until it exceeds `cap` (then returns
/// `cap + 1`). Linear in the input; never panics.
pub fn max_nesting(src: &[u8], cap: usize) -> usize {
    let mut lx = Lexer {
        s: src,
        i: 0,
        stack: Vec::new(),
        blocks: 0,
        max: 0,
        prev: Prev::Start,
    };
    lx.run(cap);
    lx.max
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    /// Open brackets: `(`, `[`, `{`, and b'`' for an interpolation brace inside a backtick string.
    stack: Vec<u8>,
    blocks: usize,
    max: usize,
    prev: Prev,
}

impl Lexer<'_> {
    fn at(&self, i: usize) -> u8 {
        self.s.get(i).copied().unwrap_or(0)
    }
    fn depth(&mut self, cap: usize) -> bool {
        let d = self.stack.len().saturating_add(self.blocks);
        self.max = self.max.max(d);
        d > cap
    }
    /// Skips a long bracket `[=*[ ... ]=*]` starting at `self.i` (which is `[`); returns false if it is not one.
    fn long_bracket(&mut self) -> bool {
        let mut j = self.i.saturating_add(1);
        let mut level = 0usize;
        while self.at(j) == b'=' {
            level = level.saturating_add(1);
            j = j.saturating_add(1);
        }
        if self.at(j) != b'[' {
            return false;
        }
        j = j.saturating_add(1);
        while j < self.s.len() {
            if self.at(j) == b']' {
                let mut k = j.saturating_add(1);
                let mut l = 0usize;
                while self.at(k) == b'=' {
                    l = l.saturating_add(1);
                    k = k.saturating_add(1);
                }
                if l == level && self.at(k) == b']' {
                    self.i = k.saturating_add(1);
                    return true;
                }
            }
            j = j.saturating_add(1);
        }
        self.i = self.s.len();
        true
    }
    fn quoted(&mut self, q: u8) {
        let mut j = self.i.saturating_add(1);
        while j < self.s.len() {
            match self.at(j) {
                b'\\' => j = j.saturating_add(2),
                b'\n' => break,
                c if c == q => {
                    j = j.saturating_add(1);
                    break;
                }
                _ => j = j.saturating_add(1),
            }
        }
        self.i = j.min(self.s.len());
    }
    /// Scans backtick-string text from `self.i` (just after the opening backtick or a closing interpolation `}`).
    /// Returns true if it stopped at an interpolation `{` (pushed), false at the closing backtick or the end.
    fn interp_text(&mut self, cap: usize) -> bool {
        while self.i < self.s.len() {
            match self.at(self.i) {
                b'\\' => self.i = self.i.saturating_add(2),
                b'`' => {
                    self.i = self.i.saturating_add(1);
                    return false;
                }
                b'{' => {
                    self.i = self.i.saturating_add(1);
                    self.stack.push(b'`');
                    self.prev = Prev::Op;
                    if self.depth(cap) {
                        self.i = self.s.len();
                    }
                    return true;
                }
                _ => self.i = self.i.saturating_add(1),
            }
        }
        false
    }
    fn word(&mut self) -> &[u8] {
        let start = self.i;
        while self.at(self.i).is_ascii_alphanumeric() || self.at(self.i) == b'_' {
            self.i = self.i.saturating_add(1);
        }
        self.s.get(start..self.i).unwrap_or(&[])
    }
    fn run(&mut self, cap: usize) {
        while self.i < self.s.len() {
            let c = self.at(self.i);
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => self.i = self.i.saturating_add(1),
                b'-' if self.at(self.i.saturating_add(1)) == b'-' => {
                    self.i = self.i.saturating_add(2);
                    if !(self.at(self.i) == b'[' && self.long_bracket()) {
                        while self.i < self.s.len() && self.at(self.i) != b'\n' {
                            self.i = self.i.saturating_add(1);
                        }
                    }
                }
                b'"' | b'\'' => {
                    self.quoted(c);
                    self.prev = Prev::Value;
                }
                b'`' => {
                    self.i = self.i.saturating_add(1);
                    if !self.interp_text(cap) {
                        self.prev = Prev::Value;
                    }
                }
                b'[' if matches!(self.at(self.i.saturating_add(1)), b'[' | b'=')
                    && self.long_bracket() =>
                {
                    self.prev = Prev::Value;
                }
                b'(' | b'[' | b'{' => {
                    self.i = self.i.saturating_add(1);
                    self.stack.push(c);
                    self.prev = Prev::Op;
                    if self.depth(cap) {
                        return;
                    }
                }
                b')' | b']' | b'}' => {
                    self.i = self.i.saturating_add(1);
                    if c == b'}' && self.stack.last() == Some(&b'`') {
                        self.stack.pop();
                        if !self.interp_text(cap) {
                            self.prev = Prev::Value;
                        }
                        continue;
                    }
                    self.stack.pop();
                    self.prev = Prev::Value;
                }
                b';' => {
                    self.i = self.i.saturating_add(1);
                    self.prev = Prev::Start;
                }
                b'0'..=b'9' => {
                    let hex = c == b'0' && matches!(self.at(self.i.saturating_add(1)), b'x' | b'X');
                    self.i = self.i.saturating_add(1);
                    loop {
                        let d = self.at(self.i);
                        let exp_sign = !hex
                            && matches!(d, b'+' | b'-')
                            && matches!(self.at(self.i.saturating_sub(1)), b'e' | b'E');
                        if d.is_ascii_alphanumeric() || d == b'_' || d == b'.' || exp_sign {
                            self.i = self.i.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    self.prev = Prev::Value;
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    let prev = self.prev;
                    let w = self.word();
                    let (open, close, next) = match w {
                        b"function" => (true, false, Prev::Op),
                        b"do" | b"repeat" => (true, false, Prev::Block),
                        // An `if` after an operator is an if-expression (no `end`); anywhere else it opens a block.
                        b"if" => (prev != Prev::Op, false, Prev::Op),
                        b"end" => (false, true, Prev::Value),
                        b"until" => (false, true, Prev::Op),
                        b"then" | b"else" => (false, false, Prev::Block),
                        b"elseif" | b"while" | b"for" | b"return" | b"and" | b"or" | b"not"
                        | b"in" | b"local" => (false, false, Prev::Op),
                        _ => (false, false, Prev::Value),
                    };
                    if open {
                        self.blocks = self.blocks.saturating_add(1);
                        if self.depth(cap) {
                            return;
                        }
                    }
                    if close {
                        self.blocks = self.blocks.saturating_sub(1);
                    }
                    self.prev = next;
                }
                b'.' if self.at(self.i.saturating_add(1)) == b'.'
                    && self.at(self.i.saturating_add(2)) == b'.' =>
                {
                    self.i = self.i.saturating_add(3);
                    self.prev = Prev::Value;
                }
                _ => {
                    self.i = self.i.saturating_add(1);
                    self.prev = Prev::Op;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_brackets_and_blocks() {
        assert_eq!(max_nesting(b"local x = 1", 200), 0);
        assert_eq!(max_nesting(b"f(g(h()))", 200), 3);
        assert_eq!(
            max_nesting(b"function a() if x then do end end end", 200),
            3
        );
        assert_eq!(max_nesting(b"repeat local t = {1} until t", 200), 2);
        // if-expressions do not open blocks.
        assert_eq!(
            max_nesting(b"local v = if a then 1 else 2 local w = 3", 200),
            0
        );
        assert_eq!(max_nesting(b"for i = 1, 3 do while x do end end", 200), 2);
    }

    #[test]
    fn strings_and_comments_are_skipped() {
        assert_eq!(max_nesting(b"local s = \"((((\" -- (((( \n", 200), 0);
        assert_eq!(
            max_nesting(b"local s = [==[ ((( ]] ]==] --[[ {{{ ]]", 200),
            0
        );
        assert_eq!(max_nesting(b"local s = `a{f(1)}b{ {2} }c`", 200), 2);
        assert_eq!(max_nesting(b"local s = 'it\\'s (' x = 1e-5", 200), 0);
    }

    #[test]
    fn deep_inputs_are_refused_linearly() {
        let deep = "(".repeat(100_000);
        assert_eq!(max_nesting(deep.as_bytes(), 200), 201);
        assert!(check_source("m", deep.as_bytes()).is_err());
        let blocks = "do ".repeat(201) + &"end ".repeat(201);
        assert!(check_source("m", blocks.as_bytes()).is_err());
        let ok = "do ".repeat(150) + &"end ".repeat(150);
        assert!(check_source("m", ok.as_bytes()).is_ok());
        // Many sibling blocks never accumulate.
        let siblings = "do end ".repeat(10_000);
        assert!(check_source("m", siblings.as_bytes()).is_ok());
    }

    #[test]
    fn bytecode_and_nul_are_refused() {
        assert!(check_source("m", b"\x06\x03rest").is_err());
        assert!(check_source("m", b"\x00").is_err());
        assert!(check_source("m", b"local a = 1\0").is_err());
        assert!(check_source("m", b"\tlocal a = 1").is_ok());
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn the_pre_pass_is_total_and_bounded(src in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let d = max_nesting(&src, SOURCE_MAX_NESTING);
            prop_assert!(d <= SOURCE_MAX_NESTING + 1);
            let _ = check_source("fuzz", &src);
        }

        #[test]
        fn luau_like_text_never_panics(src in "[a-z(){}\\[\\]`'\"=\\-\\\\ \n]{0,512}") {
            let _ = check_source("fuzz", src.as_bytes());
        }
    }
}
