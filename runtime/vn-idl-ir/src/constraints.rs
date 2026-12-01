// SPDX-License-Identifier: MIT OR Apache-2.0
//! Effective value constraints at one position (ADR-0006 §2, §8): the position's own tags plus every alias the type
//! passes through. The validator ([`crate::validate`]) and the generated Rust validators (`vn-idl` `codegen::rust`)
//! apply the same rules; `vn-idl` re-exports these items from `codegen::model`.

use crate::ir::{Index, Ty, TypeDef};
use crate::tags::{Range, Tags};

/// Value constraints at one position: the position's own tags plus every alias on the way.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Constraints {
    pub ranges: Vec<Range>,
    pub max_len: Option<u64>,
    pub finite: bool,
    pub allow_nonfinite: bool,
}

impl Constraints {
    pub fn from_tags(tags: &[&Tags]) -> Constraints {
        let mut c = Constraints::default();
        for t in tags {
            if let Some(Ok(r)) = t.range() {
                c.ranges.push(r);
            }
            if let Some(Ok(n)) = t.max_len() {
                c.max_len = Some(c.max_len.map_or(n, |m| m.min(n)));
            }
            c.finite |= t.has("finite");
            c.allow_nonfinite |= t.has("allow-nonfinite");
        }
        c
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty() && self.max_len.is_none() && !self.finite && !self.allow_nonfinite
    }
    /// The intersection of all ranges.
    pub fn range(&self) -> Option<Range> {
        let mut it = self.ranges.iter();
        let first = *it.next()?;
        Some(it.fold(first, |a, b| Range {
            min: a.min.max(b.min),
            max: a.max.min(b.max),
        }))
    }
}

/// Unalias `ty` and gather constraints from `own` tags plus the aliases passed through.
pub fn effective<'a>(
    index: &Index<'a>,
    ty: &'a Ty,
    own: &'a Tags,
) -> (&'a Ty, Constraints, Vec<&'a TypeDef>) {
    let (base, aliases) = index.unalias(ty);
    let mut tags: Vec<&Tags> = vec![own];
    tags.extend(aliases.iter().map(|a| &a.tags));
    (base, Constraints::from_tags(&tags), aliases)
}
