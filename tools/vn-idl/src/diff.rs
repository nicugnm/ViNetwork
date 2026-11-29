// SPDX-License-Identifier: MIT OR Apache-2.0
//! Versioning diff (ADR-0006 §4).
use std::path::Path;
use crate::ir::Api;
use crate::IdlError;
pub struct Lock;
impl Lock {
    pub fn read(_p: &Path) -> Result<Lock, IdlError> { Ok(Lock) }
    pub fn build(_api: &Api, _old: Option<&Lock>) -> Lock { Lock }
    pub fn to_json(&self) -> Result<String, IdlError> { Ok(String::new()) }
}
pub struct Report { pub findings: Vec<String> }
impl Report { pub fn has_forbidden(&self) -> bool { false } }
pub fn diff(_old: &Lock, _api: &Api) -> Report { Report { findings: Vec::new() } }
