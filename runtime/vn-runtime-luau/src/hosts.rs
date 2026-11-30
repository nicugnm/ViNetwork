// SPDX-License-Identifier: MIT OR Apache-2.0
//! The runtime's own implementations of the generated runtime-internal interfaces
//! (`vn_runtime_core::idl::RUNTIME_INTERFACES`): log, time, ids, config, lifecycle, `script.eval`, local events,
//! exports and entity timers. They reach the VM's state and the executor; refusals of functions without a WIT error
//! type go through the VM's raise slot (the binding raises them as script errors).

use core::time::Duration;
use std::rc::{Rc, Weak};

use mlua::MultiValue;
use vn_api::entities::entities::EntityError;
use vn_api::runtime::config as vconfig;
use vn_api::runtime::eval as veval;
use vn_api::services::call::CallError;
use vn_api::support::{FromVal, Val};
use vn_api::types::core as vcore;
use vn_runtime_core::error::{ErrorKind, VnError};
use vn_runtime_core::executor::{Dispatch, LogLevel, targets};
use vn_runtime_core::host::CallerContext;
use vn_runtime_core::idem::durable_key;
use vn_runtime_core::idl::{ApiHosts, val_to_value};
use vn_runtime_core::manifest::ConfigValue;
use vn_runtime_core::side::{Profile, Side};
use vn_runtime_core::value::Value;
use vn_types::{EntityId, ResourceId};

use crate::vm::Shared;

/// Per-VM host of the runtime-internal interfaces.
pub(crate) struct VmHost {
    pub(crate) sh: Weak<Shared>,
}

impl VmHost {
    fn sh(&self) -> Option<Rc<Shared>> {
        self.sh.upgrade()
    }
    fn raise(&self, e: VnError) {
        if let Some(sh) = self.sh() {
            sh.raise.set(e);
        }
    }
    fn log(&self, level: LogLevel, message: &str) {
        if let Some(sh) = self.sh()
            && let Ok(svc) = sh.svc()
        {
            svc.log(sh.resource(), level, message);
        }
    }
}

/// Overlays the runtime-internal interfaces on a VM's (already filtered) embedder hosts.
pub(crate) fn overlay(api: &mut ApiHosts, sh: &Rc<Shared>) {
    let h = Rc::new(VmHost {
        sh: Rc::downgrade(sh),
    });
    api.runtime_log = Some(h.clone());
    api.runtime_time = Some(h.clone());
    api.runtime_ids = Some(h.clone());
    api.runtime_config = Some(h.clone());
    api.runtime_lifecycle = Some(h.clone());
    api.runtime_eval = (sh.eval.is_some() && sh.side != Side::Client).then(|| h.clone() as _);
    api.events_events = Some(h.clone());
    api.services_exports = Some(h.clone());
    if sh.side == Side::Sim {
        api.timers_entity_timers = Some(h);
    }
}

impl vn_api::runtime::log::Host<CallerContext> for VmHost {
    fn debug(&self, _ctx: &CallerContext, message: String) {
        // Dropped unless the world enables debug output: in v0 the dev profile does.
        if self.sh().is_some_and(|sh| sh.profile == Profile::Dev) {
            self.log(LogLevel::Info, &format!("debug: {message}"));
        }
    }
    fn info(&self, _ctx: &CallerContext, message: String) {
        self.log(LogLevel::Info, &message);
    }
    fn warn(&self, _ctx: &CallerContext, message: String) {
        self.log(LogLevel::Warn, &message);
    }
    fn error(&self, _ctx: &CallerContext, message: String) {
        self.log(LogLevel::Error, &message);
    }
}

impl vn_api::runtime::time::Host<CallerContext> for VmHost {
    fn now(&self, _ctx: &CallerContext) -> vcore::TimeMs {
        // Tick-derived (SR9): identical on every executor for one tick.
        let tick = self
            .sh()
            .and_then(|sh| sh.svc().ok().map(|s| s.tick()))
            .unwrap_or(0);
        let ms = u128::from(tick).saturating_mul(1000) / 30;
        vcore::TimeMs(i64::try_from(ms).unwrap_or(i64::MAX))
    }
    fn wall(&self, _ctx: &CallerContext) -> vcore::TimeMs {
        let ms = self
            .sh()
            .and_then(|sh| sh.svc().ok().map(|s| s.wall_ms()))
            .unwrap_or(0);
        vcore::TimeMs(i64::try_from(ms).unwrap_or(i64::MAX))
    }
    fn tick(&self, _ctx: &CallerContext) -> vcore::Tick {
        vcore::Tick(
            self.sh()
                .and_then(|sh| sh.svc().ok().map(|s| s.tick()))
                .unwrap_or(0),
        )
    }
}

impl vn_api::runtime::ids::Host<CallerContext> for VmHost {
    fn call_id(&self, ctx: &CallerContext) -> vcore::CallId {
        // The binding passes the running task's CallId for non-async, non-mutating calls (this one).
        vcore::CallId(ctx.call_id().to_string())
    }
    fn durable_key(&self, ctx: &CallerContext, parts: Vec<String>) -> vcore::IdemKey {
        let refs: Vec<&[u8]> = parts.iter().map(String::as_bytes).collect();
        vcore::IdemKey(
            durable_key(ctx.resource().as_str(), &refs)
                .as_str()
                .to_owned(),
        )
    }
}

impl vconfig::Host<CallerContext> for VmHost {
    fn get(&self, _ctx: &CallerContext, key: String) -> Option<vconfig::ConfigValue> {
        let sh = self.sh()?;
        #[allow(clippy::cast_precision_loss)]
        sh.config.get(&key).map(|v| match v {
            ConfigValue::Bool(b) => vconfig::ConfigValue::Boolean(*b),
            ConfigValue::Int(i) => vconfig::ConfigValue::Number(*i as f64),
            ConfigValue::Number(n) => vconfig::ConfigValue::Number(*n),
            ConfigValue::String(s) => vconfig::ConfigValue::Text(s.clone()),
        })
    }
}

impl vn_api::runtime::lifecycle::Host<CallerContext> for VmHost {
    fn reload_state(&self, _ctx: &CallerContext) -> Option<Vec<u8>> {
        let sh = self.sh()?;
        let saved = sh.saved.borrow_mut().take();
        match saved? {
            Value::Buffer(b) | Value::String(b) => Some(b),
            _ => None,
        }
    }
}

impl veval::Host<CallerContext> for VmHost {
    fn eval(
        &self,
        _ctx: &CallerContext,
        name: String,
        source: String,
    ) -> Result<Option<String>, veval::EvalError> {
        let Some(sh) = self.sh() else {
            return Err(veval::EvalError::Other);
        };
        let Some(policy) = &sh.eval else {
            return Err(veval::EvalError::Other);
        };
        let Some(lua) = sh
            .lua
            .borrow()
            .as_ref()
            .and_then(mlua::WeakLua::try_upgrade)
        else {
            return Err(veval::EvalError::Other);
        };
        let name_ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
        if !name_ok {
            sh.raise.set(VnError::validation(
                "eval chunk names are [A-Za-z0-9_.-]{1,64}",
            ));
            return Err(veval::EvalError::Other);
        }
        if let Err(e) = crate::ingest::check_source(&name, source.as_bytes()) {
            return Err(veval::EvalError::Syntax(e.message().to_owned()));
        }
        if let Ok(svc) = sh.svc() {
            svc.log(
                sh.resource(),
                LogLevel::Info,
                &format!(
                    "script.eval {name}: {} bytes, {} grants",
                    source.len(),
                    policy.grants.len()
                ),
            );
        }
        // TODO(M2): eval'd chunks get pure modules only; operator-approved `script.eval.grants` are not bound yet.
        let f = match crate::binding::compile_eval(&lua, &sh, &name, source.as_bytes()) {
            Ok(f) => f,
            Err(mlua::Error::SyntaxError { message, .. }) => {
                return Err(veval::EvalError::Syntax(message));
            }
            Err(e) => return Err(veval::EvalError::Runtime(crate::vm::describe(&e).1)),
        };
        match f.call::<MultiValue>(()) {
            Ok(vals) => Ok(match vals.into_iter().next() {
                None | Some(mlua::Value::Nil) => None,
                Some(mlua::Value::String(s)) => Some(s.to_string_lossy()),
                Some(mlua::Value::Number(n)) => Some(n.to_string()),
                #[allow(clippy::cast_precision_loss)]
                Some(mlua::Value::Integer(n)) => Some(n.to_string()),
                Some(mlua::Value::Boolean(b)) => Some(b.to_string()),
                Some(other) => Some(other.type_name().to_owned()),
            }),
            Err(e) => {
                let (oom, msg) = crate::vm::describe(&e);
                if oom || sh.budget_killed() {
                    Err(veval::EvalError::Budget)
                } else {
                    Err(veval::EvalError::Runtime(msg))
                }
            }
        }
    }
}

impl vn_api::events::events::Host<CallerContext> for VmHost {
    fn emit(&self, _ctx: &CallerContext, schema: vcore::SchemaId, payload: Val) {
        let Some(sh) = self.sh() else { return };
        let svc = match sh.svc() {
            Ok(s) => s,
            Err(e) => return self.raise(e),
        };
        let value = val_to_value(&payload);
        match svc.emit_local(&sh.key, &schema, value, sh.remaining()) {
            Ok(true) => {
                // The emitter listens itself: its own handlers run inline, as tasks of this VM.
                let ctx = sh
                    .running()
                    .ok()
                    .and_then(|id| sh.task_info(id))
                    .map(|(c, _, _)| c)
                    .unwrap_or_default();
                let d = Dispatch::new(targets::ON_LOCAL_EVENT, vec![payload])
                    .matching("schema", Val::Str(schema))
                    .context(ctx);
                if let Err(e) = sh.dispatch_inline(&d) {
                    self.raise(VnError::new(ErrorKind::Script, e.to_string()));
                }
            }
            Ok(false) => {}
            Err(e) => self.raise(e),
        }
    }
}

fn call_error_of(e: &VnError) -> CallError {
    match e.kind() {
        ErrorKind::Capability | ErrorKind::Denied | ErrorKind::NotFound => CallError::NotPermitted,
        ErrorKind::Unavailable => CallError::Unavailable,
        ErrorKind::Timeout => CallError::Timeout,
        ErrorKind::StaleLease => CallError::StaleLease,
        ErrorKind::Validation => CallError::InvalidArguments,
        _ => CallError::Other,
    }
}

impl vn_api::services::exports::Host<CallerContext> for VmHost {
    fn invoke(
        &self,
        _ctx: &CallerContext,
        target: vcore::ResourceName,
        name: vn_api::services::exports::ExportName,
        args: Vec<u8>,
    ) -> Result<Vec<u8>, CallError> {
        let sh = self.sh().ok_or(CallError::Unavailable)?;
        let svc = sh.svc().map_err(|e| call_error_of(&e))?;
        let owner = ResourceId::new(&target).map_err(|_| CallError::InvalidArguments)?;
        match svc.call_export(&sh.key, &owner, &name, args, sh.remaining()) {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => {
                let mut cx = vn_api::support::Cx::new("vn:services/exports#invoke", false);
                Err(CallError::from_val(&e, &mut cx).unwrap_or(CallError::InvalidResult))
            }
            Err(e) => {
                if e.kind() == ErrorKind::Script || e.kind() == ErrorKind::Budget {
                    self.log(LogLevel::Warn, &format!("export {target}.{name}: {e}"));
                }
                Err(call_error_of(&e))
            }
        }
    }
}

impl vn_api::timers::entity_timers::Host<CallerContext> for VmHost {
    fn arm(
        &self,
        _ctx: &CallerContext,
        e: vcore::EntityId,
        name: vn_api::timers::entity_timers::TimerName,
        ms: u32,
        repeat: bool,
        payload: Vec<u8>,
    ) -> Result<(), EntityError> {
        let sh = self.sh().ok_or(EntityError::Other)?;
        let entity = EntityId::new(e.0).map_err(|_| EntityError::NotFound)?;
        let svc = sh.svc().map_err(|_| EntityError::Other)?;
        svc.arm_entity_timer(
            sh.resource(),
            entity,
            &name,
            Duration::from_millis(u64::from(ms)),
            repeat,
            payload,
        )
        .map_err(|err| {
            // Names, payload size and period are script errors; the WIT error type covers the entity only.
            self.raise(err);
            EntityError::Other
        })
    }
    fn disarm(
        &self,
        _ctx: &CallerContext,
        e: vcore::EntityId,
        name: vn_api::timers::entity_timers::TimerName,
    ) -> Result<bool, EntityError> {
        let sh = self.sh().ok_or(EntityError::Other)?;
        let entity = EntityId::new(e.0).map_err(|_| EntityError::NotFound)?;
        let svc = sh.svc().map_err(|_| EntityError::Other)?;
        Ok(svc.cancel_entity_timer(sh.resource(), entity, &name))
    }
}
