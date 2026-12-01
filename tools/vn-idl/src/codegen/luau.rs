// SPDX-License-Identifier: MIT OR Apache-2.0
//! Luau output (ADR-0006 §5 "Luau binding", "Typings"): the one script binding both Luau and TS
//! (through `vn-tsc`) run on.
//!
//! - `luau/prelude.luau`: errors (`VnError`), result helpers, the handler registry, `on` dispatch,
//!   schema values and async calls (`prelude.await`: yield in Luau, a promise in TS);
//! - `luau/<side>.d.luau`: strict-mode type stubs for luau-lsp (types, namespaces, `Module`);
//! - `luau/<side>.luau`: the glue chunk the runtime calls as `glue(host, prelude)` to build the
//!   `@vn/<side>` module table from the host's raw functions (absent when ungranted);
//! - `luau/gen/<id>.{d.luau,luau}`, `luau/plugin/<id>.{d.luau,luau}` for resource and plugin packages.
//!
//! The host table contract (implemented by vn-runtime-luau's mlua glue): `host["<iface>#<fn>"]` is the
//! raw host function, present only if the capability is granted; functions returning `result<T, E>`
//! return `(ok, value_or_error)`; `async func` raw functions start the call and return a pending id
//! that `prelude.await(mode, pending)` turns into the value (yield mode) or a promise (promise mode);
//! `host["@sleep"](ms)` is the scheduler's sleep (a pending id too); `handler` arguments are prelude
//! tokens; `typed` schema arguments are schema ids; `host["@call"](kind, path, key, opts, ...)`
//! performs typed export, service and plugin calls with the host encoding and validating arguments
//! from the IR.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::model::{
    Grants, Names, SideModel, doc_lines, fn_facts, handler_target, header_lines, schema_kind,
    side_worlds, type_closure,
};
use crate::ir::{Api, Function, Index, Interface, Package, Ty, TypeDef, TypeKind, TypeRef};
use crate::names;

/// The static prelude (`@vn/prelude`).
pub const PRELUDE: &str = r#"--!strict
-- The ViNetwork Luau prelude (ADR-0006 §5): errors, results, handlers, hooks, schemas, async calls.
-- The runtime loads it once per VM as `prelude(rt)` and passes the result to every generated glue
-- chunk; scripts never see this table (only the members the glue copies into `@vn/<side>`).
--
-- `rt.mode` says how `async func` host calls complete: "yield" (Luau: the calling task suspends and
-- the call returns its value) or "promise" (TypeScript through vn-tsc: the call returns a promise
-- that settles from the runtime's job queue, X13). `rt.take(pending)` returns a finished call's
-- `(ok, value)` in yield mode. Without `rt` (tests) the mode is "yield".

export type VnResult<T, E> = { ok: true, value: T } | { ok: false, error: E }

local rt: any = ...
if type(rt) ~= "table" then
	rt = {}
end
local promiseMode = rt.mode == "promise"
local take = rt.take
local microtask = rt.microtask

local Prelude = {}

local VnError = {}
VnError.__index = VnError
VnError.__tostring = function(e: any): string
	return "VnError: " .. tostring(e.message)
end
table.freeze(VnError)

-- A thrown host error: `err.error` is the WIT error value (an enum string or a `{ tag, val }` table),
-- or the runtime's error kind ("validation", "capability", "budget", "timeout", ...).
function Prelude.error(value: any, message: string?): any
	local text = message
	if text == nil then
		if type(value) == "table" and value.tag ~= nil then
			text = tostring(value.tag)
		else
			text = tostring(value)
		end
	end
	return table.freeze(setmetatable({ error = value, message = text }, VnError))
end

function Prelude.isError(e: any): boolean
	return type(e) == "table" and getmetatable(e) == VnError
end

-- The error's case name: "locked", "stale-lease", "not-authority", "timeout", ...
function Prelude.kind(e: any): string?
	if not Prelude.isError(e) then
		return nil
	end
	local v = e.error
	if type(v) == "table" then
		return v.tag
	end
	if type(v) == "string" then
		return v
	end
	return nil
end

-- Throw mode (default): `(ok, v)` from the host becomes `v` or `error(VnError)`.
function Prelude.unwrap(ok: boolean, v: any): any
	if ok then
		return v
	end
	error(Prelude.error(v), 2)
end

-- Value mode (`@vn errors=value`): `(ok, v)` becomes `{ ok, value }` / `{ ok = false, error }`.
function Prelude.value(ok: boolean, v: any): any
	if ok then
		return { ok = true, value = v }
	end
	return { ok = false, error = v }
end

-- Handler registry: the host stores tokens, never functions.
local handlers: { [number]: (...any) -> ...any } = {}
local nextToken = 0

function Prelude.handler(fn: any): number
	if type(fn) ~= "function" then
		error(Prelude.error("invalid-arguments", "expected a function"), 3)
	end
	nextToken += 1
	handlers[nextToken] = fn
	return nextToken
end

function Prelude.release(token: number)
	handlers[token] = nil
end

-- Called by the runtime to deliver a hook, event, timer or call to a registered handler.
function Prelude.dispatch(token: number, ...: any): ...any
	local fn = handlers[token]
	if fn == nil then
		return nil
	end
	return fn(...)
end

-- A resource type handed to handlers (`own<R>` / `borrow<R>` parameters of a dispatch function): returns the
-- constructor of the script's object for a handle representation. Each method (script name -> WIT name) calls
-- `host["<iface>#<resource>.<method>"](rep, ...)` and returns nothing; the host ignores calls once the handle is
-- no longer live. `close()` / `dispose()` do nothing: the handle is borrowed for the handler's duration.
function Prelude.resource(host: any, path: string, methods: { [string]: string }): (any) -> any
	local bound: { [string]: any } = {}
	for name, wit in methods do
		bound[name] = host[path .. "." .. wit] or false
	end
	local function noop(_self: any) end
	return function(rep: any): any
		if type(rep) ~= "number" then
			return nil
		end
		local obj: { [string]: any } = { close = noop, dispose = noop }
		for name, raw in bound do
			if raw then
				obj[name] = function(_self: any, ...: any)
					raw(rep, ...)
				end
			else
				obj[name] = noop
			end
		end
		return table.freeze(obj)
	end
end

-- Wraps a handler so the positional arguments listed in `make` (position -> constructor) arrive as objects.
function Prelude.wrapHandler(fn: any, make: { [number]: (any) -> any }): any
	if type(fn) ~= "function" then
		return fn
	end
	return function(...: any): ...any
		local args = table.pack(...)
		for i, ctor in make do
			args[i] = ctor(args[i])
		end
		return fn(table.unpack(args, 1, args.n))
	end
end

-- `on(name, fn, filter?)` over a map of hook name -> raw registration function.
function Prelude.hooks(map: { [string]: any }): any
	return function(name: string, fn: any, filter: any): any
		local raw = map[name]
		if raw == nil then
			error(Prelude.error("unknown-hook", "unknown or ungranted hook " .. tostring(name)), 2)
		end
		return raw(Prelude.handler(fn), filter)
	end
end

-- A declared schema value (`@gen/<resource>` constants).
function Prelude.schema(id: string, kind: string): any
	return table.freeze({ id = id, kind = kind })
end

function Prelude.schemaId(s: any): string
	if type(s) ~= "table" or type(s.id) ~= "string" then
		error(Prelude.error("invalid-arguments", "expected a schema"), 3)
	end
	return s.id
end

-- How a settled call becomes a value: "unwrap" (result, throws), "value" (`errors=value`), "plain".
local function finish(mode: string, ok: boolean, v: any): (boolean, any)
	if mode == "value" then
		return true, Prelude.value(ok, v)
	end
	if ok then
		return true, v
	end
	return false, Prelude.error(v)
end

-- A host promise (promise mode): a thenable the vn-tsc lualib adopts (`then(self, f, r)` calls
-- `f(nil, value)`), with `then`, `catch` and `finally` for direct use. Callbacks run as jobs on the
-- runtime's queue, after the current job, as in JS.
local HostPromise = {}
HostPromise.__index = HostPromise

local function newPromise(): any
	return setmetatable({ state = "pending", value = nil, waiters = {} }, HostPromise)
end

local resolvePromise: (any, any) -> ()

local function schedule(job: () -> ())
	if microtask ~= nil then
		microtask(job)
	else
		job()
	end
end

local function settlePromise(p: any, state: string, value: any)
	if p.state ~= "pending" then
		return
	end
	p.state = state
	p.value = value
	local waiters = p.waiters
	p.waiters = {}
	for _, w in waiters do
		schedule(function()
			w(state, value)
		end)
	end
end

function resolvePromise(p: any, value: any)
	if value == p then
		settlePromise(p, "rejected", Prelude.error("type", "a promise cannot resolve to itself"))
		return
	end
	local okThen, thenFn = pcall(function()
		return (type(value) == "table" or type(value) == "userdata") and value["then"] or nil
	end)
	if not okThen then
		settlePromise(p, "rejected", thenFn)
		return
	end
	if type(thenFn) == "function" then
		local called = false
		schedule(function()
			local ok, err = pcall(thenFn, value, function(_, v)
				if not called then
					called = true
					resolvePromise(p, v)
				end
			end, function(_, r)
				if not called then
					called = true
					settlePromise(p, "rejected", r)
				end
			end)
			if not ok and not called then
				called = true
				settlePromise(p, "rejected", err)
			end
		end)
		return
	end
	settlePromise(p, "fulfilled", value)
end

local function subscribe(p: any, w: (string, any) -> ())
	if p.state == "pending" then
		table.insert(p.waiters, w)
	else
		local state, value = p.state, p.value
		schedule(function()
			w(state, value)
		end)
	end
end

HostPromise["then"] = function(self: any, onFulfilled: any, onRejected: any): any
	local nextP = newPromise()
	subscribe(self, function(state: string, value: any)
		local cb = if state == "fulfilled" then onFulfilled else onRejected
		if type(cb) ~= "function" then
			if state == "fulfilled" then
				resolvePromise(nextP, value)
			else
				settlePromise(nextP, "rejected", value)
			end
			return
		end
		local ok, r = pcall(cb, nil, value)
		if ok then
			resolvePromise(nextP, r)
		else
			settlePromise(nextP, "rejected", r)
		end
	end)
	return nextP
end

HostPromise["catch"] = function(self: any, onRejected: any): any
	return HostPromise["then"](self, nil, onRejected)
end

HostPromise["finally"] = function(self: any, onFinally: any): any
	return HostPromise["then"](self, function(_, v)
		if type(onFinally) == "function" then
			onFinally(nil)
		end
		return v
	end, function(_, r)
		if type(onFinally) == "function" then
			onFinally(nil)
		end
		error(r, 0)
	end)
end
table.freeze(HostPromise)

local pendingCalls: { [number]: { p: any, mode: string } } = {}

-- An `async func` host call: `pending` is what the raw host function returned. Yield mode suspends
-- the task until the runtime resumes it; promise mode returns a promise.
function Prelude.await(mode: string, pending: any): any
	if promiseMode then
		local p = newPromise()
		pendingCalls[pending] = { p = p, mode = mode }
		return p
	end
	coroutine.yield()
	local ok, v = take(pending)
	local fine, out = finish(mode, ok, v)
	if fine then
		return out
	end
	error(out, 2)
end

-- Runtime only (promise mode): a call finished; settle its promise.
function Prelude.settle(pending: number, ok: boolean, v: any)
	local entry = pendingCalls[pending]
	if entry == nil then
		return
	end
	pendingCalls[pending] = nil
	local fine, out = finish(entry.mode, ok, v)
	if fine then
		resolvePromise(entry.p, out)
	else
		settlePromise(entry.p, "rejected", out)
	end
end

return table.freeze(Prelude)
"#;

const BASE_TYPES: &str = r#"export type VnResult<T, E> = { ok: true, value: T } | { ok: false, error: E }
export type VnError<E> = { error: E, message: string }
export type Schema<T> = { id: string, kind: string, __type: T? }
"#;

fn header(out: &mut String, what: &str, strict: &str) {
    let lines = header_lines(what);
    for l in lines {
        let _ = writeln!(out, "-- {l}");
    }
    let _ = writeln!(out, "{strict}");
}

fn comment(out: &mut String, indent: &str, lines: &[String]) {
    for l in lines {
        if l.is_empty() {
            let _ = writeln!(out, "{indent}--");
        } else {
            let _ = writeln!(out, "{indent}-- {l}");
        }
    }
}

/// Maps IR types to Luau type text.
pub struct LuauMapper<'a> {
    pub index: &'a Index<'a>,
    pub names: &'a Names,
}

impl LuauMapper<'_> {
    fn native(&self, r: &TypeRef) -> Option<String> {
        let def = self.index.ty(r)?;
        let args = def.tags.args("native-type")?;
        args.split(',').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k.trim() == "luau").then(|| v.trim().to_string())
        })
    }

    pub fn name(&self, r: &TypeRef) -> String {
        self.native(r).unwrap_or_else(|| self.names.get(r))
    }

    pub fn ty(&self, ty: &Ty, subst: bool) -> String {
        match ty {
            Ty::Bool => "boolean".into(),
            t if t.is_int() || t.is_float() => "number".into(),
            Ty::Char | Ty::String => "string".into(),
            Ty::List { elem } if **elem == Ty::U8 => {
                if subst {
                    "T".into()
                } else {
                    "buffer".into()
                }
            }
            Ty::List { elem } => format!("{{ {} }}", self.ty(elem, subst)),
            Ty::Option { inner } => {
                let s = self.ty(inner, subst);
                if s.contains('|') || s.contains("->") || s.ends_with('?') {
                    format!("({s})?")
                } else {
                    format!("{s}?")
                }
            }
            Ty::Result { ok, err } => {
                format!(
                    "VnResult<{}, {}>",
                    self.opt(ok.as_deref(), subst),
                    self.opt(err.as_deref(), false)
                )
            }
            Ty::Tuple { items } => {
                format!(
                    "{{ {} }}",
                    items
                        .iter()
                        .map(|t| self.ty(t, subst))
                        .collect::<Vec<_>>()
                        .join(" | ")
                )
            }
            Ty::Named { r#ref } | Ty::Own { r#ref } | Ty::Borrow { r#ref } => self.name(r#ref),
            _ => "any".into(),
        }
    }

    fn opt(&self, ty: Option<&Ty>, subst: bool) -> String {
        ty.map_or("nil".into(), |t| self.ty(t, subst))
    }

    /// Return type text (`()` for none; tuples become multiple returns).
    pub fn ret(&self, f: &Function, subst: bool) -> String {
        match &f.result {
            None => "()".to_string(),
            Some(Ty::Result { ok, .. }) if !f.errors_as_values() => match ok.as_deref() {
                None => "()".into(),
                Some(Ty::Tuple { items }) => {
                    format!(
                        "({})",
                        items
                            .iter()
                            .map(|t| self.ty(t, subst))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
                Some(t) => self.ty(t, subst),
            },
            Some(Ty::Result { ok, err }) => {
                format!(
                    "VnResult<{}, {}>",
                    self.opt(ok.as_deref(), subst),
                    self.opt(err.as_deref(), false)
                )
            }
            Some(Ty::Tuple { items }) => {
                format!(
                    "({})",
                    items
                        .iter()
                        .map(|t| self.ty(t, subst))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            Some(t) => self.ty(t, subst),
        }
    }

    pub fn params(&self, f: &Function, target: Option<&Function>) -> Vec<String> {
        let typed = f.tags.value("typed");
        let payload = f.tags.value("payload");
        let handler = f.handler().map(|(p, _, _)| p);
        f.params
            .iter()
            .map(|p| {
                let name = names::luau_param(&p.name);
                let ty = if Some(p.name.as_str()) == typed {
                    "Schema<T>".to_string()
                } else if Some(p.name.as_str()) == handler {
                    match target {
                        Some(t) => self.callback(t, typed.is_some()),
                        None => "(...any) -> ...any".into(),
                    }
                } else {
                    self.ty(&p.ty, Some(p.name.as_str()) == payload)
                };
                format!("{name}: {ty}")
            })
            .collect()
    }

    pub fn callback(&self, t: &Function, subst: bool) -> String {
        let payload = t.tags.value("payload");
        let params: Vec<String> = t
            .params
            .iter()
            .map(|p| {
                let s = subst && Some(p.name.as_str()) == payload;
                format!("{}: {}", names::luau_param(&p.name), self.ty(&p.ty, s))
            })
            .collect();
        let ret = match &t.result {
            None => "()".to_string(),
            Some(r) => self.ty(r, subst && payload == Some("result")),
        };
        format!("(({}) -> {ret})", params.join(", "))
    }

    pub fn fn_type(
        &self,
        f: &Function,
        target: Option<&Function>,
        extra: Option<String>,
    ) -> String {
        let generic = if f.tags.has("typed") { "<T>" } else { "" };
        let mut params = self.params(f, target);
        if let Some(e) = extra {
            params.push(e);
        }
        let subst = f.tags.value("payload") == Some("result");
        format!("{generic}({}) -> {}", params.join(", "), self.ret(f, subst))
    }
}

/// Emit one `export type` declaration.
pub fn emit_type(out: &mut String, m: &LuauMapper<'_>, i: &Interface, t: &TypeDef) {
    let r = TypeRef {
        iface: i.path.clone(),
        name: t.name.clone(),
    };
    let name = m.names.get(&r);
    let mut doc = doc_lines(&t.docs);
    doc.push(format!("`{}`, {}", r.path(), t.gate.describe()));
    if t.tags.has("brand") {
        doc.push("opaque (branded in TypeScript)".into());
    }
    comment(out, "", &doc);
    if let Some(n) = m.native(&r) {
        let _ = writeln!(out, "export type {name} = {n}");
        return;
    }
    match &t.kind {
        TypeKind::Alias { target } => {
            let _ = writeln!(out, "export type {name} = {}", m.ty(target, false));
        }
        TypeKind::Record { fields } => {
            let _ = writeln!(out, "export type {name} = {{");
            for f in fields {
                let tags = f.tags.canonical_sorted();
                let mut d = doc_lines(&f.docs);
                if !tags.is_empty() {
                    d.push(format!("@vn {tags}"));
                }
                comment(out, "\t", &d);
                let _ = writeln!(
                    out,
                    "\t{}: {},",
                    names::luau_key(&f.name),
                    m.ty(&f.ty, false)
                );
            }
            let _ = writeln!(out, "}}");
        }
        TypeKind::Variant { cases } => {
            let parts: Vec<String> = cases
                .iter()
                .map(|c| match &c.ty {
                    None => format!("{{ tag: {} }}", names::luau_quote(&c.name)),
                    Some(t) => format!(
                        "{{ tag: {}, val: {} }}",
                        names::luau_quote(&c.name),
                        m.ty(t, false)
                    ),
                })
                .collect();
            let body = if parts.is_empty() {
                "never".to_string()
            } else {
                parts.join("\n\t| ")
            };
            let _ = writeln!(out, "export type {name} =\n\t| {body}");
        }
        TypeKind::Enum { cases } => {
            let parts: Vec<String> = cases.iter().map(|c| names::luau_quote(&c.name)).collect();
            let body = if parts.is_empty() {
                "never".to_string()
            } else {
                parts.join(" | ")
            };
            let _ = writeln!(out, "export type {name} = {body}");
        }
        TypeKind::Flags { flags } => {
            let parts: Vec<String> = flags
                .iter()
                .map(|c| format!("{}: boolean?", names::luau_key(&c.name)))
                .collect();
            let _ = writeln!(out, "export type {name} = {{ {} }}", parts.join(", "));
        }
        TypeKind::Resource { methods } => {
            let _ = writeln!(out, "export type {name} = {{");
            for f in methods {
                comment(out, "\t", &doc_lines(&f.docs));
                let mut params = vec![format!("self: {name}")];
                params.extend(m.params(f, None));
                let _ = writeln!(
                    out,
                    "\t{}: ({}) -> {},",
                    names::luau_key(&f.name),
                    params.join(", "),
                    m.ret(f, false)
                );
            }
            let _ = writeln!(
                out,
                "\t-- Release the handle now (also on garbage collection)."
            );
            let _ = writeln!(out, "\tclose: (self: {name}) -> (),");
            let _ = writeln!(out, "}}");
        }
    }
}

fn fn_comment(pkg: Option<&Package>, i: &Interface, f: &Function) -> Vec<String> {
    let mut lines = doc_lines(&f.docs);
    let mut facts = vec![format!("`{}#{}`, {}", i.path, f.name, f.gate.describe())];
    if let Some(p) = pkg {
        facts.extend(fn_facts(p, i, f));
    }
    lines.push(facts.join("; "));
    if f.returns_result() && !f.errors_as_values() {
        lines.push("throws VnError on a result error".into());
    }
    lines
}

/// Result-handling mode of a host function in glue.
fn mode(f: &Function) -> &'static str {
    if !f.returns_result() {
        "plain"
    } else if f.errors_as_values() {
        "value"
    } else {
        "unwrap"
    }
}

/// The handle parameters of a dispatch function: `(1-based position, resource path "iface#res", [(script name,
/// WIT name)])` for every `own<R>` / `borrow<R>` parameter whose resource the IR defines.
type HandleParam = (usize, String, Vec<(String, String)>);

fn handle_params(index: &Index<'_>, target: &Function) -> Vec<HandleParam> {
    let mut out = Vec::new();
    for (n, p) in target.params.iter().enumerate() {
        let (Ty::Own { r#ref } | Ty::Borrow { r#ref }) = &p.ty else {
            continue;
        };
        let Some(TypeDef {
            kind: TypeKind::Resource { methods },
            ..
        }) = index.ty(r#ref)
        else {
            continue;
        };
        let methods = methods
            .iter()
            .map(|m| (names::camel(&m.name), m.name.clone()))
            .collect();
        out.push((
            n.saturating_add(1),
            format!("{}#{}", r#ref.iface, r#ref.name),
            methods,
        ));
    }
    out
}

/// The glue wrapper body for one host function bound into table `tbl`.
fn glue_fn(
    out: &mut String,
    index: &Index<'_>,
    tbl: &str,
    i: &Interface,
    f: &Function,
    indent: &str,
) {
    let key = format!("{}#{}", i.path, f.name);
    // Handlers whose dispatch function takes resource handles get them as objects (`prelude.resource`).
    let wraps = handler_target(index, i, f)
        .map(|t| handle_params(index, t))
        .unwrap_or_default();
    let member = names::camel(&f.name);
    let typed = f.tags.value("typed");
    let handler = f.handler().map(|(p, _, _)| p);
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| names::luau_param(&p.name))
        .collect();
    let args: Vec<String> = f
        .params
        .iter()
        .map(|p| {
            let n = names::luau_param(&p.name);
            if Some(p.name.as_str()) == typed {
                format!("prelude.schemaId({n})")
            } else if Some(p.name.as_str()) == handler {
                if wraps.is_empty() {
                    format!("prelude.handler({n})")
                } else {
                    format!("prelude.handler(prelude.wrapHandler({n}, wrap))")
                }
            } else {
                n
            }
        })
        .collect();
    let call = format!("raw({})", args.join(", "));
    let body = if f.is_async {
        format!(
            "return prelude.await({}, {call})",
            names::luau_quote(mode(f))
        )
    } else {
        match mode(f) {
            "plain" => format!("return {call}"),
            "value" => format!("return prelude.value({call})"),
            _ => format!("return prelude.unwrap({call})"),
        }
    };
    let _ = writeln!(out, "{indent}do");
    let _ = writeln!(
        out,
        "{indent}\tlocal raw = host[{}]",
        names::luau_quote(&key)
    );
    let _ = writeln!(out, "{indent}\tif raw ~= nil then");
    if !wraps.is_empty() {
        let entries: Vec<String> = wraps
            .iter()
            .map(|(pos, path, methods)| {
                let m: Vec<String> = methods
                    .iter()
                    .map(|(name, wit)| {
                        format!("[{}] = {}", names::luau_quote(name), names::luau_quote(wit))
                    })
                    .collect();
                format!(
                    "[{pos}] = prelude.resource(host, {}, {{ {} }})",
                    names::luau_quote(path),
                    m.join(", ")
                )
            })
            .collect();
        let _ = writeln!(out, "{indent}\t\tlocal wrap = {{ {} }}", entries.join(", "));
    }
    let _ = writeln!(
        out,
        "{indent}\t\t{tbl}[{}] = function({})",
        names::luau_quote(&member),
        params.join(", ")
    );
    let _ = writeln!(out, "{indent}\t\t\t{body}");
    let _ = writeln!(out, "{indent}\t\tend");
    let _ = writeln!(out, "{indent}\tend");
    let _ = writeln!(out, "{indent}end");
}

/// Every generated Luau file.
pub fn generate(api: &Api) -> Vec<(String, String)> {
    generate_with(api, &Grants::all())
}

/// The files with side modules filtered to `grants` (per-resource typings, ADR-0006 §1).
pub fn generate_with(api: &Api, grants: &Grants) -> Vec<(String, String)> {
    let index = Index::new(api);
    let mut files = Vec::new();
    let mut prelude = String::new();
    let _ = writeln!(prelude, "-- SPDX-License-Identifier: MIT OR Apache-2.0");
    let _ = writeln!(
        prelude,
        "-- @generated by vn-idl {} (ADR-0006); do not edit. The `@vn/prelude` module.",
        crate::VERSION
    );
    prelude.push_str(PRELUDE);
    files.push(("luau/prelude.luau".to_string(), prelude));

    let fw_ifaces: Vec<&Interface> = super::model::framework_interfaces(api);
    let fw_types = type_closure(&index, &fw_ifaces);
    let fw_names = Names::new(fw_types.iter().copied());
    let m = LuauMapper {
        index: &index,
        names: &fw_names,
    };

    for w in side_worlds(api) {
        let side = SideModel::build_with(&index, w, grants);
        files.push((
            format!("luau/{}.d.luau", side.side),
            side_types(&m, &index, &side),
        ));
        files.push((format!("luau/{}.luau", side.side), side_glue(&index, &side)));
    }
    for p in api.packages.iter().filter(|p| !p.framework && !p.external) {
        files.extend(resource_files(&m, &index, p));
    }
    files
}

fn emit_closure(out: &mut String, m: &LuauMapper<'_>, types: &[(&Interface, &TypeDef)]) {
    let mut last = String::new();
    for (i, t) in types {
        if last != i.path {
            let _ = writeln!(out, "\n-- ---- {}", i.path);
            last = i.path.clone();
        }
        emit_type(out, m, i, t);
    }
}

fn side_types(m: &LuauMapper<'_>, index: &Index<'_>, side: &SideModel<'_>) -> String {
    let mut out = String::new();
    header(
        &mut out,
        &format!(
            "Types of the `@vn/{}` module ({}) for luau-lsp.",
            side.side, side.world.path
        ),
        "--!strict",
    );
    comment(&mut out, "", &doc_lines(&side.world.docs));
    out.push_str(BASE_TYPES);
    let ifaces: Vec<&Interface> = side.interfaces().copied().collect();
    let types = type_closure(index, &ifaces);
    emit_closure(&mut out, m, &types);
    let mut module_fields: Vec<String> = Vec::new();
    for ns in &side.namespaces {
        if ns.name.is_empty() {
            for (i, f) in &ns.members {
                let target = handler_target(index, i, f);
                let mut c = String::new();
                comment(&mut c, "\t", &fn_comment(index.package_of(&i.path), i, f));
                module_fields.push(format!(
                    "{c}\t{}: {},",
                    names::luau_key(&f.name),
                    m.fn_type(f, target, None)
                ));
            }
            continue;
        }
        let tname = format!("{}Namespace", names::pascal(&ns.name));
        let _ = writeln!(out, "\n-- namespace `{}`", ns.name);
        let _ = writeln!(out, "export type {tname} = {{");
        for (i, f) in &ns.members {
            let target = handler_target(index, i, f);
            comment(&mut out, "\t", &fn_comment(index.package_of(&i.path), i, f));
            let _ = writeln!(
                out,
                "\t{}: {},",
                names::luau_key(&f.name),
                m.fn_type(f, target, None)
            );
        }
        let _ = writeln!(out, "}}");
        module_fields.push(format!("\t{}: {tname},", names::luau_key(&ns.name)));
    }
    if !side.hooks.is_empty() {
        let parts: Vec<String> = side
            .hooks
            .iter()
            .map(|h| {
                let mut params = vec![format!("hook: {}", names::luau_quote(&h.name))];
                params.extend(m.params(h.func, h.target));
                format!("(({}) -> {})", params.join(", "), m.ret(h.func, false))
            })
            .collect();
        let _ = writeln!(
            out,
            "\n-- on(name, fn, filter?): the C§5.5 hooks of this side"
        );
        let _ = writeln!(out, "export type On =\n\t{}", parts.join("\n\t& "));
        module_fields.push("\ton: On,".into());
    }
    if side.imports.iter().any(|i| i.path == "vn:timers/timers") {
        module_fields.push(
            "\t-- Yield for `ms` (prelude, on vn:timers/timers).\n\tsleep: (ms: number) -> (),"
                .into(),
        );
    }
    module_fields.push("\t-- The prelude's error helpers: `vn.isError(e)`, `vn.kind(e)` (\"locked\", \"stale-lease\", ...).".into());
    module_fields.push("\tisError: (e: any) -> boolean,".into());
    module_fields.push("\tkind: (e: any) -> string?,".into());
    let _ = writeln!(out, "\nexport type Module = {{");
    for f in module_fields {
        let _ = writeln!(out, "{f}");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "\nreturn (nil :: any) :: Module");
    out
}

fn side_glue(index: &Index<'_>, side: &SideModel<'_>) -> String {
    let mut out = String::new();
    header(
        &mut out,
        &format!(
            "Glue of the `@vn/{}` module ({}); called by the runtime as glue(host, prelude).",
            side.side, side.world.path
        ),
        "--!nocheck",
    );
    let _ = writeln!(out, "return function(host, prelude)");
    let _ = writeln!(out, "\tlocal M = {{}}");
    for ns in &side.namespaces {
        let tbl = if ns.name.is_empty() {
            "M".to_string()
        } else {
            "ns".to_string()
        };
        let srcs: BTreeSet<&str> = ns.members.iter().map(|(i, _)| i.path.as_str()).collect();
        let _ = writeln!(
            out,
            "\t-- {} ({})",
            if ns.name.is_empty() {
                "module root".to_string()
            } else {
                format!("namespace {}", ns.name)
            },
            srcs.into_iter().collect::<Vec<_>>().join(", ")
        );
        if !ns.name.is_empty() {
            let _ = writeln!(out, "\tdo");
            let _ = writeln!(out, "\t\tlocal ns = {{}}");
        }
        let indent = if ns.name.is_empty() { "\t" } else { "\t\t" };
        for (i, f) in &ns.members {
            glue_fn(&mut out, index, &tbl, i, f, indent);
        }
        if !ns.name.is_empty() {
            let _ = writeln!(out, "\t\tif next(ns) ~= nil then");
            let _ = writeln!(
                out,
                "\t\t\tM[{}] = table.freeze(ns)",
                names::luau_quote(&ns.name)
            );
            let _ = writeln!(out, "\t\tend");
            let _ = writeln!(out, "\tend");
        }
    }
    if !side.hooks.is_empty() {
        let _ = writeln!(out, "\t-- hooks (C§5.5)");
        let _ = writeln!(out, "\tM.on = prelude.hooks({{");
        for h in &side.hooks {
            let _ = writeln!(
                out,
                "\t\t[{}] = host[{}],",
                names::luau_quote(&h.name),
                names::luau_quote(&format!("{}#{}", h.iface.path, h.func.name))
            );
        }
        let _ = writeln!(out, "\t}})");
    }
    if side.imports.iter().any(|i| i.path == "vn:timers/timers") {
        let _ = writeln!(out, "\t-- sleep (prelude, on the runtime's scheduler)");
        let _ = writeln!(out, "\tdo");
        let _ = writeln!(out, "\t\tlocal raw = host[\"@sleep\"]");
        let _ = writeln!(out, "\t\tif raw ~= nil then");
        let _ = writeln!(out, "\t\t\tM.sleep = function(ms)");
        let _ = writeln!(out, "\t\t\t\treturn prelude.await(\"plain\", raw(ms))");
        let _ = writeln!(out, "\t\t\tend");
        let _ = writeln!(out, "\t\tend");
        let _ = writeln!(out, "\tend");
    }
    let _ = writeln!(out, "\tM.isError = prelude.isError");
    let _ = writeln!(out, "\tM.kind = prelude.kind");
    let _ = writeln!(out, "\treturn table.freeze(M)");
    let _ = writeln!(out, "end");
    let _ = index;
    out
}

fn resource_files(fw: &LuauMapper<'_>, index: &Index<'_>, p: &Package) -> Vec<(String, String)> {
    let own: Vec<(&Interface, &TypeDef)> = p
        .interfaces
        .iter()
        .flat_map(|i| i.types.iter().map(move |t| (i, t)))
        .collect();
    let ifaces: Vec<&Interface> = p.interfaces.iter().collect();
    let mut closure = type_closure(index, &ifaces);
    let call_opts = TypeRef {
        iface: "vn:services/call".into(),
        name: "call-opts".into(),
    };
    let has_plugin = p.interfaces.iter().any(|i| i.tags.has("plugin-service"));
    let needs_opts = p
        .interfaces
        .iter()
        .any(|i| i.tags.has("plugin-service") || i.tags.has("service"));
    if needs_opts {
        for r in [&call_opts] {
            let extra = index.iface(&r.iface).map(|i| vec![i]).unwrap_or_default();
            for (i, t) in type_closure(index, &extra) {
                if i.path == r.iface && t.name == r.name
                    || !closure
                        .iter()
                        .any(|(a, b)| a.path == i.path && b.name == t.name)
                {
                    closure.push((i, t));
                }
            }
        }
    }
    // own names first; framework names after, qualified on clash
    let local = Names::new(own.iter().copied());
    let local_names: BTreeSet<String> = own
        .iter()
        .map(|(i, t)| {
            local.get(&TypeRef {
                iface: i.path.clone(),
                name: t.name.clone(),
            })
        })
        .collect();
    let mut map = BTreeMap::new();
    for (i, t) in &own {
        let r = TypeRef {
            iface: i.path.clone(),
            name: t.name.clone(),
        };
        let n = local.get(&r);
        map.insert(r, n);
    }
    for (i, t) in &closure {
        let r = TypeRef {
            iface: i.path.clone(),
            name: t.name.clone(),
        };
        if map.contains_key(&r) {
            continue;
        }
        let n = fw.names.get(&r);
        map.insert(
            r,
            if local_names.contains(&n) {
                format!("Vn{n}")
            } else {
                n
            },
        );
    }
    let names_map = Names::from_map(map);
    let m = LuauMapper {
        index,
        names: &names_map,
    };
    let opts_name = names_map.get(&call_opts);
    let id = names::package_module_id(&p.name);
    let kind = if has_plugin { "plugin" } else { "gen" };
    // dedupe closure, keep order
    let mut seen = BTreeSet::new();
    closure.retain(|(i, t)| seen.insert((i.path.clone(), t.name.clone())));

    let mut types = String::new();
    header(
        &mut types,
        &format!(
            "Types of the `@{kind}/{id}` module ({}) for luau-lsp.",
            p.name
        ),
        "--!strict",
    );
    comment(&mut types, "", &doc_lines(&p.docs));
    types.push_str(BASE_TYPES);
    emit_closure(&mut types, &m, &closure);
    let mut fields: Vec<String> = Vec::new();
    let mut glue = String::new();
    header(
        &mut glue,
        &format!(
            "Glue of the `@{kind}/{id}` module ({}); called as glue(host, prelude).",
            p.name
        ),
        "--!nocheck",
    );
    let _ = writeln!(glue, "return function(host, prelude)");
    let _ = writeln!(glue, "\tlocal M = {{}}");
    let call = |kind: &str, path: &str, f: &Function, key: &str, with_opts: bool| -> String {
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| names::luau_param(&p.name))
            .collect();
        let opts = if with_opts { "opts" } else { "nil" };
        let mut all = vec![
            names::luau_quote(kind),
            names::luau_quote(path),
            key.to_string(),
            opts.to_string(),
        ];
        all.extend(params.iter().cloned());
        let raw = format!("host[\"@call\"]({})", all.join(", "));
        let body = if f.is_async {
            format!(
                "return prelude.await({}, {raw})",
                names::luau_quote(mode(f))
            )
        } else {
            match mode(f) {
                "plain" => format!("return {raw}"),
                "value" => format!("return prelude.value({raw})"),
                _ => format!("return prelude.unwrap({raw})"),
            }
        };
        let mut sig = params;
        if with_opts {
            sig.push("opts".into());
        }
        format!("function({})\n\t\t\t{body}\n\t\tend", sig.join(", "))
    };
    if !has_plugin {
        for (i, t) in &own {
            if matches!(t.kind, TypeKind::Record { .. }) {
                let r = TypeRef {
                    iface: i.path.clone(),
                    name: t.name.clone(),
                };
                let n = names_map.get(&r);
                let k = schema_kind(t).unwrap_or("event");
                let _ = writeln!(
                    glue,
                    "\tM[{}] = prelude.schema({}, {})",
                    names::luau_quote(&n),
                    names::luau_quote(&r.path()),
                    names::luau_quote(k)
                );
                fields.push(format!("\t{}: Schema<{n}>,", names::luau_key(&n)));
            }
        }
    }
    for i in p.interfaces.iter().filter(|i| !i.functions.is_empty()) {
        let iname = names::pascal(&i.name);
        let member = names::camel(&i.name);
        let opts_param = |f: &Function| -> String {
            if f.tags.has("fenced") || f.tags.has("receipt") {
                format!("opts: {opts_name}")
            } else {
                format!("opts: {opts_name}?")
            }
        };
        if i.tags.has("plugin-service") {
            let _ = writeln!(
                types,
                "\n-- plugin service `{}` (grant `plugin:{id}/{}[#<method>]`)",
                i.path, i.name
            );
            let _ = writeln!(types, "export type {iname}Plugin = {{");
            let _ = writeln!(
                glue,
                "\tM[{}] = table.freeze({{",
                names::luau_quote(&member)
            );
            for f in &i.functions {
                comment(&mut types, "\t", &fn_comment(Some(p), i, f));
                let _ = writeln!(
                    types,
                    "\t{}: {},",
                    names::luau_key(&f.name),
                    m.fn_type(f, None, Some(opts_param(f)))
                );
                let path = format!("{}#{}", i.path, f.name);
                let _ = writeln!(
                    glue,
                    "\t\t[{}] = {},",
                    names::luau_quote(&names::camel(&f.name)),
                    call("plugin", &path, f, "nil", true)
                );
            }
            let _ = writeln!(types, "}}");
            let _ = writeln!(glue, "\t}})");
            fields.push(format!("\t{}: {iname}Plugin,", names::luau_key(&i.name)));
        } else if i.tags.has("service") {
            let _ = writeln!(
                types,
                "\n-- service `{}` (at-least-once, one CallId, 20 s deadline)",
                i.path
            );
            let _ = writeln!(types, "export type {iname}Proxy = {{");
            let _ = writeln!(glue, "\tlocal function {member}Proxy(key)");
            let _ = writeln!(glue, "\t\treturn table.freeze({{");
            for f in &i.functions {
                comment(&mut types, "\t", &fn_comment(Some(p), i, f));
                let _ = writeln!(
                    types,
                    "\t{}: {},",
                    names::luau_key(&f.name),
                    m.fn_type(f, None, Some(opts_param(f)))
                );
                let path = format!("{}#{}", i.path, f.name);
                let c = call("service", &path, f, "key", true)
                    .replace("\n\t\t\t", "\n\t\t\t\t")
                    .replace("\n\t\tend", "\n\t\t\tend");
                let _ = writeln!(
                    glue,
                    "\t\t\t[{}] = {c},",
                    names::luau_quote(&names::camel(&f.name))
                );
            }
            let _ = writeln!(types, "}}");
            let _ = writeln!(glue, "\t\t}})");
            let _ = writeln!(glue, "\tend");
            let keyed = i.tags.value("placement") == Some("keyed");
            if keyed {
                let key_ty = i.tags.value("key").map_or_else(
                    || "string".to_string(),
                    |k| {
                        let r = i
                            .uses
                            .iter()
                            .find(|u| u.name == k)
                            .map(|u| u.target.clone())
                            .unwrap_or(TypeRef {
                                iface: i.path.clone(),
                                name: k.to_string(),
                            });
                        m.name(&r)
                    },
                );
                let _ = writeln!(
                    types,
                    "export type {iname}Service = {{ keyed: (key: {key_ty}) -> {iname}Proxy }}"
                );
                let _ = writeln!(
                    glue,
                    "\tM[{}] = table.freeze({{ keyed = function(key) return {member}Proxy(key) end }})",
                    names::luau_quote(&member)
                );
            } else {
                let _ = writeln!(
                    types,
                    "export type {iname}Service = {{ singleton: () -> {iname}Proxy }}"
                );
                let _ = writeln!(
                    glue,
                    "\tM[{}] = table.freeze({{ singleton = function() return {member}Proxy(nil) end }})",
                    names::luau_quote(&member)
                );
            }
            fields.push(format!("\t{}: {iname}Service,", names::luau_key(&i.name)));
        } else {
            let _ = writeln!(
                types,
                "\n-- exports of `{}` (synchronous, one executor)",
                i.path
            );
            let _ = writeln!(types, "export type {iname}Exports = {{");
            let _ = writeln!(
                glue,
                "\tM[{}] = table.freeze({{",
                names::luau_quote(&member)
            );
            for f in &i.functions {
                comment(&mut types, "\t", &fn_comment(Some(p), i, f));
                let _ = writeln!(
                    types,
                    "\t{}: {},",
                    names::luau_key(&f.name),
                    m.fn_type(f, None, None)
                );
                let path = format!("{}#{}", i.path, f.name);
                let c = call("export", &path, f, "nil", false);
                let _ = writeln!(
                    glue,
                    "\t\t[{}] = {c},",
                    names::luau_quote(&names::camel(&f.name))
                );
            }
            let _ = writeln!(types, "}}");
            let _ = writeln!(glue, "\t}})");
            fields.push(format!("\t{}: {iname}Exports,", names::luau_key(&i.name)));
        }
    }
    let _ = writeln!(glue, "\treturn table.freeze(M)");
    let _ = writeln!(glue, "end");
    let _ = writeln!(types, "\nexport type Module = {{");
    for f in fields {
        let _ = writeln!(types, "{f}");
    }
    let _ = writeln!(types, "}}");
    let _ = writeln!(types, "\nreturn (nil :: any) :: Module");
    vec![
        (format!("luau/{kind}/{id}.d.luau"), types),
        (format!("luau/{kind}/{id}.luau"), glue),
    ]
}
