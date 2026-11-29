-- SPDX-License-Identifier: MIT OR Apache-2.0
-- ViNetwork script binding (vn-runtime-luau): builds the `@vn/<side>` module from the raw host table.
--
-- TODO(M2-idl): hand-written minimal binding. Replace it with vn-idl's generated `luau/prelude.luau` and
-- `luau/<side>.luau` glue (ADR-0006 §5) once the Luau generator lands; the raw host table stays the seam.
--
-- Host contract (see src/api.rs): fallible raw functions return `(true, value)` or `(false, class, message)`;
-- async ones return `(true)` after registering a wait for the running task, the task then yields and
-- `host.take()` returns the delivered result. Namespaces whose capability is not granted are absent.
local host, features, side = ...

local freeze = table.freeze
local insert = table.insert
local clone = table.clone
local yield = coroutine.yield

local ErrorMeta = {}
ErrorMeta.__index = ErrorMeta
ErrorMeta.__tostring = function(e)
	return tostring(rawget(e, "class")) .. ": " .. tostring(rawget(e, "message"))
end
freeze(ErrorMeta)

-- Errors are frozen tables sharing one frozen metatable: no field, metatable or raw write can change them.
local function mkerr(class, message)
	return freeze(setmetatable({ class = class, message = message }, ErrorMeta))
end

local function isError(e)
	return type(e) == "table" and getmetatable(e) == ErrorMeta
end

local function check(ok, a, b)
	if ok then
		return a
	end
	error(mkerr(a, b), 3)
end

local take = host.take
local function await(ok, a, b)
	if not ok then
		error(mkerr(a, b), 3)
	end
	yield()
	local ok2, v, m = take()
	if not ok2 then
		error(mkerr(v, m), 3)
	end
	return v
end

local function needFn(fn)
	if type(fn) ~= "function" then
		error(mkerr("ValidationError", "expected a function"), 3)
	end
end

-- Handler registries: only this chunk and the runtime (through `internal`) can reach them.
local registry = { hook = {}, event = {}, net = {}, timer = {}, export = {} }
local function add(kind, name, fn)
	needFn(fn)
	local byName = registry[kind]
	local list = byName[name]
	if list == nil then
		list = {}
		byName[name] = list
	end
	insert(list, fn)
end
local vmTimers = {}

local function fmt(...)
	local n = select("#", ...)
	local parts = table.create(n)
	for i = 1, n do
		parts[i] = tostring((select(i, ...)))
	end
	return table.concat(parts, " ")
end

local M = {}
M.side = side
M.isError = isError

function M.on(name, fn)
	check(host.hook(name))
	add("hook", name, fn)
end

M.log = freeze({
	info = function(...)
		host.log("info", fmt(...))
	end,
	warn = function(...)
		host.log("warn", fmt(...))
	end,
	error = function(...)
		host.log("error", fmt(...))
	end,
})

M.time = freeze({ now = host.now, wall = host.wall, tick = host.tick })
M.callId = host.callId
function M.durableKey(...)
	return check(host.durableKey(...))
end
M.config = freeze({ get = host.configGet })
M.reloadState = host.reloadState

function M.sleep(ms)
	return await(host.sleep(ms))
end
function M.wait()
	return await(host.sleep(0))
end
function M.spawn(fn, ...)
	needFn(fn)
	return check(host.spawn(fn, ...))
end

local timers = {}
function timers.after(ms, fn)
	needFn(fn)
	local id = check(host.timerArm(ms))
	vmTimers[id] = { fn = fn, periodic = false }
	return id
end
function timers.tick(hz, fn)
	needFn(fn)
	local id = check(host.timerTick(hz))
	vmTimers[id] = { fn = fn, periodic = true }
	return id
end
function timers.cancel(id)
	if vmTimers[id] ~= nil then
		vmTimers[id] = nil
		host.timerCancel(id)
	end
end
if features.entityTimers then
	function timers.every(entity, ms, name, payload)
		return check(host.entityTimer(entity, ms, name, payload))
	end
	function timers.stop(entity, name)
		return check(host.entityTimerStop(entity, name))
	end
	function timers.on(name, fn)
		check(host.timerName(name))
		add("timer", name, fn)
	end
end
M.timers = freeze(timers)

M.events = freeze({
	on = function(name, fn, owner)
		needFn(fn)
		local key = check(host.listen(name, owner))
		add("event", key, fn)
	end,
	emit = function(name, payload, owner)
		return check(host.emit(name, payload, owner))
	end,
})

M.exports = freeze({
	provide = function(name, fn, callers)
		needFn(fn)
		check(host.exportDeclare(name, callers))
		registry.export[name] = { fn }
	end,
})

local net = {}
if features.netOn then
	function net.on(name, fn)
		needFn(fn)
		check(host.netListen(name))
		add("net", name, fn)
	end
end
if features.netEmit then
	function net.emitTo(player, name, payload)
		return check(host.netEmit("player", player, nil, name, payload))
	end
	function net.emitArea(space, set, name, payload)
		return check(host.netEmit("area", space, set, name, payload))
	end
	function net.emitSpace(space, name, payload)
		return check(host.netEmit("space", space, nil, name, payload))
	end
	function net.emitNear(entity, radius, name, payload)
		return check(host.netEmit("near", entity, radius, name, payload))
	end
end
if next(net) ~= nil then
	M.net = freeze(net)
end

if features.kv then
	M.kv = freeze({
		get = function(key, owner)
			return await(host.kvGet(key, owner))
		end,
		set = function(key, value, opts)
			return await(host.kvSet(key, value, opts))
		end,
		delete = function(key, opts)
			return await(host.kvDelete(key, opts))
		end,
		list = function(prefix, opts)
			return await(host.kvList(prefix, opts))
		end,
	})
end

if features.leases then
	M.leases = freeze({
		acquire = function(key, opts)
			return await(host.leaseAcquire(key, opts))
		end,
		renew = function(lease)
			return await(host.leaseRenew(lease))
		end,
		release = function(lease)
			return await(host.leaseRelease(lease))
		end,
		view = function(key)
			return await(host.leaseView(key))
		end,
	})
end

if features.links then
	M.links = freeze({
		set = function(kind, members, opts)
			return await(host.linkSet(kind, members, opts))
		end,
	})
end
if features.locks then
	M.locks = freeze({
		set = function(entity, kind, opts)
			return await(host.lockSet(entity, kind, opts))
		end,
	})
end

if features.http then
	M.http = freeze({
		fetch = function(url, opts)
			return await(host.httpFetch(url, opts))
		end,
	})
end

if features.services then
	M.services = freeze({
		call = function(resource, service, method, args, opts)
			return await(host.serviceCall(resource, service, method, args, opts))
		end,
	})
end

if features.cluster then
	M.cluster = freeze({
		publish = function(topic, payload)
			return check(host.clusterPublish(topic, payload))
		end,
	})
end

if features.natives then
	M.natives = freeze({
		has = function(name)
			return check(host.nativeHas(name))
		end,
		invoke = function(name, args)
			return check(host.nativeInvoke(name, args))
		end,
	})
end

if features.eval then
	function M.eval(source, name)
		return check(host.eval(source, name))
	end
end

-- Runtime-only entry points (never reachable from scripts).
local internal = {}

function internal.handlers(kind, name)
	local list = registry[kind][name]
	if list == nil then
		return {}
	end
	return clone(list)
end

function internal.timer(id)
	local t = vmTimers[id]
	if t == nil then
		return nil
	end
	if not t.periodic then
		vmTimers[id] = nil
	end
	return t.fn
end

local function describe(e)
	if type(e) == "string" then
		return e
	end
	if type(e) == "userdata" then
		-- A host (mlua) error: keep the message, drop the Rust-side traceback.
		local s = tostring(e)
		local cut = string.find(s, "\nstack traceback:", 1, true)
		if cut ~= nil then
			s = string.sub(s, 1, cut - 1)
		end
		if string.sub(s, 1, 15) == "runtime error: " then
			s = string.sub(s, 16)
		end
		return s
	end
	if isError(e) then
		return tostring(rawget(e, "class")) .. ": " .. tostring(rawget(e, "message"))
	end
	local ok, s = pcall(tostring, e)
	if ok and type(s) == "string" then
		return s
	end
	return "error object of type " .. typeof(e)
end

local function finish(ok, ...)
	if ok then
		return ...
	end
	error((...), 0)
end

-- Every task body runs through here: errors leave the task as strings (classified by the runtime).
function internal.run(fn, ...)
	return finish(xpcall(fn, describe, ...))
end

local function proxy(index)
	return freeze(setmetatable({}, freeze({ __index = index })))
end

-- `require("@gen/<resource>")`: the resource's exports, called synchronously through the executor.
function internal.gen(resource)
	return proxy(function(_, name)
		return function(args)
			return check(host.exportCall(resource, name, args))
		end
	end)
end

-- `require("@plugin/<plugin>")`: `.service.method(args, opts)`, async (P8).
function internal.plugin(plugin)
	return proxy(function(_, service)
		return proxy(function(_, method)
			return function(args, opts)
				return await(host.pluginCall(plugin, service, method, args, opts))
			end
		end)
	end)
end

local Shared = freeze({ isError = isError })

return freeze(M), internal, Shared
