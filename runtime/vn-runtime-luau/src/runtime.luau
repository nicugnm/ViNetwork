-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-runtime-luau's own chunk (not part of the script API, which is the generated glue). Called once per VM as
-- `chunk(prelude, raws, cancel)` with the generated prelude, the raw Rust host functions keyed by the generated
-- `"<pkg>/<iface>#<fn>"` names and the subscription canceller. It returns:
--
-- * `host`: the host table the generated glue expects (`sdk/types/luau/<side>.luau`, ADR-0006 §5 contract):
--   functions returning `result<T, E>` return `(ok, value_or_error)`, `async func`s a pending id, registrations a
--   subscription; runtime refusals raise the prelude's `VnError`;
-- * `run(fn, ...)`: the body of every task; script errors leave it as text the runtime logs and classifies.
--
-- Raw functions return a status first: 0 plain value, 1 result ok, 2 result error, 3 pending id, 4 subscription id,
-- 5 runtime error `(kind, message)`.
local prelude, raws, cancelRaw = ...

local freeze = table.freeze
local makeError = prelude.error
local isError = prelude.isError

-- A registration's handle: `cancel()` / `close()`, idempotent (the `vn:types/core.subscription` resource).
local function subscription(id)
	local done = false
	local function cancel()
		if not done then
			done = true
			cancelRaw(id)
		end
	end
	return freeze({ cancel = cancel, close = cancel })
end

local function adapt(raw)
	return function(...)
		local st, a, b = raw(...)
		if st == 0 then
			return a
		elseif st == 1 then
			return true, a
		elseif st == 2 then
			return false, a
		elseif st == 3 then
			return a
		elseif st == 4 then
			return subscription(a)
		end
		error(makeError(a, b), 2)
	end
end

local host = {}
for key, raw in raws do
	host[key] = adapt(raw)
end
freeze(host)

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
		local kind = rawget(e, "error")
		if type(kind) == "table" then
			kind = rawget(kind, "tag")
		end
		return tostring(kind) .. ": " .. tostring(rawget(e, "message"))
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
local function run(fn, ...)
	return finish(xpcall(fn, describe, ...))
end

return host, run
