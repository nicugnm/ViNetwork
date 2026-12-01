-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: the sim side drives the P6 receipt cases and the P4 fence cases against the services, and logs one
-- `prim <case> <outcome>` line per step (the test reads the server log).
local vn = require("@vn/sim")
local gen = require("@gen/test-prim")

local VAULT = { resource = "test-prim", service = "vault" }
local OTHER = { resource = "test-prim", service = "other" }

-- The script wire of a one-field record of strings or numbers (`vn_runtime_core::wire`: map tag 7, LEB128 count,
-- string key tag 4; string tag 4, number tag 3 + f64 LE). There is no script-side codec for raw service arguments
-- until `vn build` passes the callee's schema codec to the runtime (typed `@gen` calls).
local function str(s: string): string
	assert(#s < 128)
	return string.char(4, #s) .. s
end
local function num(n: number): string
	local b = buffer.create(9)
	buffer.writeu8(b, 0, 3)
	buffer.writef64(b, 1, n)
	return buffer.tostring(b)
end
local function record(key: string, value: string): string
	return string.char(7, 1) .. str(key) .. value
end
local function putArgs(item: string): buffer
	return buffer.fromstring(record("req", record("item", str(item))))
end
local function collectArgs(n: number): buffer
	return buffer.fromstring(record("n", num(n)))
end

local function report(case: string, ok: boolean, detail: any)
	local text = if type(detail) == "buffer" then buffer.tostring(detail) else tostring(detail)
	vn.log.info(`prim {case} {if ok then "ok" else "refused"} {text}`)
end

local function call(case: string, target, method: string, args: buffer, opts)
	local ok, r = pcall(vn.services.call, target, method, args, opts)
	report(case, ok, r)
	return ok
end

-- P6: one deposit event per case; `item` names it.
vn.net.on(gen.Deposit, function(_player, d, ctx)
	local receipt = ctx.receipt
	vn.log.info(`prim receipt {d.item} {if receipt ~= nil then "present" else "missing"}`)
	if d.item == "valid" then
		call("p6.valid", VAULT, "put", putArgs(d.item), { receipt = receipt })
	elseif d.item == "replay" then
		call("p6.replay.first", VAULT, "put", putArgs(d.item), { receipt = receipt })
		call("p6.replay.again", VAULT, "put", putArgs(d.item), { receipt = receipt })
	elseif d.item == "subst" then
		call("p6.subst", VAULT, "put", putArgs("forged"), { receipt = receipt })
	elseif d.item == "cross" then
		call("p6.cross", OTHER, "put", putArgs(d.item), { receipt = receipt })
	elseif d.item == "expire" then
		vn.sleep(34000)
		call("p6.expired", VAULT, "put", putArgs(d.item), { receipt = receipt })
	elseif d.item == "invalid" then
		-- Arguments that do not match the method's IDL types (ADR-0006 §8): refused before the turn.
		call("p6.invalid", VAULT, "put", buffer.fromstring(record("req", num(7))), { receipt = receipt })
	end
end)

-- P4: a fenced lease held by the player's ped.
vn.net.on(gen.RunCase, function(player, _c, _ctx)
	local ped = vn.players.ped(player)
	if ped == nil then
		vn.log.info("prim p4.acquire refused no-ped")
		return
	end
	local r = vn.leases.acquire("route-1", { holder = { entity = ped }, ttlS = 30 })
	if not r.ok then
		vn.log.info(`prim p4.acquire refused {tostring(r.err and r.err.tag)}`)
		return
	end
	local lease = r.value
	vn.log.info(`prim p4.acquire ok epoch {tostring(lease.epoch)}`)
	call("p4.fenced", VAULT, "collect", collectArgs(1), { fence = lease })
	-- A forged next epoch is never admitted.
	call("p4.forged", VAULT, "collect", collectArgs(1), { fence = { key = lease.key, epoch = lease.epoch + 1 } })
	-- A fenced method without a fence is refused.
	call("p4.unfenced", VAULT, "collect", collectArgs(1), nil)
	-- After the release the old epoch is stale.
	vn.leases.release(lease)
	call("p4.released", VAULT, "collect", collectArgs(1), { fence = lease })
	-- A new holder gets a higher epoch; only it is admitted (exactly one of two copies succeeds).
	local again = vn.leases.acquire("route-1", { holder = { entity = ped }, ttlS = 30 })
	if again.ok then
		vn.log.info(`prim p4.reacquire ok epoch {tostring(again.value.epoch)}`)
		call("p4.split.old", VAULT, "collect", collectArgs(1), { fence = lease })
		call("p4.split.new", VAULT, "collect", collectArgs(1), { fence = again.value })
	else
		vn.log.info(`prim p4.reacquire refused {tostring(again.err and again.err.tag)}`)
	end
end)

vn.on("resource.start", function(_info)
	vn.log.info("prim started")
end)
