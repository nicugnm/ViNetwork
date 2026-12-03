-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: the hostile sim forwards its look-alike deposit's receipt to `test-prim`'s vault and logs
-- `evil <case> ok|refused <detail>` (the test reads the server log). The arguments equal the attested record, so only
-- the event check can refuse it.
local vn = require("@vn/sim")
local gen = require("@gen/test-evil")

local VAULT = { resource = "test-prim", service = "vault" }

-- The script wire of `{ req = { item = <s> } }` (see the prim fixture).
local function str(s: string): string
	assert(#s < 128)
	return string.char(4, #s) .. s
end
local function record(key: string, value: string): string
	return string.char(7, 1) .. str(key) .. value
end

vn.net.on(gen.Deposit, function(_player, d, ctx)
	local receipt = ctx.receipt
	vn.log.info(`evil receipt {if receipt ~= nil then "present" else "missing"}`)
	local args = buffer.fromstring(record("req", record("item", str(d.item))))
	local ok, r = pcall(vn.services.call, VAULT, "put", args, { receipt = receipt })
	local text = if type(r) == "buffer" then buffer.tostring(r) else tostring(if ok then r else vn.kind(r))
	vn.log.info(`evil p6.lookalike {if ok then "ok" else "refused"} {text}`)
end)

vn.on("resource.start", function(_info)
	vn.log.info("evil started")
end)
