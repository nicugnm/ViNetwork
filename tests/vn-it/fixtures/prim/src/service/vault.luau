-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: the vault service (P6 receipts, P4 fenced collect).
local vn = require("@vn/service")

local collected = 0
local puts = 0

vn.services.serve("vault", function(method, _args, ctx)
	if method == "put" then
		local who = if ctx.attested ~= nil then tostring(ctx.attested.player) else "nobody"
		puts += 1
		vn.log.info(`vault put {puts} ran for {who}`)
		return { ok = true, value = buffer.fromstring(`put:{who}`) }
	elseif method == "collect" then
		collected += 1
		local epoch = if ctx.fence ~= nil then tostring(ctx.fence.epoch) else "none"
		vn.log.info(`vault collect {collected} epoch {epoch}`)
		return { ok = true, value = buffer.fromstring(`collected:{collected}`) }
	end
	return { ok = true, value = buffer.fromstring("unknown") }
end)
