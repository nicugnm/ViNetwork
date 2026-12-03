-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: each garage request calls the acme-garage plugin and logs `plug <case> ok <hex>` or
-- `plug <case> refused <kind>` (the test reads the server log). Arguments are the plugin wire (vn-plugin wire v1:
-- little-endian, strings as u32 length + bytes): there is no script-side plugin codec yet.
local vn = require("@vn/sim")
local gen = require("@gen/acme-parking")

local GARAGE = { plugin = "acme-garage", service = "garage" }

local function u32(n: number): string
	local b = buffer.create(4)
	buffer.writeu32(b, 0, n)
	return buffer.tostring(b)
end
local function u16(n: number): string
	local b = buffer.create(2)
	buffer.writeu16(b, 0, n)
	return buffer.tostring(b)
end
local function str(s: string): string
	return u32(#s) .. s
end
local function hex(s: string): string
	return (string.gsub(s, ".", function(c)
		return string.format("%02x", string.byte(c))
	end))
end

local function call(case: string, method: string, args: string, opts: any?)
	local ok, r = pcall(vn.plugins.call, GARAGE, method, buffer.fromstring(args), opts)
	if ok then
		vn.log.info(`plug {case} ok {hex(buffer.tostring(r))}`)
	else
		vn.log.info(`plug {case} refused {vn.kind(r)}`)
	end
end

-- The entry's receipt with the last byte of its attested record changed: it still decodes, but its payload digest
-- no longer matches the gateway's signature (a forged envelope).
local function forged(receipt: buffer): buffer
	local s = buffer.tostring(receipt)
	local last = string.byte(s, #s)
	return buffer.fromstring(string.sub(s, 1, #s - 1) .. string.char(if last == 0 then 1 else 0))
end

-- `park` and `take` spend the entry's receipt (it rides along by default) and bind its plate: the plugin acts for the
-- verified player. A plate over `vehicle.plate`'s max-len=8 is refused by the host's validator before the plugin runs.
vn.net.on(gen.ParkRequest, function(_player, d, _ctx)
	local case = if #d.plate > 8 then "invalid" else "park"
	call(case, "park", str(d.plate) .. u32(42) .. u16(500))
end)

vn.net.on(gen.TakeRequest, function(_player, d, _ctx)
	call("take", "take", str(d.plate))
end)

-- `vehicles` reads for the player of the carried receipt (evidence). `page = 1`: the negative cases with a forged
-- envelope: the read gets no acting player (the plugin answers `no-player`), the spend is refused.
vn.net.on(gen.ListRequest, function(_player, d, ctx)
	if d.page == 0 then
		call("vehicles", "vehicles", "")
	elseif ctx.receipt ~= nil then
		local bad = forged(ctx.receipt)
		call("forged-read", "vehicles", "", { receipt = bad })
		call("forged-park", "park", str("VNX") .. u32(42) .. u16(500), { receipt = bad })
	else
		vn.log.info("plug forged-read refused no-receipt")
	end
end)

vn.log.info("plug started")
