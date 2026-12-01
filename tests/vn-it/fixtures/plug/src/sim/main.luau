-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: each garage operation calls the acme-garage plugin and logs `plug <case> ok <hex>` or
-- `plug <case> refused <kind>` (the test reads the server log). Arguments are the plugin wire (vn-plugin wire v1:
-- little-endian, strings as u32 length + bytes): there is no script-side plugin codec yet.
local vn = require("@vn/sim")
local gen = require("@gen/test-plug")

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

local function call(case: string, method: string, args: string)
	local ok, r = pcall(vn.plugins.call, GARAGE, method, buffer.fromstring(args))
	if ok then
		vn.log.info(`plug {case} ok {hex(buffer.tostring(r))}`)
	else
		vn.log.info(`plug {case} refused {vn.kind(r)}`)
	end
end

vn.net.on(gen.GarageOp, function(_player, d, _ctx)
	-- The entry's receipt rides along by default: the plugin sees the verified player.
	if d.op == 0 then
		call("park", "park", str(d.plate) .. u32(42) .. u16(500))
	elseif d.op == 1 then
		call("vehicles", "vehicles", "")
	elseif d.op == 2 then
		call("take", "take", str(d.plate))
	else
		-- `vehicle.plate` has max-len=8: the host's validator refuses the call before the plugin runs.
		call("invalid", "park", str(d.plate) .. u32(42) .. u16(500))
	end
end)

vn.log.info("plug started")
