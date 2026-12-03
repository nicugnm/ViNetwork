-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: `/g <op> <plate>` sends one garage request: 0 park (3 park with an over-long plate), 1 list, 2 take,
-- 4 list with the forged-envelope cases.
local vn = require("@vn/client")
local gen = require("@gen/acme-parking")

vn.commands.register("g", { help = "/g <op> <plate>" }, function(inv)
	local op = tonumber(inv.args[1] or "0") or 0
	local plate = inv.args[2] or "VN1"
	if op == 0 or op == 3 then
		vn.net.emit(gen.ParkRequest, { plate = plate })
	elseif op == 1 then
		vn.net.emit(gen.ListRequest, { page = 0 })
	elseif op == 2 then
		vn.net.emit(gen.TakeRequest, { plate = plate })
	else
		vn.net.emit(gen.ListRequest, { page = 1 })
	end
end)
