-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: `/g <op> <plate>` sends one garage operation.
local vn = require("@vn/client")
local gen = require("@gen/test-plug")

vn.commands.register("g", { help = "/g <op> <plate>" }, function(inv)
	vn.net.emit(gen.GarageOp, { op = tonumber(inv.args[1] or "0") or 0, plate = inv.args[2] or "VN1" })
end)
