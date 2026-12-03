-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: `/evil <item>` sends the look-alike deposit once this client sees its own ped (an event the gateway
-- receives before the avatar is placed is dropped; see the prim fixture's client).
local vn = require("@vn/client")
local gen = require("@gen/test-evil")

local pending: { string } = {}
local poll: any = nil

vn.commands.register("evil", { help = "/evil <item>" }, function(inv)
	table.insert(pending, inv.args[1] or "valid")
	if poll ~= nil then
		return
	end
	poll = vn.timers.every(50, function()
		if vn.entities.localPed() == nil or #pending == 0 then
			return
		end
		local item = table.remove(pending, 1) :: string
		vn.net.emit(gen.Deposit, { item = item })
		if #pending == 0 and poll ~= nil then
			poll:cancel()
			poll = nil
		end
	end)
end)
