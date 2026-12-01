-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: commands that send the conformance events.
--
-- A client event that reaches the gateway before the player's avatar exists is dropped there (nothing in the world
-- can receive it; at-most-once, contracts §5.2), and the world places the avatar only once its Cells are granted:
-- about 2-2.5 s after the session binds on a debug build, later on a loaded host. A command sent at a fixed client
-- frame raced that (Q2-regress, wave 5: the P4 event at frame 150 was dropped with `inputs_rejected: 1`). So every
-- event waits until this client sees its own ped: the gateway mirrored the avatar before it sent it here, so it can
-- route from then on. Events that had to wait go out about 1 s apart, like the test's own schedule (the attest cap is
-- 2/s).
local vn = require("@vn/client")
local gen = require("@gen/test-prim")

-- Interval of the wait, and polls between two queued events (about 1 s).
local POLL_MS = 50
local SPACING = 19

local queued: { () -> () } = {}
local poll: any = nil
local cooldown = 0

local function flush()
	if cooldown > 0 then
		cooldown -= 1
		return
	end
	if #queued == 0 then
		if poll ~= nil then
			poll:cancel()
			poll = nil
		end
		return
	end
	if vn.entities.localPed() == nil then
		return
	end
	local send = table.remove(queued, 1) :: () -> ()
	send()
	cooldown = SPACING
end

local function whenPlaced(send: () -> ())
	if poll == nil and vn.entities.localPed() ~= nil then
		send()
		return
	end
	table.insert(queued, send)
	if poll == nil then
		cooldown = 0
		poll = vn.timers.every(POLL_MS, flush)
	end
end

vn.commands.register("dep", { help = "/dep <case>" }, function(inv)
	local item = inv.args[1] or "valid"
	whenPlaced(function()
		vn.net.emit(gen.Deposit, { item = item })
	end)
end)

vn.commands.register("case", { help = "/case <n>" }, function(inv)
	local n = tonumber(inv.args[1] or "0") or 0
	whenPlaced(function()
		vn.net.emit(gen.RunCase, { case = n })
	end)
end)
