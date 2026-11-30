-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Test fixture of vn-mock-client: runs in the client's Luau VM, calls two of the mock adapter's synthetic natives
-- (always-tier classes), handles the dev-server double's `greeting` event and answers it with a `ping`; the host
-- forwards the log lines to the core's log callback.
local vn = require("@vn/client")
local natives = require("@vn/natives")

vn.on("resource.start", function()
	local echoed = natives.invoke("mock.echo", { 42 })
	local count = natives.invoke("mock.entity_count", {})
	vn.log.info("hello from vn-mock-client echo=" .. tostring(echoed) .. " entities>=" .. tostring(count >= 0))
end)

vn.net.on({ id = "greeting" }, function(payload)
	vn.log.info("greeting: " .. payload.text)
	vn.net.emit({ id = "ping" }, { n = 1 })
end)
