-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- The client side of {{name}}: runs in the player's client. Never trust it on the server: everything it sends is
-- checked there again.
local vn = require("@vn/client")
local gen = require("@gen/{{name}}")

vn.net.on(gen.Greeting, function(greeting)
	vn.log.info(greeting.text)
end)

vn.on("resource.start", function(_info)
	vn.net.emit(gen.Hello, { name = "player" })
end)
