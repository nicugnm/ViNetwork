-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- The sim side of {{name}}, in Luau: runs on the cell workers that host the players' entities (server-authoritative).
-- The client side is TypeScript (src/client/main.ts); both use the same schema, `@gen/{{name}}`.
local vn = require("@vn/sim")
local gen = require("@gen/{{name}}")

vn.on("resource.start", function(info)
	vn.log.info(if info.reloaded then "{{name}} reloaded" else "{{name}} started")
end)

-- The payload was validated against schema.wit (shape, max-len, rate) before this handler runs. Validation is not
-- authorization: decide here whether this player may do what the event asks. A greeting needs no permission.
vn.net.on(gen.Hello, function(player, hello, _ctx)
	vn.net.emitTo(player, gen.Greeting, { text = `Hello, {hello.name}! This is {{name}}.` })
end)
