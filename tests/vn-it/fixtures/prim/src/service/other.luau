-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Test fixture: a second service; deposit receipts are not for it.
local vn = require("@vn/service")

vn.services.serve("other", function(_method, _args, _ctx)
	vn.log.info("other put ran")
	return { ok = true, value = buffer.fromstring("other") }
end)
