-- SPDX-License-Identifier: MIT OR Apache-2.0
--!strict
-- Pure code shared by every side: no host calls, only `@vn/shared` and relative requires.
local M = {}

-- The text the server sends back.
function M.text(name: string): string
	return `Hello, {name}! This is {{name}}.`
end

return M
