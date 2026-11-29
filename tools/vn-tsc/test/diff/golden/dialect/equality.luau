-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local one = "1"
local num1 = 1
out("\"1\" == 1 " .. __TS__VnToString(one == num1))
local zero = 0
local empty = ""
out("0 == \"\" " .. __TS__VnToString(zero == empty))
return ____exports
