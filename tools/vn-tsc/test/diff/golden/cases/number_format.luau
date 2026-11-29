-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__NumberToFixed = ____lualib.__TS__NumberToFixed
local __TS__VnToString = ____lualib.__TS__VnToString
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local ____exports = {}
local ____fmt = require("lib.fmt")
local EDGE = ____fmt.EDGE
for ____, x in ipairs(EDGE) do
    local viaString = __TS__NumberToString(x)
    local viaTemplate = __TS__NumberToString(x)
    local viaConcat = "" .. __TS__NumberToString(x)
    local viaMethod = __TS__NumberToString(x)
    out(viaString .. if viaTemplate == viaString and viaConcat == viaString and viaMethod == viaString then "" else " MISMATCH")
end
out(((((((((((((("0.1" .. " ") .. "0") .. " ") .. "1e+21") .. " ") .. "1e-7") .. " ") .. "5e-324") .. " ") .. __TS__NumberToString(2 ^ 53)) .. " ") .. "1.23e-18") .. " ") .. "-1.5e+300")
out((((((("lit " .. "1e+100") .. " ") .. "-2.5e-8") .. " ") .. "16") .. " ") .. "1000000")
out((((((((__TS__NumberToString(0.1 + 0.2) .. " ") .. __TS__NumberToString(1 / 3)) .. " ") .. __TS__NumberToString(2 / 3)) .. " ") .. __TS__NumberToString(-1 / 0)) .. " ") .. __TS__NumberToString(0 / 0))
out(((("9007199254740992" .. " ") .. __TS__NumberToString(2 ^ 53 + 1)) .. " ") .. __TS__NumberToString(-2 ^ 53 - 1))
out((((__TS__NumberToString(1e+21 - 1) .. " ") .. "999999999999999900000") .. " ") .. __TS__NumberToString(1e+21 + 100000))
out((((__TS__NumberToString(1 / 3 * 0.000001) .. " ") .. __TS__NumberToString(4.35 * 100)) .. " ") .. __TS__NumberToString(1.005 * 1000))
for ____, x in ipairs({
    0,
    1,
    -1,
    255,
    -255,
    4294967295,
    2 ^ 53,
    0.5,
    -0.25,
    3.75
}) do
    out((((((((__TS__NumberToString(x) .. ": ") .. __TS__NumberToString(x, 2)) .. " ") .. __TS__NumberToString(x, 8)) .. " ") .. __TS__NumberToString(x, 16)) .. " ") .. __TS__NumberToString(x, 36))
end
out((((__TS__NumberToString(0 / 0, 16) .. " ") .. __TS__NumberToString(math.huge, 2)) .. " ") .. __TS__NumberToString(-math.huge, 36))
for ____, x in ipairs({
    0,
    -0,
    1,
    1.5,
    2.5,
    -2.5,
    1.005,
    0.000001,
    123.456,
    -0.0001,
    100000000000000000000.0,
    1e+21,
    0 / 0,
    math.huge
}) do
    out((((((__TS__NumberToString(x) .. " ") .. __TS__NumberToFixed(x, 0)) .. " ") .. __TS__NumberToFixed(x, 2)) .. " ") .. __TS__NumberToFixed(x, 5))
end
local values = {1, "s", true, false}
out(table.concat(
    __TS__ArrayMap(
        values,
        function(____, v) return __TS__VnToString(v) end
    ),
    "|"
))
local nothing = if #values > 100 then 0 else nil
out((__TS__VnToString(nothing) .. " ") .. __TS__VnToString(nothing))
local maybe = if #values > 100 then 1 else nil
out((("maybe=" .. __TS__VnToString(maybe)) .. " n=") .. __TS__NumberToString(#values))
local flag = #values > 2
out((("flag " .. __TS__VnToString(flag)) .. " ") .. __TS__VnToString(not flag))
return ____exports
