-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__VnMathRound = ____lualib.__TS__VnMathRound
local __TS__MathTrunc = ____lualib.__TS__MathTrunc
local __TS__MathSign = ____lualib.__TS__MathSign
local __TS__VnPow = ____lualib.__TS__VnPow
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__VnMathMax = ____lualib.__TS__VnMathMax
local __TS__VnMathMin = ____lualib.__TS__VnMathMin
local ____exports = {}
local ____fmt = require("lib.fmt")
local EDGE = ____fmt.EDGE
local num = ____fmt.num
for ____, x in ipairs(EDGE) do
    out((((((((((((num(x) .. ": floor=") .. num(math.floor(x))) .. " ceil=") .. num(math.ceil(x))) .. " round=") .. num(__TS__VnMathRound(x))) .. " trunc=") .. num(__TS__MathTrunc(x))) .. " sign=") .. num(__TS__MathSign(x))) .. " abs=") .. num(math.abs(x)))
end
for ____, x in ipairs({
    0,
    -0,
    0.25,
    1,
    2,
    4,
    1e-300,
    1e+300,
    0 / 0,
    math.huge,
    -1
}) do
    out((((((num(x) .. ": sqrt=") .. num(math.sqrt(x))) .. " ln=") .. num(math.log(x))) .. " exp=") .. num(math.exp(x)))
end
for ____, ____value in ipairs({
    {2, 10},
    {2, 0.5},
    {-8, 1 / 3},
    {0, 0},
    {0 / 0, 0},
    {1, 0 / 0},
    {1, math.huge},
    {-1, math.huge},
    {-1, -math.huge},
    {0.5, math.huge},
    {2, -math.huge},
    {-0, -1},
    {0, -1},
    {-2, 3},
    {10, 21},
    {10, -7},
    {math.huge, 0},
    {-math.huge, 3}
}) do
    local a = ____value[1]
    local b = ____value[2]
    out((((((("pow(" .. num(a)) .. ", ") .. num(b)) .. ") = ") .. num(__TS__VnPow(a, b))) .. " ") .. num(__TS__VnPow(a, b)))
end
local sq = 3
sq = sq ^ 3
out((((("sq=" .. __TS__NumberToString(sq)) .. " ") .. __TS__NumberToString(__TS__VnPow(2, 3 ^ 2))) .. " ") .. __TS__NumberToString((-2) ^ 2))
out((((((("max=" .. num(__TS__VnMathMax(1, 3, 2))) .. " min=") .. num(__TS__VnMathMin(1, 3, 2))) .. " max0=") .. num(__TS__VnMathMax(-0, 0))) .. " min0=") .. num(__TS__VnMathMin(0, -0)))
out((((((("maxNaN=" .. num(__TS__VnMathMax(1, 0 / 0, 3))) .. " minNaN=") .. num(__TS__VnMathMin(0 / 0, 1))) .. " maxNone=") .. num(__TS__VnMathMax())) .. " minNone=") .. num(__TS__VnMathMin()))
out((((("atan2=" .. num(math.atan2(1, 1))) .. " ") .. num(math.atan2(-0, -1))) .. " ") .. num(math.atan2(0, -0)))
out((((((((((("trig=" .. num(math.sin(0))) .. " ") .. num(math.cos(0))) .. " ") .. num(math.tan(0))) .. " ") .. num(math.asin(1))) .. " ") .. num(math.acos(1))) .. " ") .. num(math.atan(1)))
out((("log10=" .. num(math.log(1000, 10))) .. " log2=") .. num(math.log(8, 2)))
out((((((("PI=" .. num(math.pi)) .. " E=") .. num(2.718281828459045)) .. " LN2=") .. num(0.6931471805599453)) .. " SQRT2=") .. num(1.4142135623730951))
out((((((((("fround-free arithmetic: " .. num(0.1 * 3)) .. " ") .. num(10000000000000000.0 + 1)) .. " ") .. num(2 ^ 53 + 1 - 2 ^ 53)) .. " ") .. num(5e-324 / 2)) .. " ") .. num(-5e-324 / 2))
out((((((((((((("div: " .. num(1 / 0)) .. " ") .. num(-1 / 0)) .. " ") .. num(1 / -0)) .. " ") .. num(0 / 0)) .. " ") .. num(-0 * 5)) .. " ") .. num(-0 + 0)) .. " ") .. num(-0 - 0))
local i = 0
local ____i_0 = i
i = ____i_0 + 1
local ____i_1 = i
i = ____i_1 + 1
i = i + 1
local ____i_3 = i
local ____i_2 = i
i = ____i_2 - 1
i = i - 1
local incs = {
    ____i_0,
    ____i_1,
    ____i_3,
    ____i_2,
    i
}
out((("incs=" .. table.concat(incs, ",")) .. " i=") .. __TS__NumberToString(i))
return ____exports
