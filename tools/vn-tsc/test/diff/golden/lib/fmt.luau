-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__StringReplaceAll = ____lualib.__TS__StringReplaceAll
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local ____exports = {}
--- JS String(x), plus a marker for -0 (String(-0) is "0").
function ____exports.num(x)
    if x == 0 and 1 / x < 0 then
        return "-0"
    end
    return __TS__NumberToString(x)
end
--- Control characters as escapes, so a value fits on one output line.
function ____exports.esc(s)
    return __TS__StringReplaceAll(
        __TS__StringReplaceAll(
            __TS__StringReplaceAll(
                __TS__StringReplaceAll(s, "\\", "\\\\"),
                "\n",
                "\\n"
            ),
            "\r",
            "\\r"
        ),
        "\t",
        "\\t"
    )
end
--- Writes `label: v1 v2 ...` with num() for every value.
function ____exports.show(label, ...)
    local values = {...}
    out((label .. ": ") .. table.concat(
        __TS__ArrayMap(
            values,
            function(____, v) return ____exports.num(v) end
        ),
        " "
    ))
end
--- Writes `label: true|false`.
function ____exports.check(label, value)
    out((label .. ": ") .. if value then "true" else "false")
end
--- The edge values every numeric case uses (ADR-0004 b.4 inputs).
____exports.EDGE = {
    0,
    -0,
    1,
    -1,
    0.5,
    -0.5,
    1.5,
    -1.5,
    2.5,
    -2.5,
    0.1,
    0.2,
    0.30000000000000004,
    1 / 3,
    2 / 3,
    0 / 0,
    math.huge,
    -math.huge,
    2 ^ 31 - 1,
    2 ^ 31,
    -2 ^ 31,
    -2 ^ 31 - 1,
    2 ^ 32 - 1,
    2 ^ 32,
    2 ^ 32 + 1,
    -2 ^ 32,
    2 ^ 53 - 1,
    2 ^ 53,
    2 ^ 53 + 2,
    -2 ^ 53,
    -2 ^ 53 - 2,
    2 ^ 64,
    2 ^ 70 + 2 ^ 20,
    1e+21,
    1e-7,
    1.5e-7,
    0.000001,
    1.23e-18,
    1e+300,
    1.7976931348623157e+308,
    -1.7976931348623157e+308,
    5e-324,
    -5e-324,
    2.2250738585072014e-308,
    2.225073858507201e-308,
    123456789,
    0.000123,
    100,
    100000000000000000000.0,
    4.35,
    255.5,
    -255.75,
    3.14159,
    1e+23
}
return ____exports
