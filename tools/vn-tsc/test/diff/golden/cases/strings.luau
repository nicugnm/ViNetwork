-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__StringIncludes = ____lualib.__TS__StringIncludes
local __TS__StringStartsWith = ____lualib.__TS__StringStartsWith
local __TS__StringEndsWith = ____lualib.__TS__StringEndsWith
local __TS__StringSplit = ____lualib.__TS__StringSplit
local __TS__VnToString = ____lualib.__TS__VnToString
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__StringIndexOf = ____lualib.__TS__StringIndexOf
local __TS__StringAccess = ____lualib.__TS__StringAccess
local __TS__StringSubstring = ____lualib.__TS__StringSubstring
local __TS__StringPadStart = ____lualib.__TS__StringPadStart
local __TS__StringPadEnd = ____lualib.__TS__StringPadEnd
local __TS__StringReplace = ____lualib.__TS__StringReplace
local __TS__StringReplaceAll = ____lualib.__TS__StringReplaceAll
local __TS__StringTrim = ____lualib.__TS__StringTrim
local __TS__StringTrimStart = ____lualib.__TS__StringTrimStart
local __TS__StringTrimEnd = ____lualib.__TS__StringTrimEnd
local __TS__ArrayConcat = ____lualib.__TS__ArrayConcat
local ____exports = {}
local words = {
    "héllo",
    "wörld",
    "日本語",
    "emoji 🎉",
    "ascii",
    "",
    "Ω≈ç√∫",
    "tab\there"
}
out(table.concat(words, "|"))
out(table.concat(
    __TS__ArrayMap(
        words,
        function(____, w) return ("[" .. w) .. "]" end
    ),
    ""
))
for ____, w in ipairs(words) do
    out((((((((((((((w .. ": ") .. __TS__VnToString(w == "héllo")) .. " ") .. __TS__VnToString(__TS__StringIncludes(w, "l"))) .. " ") .. __TS__VnToString(__TS__StringStartsWith(w, "w"))) .. " ") .. __TS__VnToString(__TS__StringEndsWith(w, "o"))) .. " ") .. __TS__NumberToString(#__TS__StringSplit(w, " "))) .. " ") .. string.rep(
        w,
        math.floor(2)
    )) .. " ") .. w .. w)
end
local csv = "a,b,,c,日本,"
out(table.concat(
    __TS__ArrayMap(
        __TS__StringSplit(csv, ","),
        function(____, s) return ("<" .. s) .. ">" end
    ),
    ""
))
out(table.concat(
    __TS__StringSplit("a-b-c", "-", 2),
    "+"
))
out(table.concat(
    __TS__StringSplit("abc", ""),
    " "
))
out(table.concat({"x", "y", "z"}, ","))
local s = "The quick brown fox"
out((((((((((((__TS__NumberToString(#s) .. " ") .. __TS__NumberToString((string.find(s, "quick", nil, true) or 0) - 1)) .. " ") .. __TS__NumberToString(__TS__StringIndexOf(s, "q", 5))) .. " ") .. __TS__NumberToString((string.find(s, "zzz", nil, true) or 0) - 1)) .. " ") .. string.sub(s, 5, 5)) .. " ") .. __TS__NumberToString(string.byte(s, 1) or 0 / 0)) .. " ") .. __TS__StringAccess(s, 1))
out(((((((((((string.sub(s, 5, 9) .. "|") .. string.sub(s, -3)) .. "|") .. string.sub(s, -3, -2)) .. "|") .. __TS__StringSubstring(s, 10, 4)) .. "|") .. __TS__StringSubstring(s, -5, 3)) .. "|") .. string.sub(s, 101)) .. "|")
out((string.upper(s) .. " ") .. string.lower(s))
out(((((((__TS__StringPadStart("5", 3, "0") .. " ") .. __TS__StringPadEnd("5", 4, "ab")) .. " ") .. __TS__StringPadStart("abc", 2)) .. " ") .. __TS__StringPadStart("x", 5)) .. "|")
out((((((__TS__StringReplace(s, "o", "0") .. " ") .. __TS__StringReplaceAll(s, "o", "0")) .. " ") .. __TS__StringReplaceAll("aaa", "a", "bb")) .. " ") .. __TS__StringReplace("x.y.z", ".", ""))
out(((((((("[" .. __TS__StringTrim("  trim me \t\n")) .. "] [") .. __TS__StringTrim(" ﻿js-space 　")) .. "] [") .. __TS__StringTrimStart("  l")) .. "] [") .. __TS__StringTrimEnd("r  ")) .. "]")
out((((((((__TS__VnToString("abc" < "abd") .. " ") .. __TS__VnToString("B" < "a")) .. " ") .. __TS__VnToString("" < "a")) .. " ") .. __TS__VnToString("ä" > "z")) .. " ") .. __TS__VnToString("10" < "9"))
local acc = ""
do
    local i = 0
    while i < 10 do
        acc = acc .. __TS__NumberToString(i * i) .. ";"
        i = i + 1
    end
end
out(acc)
local parts = {}
do
    local i = 0
    while i < 5 do
        table.insert(
            parts,
            (__TS__NumberToString(i) .. ":") .. if math.fmod(i, 2) == 0 then "even" else "odd"
        )
        i = i + 1
    end
end
out(table.concat(parts, " "))
out((((table.concat(
    __TS__ArrayConcat({"a", "b"}, {"c"}),
    ""
) .. " ") .. string.char(72, 105)) .. " ") .. __TS__NumberToString(string.byte("Hi", 2) or 0 / 0))
return ____exports
