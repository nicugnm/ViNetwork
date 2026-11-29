-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArraySort = ____lualib.__TS__ArraySort
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__ArrayToSorted = ____lualib.__TS__ArrayToSorted
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local recs = {}
do
    local i = 0
    while i < 40 do
        table.insert(
            recs,
            {
                key = math.fmod(i * 7, 5),
                id = "r" .. __TS__NumberToString(i)
            }
        )
        i = i + 1
    end
end
__TS__ArraySort(
    recs,
    function(____, a, b) return a.key - b.key end
)
out(table.concat(
    __TS__ArrayMap(
        recs,
        function(____, r) return __TS__NumberToString(r.key) .. r.id end
    ),
    ","
))
__TS__ArraySort(
    recs,
    function(____, a, b) return b.key - a.key end
)
out(table.concat(
    __TS__ArrayMap(
        recs,
        function(____, r) return r.id end
    ),
    ","
))
local nums = {
    10,
    9,
    1,
    100,
    -1,
    -10,
    0.5,
    2e+21,
    1e-7,
    25,
    3
}
__TS__ArraySort(nums)
out(table.concat(
    __TS__ArrayMap(
        nums,
        function(____, n) return __TS__NumberToString(n) end
    ),
    ","
))
local strs = {
    "b",
    "a",
    "B",
    "A",
    "aa",
    "",
    "ä",
    "z",
    "Ω",
    "~",
    "0"
}
__TS__ArraySort(strs)
out(table.concat(strs, ","))
local fracs = {
    3,
    1,
    2,
    5,
    4
}
__TS__ArraySort(
    fracs,
    function(____, a, b) return (a - b) / 10 end
)
out(table.concat(fracs, ","))
local nanCmp = {3, 1, 2}
__TS__ArraySort(
    nanCmp,
    function() return 0 / 0 end
)
out(table.concat(nanCmp, ","))
local src = {
    5,
    3,
    4,
    1,
    2
}
local sorted = __TS__ArrayToSorted(
    src,
    function(____, a, b) return a - b end
)
out((table.concat(src, ",") .. " / ") .. table.concat(sorted, ","))
local big = {}
local seed = 12345
do
    local i = 0
    while i < 500 do
        seed = math.fmod(seed * 1103515245 + 12345, 2147483648)
        table.insert(
            big,
            math.fmod(seed, 50)
        )
        i = i + 1
    end
end
local tagged = __TS__ArrayMap(
    big,
    function(____, v, i) return {v = v, i = i} end
)
__TS__ArraySort(
    tagged,
    function(____, a, b) return a.v - b.v end
)
local stable = true
do
    local i = 1
    while i < #tagged do
        if tagged[i].v == tagged[i + 1].v and tagged[i].i > tagged[i + 1].i then
            stable = false
        end
        i = i + 1
    end
end
out((((((((("stable=" .. __TS__VnToString(stable)) .. " first=") .. __TS__NumberToString(tagged[1].v)) .. ":") .. __TS__NumberToString(tagged[1].i)) .. " last=") .. __TS__NumberToString(tagged[#tagged].v)) .. ":") .. __TS__NumberToString(tagged[#tagged].i))
local same = {2, 1}
out(__TS__VnToString(__TS__ArraySort(
    same,
    function(____, a, b) return a - b end
) == same))
return ____exports
