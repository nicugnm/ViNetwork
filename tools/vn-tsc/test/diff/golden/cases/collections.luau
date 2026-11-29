-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local Map = ____lualib.Map
local __TS__New = ____lualib.__TS__New
local __TS__Spread = ____lualib.__TS__Spread
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__VnToString = ____lualib.__TS__VnToString
local Set = ____lualib.Set
local __TS__ArrayFilter = ____lualib.__TS__ArrayFilter
local __TS__ArrayReduce = ____lualib.__TS__ArrayReduce
local __TS__ArrayReduceRight = ____lualib.__TS__ArrayReduceRight
local __TS__ArrayIndexOf = ____lualib.__TS__ArrayIndexOf
local __TS__ArrayIncludes = ____lualib.__TS__ArrayIncludes
local __TS__ArrayFind = ____lualib.__TS__ArrayFind
local __TS__ArrayFindIndex = ____lualib.__TS__ArrayFindIndex
local __TS__ArraySome = ____lualib.__TS__ArraySome
local __TS__ArrayEvery = ____lualib.__TS__ArrayEvery
local __TS__ArraySlice = ____lualib.__TS__ArraySlice
local __TS__ArraySplice = ____lualib.__TS__ArraySplice
local __TS__ArrayConcat = ____lualib.__TS__ArrayConcat
local __TS__ArrayFlat = ____lualib.__TS__ArrayFlat
local __TS__ArrayFlatMap = ____lualib.__TS__ArrayFlatMap
local __TS__ArrayReverse = ____lualib.__TS__ArrayReverse
local __TS__ArrayToReversed = ____lualib.__TS__ArrayToReversed
local __TS__ArrayWith = ____lualib.__TS__ArrayWith
local __TS__ArrayFill = ____lualib.__TS__ArrayFill
local __TS__ArrayFrom = ____lualib.__TS__ArrayFrom
local __TS__ArrayIsArray = ____lualib.__TS__ArrayIsArray
local __TS__ArrayUnshift = ____lualib.__TS__ArrayUnshift
local __TS__ArrayPush = ____lualib.__TS__ArrayPush
local __TS__ArraySetLength = ____lualib.__TS__ArraySetLength
local __TS__ArrayAt = ____lualib.__TS__ArrayAt
local __TS__ArrayEntries = ____lualib.__TS__ArrayEntries
local __TS__Iterator = ____lualib.__TS__Iterator
local __TS__ObjectKeys = ____lualib.__TS__ObjectKeys
local __TS__ArraySort = ____lualib.__TS__ArraySort
local __TS__ObjectAssign = ____lualib.__TS__ObjectAssign
local __TS__ObjectEntries = ____lualib.__TS__ObjectEntries
local __TS__ObjectRest = ____lualib.__TS__ObjectRest
local __TS__ObjectValues = ____lualib.__TS__ObjectValues
local __TS__ObjectFromEntries = ____lualib.__TS__ObjectFromEntries
local ____exports = {}
local ____fmt = require("lib.fmt")
local num = ____fmt.num
local m = __TS__New(Map)
for ____, k in ipairs({
    "z",
    "a",
    "m",
    "b",
    "y"
}) do
    m:set(
        k,
        string.byte(k, 1) or 0 / 0
    )
end
m:delete("m")
m:set("z", 0)
m:set("m", 13)
out((table.concat(
    {__TS__Spread(m:keys())},
    ","
) .. " size=") .. __TS__NumberToString(m.size))
out(table.concat(
    __TS__ArrayMap(
        {__TS__Spread(m:entries())},
        function(____, ____bindingPattern0)
            local v
            local k
            k = ____bindingPattern0[1]
            v = ____bindingPattern0[2]
            return (k .. "=") .. __TS__NumberToString(v)
        end
    ),
    ","
))
local sum = 0
m:forEach(function(____, v)
    sum = sum + v
end)
out((((((("sum=" .. __TS__NumberToString(sum)) .. " has(a)=") .. __TS__VnToString(m:has("a"))) .. " has(m)=") .. __TS__VnToString(m:has("m"))) .. " get(q)=") .. __TS__VnToString(m:get("q")))
local numKeys = __TS__New(Map, {{3, "c"}, {1, "a"}, {2, "b"}})
numKeys:set(0.5, "half")
numKeys:set(-0, "zero")
out(table.concat(
    __TS__ArrayMap(
        {__TS__Spread(numKeys)},
        function(____, ____bindingPattern0)
            local v
            local k
            k = ____bindingPattern0[1]
            v = ____bindingPattern0[2]
            return (num(k) .. ":") .. v
        end
    ),
    " "
) .. " get0=" .. __TS__VnToString(numKeys:get(0)))
local set = __TS__New(Set, {
    5,
    1,
    5,
    3,
    1,
    4
})
set:add(2)
set:delete(1)
set:add(1)
out(table.concat(
    {__TS__Spread(set)},
    ","
) .. ((" size=" .. __TS__NumberToString(set.size)) .. " has3=") .. __TS__VnToString(set:has(3)))
local objKey = {id = 1}
local objSet = __TS__New(Set, {objKey, {id = 1}})
out((((("objSet=" .. __TS__NumberToString(objSet.size)) .. " ") .. __TS__VnToString(objSet:has(objKey))) .. " ") .. __TS__VnToString(objSet:has({id = 1})))
local xs = {
    5,
    3,
    8,
    1,
    9,
    2
}
out(table.concat(
    __TS__ArrayMap(
        xs,
        function(____, x, i) return x * i end
    ),
    ","
))
out(table.concat(
    __TS__ArrayFilter(
        xs,
        function(____, x) return math.fmod(x, 2) == 1 end
    ),
    ","
))
out((__TS__NumberToString(__TS__ArrayReduce(
    xs,
    function(____, a, b) return a + b end,
    0
)) .. " ") .. __TS__NumberToString(__TS__ArrayReduce(
    xs,
    function(____, a, b) return if a > b then a else b end
)))
out(__TS__ArrayReduceRight(
    xs,
    function(____, acc, x) return acc .. __TS__NumberToString(x) end,
    ""
))
out((((((((((((__TS__NumberToString(__TS__ArrayIndexOf(xs, 8)) .. " ") .. __TS__NumberToString(__TS__ArrayIndexOf(xs, 7))) .. " ") .. __TS__VnToString(__TS__ArrayIncludes(xs, 9))) .. " ") .. __TS__VnToString(__TS__ArrayFind(
    xs,
    function(____, x) return x > 5 end
))) .. " ") .. __TS__NumberToString(__TS__ArrayFindIndex(
    xs,
    function(____, x) return x > 5 end
))) .. " ") .. __TS__VnToString(__TS__ArraySome(
    xs,
    function(____, x) return x > 8 end
))) .. " ") .. __TS__VnToString(__TS__ArrayEvery(
    xs,
    function(____, x) return x > 0 end
)))
out((((((__TS__VnToString(__TS__ArrayIncludes({0 / 0}, 0 / 0)) .. " ") .. __TS__NumberToString(__TS__ArrayIndexOf({0 / 0}, 0 / 0))) .. " ") .. __TS__VnToString(__TS__ArrayIncludes({-0}, 0))) .. " ") .. __TS__NumberToString(__TS__ArrayIndexOf({0}, -0)))
local ys = __TS__ArraySlice(xs)
local removed = __TS__ArraySplice(
    ys,
    1,
    2,
    100,
    200,
    300
)
out((table.concat(ys, ",") .. " removed=") .. table.concat(removed, ","))
out((((table.concat(
    __TS__ArraySlice(xs, -2),
    ","
) .. " ") .. table.concat(
    __TS__ArraySlice(xs, 1, -1),
    ","
)) .. " ") .. table.concat(
    __TS__ArrayConcat(xs, {0}, {7, 7}),
    ","
))
out((__TS__NumberToString(#__TS__ArrayFlat({{1, 2}, {3, {4, 5}}})) .. " ") .. table.concat(
    __TS__ArrayFlatMap(
        {1, 2, 3},
        function(____, x) return {x, x * 10} end
    ),
    ","
))
local rev = {1, 2, 3}
__TS__ArrayReverse(rev)
out((((table.concat(rev, ",") .. " ") .. table.concat(
    __TS__ArrayToReversed({1, 2, 3}),
    ","
)) .. " ") .. table.concat(
    __TS__ArrayWith({1, 2, 3}, 1, 9),
    ","
))
local filled = __TS__ArrayFill({0, 0, 0, 0}, 7)
out((((((table.concat(filled, ",") .. " ") .. table.concat(
    __TS__ArrayFrom(
        {length = 3},
        function(____, _, i) return i * i end
    ),
    ","
)) .. " ") .. __TS__VnToString(__TS__ArrayIsArray(filled))) .. " ") .. __TS__VnToString(__TS__ArrayIsArray(m)))
local un = {3, 4}
__TS__ArrayUnshift(un, 1, 2)
__TS__ArrayPush(un, 5, 6)
local popped = table.remove(un)
local shifted = table.remove(un, 1)
out((((((table.concat(un, ",") .. " popped=") .. __TS__VnToString(popped)) .. " shifted=") .. __TS__VnToString(shifted)) .. " len=") .. __TS__NumberToString(#un))
local trunc = {
    1,
    2,
    3,
    4,
    5
}
__TS__ArraySetLength(trunc, 2)
out((((((table.concat(trunc, ",") .. " ") .. __TS__NumberToString(#trunc)) .. " at=") .. __TS__VnToString(__TS__ArrayAt({1, 2, 3}, -1))) .. " ") .. __TS__VnToString(__TS__ArrayAt({1, 2, 3}, 5)))
local entries = {}
for ____, ____value in __TS__Iterator(__TS__ArrayEntries({"a", "b"})) do
    local i = ____value[1]
    local v = ____value[2]
    table.insert(
        entries,
        __TS__NumberToString(i) .. v
    )
end
out(table.concat(entries, ","))
local obj = {b = 2, a = 1, c = 3}
out((table.concat(
    __TS__ArraySort(__TS__ObjectKeys(obj)),
    ","
) .. " ") .. __TS__NumberToString(#__TS__ObjectKeys(obj)))
local merged = __TS__ObjectAssign({}, obj, {d = 4})
out(table.concat(
    __TS__ArraySort(__TS__ArrayMap(
        __TS__ObjectEntries(merged),
        function(____, ____bindingPattern0)
            local v
            local k
            k = ____bindingPattern0[1]
            v = ____bindingPattern0[2]
            return k .. __TS__NumberToString(v)
        end
    )),
    ","
))
local a = merged.a
local rest = __TS__ObjectRest(merged, {a = true})
out((__TS__NumberToString(a) .. " ") .. table.concat(
    __TS__ArraySort(__TS__ObjectKeys(rest)),
    ""
))
local spread = __TS__ObjectAssign({}, obj, {a = 10})
out((__TS__NumberToString(spread.a) .. " ") .. __TS__NumberToString(spread.b))
out((((((__TS__VnToString(obj.a ~= nil) .. " ") .. __TS__VnToString(obj.z ~= nil)) .. " ") .. table.concat(
    __TS__ArraySort(__TS__ObjectValues(obj)),
    ","
)) .. " ") .. __TS__NumberToString(__TS__ObjectFromEntries({{"k", 1}}).k))
local mm = __TS__New(Map, {{"a", 1}, {"b", 2}, {"c", 3}, {"d", 4}})
local visited = {}
for ____, ____value in __TS__Iterator(mm) do
    local k = ____value[1]
    visited[#visited + 1] = k
    if k == "a" then
        mm:delete("a")
    end
    if k == "b" then
        mm:delete("c")
    end
    if k == "d" then
        mm:set("e", 5)
    end
    if k == "e" then
        mm:delete("e")
    end
end
out((((table.concat(visited, ",") .. " left=") .. table.concat(
    {__TS__Spread(mm:keys())},
    ","
)) .. " size=") .. __TS__NumberToString(mm.size))
local tail = __TS__New(Map, {{1, "x"}, {2, "y"}})
local tailSeen = {}
tail:forEach(function(____, _, k)
    tailSeen[#tailSeen + 1] = k
    if k == 2 then
        tail:delete(2)
        tail:set(3, "z")
    end
end)
out((table.concat(tailSeen, ",") .. " ") .. table.concat(
    {__TS__Spread(tail:keys())},
    ","
))
local ss = __TS__New(Set, {1, 2, 3})
local sSeen = {}
for ____, v in __TS__Iterator(ss) do
    sSeen[#sSeen + 1] = v
    ss:delete(v)
    if v < 3 then
        ss:add(v + 10)
    end
    if #sSeen > 10 then
        break
    end
end
out((table.concat(sSeen, ",") .. " ") .. table.concat(
    {__TS__Spread(ss)},
    ","
))
local cleared = __TS__New(Map, {{1, 1}, {2, 2}})
local cSeen = {}
for ____, ____value in __TS__Iterator(cleared) do
    local k = ____value[1]
    cSeen[#cSeen + 1] = k
    if k == 1 then
        cleared:clear()
        cleared:set(9, 9)
    end
end
out((table.concat(cSeen, ",") .. " size=") .. __TS__NumberToString(cleared.size))
local special = __TS__New(Map)
special:set(0 / 0, "nan")
special:set(-0, "zero")
special:set(false, "false")
special:set(nil, "undef")
special:set(true, "true")
out((((((((((__TS__VnToString(special:get(0 / 0)) .. " ") .. __TS__VnToString(special:get(0))) .. " ") .. __TS__VnToString(special:get(false))) .. " ") .. __TS__VnToString(special:get(nil))) .. " ") .. __TS__VnToString(special:has(0 / 0))) .. " size=") .. __TS__NumberToString(special.size))
local specialKeys = ""
special:forEach(function(____, _, k)
    specialKeys = specialKeys .. __TS__VnToString(k) .. ","
end)
out(specialKeys)
special:delete(0 / 0)
special:delete(nil)
out(table.concat(
    __TS__ArrayMap(
        {__TS__Spread(special:keys())},
        function(____, k) return __TS__VnToString(k) end
    ),
    ","
) .. ((" size=" .. __TS__NumberToString(special.size)) .. " ") .. __TS__VnToString(special:has(nil)))
local sset = __TS__New(Set, {
    0 / 0,
    0 / 0,
    0,
    -0,
    1
})
out((((__TS__NumberToString(sset.size) .. " ") .. __TS__VnToString(sset:has(0 / 0))) .. " ") .. table.concat(
    __TS__ArrayMap(
        {__TS__Spread(sset)},
        function(____, v) return num(v) end
    ),
    ","
))
local iterA = __TS__New(Map, {{"k", 1}}):entries()
local r1 = iterA:next()
local r2 = iterA:next()
out((__TS__VnToString(r1.done) .. " ") .. __TS__VnToString(r2.done))
return ____exports
