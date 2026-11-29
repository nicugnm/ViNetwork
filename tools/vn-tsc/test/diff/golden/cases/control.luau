-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArraySlice = ____lualib.__TS__ArraySlice
local __TS__ArrayJoin = ____lualib.__TS__ArrayJoin
local __TS__VnToString = ____lualib.__TS__VnToString
local __TS__Generator = ____lualib.__TS__Generator
local __TS__Spread = ____lualib.__TS__Spread
local __TS__Iterator = ____lualib.__TS__Iterator
local __TS__DelegatedYield = ____lualib.__TS__DelegatedYield
local __TS__TypeOf = ____lualib.__TS__TypeOf
local ____exports = {}
local function classify(n)
    local r = ""
    repeat
        local ____switch3 = n
        local ____cond3 = ____switch3 == -1 or ____switch3 == 0
        if ____cond3 then
            r = r .. "zero;"
            break
        end
        ____cond3 = ____cond3 or ____switch3 == 1
        if ____cond3 then
            r = r .. "small;"
            break
        end
        ____cond3 = ____cond3 or (____switch3 == 2 or ____switch3 == 3)
        if ____cond3 then
            r = r .. "two-three;"
            break
        end
        do
            r = r .. "other;"
            break
        end
    until true
    return r
end
out(table.concat(
    __TS__ArrayMap(
        {
            -1,
            0,
            1,
            2,
            3,
            4
        },
        function(____, n) return classify(n) end
    ),
    " "
))
local fns = {}
do
    local i = 0
    local ____vn_carry_i = i
    local ____vn_first = true
    while true do
        local i = ____vn_carry_i
        if ____vn_first then
            ____vn_first = false
        else
            i = i + 1
        end
        if not (i < 3) then
            break
        end
        fns[#fns + 1] = function() return i * 10 end
        ____vn_carry_i = i
    end
end
out(table.concat(
    __TS__ArrayMap(
        fns,
        function(____, f) return __TS__NumberToString(f()) end
    ),
    ","
))
local kept = {}
do
    local i = 0
    while i < 20 do
        do
            local __continue10
            repeat
                if math.fmod(i, 3) == 0 then
                    __continue10 = true
                    break
                end
                if i > 13 then
                    break
                end
                kept[#kept + 1] = i
                __continue10 = true
            until true
            if not __continue10 then
                break
            end
        end
        i = i + 1
    end
end
out(table.concat(kept, ","))
local w = 0
repeat
    do
        w = w + 3
    end
until not (w < 10)
out(__TS__NumberToString(w))
local p, q = 1
if q == nil then
    q = 5
end
local ____temp_0 = {1, 2, 3, 4}
local head = ____temp_0[1]
local others = __TS__ArraySlice(____temp_0, 1)
out((((((__TS__NumberToString(p) .. " ") .. __TS__NumberToString(q)) .. " ") .. __TS__NumberToString(head)) .. " ") .. __TS__ArrayJoin(others, ","))
local ____temp_1 = {x = 1, z = {deep = "d"}}
local renamed = ____temp_1.x
local y = ____temp_1.y
if y == nil then
    y = "dflt"
end
local deep = ____temp_1.z.deep
out((((__TS__NumberToString(renamed) .. " ") .. y) .. " ") .. deep)
local function opts(____bindingPattern0)
    if ____bindingPattern0 == nil then
        ____bindingPattern0 = {}
    end
    local b
    local a
    a = ____bindingPattern0.a
    if a == nil then
        a = 1
    end
    b = ____bindingPattern0.b
    if b == nil then
        b = 2
    end
    return a * 10 + b
end
out((((__TS__NumberToString(opts()) .. " ") .. __TS__NumberToString(opts({a = 5}))) .. " ") .. __TS__NumberToString(opts({b = 9})))
local s1 = 1
local s2 = 2
s1, s2 = s2, s1
out((__TS__NumberToString(s1) .. " ") .. __TS__NumberToString(s2))
local list = {value = 1, next = {value = 2, label = "two"}}
local ____out_12 = out
local ____opt_2 = list.next
local ____temp_10 = ____opt_2 and ____opt_2.value
local ____opt_6 = list.next
local ____opt_4 = ____opt_6 and ____opt_6.next
local ____temp_11 = ____opt_4 and ____opt_4.value
local ____opt_8 = list.next
____out_12((((((__TS__VnToString(____temp_10) .. " ") .. __TS__VnToString(____temp_11)) .. " ") .. (____opt_8 and ____opt_8.label or "none")) .. " ") .. (list.label or "none"))
local zero = 0
local empty = ""
local ____out_19 = out
local ____temp_17 = zero or 7
local ____temp_18 = empty or "e"
local ____opt_15 = list.next
local ____opt_13 = ____opt_15 and ____opt_15.next
____out_19((((__TS__NumberToString(____temp_17) .. " ") .. ____temp_18) .. " ") .. __TS__NumberToString(____opt_13 and ____opt_13.value or -1))
local lazy
if lazy == nil then
    lazy = 4
end
if lazy == nil then
    lazy = 5
end
local orAssign = false
if not orAssign then
    orAssign = true
end
local andAssign = true
if andAssign then
    andAssign = false
end
out((((__TS__NumberToString(lazy) .. " ") .. __TS__VnToString(orAssign)) .. " ") .. __TS__VnToString(andAssign))
local range = __TS__Generator(function(from, to, step)
    if step == nil then
        step = 1
    end
    do
        local i = from
        while i < to do
            coroutine.yield(i)
            i = i + step
        end
    end
end)
out(table.concat(
    {__TS__Spread(range(0, 10, 3))},
    ","
))
local fib = __TS__Generator(function()
    local a, b = 0, 1
    do
        while true do
            coroutine.yield(a)
            a, b = b, a + b
        end
    end
end)
local fibs = {}
for ____, f in __TS__Iterator(fib()) do
    if f > 100 then
        break
    end
    fibs[#fibs + 1] = f
end
out(table.concat(fibs, ","))
local delegating = __TS__Generator(function()
    coroutine.yield("a")
    __TS__DelegatedYield({"b", "c"})
    coroutine.yield("d")
end)
out(table.concat(
    {__TS__Spread(delegating())},
    ""
))
local gen = range(0, 2)
local r1 = gen:next()
local r2 = gen:next()
local r3 = gen:next()
out((((((((__TS__VnToString(r1.value) .. ",") .. __TS__VnToString(r1.done)) .. " ") .. __TS__VnToString(r2.value)) .. ",") .. __TS__VnToString(r2.done)) .. " ") .. __TS__VnToString(r3.done))
local vals = {
    1,
    "s",
    true,
    {},
    {},
    function() return 1 end
}
local nothing = nil
out((table.concat(
    __TS__ArrayMap(
        vals,
        function(____, v) return __TS__TypeOf(v) end
    ),
    ","
) .. " ") .. __TS__TypeOf(nothing))
local nan = 0 / 0
local zeroes = {0, -0}
local arr1 = {}
local arr2 = {}
out((((((((((((((__TS__VnToString(nan == nan) .. " ") .. __TS__VnToString(nan ~= nan)) .. " ") .. __TS__VnToString(zeroes[1] == zeroes[2])) .. " ") .. __TS__VnToString("1" == "1")) .. " ") .. __TS__VnToString(arr1 == arr2)) .. " ") .. __TS__VnToString(arr1 == arr1)) .. " ") .. __TS__VnToString(1 < 2 and 2 < 3)) .. " ") .. __TS__VnToString(not (1 > 2)))
local function makeCounter()
    local n = 0
    return {
        inc = function()
            n = n + 1
            return n
        end,
        get = function() return n end
    }
end
local ctr = makeCounter()
ctr:inc()
ctr:inc()
out("counter=" .. __TS__NumberToString(ctr:get()))
local function ack(m, n)
    if m == 0 then
        return n + 1
    end
    if n == 0 then
        return ack(m - 1, 1)
    end
    return ack(
        m - 1,
        ack(m, n - 1)
    )
end
out("ack(2,3)=" .. __TS__NumberToString(ack(2, 3)))
local Color = Color or ({})
Color.Red = 0
Color[Color.Red] = "Red"
Color.Green = 5
Color[Color.Green] = "Green"
Color.Blue = 6
Color[Color.Blue] = "Blue"
local Dir = Dir or ({})
Dir.Up = "UP"
Dir.Down = "DOWN"
out((((((((((__TS__NumberToString(Color.Red) .. " ") .. __TS__NumberToString(Color.Green)) .. " ") .. __TS__NumberToString(Color.Blue)) .. " ") .. Color[5]) .. " ") .. Dir.Up) .. " ") .. Dir.Down)
return ____exports
