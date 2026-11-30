-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__Promise = ____lualib.__TS__Promise
local __TS__AsyncAwaiter = ____lualib.__TS__AsyncAwaiter
local __TS__Await = ____lualib.__TS__Await
local ____exports = {}
local a = {}
do
    local i = 0
    while i < 4 do
        do
            local __continue3
            repeat
                do
                    local ____vn_continue4 = false
                    repeat
                        local ____switch4 = i
                        local ____cond4 = ____switch4 == 1
                        if ____cond4 then
                            ____vn_continue4 = true
                            break
                        end
                        do
                            table.insert(
                                a,
                                "d" .. __TS__NumberToString(i)
                            )
                        end
                    until true
                    if ____vn_continue4 then
                        __continue3 = true
                        break
                    end
                end
                table.insert(
                    a,
                    "e" .. __TS__NumberToString(i)
                )
                __continue3 = true
            until true
            if not __continue3 then
                break
            end
        end
        i = i + 1
    end
end
out("for: " .. table.concat(a, ","))
local fb = {}
do
    local i = 0
    while i < 10 do
        do
            local __continue6
            repeat
                do
                    local ____vn_continue7 = false
                    repeat
                        local ____switch7 = math.fmod(i, 3)
                        local ____cond7 = ____switch7 == 0
                        if ____cond7 then
                            table.insert(
                                fb,
                                "z" .. __TS__NumberToString(i)
                            )
                            ____vn_continue7 = true
                            break
                        end
                        ____cond7 = ____cond7 or ____switch7 == 1
                        if ____cond7 then
                            table.insert(
                                fb,
                                "o" .. __TS__NumberToString(i)
                            )
                            break
                        end
                        do
                            table.insert(
                                fb,
                                "t" .. __TS__NumberToString(i)
                            )
                        end
                    until true
                    if ____vn_continue7 then
                        __continue6 = true
                        break
                    end
                end
                if i >= 4 then
                    break
                end
                table.insert(
                    fb,
                    "after" .. __TS__NumberToString(i)
                )
                __continue6 = true
            until true
            if not __continue6 then
                break
            end
        end
        i = i + 1
    end
end
out("for+break: " .. table.concat(fb, ","))
local w = {}
local k = 0
while k < 5 do
    k = k + 1
    do
        local ____vn_continue10 = false
        repeat
            local ____switch10 = k
            local ____cond10 = ____switch10 == 2 or ____switch10 == 4
            if ____cond10 then
                ____vn_continue10 = true
                break
            end
            do
                table.insert(
                    w,
                    "d" .. __TS__NumberToString(k)
                )
            end
        until true
        if ____vn_continue10 then
            continue
        end
    end
    table.insert(
        w,
        "e" .. __TS__NumberToString(k)
    )
end
out("while: " .. table.concat(w, ","))
local dw = {}
local m = 0
repeat
    do
        m = m + 1
        do
            local ____vn_continue12 = false
            repeat
                local ____switch12 = m
                local ____cond12 = ____switch12 == 3
                if ____cond12 then
                    ____vn_continue12 = true
                    break
                end
            until true
            if ____vn_continue12 then
                continue
            end
        end
        table.insert(
            dw,
            "m" .. __TS__NumberToString(m)
        )
    end
until not (m < 5)
out("do-while: " .. table.concat(dw, ","))
local fo = {}
for ____, s in ipairs({
    "a",
    "skip",
    "b",
    "stop",
    "c"
}) do
    do
        local ____vn_continue14 = false
        repeat
            local ____switch14 = s
            local ____cond14 = ____switch14 == "skip"
            if ____cond14 then
                ____vn_continue14 = true
                break
            end
            ____cond14 = ____cond14 or ____switch14 == "stop"
            if ____cond14 then
                fo[#fo + 1] = "!"
                break
            end
            do
                fo[#fo + 1] = s
            end
        until true
        if ____vn_continue14 then
            continue
        end
    end
    fo[#fo + 1] = "|"
end
out("for-of: " .. table.concat(fo, ""))
local ns = {}
do
    local i = 0
    while i < 3 do
        do
            local __continue17
            repeat
                do
                    local ____vn_continue18 = false
                    repeat
                        local ____switch18 = i
                        local ____cond18 = ____switch18 == 1
                        if ____cond18 then
                            do
                                local ____vn_continue19 = false
                                repeat
                                    local ____switch19 = i * 10
                                    local ____cond19 = ____switch19 == 10
                                    if ____cond19 then
                                        table.insert(
                                            ns,
                                            "inner" .. __TS__NumberToString(i)
                                        )
                                        ____vn_continue19 = true
                                        break
                                    end
                                until true
                                if ____vn_continue19 then
                                    ____vn_continue18 = true
                                    break
                                end
                            end
                            ns[#ns + 1] = "never"
                            break
                        end
                        do
                            table.insert(
                                ns,
                                "outer" .. __TS__NumberToString(i)
                            )
                        end
                    until true
                    if ____vn_continue18 then
                        __continue17 = true
                        break
                    end
                end
                table.insert(
                    ns,
                    "tail" .. __TS__NumberToString(i)
                )
                __continue17 = true
            until true
            if not __continue17 then
                break
            end
        end
        i = i + 1
    end
end
out("nested: " .. table.concat(ns, ","))
local il = {}
do
    local r = 0
    while r < 3 do
        do
            local c = 0
            while c < 3 do
                do
                    local __continue23
                    repeat
                        do
                            local ____vn_continue24 = false
                            repeat
                                local ____switch24 = c
                                local ____cond24 = ____switch24 == 1
                                if ____cond24 then
                                    ____vn_continue24 = true
                                    break
                                end
                            until true
                            if ____vn_continue24 then
                                __continue23 = true
                                break
                            end
                        end
                        table.insert(
                            il,
                            __TS__NumberToString(r) .. __TS__NumberToString(c)
                        )
                        __continue23 = true
                    until true
                    if not __continue23 then
                        break
                    end
                end
                c = c + 1
            end
        end
        il[#il + 1] = "/"
        r = r + 1
    end
end
out("inner loop: " .. table.concat(il, " "))
local ft = {}
do
    local i = 0
    while i < 5 do
        do
            local __continue26
            repeat
                do
                    local ____vn_continue27 = false
                    repeat
                        local ____switch27 = i
                        local ____cond27 = ____switch27 == 0 or ____switch27 == 1
                        if ____cond27 then
                            table.insert(
                                ft,
                                "low" .. __TS__NumberToString(i)
                            )
                            ____vn_continue27 = true
                            break
                        end
                        ____cond27 = ____cond27 or ____switch27 == 2
                        if ____cond27 then
                            ft[#ft + 1] = "two"
                            break
                        end
                        do
                            if i == 4 then
                                ____vn_continue27 = true
                                break
                            end
                            table.insert(
                                ft,
                                "high" .. __TS__NumberToString(i)
                            )
                        end
                    until true
                    if ____vn_continue27 then
                        __continue26 = true
                        break
                    end
                end
                table.insert(
                    ft,
                    "end" .. __TS__NumberToString(i)
                )
                __continue26 = true
            until true
            if not __continue26 then
                break
            end
        end
        i = i + 1
    end
end
out("grouped: " .. table.concat(ft, ","))
local tr = {}
do
    local i = 0
    while i < 4 do
        do
            local __continue30
            repeat
                do
                    local ____vn_continue31 = false
                    repeat
                        local ____switch31 = i
                        local ____cond31 = ____switch31 == 1
                        if ____cond31 then
                            do
                                local ____hasContinued
                                local ____try, ____error = pcall(function()
                                    table.insert(
                                        tr,
                                        "try" .. __TS__NumberToString(i)
                                    )
                                    ____hasContinued = true
                                    return
                                end)
                                do
                                    table.insert(
                                        tr,
                                        "fin" .. __TS__NumberToString(i)
                                    )
                                end
                                if not ____try then
                                    error(____error, 0)
                                end
                                if ____hasContinued then
                                    ____vn_continue31 = true
                                    break
                                end
                            end
                        end
                        ____cond31 = ____cond31 or ____switch31 == 2
                        if ____cond31 then
                            do
                                local ____hasContinued
                                local function ____catch()
                                    tr[#tr + 1] = "caught"
                                end
                                local ____try = pcall(function()
                                    do
                                        local ____vn_continue35 = false
                                        repeat
                                            local ____switch35 = i
                                            local ____cond35 = ____switch35 == 2
                                            if ____cond35 then
                                                ____vn_continue35 = true
                                                break
                                            end
                                        until true
                                        if ____vn_continue35 then
                                            ____hasContinued = true
                                            return
                                        end
                                    end
                                    tr[#tr + 1] = "never"
                                end)
                                if not ____try then
                                    ____catch()
                                end
                                if ____hasContinued then
                                    ____vn_continue31 = true
                                    break
                                end
                            end
                            break
                        end
                    until true
                    if ____vn_continue31 then
                        __continue30 = true
                        break
                    end
                end
                table.insert(
                    tr,
                    "x" .. __TS__NumberToString(i)
                )
                __continue30 = true
            until true
            if not __continue30 then
                break
            end
        end
        i = i + 1
    end
end
out("try: " .. table.concat(tr, ","))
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
        if not (i < 5) then
            break
        end
        do
            local __continue38
            repeat
                do
                    local ____vn_continue39 = false
                    repeat
                        local ____switch39 = i
                        local ____cond39 = ____switch39 == 1 or ____switch39 == 3
                        if ____cond39 then
                            ____vn_continue39 = true
                            break
                        end
                    until true
                    if ____vn_continue39 then
                        __continue38 = true
                        break
                    end
                end
                fns[#fns + 1] = function() return "c" .. __TS__NumberToString(i) end
                __continue38 = true
            until true
            if not __continue38 then
                break
            end
        end
        ____vn_carry_i = i
    end
end
out("captured: " .. table.concat(
    __TS__ArrayMap(
        fns,
        function(____, f) return f() end
    ),
    ","
))
local function run()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        local got = {}
        do
            local i = 0
            while i < 4 do
                do
                    local __continue44
                    repeat
                        __TS__Await(__TS__Promise.resolve())
                        do
                            local ____vn_continue45 = false
                            repeat
                                local ____switch45 = i
                                local ____cond45 = ____switch45 == 2
                                if ____cond45 then
                                    table.insert(
                                        got,
                                        "skip" .. __TS__NumberToString(__TS__Await(__TS__Promise.resolve(i)))
                                    )
                                    ____vn_continue45 = true
                                    break
                                end
                            until true
                            if ____vn_continue45 then
                                __continue44 = true
                                break
                            end
                        end
                        table.insert(
                            got,
                            "v" .. __TS__NumberToString(i)
                        )
                        __continue44 = true
                    until true
                    if not __continue44 then
                        break
                    end
                end
                i = i + 1
            end
        end
        return ____awaiter_resolve(
            nil,
            table.concat(got, ",")
        )
    end)
end
local ____self_0 = run()
____self_0["then"](
    ____self_0,
    function(____, s) return out("async: " .. s) end
)
return ____exports
