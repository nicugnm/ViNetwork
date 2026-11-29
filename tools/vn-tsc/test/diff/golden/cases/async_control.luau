-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__AsyncAwaiter = ____lualib.__TS__AsyncAwaiter
local __TS__Await = ____lualib.__TS__Await
local Error = ____lualib.Error
local EvalError = ____lualib.EvalError
local RangeError = ____lualib.RangeError
local ReferenceError = ____lualib.ReferenceError
local SyntaxError = ____lualib.SyntaxError
local TypeError = ____lualib.TypeError
local URIError = ____lualib.URIError
local AggregateError = ____lualib.AggregateError
local __TS__New = ____lualib.__TS__New
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__Promise = ____lualib.__TS__Promise
local __TS__ArraySetLength = ____lualib.__TS__ArraySetLength
local __TS__PromiseAll = ____lualib.__TS__PromiseAll
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local log = {}
local function tick(label)
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        __TS__Await(nil)
        log[#log + 1] = label
    end)
end
local function withTry(fail)
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        do
            local function ____catch(e)
                table.insert(log, "catch " .. e.message)
                __TS__Await(tick("c1"))
                return true, "from-catch"
            end
            local ____try, ____hasReturned, ____returnValue = pcall(function()
                log[#log + 1] = "try-start"
                __TS__Await(tick("t1"))
                if fail then
                    error(
                        __TS__New(Error, "fail"),
                        0
                    )
                end
                return true, "from-try"
            end)
            local ____rethrow
            if not ____try then
                ____try, ____rethrow = pcall(function()
                    ____hasReturned, ____returnValue = ____catch(____hasReturned)
                end)
            end
            do
                log[#log + 1] = "finally"
            end
            if not ____try then
                error(____rethrow, 0)
            end
            if ____hasReturned then
                return ____awaiter_resolve(nil, ____returnValue)
            end
        end
    end)
end
local function loopy()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        local sum = 0
        do
            local i = 0
            while i < 6 do
                do
                    local __continue10
                    repeat
                        do
                            local ____hasBroken, ____hasContinued
                            local ____try, ____error = pcall(function()
                                __TS__Await(nil)
                                if i == 1 then
                                    ____hasContinued = true
                                    return
                                end
                                if i == 4 then
                                    ____hasBroken = true
                                    return
                                end
                                sum = sum + i
                            end)
                            do
                                table.insert(
                                    log,
                                    "f" .. __TS__NumberToString(i)
                                )
                            end
                            if not ____try then
                                error(____error, 0)
                            end
                            if ____hasBroken then
                                break
                            end
                            if ____hasContinued then
                                __continue10 = true
                                break
                            end
                        end
                        __continue10 = true
                    until true
                    if not __continue10 then
                        break
                    end
                end
                i = i + 1
            end
        end
        return ____awaiter_resolve(nil, sum)
    end)
end
local function nested()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        do
            local function ____catch(e)
                return true, "outer-caught " .. e.message
            end
            local ____try, ____hasReturned, ____returnValue = pcall(function()
                do
                    local ____try, ____error = pcall(function()
                        __TS__Await(__TS__Promise.reject(__TS__New(Error, "inner")))
                    end)
                    do
                        log[#log + 1] = "inner-finally"
                    end
                    if not ____try then
                        error(____error, 0)
                    end
                end
            end)
            if not ____try then
                ____hasReturned, ____returnValue = ____catch(____hasReturned)
            end
            if ____hasReturned then
                return ____awaiter_resolve(nil, ____returnValue)
            end
        end
        return ____awaiter_resolve(nil, "unreachable")
    end)
end
local function earlyReturn(x)
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        if x > 0 then
            do
                local function ____catch()
                    return true, "never"
                end
                local ____try, ____hasReturned, ____returnValue = pcall(function()
                    __TS__Await(nil)
                    return true, "positive"
                end)
                if not ____try then
                    ____hasReturned, ____returnValue = ____catch()
                end
                if ____hasReturned then
                    return ____awaiter_resolve(nil, ____returnValue)
                end
            end
        end
        return ____awaiter_resolve(nil, "non-positive")
    end)
end
local function main()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        table.insert(
            log,
            __TS__Await(withTry(false))
        )
        table.insert(
            log,
            __TS__Await(withTry(true))
        )
        table.insert(
            log,
            "loopy=" .. __TS__NumberToString(__TS__Await(loopy()))
        )
        table.insert(
            log,
            __TS__Await(nested())
        )
        table.insert(
            log,
            __TS__Await(earlyReturn(1))
        )
        table.insert(
            log,
            __TS__Await(earlyReturn(0))
        )
        out(table.concat(log, " | "))
        __TS__ArraySetLength(log, 0)
        local a = (function()
            return __TS__AsyncAwaiter(function(____awaiter_resolve)
                do
                    local function ____catch()
                        log[#log + 1] = "a-catch"
                    end
                    local ____try = pcall(function()
                        log[#log + 1] = "a1"
                        __TS__Await(nil)
                        log[#log + 1] = "a2"
                        __TS__Await(__TS__Promise.reject(__TS__New(Error, "x")))
                    end)
                    if not ____try then
                        ____catch()
                    end
                end
                log[#log + 1] = "a3"
            end)
        end)()
        local ____self_7 = __TS__Promise.resolve()
        local ____self_5 = ____self_7["then"](
            ____self_7,
            function()
                local ____temp_6 = #log + 1
                log[____temp_6] = "b1"
                return ____temp_6
            end
        )
        local ____self_3 = ____self_5["then"](
            ____self_5,
            function()
                local ____temp_4 = #log + 1
                log[____temp_4] = "b2"
                return ____temp_4
            end
        )
        local ____self_1 = ____self_3["then"](
            ____self_3,
            function()
                local ____temp_2 = #log + 1
                log[____temp_2] = "b3"
                return ____temp_2
            end
        )
        local b = ____self_1["then"](
            ____self_1,
            function()
                local ____temp_0 = #log + 1
                log[____temp_0] = "b4"
                return ____temp_0
            end
        )
        __TS__Await(__TS__PromiseAll({a, b}))
        out(table.concat(log, " "))
    end)
end
local ____self_8 = main()
____self_8["then"](
    ____self_8,
    function() return out("done") end,
    function(____, e) return out("main failed: " .. __TS__VnToString(e)) end
)
return ____exports
