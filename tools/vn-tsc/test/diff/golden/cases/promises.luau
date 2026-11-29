-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__ArraySetLength = ____lualib.__TS__ArraySetLength
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__Promise = ____lualib.__TS__Promise
local __TS__New = ____lualib.__TS__New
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
local __TS__PromiseAll = ____lualib.__TS__PromiseAll
local __TS__ArrayJoin = ____lualib.__TS__ArrayJoin
local __TS__PromiseAllSettled = ____lualib.__TS__PromiseAllSettled
local __TS__ArrayMap = ____lualib.__TS__ArrayMap
local __TS__PromiseRace = ____lualib.__TS__PromiseRace
local __TS__PromiseAny = ____lualib.__TS__PromiseAny
local __TS__InstanceOf = ____lualib.__TS__InstanceOf
local __TS__VnToString = ____lualib.__TS__VnToString
local ____exports = {}
local phase2, log
function phase2()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        local all = __TS__Await(__TS__PromiseAll({
            1,
            __TS__Promise.resolve(2),
            __TS__New(
                __TS__Promise,
                function(____, r) return r(nil, 3) end
            )
        }))
        table.insert(
            log,
            "all=" .. __TS__ArrayJoin(all, ",")
        )
        local settled = __TS__Await(__TS__PromiseAllSettled({
            __TS__Promise.resolve("ok"),
            __TS__Promise.reject(__TS__New(Error, "no"))
        }))
        table.insert(
            log,
            table.concat(
                __TS__ArrayMap(
                    settled,
                    function(____, s) return if s.status == "fulfilled" then "F:" .. s.value else "R:" .. s.reason.message end
                ),
                ","
            )
        )
        local first = __TS__Await(__TS__PromiseRace({
            __TS__New(
                __TS__Promise,
                function(____, r) return r(nil, "slow") end
            ),
            __TS__Promise.resolve("fast")
        }))
        table.insert(log, "race=" .. first)
        local any = __TS__Await(__TS__PromiseAny({
            __TS__Promise.reject(__TS__New(Error, "e1")),
            __TS__Promise.resolve("any-ok")
        }))
        table.insert(log, "any=" .. any)
        do
            local function ____catch(e)
                table.insert(
                    log,
                    (("any-rejected=" .. __TS__VnToString(__TS__InstanceOf(e, AggregateError))) .. " ") .. __TS__NumberToString(#e.errors)
                )
            end
            local ____try, ____hasReturned = pcall(function()
                __TS__Await(__TS__PromiseAny({
                    __TS__Promise.reject(__TS__New(Error, "e1")),
                    __TS__Promise.reject(__TS__New(Error, "e2"))
                }))
            end)
            if not ____try then
                ____catch(____hasReturned)
            end
        end
        local ____self_26 = __TS__Promise.resolve(1)
        local ____self_25 = ____self_26["then"](
            ____self_26,
            function(____, v) return v + 1 end
        )
        local chained = __TS__Await(____self_25["then"](
            ____self_25,
            function(____, v) return __TS__Promise.resolve(v * 10) end
        ):finally(function()
            local ____temp_24 = #log + 1
            log[____temp_24] = "fin"
            return ____temp_24
        end))
        table.insert(
            log,
            "chained=" .. __TS__NumberToString(chained)
        )
        local caught = __TS__Await(__TS__Promise.reject(__TS__New(Error, "late")):catch(function(____, e) return "recovered-" .. e.message end))
        log[#log + 1] = caught
        local order = ""
        local ps = {}
        for ____, n in ipairs({3, 1, 2}) do
            table.insert(
                ps,
                (function()
                    return __TS__AsyncAwaiter(function(____awaiter_resolve)
                        do
                            local i = 0
                            while i < n do
                                __TS__Await(nil)
                                i = i + 1
                            end
                        end
                        order = order .. __TS__NumberToString(n)
                    end)
                end)()
            )
        end
        __TS__Await(__TS__PromiseAll(ps))
        table.insert(log, "order=" .. order)
    end)
end
log = {}
local function flush(label)
    out((label .. ": ") .. table.concat(log, " "))
    __TS__ArraySetLength(log, 0)
end
log[#log + 1] = "start"
local ____self_2 = __TS__Promise.resolve(1)
____self_2["then"](
    ____self_2,
    function(____, v)
        local ____temp_0 = "a" .. __TS__NumberToString(v)
        local ____temp_1 = #log + 1
        log[____temp_1] = ____temp_0
        return ____temp_1
    end
)
local ____self_7 = __TS__Promise.resolve(2)
local ____self_4 = ____self_7["then"](
    ____self_7,
    function(____, v)
        local ____temp_5 = "b" .. __TS__NumberToString(v)
        local ____temp_6 = #log + 1
        log[____temp_6] = ____temp_5
        return ____temp_6
    end
)
____self_4["then"](
    ____self_4,
    function()
        local ____temp_3 = #log + 1
        log[____temp_3] = "b-next"
        return ____temp_3
    end
)
local ____self_10 = __TS__New(
    __TS__Promise,
    function(____, resolve)
        log[#log + 1] = "executor"
        resolve(nil, 3)
    end
)
____self_10["then"](
    ____self_10,
    function(____, v)
        local ____temp_8 = "c" .. __TS__NumberToString(v)
        local ____temp_9 = #log + 1
        log[____temp_9] = ____temp_8
        return ____temp_9
    end
)
log[#log + 1] = "end"
local function child(name)
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        table.insert(log, name .. "-sync")
        __TS__Await(nil)
        table.insert(log, name .. "-after1")
        __TS__Await(__TS__Promise.resolve())
        table.insert(log, name .. "-after2")
        return ____awaiter_resolve(nil, name)
    end)
end
local function parent()
    return __TS__AsyncAwaiter(function(____awaiter_resolve)
        local x = __TS__Await(child("x"))
        table.insert(log, "parent-got-" .. x)
        do
            local function ____catch(e)
                table.insert(log, "caught-" .. e.message)
            end
            local ____try, ____hasReturned = pcall(function()
                __TS__Await(__TS__Promise.reject(__TS__New(Error, "boom")))
            end)
            local ____rethrow
            if not ____try then
                ____try, ____rethrow = pcall(function()
                    ____catch(____hasReturned)
                end)
            end
            do
                log[#log + 1] = "finally"
            end
            if not ____try then
                error(____rethrow, 0)
            end
        end
    end)
end
local done = parent()
log[#log + 1] = "after-parent-call"
local thenable = {["then"] = function(self, onFulfilled)
    log[#log + 1] = "thenable-then"
    if onFulfilled ~= nil then
        onFulfilled("T")
    end
    return __TS__Promise.resolve(nil)
end}
local ____self_14 = __TS__Promise.resolve()
local ____self_13 = ____self_14["then"](
    ____self_14,
    function() return thenable end
)
____self_13["then"](
    ____self_13,
    function(____, v)
        local ____temp_11 = "adopted-" .. v
        local ____temp_12 = #log + 1
        log[____temp_12] = ____temp_11
        return ____temp_12
    end
)
local ____self_22 = __TS__Promise.resolve()
local ____self_20 = ____self_22["then"](
    ____self_22,
    function()
        local ____temp_21 = #log + 1
        log[____temp_21] = "p1"
        return ____temp_21
    end
)
local ____self_18 = ____self_20["then"](
    ____self_20,
    function()
        local ____temp_19 = #log + 1
        log[____temp_19] = "p2"
        return ____temp_19
    end
)
local ____self_16 = ____self_18["then"](
    ____self_18,
    function()
        local ____temp_17 = #log + 1
        log[____temp_17] = "p3"
        return ____temp_17
    end
)
____self_16["then"](
    ____self_16,
    function()
        local ____temp_15 = #log + 1
        log[____temp_15] = "p4"
        return ____temp_15
    end
)
local ____self_23 = done["then"](
    done,
    function()
        flush("phase1")
        return phase2()
    end
)
____self_23["then"](
    ____self_23,
    function() return flush("phase2") end
)
return ____exports
