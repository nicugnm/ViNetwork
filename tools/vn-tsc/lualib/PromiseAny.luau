-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Promise.any (ECMA-262 27.2.4.3), job order as specified (TP3).
local function __TS__PromiseAny(iterable)
    local capability = __TS__VnNewCapability()
    local errors = {}
    local remaining = 1
    local index = 0
    local ok, err = pcall(function()
        for _, item in __TS__Iterator(iterable) do
            local i = index + 1
            index = i
            local alreadyCalled = false
            remaining = remaining + 1
            local nextPromise = __TS__VnPromiseResolve(item)
            nextPromise["then"](nextPromise, capability.resolve, function(_, reason)
                if alreadyCalled then
                    return
                end
                alreadyCalled = true
                errors[i] = reason
                remaining = remaining - 1
                if remaining == 0 then
                    capability.reject(nil, __TS__New(AggregateError, errors, "All promises were rejected"))
                end
            end)
        end
    end)
    if not ok then
        capability.reject(nil, err)
        return capability.promise
    end
    remaining = remaining - 1
    if remaining == 0 then
        capability.reject(nil, __TS__New(AggregateError, errors, "All promises were rejected"))
    end
    return capability.promise
end
