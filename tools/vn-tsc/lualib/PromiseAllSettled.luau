-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Promise.allSettled (ECMA-262 27.2.4.2), job order as specified (TP3).
local function __TS__PromiseAllSettled(iterable)
    local capability = __TS__VnNewCapability()
    local values = {}
    local remaining = 1
    local index = 0
    local ok, err = pcall(function()
        for _, item in __TS__Iterator(iterable) do
            local i = index + 1
            index = i
            local alreadyCalled = false
            remaining = remaining + 1
            local nextPromise = __TS__VnPromiseResolve(item)
            local function settle(entry)
                if alreadyCalled then
                    return
                end
                alreadyCalled = true
                values[i] = entry
                remaining = remaining - 1
                if remaining == 0 then
                    capability.resolve(nil, values)
                end
            end
            nextPromise["then"](nextPromise, function(_, value)
                settle({status = "fulfilled", value = value})
            end, function(_, reason)
                settle({status = "rejected", reason = reason})
            end)
        end
    end)
    if not ok then
        capability.reject(nil, err)
        return capability.promise
    end
    remaining = remaining - 1
    if remaining == 0 then
        capability.resolve(nil, values)
    end
    return capability.promise
end
