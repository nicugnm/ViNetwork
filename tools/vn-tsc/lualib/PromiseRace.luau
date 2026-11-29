-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Promise.race (ECMA-262 27.2.4.5), job order as specified (TP3).
local function __TS__PromiseRace(iterable)
    local capability = __TS__VnNewCapability()
    local ok, err = pcall(function()
        for _, item in __TS__Iterator(iterable) do
            local nextPromise = __TS__VnPromiseResolve(item)
            nextPromise["then"](nextPromise, capability.resolve, capability.reject)
        end
    end)
    if not ok then
        capability.reject(nil, err)
    end
    return capability.promise
end
