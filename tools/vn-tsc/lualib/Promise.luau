-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Promise (ECMA-262 27.2), TP3.
-- The upstream feature runs callbacks synchronously when a promise is already settled ("immediate
-- promises", ADR-0004 F09). Here every reaction is a job handed to the host's microtask queue
-- through the global __vn_microtask(job), which the host drains in FIFO order at the end of every
-- entry (vn-tsc host contract, README). Job order follows the specification step by step, so
-- promise chains, thenable adoption (two extra jobs) and await (one job) interleave as in JS
-- engines. Subclassing Promise is not supported (species constructors are ignored).
-- Calling convention (TypeScriptToLua): JS function values take `self` first; a thenable is a table
-- whose `then` field is called as then(thenable, onFulfilled, onRejected), and those callbacks are
-- called as onFulfilled(nil, value).
local __TS__Promise, __TS__VnPromiseResolve, __TS__VnPromiseThen, __TS__VnNewCapability
do
    local PENDING, FULFILLED, REJECTED = 0, 1, 2
    local pcall = pcall
    local enqueue = nil

    local function queueJob(job)
        if enqueue == nil then
            enqueue = __vn_microtask
            if type(enqueue) ~= "function" then
                enqueue = nil
                error("vn-tsc: the host provides no __vn_microtask(job) (vn-tsc host contract)", 0)
            end
        end
        enqueue(job)
    end

    local fulfillPromise, rejectPromise, resolvePromise

    local function reactionJob(reaction, argument)
        return function()
            local handler = reaction.handler
            local capability = reaction.capability
            if handler == nil then
                if capability ~= nil then
                    if reaction.fulfill then
                        capability.resolve(nil, argument)
                    else
                        capability.reject(nil, argument)
                    end
                end
                return
            end
            local ok, result = pcall(handler, nil, argument)
            if capability ~= nil then
                if ok then
                    capability.resolve(nil, result)
                else
                    capability.reject(nil, result)
                end
            elseif not ok then
                error(result, 0)
            end
        end
    end

    -- The resolving functions take the TypeScriptToLua `self` slot first: resolve(nil, value). A
    -- user-written thenable whose callback parameter types are declared in a vn-tsc project file
    -- (noImplicitSelf) calls them without it: resolve(value). TypeScript allows one argument, so
    -- two arguments always mean the self form and one argument is the value in both forms.
    local function argument(...)
        if select("#", ...) >= 2 then
            return (select(2, ...))
        end
        return (...)
    end

    local function createResolvingFunctions(promise)
        local alreadyResolved = false
        local function resolve(...)
            if alreadyResolved then
                return
            end
            alreadyResolved = true
            resolvePromise(promise, argument(...))
        end
        local function reject(...)
            if alreadyResolved then
                return
            end
            alreadyResolved = true
            rejectPromise(promise, argument(...))
        end
        return resolve, reject
    end

    function fulfillPromise(promise, value)
        local reactions = promise.fulfillReactions
        promise.state = FULFILLED
        promise.value = value
        promise.fulfillReactions = nil
        promise.rejectReactions = nil
        for i = 1, #reactions do
            queueJob(reactionJob(reactions[i], value))
        end
    end

    function rejectPromise(promise, reason)
        local reactions = promise.rejectReactions
        promise.state = REJECTED
        promise.reason = reason
        promise.fulfillReactions = nil
        promise.rejectReactions = nil
        for i = 1, #reactions do
            queueJob(reactionJob(reactions[i], reason))
        end
    end

    local function getThen(resolution)
        return resolution["then"]
    end

    function resolvePromise(promise, resolution)
        if rawequal(resolution, promise) then
            rejectPromise(promise, __TS__New(TypeError, "Chaining cycle detected for promise"))
            return
        end
        -- Host promises (vn.Promise) may be userdata with a `then` method: adopt them like tables.
        local kind = type(resolution)
        if kind ~= "table" and kind ~= "userdata" then
            fulfillPromise(promise, resolution)
            return
        end
        local ok, thenAction = pcall(getThen, resolution)
        if not ok then
            rejectPromise(promise, thenAction)
            return
        end
        if type(thenAction) ~= "function" then
            fulfillPromise(promise, resolution)
            return
        end
        -- NewPromiseResolveThenableJob
        queueJob(function()
            local resolve, reject = createResolvingFunctions(promise)
            local called, err = pcall(thenAction, resolution, resolve, reject)
            if not called then
                reject(nil, err)
            end
        end)
    end

    __TS__Promise = __TS__Class()
    __TS__Promise.name = "Promise"

    function __TS__Promise.prototype.____constructor(self, executor)
        if type(executor) ~= "function" then
            error(__TS__New(TypeError, "Promise resolver is not a function"), 0)
        end
        self.state = PENDING
        self.fulfillReactions = {}
        self.rejectReactions = {}
        local resolve, reject = createResolvingFunctions(self)
        local ok, err = pcall(executor, nil, resolve, reject)
        if not ok then
            reject(nil, err)
        end
    end

    -- PerformPromiseThen; capability may be nil (await)
    function __TS__VnPromiseThen(promise, onFulfilled, onRejected, capability)
        if type(onFulfilled) ~= "function" then
            onFulfilled = nil
        end
        if type(onRejected) ~= "function" then
            onRejected = nil
        end
        local fulfillReaction = {capability = capability, fulfill = true, handler = onFulfilled}
        local rejectReaction = {capability = capability, fulfill = false, handler = onRejected}
        local state = promise.state
        if state == PENDING then
            local f = promise.fulfillReactions
            f[#f + 1] = fulfillReaction
            local r = promise.rejectReactions
            r[#r + 1] = rejectReaction
        elseif state == FULFILLED then
            queueJob(reactionJob(fulfillReaction, promise.value))
        else
            queueJob(reactionJob(rejectReaction, promise.reason))
        end
        if capability ~= nil then
            return capability.promise
        end
        return nil
    end

    function __TS__VnNewCapability()
        local capability = {}
        capability.promise = __TS__New(__TS__Promise, function(_, resolve, reject)
            capability.resolve = resolve
            capability.reject = reject
        end)
        return capability
    end

    -- PromiseResolve(%Promise%, x)
    function __TS__VnPromiseResolve(x)
        if type(x) == "table" and getmetatable(x) == __TS__Promise.prototype then
            return x
        end
        local capability = __TS__VnNewCapability()
        capability.resolve(nil, x)
        return capability.promise
    end

    __TS__Promise.prototype["then"] = function(self, onFulfilled, onRejected)
        return __TS__VnPromiseThen(self, onFulfilled, onRejected, __TS__VnNewCapability())
    end

    function __TS__Promise.prototype.catch(self, onRejected)
        return self["then"](self, nil, onRejected)
    end

    function __TS__Promise.prototype.finally(self, onFinally)
        if type(onFinally) ~= "function" then
            return self["then"](self, onFinally, onFinally)
        end
        local function thenFinally(_, value)
            local p = __TS__VnPromiseResolve(onFinally(nil))
            return p["then"](p, function()
                return value
            end)
        end
        local function catchFinally(_, reason)
            local p = __TS__VnPromiseResolve(onFinally(nil))
            return p["then"](p, function()
                error(reason, 0)
            end)
        end
        return self["then"](self, thenFinally, catchFinally)
    end

    function __TS__Promise.resolve(value)
        return __TS__VnPromiseResolve(value)
    end

    function __TS__Promise.reject(reason)
        local capability = __TS__VnNewCapability()
        capability.reject(nil, reason)
        return capability.promise
    end
end
