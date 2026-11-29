-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: async functions and await (ECMA-262 27.7), TP3.
-- An async body runs in a coroutine; `await v` is PromiseResolve(v) plus PerformPromiseThen with no
-- derived promise, so continuations take exactly one job for promises and plain values and three
-- for foreign thenables, as in JS. A rejection resumes the body with an error, so try/catch works.
-- The body yields only to this awaiter: a yield that does not come from __TS__Await (for example a
-- host coroutine yield inside an async function) rejects the async function's promise.
local __TS__AsyncAwaiter, __TS__Await
do
    local cocreate = coroutine.create
    local coresume = coroutine.resume
    local costatus = coroutine.status
    local coyield = coroutine.yield
    local awaitMarker = {}

    function __TS__AsyncAwaiter(generator)
        local capability = __TS__VnNewCapability()
        local co = cocreate(generator)
        local finished = false
        local step

        local function onFulfilled(_, value)
            step(true, value)
        end
        local function onRejected(_, reason)
            step(false, reason)
        end

        local function handle(success, marker, awaited)
            if not success then
                if not finished then
                    finished = true
                    capability.reject(nil, marker)
                end
                return
            end
            if costatus(co) == "dead" then
                if not finished then
                    finished = true
                    capability.resolve(nil, nil)
                end
                return
            end
            if marker ~= awaitMarker then
                finished = true
                capability.reject(nil, __TS__New(Error, "vn-tsc: an async function yielded outside await"))
                return
            end
            __TS__VnPromiseThen(__TS__VnPromiseResolve(awaited), onFulfilled, onRejected, nil)
        end

        function step(ok, value)
            handle(coresume(co, ok, value))
        end

        local function awaiterResolve(_, value)
            if not finished then
                finished = true
                capability.resolve(nil, value)
            end
        end

        handle(coresume(co, awaiterResolve))
        return capability.promise
    end

    function __TS__Await(thing)
        local ok, value = coyield(awaitMarker, thing)
        if not ok then
            error(value, 0)
        end
        return value
    end
end
