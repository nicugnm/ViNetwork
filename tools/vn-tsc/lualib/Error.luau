-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Error and the native error classes (ECMA-262 20.5).
-- Replaces the upstream feature, which calls debug.getinfo (absent in Luau) on every construction
-- and inside __tostring. toString follows Error.prototype.toString; `stack` is Luau's traceback when
-- the host provides debug.traceback (its text is not the JS format).
local Error, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, AggregateError
do
    local traceback = nil
    if type(debug) == "table" and type(debug.traceback) == "function" then
        traceback = debug.traceback
    end

    local function errorToString(self)
        local name = self.name
        if name == nil then
            name = "Error"
        elseif type(name) ~= "string" then
            name = __TS__VnToString(name)
        end
        local message = self.message
        if message == nil then
            message = ""
        elseif type(message) ~= "string" then
            message = __TS__VnToString(message)
        end
        if name == "" then
            return message
        end
        if message == "" then
            return name
        end
        return name .. ": " .. message
    end

    local function initErrorClass(class, name)
        class.name = name
        class.prototype.name = name
        return setmetatable(class, {
            __call = function(_, _self, ...)
                return __TS__New(class, ...)
            end,
        })
    end

    local base = __TS__Class()
    base.prototype.message = ""
    base.prototype.__tostring = errorToString
    base.prototype.toString = errorToString
    function base.prototype.____constructor(self, message, options)
        if message ~= nil then
            self.message = type(message) == "string" and message or __TS__VnToString(message)
        end
        if type(options) == "table" and options.cause ~= nil then
            self.cause = options.cause
        end
        if traceback ~= nil then
            self.stack = traceback(errorToString(self), 2)
        end
    end
    Error = initErrorClass(base, "Error")

    local function createErrorClass(name)
        local class = __TS__Class()
        __TS__ClassExtends(class, Error)
        function class.prototype.____constructor(self, ...)
            class.____super.prototype.____constructor(self, ...)
        end
        return initErrorClass(class, name)
    end
    EvalError = createErrorClass("EvalError")
    RangeError = createErrorClass("RangeError")
    ReferenceError = createErrorClass("ReferenceError")
    SyntaxError = createErrorClass("SyntaxError")
    TypeError = createErrorClass("TypeError")
    URIError = createErrorClass("URIError")

    local aggregate = __TS__Class()
    __TS__ClassExtends(aggregate, Error)
    function aggregate.prototype.____constructor(self, errors, message, options)
        aggregate.____super.prototype.____constructor(self, message, options)
        local list = {}
        if type(errors) == "table" then
            for i = 1, #errors do
                list[i] = errors[i]
            end
        end
        self.errors = list
    end
    AggregateError = initErrorClass(aggregate, "AggregateError")
end
