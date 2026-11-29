-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__Class = ____lualib.__TS__Class
local __TS__NumberToFixed = ____lualib.__TS__NumberToFixed
local __TS__ClassExtends = ____lualib.__TS__ClassExtends
local __TS__SetDescriptor = ____lualib.__TS__SetDescriptor
local __TS__New = ____lualib.__TS__New
local __TS__InstanceOf = ____lualib.__TS__InstanceOf
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__VnToString = ____lualib.__TS__VnToString
local Error = ____lualib.Error
local EvalError = ____lualib.EvalError
local RangeError = ____lualib.RangeError
local ReferenceError = ____lualib.ReferenceError
local SyntaxError = ____lualib.SyntaxError
local TypeError = ____lualib.TypeError
local URIError = ____lualib.URIError
local AggregateError = ____lualib.AggregateError
local __TS__TypeOf = ____lualib.__TS__TypeOf
local __TS__ObjectDefineProperty = ____lualib.__TS__ObjectDefineProperty
local __TS__FunctionBind = ____lualib.__TS__FunctionBind
local ____exports = {}
local Shape = __TS__Class()
Shape.name = "Shape"
function Shape.prototype.____constructor(self, name)
    self.name = name
    Shape.count = Shape.count + 1
end
function Shape.prototype.describe(self)
    return (self.name .. " area=") .. __TS__NumberToFixed(
        self:area(),
        2
    )
end
function Shape.prototype.__tostring(self)
    return ("Shape(" .. self.name) .. ")"
end
Shape.count = 0
local Rect = __TS__Class()
Rect.name = "Rect"
__TS__ClassExtends(Rect, Shape)
function Rect.prototype.____constructor(self, w, h)
    Shape.prototype.____constructor(self, "rect")
    self.w = w
    self.h = h
end
function Rect.prototype.area(self)
    return self.w * self.h
end
local Square = __TS__Class()
Square.name = "Square"
__TS__ClassExtends(Square, Rect)
function Square.prototype.____constructor(self, side)
    Rect.prototype.____constructor(self, side, side)
end
function Square.prototype.describe(self)
    return "square: " .. Rect.prototype.describe(self)
end
local Circle = __TS__Class()
Circle.name = "Circle"
__TS__ClassExtends(Circle, Shape)
function Circle.prototype.____constructor(self, r)
    Shape.prototype.____constructor(self, "circle")
    self.r = r
end
function Circle.prototype.area(self)
    return math.pi * self.r * self.r
end
__TS__SetDescriptor(
    Circle.prototype,
    "radius",
    {
        get = function(self)
            return self.r
        end,
        set = function(self, v)
            self.r = if v < 0 then 0 else v
        end
    },
    true
)
local shapes = {
    __TS__New(Rect, 2, 3),
    __TS__New(Square, 4),
    __TS__New(Circle, 1)
}
for ____, s in ipairs(shapes) do
    out(s:describe())
end
out((((((((("count=" .. __TS__NumberToString(Shape.count)) .. " ") .. __TS__VnToString(__TS__InstanceOf(shapes[2], Rect))) .. " ") .. __TS__VnToString(__TS__InstanceOf(shapes[2], Square))) .. " ") .. __TS__VnToString(__TS__InstanceOf(shapes[1], Square))) .. " ") .. __TS__VnToString(__TS__InstanceOf(shapes[3], Shape)))
local c = shapes[3]
c.radius = -5
out((((("r=" .. __TS__NumberToString(c.radius)) .. " ") .. __TS__VnToString(shapes[1])) .. " ") .. __TS__VnToString(shapes[2]))
local AppError = __TS__Class()
AppError.name = "AppError"
__TS__ClassExtends(AppError, Error)
function AppError.prototype.____constructor(self, message, code)
    Error.prototype.____constructor(self, message)
    self.code = code
    self.name = "AppError"
end
local function risky(n)
    if n < 0 then
        error(
            __TS__New(
                RangeError,
                "negative: " .. __TS__NumberToString(n)
            ),
            0
        )
    end
    if n == 0 then
        error(
            __TS__New(AppError, "zero", 42),
            0
        )
    end
    if n > 100 then
        error(
            __TS__New(TypeError, "too big"),
            0
        )
    end
    return n * 2
end
for ____, n in ipairs({5, -1, 0, 1000}) do
    do
        local function ____catch(e)
            if __TS__InstanceOf(e, AppError) then
                out((((((((("AppError " .. e.message) .. " ") .. __TS__NumberToString(e.code)) .. " ") .. e.name) .. " ") .. __TS__VnToString(__TS__InstanceOf(e, Error))) .. " ") .. __TS__VnToString(e))
            elseif __TS__InstanceOf(e, RangeError) then
                out((((("RangeError " .. e.message) .. " ") .. e.name) .. " ") .. __TS__VnToString(e))
            elseif __TS__InstanceOf(e, Error) then
                out((((("Error " .. e.name) .. ": ") .. e.message) .. " ") .. __TS__VnToString(__TS__InstanceOf(e, TypeError)))
            end
        end
        local ____try, ____hasReturned = pcall(function()
            out("ok " .. __TS__NumberToString(risky(n)))
        end)
        local ____rethrow
        if not ____try then
            ____try, ____rethrow = pcall(function()
                ____catch(____hasReturned)
            end)
        end
        do
            out("finally " .. __TS__NumberToString(n))
        end
        if not ____try then
            error(____rethrow, 0)
        end
    end
end
local plain = __TS__New(Error, "plain")
out(((((((((plain.name .. " ") .. plain.message) .. " ") .. __TS__VnToString(plain)) .. " ") .. __TS__VnToString(plain)) .. " ") .. __TS__VnToString(__TS__New(Error))) .. "|")
local function thrower()
    error("a string", 0)
end
do
    local function ____catch(e)
        out((("caught " .. __TS__TypeOf(e)) .. " ") .. __TS__VnToString(e))
    end
    local ____try, ____hasReturned = pcall(function()
        thrower()
    end)
    if not ____try then
        ____catch(____hasReturned)
    end
end
local function nested()
    do
        local function ____catch(e)
            return true, "outer caught " .. e.message
        end
        local ____try, ____hasReturned, ____returnValue = pcall(function()
            do
                local ____try, ____error = pcall(function()
                    error(
                        __TS__New(Error, "inner"),
                        0
                    )
                end)
                do
                    out("inner finally")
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
            return ____returnValue
        end
    end
end
out(nested())
local function finallyOverrides()
    do
        local ____try, ____hasReturned, ____returnValue = pcall(function()
            return true, "try"
        end)
        do
            out("finally runs before return")
        end
        if not ____try then
            error(____hasReturned, 0)
        end
        if ____try and ____hasReturned then
            return ____returnValue
        end
    end
end
out(finallyOverrides())
local Seq = __TS__Class()
Seq.name = "Seq"
function Seq.prototype.____constructor(self, n)
    self.n = n
end
function Seq.make(self, start)
    Seq.made = Seq.made + 1
    return __TS__New(Seq, start)
end
function Seq.prototype.next(self)
    local ____self_0, ____n_1 = self, "n"
    local ____self_n_2 = ____self_0[____n_1]
    ____self_0[____n_1] = ____self_n_2 + 1
    return ____self_n_2
end
Seq.made = 0
__TS__ObjectDefineProperty(
    Seq,
    "instances",
    {get = function(self)
        return Seq.made
    end}
)
local seq = Seq:make(10)
local seq2 = Seq:make(0)
out((((((__TS__NumberToString(seq:next()) .. " ") .. __TS__NumberToString(seq:next())) .. " ") .. __TS__NumberToString(seq2:next())) .. " instances=") .. __TS__NumberToString(Seq.instances))
local Box = __TS__Class()
Box.name = "Box"
function Box.prototype.____constructor(self, value)
    self.value = value
end
function Box.prototype.map(self, f)
    return __TS__New(
        Box,
        f(self.value)
    )
end
out(__TS__New(Box, 3):map(function(v) return v * 2 end):map(function(v) return "v" .. __TS__NumberToString(v) end).value)
local bound = __TS__FunctionBind(seq.next, seq)
out((("bound " .. __TS__NumberToString(bound(nil))) .. " ") .. __TS__NumberToString(bound(nil)))
return ____exports
