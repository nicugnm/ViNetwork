-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__ArrayReduce = ____lualib.__TS__ArrayReduce
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__New = ____lualib.__TS__New
local ____exports = {}
local ____many_vn0 = require("lib.many")
local all = {
    ____many_vn0.k0,
    ____many_vn0.k1,
    ____many_vn0.k2,
    ____many_vn0.k3,
    ____many_vn0.k4,
    ____many_vn0.k5,
    ____many_vn0.k6,
    ____many_vn0.k7,
    ____many_vn0.k8,
    ____many_vn0.k9,
    ____many_vn0.k10,
    ____many_vn0.k11,
    ____many_vn0.k12,
    ____many_vn0.k13,
    ____many_vn0.k14,
    ____many_vn0.k15,
    ____many_vn0.k16,
    ____many_vn0.k17,
    ____many_vn0.k18,
    ____many_vn0.k19,
    ____many_vn0.k20,
    ____many_vn0.k21,
    ____many_vn0.k22,
    ____many_vn0.k23,
    ____many_vn0.k24,
    ____many_vn0.k25,
    ____many_vn0.k26,
    ____many_vn0.k27,
    ____many_vn0.k28,
    ____many_vn0.k29,
    ____many_vn0.k30,
    ____many_vn0.k31,
    ____many_vn0.k32,
    ____many_vn0.k33,
    ____many_vn0.k34,
    ____many_vn0.k35,
    ____many_vn0.k36,
    ____many_vn0.k37,
    ____many_vn0.k38,
    ____many_vn0.k39,
    ____many_vn0.k40,
    ____many_vn0.k41,
    ____many_vn0.k42,
    ____many_vn0.k43,
    ____many_vn0.k44,
    ____many_vn0.k45,
    ____many_vn0.k46,
    ____many_vn0.k47,
    ____many_vn0.k48,
    ____many_vn0.k49,
    ____many_vn0.k50,
    ____many_vn0.k51,
    ____many_vn0.k52,
    ____many_vn0.k53,
    ____many_vn0.k54,
    ____many_vn0.k55,
    ____many_vn0.k56,
    ____many_vn0.k57,
    ____many_vn0.k58,
    ____many_vn0.k59,
    ____many_vn0.k60,
    ____many_vn0.k61,
    ____many_vn0.k62,
    ____many_vn0.k63,
    ____many_vn0.k64,
    ____many_vn0.k65,
    ____many_vn0.k66,
    ____many_vn0.k67,
    ____many_vn0.k68,
    ____many_vn0.k69
}
out((((((((("count=" .. __TS__NumberToString(#all)) .. " sum=") .. __TS__NumberToString(__TS__ArrayReduce(
    all,
    function(____, a, b) return a + b end,
    0
))) .. " first=") .. __TS__NumberToString(____many_vn0.k0)) .. " last=") .. __TS__NumberToString(____many_vn0.k69)) .. " alias=") .. __TS__NumberToString(____many_vn0.k68))
out("twice=" .. __TS__NumberToString(____many_vn0.twice(____many_vn0.k10)))
local c = __TS__New(____many_vn0.Counter)
c:inc()
out("counter=" .. __TS__NumberToString(c:inc()))
return ____exports
