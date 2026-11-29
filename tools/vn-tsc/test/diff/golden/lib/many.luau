-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__Class = ____lualib.__TS__Class
local ____exports = {}
____exports.k0 = 0
____exports.k1 = 3
____exports.k2 = 6
____exports.k3 = 9
____exports.k4 = 12
____exports.k5 = 15
____exports.k6 = 18
____exports.k7 = 21
____exports.k8 = 24
____exports.k9 = 27
____exports.k10 = 30
____exports.k11 = 33
____exports.k12 = 36
____exports.k13 = 39
____exports.k14 = 42
____exports.k15 = 45
____exports.k16 = 48
____exports.k17 = 51
____exports.k18 = 54
____exports.k19 = 57
____exports.k20 = 60
____exports.k21 = 63
____exports.k22 = 66
____exports.k23 = 69
____exports.k24 = 72
____exports.k25 = 75
____exports.k26 = 78
____exports.k27 = 81
____exports.k28 = 84
____exports.k29 = 87
____exports.k30 = 90
____exports.k31 = 93
____exports.k32 = 96
____exports.k33 = 99
____exports.k34 = 102
____exports.k35 = 105
____exports.k36 = 108
____exports.k37 = 111
____exports.k38 = 114
____exports.k39 = 117
____exports.k40 = 120
____exports.k41 = 123
____exports.k42 = 126
____exports.k43 = 129
____exports.k44 = 132
____exports.k45 = 135
____exports.k46 = 138
____exports.k47 = 141
____exports.k48 = 144
____exports.k49 = 147
____exports.k50 = 150
____exports.k51 = 153
____exports.k52 = 156
____exports.k53 = 159
____exports.k54 = 162
____exports.k55 = 165
____exports.k56 = 168
____exports.k57 = 171
____exports.k58 = 174
____exports.k59 = 177
____exports.k60 = 180
____exports.k61 = 183
____exports.k62 = 186
____exports.k63 = 189
____exports.k64 = 192
____exports.k65 = 195
____exports.k66 = 198
____exports.k67 = 201
____exports.k68 = 204
____exports.k69 = 207
function ____exports.twice(n)
    return n * 2
end
____exports.Counter = __TS__Class()
local Counter = ____exports.Counter
Counter.name = "Counter"
function Counter.prototype.____constructor(self)
    self.n = 0
end
function Counter.prototype.inc(self)
    local ____self_0, ____n_1 = self, "n"
    local ____self_n_2 = ____self_0[____n_1] + 1
    ____self_0[____n_1] = ____self_n_2
    return ____self_n_2
end
return ____exports
