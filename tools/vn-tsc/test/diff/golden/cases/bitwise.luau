-- SPDX-License-Identifier: MIT OR Apache-2.0
local ____lualib = require("lualib_bundle")
local __TS__NumberToString = ____lualib.__TS__NumberToString
local __TS__StringCharCodeAt = ____lualib.__TS__StringCharCodeAt
local ____exports = {}
local ____fmt = require("lib.fmt")
local EDGE = ____fmt.EDGE
local num = ____fmt.num
local others = {
    0,
    1,
    -1,
    3,
    31,
    32,
    33,
    -33,
    2 ^ 31,
    252645135,
    -305419896,
    1.9,
    -1.9,
    0 / 0
}
for ____, x in ipairs(EDGE) do
    out((((((((num(x) .. ": ~") .. num(bit32.bxor(
        bit32.bnot(math.fmod(x, 4294967296)),
        2147483648
    ) - 2147483648)) .. " |0 ") .. num(bit32.bxor(
        bit32.bor(
            math.fmod(x, 4294967296),
            0
        ),
        2147483648
    ) - 2147483648)) .. " >>>0 ") .. num(bit32.rshift(
        math.fmod(x, 4294967296),
        0
    ))) .. " >>0 ") .. num(bit32.bxor(
        bit32.arshift(
            math.fmod(x, 4294967296),
            0
        ),
        2147483648
    ) - 2147483648))
    local row = {}
    for ____, y in ipairs(others) do
        table.insert(
            row,
            (((((((((num(bit32.bxor(
                bit32.band(
                    math.fmod(x, 4294967296),
                    math.fmod(y, 4294967296)
                ),
                2147483648
            ) - 2147483648) .. ",") .. num(bit32.bxor(
                bit32.bor(
                    math.fmod(x, 4294967296),
                    math.fmod(y, 4294967296)
                ),
                2147483648
            ) - 2147483648)) .. ",") .. num(bit32.bxor(
                bit32.bxor(
                    math.fmod(x, 4294967296),
                    math.fmod(y, 4294967296)
                ),
                2147483648
            ) - 2147483648)) .. ",") .. num(bit32.bxor(
                bit32.lshift(
                    math.fmod(x, 4294967296),
                    bit32.band(
                        math.fmod(y, 4294967296),
                        31
                    )
                ),
                2147483648
            ) - 2147483648)) .. ",") .. num(bit32.bxor(
                bit32.arshift(
                    math.fmod(x, 4294967296),
                    bit32.band(
                        math.fmod(y, 4294967296),
                        31
                    )
                ),
                2147483648
            ) - 2147483648)) .. ",") .. num(bit32.rshift(
                math.fmod(x, 4294967296),
                bit32.band(
                    math.fmod(y, 4294967296),
                    31
                )
            ))
        )
    end
    out("  " .. table.concat(row, " "))
end
out((((((((((((((((((__TS__NumberToString(bit32.bxor(
    bit32.band(5, 3),
    2147483648
) - 2147483648) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bor(5, 3),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bxor(5, 3),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bnot(5),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.lshift(1, 31),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.lshift(1, 0),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.rshift(4294967295, 0))) .. " ") .. __TS__NumberToString(bit32.rshift(4294967295, 28))) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.arshift(4294967295, 28),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bor(4294967295, 0),
    2147483648
) - 2147483648))
out((((((((__TS__NumberToString(bit32.rshift(
    bit32.bxor(3735928559, 3405691582),
    0
)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bor(
        math.fmod(2147483647 + 1, 4294967296),
        0
    ),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bnot(bit32.bnot(3)),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.bnot(bit32.bnot(4294967293)),
    2147483648
) - 2147483648)) .. " ") .. __TS__NumberToString(bit32.bxor(
    bit32.arshift(
        math.fmod(-2 ^ 31, 4294967296),
        31
    ),
    2147483648
) - 2147483648))
local v = 305419896
v = bit32.bxor(
    bit32.band(
        math.fmod(v, 4294967296),
        4278255360
    ),
    2147483648
) - 2147483648
out(num(v))
v = bit32.bxor(
    bit32.bor(
        math.fmod(v, 4294967296),
        15
    ),
    2147483648
) - 2147483648
out(num(v))
v = bit32.bxor(
    bit32.bxor(
        math.fmod(v, 4294967296),
        4294967295
    ),
    2147483648
) - 2147483648
out(num(v))
v = bit32.bxor(
    bit32.lshift(
        math.fmod(v, 4294967296),
        4
    ),
    2147483648
) - 2147483648
out(num(v))
v = bit32.bxor(
    bit32.arshift(
        math.fmod(v, 4294967296),
        2
    ),
    2147483648
) - 2147483648
out(num(v))
v = bit32.rshift(
    math.fmod(v, 4294967296),
    1
)
out(num(v))
local function joaat(s)
    local h = 0
    do
        local i = 0
        while i < #s do
            h = bit32.bxor(
                bit32.bor(
                    math.fmod(
                        h + __TS__StringCharCodeAt(s, i),
                        4294967296
                    ),
                    0
                ),
                2147483648
            ) - 2147483648
            h = bit32.bxor(
                bit32.bor(
                    math.fmod(
                        h + (bit32.bxor(
                            bit32.lshift(
                                math.fmod(h, 4294967296),
                                10
                            ),
                            2147483648
                        ) - 2147483648),
                        4294967296
                    ),
                    0
                ),
                2147483648
            ) - 2147483648
            h = bit32.bxor(
                bit32.bxor(
                    math.fmod(h, 4294967296),
                    bit32.rshift(
                        math.fmod(h, 4294967296),
                        6
                    )
                ),
                2147483648
            ) - 2147483648
            i = i + 1
        end
    end
    h = bit32.bxor(
        bit32.bor(
            math.fmod(
                h + (bit32.bxor(
                    bit32.lshift(
                        math.fmod(h, 4294967296),
                        3
                    ),
                    2147483648
                ) - 2147483648),
                4294967296
            ),
            0
        ),
        2147483648
    ) - 2147483648
    h = bit32.bxor(
        bit32.bxor(
            math.fmod(h, 4294967296),
            bit32.rshift(
                math.fmod(h, 4294967296),
                11
            )
        ),
        2147483648
    ) - 2147483648
    h = bit32.bxor(
        bit32.bor(
            math.fmod(
                h + (bit32.bxor(
                    bit32.lshift(
                        math.fmod(h, 4294967296),
                        15
                    ),
                    2147483648
                ) - 2147483648),
                4294967296
            ),
            0
        ),
        2147483648
    ) - 2147483648
    return bit32.rshift(
        math.fmod(h, 4294967296),
        0
    )
end
for ____, name in ipairs({
    "",
    "adder",
    "ADDER",
    "vinetwork",
    "a-much-longer-identifier_0123456789"
}) do
    out((("joaat(" .. name) .. ") = ") .. __TS__NumberToString(joaat(name)))
end
local function fnv1a(s)
    local h = 2166136261
    do
        local i = 0
        while i < #s do
            h = bit32.bxor(
                bit32.bxor(
                    math.fmod(h, 4294967296),
                    math.fmod(
                        __TS__StringCharCodeAt(s, i),
                        4294967296
                    )
                ),
                2147483648
            ) - 2147483648
            local lo = (bit32.bxor(
                bit32.band(
                    math.fmod(h, 4294967296),
                    65535
                ),
                2147483648
            ) - 2147483648) * 403
            local hi = bit32.bxor(
                bit32.band(
                    math.fmod(
                        bit32.rshift(
                            math.fmod(h, 4294967296),
                            16
                        ) * 403,
                        4294967296
                    ),
                    65535
                ),
                2147483648
            ) - 2147483648
            h = bit32.rshift(
                math.fmod(
                    lo + (bit32.bxor(
                        bit32.lshift(
                            math.fmod(hi, 4294967296),
                            16
                        ),
                        2147483648
                    ) - 2147483648) + (bit32.bxor(
                        bit32.lshift(
                            bit32.band(
                                math.fmod(h, 4294967296),
                                65535
                            ),
                            24
                        ),
                        2147483648
                    ) - 2147483648),
                    4294967296
                ),
                0
            )
            i = i + 1
        end
    end
    return bit32.rshift(
        math.fmod(h, 4294967296),
        0
    )
end
for ____, name in ipairs({"", "a", "foobar", "vinetwork"}) do
    out((("fnv1a(" .. name) .. ") = ") .. __TS__NumberToString(fnv1a(name)))
end
local state = 2463534242
local seq = {}
do
    local i = 0
    while i < 8 do
        state = bit32.bxor(
            bit32.bxor(
                math.fmod(state, 4294967296),
                bit32.lshift(
                    math.fmod(state, 4294967296),
                    13
                )
            ),
            2147483648
        ) - 2147483648
        state = bit32.bxor(
            bit32.bxor(
                math.fmod(state, 4294967296),
                bit32.rshift(
                    math.fmod(state, 4294967296),
                    17
                )
            ),
            2147483648
        ) - 2147483648
        state = bit32.bxor(
            bit32.bxor(
                math.fmod(state, 4294967296),
                bit32.lshift(
                    math.fmod(state, 4294967296),
                    5
                )
            ),
            2147483648
        ) - 2147483648
        table.insert(
            seq,
            __TS__NumberToString(bit32.rshift(
                math.fmod(state, 4294967296),
                0
            ))
        )
        i = i + 1
    end
end
out(table.concat(seq, " "))
return ____exports
