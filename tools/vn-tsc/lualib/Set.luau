-- SPDX-License-Identifier: MIT OR Apache-2.0
-- vn-tsc lualib: Set (ECMA-262 24.2), replacing the upstream feature after the TP7 audit, which
-- found the same defects as in upstream Map (see Map.luau): iteration stops when the current
-- value is deleted or at `false`, -0 is kept, NaN and undefined throw. Same design as Map.luau:
-- values compare with SameValueZero and entries are nodes of a doubly linked list in insertion order. A deleted node keeps its forward
-- link, so an iterator standing on it continues with the next live entry; a deleted tail links to
-- a shared "pending" node that the next append points at, so entries added after deleting the
-- tail are still visited, as in JS. Iterators that finished stay finished.
local Set
do
    local NIL_KEY = {}
    local NAN_KEY = {}

    local function slot(key)
        if key == nil then
            return NIL_KEY
        elseif key ~= key then
            return NAN_KEY
        elseif key == 0 then
            return 0
        end
        return key
    end

    local function append(map, node)
        local tail = map.tail
        node.prev = tail
        if tail == nil then
            map.head = node
        else
            tail.next = node
        end
        map.tail = node
        local pending = map.pending
        if pending.used then
            pending.next = node
            map.pending = {removed = true}
        end
    end

    local function unlink(map, node)
        local prev, nxt = node.prev, node.next
        if prev == nil then
            map.head = nxt
        else
            prev.next = nxt
        end
        if nxt == nil then
            map.tail = prev
            node.next = map.pending
            map.pending.used = true
        else
            nxt.prev = prev
        end
        node.removed = true
    end

    -- the first live node after `node`
    local function nextLive(node)
        local n = node.next
        while n ~= nil and n.removed do
            n = n.next
        end
        return n
    end

    local KEYS, VALUES, ENTRIES = 1, 2, 3

    local function iterate(map, kind)
        local current = nil
        local started = false
        local finished = false
        local iterator = {}
        iterator[Symbol.iterator] = function(self)
            return self
        end
        function iterator.next()
            if finished then
                return {done = true}
            end
            local n
            if started then
                n = nextLive(current)
            else
                started = true
                n = map.head
            end
            if n == nil then
                finished = true
                current = nil
                return {done = true}
            end
            current = n
            if kind == ENTRIES then
                return {done = false, value = {n.key, n.key}}
            end
            return {done = false, value = n.key}
        end
        return iterator
    end

    Set = __TS__Class()
    Set.name = "Set"

    function Set.prototype.____constructor(self, values)
        self.size = 0
        self.index = {}
        self.pending = {removed = true}
        if values == nil then
            return
        end
        for ____, value in __TS__Iterator(values) do
            self:add(value)
        end
    end

    function Set.prototype.clear(self)
        local node = self.head
        while node ~= nil do
            local nxt = node.next
            node.removed = true
            if nxt == nil then
                node.next = self.pending
                self.pending.used = true
            end
            node = nxt
        end
        self.head = nil
        self.tail = nil
        self.index = {}
        self.size = 0
    end

    function Set.prototype.delete(self, key)
        local s = slot(key)
        local node = self.index[s]
        if node == nil then
            return false
        end
        self.index[s] = nil
        unlink(self, node)
        self.size = self.size - 1
        return true
    end

    function Set.prototype.forEach(self, callback, thisArg)
        local n = self.head
        while n ~= nil do
            if not n.removed then
                callback(thisArg, n.key, n.key, self)
            end
            n = nextLive(n)
        end
    end

    function Set.prototype.has(self, key)
        return self.index[slot(key)] ~= nil
    end

    function Set.prototype.add(self, key)
        local s = slot(key)
        if self.index[s] ~= nil then
            return self
        end
        if key == 0 then
            key = 0
        end
        local node = {key = key}
        self.index[s] = node
        append(self, node)
        self.size = self.size + 1
        return self
    end

    function Set.prototype.entries(self)
        return iterate(self, ENTRIES)
    end

    function Set.prototype.keys(self)
        return iterate(self, KEYS)
    end

    function Set.prototype.values(self)
        return iterate(self, VALUES)
    end

    Set.prototype[Symbol.iterator] = function(self)
        return iterate(self, VALUES)
    end
    Set.prototype[Symbol.toStringTag] = "Set"
    Set[Symbol.species] = Set
end
