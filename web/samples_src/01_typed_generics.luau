export type List<T> = { items: { T }, count: number }

local function newList<T>(): List<T>
	return { items = {}, count = 0 }
end

local function push<T>(list: List<T>, value: T): List<T>
	list.count += 1
	list.items[list.count] = value
	return list
end

local function map<T, U>(list: List<T>, fn: (T) -> U): List<U>
	local out: List<U> = newList()
	for _, value in list.items do
		push(out, fn(value))
	end
	return out
end

local numbers: List<number> = newList()
push(numbers, 2)
push(numbers, 3)
local labels = map(numbers, function(n: number): string
	return "item " .. tostring(n)
end)
print(table.concat(labels.items, ", "))
