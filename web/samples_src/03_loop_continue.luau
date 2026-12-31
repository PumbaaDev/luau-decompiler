local function sumOdd(limit)
	local sum = 0
	for i = 1, limit do
		if i % 2 == 0 then
			continue
		end
		sum += i
	end
	return sum
end

local function firstLong(words)
	local i = 0
	while i < #words do
		i += 1
		local word = words[i]
		if type(word) ~= "string" then
			continue
		end
		if #word > 4 then
			return word
		end
	end
	return nil
end

print(sumOdd(9), firstLong({ "a", 2, "lantern" }))
