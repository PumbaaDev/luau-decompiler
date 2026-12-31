local function drive(input, budget)
	local state, out, i = "start", {}, 0
	while i < budget do
		i += 1
		local v = input[i]
		if v == nil then
			break
		end
		if state == "start" then
			if v > 0 then
				state = "up"
			elseif v < 0 then
				state = "down"
			else
				continue
			end
		elseif state == "up" then
			repeat
				v -= 1
				if v == 3 then
					state = "down"
					break
				end
			until v <= 0
		elseif state == "down" then
			if v % 2 == 0 then
				state = "up"
				continue
			end
			state = "start"
		else
			return nil
		end
		table.insert(out, state)
	end
	for _, name in out do
		if name == "down" then
			return out, true
		end
	end
	return out, false
end

print(drive({ 4, 0, 5, -2, 1, 8 }, 10))
