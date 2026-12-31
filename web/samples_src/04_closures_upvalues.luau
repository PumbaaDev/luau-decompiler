local created = 0

local function makeCounter(step)
	local value = 0
	created += 1
	local function bump()
		value += step
		return value
	end
	local function reset()
		local old = value
		value = 0
		return old
	end
	return bump, reset
end

local bump, reset = makeCounter(5)
bump()
bump()
print(reset(), bump(), created)
