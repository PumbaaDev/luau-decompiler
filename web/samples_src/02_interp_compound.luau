local function report(name: string, scores: { number })
	local total = 0
	local text = ""
	for index, score in scores do
		total += score
		total *= 1
		text ..= `[{index}:{score}]`
	end
	local average = total
	average /= math.max(#scores, 1)
	local rounded = average
	rounded //= 1
	rounded %= 100
	print(`{name} total={total} avg={rounded} {text}`)
	return total, rounded
end

report("alpha", { 10, 20, 30 })
report(`beta {1 + 1}`, {})
