local Account = {}
Account.__index = Account

function Account.new(owner, balance)
	return setmetatable({ owner = owner, balance = balance or 0 }, Account)
end

function Account:deposit(amount)
	if amount <= 0 then
		return false
	end
	self.balance = self.balance + amount
	return true
end

local account = Account.new("guest", 10)
for _ = 1, 3 do
	account:deposit(5)
end
print(account.owner, account.balance)
