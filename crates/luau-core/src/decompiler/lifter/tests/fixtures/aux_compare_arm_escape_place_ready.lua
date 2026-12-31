local cfg = ...
local function size() return cfg.size end
local function placeReady(ready, page)
    local s = size()
    local w, h = 0, 0
    if s ~= nil then w = s.X h = s.Y end
    local left, right, top, bottom = 0, 0, 0, 0
    if s ~= nil then
        local m = cfg.margin:Get()
        local zoom = 0.12 + cfg.zoom:Get() * 2.28
        local cx = cfg.cx
        local cy = cfg.cy
        left = 0.5 + (m.Left * s.X - cx) / (zoom * w)
        right = 0.5 + (m.Right * s.X - cx) / (zoom * w)
        top = 0.5 + (m.Top * s.Y - cy) / (zoom * h)
        bottom = 0.5 + (m.Bottom * s.Y - cy) / (zoom * h)
    end
    local changed = false
    for _, e in ready do
        local x = e.X
        local y = e.Y
        local on = e.Page == page and left < x and x < right and top < y and y < bottom
        if on then changed = true end
    end
    return changed
end
return placeReady
