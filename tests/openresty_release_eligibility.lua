package.path = "./lib/?.lua;" .. package.path
local eligibility = require "openresty_release_eligibility"
local function denied(version, capability)
    local ok, reason = eligibility.check(version, "1.31.9.1", capability)
    assert(not ok and reason ~= "")
    return reason
end
assert(denied("1.31.9.1", nil) == "已是目标版本")
for _, reason in ipairs({"disk", "config", "tools", "preflight", "old_worker"}) do
    denied("1.25.3.2", reason)
end
denied("unknown", "ready")
denied("1.25.3.2", nil)
assert(eligibility.check("1.25.3.2", "1.31.9.1", "ready"))
print("openresty release eligibility: OK")
