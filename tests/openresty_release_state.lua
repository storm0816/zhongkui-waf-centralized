package.path = "./lib/?.lua;" .. package.path
local state = require "openresty_release_state"

assert(state.next_status("queued", "claim_prepare", "node") == "preparing")
assert(state.next_status("preparing", "prepared", "node") == "ready")
assert(not state.next_status("ready", "claim_switch", "node"))
assert(not state.next_status("ready", "confirm_drained", "node"))
assert(state.next_status("ready", "confirm_drained", "operator") == "approved")
assert(state.next_status("ready", "auto_release", "scheduler") == "approved")
assert(not state.next_status("ready", "auto_release", "node"))
assert(state.next_status("approved", "claim_switch", "node") == "switching")
assert(not state.next_status("switching", "claim_switch", "node"))
assert(state.next_status("switching", "timeout", "scheduler") == "unknown")
assert(not state.next_status("unknown", "upgraded", "node"))
assert(state.next_status("switching", "upgraded", "node") == "verify")
assert(state.next_status("switching", "auto_upgraded", "node") == "success")
assert(not state.next_status("verify", "confirm_restored", "node"))
assert(state.next_status("verify", "confirm_restored", "operator") == "success")
for _, status in ipairs({"queued", "approved", "switching", "verify", "unknown", "failed", "rolled_back"}) do
    assert(not state.next_cutover({{status=status}, {task_id="second", status="ready"}}), status)
end
assert(state.next_cutover({{status="success"}, {task_id="second", status="ready"}}) == "second")
for _, status in ipairs({"preparing", "approved", "switching", "invalid"}) do
    assert(not state.can_close(status), status)
end
for _, status in ipairs({"queued", "ready", "unknown", "failed", "rolled_back", "verify", "success"}) do
    assert(state.can_close(status), status)
end
print("openresty release state: OK")
