local _M = {}

-- Each event has an explicit actor. A node report cannot authorize a cutover.
local transitions = {
    queued = { claim_prepare = { "node", "preparing" } },
    preparing = {
        prepared = { "node", "ready" },
        fail = { "node", "failed" },
        timeout = { "scheduler", "unknown" }
    },
    ready = { confirm_drained = { "operator", "approved" }, auto_release = { "scheduler", "approved" } },
    approved = {
        claim_switch = { "node", "switching" },
        timeout = { "scheduler", "unknown" }
    },
    switching = {
        upgraded = { "node", "verify" },
        auto_upgraded = { "node", "success" },
        rolled_back = { "node", "rolled_back" },
        fail = { "node", "failed" },
        timeout = { "scheduler", "unknown" }
    },
    unknown = {
        -- A late report is evidence for manual review, not batch authorization.
        rolled_back = { "node", "rolled_back" }
    },
    verify = { confirm_restored = { "operator", "success" } }
}

function _M.next_status(status, event, actor)
    local rule = transitions[status] and transitions[status][event]
    if not rule or rule[1] ~= actor then return nil, "invalid transition" end
    return rule[2]
end

function _M.can_close(status)
    return status == "queued" or status == "ready" or status == "success" or status == "verify"
        or status == "unknown" or status == "failed" or status == "rolled_back"
end

-- Tasks arrive in rollout order. Never skip an unresolved earlier task.
function _M.next_cutover(tasks)
    for _, task in ipairs(tasks) do
        if task.status ~= "success" then
            if task.status == "ready" then return task.task_id end
            return nil, task.status
        end
    end
    return nil, "complete"
end

return _M
