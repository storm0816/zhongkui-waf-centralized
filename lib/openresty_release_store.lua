local mysql = require "mysql_cli"
local state = require "openresty_release_state"
local redis = require "redis_cli"
local catalog = require "openresty_release_catalog"
local eligibility = require "openresty_release_eligibility"
local _M = {}
local quote = ngx.quote_sql_str

function _M.ensure_tables()
    if not mysql.query([[
        CREATE TABLE IF NOT EXISTS waf_openresty_deployment (
            task_id CHAR(32) PRIMARY KEY,
            plan_id CHAR(32) NOT NULL,
            sequence_no INT UNSIGNED NOT NULL,
            node_ip VARCHAR(64) NOT NULL,
            target_version VARCHAR(32) NOT NULL,
            status VARCHAR(16) NOT NULL DEFAULT 'queued',
            last_event VARCHAR(32) DEFAULT NULL,
            last_actor VARCHAR(128) DEFAULT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY plan_order (plan_id, sequence_no),
            UNIQUE KEY plan_node (plan_id, node_ip)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ]]) then return nil end
    if not mysql.query([[CREATE TABLE IF NOT EXISTS waf_openresty_plan_closure (
        plan_id CHAR(32) PRIMARY KEY, closed_by VARCHAR(128) NOT NULL,
        closed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4]]) then return nil end
    return mysql.query([[CREATE TABLE IF NOT EXISTS waf_openresty_auto_plan (
        plan_id CHAR(32) PRIMARY KEY
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4]])
end

function _M.list_tasks()
    return mysql.query([[SELECT d.task_id,d.plan_id,d.sequence_no,d.node_ip,d.target_version,d.status,
        d.last_event,d.last_actor,d.created_at,d.updated_at,c.closed_at,c.closed_by,
        CASE WHEN a.plan_id IS NULL THEN 0 ELSE 1 END AS auto_mode
        FROM waf_openresty_deployment d LEFT JOIN waf_openresty_plan_closure c ON c.plan_id=d.plan_id
        LEFT JOIN waf_openresty_auto_plan a ON a.plan_id=d.plan_id
        ORDER BY d.created_at DESC,d.plan_id,d.sequence_no LIMIT 500]])
end

function _M.eligible_nodes(target)
    local nodes = mysql.query([[SELECT ip,hostname,app_version,openresty_version,last_seen
        FROM waf_cluster_node WHERE last_seen >= NOW() - INTERVAL 300 SECOND ORDER BY ip LIMIT 500]])
    if not nodes then return nil end
    if #nodes == 0 then return nodes end
    local keys = {}
    for i, node in ipairs(nodes) do keys[i] = "waf:openresty:capability:" .. node.ip end
    local red = redis.get_connection()
    if not red then return nil end
    local capabilities = red:mget(unpack(keys))
    if not capabilities then red:close(); return nil end
    redis.close_connection(red)
    for i, node in ipairs(nodes) do
        node.eligible, node.reason = eligibility.check(node.openresty_version, target, capabilities[i])
    end
    return nodes
end

function _M.with_plan_lock(operation)
    -- A MySQL advisory lock belongs to its connection. Never pool that connection.
    local db = mysql.get_connection()
    if not db then return nil, "database unavailable" end
    local rows = db:query("SELECT GET_LOCK('zhongkui-openresty-rollout',0) AS acquired")
    if not rows or not rows[1] or tonumber(rows[1].acquired) ~= 1 then
        db:close()
        return nil, "release busy"
    end
    local ok, result, err = pcall(operation, db)
    db:close()
    if not ok then
        ngx.log(ngx.ERR, "OpenResty rollout operation failed: ", result)
        return nil, "database operation failed"
    end
    return result, err
end

function _M.close_plan(plan_id, operator)
    return _M.with_plan_lock(function(db)
        local rows = db:query("SELECT status FROM waf_openresty_deployment WHERE plan_id=" .. quote(plan_id))
        if not rows or #rows == 0 then return nil, "plan unavailable" end
        for _, row in ipairs(rows) do
            if not state.can_close(row.status) then return nil, "node operation in flight" end
        end
        local result = db:query("INSERT IGNORE INTO waf_openresty_plan_closure (plan_id,closed_by) VALUES ("
            .. quote(plan_id) .. "," .. quote(operator) .. ")")
        return result and tonumber(result.affected_rows) == 1
    end)
end

function _M.expire_claims()
    return mysql.query([[UPDATE waf_openresty_deployment
        SET status='unknown',last_event='timeout',last_actor='scheduler'
        WHERE (status='approved' AND updated_at < NOW() - INTERVAL 5 MINUTE)
           OR (status IN ('preparing','switching') AND updated_at < NOW() - INTERVAL 50 MINUTE)]])
end

function _M.reconcile()
    if not _M.expire_claims() then return end
    -- Only explicitly authorized new plans can skip the old manual gate.
    _M.with_plan_lock(function(db)
        local ready = db:query([[SELECT d.task_id FROM waf_openresty_deployment d
            INNER JOIN waf_openresty_auto_plan a ON a.plan_id=d.plan_id
            WHERE d.status='ready'
              AND NOT EXISTS (SELECT 1 FROM waf_openresty_plan_closure c WHERE c.plan_id=d.plan_id)
              AND NOT EXISTS (SELECT 1 FROM waf_openresty_deployment e
                WHERE e.plan_id=d.plan_id AND e.sequence_no<d.sequence_no AND e.status<>'success')
            LIMIT 1]])
        if ready and ready[1] then
            _M.transition(ready[1].task_id, "ready", "auto_release", "scheduler", "scheduler", db)
        end
        return true
    end)
    local tasks = mysql.query([[SELECT task_id,node_ip,status,target_version,UNIX_TIMESTAMP(updated_at)+300 AS approval_end,
        EXISTS (SELECT 1 FROM waf_openresty_auto_plan a WHERE a.plan_id=d.plan_id) AS auto_mode
        FROM waf_openresty_deployment d
        WHERE status IN ('queued','preparing','approved','switching')
          AND NOT EXISTS (SELECT 1 FROM waf_openresty_plan_closure c WHERE c.plan_id=d.plan_id)
        ORDER BY created_at,sequence_no LIMIT 500]])
    if not tasks then return end
    local busy = {}
    for _, task in ipairs(tasks) do
        local id, ip, status = task.task_id, task.node_ip, task.status
        if not busy[ip] then
            busy[ip] = true
            local phase = (status == "queued" or status == "preparing") and "prepare" or "switch"
            local report = redis.get("waf:openresty:report:" .. ip)
            local task_id, action, event = tostring(report or ""):match("^(%x+) (%a+) ([a-z_]+)$")
            if task_id == id and action == phase then
                local claimed = phase == "prepare" and "preparing" or "switching"
                if event ~= "running" and event ~= "prepared" and event ~= "upgraded"
                    and event ~= "rolled_back" and event ~= "fail" then event = "fail" end
                if status ~= claimed then
                    status = _M.transition(id, status, "claim_" .. phase, "node", ip)
                end
                if status == claimed and event ~= "running" then
                    if event == "upgraded" and tonumber(task.auto_mode) == 1 then event = "auto_upgraded" end
                    _M.transition(id, status, event, "node", ip)
                end
            elseif status == "queued" or status == "approved" then
                -- Unclaimed messages are leases; never extend approval on the node.
                local deadline = math.min(ngx.time() + 40,
                    phase == "switch" and tonumber(task.approval_end) or math.huge)
                local release = catalog.get(task.target_version)
                if release and deadline > ngx.time() then
                    redis.set("waf:openresty:task:" .. ip, table.concat({
                        id, phase, deadline, release.version, release.checksum
                    }, " "), deadline - ngx.time())
                end
            end
        end
    end
end

-- Insert the entire ordered plan in one statement so it cannot be half-created.
function _M.create_plan(plan_id, tasks, target, operator, automatic)
    if #tasks == 0 then return nil, "empty plan" end
    local values = {}
    for sequence, task in ipairs(tasks) do
        values[sequence] = ("(%s,%s,%d,%s,%s,'create',%s)"):format(
            quote(task.task_id), quote(plan_id), sequence, quote(task.node_ip), quote(target), quote(operator))
    end
    return _M.with_plan_lock(function(db)
        local active = db:query([[SELECT d.task_id FROM waf_openresty_deployment d
            WHERE d.status <> 'success'
              AND NOT EXISTS (SELECT 1 FROM waf_openresty_plan_closure c WHERE c.plan_id=d.plan_id)
            LIMIT 1]])
        if not active then return nil, "database unavailable" end
        if #active > 0 then return nil, "active plan" end
        if not db:query("START TRANSACTION") then return nil end
        local inserted = db:query([[INSERT INTO waf_openresty_deployment
            (task_id,plan_id,sequence_no,node_ip,target_version,last_event,last_actor) VALUES ]]
            .. table.concat(values, ","))
        if not inserted or (automatic and not db:query(
            "INSERT INTO waf_openresty_auto_plan (plan_id) VALUES (" .. quote(plan_id) .. ")")) then
            db:query("ROLLBACK")
            return nil
        end
        return db:query("COMMIT")
    end)
end

-- The caller must authenticate the actor and bind Node reports to its own IP.
function _M.transition(task_id, expected, event, actor, identity, db)
    local next_status, err = state.next_status(expected, event, actor)
    if not next_status then return nil, err end
    local join, guard = "", ""
    if event == "confirm_drained" or event == "auto_release" then
        join = [[ LEFT JOIN waf_openresty_deployment earlier
            ON earlier.plan_id = task.plan_id AND earlier.sequence_no < task.sequence_no
            AND earlier.status <> 'success'
            LEFT JOIN waf_openresty_plan_closure closed ON closed.plan_id=task.plan_id ]]
        guard = " AND earlier.task_id IS NULL AND closed.plan_id IS NULL"
        if event == "auto_release" then
            guard = guard .. " AND EXISTS (SELECT 1 FROM waf_openresty_auto_plan a WHERE a.plan_id=task.plan_id)"
        end
    elseif event == "claim_switch" then
        guard = " AND task.node_ip = " .. quote(identity) .. " AND task.updated_at >= NOW() - INTERVAL 5 MINUTE"
    elseif actor == "node" then
        guard = " AND task.node_ip = " .. quote(identity)
    end
    local sql = "UPDATE waf_openresty_deployment task" .. join
        .. " SET task.status = " .. quote(next_status) .. ", task.last_event = " .. quote(event)
        .. ", task.last_actor = " .. quote(identity)
        .. " WHERE task.task_id = " .. quote(task_id) .. " AND task.status = " .. quote(expected) .. guard
        .. " AND NOT EXISTS (SELECT 1 FROM waf_openresty_plan_closure c WHERE c.plan_id=task.plan_id)"
    local result
    if db then result = db:query(sql) else result = mysql.query(sql) end
    if not result then return nil, "database update failed" end
    if tonumber(result.affected_rows) ~= 1 then return nil, "stale or unauthorized transition" end
    return next_status
end

return _M
