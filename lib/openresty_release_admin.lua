local config = require "config"
local random = require "resty.random"
local store = require "openresty_release_store"
local catalog = require "openresty_release_catalog"
local user = require "user"
local _M = {}

local function id()
    local bytes = random.bytes(16, true)
    return bytes and (bytes:gsub(".", function(byte) return ("%02x"):format(byte:byte()) end))
end

function _M.request(operation, args)
    if type(args) ~= "table" then return {code=400,msg="参数无效"} end
    if (config.get_system_config("master") or {}).state ~= "on"
        or not user.has_permission("release.manage") then
        return {code=403,msg="没有发布权限"}
    end
    if operation == "upload" then return require("openresty_release_upload").receive(args) end
    if not store.ensure_tables() then return {code=500,msg="升级任务表不可用"} end
    if operation == "versions" then return {code=0,data=catalog.list()} end
    if operation == "nodes" then
        local release = catalog.get(args.version)
        if not release then return {code=400,msg="请选择已登记的 OpenResty 版本"} end
        local rows = store.eligible_nodes(release.version)
        return rows and {code=0,data=rows,count=#rows} or {code=503,msg="无法读取节点预检状态，请重试"}
    end
    if operation == "list" then
        local rows = store.list_tasks()
        return rows and {code=0,data=rows,count=#rows} or {code=500,msg="读取升级任务失败"}
    end
    local identity = user.get_current_user() or {}
    local operator = identity.username or identity.display_name
    if type(operator) ~= "string" or operator == "" then return {code=403,msg="无法确认操作人"} end
    if operation == "create" then
        if args.confirm_automatic ~= "1" then
            return {code=400,msg="请确认已安排切换窗口并允许自动逐台升级"}
        end
        local release = catalog.get(args.version)
        if not release then return {code=400,msg="请选择已登记的 OpenResty 版本"} end
        if type(args.node_ips) ~= "string" or #args.node_ips > 4096 then
            return {code=400,msg="请按升级顺序填写在线节点 IP"}
        end
        local online = store.eligible_nodes(release.version)
        if not online then return {code=500,msg="读取在线节点失败"} end
        local allowed, seen, tasks = {}, {}, {}
        for _, node in ipairs(online) do allowed[node.ip] = node end
        for raw in args.node_ips:gmatch("[^,]+") do
            local ip = raw:match("^%s*(.-)%s*$")
            if not allowed[ip] or seen[ip] then return {code=400,msg="存在离线、未知或重复节点"} end
            if not allowed[ip].eligible then
                return {code=409,msg=ip .. "：" .. allowed[ip].reason .. "，请刷新节点列表"}
            end
            local task_id = id()
            if not task_id then return {code=500,msg="无法生成任务编号"} end
            tasks[#tasks+1] = {task_id=task_id,node_ip=ip}
            seen[ip] = true
        end
        if #tasks == 0 or #tasks > 200 then return {code=400,msg="请选择 1 至 200 台节点"} end
        local plan_id = id()
        if not plan_id then return {code=500,msg="无法生成发布编号"} end
        local created, err = store.create_plan(plan_id, tasks, release.version, operator, true)
        if not created then
            if err == "active plan" or err == "release busy" then
                return {code=409,msg="已有计划尚未完成，请先处理或结束该计划"}
            end
            return {code=500,msg="保存升级计划失败"}
        end
        return {code=0,plan_id=plan_id,count=#tasks}
    end
    if operation == "close" then
        local plan_id = args.plan_id
        if type(plan_id) ~= "string" or #plan_id ~= 32 or not plan_id:match("^[0-9a-f]+$")
            or args.confirm ~= "1" then return {code=400,msg="请确认节点已检查且没有执行中的升级"} end
        if not store.close_plan(plan_id, operator) then
            return {code=409,msg="无法结束：计划不存在、已关闭或节点仍在准备或切换"}
        end
        return {code=0,msg="计划已结束，未完成任务不会继续下发"}
    end
    if operation == "approve" or operation == "complete" then
        local task_id = args.task_id
        if type(task_id) ~= "string" or #task_id ~= 32 or not task_id:match("^[0-9a-f]+$") then
            return {code=400,msg="任务编号无效"}
        end
        local next_status
        if operation == "approve" then
            next_status = store.with_plan_lock(function(db)
                return store.transition(task_id, "ready", "confirm_drained", "operator", operator, db)
            end)
        else
            next_status = store.transition(task_id, "verify", "confirm_restored", "operator", operator)
        end
        return next_status and {code=0,status=next_status} or {code=409,msg="任务状态或放行顺序不符合要求"}
    end
    return {code=404,msg="无此操作"}
end

return _M
