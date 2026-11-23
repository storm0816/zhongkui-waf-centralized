local mysql = require "mysql_cli"
local archive = require "archive_batch"
local auth_store = require "auth_store"
local ip_utils = require "ip_utils"

local _M = {}
local types = {
    {kind="attack", base="attack_log", prefix="attack_log_archive_", legacy="attack_log_archive", title="攻击事件", columns={"id","request_time","server_name","ip","attack_type","action","request_uri"}},
    {kind="sensitive", base="sensitive_discovery", prefix="sensitive_discovery_archive_", title="敏感数据发现", columns={"id","last_seen","server_name","node_ip","request_uri","rule_name","matched_sample","match_count","status"}},
    {kind="blocking", base="ip_block_log", prefix="ip_block_log_archive_", title="IP封禁日志", columns={"id","start_time","server_name","ip","block_reason","action","block_duration","end_time"}},
    {kind="dingtalk", base="waf_dingtalk_failure_log", prefix="dingtalk_notification_archive_", title="钉钉发送记录", columns={"id","occurred_at","domain","ip","block_reason","action","send_status","error_message"}},
    {kind="audit", base="waf_admin_audit_log", prefix="waf_admin_audit_archive_", title="账号审计", columns={"id","created_at","username","action","target","client_ip","result","detail"}},
    {kind="traffic", base="traffic_stats", prefix="traffic_stats_archive_", title="地域访问统计", columns={"id","request_date","ip_country_code","ip_country_cn","ip_province_cn","ip_city_cn","request_times","attack_times","block_times"}}
}
local kind_order = {}
for index, item in ipairs(types) do kind_order[item.kind] = index end

local function classify(name)
    name = tostring(name or "")
    for _, item in ipairs(types) do
        if name == item.base then return item, "", "", false, true end
        if name == item.legacy then return item, "", "", true end
        if name:sub(1, #item.prefix) == item.prefix then
            local start_date, end_date = name:sub(#item.prefix + 1):match("^(%d%d%d%d%d%d%d%d)_(%d%d%d%d%d%d%d%d)$")
            if start_date and end_date and start_date <= end_date then return item, start_date, end_date end
        end
    end
end

local function exists(name)
    local rows = mysql.query("SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=" .. ngx.quote_sql_str(name) .. " AND TABLE_TYPE='BASE TABLE'")
    if not rows then return nil, "查询归档表失败" end
    return rows[1] ~= nil
end

local function pagination(page, limit)
    page = math.floor(math.max(tonumber(page) or 1, 1))
    limit = math.floor(math.min(math.max(tonumber(limit) or 20, 1), 100))
    return page, limit
end

local function preview_query(sql)
    local db, err = mysql.get_connection()
    if not db then return nil, err end
    db:set_timeout(5000)
    local rows, query_err = db:query(sql)
    if not rows then
        db:close()
        return nil, query_err
    end
    mysql.close_connection(db)
    return rows
end

function _M.list(page, limit, kind)
    page, limit = pagination(page, limit)
    local rows = mysql.query([[SELECT TABLE_NAME, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH, CREATE_TIME
        FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE']])
    if not rows then return nil, "查询归档表失败" end
    local items = {}
    local current = archive.current_week()
    if not current then return nil, "无法确定当前归档周期" end
    for _, row in ipairs(rows) do
        local item, start_date, end_date, legacy, base = classify(row.TABLE_NAME)
        if item and (not kind or kind == "" or kind == item.kind) then
            items[#items+1] = {name=row.TABLE_NAME, kind=item.kind, title=item.title, start_date=start_date, end_date=end_date,
                estimated_rows=tonumber(row.TABLE_ROWS) or 0, bytes=(tonumber(row.DATA_LENGTH) or 0)+(tonumber(row.INDEX_LENGTH) or 0),
                created_at=row.CREATE_TIME, protected=base or legacy or end_date >= current, legacy=not not legacy, base=not not base}
        end
    end
    table.sort(items, function(a,b)
        if a.base ~= b.base then return a.base end
        if a.kind ~= b.kind then return kind_order[a.kind] < kind_order[b.kind] end
        if a.legacy ~= b.legacy then return not a.legacy end
        if a.start_date ~= b.start_date then return a.start_date > b.start_date end
        return a.name < b.name
    end)
    local total, result = #items, {}
    for i=(page-1)*limit+1, math.min(page*limit,total) do result[#result+1]=items[i] end
    return {items=result, total=total, page=page, limit=limit}
end

function _M.preview(name, page, limit)
    local item = classify(name)
    if not item then return nil, "归档表名无效" end
    local found, err = exists(name)
    if not found then return nil, err or "归档表不存在" end
    page, limit = pagination(page, limit)
    local columns = mysql.query("SHOW COLUMNS FROM `" .. name .. "`")
    if not columns then return nil, "读取归档结构失败" end
    local available, selected = {}, {}
    for _, row in ipairs(columns) do available[row.Field] = true end
    for _, field in ipairs(item.columns) do if available[field] then selected[#selected+1] = field end end
    if #selected == 0 or not available.id then return nil, "归档表结构不受支持" end
    local quoted = {}
    for _, field in ipairs(selected) do
        quoted[#quoted+1] = field == "id" and "CAST(`id` AS CHAR) AS `id`" or "`" .. field .. "`"
    end
    local rows, query_err = preview_query("SELECT " .. table.concat(quoted, ",") .. " FROM `" .. name .. "` ORDER BY id DESC LIMIT " .. ((page-1)*limit) .. "," .. limit)
    if not rows then
        ngx.log(ngx.ERR, "archive preview query failed for ", name, ": ", query_err or "unknown")
        return nil, "读取归档内容失败"
    end
    local count = mysql.query("SELECT TABLE_ROWS AS total FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=" .. ngx.quote_sql_str(name))
    if not count or not count[1] then return nil, "读取归档记录数失败" end
    local total = tonumber(count[1].total) or 0
    total = math.max(total, (page - 1) * limit + #rows)
    return {columns=selected, items=rows, total=total, estimated=true, page=page, limit=limit}
end

function _M.delete(name, confirmation, identity)
    local item, _, end_date, legacy, base = classify(name)
    if not item or confirmation ~= "DELETE" then return nil, "归档表名或确认内容无效" end
    if base or legacy then return nil, "当前日志表或旧版兼容归档表受保护，不能删除" end
    local current = archive.current_week()
    if not current then return nil, "无法确定当前归档周期" end
    if end_date >= current then return nil, "当前或未来归档周期不能删除" end
    local db, err = mysql.get_connection()
    if not db then return nil, err or "数据库连接失败" end
    db:set_timeout(30000)
    local locked, lock_err = archive.acquire_lock(db, item.kind)
    if not locked then db:close(); return nil, lock_err end
    local function release()
        if archive.release_lock(db, item.kind) then mysql.close_connection(db) else db:close() end
    end
    local locked_week = archive.current_week_on_connection(db)
    if not locked_week then release(); return nil, "无法确定当前归档周期" end
    if end_date >= locked_week then release(); return nil, "当前或未来归档周期不能删除" end
    local rows = db:query("SELECT TABLE_NAME,TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=" .. ngx.quote_sql_str(name) .. " AND TABLE_TYPE='BASE TABLE'")
    if not rows or not rows[1] then release(); return nil, "归档表不存在或查询失败" end
    local estimated_rows = tonumber(rows[1].TABLE_ROWS) or 0
    local detail = "删除前预估记录数=" .. tostring(estimated_rows)
    if not auth_store.audit(identity, "archive.delete.request", name, "success", detail, ip_utils.get_client_ip()) then
        release(); return nil, "无法写入审计日志，删除已取消"
    end
    local dropped, drop_err = db:query("DROP TABLE `" .. name .. "`")
    local audited = auth_store.audit(identity, "archive.delete", name, dropped and "success" or "failed", detail, ip_utils.get_client_ip())
    if not audited then ngx.log(ngx.ERR, "failed to record archive deletion result: ", name) end
    release()
    if not dropped then
        ngx.log(ngx.ERR, "archive deletion failed for ", name, ": ", drop_err or "unknown")
        return nil, "删除归档表失败，请查看服务日志"
    end
    return {deleted=name, records=estimated_rows, estimated=true, audit_recorded=not not audited}
end

function _M.delete_many(names, confirmation, identity)
    if confirmation ~= "DELETE" or type(names) ~= "string" or #names > 4096 then
        return nil, "请确认输入 DELETE 并选择归档表"
    end
    local current = archive.current_week()
    if not current then return nil, "无法确定当前归档周期" end
    local items, seen = {}, {}
    for name in names:gmatch("[^,]+") do
        local item, _, end_date, legacy, base = classify(name)
        if not item or base or legacy or end_date >= current or seen[name] then
            return nil, "所选归档表包含无效、重复或受保护的表"
        end
        seen[name] = true
        items[#items + 1] = name
    end
    if #items == 0 or #items > 50 or table.concat(items, ",") ~= names then
        return nil, "请选择 1-50 张不同的历史归档表"
    end
    local deleted, failed = {}, {}
    for _, name in ipairs(items) do
        local result, err = _M.delete(name, confirmation, identity)
        if result then
            deleted[#deleted + 1] = result
        else
            failed[#failed + 1] = {name=name, error=err or "删除失败"}
        end
    end
    return {deleted=deleted, failed=failed, total=#items}
end

return _M
