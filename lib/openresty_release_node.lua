local config = require "config"
local files = require "file_utils"
local redis = require "redis_cli"
local _M = {}
local state = "/var/lib/zhongkui-openresty"
local command = config.CONF_PATH .. "/.cluster/openresty-update.task"

function _M.poll(premature)
    if premature or not config.is_cluster_node() then return end
    local ip = (files.read_file_to_string(state .. "/node-id") or ""):match("^(%d+%.%d+%.%d+%.%d+)\n?$")
    if not ip then return end
    local capability = files.read_file_to_string(state .. "/capability")
    local seen, check = tostring(capability or ""):match("^(%d+) ([a-z]+)%s*$")
    if seen and tonumber(seen) <= ngx.time() + 5 and tonumber(seen) >= ngx.time() - 90 then
        redis.set("waf:openresty:capability:" .. ip, check, 35)
    end
    local report = files.read_file_to_string(state .. "/report")
    if report and #report < 100 then redis.set("waf:openresty:report:" .. ip, report, 120) end
    local task = redis.get("waf:openresty:task:" .. ip)
    local id, action, expires, version, checksum = tostring(task or ""):match(
        "^(%x+) (%a+) (%d+) (%d+%.%d+%.%d+%.%d+) ([a-f0-9]+)$")
    if not id or #id ~= 32 or #version > 32 or #checksum ~= 64
        or (action ~= "prepare" and action ~= "switch") then return end
    local prefix = id .. " " .. action
    if report and report:sub(1, #prefix + 1) == prefix .. " " then return end
    local deadline = math.min(tonumber(expires), ngx.time() + 25)
    if deadline <= ngx.time() then return end
    local temp = command .. "." .. ngx.worker.pid()
    local value = table.concat({prefix, deadline, version, checksum}, " ")
    if files.write_string_to_file(temp, value) then os.rename(temp, command) end
end

return _M
