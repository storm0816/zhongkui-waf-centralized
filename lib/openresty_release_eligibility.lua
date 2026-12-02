local _M = {}
local failures = {
    config = "Master 下载地址未配置或格式不正确",
    tools = "缺少编译或下载工具",
    disk = "编译目录或安装目录剩余空间不足 1 GiB",
    preflight = "本机启动方式、权限、配置或业务探测未通过"
}

function _M.check(version, target, capability)
    if version == target then return false, "已是目标版本" end
    if failures[capability] then return false, failures[capability] end
    if capability ~= "ready" then return false, "未收到升级执行器的近期预检结果" end
    if type(version) ~= "string" or not version:match("^%d+%.%d+%.%d+%.%d+$") then
        return false, "当前 OpenResty 版本未上报"
    end
    return true, "可升级"
end

return _M
