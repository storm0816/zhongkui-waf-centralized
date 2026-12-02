local _M = {}
local cached

function _M.get()
    if cached then return cached end
    -- Read the executable of this worker, not the current deployment symlink.
    local pid = tonumber(ngx.worker.pid())
    if pid then
        local handle = io.popen(("/proc/%d/exe -v 2>&1"):format(pid))
        if handle then
            local output = handle:read("*a")
            handle:close()
            cached = output:match("openresty/(%d+%.%d+%.%d+%.%d+)")
        end
    end
    if not cached and ngx.config.nginx_configure then
        local args = ngx.config.nginx_configure()
        cached = args and args:match("/openresty%-releases/(%d+%.%d+%.%d+%.%d+)/nginx")
    end
    cached = cached or "unknown"
    return cached
end

return _M
