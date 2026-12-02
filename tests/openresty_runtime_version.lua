package.path = "./lib/?.lua;" .. package.path
local calls = 0
ngx = {worker={pid=function() return 321 end},config={}}
io.popen = function(cmd)
    assert(cmd == "/proc/321/exe -v 2>&1")
    calls = calls + 1
    return {read=function() return "nginx version: openresty/1.31.9.1\n" end,close=function() end}
end
local version = require "openresty_runtime_version"
assert(version.get() == "1.31.9.1")
assert(version.get() == "1.31.9.1" and calls == 1)
package.loaded.openresty_runtime_version = nil
io.popen = function() return nil end
ngx.config.nginx_configure = function()
    return "--prefix=/opt/openresty-releases/1.32.9.1/nginx"
end
assert(require("openresty_runtime_version").get() == "1.32.9.1")
package.loaded.openresty_runtime_version = nil
ngx.config.nginx_configure = nil
assert(require("openresty_runtime_version").get() == "unknown")
print("openresty runtime version: OK")
