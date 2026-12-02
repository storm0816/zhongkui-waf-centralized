local lfs = require "lfs"
local _M = {}
local ROOT = "/opt/openresty/zhongkui-openresty-releases"

function _M.get(version)
    if type(version) ~= "string" or #version > 32
        or not version:match("^%d+%.%d+%.%d+%.%d+$") then return nil end
    local directory = ROOT .. "/" .. version
    local file = io.open(directory .. "/sha256", "r")
    if not file then return nil end
    local checksum = file:read("*l")
    file:close()
    local path = directory .. "/source.tar.gz"
    local size = lfs.attributes(path, "size")
    if not checksum or #checksum ~= 64 or not checksum:match("^[a-f0-9]+$") or not size or size < 1 then return nil end
    return {version=version,checksum=checksum,size=size,path=path}
end

function _M.list()
    if lfs.attributes(ROOT, "mode") ~= "directory" then return {} end
    local versions = {}
    for entry in lfs.dir(ROOT) do
        local release = _M.get(entry)
        if release then versions[#versions+1] = {version=entry,size=release.size,checksum=release.checksum} end
    end
    table.sort(versions, function(a,b)
        local left, right = {}, {}
        for n in a.version:gmatch("%d+") do left[#left+1]=tonumber(n) end
        for n in b.version:gmatch("%d+") do right[#right+1]=tonumber(n) end
        for i=1,4 do if left[i] ~= right[i] then return left[i] > right[i] end end
        return a.version > b.version
    end)
    return versions
end

return _M
