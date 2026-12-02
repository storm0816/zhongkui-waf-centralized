local lfs = require "lfs"
local random = require "resty.random"
local _M = {}
local ROOT = "/opt/openresty/zhongkui-openresty-uploads/web"
local MAX_ARCHIVE = 50 * 1024 * 1024
local MAX_SIGNATURE = 64 * 1024

local function copy(input, path, remaining)
    local output = io.open(path, "wb")
    if not output then return nil end
    while remaining > 0 do
        local chunk = input:read(math.min(remaining, 65536))
        if not chunk or #chunk == 0 or not output:write(chunk) then
            output:close()
            return nil
        end
        remaining = remaining - #chunk
    end
    return output:close()
end

function _M.receive(args)
    local version, length = args.version, args.archive_size
    if type(version) ~= "string" or #version > 32 or not version:match("^%d+%.%d+%.%d+%.%d+$")
        or type(length) ~= "string" or #length > 8 or not length:match("^%d+$")
        or (ngx.var.content_type or "") ~= "application/octet-stream" then
        return {code=400,msg="版本或上传格式无效"}
    end
    local size = tonumber(length)
    if size < 1 or size > MAX_ARCHIVE then return {code=400,msg="源码包须小于或等于 50 MiB"} end
    if lfs.attributes(ROOT, "mode") ~= "directory" then
        return {code=503,msg="Master 尚未初始化源码包暂存目录"}
    end
    ngx.req.read_body()
    local temp = ngx.req.get_body_file()
    local input = temp and io.open(temp, "rb")
    if not input then return {code=400,msg="无法读取上传内容"} end
    local total = input:seek("end")
    if not total or total <= size or total - size > MAX_SIGNATURE or not input:seek("set", 0) then
        input:close()
        return {code=400,msg="文件不完整或签名超过 64 KiB"}
    end
    local bytes = random.bytes(16, true)
    local id = bytes and (bytes:gsub(".", function(byte) return ("%02x"):format(byte:byte()) end))
    if not id then input:close(); return {code=500,msg="无法生成上传编号"} end
    local dir = ROOT .. "/" .. id
    if not lfs.mkdir(dir) then input:close(); return {code=500,msg="创建暂存目录失败"} end
    local pending = 0
    for entry in lfs.dir(ROOT) do
        if #entry == 32 and entry:match("^[a-f0-9]+$") then pending = pending + 1 end
        if pending > 20 then
            input:close()
            lfs.rmdir(dir)
            return {code=409,msg="暂存区已满，请由运维处理旧上传"}
        end
    end
    local archive, signature = dir .. "/source.tar.gz", dir .. "/source.tar.gz.asc"
    local ok = copy(input, archive, size) and copy(input, signature, total - size)
    input:close()
    if not ok then
        os.remove(archive)
        os.remove(signature)
        lfs.rmdir(dir)
        return {code=500,msg="写入暂存文件失败"}
    end
    return {code=0,msg="上传成功，等待运维验签登记",upload_id=id,version=version}
end

return _M
