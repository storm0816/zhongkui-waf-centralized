local cjson = require "cjson.safe"
local redis = require "redis_cli"
local config = require "config"
local constants = require "constants"

local M = {}
local capacity, byte_limit, batch_size = 4096, 8 * 1024 * 1024, 256
local queue, head, count, bytes = {}, 1, 0, 0
local dropped, next_warning = 0, 0
local busy, retry_at, delay = false, 0, 1

function M.enqueue(event)
    if count >= capacity or bytes >= byte_limit then
        dropped = dropped + 1
        return
    end
    return M.enqueue_payload(constants.KEY_REDIS_QUEUE_ATTACK_LOG, cjson.encode(event))
end

function M.enqueue_payload(key, value)
    if not value or count >= capacity or bytes + #value > byte_limit then
        dropped = dropped + 1
        return
    end
    queue[(head + count - 1) % capacity + 1] = { key = key, value = value }
    count = count + 1
    bytes = bytes + #value
    return true
end

function M.flush(premature)
    if premature then return end
    local now = ngx.now()
    if dropped > 0 and now >= next_warning then
        ngx.log(ngx.WARN, "Redis log buffer dropped records: ", dropped)
        dropped, next_warning = 0, now + 60
    end
    if busy or count == 0 or now < retry_at then return end
    busy = true
    local batch = {}
    local key = queue[head].key
    for i = 1, math.min(count, batch_size) do
        local entry = queue[(head + i - 2) % capacity + 1]
        if entry.key ~= key then break end
        batch[i] = entry.value
    end
    local ttl = key == constants.KEY_REDIS_QUEUE_SENSITIVE_DISCOVERY and 86400
        or tonumber(config.get_system_config("redis").expire_time)
    local called, ok = pcall(redis.push_log_batch, key, batch, ttl)
    if called and ok then
        for _ = 1, #batch do
            bytes = bytes - #queue[head].value
            queue[head] = nil
            head = head % capacity + 1
        end
        count = count - #batch
        delay = 1
    else
        retry_at = ngx.now() + delay + math.random()
        delay = math.min(delay * 2, 30)
    end
    busy = false
end

function M.start()
    local ok, err = ngx.timer.every(0.1 + math.random() * 0.05, M.flush)
    if not ok then ngx.log(ngx.ERR, "failed to start attack log flush timer: ", err) end
end

return M
