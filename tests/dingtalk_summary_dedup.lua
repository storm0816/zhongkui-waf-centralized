-- Regression: distinct JSON object field orders must not duplicate one summary.
local members = {"legacy-order-a", "legacy-order-b", "stable-array"}
local completed, retried

package.preload["cjson.safe"] = function()
    return {
        encode = function(value)
            assert(value[1] == "example.com" and value[2] == 1440)
            return "stable-array"
        end,
        decode = function(value)
            if value == "stable-array" then return {"example.com", 1440, "10:00", 1000000} end
            if value == "legacy-order-a" or value == "legacy-order-b" then
                return {domain="example.com", interval_minutes=1440, summary_time="10:00", bucket=1000000}
            end
        end
    }
end
package.preload["mysql_cli"] = function() return {} end
package.preload["redis_cli"] = function()
    return {
        list_due_summaries = function() return members end,
        get = function() return "20" end,
        complete_summary = function(_, _, value) completed = value; return 3 end,
        reschedule_summary = function(_, _, value) retried = value; return 1 end,
        increment_summary = function(_, _, value) assert(value == "stable-array"); return 1 end
    }
end
package.preload["constants"] = function()
    return {KEY_REDIS_DINGTALK_SUMMARY_PREFIX="summary:", KEY_REDIS_DINGTALK_SUMMARY_PENDING="pending"}
end
package.preload["config"] = function() return {is_centralized_mode=function() return true end} end
ngx = {time=function() return 1000000 end, md5=function(value) return value end,
    quote_sql_str=function(value) return "'" .. value .. "'" end}
package.path = "lib/?.lua;" .. package.path

local store = require "dingtalk_notification_store"
local rows = assert(store.list_due_summary_blocks(1000000, 200))
assert(#rows == 1 and rows[1].block_count == 20 and #rows[1].members == 3)
assert(store.complete_summary_block(rows[1]) == 3)
assert(#completed == 3 and completed[1] == "legacy-order-a" and completed[3] == "stable-array")
assert(store.retry_summary_block(rows[1], "temporary failure") == 1)
assert(#retried == 3)
assert(store.add_summary_block("example.com", 1440, "10:00"))
print("DINGTALK_SUMMARY_DEDUP_OK")
