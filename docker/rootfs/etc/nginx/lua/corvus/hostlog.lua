-- log_by_lua_file of every proxy host (backend/templates/_sentinel.conf): traffic
-- counters, then automatic-ban counting (bad behaviour and security detections).
local key = ngx.var.corvus_key
require("corvus.traffic").count(key)
require("corvus.rules").npm_log(tonumber(key) or key)

-- Body inspection detections ("<signature>:log" or "<signature>:block") go to the host's
-- error log, so hosts that only log can be reviewed before switching them to block.
local b = ngx.var.corvus_body
if b and b ~= "" and b:sub(1, 5) ~= "skip:" then
  ngx.log(ngx.WARN, "sentinel body inspection: ", b, " client: ", ngx.var.remote_addr,
    " request: \"", ngx.var.request_method, " ", ngx.var.uri, "\"")
end
