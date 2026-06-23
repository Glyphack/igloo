-- gauges from the most recent summary log line
SELECT log_time                                                    AS time,
       json_extract(log_body, '$.fields.active_sessions')          AS active_sessions,
       json_extract(log_body, '$.fields.active_buffers')           AS active_buffers,
       json_extract(log_body, '$.fields.cached_response_size')     AS cached_response_size
FROM   journald_json_log
WHERE  json_valid(log_body)
  AND  json_extract(log_body, '$.fields.event') = 'summary'
ORDER  BY log_time DESC
LIMIT  1;
