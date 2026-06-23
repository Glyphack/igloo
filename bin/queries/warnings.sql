-- WARN and ERROR log lines, newest first
SELECT log_time                                                       AS time,
       json_extract(log_body, '$.level')                              AS level,
       json_extract(log_body, '$.target')                             AS target,
       json_extract(log_body, '$.fields.message')                     AS message,
       json_extract(log_body, '$.fields.error')                       AS error,
       json_extract(log_body, '$.span.addr')                          AS addr,
       json_extract(log_body, '$.span.request_kind')                  AS kind,
       regexp_match('session_id\\":(\d+)', log_raw_text)              AS session
FROM   journald_json_log
WHERE  json_valid(log_body)
  AND  json_extract(log_body, '$.level') IN ('WARN', 'ERROR')
ORDER  BY time DESC;
