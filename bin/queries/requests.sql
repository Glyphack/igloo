-- non-synthetic completed requests, newest first
SELECT log_time                                                       AS time,
       substr(json_extract(log_body, '$.span.addr'), 1,
              instr(json_extract(log_body, '$.span.addr'), ':') - 1)  AS ip,
       json_extract(log_body, '$.span.request_kind')                  AS kind,
       regexp_match('session_id\\":(\d+)', log_raw_text)              AS session,
       json_extract(log_body, '$.span.rcode')                         AS rcode,
       json_extract(log_body, '$.span.error_code')                    AS error,
       json_extract(log_body, '$.span.bytes_in')                      AS bytes_in,
       json_extract(log_body, '$.span.bytes_out')                     AS bytes_out,
       json_extract(log_body, '$.span.duration_ms')                   AS dur_ms,
       json_extract(log_body, '$.span.cached')                        AS cached,
       json_extract(log_body, '$.span.domain')                        AS domain
FROM   journald_json_log
WHERE  json_valid(log_body)
  AND  json_extract(log_body, '$.fields.event') = 'req'
  AND  json_extract(log_body, '$.span.request_kind') IS NOT NULL
  AND  json_extract(log_body, '$.span.request_kind') != 'Synthetic'
ORDER  BY time DESC;
