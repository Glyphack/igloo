-- non-synthetic completed requests whose DNS response code was not No Error
SELECT log_time                                                       AS time,
       json_extract(log_body, '$.span.rcode')                         AS rcode,
       json_extract(log_body, '$.span.request_kind')                  AS kind,
       substr(json_extract(log_body, '$.span.addr'), 1,
              instr(json_extract(log_body, '$.span.addr'), ':') - 1)  AS ip,
       json_extract(log_body, '$.span.domain')                        AS domain
FROM   journald_json_log
WHERE  json_valid(log_body)
  AND  json_extract(log_body, '$.fields.event') = 'req'
  AND  json_extract(log_body, '$.span.rcode') IS NOT NULL
  AND  json_extract(log_body, '$.span.rcode') != 'No Error'
  AND  json_extract(log_body, '$.span.request_kind') != 'Synthetic'
ORDER  BY time DESC;
