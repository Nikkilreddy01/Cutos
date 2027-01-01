"""Single-replica raw-log volume and attributed Hunter query costs."""
import math

LIMITS = """
SETTINGS max_execution_time=12, max_threads=2, max_rows_to_read=5000000,
         max_memory_usage=536870912, max_result_rows=10000, max_result_bytes=4194304
FORMAT JSONEachRow
"""

PARTS = """
SELECT sum(data_compressed_bytes) AS compressed, sum(data_uncompressed_bytes) AS uncompressed,
       sum(bytes_on_disk) AS disk
FROM system.parts WHERE active AND database = 'clif_logs' AND table = 'raw_logs'
""" + LIMITS

SOURCES = """
WITH now() AS finish, finish - INTERVAL 1 DAY AS cutoff
SELECT source, count() AS events, sum(logical_bytes) AS logical_bytes_24h,
       uniqExactIf(trace_id, trace_id != '' AND matched = 1) AS investigated_traces,
       countIf(message_bytes = 0) AS empty_messages
FROM (
    SELECT source, trace_id, byteSize(*) AS logical_bytes, length(message) AS message_bytes
    FROM clif_logs.raw_logs WHERE timestamp >= cutoff AND timestamp < finish
) AS ingress
LEFT ANY JOIN (
    SELECT trace_id, 1 AS matched FROM clif_logs.hunter_investigations
    WHERE started_at >= cutoff AND started_at < finish AND trace_id != ''
) AS investigated USING (trace_id)
GROUP BY source
""" + LIMITS

SCANS = """
SELECT rule_id, sum(read_bytes / length(ids)) AS attributed_bytes,
       sum(query_duration_ms / length(ids)) AS attributed_ms, count() AS batches
FROM (
    SELECT read_bytes, query_duration_ms,
           splitByChar(',', substring(log_comment, length('cutos-sigma:') + 1)) AS ids
    FROM system.query_log
    WHERE event_date >= yesterday() AND event_time >= now() - INTERVAL 1 DAY
      AND event_time < now() AND type = 'QueryFinish' AND is_initial_query
      AND startsWith(log_comment, 'cutos-sigma:')
)
ARRAY JOIN ids AS rule_id
GROUP BY rule_id
""" + LIMITS


def estimate(fetch, storage_price, scan_price, noise):
    if not all(math.isfinite(price) and price >= 0 for price in (storage_price, scan_price)):
        raise ValueError("prices must be finite and nonnegative")
    parts, = fetch(PARTS)
    compressed, raw = int(parts["compressed"]), int(parts["uncompressed"])
    ratio = raw / compressed if compressed and raw else None
    sources = []
    for row in fetch(SOURCES):
        gb = int(row["logical_bytes_24h"]) / 1e9
        traces = int(row["investigated_traces"])
        sources.append(dict(source=row["source"], events=int(row["events"]), logical_gb_24h=gb,
                            investigated_traces=traces, investigated_per_gb=traces / gb if gb else None,
                            estimated_30_day_storage_usd=30 * gb / ratio * storage_price if ratio else None,
                            empty_messages=int(row["empty_messages"])))
    counts = {item["rule_id"]: item["alerts_24h"] for item in noise}
    rules = []
    for row in fetch(SCANS):
        gb = float(row["attributed_bytes"]) / 1e9
        count = counts.get(row["rule_id"], 0)
        rules.append(dict(rule_id=row["rule_id"], attributed_scan_gb=gb,
                          attributed_ms=float(row["attributed_ms"]), batches=int(row["batches"]),
                          alerts=count, alerts_per_scan_gb=count / gb if gb else None,
                          estimated_scan_usd=gb * scan_price))
    return dict(raw_table_disk_bytes=int(parts["disk"]), compression_ratio=ratio,
                usd_per_gb_month=storage_price, usd_per_scan_gb=scan_price,
                sources=sources, aggregate_rules=rules)
