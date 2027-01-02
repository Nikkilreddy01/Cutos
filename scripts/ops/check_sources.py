"""Report observed ingestion, storage, missing categories, rule noise and labeled IOC matches.

Run from the repository root with CLICKHOUSE_HOST, CLICKHOUSE_PORT (HTTP),
CLICKHOUSE_USER and CLICKHOUSE_PASSWORD. All queries are read-only.
"""
import argparse
import json
import math
import os

SOURCES = """
WITH (SELECT sum(data_compressed_bytes)/nullIf(sum(data_uncompressed_bytes),0)
      FROM system.parts WHERE active AND database=currentDatabase() AND table='raw_logs') AS byte_ratio
SELECT source, count() AS rows, max(timestamp) AS latest,
       sum(length(message)) AS message_bytes,
       round(message_bytes * byte_ratio) AS estimated_compressed_message_bytes,
       countIf(action='escalate') AS escalations,
       round(escalations * 1073741824 / nullIf(message_bytes,0), 3) AS escalations_per_message_gib
FROM raw_logs AS r ANY LEFT JOIN
    (SELECT event_id, action FROM triage_scores WHERE timestamp >= now() - INTERVAL 1 DAY) AS t
USING event_id
WHERE r.timestamp BETWEEN now() - INTERVAL 1 DAY AND now()
GROUP BY source ORDER BY message_bytes DESC LIMIT 200
"""

STORAGE = """
SELECT table AS table_name, sum(bytes_on_disk) AS disk_bytes,
       round(sum(data_uncompressed_bytes)/nullIf(sum(data_compressed_bytes),0),3) AS compression
FROM system.parts WHERE database=currentDatabase() AND active GROUP BY table ORDER BY disk_bytes DESC
"""

# Distinguish a missing tactic on a still-reporting host from a completely quiet host.
MISSING = """
SELECT *, if(current_host=0,'silent_host','missing_category') AS warning FROM (
 SELECT hostname, source_type, mitre_tactic, previous, recent,
        sum(recent) OVER (PARTITION BY hostname, source_type) AS current_host
 FROM (
   SELECT hostname, source_type, mitre_tactic,
      countIf(timestamp < now()-INTERVAL 1 HOUR) AS previous,
      countIf(timestamp >= now()-INTERVAL 1 HOUR) AS recent
   FROM triage_scores
   WHERE timestamp BETWEEN now()-INTERVAL 2 HOUR AND now() AND hostname!=''
   GROUP BY hostname, source_type, mitre_tactic
 )
) WHERE previous>=20 AND recent=0 ORDER BY previous DESC LIMIT 200
"""

LABELS = """
SELECT event_id, argMax(toString(label),timestamp) AS decision FROM feedback_labels
WHERE timestamp BETWEEN now()-INTERVAL 30 DAY AND now() GROUP BY event_id
"""

RULES = f"""
SELECT JSONExtractString(hit,'rule_id') AS rule_id,
       uniqExactIf(alert_id,started_at>=now()-INTERVAL 1 DAY) AS alerts_24h,
       uniqExactIf(alert_id,started_at<now()-INTERVAL 1 DAY)/7 AS baseline_per_day,
       uniqExactIf(alert_id,decision='true_positive') AS tp,
       uniqExactIf(alert_id,decision='false_positive') AS fp,
       round(fp/nullIf(fp+tp,0),4) AS labeled_fp_rate,
       if(baseline_per_day>0 AND alerts_24h>=5*baseline_per_day,'review spike','') AS suggestion
FROM (SELECT alert_id,started_at,arrayJoin(JSONExtractArrayRaw(evidence_json,'sigma_hits')) AS hit
      FROM hunter_investigations WHERE started_at BETWEEN now()-INTERVAL 8 DAY AND now()) h
LEFT JOIN ({LABELS}) f ON h.alert_id=f.event_id
GROUP BY rule_id ORDER BY alerts_24h DESC LIMIT 200
"""

# Count source-IP coincidences only during each indicator's recorded validity.
FEEDS = f"""
SELECT i.source AS feed, uniqExact(i.ioc_value) AS matched_ips, uniqExact(t.event_id) AS hits,
       uniqExactIf(t.event_id,decision='true_positive') AS tp,
       uniqExactIf(t.event_id,decision='false_positive') AS fp,
       round(tp/nullIf(tp+fp,0),4) AS labeled_tp_rate
FROM (SELECT event_id,timestamp,source_ip FROM triage_scores
      WHERE timestamp BETWEEN now()-INTERVAL 1 DAY AND now() AND source_ip!='') AS t
INNER JOIN (SELECT source,ioc_value,first_seen,expires_at FROM ioc_cache
            WHERE ioc_type='ip' AND expires_at>=now()-INTERVAL 1 DAY) AS i ON t.source_ip=i.ioc_value
LEFT JOIN ({LABELS}) f ON t.event_id=f.event_id
WHERE t.timestamp BETWEEN i.first_seen AND i.expires_at
GROUP BY feed ORDER BY hits DESC LIMIT 200
"""


def report(client, price=None):
    if price is not None and (price < 0 or not math.isfinite(price)):
        raise ValueError("Enter a nonnegative price per GiB-month")
    settings = {"max_execution_time":10, "max_rows_to_read":10000000, "max_threads":2,
                "max_memory_usage":512 * 1024 * 1024, "readonly":1}
    result = {}
    for name, sql in (("storage",STORAGE),("sources_24h",SOURCES),("drift",MISSING),
                      ("rules_8d",RULES),("feed_ip_matches_24h",FEEDS)):
        result[name] = list(client.query(sql,settings=settings).named_results())
    if price is not None:
        for row in result["sources_24h"]:
            size = row["estimated_compressed_message_bytes"]
            if size is not None:
                row["estimated_monthly_cost_for_30_days"] = round(size*30*price/(1024**3),6)
    return result


def main():
    import clickhouse_connect
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--price-per-gib-month", type=float, help="Estimate 30 days of message storage using table compression")
    args = parser.parse_args()
    with clickhouse_connect.get_client(host=os.getenv("CLICKHOUSE_HOST","localhost"),
            port=int(os.getenv("CLICKHOUSE_PORT","8123")), username=os.getenv("CLICKHOUSE_USER","default"),
            password=os.environ["CLICKHOUSE_PASSWORD"], database=os.getenv("CLICKHOUSE_DB","clif_logs")) as client:
        print(json.dumps(report(client,args.price_per_gib_month),default=str,indent=2,allow_nan=False))


if __name__=="__main__":
    main()
