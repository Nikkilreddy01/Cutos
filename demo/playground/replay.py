"""Bounded replay of inert log messages. Only targets the local playground."""
import argparse
import json
import os
import socket
import time
import uuid

import clickhouse_connect

SCENARIO = (
    "Failed password for root from 192.0.2.1 port 22 ssh2",
    "Privilege escalation detected on fixture host",
    "Access denied during lateral movement to SMB share",
    "Firewall deny DNS tunnel TXT record exfiltration",
)


def database():
    host = os.getenv("CLICKHOUSE_HOST", "127.0.0.1")
    if host not in {"127.0.0.1", "clickhouse"}:
        raise ValueError("Only the playground database is supported")
    return clickhouse_connect.get_client(host=host, port=int(os.getenv("CLICKHOUSE_PORT", 8123)),
                                         username=os.getenv("CLICKHOUSE_USER", "default"),
                                         password=os.getenv("CLICKHOUSE_PASSWORD", ""), database="clif_logs")


def replay(count):
    run = "play-" + uuid.uuid4().hex[:16]
    host = os.getenv("VECTOR_HOST", "127.0.0.1")
    if host not in {"127.0.0.1", "vector"} or not 0 <= count <= 100000:
        raise ValueError("Expected a local destination and 0 to 100000 background events")
    total = 0
    with socket.create_connection((host, int(os.getenv("VECTOR_PORT", 9514))), timeout=15) as stream:
        for i in range(count + len(SCENARIO)):
            message = SCENARIO[i] if i < len(SCENARIO) else f"Scheduled inventory completed {i}"
            line = json.dumps(dict(clif_event_type="raw", source=run, message=message, hostname=run,
                                   host=run, ip_address="192.0.2.1", source_type="syslog")).encode() + b"\n"
            total += len(line)
            stream.sendall(line)
    print(json.dumps(dict(run=run, sent=count+len(SCENARIO), bytes=total)), flush=True)
    return run


def measure(client, run):
    # Count unique trace IDs per stage, including a missing verdict on any escalation.
    return next(client.query("""
        WITH ingress AS (SELECT trace_id FROM raw_logs WHERE source={run:String}),
             scored AS (SELECT trace_id, action FROM triage_scores WHERE trace_id IN ingress),
             escalated AS (SELECT trace_id FROM scored WHERE action='escalate'),
             cases AS (SELECT trace_id, alert_id, investigation_id FROM hunter_investigations
                       WHERE trace_id IN escalated),
             reviews AS (SELECT trace_id, alert_id, investigation_id, evidence_json FROM verifier_results
                         WHERE trace_id IN escalated)
        SELECT
            (SELECT count() FROM ingress) AS stored,
            (SELECT uniqExact(trace_id) FROM ingress) AS unique_traces,
            (SELECT uniqExact(trace_id) FROM scored) AS scored_count,
            (SELECT uniqExact(trace_id) FROM escalated) AS escalated_count,
            (SELECT count() FROM cases) AS investigated,
            (SELECT count() FROM reviews) AS reviewed,
            (SELECT uniqExact(trace_id) FROM reviews
                WHERE (trace_id, alert_id, investigation_id) IN cases
                AND JSONExtractString(evidence_json,'case_review','citations',1,'table')='raw_logs'
                AND JSONExtractString(evidence_json,'case_review','citations',1,'trace_id')=trace_id
                AND JSONExtractString(evidence_json,'case_review','citations',1,'event_id')=toString(alert_id)) AS cited,
            uniqExact(trace_id) AS completed,
            quantilesExact(0.5,0.95,0.99)(latency_ms) AS latency_ms
        FROM ingest_to_verdict WHERE trace_id IN escalated
    """, parameters={"run": run}).named_results())


def check(count, timeout):
    client = database()
    start = time.monotonic()
    run = replay(count)
    while True:
        stats = measure(client, run)
        elapsed = time.monotonic() - start
        if (stats["stored"] == stats["unique_traces"] == stats["scored_count"] == count + len(SCENARIO)
                and stats["investigated"] == stats["reviewed"] == stats["completed"] == stats["cited"]
                == stats["escalated_count"] == len(SCENARIO)):
            print(json.dumps(dict(stats, elapsed_seconds=round(elapsed, 2))))
            return run
        if elapsed > timeout:
            raise TimeoutError(stats)
        time.sleep(0.5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=0, help="Additional benign records")
    args = parser.parse_args()
    check(args.count, 120)
