#!/usr/bin/env python3
"""Check ClickHouse for async insert errors and schema issues."""
import subprocess
import urllib.request

CH = "http://localhost:8123"
CREDS = "user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!"


def q(sql):
    try:
        req = urllib.request.Request(f"{CH}/?{CREDS}", data=sql.encode())
        return urllib.request.urlopen(req, timeout=15).read().decode().strip()
    except Exception as e:
        return f"ERROR: {e}"


def sect(title):
    print(f"\n{'='*70}\n  {title}\n{'='*70}")


# ── 1. Check asynchronous_insert_log for errors ──
sect("1. ASYNC INSERT LOG — ERRORS")
r = q("""
    SELECT count() as total_async_inserts FROM system.asynchronous_insert_log
""")
print(f"  Total async insert log entries: {r}")

r = q("""
    SELECT status, count() as cnt
    FROM system.asynchronous_insert_log
    GROUP BY status
    ORDER BY cnt DESC
    FORMAT TSV
""")
print(f"  By status:\n{r}")

# Check for errors in last hour
r = q("""
    SELECT status, table, count() as cnt, any(exception) as sample_err
    FROM system.asynchronous_insert_log
    WHERE status != 'Ok' AND event_time > now() - INTERVAL 1 HOUR
    GROUP BY status, table
    ORDER BY cnt DESC
    FORMAT TSV
""")
if r and "ERROR" not in r:
    print(f"\n  Recent async insert errors:\n{r}")
else:
    print(f"  No recent async insert errors (or table doesn't exist)")

# ── 2. Check system.query_log for failed inserts ──
sect("2. QUERY LOG — FAILED INSERTS")
r = q("""
    SELECT type, count() as cnt
    FROM system.query_log
    WHERE query LIKE 'INSERT%' AND event_time > now() - INTERVAL 2 HOUR
    GROUP BY type
    ORDER BY cnt DESC
    FORMAT TSV
""")
print(f"  Insert query types (last 2h):\n{r}")

r = q("""
    SELECT count() as failed_inserts
    FROM system.query_log
    WHERE query LIKE 'INSERT%' 
    AND type = 'ExceptionWhileProcessing'
    AND event_time > now() - INTERVAL 2 HOUR
""")
print(f"\n  Failed inserts (last 2h): {r}")

# Show sample failed inserts
r = q("""
    SELECT 
        event_time, 
        query_duration_ms,
        written_rows,
        exception_code,
        left(exception, 200) as exception_preview
    FROM system.query_log
    WHERE query LIKE 'INSERT%' 
    AND type = 'ExceptionWhileProcessing'
    AND event_time > now() - INTERVAL 2 HOUR
    ORDER BY event_time DESC
    LIMIT 10
    FORMAT TSV
""")
if r and "ERROR" not in r and r.strip():
    print(f"\n  Sample failed inserts:\n{r}")

# ── 3. Check ClickHouse async insert buffer status ──
sect("3. ASYNC INSERT BUFFER STATUS")
r = q("""
    SELECT * FROM system.asynchronous_inserts FORMAT TSV
""")
if r and "ERROR" not in r:
    print(f"  Current async insert buffers:\n{r}")
else:
    print(f"  No active async insert buffers (or table doesn't exist)")

# ── 4. Check for rejected rows in system.text_log ──
sect("4. CH TEXT LOG — INSERT ERRORS (last 1 hour)")
r = q("""
    SELECT count() as error_count
    FROM system.text_log
    WHERE level = 'Error' 
    AND message LIKE '%INSERT%'
    AND event_time > now() - INTERVAL 1 HOUR
""")
print(f"  Insert error log entries: {r}")

r = q("""
    SELECT event_time, left(message, 200) as msg
    FROM system.text_log
    WHERE level = 'Error' 
    AND event_time > now() - INTERVAL 1 HOUR
    ORDER BY event_time DESC
    LIMIT 10
    FORMAT TSV
""")
if r and "ERROR" not in r and r.strip():
    print(f"\n  Recent error messages:\n{r}")

# ── 5. Check table TTL / retention ──
sect("5. TABLE TTL / RETENTION POLICIES")
for t in ["raw_logs", "security_events", "network_events", "process_events", "triage_scores"]:
    r = q(f"""
        SELECT 
            name,
            engine_full
        FROM system.tables
        WHERE database='clif_logs' AND name='{t}'
        FORMAT TSV
    """)
    # Check for TTL in the engine definition
    has_ttl = "TTL" in r.upper() if r else False
    print(f"  {t}: {'HAS TTL' if has_ttl else 'no TTL'}")
    if has_ttl:
        # Extract TTL part
        parts = r.split("TTL")
        if len(parts) > 1:
            print(f"    TTL: {parts[1][:100].strip()}")

# ── 6. Check partition stats — are old partitions being dropped? ──
sect("6. PARTITION / PARTS HISTORY")
for t in ["raw_logs", "security_events", "network_events", "process_events"]:
    r = q(f"""
        SELECT partition, count() as parts, sum(rows) as total_rows
        FROM system.parts
        WHERE database='clif_logs' AND table='{t}' AND active=1
        GROUP BY partition
        ORDER BY partition
        FORMAT TSV
    """)
    print(f"\n  {t} partitions:")
    for line in r.split("\n"):
        if line.strip():
            print(f"    {line}")

# ── 7. Check Go consumer from Kafka side ──
sect("7. CONSUMER GROUP TOPIC-PARTITION DETAIL")
import subprocess
out = subprocess.check_output(
    ["docker", "exec", "clif-redpanda01", "rpk", "group", "describe", "clif-clickhouse-consumer"],
    text=True, stderr=subprocess.STDOUT, timeout=15
)
# Parse out topic lines with offsets
lines = out.strip().split("\n")
topic_summary = {}
for line in lines:
    parts = line.split()
    if len(parts) >= 6 and parts[0] not in ("GROUP", "COORDINATOR", "STATE", "BALANCER", "TOPIC", "MEMBERS"):
        topic = parts[0]
        try:
            lag = int(parts[-1])
            committed = int(parts[2]) if parts[2].isdigit() else 0
            log_end = int(parts[3]) if parts[3].isdigit() else 0
            topic_summary.setdefault(topic, {"committed": 0, "log_end": 0, "lag": 0, "partitions": 0})
            topic_summary[topic]["committed"] += committed
            topic_summary[topic]["log_end"] += log_end
            topic_summary[topic]["lag"] += lag
            topic_summary[topic]["partitions"] += 1
        except (ValueError, IndexError):
            pass

print(f"  {'Topic':25s} {'Committed':>12s} {'Log End':>12s} {'Lag':>8s} {'Parts':>6s}")
for topic, data in sorted(topic_summary.items()):
    print(f"  {topic:25s} {data['committed']:>12,} {data['log_end']:>12,} {data['lag']:>8,} {data['partitions']:>6}")

# ── 8. Go consumer full lifetime stats ──
sect("8. GO CONSUMER FULL LOGS (startup + recent)")
for container in ["clif-consumer", "clif-consumer-2"]:
    try:
        logs = subprocess.check_output(
            ["docker", "logs", container, "--tail", "500"],
            text=True, stderr=subprocess.STDOUT, timeout=15
        )
        lines = logs.strip().split("\n")
        # Find startup line
        for l in lines[:10]:
            if "Starting" in l or "Consumer running" in l or "Pre-flight" in l:
                print(f"  {container}: {l[:140]}")
        # Find latest stats
        for l in reversed(lines):
            if "Stats" in l:
                print(f"  {container}: {l[:140]}")
                break
        # Count total errors in ALL logs
        err_count = sum(1 for l in lines if "error" in l.lower() or "Error" in l or "failed" in l.lower())
        warn_count = sum(1 for l in lines if "WARN" in l or "Warn" in l)
        print(f"  {container}: total_lines={len(lines)} errors={err_count} warnings={warn_count}")
    except Exception as e:
        print(f"  {container}: {e}")
