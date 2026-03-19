#!/usr/bin/env python3
"""Focused check on ClickHouse async insert errors and Go consumer startup."""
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


print("=" * 70)
print("  1. ASYNC INSERT LOG — STATUS DISTRIBUTION")
print("=" * 70)
r = q("SELECT status, count() as cnt FROM system.asynchronous_insert_log GROUP BY status ORDER BY cnt DESC FORMAT TSV")
print(r if r else "  (empty or table not available)")

print()
print("=" * 70)
print("  2. ASYNC INSERT LOG — FAILED BY TABLE (all time)")
print("=" * 70)
r = q("""SELECT table, status, count() as cnt
FROM system.asynchronous_insert_log
WHERE status NOT IN ('Ok', 'FlushError')
GROUP BY table, status
ORDER BY cnt DESC
LIMIT 20
FORMAT TSV""")
print(r if r else "  (no failures)")

print()
print("=" * 70)
print("  3. ASYNC INSERT FLUSH ERRORS BY TABLE (all time)")
print("=" * 70)
r = q("""SELECT table, count() as cnt, any(exception) as sample_err
FROM system.asynchronous_insert_log
WHERE exception != ''
GROUP BY table
ORDER BY cnt DESC
LIMIT 20
FORMAT TSV""")
print(r if r else "  (no errors with exceptions)")

print()
print("=" * 70)
print("  4. QUERY LOG — FAILED INSERTS (last 2 hours)")
print("=" * 70)
r = q("""SELECT type, count() as cnt
FROM system.query_log
WHERE query_kind = 'Insert'
AND event_time > now() - INTERVAL 2 HOUR
GROUP BY type
ORDER BY cnt DESC
FORMAT TSV""")
print(r if r else "  (no insert queries logged)")

print()
r = q("""SELECT count() as failed
FROM system.query_log
WHERE query_kind = 'Insert'
AND type IN ('ExceptionBeforeStart', 'ExceptionWhileProcessing')
AND event_time > now() - INTERVAL 2 HOUR""")
print(f"  Failed inserts (last 2h): {r}")

print()
r = q("""SELECT event_time, exception_code, left(exception, 300) as err
FROM system.query_log
WHERE query_kind = 'Insert'
AND type IN ('ExceptionBeforeStart', 'ExceptionWhileProcessing')
AND event_time > now() - INTERVAL 2 HOUR
ORDER BY event_time DESC
LIMIT 5
FORMAT TSV""")
if r and "ERROR" not in r:
    print(f"  Sample failed inserts:\n{r}")

print()
print("=" * 70)
print("  5. SYSTEM METRICS — ASYNC INSERT STATS")
print("=" * 70)
for metric in ["AsyncInsertRows", "AsyncInsertBytes", "AsyncInsertQueries",
               "FailedInsertQuery", "FailedAsyncInsertQuery",
               "InsertedRows", "InsertedBytes"]:
    r = q(f"SELECT value FROM system.events WHERE event = '{metric}'")
    if r and "ERROR" not in r:
        print(f"  {metric:35s} {r}")

print()
print("=" * 70)
print("  6. GO CONSUMER — STARTUP AND LIFETIME STATS")
print("=" * 70)
for container in ["clif-consumer", "clif-consumer-2"]:
    try:
        # Get ALL logs (no --since filter)
        logs = subprocess.check_output(
            ["docker", "logs", container, "--tail", "1000"],
            text=True, stderr=subprocess.STDOUT, timeout=15
        )
        lines = logs.strip().split("\n")

        # Find startup lines
        print(f"\n  ── {container} ──")
        for l in lines[:15]:
            if any(k in l for k in ["Starting", "Consumer running", "Pre-flight", "pool ready", "connected"]):
                print(f"    STARTUP: {l[:150]}")

        # Find latest stats line
        for l in reversed(lines):
            if "Stats" in l and "total=" in l:
                print(f"    LATEST:  {l[:150]}")
                break

        # Find any warnings/errors that are NOT just "errors=0"
        real_errors = [l for l in lines if ("Warn" in l or "ERROR" in l or "failed" in l.lower())
                       and "errors=0" not in l]
        if real_errors:
            print(f"    WARNINGS/ERRORS ({len(real_errors)}):")
            for l in real_errors[:10]:
                print(f"      {l[:150]}")
        else:
            print(f"    No real errors or warnings in {len(lines)} log lines")

        # Parse total from latest stats
        for l in reversed(lines):
            if "total=" in l:
                # Extract total
                for part in l.split():
                    if part.startswith("total="):
                        total = part.split("=")[1]
                        print(f"    LIFETIME TOTAL: {total} messages processed")
                        break
                break

    except Exception as e:
        print(f"  {container}: {e}")

print()
print("=" * 70)
print("  7. CONSUMER GROUP OFFSET DETAIL")
print("=" * 70)
try:
    out = subprocess.check_output(
        ["docker", "exec", "clif-redpanda01", "rpk", "group", "describe",
         "clif-clickhouse-consumer", "--print-committed"],
        text=True, stderr=subprocess.STDOUT, timeout=15
    )
    # Summarize per topic
    topic_data = {}
    for line in out.strip().split("\n"):
        parts = line.split()
        if len(parts) >= 5 and parts[0] not in ("GROUP", "COORDINATOR", "STATE",
                                                   "BALANCER", "TOPIC", "MEMBERS", ""):
            topic = parts[0]
            try:
                partition = int(parts[1])
                committed = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                log_end = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
                lag = int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0
                topic_data.setdefault(topic, {"committed": 0, "log_end": 0, "lag": 0, "parts": 0})
                topic_data[topic]["committed"] += committed
                topic_data[topic]["log_end"] += log_end
                topic_data[topic]["lag"] += lag
                topic_data[topic]["parts"] += 1
            except (ValueError, IndexError):
                pass

    print(f"  {'Topic':25s} {'Committed':>12s} {'LogEnd':>12s} {'Lag':>8s}")
    grand_committed = 0
    grand_logend = 0
    for topic, d in sorted(topic_data.items()):
        print(f"  {topic:25s} {d['committed']:>12,} {d['log_end']:>12,} {d['lag']:>8,}")
        grand_committed += d["committed"]
        grand_logend += d["log_end"]
    print(f"  {'TOTAL':25s} {grand_committed:>12,} {grand_logend:>12,}")
except Exception as e:
    print(f"  ERROR: {e}")

print()
print("=" * 70)
print("  8. VECTOR VRL DROP ANALYSIS")
print("=" * 70)
# Check Vector mega_transform for abort conditions
print("  Vector VRL aborts (from vector.yaml):")
print("    - DEBUG level events: 'if _lvl == \"DEBUG\" { abort }' (line ~680)")
print("    - This is the ONLY abort condition in mega_transform")
print()
# Count Vector metrics for discarded events
try:
    req = urllib.request.Request("http://localhost:9598/metrics")
    resp = urllib.request.urlopen(req, timeout=5).read().decode()
    for line in resp.split("\n"):
        if "component_discarded_events_total" in line and not line.startswith("#"):
            parts = line.rsplit(" ", 1)
            if len(parts) == 2:
                try:
                    val = int(float(parts[1]))
                    if val > 0:
                        print(f"  {parts[0][:80]:80s} = {val:,}")
                except ValueError:
                    pass
except Exception as e:
    print(f"  ERROR: {e}")
