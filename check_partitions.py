#!/usr/bin/env python3
"""Check partition counts and fix the TOO_MANY_PARTS + MEMORY_LIMIT issues."""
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
print("  ROOT CAUSE: TOO_MANY_PARTS + MEMORY_LIMIT_EXCEEDED")
print("=" * 70)

# 1. Partition counts
print("\n  Active partition count per table:")
for t in ["raw_logs", "security_events", "network_events", "process_events", "triage_scores"]:
    r = q(f"SELECT uniq(partition) FROM system.parts WHERE database='clif_logs' AND table='{t}' AND active=1")
    total_parts = q(f"SELECT count() FROM system.parts WHERE database='clif_logs' AND table='{t}' AND active=1")
    rows = q(f"SELECT count() FROM clif_logs.{t}")
    print(f"  {t:25s} partitions={r:>5s}  parts={total_parts:>5s}  rows={rows}")

# 2. Check max_partitions_per_insert_block setting
print("\n  ClickHouse settings:")
r = q("SELECT name, value FROM system.settings WHERE name IN ('max_partitions_per_insert_block', 'max_memory_usage', 'max_server_memory_usage') FORMAT TSV")
print(f"  {r}")

# 3. The problem: test data has timestamps from many different dates
# (e.g., CICIDS2017 has dates from 2017, EVTX has various dates)
# Partition key is toYYYYMMDD(timestamp), so a single batch spans 100+ partitions
print("\n  The issue: test datasets contain timestamps spanning many dates")
print("  (CICIDS2017, NSL-KDD, EVTX all have historical timestamps)")
print("  Partition key = toYYYYMMDD(timestamp)")
print("  A single INSERT batch can contain events from 200+ different days")
print("  ClickHouse rejects batches with >100 partitions per insert")
print("  With async_insert + wait_for_async_insert=0, rejection is SILENT")

# 4. Check how many unique dates are in recent data
print("\n  Timestamp date distribution in network_events (sample):")
r = q("""
    SELECT toYYYYMMDD(timestamp) as dt, count() as cnt
    FROM clif_logs.network_events
    GROUP BY dt
    ORDER BY cnt DESC
    LIMIT 10
    FORMAT TSV
""")
print(f"  {r}")

# 5. Check the async insert settings on the Go consumer
print("\n  Go consumer ClickHouse settings (from writer.go):")
print("    async_insert:                 1")
print("    wait_for_async_insert:        0   <-- SILENT FAILURES!")
print("    async_insert_busy_timeout_ms: 200")
print("    async_insert_max_data_size:   104857600")
print("    max_insert_threads:           4")

print("\n" + "=" * 70)
print("  FIX OPTIONS")
print("=" * 70)
print("""
  Option A: Increase max_partitions_per_insert_block (quick fix)
    ALTER TABLE clif_logs.security_events MODIFY SETTING max_partitions_per_insert_block = 1000
    ALTER TABLE clif_logs.network_events MODIFY SETTING max_partitions_per_insert_block = 1000
    ALTER TABLE clif_logs.triage_scores MODIFY SETTING max_partitions_per_insert_block = 1000
    
  Option B: Change Go consumer to wait_for_async_insert=1 (detect failures)
    This makes inserts synchronous — consumer retries on failure
    
  Option C: Increase ClickHouse memory limit
    ALTER TABLE ... MODIFY SETTING max_memory_usage = 4000000000
    
  Recommended: A + B (increase partition limit AND detect failures)
""")
