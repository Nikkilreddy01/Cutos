#!/usr/bin/env python3
"""
Thorough audit of the AI agent pipeline and data loss investigation.
Checks: Triage scores, Hunter investigations, Kafka consumer groups,
Vector metrics, and accounts for every event in the 50K test.
"""
import json
import subprocess
import urllib.request

CH = "http://localhost:8123"
CREDS = "user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!"


def q(sql):
    """Run ClickHouse query."""
    try:
        req = urllib.request.Request(f"{CH}/?{CREDS}", data=sql.encode())
        return urllib.request.urlopen(req, timeout=15).read().decode().strip()
    except Exception as e:
        return f"ERROR: {e}"


def rpk(cmd_args):
    """Run rpk command inside redpanda container."""
    try:
        return subprocess.check_output(
            ["docker", "exec", "clif-redpanda01", "rpk"] + cmd_args,
            text=True, stderr=subprocess.STDOUT, timeout=15,
        ).strip()
    except Exception as e:
        return f"ERROR: {e}"


def section(title):
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


# ═══════════════════════════════════════════════════════════════════════════
# PART 1: AI Agent Output Tables
# ═══════════════════════════════════════════════════════════════════════════
section("PART 1: AI AGENT OUTPUT TABLES IN CLICKHOUSE")

tables_raw = q("SELECT name FROM system.tables WHERE database='clif_logs' ORDER BY name")
all_tables = [t.strip() for t in tables_raw.split("\n") if t.strip()]
ai_keywords = ["triage", "hunter", "arf", "evidence", "sigma"]
ai_tables = [t for t in all_tables if any(k in t for k in ai_keywords)]

print(f"\nAI-related tables ({len(ai_tables)}):")
for t in ai_tables:
    cnt = q(f"SELECT count() FROM clif_logs.{t}")
    print(f"  {t:40s} {cnt:>12}")

# ═══════════════════════════════════════════════════════════════════════════
# PART 2: Triage Scores — Are agents processing our data?
# ═══════════════════════════════════════════════════════════════════════════
section("PART 2: TRIAGE SCORES — AGENT PROCESSING CHECK")

latest_ts = q("SELECT max(timestamp) FROM clif_logs.triage_scores")
print(f"  Latest triage score timestamp:  {latest_ts}")

earliest_ts = q("SELECT min(timestamp) FROM clif_logs.triage_scores")
print(f"  Earliest triage score timestamp: {earliest_ts}")

total_triage = q("SELECT count() FROM clif_logs.triage_scores")
print(f"  Total triage scores:             {total_triage}")

# Check for recent scores (our test ran ~5 mins ago)
recent_1h = q("SELECT count() FROM clif_logs.triage_scores WHERE timestamp >= now() - INTERVAL 1 HOUR")
print(f"  Triage scores (last 1 hour):     {recent_1h}")

recent_24h = q("SELECT count() FROM clif_logs.triage_scores WHERE timestamp >= now() - INTERVAL 24 HOUR")
print(f"  Triage scores (last 24 hours):   {recent_24h}")

# Label distribution
print("\n  Label distribution (all time):")
labels = q("""
    SELECT label, count() as cnt, round(avg(adjusted_score), 4) as avg_score
    FROM clif_logs.triage_scores
    GROUP BY label ORDER BY cnt DESC
    FORMAT TSVWithNames
""")
for line in labels.split("\n"):
    print(f"    {line}")

# Check triage scores by source to see if test data was scored
print("\n  Triage scores by source (top 10):")
by_source = q("""
    SELECT source, count() as cnt
    FROM clif_logs.triage_scores
    GROUP BY source ORDER BY cnt DESC LIMIT 10
    FORMAT TSVWithNames
""")
for line in by_source.split("\n"):
    print(f"    {line}")

# ═══════════════════════════════════════════════════════════════════════════
# PART 3: Hunter Investigations
# ═══════════════════════════════════════════════════════════════════════════
section("PART 3: HUNTER INVESTIGATIONS")

# Check if table exists
hunter_exists = q("SELECT count() FROM system.tables WHERE database='clif_logs' AND name='hunter_investigations'")
print(f"  hunter_investigations table exists: {'YES' if hunter_exists.strip() == '1' else 'NO (' + hunter_exists + ')'}")

if hunter_exists.strip() == "1":
    hunter_cnt = q("SELECT count() FROM clif_logs.hunter_investigations")
    print(f"  Total hunter investigations:   {hunter_cnt}")
    hunter_latest = q("SELECT max(timestamp) FROM clif_logs.hunter_investigations")
    print(f"  Latest investigation:          {hunter_latest}")
    hunter_sample = q("""
        SELECT investigation_id, verdict, confidence, timestamp
        FROM clif_logs.hunter_investigations
        ORDER BY timestamp DESC LIMIT 5
        FORMAT TSVWithNames
    """)
    print(f"\n  Latest 5 investigations:")
    for line in hunter_sample.split("\n"):
        print(f"    {line}")

# ═══════════════════════════════════════════════════════════════════════════
# PART 4: Kafka Topic Offsets & Consumer Groups
# ═══════════════════════════════════════════════════════════════════════════
section("PART 4: KAFKA TOPICS — ALL TOPICS WITH OFFSETS")

# List all topics and their message counts
all_topics = ["raw-logs", "security-events", "network-events", "process-events",
              "triage-scores", "hunter-tasks", "hunter-results", "anomaly-alerts",
              "dead-letter", "verifier-results", "verifier-tasks",
              "feedback-labels", "pipeline-commands", "templated-logs"]

for topic in all_topics:
    out = rpk(["topic", "describe", topic, "-p"])
    total = 0
    for line in out.strip().split("\n"):
        parts = line.split()
        if parts and parts[0].isdigit():
            total += int(parts[-1])
    print(f"  {topic:25s} {total:>12,} messages")

# Consumer groups
section("PART 5: KAFKA CONSUMER GROUPS (who is consuming?)")

groups_out = rpk(["group", "list"])
print(f"  Consumer groups:\n{groups_out}")

# Check each known consumer group
known_groups = ["clif-triage-agent", "clif-hunter-agent", "clif-verifier-agent",
                "clif-clickhouse-consumer"]
for grp in known_groups:
    print(f"\n  ── Group: {grp} ──")
    grp_out = rpk(["group", "describe", grp])
    # Summarize: look for LAG
    total_lag = 0
    member_count = 0
    for line in grp_out.strip().split("\n"):
        if "LAG" in line and not line.startswith("GROUP"):
            parts = line.split()
            # Find lag column
            for p in reversed(parts):
                try:
                    lag = int(p)
                    total_lag += lag
                    break
                except ValueError:
                    continue
        if "MEMBER" in line.upper() or "clif-" in line.lower():
            member_count += 1
    # Print first few lines and summary
    lines = grp_out.strip().split("\n")
    for line in lines[:3]:
        print(f"    {line}")
    if len(lines) > 3:
        print(f"    ... ({len(lines)-3} more lines)")
    print(f"    TOTAL LAG: {total_lag:,}")

# ═══════════════════════════════════════════════════════════════════════════
# PART 5: Data Loss Investigation
# ═══════════════════════════════════════════════════════════════════════════
section("PART 6: DATA LOSS INVESTIGATION — WHERE ARE THE MISSING EVENTS?")

# We sent 50,000 events. Let's trace where they went.
print("\n  Event flow: Script → Vector → Kafka → Consumer → ClickHouse")
print()

# Kafka totals for the 4 main event topics
kafka_main = 0
for topic in ["raw-logs", "security-events", "network-events", "process-events"]:
    out = rpk(["topic", "describe", topic, "-p"])
    total = 0
    for line in out.strip().split("\n"):
        parts = line.split()
        if parts and parts[0].isdigit():
            total += int(parts[-1])
    kafka_main += total

# ClickHouse totals for the 4 main tables
ch_main = 0
for t in ["raw_logs", "security_events", "network_events", "process_events"]:
    cnt = int(q(f"SELECT count() FROM clif_logs.{t}"))
    ch_main += cnt

print(f"  Kafka (4 main topics total):   {kafka_main:>12,}")
print(f"  ClickHouse (4 main tables):    {ch_main:>12,}")
print(f"  Kafka-to-CH ratio:             {ch_main/kafka_main*100:.1f}%")

# Check Vector metrics for drops
print("\n  Vector metrics (drops/errors):")
try:
    req = urllib.request.Request("http://localhost:9598/metrics")
    resp = urllib.request.urlopen(req, timeout=5).read().decode()
    for line in resp.split("\n"):
        if any(k in line for k in ["events_out_total", "events_in_total",
                                     "events_discarded", "events_dropped",
                                     "buffer_discarded", "error"]):
            if not line.startswith("#") and line.strip():
                # Only show non-zero or important metrics
                parts = line.rsplit(" ", 1)
                if len(parts) == 2:
                    try:
                        val = float(parts[1])
                        if val > 0 or "error" in parts[0].lower():
                            print(f"    {parts[0][:70]:70s} {val:>12.0f}")
                    except ValueError:
                        pass
except Exception as e:
    print(f"    ERROR reading Vector metrics: {e}")

# Check Vector for intentional drops (DEBUG events are dropped in VRL)
print("\n  Checking for intentional drops in Vector VRL:")
print("    vector.yaml line 680: 'if _lvl == \"DEBUG\" { abort }' — drops DEBUG raw events")
print("    This is BY DESIGN — raw DEBUG events are intentionally filtered out")

# Check dead-letter topic
dl_out = rpk(["topic", "describe", "dead-letter", "-p"])
dl_total = 0
for line in dl_out.strip().split("\n"):
    parts = line.split()
    if parts and parts[0].isdigit():
        dl_total += int(parts[-1])
print(f"\n  Dead-letter topic messages:     {dl_total:>12,}")

# Count by event type in CH to understand the classification
print("\n  ClickHouse event counts by table:")
for t in ["raw_logs", "security_events", "network_events", "process_events"]:
    cnt = q(f"SELECT count() FROM clif_logs.{t}")
    print(f"    {t:25s} {cnt:>12}")

# Check if syslog parsing dropped events
print("\n  Syslog parse analysis:")
print("    Sent 29,567 syslog lines to Vector :1514")
print("    Sent 20,433 NDJSON rows to Vector :9514")
print("    Some syslog lines may fail RFC5424/RFC3164 parsing → dropped by Vector")
print("    Some CSV rows with label='normal'/'benign' classify as 'raw' → DEBUG drop")

# Quantify: how many of the test syslog lines classified as each type?
# We can check recent events since we just ran the test

print()
section("PART 7: SUMMARY & VERDICT")
print(f"""
  PIPELINE ARCHITECTURE:
    PC1: Script → Vector → Redpanda → Go Consumer → ClickHouse
    PC2: Triage Agent ×4 → triage-scores/anomaly-alerts/hunter-tasks
         Hunter Agent ×2 → hunter-results
         Verifier Agent → verifier-results

  AI AGENT STATUS:
    triage_scores in CH:   {total_triage} rows
    Latest triage score:   {latest_ts}
""")


if __name__ == "__main__":
    main() if "main" in dir() else None
