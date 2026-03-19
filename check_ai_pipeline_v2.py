#!/usr/bin/env python3
"""Deep audit: AI agent processing + data loss investigation."""
import subprocess
import urllib.request

CH = "http://localhost:8123"
CREDS = "user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!"


def q(sql):
    req = urllib.request.Request(f"{CH}/?{CREDS}", data=sql.encode())
    return urllib.request.urlopen(req, timeout=15).read().decode().strip()


def rpk(args):
    try:
        return subprocess.check_output(
            ["docker", "exec", "clif-redpanda01", "rpk"] + args,
            text=True, stderr=subprocess.STDOUT, timeout=15
        ).strip()
    except Exception as e:
        return f"ERROR: {e}"


def sect(title):
    print(f"\n{'='*70}\n  {title}\n{'='*70}")


# ── PART 1: Table engines (dedup?) ──
sect("PART 1: TABLE ENGINES — CHECK FOR DEDUP")

for t in ["raw_logs", "security_events", "network_events", "process_events", "triage_scores"]:
    engine = q(f"SELECT engine FROM system.tables WHERE database='clif_logs' AND name='{t}'")
    sorting = q(f"SELECT sorting_key FROM system.tables WHERE database='clif_logs' AND name='{t}'")
    partition = q(f"SELECT partition_key FROM system.tables WHERE database='clif_logs' AND name='{t}'")
    print(f"  {t}:")
    print(f"    Engine:       {engine}")
    print(f"    Sorting key:  {sorting}")
    print(f"    Partition:    {partition}")


# ── PART 2: Kafka → CH accounting for our 50K test ──
sect("PART 2: DATA LOSS ACCOUNTING")

# The test produced these Kafka deltas (from the E2E test output):
# raw-logs: +10,286  security-events: +16,529  network-events: +23,185  process-events: +0
# Total Kafka: 50,000
# CH deltas: raw_logs: +10,286  security: +9,193  network: +18,233  process: +0
# Total CH: 37,712

print("  From 50K test (Kafka deltas vs CH deltas):")
print(f"  {'Topic/Table':25s} {'Kafka':>10s} {'CH':>10s} {'Lost':>10s} {'%Lost':>8s}")
data = [
    ("raw-logs/raw_logs", 10286, 10286),
    ("security-events/sec", 16529, 9193),
    ("network-events/net", 23185, 18233),
    ("process-events/proc", 0, 0),
]
total_k, total_c = 0, 0
for label, kafka, ch in data:
    lost = kafka - ch
    pct = (lost / kafka * 100) if kafka > 0 else 0
    total_k += kafka
    total_c += ch
    print(f"  {label:25s} {kafka:>10,} {ch:>10,} {lost:>10,} {pct:>7.1f}%")
print(f"  {'TOTAL':25s} {total_k:>10,} {total_c:>10,} {total_k-total_c:>10,} {(total_k-total_c)/total_k*100:.1f}%")

# ── PART 3: Tables use ReplicatedMergeTree (NOT Replacing) — no dedup ──
sect("PART 3: DATA LOSS ROOT CAUSE — NO CH DEDUP, LOSS IS REAL")

print("  Tables use ReplicatedMergeTree (NOT ReplacingMergeTree)")
print("  → No dedup at ClickHouse level. Missing rows = real data loss.")
print()

# Check Go consumer: does it consume ALL topics or just some?
# Also check if triage agent writes to same tables (double-counting)
for t in ["raw_logs", "security_events", "network_events", "process_events"]:
    cnt = q(f"SELECT count() FROM clif_logs.{t}")
    parts = q(f"SELECT count() FROM system.parts WHERE database='clif_logs' AND table='{t}' AND active=1")
    print(f"  {t:25s} rows={cnt:>12s}  parts={parts}")

# Check if the Triage agent consumer group also writes to these tables
# (it shouldn't — it writes to triage-scores topic, not directly to event tables)
print()
print("  Go consumer group (clif-clickhouse-consumer) writes raw events to CH tables.")
print("  Triage agent group (clif-triage-agent) writes to triage-scores topic only.")
print("  These are SEPARATE consumer groups — both consume all 4 event topics.")


# ── PART 4: Triage Agent — processing our 50K test ──
sect("PART 4: TRIAGE AGENT PROCESSING VERIFICATION")

# triage-scores topic has messages. Triage agent consumes from the 4 main
# event topics and produces to triage-scores.
triage_total = q("SELECT count() FROM clif_logs.triage_scores")
print(f"  Total triage_scores in CH:     {triage_total}")

# Recent triage scores (our test was ~5-15 min ago)
recent_30m = q("SELECT count() FROM clif_logs.triage_scores WHERE timestamp > now() - INTERVAL 30 MINUTE")
recent_1h = q("SELECT count() FROM clif_logs.triage_scores WHERE timestamp > now() - INTERVAL 1 HOUR")
print(f"  Triage scores (last 30 min):   {recent_30m}")
print(f"  Triage scores (last 1 hour):   {recent_1h}")

# Label breakdown
label_dist = q("SELECT label, count() as cnt FROM clif_logs.triage_scores GROUP BY label ORDER BY cnt DESC FORMAT TSV")
print(f"\n  Label distribution:")
for line in label_dist.split("\n"):
    if line.strip():
        print(f"    {line}")

# Check triage_scores schema to find source column
cols = q("SELECT name FROM system.columns WHERE database='clif_logs' AND table='triage_scores' ORDER BY position FORMAT TSV")
print(f"\n  triage_scores columns: {', '.join(cols.split(chr(10))[:20])}")

# ── PART 5: Hunter investigations ──
sect("PART 5: HUNTER AGENT INVESTIGATIONS")

hunter_cnt = q("SELECT count() FROM clif_logs.hunter_investigations")
print(f"  Total hunter investigations:   {hunter_cnt}")

# Hunter investigations schema
h_cols = q("SELECT name FROM system.columns WHERE database='clif_logs' AND table='hunter_investigations' ORDER BY position FORMAT TSV")
print(f"  Columns: {', '.join(h_cols.split(chr(10))[:15])}")

# Latest investigations
h_latest = q("SELECT timestamp FROM clif_logs.hunter_investigations ORDER BY timestamp DESC LIMIT 5 FORMAT TSV")
print(f"\n  Latest investigation timestamps:")
for line in h_latest.split("\n"):
    if line.strip():
        print(f"    {line}")

# Kafka topic counts for AI pipeline
sect("PART 6: KAFKA AI PIPELINE TOPICS")

ai_topics = ["triage-scores", "hunter-tasks", "anomaly-alerts", "hunter-results", "verifier-results"]
for topic in ai_topics:
    out = rpk(["topic", "describe", topic, "-p"])
    total = 0
    for line in out.strip().split("\n"):
        parts = line.split()
        if parts and parts[0].isdigit():
            total += int(parts[-1])
    print(f"  {topic:25s} {total:>12,} messages")


# ── PART 7: Consumer group details ──
sect("PART 7: CONSUMER GROUP LAG DETAILS")

for grp in ["clif-triage-agent", "clif-hunter-agent", "clif-clickhouse-consumer"]:
    out = rpk(["group", "describe", grp])
    lines = out.strip().split("\n")
    # Find lines with topic info and lag
    print(f"\n  ── {grp} ──")
    for line in lines[:2]:
        print(f"    {line}")
    # Show topic-level lag summary
    topic_lags = {}
    for line in lines:
        parts = line.split()
        if len(parts) >= 6 and parts[0] not in ("GROUP", "COORDINATOR", "STATE", "BALANCER", "TOPIC"):
            topic_name = parts[0]
            try:
                lag = int(parts[-1])
                if topic_name not in topic_lags:
                    topic_lags[topic_name] = 0
                topic_lags[topic_name] += lag
            except ValueError:
                pass
    for topic, lag in topic_lags.items():
        status = "OK" if lag == 0 else f"LAG={lag}"
        print(f"    {topic:30s} {status}")


# ── PART 8: Vector dropped events check ──
sect("PART 8: VECTOR EVENT ACCOUNTING")

try:
    req = urllib.request.Request("http://localhost:9598/metrics")
    resp = urllib.request.urlopen(req, timeout=5).read().decode()
    
    metrics_of_interest = {}
    for line in resp.split("\n"):
        if line.startswith("#") or not line.strip():
            continue
        for key in ["component_sent_events_total", "component_received_events_total", 
                     "component_discarded_events_total", "component_errors_total"]:
            if key in line:
                # Extract component_id
                if 'component_id="' in line:
                    cid = line.split('component_id="')[1].split('"')[0]
                    val = line.rsplit(" ", 1)[-1]
                    k = f"{cid}/{key.replace('component_', '').replace('_total', '')}"
                    try:
                        metrics_of_interest[k] = int(float(val))
                    except ValueError:
                        pass

    # Group by component
    components = set(k.split("/")[0] for k in metrics_of_interest)
    for comp in sorted(components):
        vals = {k.split("/")[1]: v for k, v in metrics_of_interest.items() if k.startswith(comp + "/")}
        if any(v > 0 for v in vals.values()):
            recv = vals.get("received_events", 0)
            sent = vals.get("sent_events", 0)
            disc = vals.get("discarded_events", 0)
            errs = vals.get("errors", 0)
            if recv or sent or disc or errs:
                dropped = recv - sent - disc if recv > 0 and sent >= 0 else 0
                print(f"  {comp:30s} recv={recv:>10,}  sent={sent:>10,}  discard={disc:>8,}  err={errs:>6,}")
except Exception as e:
    print(f"  ERROR: {e}")


# ── PART 9: Check Go consumer logs for errors ──
sect("PART 9: GO CONSUMER RECENT LOGS (errors only)")

for container in ["clif-consumer", "clif-consumer-2"]:
    try:
        logs = subprocess.check_output(
            ["docker", "logs", container, "--tail", "50", "--since", "30m"],
            text=True, stderr=subprocess.STDOUT, timeout=10
        )
        error_lines = [l for l in logs.split("\n") if any(k in l.lower() for k in ["error", "fail", "drop", "skip", "reject"])]
        print(f"\n  {container}: {len(error_lines)} error lines in last 30 min")
        for line in error_lines[:5]:
            print(f"    {line[:120]}")
    except Exception as e:
        print(f"\n  {container}: ERROR - {e}")


# ── SUMMARY ──
sect("FINAL SUMMARY")
print("""
  FULL PIPELINE: Script → Vector → Redpanda → {Go Consumer → CH tables}
                                             → {Triage Agent ×4 → triage-scores → CH}
                                             → {Hunter Agent ×2 → hunter-results → CH}
                                             → {Verifier Agent → verifier-results}
""")
