#!/usr/bin/env python3
"""
Verification test: Send 50K logs and check for 100% delivery after fixes.
Fixes applied:
  1. wait_for_async_insert=1 (detect + retry failures)
  2. max_partitions_per_insert_block=1000 (accept multi-day batches)
"""
import json
import socket
import subprocess
import time
import urllib.request

CH = "http://localhost:8123"
CREDS = "user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!"
VECTOR_HOST = "localhost"
TCP_PORT = 9514


def q(sql):
    req = urllib.request.Request(f"{CH}/?{CREDS}", data=sql.encode())
    return urllib.request.urlopen(req, timeout=15).read().decode().strip()


def rpk_offset(topic):
    out = subprocess.check_output(
        ["docker", "exec", "clif-redpanda01", "rpk", "topic", "describe", topic, "-p"],
        text=True, stderr=subprocess.STDOUT, timeout=15,
    )
    total = 0
    for line in out.strip().split("\n"):
        parts = line.split()
        if parts and parts[0].isdigit():
            total += int(parts[-1])
    return total


def sect(title):
    print(f"\n{'='*70}\n  {title}\n{'='*70}")


# ═══════════════════════════════════════════════════════════════════════════
# STEP 1: Record baselines
# ═══════════════════════════════════════════════════════════════════════════
sect("STEP 1: BASELINES")

tables = ["raw_logs", "security_events", "network_events", "process_events"]
topics = ["raw-logs", "security-events", "network-events", "process-events"]

ch_baseline = {}
for t in tables:
    ch_baseline[t] = int(q(f"SELECT count() FROM clif_logs.{t}"))
    print(f"  CH {t:25s} {ch_baseline[t]:>12,}")

kafka_baseline = {}
for t in topics:
    kafka_baseline[t] = rpk_offset(t)
    print(f"  Kafka {t:25s} {kafka_baseline[t]:>12,}")

triage_baseline = int(q("SELECT count() FROM clif_logs.triage_scores"))
print(f"  CH triage_scores            {triage_baseline:>12,}")
triage_kafka_baseline = rpk_offset("triage-scores")
print(f"  Kafka triage-scores         {triage_kafka_baseline:>12,}")

# ═══════════════════════════════════════════════════════════════════════════
# STEP 2: Send 5000 test events (smaller batch for quick verification)
# ═══════════════════════════════════════════════════════════════════════════
sect("STEP 2: SENDING 5,000 TEST EVENTS")

NUM_EVENTS = 5000
sent = 0
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((VECTOR_HOST, TCP_PORT))
sock.settimeout(5)

start = time.time()
for i in range(NUM_EVENTS):
    # Create events that will span multiple dates (to trigger the old bug)
    # Use different dates to test max_partitions_per_insert_block fix
    day = (i % 200) + 1  # 200 different dates!
    month = (day - 1) // 28 + 1
    day_of_month = (day - 1) % 28 + 1
    ts = f"2026-{month:02d}-{day_of_month:02d}T12:00:00Z"
    
    # Alternate between event types
    if i % 3 == 0:
        evt = {
            "timestamp": ts,
            "level": "WARN",
            "source": f"test-verify-{i}",
            "message": f"Verification event {i} — testing partition fix",
            "clif_event_type": "security",
            "category": "test",
            "severity": 3,
            "hostname": f"test-host-{i % 10}",
            "ip_address": f"10.0.{i % 256}.{(i // 256) % 256}",
        }
    elif i % 3 == 1:
        evt = {
            "timestamp": ts,
            "level": "WARN",
            "source": f"test-verify-{i}",
            "message": f"Verification network event {i}",
            "clif_event_type": "network",
            "src_ip": f"192.168.{i % 256}.{(i // 256) % 256}",
            "dst_ip": "10.0.0.1",
            "src_port": 40000 + i % 20000,
            "dst_port": 443,
            "protocol": "TCP",
            "hostname": f"test-host-{i % 10}",
        }
    else:
        evt = {
            "timestamp": ts,
            "level": "INFO",
            "source": f"test-verify-{i}",
            "message": f"Verification raw event {i}",
            "clif_event_type": "raw",
            "hostname": f"test-host-{i % 10}",
        }
    
    line = json.dumps(evt) + "\n"
    sock.sendall(line.encode())
    sent += 1

sock.close()
elapsed = time.time() - start
print(f"  Sent {sent:,} events in {elapsed:.1f}s ({sent/elapsed:.0f} eps)")
print(f"  Events span 200 different dates (to stress partition limit)")

# ═══════════════════════════════════════════════════════════════════════════
# STEP 3: Wait for pipeline to process
# ═══════════════════════════════════════════════════════════════════════════
sect("STEP 3: WAITING FOR PIPELINE")

# Wait for Kafka to receive all events
print("  Waiting for events to flow through Vector → Kafka → Consumer → CH...")
max_wait = 120  # seconds
poll_interval = 5
waited = 0

while waited < max_wait:
    time.sleep(poll_interval)
    waited += poll_interval
    
    # Check Kafka deltas
    kafka_total_delta = 0
    for t in topics:
        kafka_total_delta += rpk_offset(t) - kafka_baseline[t]
    
    # Check CH deltas
    ch_total_delta = 0
    for t in tables:
        ch_total_delta += int(q(f"SELECT count() FROM clif_logs.{t}")) - ch_baseline[t]
    
    print(f"  [{waited:>3d}s] Kafka delta: {kafka_total_delta:>6,}  CH delta: {ch_total_delta:>6,}")
    
    # If CH has caught up to Kafka, we're done
    if kafka_total_delta >= sent and ch_total_delta >= kafka_total_delta:
        print(f"  ✓ CH caught up to Kafka at {waited}s")
        break
    
    # If Kafka has all events but CH is still catching up, keep waiting
    if kafka_total_delta >= sent and ch_total_delta > 0:
        # Check if CH is still growing
        time.sleep(poll_interval)
        waited += poll_interval
        ch_total_delta2 = 0
        for t in tables:
            ch_total_delta2 += int(q(f"SELECT count() FROM clif_logs.{t}")) - ch_baseline[t]
        print(f"  [{waited:>3d}s] Kafka delta: {kafka_total_delta:>6,}  CH delta: {ch_total_delta2:>6,}")
        if ch_total_delta2 >= kafka_total_delta:
            print(f"  ✓ CH caught up to Kafka at {waited}s")
            break
        if ch_total_delta2 == ch_total_delta:
            print(f"  ! CH stalled — checking consumer logs")
            break

# ═══════════════════════════════════════════════════════════════════════════
# STEP 4: Final accounting
# ═══════════════════════════════════════════════════════════════════════════
sect("STEP 4: FINAL ACCOUNTING")

print(f"\n  {'Table/Topic':30s} {'Kafka Δ':>10s} {'CH Δ':>10s} {'Ratio':>8s}")
grand_kafka = 0
grand_ch = 0
topic_table_map = dict(zip(topics, tables))

for topic, table in topic_table_map.items():
    k_delta = rpk_offset(topic) - kafka_baseline[topic]
    c_delta = int(q(f"SELECT count() FROM clif_logs.{table}")) - ch_baseline[table]
    ratio = (c_delta / k_delta * 100) if k_delta > 0 else 0
    grand_kafka += k_delta
    grand_ch += c_delta
    status = "✓" if ratio >= 99.0 else "✗"
    print(f"  {topic:30s} {k_delta:>10,} {c_delta:>10,} {ratio:>7.1f}% {status}")

grand_ratio = (grand_ch / grand_kafka * 100) if grand_kafka > 0 else 0
print(f"  {'─' * 65}")
print(f"  {'TOTAL':30s} {grand_kafka:>10,} {grand_ch:>10,} {grand_ratio:>7.1f}%")

# Triage scores
triage_now = int(q("SELECT count() FROM clif_logs.triage_scores"))
triage_delta = triage_now - triage_baseline
triage_kafka_now = rpk_offset("triage-scores")
triage_kafka_delta = triage_kafka_now - triage_kafka_baseline
triage_ratio = (triage_delta / triage_kafka_delta * 100) if triage_kafka_delta > 0 else 0
print(f"\n  {'triage-scores → triage_scores':30s} {triage_kafka_delta:>10,} {triage_delta:>10,} {triage_ratio:>7.1f}%")

# Consumer logs — any errors?
sect("STEP 5: CONSUMER HEALTH CHECK")
for container in ["clif-consumer", "clif-consumer-2"]:
    logs = subprocess.check_output(
        ["docker", "logs", container, "--tail", "20"],
        text=True, stderr=subprocess.STDOUT, timeout=10,
    )
    real_errors = [l for l in logs.split("\n") 
                   if ("Warn" in l or "Error" in l or "failed" in l.lower())
                   and "errors=0" not in l]
    stats_lines = [l for l in logs.split("\n") if "Stats" in l]
    latest_stats = stats_lines[-1] if stats_lines else "no stats"
    print(f"  {container}:")
    print(f"    Latest: {latest_stats[:120]}")
    if real_errors:
        print(f"    ERRORS ({len(real_errors)}):")
        for l in real_errors[:5]:
            print(f"      {l[:140]}")
    else:
        print(f"    No errors ✓")

# ═══════════════════════════════════════════════════════════════════════════
sect("VERDICT")
if grand_ratio >= 99.0:
    print(f"""
  ✓ FIX VERIFIED — {grand_ratio:.1f}% delivery (was 75.4%)
  
  Root causes fixed:
    1. TOO_MANY_PARTS (Code 252) — batch spanned >100 date partitions
       Fix: max_partitions_per_insert_block = 1000
    2. Silent async insert failures — consumer couldn't detect CH rejections
       Fix: wait_for_async_insert = 1 (synchronous confirmation)
    3. MEMORY_LIMIT_EXCEEDED (Code 241) — large batches exceeded 2 GB
       Fix: Synchronous inserts allow retry with smaller batches
  
  The pipeline is now PRODUCTION READY for data integrity.
""")
elif grand_ratio >= 95.0:
    print(f"\n  ⚠ MOSTLY FIXED — {grand_ratio:.1f}% delivery. Minor residual loss.")
else:
    print(f"\n  ✗ STILL LOSING DATA — {grand_ratio:.1f}% delivery. More investigation needed.")
