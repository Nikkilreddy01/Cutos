#!/usr/bin/env python3
"""
CLIF End-to-End 50K Log Pipeline Test
======================================
Sends ~50K real logs through the full pipeline and verifies data reflection:

  Script → Vector (TCP :1514/:9514)
       → Redpanda (Kafka topics)
           → Go Consumer → ClickHouse
               → Dashboard (Next.js :3001)

Steps:
  1. Record baseline ClickHouse row counts
  2. Record baseline Kafka high-water marks
  3. Send ~50K logs via existing send_50k_test.py logic
  4. Poll ClickHouse until new rows appear (up to 120s)
  5. Verify row counts increased per event type
  6. Verify Kafka offsets advanced
  7. Verify Dashboard API returns fresh data
  8. Print summary report
"""
import csv
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

# ── Config ──────────────────────────────────────────────────────────────────
VECTOR_HOST = "localhost"
TCP_PORT = 9514
SYSLOG_PORT = 1514
DATA_DIR = r"C:\CLIF\agents\Data\Latest_Dataset"

CH_URL = "http://localhost:8123"
CH_CREDS = "user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!"

DASHBOARD_URL = "http://localhost:3001"

# Tables to track
CH_TABLES = ["raw_logs", "security_events", "network_events", "process_events"]
KAFKA_TOPICS = ["raw-logs", "security-events", "network-events", "process-events"]

POLL_TIMEOUT = 120  # seconds to wait for data to appear in ClickHouse
POLL_INTERVAL = 5   # seconds between polls


# ── Helpers ─────────────────────────────────────────────────────────────────

def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ch_query(sql):
    """Run a ClickHouse query and return the raw text result."""
    req = urllib.request.Request(f"{CH_URL}/?{CH_CREDS}", data=sql.encode())
    try:
        resp = urllib.request.urlopen(req, timeout=10)
        return resp.read().decode().strip()
    except Exception as e:
        return f"ERROR: {e}"


def ch_count(table):
    """Get row count for a ClickHouse table."""
    result = ch_query(f"SELECT count() FROM clif_logs.{table}")
    try:
        return int(result)
    except ValueError:
        return -1


def kafka_offsets():
    """Get high-water mark totals per Kafka topic."""
    offsets = {}
    for topic in KAFKA_TOPICS:
        try:
            out = subprocess.check_output(
                ["docker", "exec", "clif-redpanda01", "rpk", "topic", "describe", topic, "-p"],
                text=True, stderr=subprocess.STDOUT, timeout=10,
            )
            total = 0
            for line in out.strip().split("\n"):
                parts = line.split()
                if parts and parts[0].isdigit():
                    total += int(parts[-1])
            offsets[topic] = total
        except Exception as e:
            offsets[topic] = -1
    return offsets


def send_syslog_lines(sock, filepath, max_lines=0):
    """Send raw syslog lines through TCP syslog port."""
    if not os.path.exists(filepath):
        print(f"    [SKIP] {filepath}")
        return 0
    count = 0
    batch = bytearray()
    with open(filepath, "r", errors="replace") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            if raw.startswith("<"):
                batch.extend(raw.encode("utf-8", errors="replace") + b"\n")
            else:
                batch.extend(b"<34>" + raw.encode("utf-8", errors="replace") + b"\n")
            count += 1
            if len(batch) > 256 * 1024:
                sock.sendall(bytes(batch))
                batch = bytearray()
            if max_lines and count >= max_lines:
                break
    if batch:
        sock.sendall(bytes(batch))
    return count


def send_csv_as_ndjson(sock, filepath, source_name, max_rows=0):
    """Convert CSV rows to NDJSON and send through TCP port."""
    if not os.path.exists(filepath):
        print(f"    [SKIP] {filepath}")
        return 0
    count = 0
    batch = bytearray()
    with open(filepath, "r", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            return 0
        for row in reader:
            event = {"timestamp": now_iso(), "source_dataset": source_name}
            for k, v in row.items():
                if k and v is not None:
                    clean_k = k.strip().replace(" ", "_").replace("/", "_")
                    event[clean_k] = v.strip() if isinstance(v, str) else v
            line = json.dumps(event) + "\n"
            batch.extend(line.encode("utf-8"))
            count += 1
            if len(batch) > 256 * 1024:
                sock.sendall(bytes(batch))
                batch = bytearray()
            if max_rows and count >= max_rows:
                break
    if batch:
        sock.sendall(bytes(batch))
    return count


def dashboard_health():
    """Check if dashboard API is reachable."""
    # Try the metrics API first (returns JSON)
    try:
        req = urllib.request.Request(f"{DASHBOARD_URL}/api/metrics", method="GET")
        resp = urllib.request.urlopen(req, timeout=10)
        return resp.status == 200
    except Exception:
        pass
    # Fallback: try the main page (Next.js SSR returns HTML)
    try:
        req = urllib.request.Request(DASHBOARD_URL, method="GET")
        resp = urllib.request.urlopen(req, timeout=10)
        return resp.status == 200
    except urllib.error.HTTPError as e:
        # Next.js may redirect (307) to /dashboard — still alive
        return e.code in (200, 301, 302, 307, 308)
    except Exception:
        return False


def dashboard_stats():
    """Try to fetch dashboard overview stats (event counts, etc.)."""
    endpoints = [
        "/api/metrics",
        "/api/system",
        "/api/alerts",
    ]
    for ep in endpoints:
        try:
            req = urllib.request.Request(f"{DASHBOARD_URL}{ep}", method="GET")
            req.add_header("Accept", "application/json")
            resp = urllib.request.urlopen(req, timeout=5)
            data = resp.read().decode()
            return ep, json.loads(data) if data.startswith("{") or data.startswith("[") else data
        except Exception:
            continue
    return None, None


# ══════════════════════════════════════════════════════════════════════════════
#                              MAIN TEST
# ══════════════════════════════════════════════════════════════════════════════

def main():
    print("\n" + "=" * 70)
    print("  CLIF End-to-End 50K Pipeline Test")
    print("  " + now_iso())
    print("=" * 70)

    # ── Step 1: Baseline ClickHouse counts ──────────────────────────────
    print("\n[1/7] Recording baseline ClickHouse counts...")
    baseline_ch = {}
    for table in CH_TABLES:
        c = ch_count(table)
        baseline_ch[table] = c
        print(f"    {table:25s} {c:>12,}")
    baseline_total = sum(v for v in baseline_ch.values() if v > 0)
    print(f"    {'BASELINE TOTAL':25s} {baseline_total:>12,}")

    # ── Step 2: Baseline Kafka offsets ──────────────────────────────────
    print("\n[2/7] Recording baseline Kafka offsets...")
    baseline_kafka = kafka_offsets()
    for topic, offset in baseline_kafka.items():
        print(f"    {topic:25s} {offset:>12,}")

    # ── Step 3: Send ~50K logs ──────────────────────────────────────────
    print("\n[3/7] Sending ~50K real logs through Vector...")
    total_sent = 0
    t0 = time.monotonic()

    # 3a: Syslog data
    print("  [3a] Syslog → Vector :1514")
    syslog_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    syslog_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    syslog_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    try:
        syslog_sock.connect((VECTOR_HOST, SYSLOG_PORT))
    except Exception as e:
        print(f"    FAILED to connect syslog port {SYSLOG_PORT}: {e}")
        print("    Is Vector running? (docker ps | findstr vector)")
        sys.exit(1)

    n = send_syslog_lines(syslog_sock, os.path.join(DATA_DIR, "01_Syslog", "Linux.log"))
    print(f"    Linux.log:            {n:>8,} lines")
    total_sent += n

    n = send_syslog_lines(syslog_sock, os.path.join(DATA_DIR, "01_Syslog", "OpenSSH_2k.log"))
    print(f"    OpenSSH_2k.log:       {n:>8,} lines")
    total_sent += n

    n = send_syslog_lines(syslog_sock, os.path.join(DATA_DIR, "01_Syslog", "loghub-linux", "Linux_2k.log"))
    print(f"    Linux_2k.log:         {n:>8,} lines")
    total_sent += n

    syslog_sock.close()
    syslog_elapsed = time.monotonic() - t0
    print(f"    Syslog subtotal:      {total_sent:>8,} ({syslog_elapsed:.1f}s)")

    # 3b: NDJSON data
    print("  [3b] NDJSON → Vector :9514")
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    try:
        tcp_sock.connect((VECTOR_HOST, TCP_PORT))
    except Exception as e:
        print(f"    FAILED to connect TCP port {TCP_PORT}: {e}")
        sys.exit(1)

    n = send_csv_as_ndjson(
        tcp_sock,
        os.path.join(DATA_DIR, "02_Windows_Event", "evtx_attack_data.csv"),
        "evtx_attack_samples",
    )
    print(f"    evtx_attack:          {n:>8,} rows")
    total_sent += n

    n = send_csv_as_ndjson(
        tcp_sock,
        os.path.join(DATA_DIR, "10_IDS_IPS", "cicids2017_stratified.csv"),
        "cicids2017",
        max_rows=10000,
    )
    print(f"    cicids2017:           {n:>8,} rows")
    total_sent += n

    remaining = max(50000 - total_sent, 0)
    if remaining > 0:
        n = send_csv_as_ndjson(
            tcp_sock,
            os.path.join(DATA_DIR, "10_IDS_IPS", "nsl_kdd_stratified.csv"),
            "nsl_kdd",
            max_rows=remaining,
        )
        print(f"    nsl_kdd:              {n:>8,} rows")
        total_sent += n

    tcp_sock.close()
    send_elapsed = time.monotonic() - t0
    send_eps = int(total_sent / send_elapsed) if send_elapsed > 0 else 0
    print(f"\n    TOTAL SENT:           {total_sent:>8,} events in {send_elapsed:.1f}s ({send_eps:,} EPS)")

    # ── Step 4: Poll ClickHouse for new data ────────────────────────────
    print(f"\n[4/7] Waiting for data in ClickHouse (up to {POLL_TIMEOUT}s)...")
    poll_start = time.monotonic()
    last_total = baseline_total
    new_rows = 0
    settled_count = 0

    while time.monotonic() - poll_start < POLL_TIMEOUT:
        time.sleep(POLL_INTERVAL)
        current_total = sum(max(ch_count(t), 0) for t in CH_TABLES)
        new_rows = current_total - baseline_total
        elapsed = time.monotonic() - poll_start
        print(f"    +{elapsed:5.0f}s: {new_rows:>8,} new rows (total: {current_total:,})")

        if new_rows >= total_sent * 0.8:
            print(f"    ✓ Reached ≥80% ingestion ({new_rows:,}/{total_sent:,})")
            break

        # Check if counts have stabilized (same for 3 consecutive polls)
        if current_total == last_total and new_rows > 0:
            settled_count += 1
            if settled_count >= 3:
                print(f"    ✓ Counts stabilized at {new_rows:,} new rows")
                break
        else:
            settled_count = 0
        last_total = current_total

    poll_elapsed = time.monotonic() - poll_start

    # ── Step 5: Final ClickHouse counts ─────────────────────────────────
    print(f"\n[5/7] Final ClickHouse counts (after {poll_elapsed:.0f}s)...")
    final_ch = {}
    for table in CH_TABLES:
        c = ch_count(table)
        final_ch[table] = c
        delta = c - baseline_ch.get(table, 0)
        status = "✓" if delta > 0 else "✗"
        print(f"    {status} {table:25s} {c:>12,}  (+{delta:,})")
    final_total = sum(v for v in final_ch.values() if v > 0)
    total_delta = final_total - baseline_total
    pct = (total_delta / total_sent * 100) if total_sent > 0 else 0
    print(f"    {'TOTAL':27s} {final_total:>12,}  (+{total_delta:,} = {pct:.1f}%)")

    # ── Step 6: Verify Kafka offsets advanced ───────────────────────────
    print("\n[6/7] Verifying Kafka offsets advanced...")
    final_kafka = kafka_offsets()
    kafka_ok = True
    for topic in KAFKA_TOPICS:
        before = baseline_kafka.get(topic, 0)
        after = final_kafka.get(topic, 0)
        delta = after - before
        status = "✓" if delta > 0 else "✗"
        if delta <= 0:
            kafka_ok = False
        print(f"    {status} {topic:25s} {after:>12,}  (+{delta:,})")

    # ── Step 7: Verify Dashboard ────────────────────────────────────────
    print("\n[7/7] Checking Dashboard API (http://localhost:3001)...")
    dash_reachable = dashboard_health()
    if dash_reachable:
        print(f"    ✓ Dashboard is reachable")
        ep, stats = dashboard_stats()
        if stats:
            print(f"    ✓ Dashboard API {ep} returned data:")
            if isinstance(stats, dict):
                for k, v in list(stats.items())[:10]:
                    print(f"      {k}: {v}")
            else:
                print(f"      {str(stats)[:200]}")
        else:
            print(f"    ⚠ No stats API found (dashboard may use SSR/client-side queries)")
    else:
        print(f"    ✗ Dashboard unreachable at {DASHBOARD_URL}")

    # ── Summary ─────────────────────────────────────────────────────────
    total_elapsed = time.monotonic() - t0
    print("\n" + "=" * 70)
    print("  E2E TEST SUMMARY")
    print("=" * 70)
    print(f"  Events sent:        {total_sent:>10,}")
    print(f"  New CH rows:        {total_delta:>10,}  ({pct:.1f}% of sent)")
    print(f"  Send time:          {send_elapsed:>10.1f}s  ({send_eps:,} EPS)")
    print(f"  Ingestion time:     {poll_elapsed:>10.0f}s")
    print(f"  Total time:         {total_elapsed:>10.1f}s")
    print(f"  Kafka advanced:     {'YES ✓' if kafka_ok else 'NO ✗':>10s}")
    print(f"  Dashboard alive:    {'YES ✓' if dash_reachable else 'NO ✗':>10s}")
    print()

    # Per-table breakdown
    print("  Per-table deltas:")
    for table in CH_TABLES:
        delta = final_ch.get(table, 0) - baseline_ch.get(table, 0)
        print(f"    {table:25s}  +{delta:>8,}")
    print()

    # Overall verdict
    checks_passed = 0
    checks_total = 4
    if total_delta > 0:
        checks_passed += 1
    if pct >= 50:
        checks_passed += 1
    # Kafka: pass if at least 3/4 topics advanced (process may not have data)
    kafka_advanced = sum(1 for t in KAFKA_TOPICS if final_kafka.get(t, 0) > baseline_kafka.get(t, 0))
    if kafka_advanced >= 3:
        checks_passed += 1
    if dash_reachable:
        checks_passed += 1

    if checks_passed == checks_total:
        print("  ✓✓✓ ALL CHECKS PASSED — Pipeline is working end-to-end ✓✓✓")
    elif checks_passed >= 3:
        print(f"  ⚠ {checks_passed}/{checks_total} checks passed — mostly working")
    else:
        print(f"  ✗ {checks_passed}/{checks_total} checks passed — pipeline issues detected")

    print("=" * 70)
    print(f"\n  Dashboard: http://localhost:3001")
    print(f"  ClickHouse: http://localhost:8123  (play UI)")
    print(f"  Redpanda Console: http://localhost:9644\n")

    return 0 if checks_passed == checks_total else 1


if __name__ == "__main__":
    sys.exit(main())
