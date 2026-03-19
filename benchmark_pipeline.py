#!/usr/bin/env python3
"""
CLIF Pipeline — Comprehensive Performance Benchmark
=====================================================
Tests the FULL pipeline end-to-end:

  Vector → Redpanda → Go Consumer → ClickHouse
    → Triage (×4) → ClickHouse
    → Hunter (×2) → ClickHouse
    → Verifier → ClickHouse
    → Merkle (chain-of-custody)
    → LanceDB (semantic embeddings)
    → Dashboard API

Measures:
  1. Injection EPS (Vector ingest)
  2. ClickHouse ingestion rate
  3. Triage scoring EPS (per-instance + aggregate)
  4. Triage batch latency (avg, p95)
  5. Hunter investigation throughput
  6. End-to-end latency (inject → triage scored)
  7. Data loss (injected vs stored vs scored)
  8. Action distribution (discard/monitor/escalate)
  9. Score distribution
  10. Chain-of-custody (evidence_anchors)
  11. LanceDB embedding stats
  12. Dashboard API responsiveness
"""
from __future__ import annotations
import csv, json, os, socket, sys, time, threading, statistics
from datetime import datetime, timezone
from urllib.request import urlopen, Request
from urllib.error import URLError

# ── Configuration ────────────────────────────────────────────────────────────
VECTOR_HOST    = "localhost"
TCP_PORT       = 9514
SYSLOG_PORT    = 1514
DATA_DIR       = r"c:\CLIF\agents\Data\Latest_Dataset"
PC2_HOST       = "10.52.166.71"

# ClickHouse
CH_HOST        = "localhost"
CH_PORT        = 9000
CH_USER        = "clif_admin"
CH_PASS        = "Cl1f_Ch@ngeM3_2026!"
CH_DB          = "clif_logs"

# Load targets — scale up for sustained test
SYSLOG_TARGET  = 47_000    # SSH + Linux + OpenSSH
NDJSON_TARGET  = 53_000    # CICIDS + CSIC
TOTAL_TARGET   = SYSLOG_TARGET + NDJSON_TARGET  # 100K

# Polling
POLL_INTERVAL  = 5         # seconds between polling
MAX_WAIT       = 600       # max seconds to wait for processing

_UTC = timezone.utc
def _now() -> str:
    return datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")

# ── ClickHouse helper (via docker exec) ─────────────────────────────────────
import subprocess

def ch_query(sql: str) -> str:
    """Run a ClickHouse query and return stdout."""
    cmd = [
        "docker", "exec", "clif-clickhouse01",
        "clickhouse-client",
        "-u", CH_USER,
        "--password", CH_PASS,
        "-d", CH_DB,
        "-q", sql,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return result.stdout.strip()

def ch_count(table: str) -> int:
    """Get row count for a table (with retry)."""
    for _ in range(3):
        try:
            return int(ch_query(f"SELECT count() FROM {table}"))
        except (ValueError, subprocess.TimeoutExpired):
            import time as _time
            _time.sleep(2)
    return -1

# ── HTTP helper ──────────────────────────────────────────────────────────────
def http_get(url: str, timeout: float = 10) -> dict | None:
    """GET JSON from URL."""
    try:
        req = Request(url)
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except Exception:
        return None

def http_get_text(url: str, timeout: float = 10) -> str | None:
    """GET raw text from URL."""
    try:
        req = Request(url)
        with urlopen(req, timeout=timeout) as resp:
            return resp.read().decode()
    except Exception:
        return None

# ── Data loaders (same as test_100k_pipeline.py) ────────────────────────────
def load_syslog_lines() -> list[bytes]:
    files = [
        (os.path.join(DATA_DIR, "01_Syslog", "SSH.log"), 20_000),
        (os.path.join(DATA_DIR, "01_Syslog", "Linux.log"), 25_000),
        (os.path.join(DATA_DIR, "01_Syslog", "OpenSSH_2k.log"), 2_000),
    ]
    lines: list[bytes] = []
    for fpath, limit in files:
        if not os.path.exists(fpath):
            print(f"  [WARN] Missing: {fpath}")
            continue
        count = 0
        with open(fpath, "r", errors="replace") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                if raw.startswith("<"):
                    lines.append(raw.encode("utf-8", errors="replace") + b"\n")
                else:
                    lines.append(b"<34>" + raw.encode("utf-8", errors="replace") + b"\n")
                count += 1
                if count >= limit:
                    break
        print(f"    {count:>8,} lines from {os.path.basename(fpath)}")
    return lines

def load_ndjson_rows() -> list[bytes]:
    rows: list[bytes] = []
    # CICIDS2017
    fpath = os.path.join(DATA_DIR, "10_IDS_IPS", "cicids2017_stratified.csv")
    if os.path.exists(fpath):
        with open(fpath, "r", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader):
                if i >= 30_000:
                    break
                label = row.get("Label", "BENIGN")
                attack_type = row.get("attack_type", "BENIGN")
                event = {
                    "timestamp": _now(),
                    "source_dataset": "cicids2017",
                    "hostname": f"ids-sensor-{i % 5:02d}",
                    "clif_event_type": "security" if label != "BENIGN" else "network",
                    "dst_port": row.get("Destination Port", "0"),
                    "flow_duration": row.get("Flow Duration", "0"),
                    "fwd_packets": row.get("Total Fwd Packets", "0"),
                    "bwd_packets": row.get("Total Backward Packets", "0"),
                    "label": label,
                    "attack_type": attack_type,
                    "message": f"IDS flow: dst_port={row.get('Destination Port','?')} label={label} type={attack_type}",
                }
                if label != "BENIGN":
                    event["severity"] = 4
                    event["category"] = "intrusion"
                    event["mitre_tactic"] = "initial-access"
                rows.append((json.dumps(event) + "\n").encode())
        print(f"    {min(30_000, len(rows)):>8,} rows from cicids2017_stratified.csv")

    # CSIC
    fpath = os.path.join(DATA_DIR, "08_Web_Server", "csic_database.csv")
    if os.path.exists(fpath):
        csic_count = 0
        with open(fpath, "r", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader):
                if i >= 23_000:
                    break
                method = row.get("Method", "GET")
                url = row.get("URL", "/")
                classification = row.get("classification", "0")
                is_attack = classification == "1"
                event = {
                    "timestamp": _now(),
                    "source_dataset": "csic_2010_web",
                    "hostname": row.get("host", "web-srv-01") or "web-srv-01",
                    "method": method,
                    "url": url,
                    "clif_event_type": "security" if is_attack else "raw",
                    "message": f"{method} {url} - classification={classification}",
                }
                if is_attack:
                    event["severity"] = 5
                    event["category"] = "web-attack"
                    event["attack_cat"] = "web-attack"
                    event["mitre_tactic"] = "initial-access"
                    event["mitre_technique"] = "T1190"
                rows.append((json.dumps(event) + "\n").encode())
                csic_count += 1
        print(f"    {csic_count:>8,} rows from csic_database.csv")
    return rows

# ── Sender ───────────────────────────────────────────────────────────────────
def send_tcp(host: str, port: int, lines: list[bytes], label: str) -> tuple[int, float]:
    """Send lines via TCP. Returns (count_sent, elapsed_seconds)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.settimeout(30)
    sock.connect((host, port))

    t0 = time.monotonic()
    batch = bytearray()
    sent = 0
    CHUNK = 256 * 1024

    for line in lines:
        batch.extend(line)
        if len(batch) >= CHUNK:
            sock.sendall(bytes(batch))
            sent += batch.count(b"\n")
            batch = bytearray()
    if batch:
        sock.sendall(bytes(batch))
        sent += batch.count(b"\n")

    elapsed = time.monotonic() - t0
    sock.close()
    return sent, elapsed

# ── Triage health poller ─────────────────────────────────────────────────────
def get_triage_health() -> list[dict]:
    """Get health from all 4 triage instances via PC2."""
    results = []
    for port in (8300, 8301, 8302, 8303):
        data = http_get(f"http://{PC2_HOST}:{port}/health", timeout=5)
        if data:
            results.append({"port": port, **data})
    return results

def get_hunter_health() -> list[dict]:
    results = []
    for port in (8400, 8401):
        data = http_get(f"http://{PC2_HOST}:{port}/health", timeout=5)
        if data:
            results.append({"port": port, **data})
    return results

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN BENCHMARK
# ══════════════════════════════════════════════════════════════════════════════
def main():
    print()
    print("=" * 72)
    print("  CLIF PIPELINE — COMPREHENSIVE PERFORMANCE BENCHMARK")
    print("=" * 72)
    print(f"  Start Time     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Target Events  : {TOTAL_TARGET:,}")
    print(f"  Vector (TCP)   : {VECTOR_HOST}:{TCP_PORT} / :{SYSLOG_PORT}")
    print(f"  PC2 (AI)       : {PC2_HOST}")
    print("=" * 72)

    results = {}

    # ── Phase 0: Pre-flight checks ──────────────────────────────────────
    print(f"\n[{_ts()}] Phase 0: Pre-flight checks")

    ch_ok = ch_count("security_events")
    if ch_ok < 0:
        print("  [FATAL] ClickHouse unreachable")
        sys.exit(1)
    print(f"  ClickHouse : OK (security_events={ch_ok})")

    triage_health = get_triage_health()
    print(f"  Triage     : {len(triage_health)}/4 instances responding")
    for h in triage_health:
        print(f"    :{h['port']} events_processed={h.get('events_processed', '?')}")

    hunter_health = get_hunter_health()
    print(f"  Hunter     : {len(hunter_health)}/2 instances responding")

    lance = http_get(f"http://{PC2_HOST}:8100/stats")
    print(f"  LanceDB    : {'OK' if lance else 'UNREACHABLE'}")

    dash = http_get_text("http://localhost:3001/api/metrics?range=1h")
    print(f"  Dashboard  : {'OK' if dash else 'UNREACHABLE'}")

    # Baseline counts
    baseline = {
        "security_events": ch_count("security_events"),
        "network_events": ch_count("network_events"),
        "raw_logs": ch_count("raw_logs"),
        "process_events": ch_count("process_events"),
        "triage_scores": ch_count("triage_scores"),
        "hunter_investigations": ch_count("hunter_investigations"),
        "verifier_results": ch_count("verifier_results"),
        "evidence_anchors": ch_count("evidence_anchors"),
        "dead_letter_events": ch_count("dead_letter_events"),
    }
    print(f"\n  Baseline counts (should be 0 after clean):")
    for table, cnt in baseline.items():
        flag = " ✓" if cnt == 0 else f" ⚠ ({cnt} existing)"
        print(f"    {table:30s}: {cnt:>10,}{flag}")

    # ── Phase 1: Load data ──────────────────────────────────────────────
    print(f"\n[{_ts()}] Phase 1: Loading real log data")

    syslog_lines = load_syslog_lines()
    ndjson_rows  = load_ndjson_rows()

    syslog_bytes = sum(len(l) for l in syslog_lines)
    ndjson_bytes = sum(len(r) for r in ndjson_rows)
    total_events = len(syslog_lines) + len(ndjson_rows)

    print(f"\n  Syslog : {len(syslog_lines):>8,} events ({syslog_bytes/1024/1024:.1f} MB)")
    print(f"  NDJSON : {len(ndjson_rows):>8,} events ({ndjson_bytes/1024/1024:.1f} MB)")
    print(f"  Total  : {total_events:>8,} events ({(syslog_bytes+ndjson_bytes)/1024/1024:.1f} MB)")

    results["total_injected"] = total_events

    # ── Phase 2: Inject ─────────────────────────────────────────────────
    print(f"\n[{_ts()}] Phase 2: Injecting {total_events:,} events into Vector")
    inject_start = time.monotonic()

    # Send syslog and NDJSON in parallel threads
    syslog_result = [0, 0.0]
    ndjson_result = [0, 0.0]

    def _send_syslog():
        cnt, t = send_tcp(VECTOR_HOST, SYSLOG_PORT, syslog_lines, "syslog")
        syslog_result[0], syslog_result[1] = cnt, t

    def _send_ndjson():
        cnt, t = send_tcp(VECTOR_HOST, TCP_PORT, ndjson_rows, "ndjson")
        ndjson_result[0], ndjson_result[1] = cnt, t

    t_sys = threading.Thread(target=_send_syslog)
    t_ndj = threading.Thread(target=_send_ndjson)
    t_sys.start()
    t_ndj.start()
    t_sys.join()
    t_ndj.join()

    inject_elapsed = time.monotonic() - inject_start
    total_sent = syslog_result[0] + ndjson_result[0]

    results["injection_eps"] = total_sent / max(inject_elapsed, 0.001)
    results["injection_elapsed_s"] = round(inject_elapsed, 2)
    results["syslog_sent"] = syslog_result[0]
    results["ndjson_sent"] = ndjson_result[0]
    results["total_sent"] = total_sent

    print(f"  Syslog : {syslog_result[0]:>8,} sent in {syslog_result[1]:.2f}s")
    print(f"  NDJSON : {ndjson_result[0]:>8,} sent in {ndjson_result[1]:.2f}s")
    print(f"  Total  : {total_sent:>8,} sent in {inject_elapsed:.2f}s")
    print(f"  Injection EPS : {results['injection_eps']:,.0f}")

    # ── Phase 3: Wait for ClickHouse ingestion ──────────────────────────
    print(f"\n[{_ts()}] Phase 3: Waiting for ClickHouse ingestion...")

    ch_target = total_sent
    ch_start = time.monotonic()
    ch_ingested = 0
    ch_history = []

    stall_count = 0
    last_ch_ingested = 0
    while time.monotonic() - ch_start < MAX_WAIT:
        sec_c = ch_count("security_events") - baseline["security_events"]
        net_c = ch_count("network_events") - baseline["network_events"]
        raw_c = ch_count("raw_logs") - baseline["raw_logs"]
        proc_c = ch_count("process_events") - baseline["process_events"]
        dead_c = ch_count("dead_letter_events") - baseline["dead_letter_events"]
        ch_ingested = sec_c + net_c + raw_c + proc_c
        ch_history.append((time.monotonic() - ch_start, ch_ingested))
        pct = ch_ingested / max(ch_target, 1) * 100
        print(f"  [{_ts()}] CH: sec={sec_c:,} net={net_c:,} raw={raw_c:,} proc={proc_c:,} dead={dead_c:,} total={ch_ingested:,} ({pct:.0f}%)")
        if ch_ingested >= ch_target * 0.995:
            break
        # Break if count hasn't changed for 10 consecutive polls (50s stall)
        if ch_ingested == last_ch_ingested and ch_ingested > 0:
            stall_count += 1
            if stall_count >= 10:
                print(f"  [INFO] Ingestion stalled at {ch_ingested:,} for {stall_count * POLL_INTERVAL}s — proceeding")
                break
        else:
            stall_count = 0
        last_ch_ingested = ch_ingested
        time.sleep(POLL_INTERVAL)

    # Grace period: wait 10s and re-count to capture any final in-flight data
    print(f"  [{_ts()}] Grace period (10s) for in-flight events...")
    time.sleep(10)
    sec_c = ch_count("security_events") - baseline["security_events"]
    net_c = ch_count("network_events") - baseline["network_events"]
    raw_c = ch_count("raw_logs") - baseline["raw_logs"]
    proc_c = ch_count("process_events") - baseline["process_events"]
    ch_ingested = sec_c + net_c + raw_c + proc_c
    print(f"  [{_ts()}] CH final: sec={sec_c:,} net={net_c:,} raw={raw_c:,} proc={proc_c:,} total={ch_ingested:,}")

    ch_elapsed = time.monotonic() - ch_start
    results["ch_ingestion_elapsed_s"] = round(ch_elapsed, 2)
    results["ch_total_ingested"] = ch_ingested
    results["ch_ingestion_eps"] = ch_ingested / max(ch_elapsed, 0.001)
    results["ch_security_events"] = ch_count("security_events") - baseline["security_events"]
    results["ch_network_events"] = ch_count("network_events") - baseline["network_events"]
    results["ch_raw_logs"] = ch_count("raw_logs") - baseline["raw_logs"]
    results["ch_process_events"] = ch_count("process_events") - baseline["process_events"]
    results["ch_dead_letter"] = ch_count("dead_letter_events") - baseline["dead_letter_events"]

    # Data loss at ingestion stage
    ch_total_with_dead = ch_ingested + results["ch_dead_letter"]
    results["ingestion_loss_pct"] = round((1 - ch_total_with_dead / max(total_sent, 1)) * 100, 3)

    print(f"\n  ClickHouse Ingestion:")
    print(f"    Total ingested  : {ch_ingested:>10,}")
    print(f"    Dead letter     : {results['ch_dead_letter']:>10,}")
    print(f"    Ingestion EPS   : {results['ch_ingestion_eps']:>10,.0f}")
    print(f"    Elapsed         : {ch_elapsed:>10.1f}s")
    print(f"    Data loss       : {results['ingestion_loss_pct']}%")

    # ── Phase 4: Wait for Triage scoring ────────────────────────────────
    print(f"\n[{_ts()}] Phase 4: Waiting for Triage scoring...")

    triage_start = time.monotonic()
    triage_target = ch_ingested  # All ingested events should be scored
    scored = 0
    triage_snapshots = []

    triage_stall = 0
    last_scored = 0
    while time.monotonic() - triage_start < MAX_WAIT:
        scored = ch_count("triage_scores") - baseline["triage_scores"]
        healths = get_triage_health()
        total_processed = sum(h.get("events_processed", 0) for h in healths)
        avg_batch_ms = [h.get("avg_batch_time_ms", 0) for h in healths if h.get("avg_batch_time_ms", 0) > 0]
        avg_ms_str = f"{statistics.mean(avg_batch_ms):.0f}" if avg_batch_ms else "?"
        triage_snapshots.append({
            "t": time.monotonic() - triage_start,
            "scored": scored,
            "processed": total_processed,
            "healths": healths,
        })
        pct = scored / max(triage_target, 1) * 100
        print(f"  [{_ts()}] Scored: {scored:,}/{triage_target:,} ({pct:.0f}%) | Triage processed: {total_processed:,} | avg_batch: {avg_ms_str}ms")
        if scored >= triage_target * 0.995:  # 99.5% threshold
            break
        # Break if scored count stalled for 10 consecutive polls (50s)
        if scored == last_scored and scored > 0:
            triage_stall += 1
            if triage_stall >= 10:
                print(f"  [INFO] Triage scoring stalled at {scored:,} for {triage_stall * POLL_INTERVAL}s — proceeding")
                break
        else:
            triage_stall = 0
        last_scored = scored
        time.sleep(POLL_INTERVAL)

    triage_elapsed = time.monotonic() - triage_start
    results["triage_elapsed_s"] = round(triage_elapsed, 2)
    results["triage_scored"] = scored
    results["triage_eps"] = scored / max(triage_elapsed, 0.001)

    # Per-instance stats
    final_healths = get_triage_health()
    results["triage_instances"] = []
    for h in final_healths:
        inst = {
            "port": h["port"],
            "events_processed": h.get("events_processed", 0),
            "batches": h.get("batches_processed", 0),
            "avg_batch_ms": round(h.get("avg_batch_time_ms", 0), 1),
        }
        if inst["batches"] > 0 and inst["avg_batch_ms"] > 0:
            inst["instance_eps"] = round(inst["events_processed"] / (inst["batches"] * inst["avg_batch_ms"] / 1000), 0)
        results["triage_instances"].append(inst)

    results["triage_loss_pct"] = round((1 - scored / max(ch_ingested, 1)) * 100, 3)

    print(f"\n  Triage Results:")
    print(f"    Scored          : {scored:>10,}")
    print(f"    Triage EPS      : {results['triage_eps']:>10,.0f}")
    print(f"    Elapsed         : {triage_elapsed:>10.1f}s")
    print(f"    Scoring loss    : {results['triage_loss_pct']}%")
    print(f"\n  Per-Instance:")
    for inst in results["triage_instances"]:
        print(f"    :{inst['port']} — {inst['events_processed']:,} events, {inst['batches']} batches, avg {inst['avg_batch_ms']}ms/batch, ~{inst.get('instance_eps', '?')} EPS")

    # ── Phase 5: Score distribution & action breakdown ──────────────────
    print(f"\n[{_ts()}] Phase 5: Score distribution & action analysis")

    action_raw = ch_query("SELECT action, count() FROM triage_scores GROUP BY action ORDER BY action")
    results["actions"] = {}
    for line in action_raw.strip().split("\n"):
        if line.strip():
            parts = line.split("\t")
            if len(parts) == 2:
                results["actions"][parts[0]] = int(parts[1])

    score_raw = ch_query("SELECT round(combined_score, 1) as b, count() FROM triage_scores GROUP BY b ORDER BY b")
    results["score_distribution"] = {}
    for line in score_raw.strip().split("\n"):
        if line.strip():
            parts = line.split("\t")
            if len(parts) == 2:
                results["score_distribution"][parts[0]] = int(parts[1])

    print(f"\n  Action Distribution:")
    for action, cnt in sorted(results["actions"].items()):
        pct = cnt / max(scored, 1) * 100
        print(f"    {action:10s}: {cnt:>10,} ({pct:.1f}%)")

    print(f"\n  Combined Score Distribution:")
    for bucket, cnt in sorted(results["score_distribution"].items()):
        bar = "█" * int(cnt / max(scored, 1) * 50)
        print(f"    {bucket:>4s}: {cnt:>8,} {bar}")

    # ── Phase 6: Hunter investigations ──────────────────────────────────
    print(f"\n[{_ts()}] Phase 6: Hunter investigation check")

    # Give hunter some time to process escalated events
    escalated = results["actions"].get("escalate", 0)
    if escalated > 0:
        print(f"  Waiting 30s for Hunter to process {escalated:,} escalated events...")
        time.sleep(30)

    hunter_inv = ch_count("hunter_investigations") - baseline["hunter_investigations"]
    hunter_healths = get_hunter_health()
    results["hunter_investigations"] = hunter_inv
    results["hunter_instances"] = []
    for h in hunter_healths:
        results["hunter_instances"].append({
            "port": h["port"],
            "events_processed": h.get("events_processed", h.get("investigations_completed", 0)),
        })

    print(f"  Hunter investigations : {hunter_inv:,}")
    for h in hunter_healths:
        print(f"    :{h['port']} — {json.dumps({k: v for k, v in h.items() if k != 'port'}, indent=None)}")

    # ── Phase 7: Verifier results ───────────────────────────────────────
    print(f"\n[{_ts()}] Phase 7: Verifier check")
    verifier_count = ch_count("verifier_results") - baseline["verifier_results"]
    results["verifier_results"] = verifier_count

    verifier_health = http_get(f"http://{PC2_HOST}:8500/health")
    print(f"  Verifier results  : {verifier_count:,}")
    print(f"  Verifier health   : {verifier_health if verifier_health else 'UNREACHABLE'}")

    # ── Phase 8: Chain of Custody ───────────────────────────────────────
    print(f"\n[{_ts()}] Phase 8: Chain of Custody (Merkle anchors)")
    evidence_count = ch_count("evidence_anchors") - baseline["evidence_anchors"]
    results["evidence_anchors"] = evidence_count

    if evidence_count > 0:
        evidence_raw = ch_query(
            "SELECT table_name, count(), sum(event_count) "
            "FROM evidence_anchors GROUP BY table_name ORDER BY table_name"
        )
        print(f"  Evidence anchors  : {evidence_count:,}")
        for line in evidence_raw.strip().split("\n"):
            if line.strip():
                print(f"    {line}")
    else:
        print(f"  Evidence anchors  : {evidence_count} (merkle may not have run yet)")

    # ── Phase 9: LanceDB stats ──────────────────────────────────────────
    print(f"\n[{_ts()}] Phase 9: LanceDB embedding stats")
    lance_stats = http_get(f"http://{PC2_HOST}:8100/stats")
    lance_tables = http_get(f"http://{PC2_HOST}:8100/tables")
    results["lancedb_stats"] = lance_stats
    results["lancedb_tables"] = lance_tables

    if lance_stats:
        print(f"  Total embeddings  : {lance_stats.get('total_embeddings', '?')}")
        print(f"  Total searches    : {lance_stats.get('total_searches', '?')}")
    if lance_tables:
        for tbl in lance_tables if isinstance(lance_tables, list) else lance_tables.get("tables", []):
            if isinstance(tbl, dict):
                print(f"    {tbl.get('name', '?'):30s}: {tbl.get('rows', '?'):,} rows")

    # ── Phase 10: Dashboard API checks ──────────────────────────────────
    print(f"\n[{_ts()}] Phase 10: Dashboard API responsiveness")

    api_base = "http://localhost:3001/api"
    api_endpoints = [
        ("metrics?range=1h", "Dashboard KPIs"),
        ("alerts", "Alerts"),
        ("investigations", "Investigations"),
        ("evidence/chain", "Chain of Custody"),
        ("lancedb", "LanceDB Status"),
    ]

    results["dashboard_api"] = {}
    for endpoint, label in api_endpoints:
        t0 = time.monotonic()
        resp = http_get_text(f"{api_base}/{endpoint}", timeout=15)
        latency_ms = (time.monotonic() - t0) * 1000
        ok = resp is not None and len(resp) > 2
        results["dashboard_api"][label] = {
            "ok": ok,
            "latency_ms": round(latency_ms, 1),
            "size_bytes": len(resp) if resp else 0,
        }
        status = "✓" if ok else "✗"
        print(f"  {status} {label:25s}: {latency_ms:>7.1f}ms ({len(resp) if resp else 0} bytes)")

    # ── Phase 11: End-to-end summary ────────────────────────────────────
    total_elapsed = time.monotonic() - inject_start

    results["end_to_end_elapsed_s"] = round(total_elapsed, 2)
    results["end_to_end_eps"] = round(scored / max(total_elapsed, 0.001), 0)

    print()
    print("=" * 72)
    print("  BENCHMARK RESULTS SUMMARY")
    print("=" * 72)
    print()
    print(f"  ┌─────────────────────────────────┬──────────────────────┐")
    print(f"  │ Metric                          │ Value                │")
    print(f"  ├─────────────────────────────────┼──────────────────────┤")
    print(f"  │ Events Injected                 │ {total_sent:>18,}  │")
    print(f"  │ Injection EPS                   │ {results['injection_eps']:>18,.0f}  │")
    print(f"  │ CH Ingested                     │ {ch_ingested:>18,}  │")
    print(f"  │ CH Ingestion EPS                │ {results['ch_ingestion_eps']:>18,.0f}  │")
    print(f"  │ Ingestion Data Loss             │ {results['ingestion_loss_pct']:>17}%  │")
    print(f"  │ Triage Scored                   │ {scored:>18,}  │")
    print(f"  │ Triage Aggregate EPS            │ {results['triage_eps']:>18,.0f}  │")
    print(f"  │ Triage Scoring Loss             │ {results['triage_loss_pct']:>17}%  │")

    # Per-instance EPS
    for inst in results.get("triage_instances", []):
        port = inst["port"]
        ieps = inst.get("instance_eps", "?")
        print(f"  │   Triage :{port} EPS              │ {ieps:>18}  │")
        print(f"  │   Triage :{port} avg batch ms     │ {inst['avg_batch_ms']:>18}  │")

    print(f"  │ Hunter Investigations           │ {hunter_inv:>18,}  │")
    print(f"  │ Verifier Results                │ {verifier_count:>18,}  │")
    print(f"  │ Evidence Anchors (Merkle)       │ {evidence_count:>18,}  │")
    print(f"  │ LanceDB Embeddings              │ {lance_stats.get('total_embeddings', '?') if lance_stats else 'N/A':>18}  │")

    # Action distribution
    for action in ["discard", "monitor", "escalate"]:
        cnt = results["actions"].get(action, 0)
        pct = cnt / max(scored, 1) * 100
        print(f"  │ Action: {action:8s}               │ {cnt:>10,} ({pct:4.1f}%)  │")

    print(f"  │ End-to-End Elapsed              │ {total_elapsed:>16.1f}s  │")
    print(f"  │ End-to-End EPS (inject→scored)  │ {results['end_to_end_eps']:>18,.0f}  │")
    print(f"  └─────────────────────────────────┴──────────────────────┘")

    # Dashboard API table
    print(f"\n  Dashboard API:")
    for label, data in results["dashboard_api"].items():
        s = "✓" if data["ok"] else "✗"
        print(f"    {s} {label:25s}: {data['latency_ms']:>7.1f}ms")

    # ── Save results to JSON ────────────────────────────────────────────
    out_file = "benchmark_results.json"
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n  Full results saved to: {out_file}")

    print()
    print("=" * 72)
    print(f"  BENCHMARK COMPLETE — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 72)
    print()


if __name__ == "__main__":
    main()
