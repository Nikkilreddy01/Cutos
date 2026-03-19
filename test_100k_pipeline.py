#!/usr/bin/env python3
"""
CLIF 100K Real-Log Pipeline Validation Test
=============================================
Sends ~100K real log events through the full pipeline:
  Vector (TCP:9514 + Syslog:1514) → Redpanda → Go Consumer → ClickHouse
  → AI Agents (Triage/Hunter/Verifier) → ClickHouse → Dashboard

Data sources (from agents/Data/Latest_Dataset):
  - SSH.log               → 20K syslog lines → port 1514
  - Linux.log             → 25K syslog lines → port 1514
  - OpenSSH_2k.log        → 2K  syslog lines → port 1514
  - cicids2017_stratified → 30K NDJSON rows  → port 9514
  - csic_database         → 23K NDJSON rows  → port 9514
  Total:                   ~100K events
"""
from __future__ import annotations
import csv, json, os, socket, sys, time
from datetime import datetime, timezone

VECTOR_HOST = "localhost"
TCP_PORT    = 9514
SYSLOG_PORT = 1514
DATA_DIR    = r"c:\CLIF\agents\Data\Latest_Dataset"
TARGET      = 100_000

_UTC = timezone.utc
def _now() -> str:
    return datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ── LOADERS ──────────────────────────────────────────────────────────────────

def load_syslog_lines(max_lines: int) -> list[bytes]:
    """Load raw syslog lines for port 1514."""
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
        print(f"  Loaded {count:>8,} syslog lines from {os.path.basename(fpath)}")
        if len(lines) >= max_lines:
            break
    return lines[:max_lines]


def load_cicids(max_rows: int) -> list[bytes]:
    """Load CICIDS2017 CSV as NDJSON for port 9514."""
    fpath = os.path.join(DATA_DIR, "10_IDS_IPS", "cicids2017_stratified.csv")
    if not os.path.exists(fpath):
        print(f"  [WARN] Missing: {fpath}")
        return []
    rows: list[bytes] = []
    with open(fpath, "r", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if i >= max_rows:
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
    print(f"  Loaded {len(rows):>8,} NDJSON rows from cicids2017_stratified.csv")
    return rows


def load_csic(max_rows: int) -> list[bytes]:
    """Load CSIC 2010 web attack data as NDJSON for port 9514."""
    fpath = os.path.join(DATA_DIR, "08_Web_Server", "csic_database.csv")
    if not os.path.exists(fpath):
        print(f"  [WARN] Missing: {fpath}")
        return []
    rows: list[bytes] = []
    with open(fpath, "r", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if i >= max_rows:
                break
            method = row.get("Method", "GET")
            url = row.get("URL", "/")
            classification = row.get("classification", "0")
            host = row.get("host", "localhost")
            is_attack = classification == "1"
            event = {
                "timestamp": _now(),
                "source_dataset": "csic_2010_web",
                "hostname": host or "web-srv-01",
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
    print(f"  Loaded {len(rows):>8,} NDJSON rows from csic_database.csv")
    return rows


# ── SENDERS ──────────────────────────────────────────────────────────────────

def send_batch(host: str, port: int, lines: list[bytes], label: str) -> int:
    """Send all lines to a TCP socket in batches. Returns count sent."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.settimeout(30)
    try:
        sock.connect((host, port))
    except Exception as e:
        print(f"  [ERROR] Connect to {host}:{port} failed: {e}")
        return 0

    sent = 0
    errors = 0
    batch = bytearray()
    BATCH_SIZE = 256 * 1024  # 256KB

    for line in lines:
        batch.extend(line)
        if len(batch) >= BATCH_SIZE:
            try:
                sock.sendall(bytes(batch))
                sent += batch.count(b"\n")
            except Exception as e:
                errors += 1
                if errors > 3:
                    print(f"  [{label}] Too many errors, stopping. Last: {e}")
                    break
                # Reconnect
                try:
                    sock.close()
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
                    sock.settimeout(30)
                    sock.connect((host, port))
                except Exception:
                    break
            batch = bytearray()

        # Progress every 10K
        if sent > 0 and sent % 10_000 < 5:
            pass

    # Flush remainder
    if batch:
        try:
            sock.sendall(bytes(batch))
            sent += batch.count(b"\n")
        except Exception:
            errors += 1

    sock.close()
    return sent


# ── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    print()
    print("=" * 62)
    print("  CLIF 100K Real-Log Pipeline Validation Test")
    print("=" * 62)
    print(f"  Vector Host  : {VECTOR_HOST}")
    print(f"  TCP NDJSON   : port {TCP_PORT}")
    print(f"  Syslog TCP   : port {SYSLOG_PORT}")
    print(f"  Target       : ~{TARGET:,} events")
    print(f"  Data Dir     : {DATA_DIR}")
    print("=" * 62)

    # ── Phase 1: Load data ─────────────────────────────────────────────────
    print("\n[1/3] Loading real log data...\n")

    syslog_lines = load_syslog_lines(47_000)   # ~47K syslog events
    ndjson_cicids = load_cicids(30_000)         # ~30K IDS events
    ndjson_csic = load_csic(23_000)             # ~23K web events

    total_loaded = len(syslog_lines) + len(ndjson_cicids) + len(ndjson_csic)
    syslog_mb = sum(len(l) for l in syslog_lines) / 1024 / 1024
    ndjson_mb = sum(len(l) for l in ndjson_cicids + ndjson_csic) / 1024 / 1024

    print(f"\n  Syslog pool  : {len(syslog_lines):>8,} events ({syslog_mb:.1f} MB)")
    print(f"  NDJSON pool  : {len(ndjson_cicids) + len(ndjson_csic):>8,} events ({ndjson_mb:.1f} MB)")
    print(f"  Total loaded : {total_loaded:>8,} events")

    if total_loaded == 0:
        print("\n[ERROR] No data loaded!")
        sys.exit(1)

    # ── Phase 2: Send events ───────────────────────────────────────────────
    print(f"\n[2/3] Sending {total_loaded:,} events through Vector...\n")
    t0 = time.monotonic()

    # Send syslog first
    print(f"  Sending {len(syslog_lines):,} syslog events to :{SYSLOG_PORT}...")
    syslog_sent = send_batch(VECTOR_HOST, SYSLOG_PORT, syslog_lines, "Syslog")
    t1 = time.monotonic()
    print(f"  -> Sent {syslog_sent:,} syslog events in {t1-t0:.1f}s")

    # Send NDJSON (CICIDS + CSIC)
    all_ndjson = ndjson_cicids + ndjson_csic
    print(f"\n  Sending {len(all_ndjson):,} NDJSON events to :{TCP_PORT}...")
    ndjson_sent = send_batch(VECTOR_HOST, TCP_PORT, all_ndjson, "NDJSON")
    t2 = time.monotonic()
    print(f"  -> Sent {ndjson_sent:,} NDJSON events in {t2-t1:.1f}s")

    total_sent = syslog_sent + ndjson_sent
    elapsed = t2 - t0
    eps = int(total_sent / elapsed) if elapsed > 0 else 0

    # ── Phase 3: Summary ───────────────────────────────────────────────────
    print(f"\n{'=' * 62}")
    print(f"  INJECTION COMPLETE")
    print(f"{'=' * 62}")
    print(f"  Total Sent   : {total_sent:>10,} events")
    print(f"  Syslog       : {syslog_sent:>10,} events (SSH + Linux auth)")
    print(f"  NDJSON       : {ndjson_sent:>10,} events (CICIDS2017 + CSIC web)")
    print(f"  Duration     : {elapsed:>10.1f} seconds")
    print(f"  Avg EPS      : {eps:>10,}")
    print(f"{'=' * 62}")
    print(f"\n  Pipeline: Vector -> Redpanda -> Go Consumer -> ClickHouse")
    print(f"  Wait ~30-60s for ClickHouse ingestion + AI agent processing.")
    print(f"  Then check counts with:")
    print(f"    docker exec clif-clickhouse01 clickhouse-client \\")
    print(f"      -u clif_admin --password 'Cl1f_Ch@ngeM3_2026!' \\")
    print(f"      -d clif_logs -q 'SELECT count() FROM security_events'")
    print()


if __name__ == "__main__":
    main()
