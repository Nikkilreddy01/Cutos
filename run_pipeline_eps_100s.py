#!/usr/bin/env python3
"""
CLIF Pipeline EPS Test — Vector → Redpanda → Consumer → ClickHouse
====================================================================
Sends logs at max speed for 100+ seconds while polling ClickHouse
row counts to measure actual end-to-end ingestion EPS.

Measures:
  1. Injection EPS  — events pushed into Vector per second
  2. Ingestion EPS  — rows appearing in ClickHouse per second
  3. Data loss       — injected vs ingested

Usage:
    python run_pipeline_eps_100s.py
    python run_pipeline_eps_100s.py --duration 120 --workers 8
"""

from __future__ import annotations

import argparse
import random
import signal
import socket
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from threading import Event, Thread, Lock

# Fix Windows cp1252 encoding for box-drawing characters
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

try:
    import orjson
    def _fast_dumps(obj: dict) -> bytes:
        return orjson.dumps(obj) + b"\n"
except ImportError:
    import json
    def _fast_dumps(obj: dict) -> bytes:
        return (json.dumps(obj) + "\n").encode()

# ── CLI ──────────────────────────────────────────────────────────────────────
parser = argparse.ArgumentParser(description="CLIF Pipeline EPS Test (100s+)")
parser.add_argument("--vector-host", default="localhost")
parser.add_argument("--tcp-port",    type=int, default=9514)
parser.add_argument("--syslog-port", type=int, default=1514)
parser.add_argument("--duration",    type=int, default=120, help="Seconds (default 120)")
parser.add_argument("--workers",     type=int, default=6,   help="NDJSON TCP workers")
parser.add_argument("--syslog-workers", type=int, default=2, help="Syslog TCP workers")
parser.add_argument("--ch-host",     default="localhost")
parser.add_argument("--ch-port",     type=int, default=8123)
parser.add_argument("--ch-user",     default="clif_admin")
parser.add_argument("--ch-pass",     default="Cl1f_Ch@ngeM3_2026!")
parser.add_argument("--ch-db",       default="clif_logs")
parser.add_argument("--poll-interval", type=int, default=5, help="CH poll interval secs")
parser.add_argument("--drain-wait",  type=int, default=30,  help="Post-send drain wait secs")
args = parser.parse_args()

# ── Graceful shutdown ────────────────────────────────────────────────────────
_stop = Event()
def _sigint(sig, frame):
    print("\n[!] Ctrl+C — stopping…")
    _stop.set()
signal.signal(signal.SIGINT, _sigint)

# ── Pre-computed data pools ─────────────────────────────────────────────────
_IPS    = tuple(f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(500))
_HOSTS  = tuple(f"WS-{i:04d}" for i in range(20))
_USERS  = tuple(f"user_{i:03d}" for i in range(50))
_BINARIES = ("/usr/bin/sshd", "/usr/bin/sudo", "/usr/sbin/cron", "/usr/bin/bash",
             "/usr/bin/python3", "/usr/sbin/nginx", "/usr/bin/curl", "/usr/bin/wget",
             "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\powershell.exe")
_PORTS  = (22, 80, 443, 8080, 53, 3306, 5432, 6379, 9092, 445, 3389, 8443)
_PROTOS = ("TCP", "TCP", "TCP", "UDP", "UDP")
_DIRS   = ("inbound", "outbound")
_GEOS   = ("US", "US", "US", "CN", "RU", "DE", "GB", "IN", "BR", "")
_SOURCES = ("sshd", "auditd", "kernel", "sudo", "nginx", "sysmon", "firewall")
_DNS    = tuple(f"{''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=random.randint(4,10)))}.{'com' if random.random()<0.5 else 'net'}" for _ in range(100))
_UTC    = timezone.utc
_MONTHS = ("Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec")

def _now_iso():
    return datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
def _now_syslog():
    n = datetime.now(_UTC)
    return f"{_MONTHS[n.month-1]} {n.day:2d} {n.strftime('%H:%M:%S')}"

# ── Syslog templates ────────────────────────────────────────────────────────
_SYSLOG_TEMPLATES = (
    "<34>{ts} {host} sshd[{pid}]: Failed password for {user} from {ip} port {sport} ssh2",
    "<38>{ts} {host} sshd[{pid}]: Accepted publickey for {user} from {ip} port {sport} ssh2",
    "<85>{ts} {host} sudo[{pid}]:   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/apt update",
    "<134>{ts} {host} kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:00:00:00:00:00 SRC={ip} DST={ip2} LEN=52 TTL=128 DF PROTO=TCP SPT={sport} DPT={dport}",
    "<33>{ts} {host} edr-agent[{pid}]: malware detected: trojan.gen.2 PID={pid2} binary=/tmp/.hidden/payload user={user}",
    "<33>{ts} {host} snort[{pid}]: [1:2001219:20] ET SCAN Potential SSH Scan {ip} -> {ip2}",
    "<30>{ts} {host} cron[{pid}]: ({user}) CMD (/usr/local/bin/backup.sh)",
    "<30>{ts} {host} systemd[1]: Started Daily apt download activities.",
)

def _gen_syslog() -> bytes:
    tmpl = random.choice(_SYSLOG_TEMPLATES)
    msg = tmpl.format(ts=_now_syslog(), host=random.choice(_HOSTS), user=random.choice(_USERS),
                      ip=random.choice(_IPS), ip2=random.choice(_IPS),
                      pid=random.randint(100,65535), pid2=random.randint(100,65535),
                      sport=random.randint(1024,65535), dport=random.choice(_PORTS),
                      dns=random.choice(_DNS))
    return (msg + "\n").encode()

# ── NDJSON generators ───────────────────────────────────────────────────────
def _gen_security():
    return {"timestamp": _now_iso(), "hostname": random.choice(_HOSTS), "source": random.choice(_SOURCES),
            "message": f"Failed password for {random.choice(_USERS)} from {random.choice(_IPS)} port {random.randint(1024,65535)} ssh2",
            "level": random.choice(("ERROR","WARNING","CRITICAL"))}

def _gen_process():
    return {"timestamp": _now_iso(), "hostname": random.choice(_HOSTS),
            "pid": random.randint(1,65535), "ppid": random.randint(1,65535),
            "binary_path": random.choice(_BINARIES), "uid": random.randint(0,65534),
            "message": f"Process started: {random.choice(_BINARIES)} pid={random.randint(1,65535)}"}

def _gen_network():
    return {"timestamp": _now_iso(), "hostname": random.choice(_HOSTS),
            "src_ip": random.choice(_IPS), "src_port": random.randint(1024,65535),
            "dst_ip": random.choice(_IPS), "dst_port": random.choice(_PORTS),
            "protocol": random.choice(_PROTOS), "direction": random.choice(_DIRS),
            "bytes_sent": random.randint(64,1048576), "bytes_received": random.randint(64,1048576),
            "message": f"Connection {random.choice(_IPS)}:{random.randint(1024,65535)} -> {random.choice(_IPS)}:{random.choice(_PORTS)}"}

def _gen_raw():
    return {"timestamp": _now_iso(), "hostname": random.choice(_HOSTS),
            "source": random.choice(("cron","systemd","nginx","docker","app-server")),
            "message": f"Started scheduled task backup-daily on {random.choice(_HOSTS)}",
            "level": random.choice(("INFO","INFO","INFO","WARN"))}

_JSON_GEN_FUNCS   = (_gen_security, _gen_process, _gen_network, _gen_raw)
_JSON_GEN_WEIGHTS = (0.25, 0.25, 0.25, 0.25)

# ── Stats ────────────────────────────────────────────────────────────────────
class WorkerStats:
    __slots__ = ("sent", "errors")
    def __init__(self):
        self.sent = 0
        self.errors = 0

_all_stats: list[WorkerStats] = []

# ── Workers ──────────────────────────────────────────────────────────────────
def _tcp_ndjson_worker(wid, host, port):
    stats = WorkerStats(); _all_stats.append(stats)
    sock = None; batch_size = 200; buf = bytearray()
    _choices = random.choices
    pending = None  # bytes to retry on reconnect
    while not _stop.is_set():
        if sock is None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4*1024*1024)
                sock.settimeout(5); sock.connect((host, port))
            except Exception:
                stats.errors += 1; sock = None
                if not _stop.is_set(): time.sleep(1)
                continue
        if pending is None:
            buf.clear()
            for fn in _choices(_JSON_GEN_FUNCS, weights=_JSON_GEN_WEIGHTS, k=batch_size):
                buf.extend(_fast_dumps(fn()))
            pending = bytes(buf)
        try:
            sock.sendall(pending); stats.sent += batch_size; pending = None
        except Exception:
            stats.errors += 1
            try: sock.close()
            except Exception: pass
            sock = None
    if sock:
        try: sock.close()
        except Exception: pass

def _syslog_worker(wid, host, port):
    stats = WorkerStats(); _all_stats.append(stats)
    sock = None; batch_size = 200
    pending = None  # bytes to retry on reconnect
    while not _stop.is_set():
        if sock is None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2*1024*1024)
                sock.settimeout(5); sock.connect((host, port))
            except Exception:
                stats.errors += 1; sock = None
                if not _stop.is_set(): time.sleep(1)
                continue
        if pending is None:
            buf = bytearray()
            for _ in range(batch_size):
                buf.extend(_gen_syslog())
            pending = bytes(buf)
        try:
            sock.sendall(pending); stats.sent += batch_size; pending = None
        except Exception:
            stats.errors += 1
            try: sock.close()
            except Exception: pass
            sock = None
    if sock:
        try: sock.close()
        except Exception: pass

# ── ClickHouse poller ────────────────────────────────────────────────────────
CH_TABLES = ("raw_logs", "security_events", "process_events", "network_events")

def _ch_query(sql: str) -> str:
    """Execute a ClickHouse HTTP query and return text result."""
    url = (f"http://{args.ch_host}:{args.ch_port}/"
           f"?user={urllib.parse.quote(args.ch_user)}"
           f"&password={urllib.parse.quote(args.ch_pass)}")
    req = urllib.request.Request(url, data=sql.encode())
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode().strip()

import urllib.parse

def _ch_total_rows() -> int:
    """Sum rows across all 4 ingestion tables."""
    total = 0
    for t in CH_TABLES:
        try:
            r = _ch_query(f"SELECT count() FROM {args.ch_db}.{t}")
            total += int(r)
        except Exception:
            pass
    return total

# ── History for instant EPS calculation ──────────────────────────────────────
_ch_history: list[tuple[float, int]] = []  # (timestamp, total_rows)
_send_history: list[tuple[float, int]] = []

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    total_workers = args.workers + args.syslog_workers
    print()
    print(f"╔═══════════════════════════════════════════════════════════════╗")
    print(f"║   CLIF Pipeline EPS Test  (Vector → CH, {args.duration}s)              ║")
    print(f"╠═══════════════════════════════════════════════════════════════╣")
    print(f"║ Vector       : {args.vector_host}:{args.tcp_port} (NDJSON) + :{args.syslog_port} (Syslog)")
    print(f"║ ClickHouse   : {args.ch_host}:{args.ch_port} / {args.ch_db}")
    print(f"║ Workers      : {args.workers} TCP  +  {args.syslog_workers} Syslog  =  {total_workers} total")
    print(f"║ Duration     : {args.duration}s send  +  {args.drain_wait}s drain")
    print(f"║ Pipeline     : Script → Vector → Redpanda → Go Consumer → CH")
    print(f"╚═══════════════════════════════════════════════════════════════╝")
    print()

    # ── Baseline CH count ────────────────────────────────────────────────────
    print("  [baseline] Querying ClickHouse row counts…")
    baseline_rows = _ch_total_rows()
    per_table = {}
    for t in CH_TABLES:
        try:
            per_table[t] = int(_ch_query(f"SELECT count() FROM {args.ch_db}.{t}"))
        except Exception:
            per_table[t] = 0
    print(f"  [baseline] Total rows: {baseline_rows:,}")
    for t in CH_TABLES:
        print(f"             {t:20s} {per_table[t]:>12,}")
    print()

    # ── Start sender threads ─────────────────────────────────────────────────
    threads: list[Thread] = []
    for i in range(args.workers):
        t = Thread(target=_tcp_ndjson_worker, args=(i, args.vector_host, args.tcp_port), daemon=True)
        t.start(); threads.append(t)
    for i in range(args.syslog_workers):
        t = Thread(target=_syslog_worker, args=(i, args.vector_host, args.syslog_port), daemon=True)
        t.start(); threads.append(t)
    time.sleep(1)  # let connections establish

    start = time.perf_counter()
    deadline = start + args.duration
    last_print = start
    last_ch_poll = start
    _ch_history.append((start, baseline_rows))

    header = (f"  {'Time':>7s}  {'Sent':>12s}  {'Send EPS':>10s}  "
              f"{'CH Rows':>12s}  {'CH EPS':>10s}  {'Pending':>10s}  {'Errors':>7s}")
    print(header)
    print(f"  {'─'*7}  {'─'*12}  {'─'*10}  {'─'*12}  {'─'*10}  {'─'*10}  {'─'*7}")

    # ── Sending phase ────────────────────────────────────────────────────────
    ch_rows_now = baseline_rows
    try:
        while not _stop.is_set() and time.perf_counter() < deadline:
            time.sleep(0.5)
            now = time.perf_counter()
            elapsed = now - start
            total_sent = sum(s.sent for s in _all_stats)
            total_err  = sum(s.errors for s in _all_stats)

            # Poll CH every poll_interval seconds
            if now - last_ch_poll >= args.poll_interval:
                try:
                    ch_rows_now = _ch_total_rows()
                    _ch_history.append((now, ch_rows_now))
                except Exception:
                    pass
                last_ch_poll = now

            if now - last_print >= 2.0:
                send_eps = int(total_sent / elapsed) if elapsed > 0 else 0
                ch_new   = ch_rows_now - baseline_rows
                ch_eps   = int(ch_new / elapsed) if elapsed > 0 else 0
                pending  = total_sent - ch_new
                print(f"  {elapsed:6.1f}s  {total_sent:>12,}  {send_eps:>8,}/s  "
                      f"{ch_new:>12,}  {ch_eps:>8,}/s  {pending:>10,}  {total_err:>7,}",
                      flush=True)
                last_print = now

    except KeyboardInterrupt:
        pass

    # ── Stop senders ─────────────────────────────────────────────────────────
    _stop.set()
    send_end = time.perf_counter()
    send_duration = send_end - start
    for t in threads:
        t.join(timeout=5)

    total_sent = sum(s.sent for s in _all_stats)
    total_err  = sum(s.errors for s in _all_stats)
    send_eps   = int(total_sent / send_duration) if send_duration > 0 else 0

    print()
    print(f"  ── Sending complete: {total_sent:,} events in {send_duration:.1f}s = {send_eps:,} send EPS")
    print(f"  ── Waiting {args.drain_wait}s for pipeline to drain…")
    print()

    # ── Drain phase — wait for CH to catch up ────────────────────────────────
    drain_start = time.perf_counter()
    drain_deadline = drain_start + args.drain_wait
    last_ch_rows = 0
    stall_count = 0

    while time.perf_counter() < drain_deadline:
        time.sleep(args.poll_interval)
        try:
            ch_rows_now = _ch_total_rows()
            _ch_history.append((time.perf_counter(), ch_rows_now))
        except Exception:
            continue
        ch_new = ch_rows_now - baseline_rows
        elapsed_total = time.perf_counter() - start
        ch_eps_total = int(ch_new / elapsed_total) if elapsed_total > 0 else 0
        pending = total_sent - ch_new
        print(f"  [drain {time.perf_counter()-drain_start:5.1f}s]  "
              f"CH rows: {ch_new:>12,}  CH EPS: {ch_eps_total:>8,}/s  "
              f"Pending: {pending:>10,}", flush=True)
        # Early exit if no new rows for 2 polls
        if ch_new == last_ch_rows:
            stall_count += 1
            if stall_count >= 3:
                print("  [drain] No new rows for 3 polls — pipeline drained.")
                break
        else:
            stall_count = 0
        last_ch_rows = ch_new

    # ── Final counts ─────────────────────────────────────────────────────────
    final_rows = _ch_total_rows()
    final_per_table = {}
    for t in CH_TABLES:
        try:
            final_per_table[t] = int(_ch_query(f"SELECT count() FROM {args.ch_db}.{t}"))
        except Exception:
            final_per_table[t] = 0

    total_ingested = final_rows - baseline_rows
    total_duration = time.perf_counter() - start
    ingestion_eps  = int(total_ingested / send_duration) if send_duration > 0 else 0
    overall_eps    = int(total_ingested / total_duration) if total_duration > 0 else 0
    loss = total_sent - total_ingested
    loss_pct = (loss / total_sent * 100) if total_sent > 0 else 0

    # ── Compute peak CH EPS from history (best 10s window) ───────────────────
    peak_ch_eps = 0
    for i in range(len(_ch_history)):
        for j in range(i+1, len(_ch_history)):
            dt = _ch_history[j][0] - _ch_history[i][0]
            if dt >= 8:  # at least 8s window
                dr = _ch_history[j][1] - _ch_history[i][1]
                eps = int(dr / dt)
                if eps > peak_ch_eps:
                    peak_ch_eps = eps
                break

    print()
    print(f"╔═══════════════════════════════════════════════════════════════╗")
    print(f"║                    PIPELINE EPS RESULTS                      ║")
    print(f"╠═══════════════════════════════════════════════════════════════╣")
    print(f"║                                                               ║")
    print(f"║  INJECTION (Script → Vector)                                  ║")
    print(f"║    Events sent    : {total_sent:>12,}                         ║")
    print(f"║    Send duration  : {send_duration:>12.1f}s                        ║")
    print(f"║    Send EPS       : {send_eps:>12,}                         ║")
    print(f"║                                                               ║")
    print(f"║  INGESTION (Vector → Redpanda → Consumer → ClickHouse)        ║")
    print(f"║    Rows ingested  : {total_ingested:>12,}                         ║")
    print(f"║    Ingestion EPS  : {ingestion_eps:>12,}  (over send window)     ║")
    print(f"║    Peak CH EPS    : {peak_ch_eps:>12,}  (best sliding window)    ║")
    print(f"║    Overall EPS    : {overall_eps:>12,}  (inc. drain)             ║")
    print(f"║                                                               ║")
    print(f"║  DATA INTEGRITY                                               ║")
    print(f"║    Sent            : {total_sent:>12,}                         ║")
    print(f"║    Ingested        : {total_ingested:>12,}                         ║")
    print(f"║    Loss            : {loss:>12,}  ({loss_pct:.2f}%)               ║")
    print(f"║    Errors          : {total_err:>12,}                         ║")
    print(f"║                                                               ║")
    print(f"║  PER-TABLE BREAKDOWN (new rows)                               ║")
    for t in CH_TABLES:
        delta = final_per_table.get(t, 0) - per_table.get(t, 0)
        print(f"║    {t:20s} : {delta:>12,}                         ║")
    print(f"║                                                               ║")
    print(f"║  CONFIG                                                       ║")
    print(f"║    Workers         : {args.workers} TCP + {args.syslog_workers} Syslog = {total_workers}              ║")
    print(f"║    Duration        : {args.duration}s send + {args.drain_wait}s drain                ║")
    print(f"╚═══════════════════════════════════════════════════════════════╝")


if __name__ == "__main__":
    main()
