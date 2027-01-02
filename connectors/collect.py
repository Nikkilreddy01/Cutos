"""Ingest append-only JSONL exports, advancing only after a broker acknowledgement."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from datetime import datetime, timezone

from agents.verifier.trace_context import new_trace_context, trace_headers

CATALOG = {c["id"]: c for c in json.loads(Path(__file__).with_name("catalog.json").read_text())["connectors"]}
MAX_RECORD = 1024 * 1024
# Only project event classifications, never original request bodies, identities or arguments.
ACTIONS = {
    "aws-cloudtrail": ("eventSource", "eventName", "errorCode"),
    "kubernetes-audit": ("verb", "objectRef.resource", "stage", "responseStatus.code"),
    "github-audit": ("action", "operation_type"),
    "okta-system-log": ("eventType", "outcome.result"),
    "entra-id": ("activityDisplayName", "result"),
    "google-workspace": ("id.applicationName", "events.0.name"),
}


def field(row, path):
    if isinstance(row, dict) and path in row:
        return row[path]
    for part in path.split("."):
        if isinstance(row, list) and part == "0" and row:
            row = row[0]
        elif isinstance(row, dict):
            row = row.get(part)
        else:
            return None
    return row


def pick(row, *paths):
    return next((v for p in paths if (v := field(row, p)) is not None), None)


def timestamp(row):
    stamp = pick(row, "eventTime", "timestamp", "ts", "requestReceivedTimestamp", "published",
                 "activityDateTime", "id.time", "@timestamp", "start", "time", "EventData.UtcTime")
    if stamp is None:
        raise ValueError("Missing event time")
    if isinstance(stamp, (float, int)) or str(stamp).isdigit():
        seconds = float(stamp)
        if seconds > 1e11:
            seconds /= 1000
        dt = datetime.fromtimestamp(seconds, timezone.utc)
    else:
        dt = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            if field(row, "EventData.UtcTime") != stamp:
                raise ValueError("Missing time zone")
            dt = dt.replace(tzinfo=timezone.utc)
    if not 1970 <= dt.year <= 2298:
        raise ValueError("Event time outside supported range")
    return dt.astimezone(timezone.utc).isoformat()


def token(value):
    if not isinstance(value, (str, int)) or not re.fullmatch(r"[a-zA-Z0-9_./ :+-]{1,128}", str(value)):
        raise ValueError("Unsupported classification value")
    return str(value)


def number(value, maximum=2**64-1):
    n = int(value or 0)
    if not 0 <= n <= maximum:
        raise ValueError("Numeric field out of range")
    return n


def normalize(source, row, host):
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object")
    meta = {"connector": source}
    event = dict(timestamp=timestamp(row), source=source, hostname=host, source_type=source, metadata=meta)
    if source in ACTIONS:
        action = [token(v) for key in ACTIONS[source] if (v := field(row, key)) is not None]
        if not action:
            raise ValueError("No event classification")
        event.update(message=" ".join(action), log_type="cloud", clif_event_type="raw")
    elif source in ("zeek", "suricata", "aws-vpc-flow"):
        event.update(
            clif_event_type="network", log_type="netflow",
            src_ip=str(ipaddress.IPv4Address(pick(row, "id.orig_h", "src_ip", "srcaddr"))),
            dst_ip=str(ipaddress.IPv4Address(pick(row, "id.resp_h", "dest_ip", "dstaddr"))),
            src_port=number(pick(row, "id.orig_p", "src_port", "srcport"), 65535),
            dst_port=number(pick(row, "id.resp_p", "dest_port", "dstport"), 65535),
            bytes_sent=number(pick(row, "orig_bytes", "flow.bytes_toserver", "bytes")),
            bytes_received=number(pick(row, "resp_bytes", "flow.bytes_toclient")),
            protocol=token(pick(row, "proto", "protocol") or "unknown").upper(),
            is_suspicious=int(row.get("event_type") == "alert" or row.get("action") == "REJECT"),
        )
        for name in ("ja4", "ja4s", "ja4t"):
            value = pick(row, name, "tls."+name, "ssl."+name)
            if isinstance(value, dict):
                value = value.get("hash")
            if value:
                meta[name] = token(value)
    elif source in ("tetragon", "sysmon"):
        process = pick(row, "process_exec.process", "EventData")
        if not isinstance(process, dict):
            raise ValueError("Expected process execution metadata")
        # Withhold arguments and user home directories.
        name = re.split(r"[\\/]", str(pick(process, "binary", "Image") or ""))[-1]
        event.update(clif_event_type="process", log_type="process", binary_path=token(name),
                     pid=number(pick(process, "pid", "ProcessId"), 2**32-1),
                     ppid=number(pick(row, "process_exec.parent.pid", "EventData.ParentProcessId"), 2**32-1))
    else:
        raise ValueError("Connector is catalog-only")
    return event


def publish(producer, topic, events):
    failures = []
    def delivered(err, _msg):
        if err is not None:
            failures.append(err)
    for event in events:
        event["traceparent"] = new_trace_context().to_header()
        event["ingest_ms"] = time.time_ns() // 1_000_000
        producer.produce(topic, value=json.dumps(event).encode(), headers=trace_headers(event), on_delivery=delivered)
    if producer.flush(15) or failures:
        raise RuntimeError("Broker did not acknowledge the complete batch")


def collect(path, db, source, host, send, batch_size=100):
    if not 1 <= batch_size <= 500:
        raise ValueError("Invalid batch size")
    db.execute("CREATE TABLE IF NOT EXISTS cursors (id TEXT PRIMARY KEY, offset INTEGER, digest TEXT)")
    total = 0
    with path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        key = json.dumps([source, host, str(path.resolve()), st.st_dev, st.st_ino])
        while True:
            # A write transaction prevents two processes sharing this checkpoint from racing.
            with db:
                db.execute("BEGIN IMMEDIATE")
                saved = db.execute("SELECT offset,digest FROM cursors WHERE id=?", (key,)).fetchone()
                if saved:
                    offset, digest = saved
                    stream.seek(max(0, offset-4096))
                    if hashlib.sha256(stream.read(min(offset,4096))).hexdigest() != digest:
                        raise ValueError("File truncated or replaced. Check rotation before replaying")
                events = []
                for _ in range(batch_size):
                    pos = stream.tell()
                    line = stream.readline(MAX_RECORD + 1)
                    if len(line) > MAX_RECORD:
                        raise ValueError(f"Oversized record at byte {pos}")
                    if not line.endswith(b"\n"):
                        stream.seek(pos)
                        break
                    try:
                        row = json.loads(line)
                        items = row.get("Records", [row]) if source == "aws-cloudtrail" and isinstance(row, dict) else [row]
                        if not isinstance(items,list) or not items or len(items)+len(events)>1000:
                            raise ValueError("Batch expansion limit exceeded")
                        events.extend(normalize(source, item, host) for item in items)
                    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
                        raise ValueError(f"Invalid {source} record at byte {pos} ({type(exc).__name__})") from None
                if not events:
                    return total
                offset = stream.tell()
                stream.seek(max(0,offset-4096))
                digest = hashlib.sha256(stream.read(min(offset,4096))).hexdigest()
                send(CATALOG[source]["target_topic"], events)
                db.execute("INSERT OR REPLACE INTO cursors VALUES (?,?,?)", (key,offset,digest))
                total += len(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["profile"] + [k for k,v in CATALOG.items() if v.get("jsonl")])
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=("jsonl", "csv", "syslog"), help="Sample format for offline profile")
    parser.add_argument("--host", type=token)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    if args.source == "profile":
        from connectors.profile import profile
        if args.follow or args.host or args.checkpoint:
            parser.error("profile only accepts a sample path and --format")
        try:
            print(json.dumps(profile(args.path, args.format or "jsonl"), indent=2))
        except ValueError as exc:
            parser.error(str(exc))
        return
    if args.format or not args.host or not args.checkpoint:
        parser.error("Collection requires --host and --checkpoint and only accepts JSONL")
    from confluent_kafka import Producer
    settings = json.loads(os.getenv("CUTOS_KAFKA_CONFIG", "{}"))
    producer = Producer({**settings,"bootstrap.servers":os.environ["KAFKA_BROKERS"],
                         "enable.idempotence":True,"acks":"all","message.timeout.ms":12000})
    db = sqlite3.connect(args.checkpoint, timeout=30)
    try:
        while True:
            count = collect(args.path, db, args.source, args.host, lambda topic, rows: publish(producer,topic,rows))
            if count or not args.follow:
                print(json.dumps({"source":args.source,"delivered":count}), flush=True)
            if not args.follow:
                return
            time.sleep(2)
    finally:
        db.close()


if __name__ == "__main__":
    main()
