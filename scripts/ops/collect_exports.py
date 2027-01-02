"""Forward append-only JSONL audit exports or reviewed DLQ repairs with acknowledged checkpoints."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone

CONFIG = Path(__file__).resolve().parents[2] / "redpanda/dlq_topics.json"
ROUTES = {item["name"]: item["source_topic"] for item in json.loads(CONFIG.read_text())["topics"]}
# Only project known fields. Never forward nested objects, credentials or raw user data.
CATEGORY = {"cloudtrail": "eventName", "k8s": "verb", "github": "action", "okta": "eventType",
            "entra": "activityDisplayName", "workspace": "name", "vpc": "action",
            "zeek": "_path", "suricata": "event_type", "sysmon": "EventID", "tetragon": "event_type"}
MAX_BYTES = 256 * 1024


def normalize(source, row, identity):
    category = row.get(CATEGORY[source])
    if type(category) not in (str, int) or not re.fullmatch(r"[\w. :/-]{1,96}", str(category)):
        raise ValueError("missing or invalid category")
    metadata = {"category": str(category)}
    if source in ("zeek", "suricata"):
        for key in ("ja4", "ja4s", "ja4t"):
            value = row.get(key) or (row.get("tls") or {}).get(key)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
                metadata[key] = value
    now = datetime.now(timezone.utc)
    return {"clif_event_type": "raw", "source": source, "source_type": source,
            "message": str(category), "metadata": metadata, "level": "INFO",
            "_event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
            "timestamp": now.isoformat(), "ingest_ms": int(now.timestamp() * 1000),
            "traceparent": f"00-{uuid.uuid4().hex}-{os.urandom(8).hex()}-01"}


def publish(client, topic, payload, identity):
    delivered = []
    client.produce(topic, value=payload, key=identity.encode(),
                   headers=[("cutos-origin", identity.encode())],
                   on_delivery=lambda err, msg: delivered.append(err))
    if client.flush(15) or delivered != [None]:
        raise RuntimeError("delivery unconfirmed, checkpoint unchanged")


def collect(stream, source, state, client=None, limit=1000):
    """One writer per input. Hold a SQLite write lock across each acknowledged send."""
    topic = ROUTES.get(source, "raw-logs")
    db = sqlite3.connect(state if client is not None else ":memory:")
    try:
        db.execute("CREATE TABLE IF NOT EXISTS offsets (id TEXT PRIMARY KEY, pos INTEGER, digest TEXT)")
        info = os.fstat(stream.fileno())
        key = f"{source}/{info.st_dev}/{info.st_ino}"
        for count in range(limit):
            with db:
                db.execute("BEGIN IMMEDIATE")
                pos, digest = db.execute("SELECT pos,digest FROM offsets WHERE id=?", (key,)).fetchone() or (0, "")
                stream.seek(max(0, pos - 1024))
                if pos and hashlib.sha256(stream.read(min(pos, 1024))).hexdigest() != digest:
                    raise ValueError("checkpoint mismatch, inspect rotated or truncated input")
                stream.seek(pos)
                line = stream.readline(MAX_BYTES + 1)
                if len(line) > MAX_BYTES:
                    raise ValueError("record exceeds byte budget")
                if not line.endswith(b"\n"):
                    return count
                row = json.loads(line)
                if not isinstance(row, dict) or not row:
                    raise ValueError("expected a nonempty JSON object")
                identity = hashlib.sha256(f"{key}/{pos}".encode() + line).hexdigest()
                if source in ROUTES:
                    if {"queue", "offset", "payload_b64", "sha256"}.issubset(row):
                        raise ValueError("DLQ captures require review and repair before publishing")
                    # Preserve signed body bytes. Repairs must be reviewed and re-signed upstream.
                    payload = line.rstrip(b"\r\n")
                else:
                    payload = json.dumps(normalize(source, row, identity), allow_nan=False).encode()
                if client is not None:
                    publish(client, topic, payload, identity)
                end = stream.tell()
                stream.seek(max(0, end - 1024))
                digest = hashlib.sha256(stream.read(min(end, 1024))).hexdigest()
                db.execute("INSERT OR REPLACE INTO offsets VALUES (?,?,?)", (key, end, digest))
        return limit
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=[*CATEGORY, *ROUTES, "profile"])
    parser.add_argument("--format", choices=["json", "csv", "syslog"], default="json")
    parser.add_argument("file", type=Path)
    parser.add_argument("--send", action="store_true")
    parser.add_argument("--state", type=Path)
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    if args.source == "profile":
        if args.send or args.follow:
            parser.error("proposals cannot be sent")
        from schema_proposal import propose
        with args.file.open("rb") as stream:
            print(json.dumps(propose(stream, args.format), indent=2))
        raise SystemExit(0)
    client = None
    if args.send:
        if not args.state:
            parser.error("--send requires --state")
        from confluent_kafka import Producer
        client = Producer({**json.loads(os.environ["CUTOS_KAFKA_CONFIG"]), "acks": "all",
                           "enable.idempotence": True, "message.timeout.ms": 12000})
    elif args.follow:
        parser.error("--follow requires --send")
    while True:
        with args.file.open("rb") as stream:
            count = collect(stream, args.source, args.state, client)
        print(json.dumps({"sent" if args.send else "validated": count,
                          "topic": ROUTES.get(args.source, "raw-logs")}), flush=True)
        if not args.follow:
            break
        if count < 1000:
            time.sleep(2)
