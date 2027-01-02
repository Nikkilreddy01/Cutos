"""Replay one reviewed raw log correction. Read-only unless --apply is specified.

Example: python -m scripts.ops.replay_dlq --topic dead-letter --partition 0
  --offset 2 --corrected repaired.json --state replay.sqlite3
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
from datetime import datetime
from ipaddress import IPv4Address
import time
import uuid

from connectors.collect import publish
from scripts.ops.validate_dlq_config import validate_dlq_config

CONFIG = Path(__file__).resolve().parents[2] / "redpanda/dlq_topics.json"


def corrected_event(row):
    if not isinstance(row, dict) or not set(row) <= {
        "source", "timestamp", "message", "hostname", "ip_address", "level", "source_type", "log_type"
    }:
        raise ValueError("Only raw log fields are allowed")
    for key in ("source", "timestamp", "message"):
        if not isinstance(row.get(key), str) or not row[key].strip():
            raise ValueError(f"Missing {key}")
    if any(not isinstance(v,str) or len(v) > (16384 if k == "message" else 256) for k,v in row.items()):
        raise ValueError("Invalid field size or type")
    if "ip_address" in row:
        IPv4Address(row["ip_address"])
    stamp = datetime.fromisoformat(row["timestamp"].replace("Z","+00:00"))
    if stamp.tzinfo is None or not 1970 <= stamp.year < 2299:
        raise ValueError("Require an ISO timestamp with time zone")
    return dict(row, clif_event_type="raw")


def replay(db, producer, record, corrected, apply, brokers):
    source = record.topic()
    configured = {r["name"]: r["source_topic"] for r in json.loads(CONFIG.read_text())["topics"]}
    if source == "dead-letter":
        envelope = json.loads(record.value())
        if not isinstance(envelope,dict) or envelope.get("source_topic") != "raw-logs":
            raise ValueError("Unsupported original topic")
    elif configured.get(source) != "raw-logs":
        raise ValueError("Signed downstream records require reinvestigation from their source")
    event = corrected_event(corrected)
    key = json.dumps([brokers,source,record.partition(),record.offset()])
    replay_id = str(uuid.uuid5(uuid.NAMESPACE_URL, key))
    event["metadata"] = {"request_id":replay_id,"replay_origin":source}
    if not apply:
        return "preview", replay_id
    db.execute("CREATE TABLE IF NOT EXISTS replays(id TEXT PRIMARY KEY, sent REAL)")
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM replays WHERE id=?", (replay_id,)).fetchone():
            return "already_sent", replay_id
        publish(producer,"raw-logs",[event])
        db.execute("INSERT INTO replays VALUES (?,?)",(replay_id,time.time()))
    return "sent", replay_id


def main():
    from confluent_kafka import Consumer, Producer, TopicPartition
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--topic", choices=["dead-letter","raw-logs-dlq"], required=True)
    parser.add_argument("--partition",type=int,required=True)
    parser.add_argument("--offset",type=int,required=True)
    parser.add_argument("--corrected",type=Path,required=True)
    parser.add_argument("--apply",action="store_true")
    parser.add_argument("--state",type=Path)
    args=parser.parse_args()
    if validate_dlq_config(CONFIG) or min(args.partition,args.offset)<0 or (args.apply and not args.state):
        parser.error("Check DLQ config and coordinates. Applying requires --state.")
    if args.corrected.stat().st_size > 65536:
        parser.error("Correction exceeds 64 KiB")
    corrected=json.loads(args.corrected.read_bytes())
    settings=json.loads(os.getenv("CUTOS_KAFKA_CONFIG","{}"))
    brokers=os.environ["KAFKA_BROKERS"]
    settings["bootstrap.servers"]=brokers
    consumer=Consumer({**settings,"group.id":"cutos-preview-"+uuid.uuid4().hex,
                       "enable.auto.commit":False,"auto.offset.reset":"error","allow.auto.create.topics":False})
    db=sqlite3.connect(args.state if args.apply else ":memory:",timeout=30)
    try:
        consumer.assign([TopicPartition(args.topic,args.partition,args.offset)])
        record=consumer.poll(10)
        if not record or record.error() or record.offset()!=args.offset:
            raise ValueError("The specified record is unavailable")
        producer=Producer({**settings,"enable.idempotence":True,"acks":"all","message.timeout.ms":12000}) if args.apply else None
        status,rid=replay(db,producer,record,corrected,args.apply,brokers)
        print(json.dumps({"status":status,"replay_id":rid}))
    finally:
        consumer.close()
        db.close()


if __name__=="__main__":
    main()
