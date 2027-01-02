"""Save a bounded DLQ offset range for private review without committing consumer offsets."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

from scripts.ops.collect_exports import MAX_BYTES, ROUTES


def capture(consumer, position, count, target):
    if position.topic not in ROUTES or position.partition < 0 or position.offset < 0 or not 1 <= count <= 100:
        raise ValueError("Invalid queue, partition, offset or count")
    low, high = consumer.get_watermark_offsets(position, timeout=10)
    if not low <= position.offset < high:
        raise ValueError("Start outside retained offsets")
    stop = min(position.offset + count, high)
    consumer.assign([position])
    deadline = time.monotonic() + 30
    saved = 0
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            for offset in range(position.offset, stop):
                msg = consumer.poll(max(0, deadline - time.monotonic()))
                if (msg is None or msg.error() or msg.topic() != position.topic
                        or msg.partition() != position.partition or msg.offset() != offset):
                    raise RuntimeError("Incomplete range, timeout or broker error")
                value = msg.value()
                if not value or len(value) > MAX_BYTES:
                    raise ValueError("Empty or oversized DLQ message")
                record = dict(queue=position.topic, partition=position.partition, offset=offset,
                              sha256=hashlib.sha256(value).hexdigest(),
                              payload_b64=base64.b64encode(value).decode())
                out.write(json.dumps(record).encode() + b"\n")
                saved += 1
            out.flush()
            os.fsync(out.fileno())
            os.link(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    return saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", choices=ROUTES)
    parser.add_argument("partition", type=int)
    parser.add_argument("offset", type=int)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, default=1)
    args = parser.parse_args()
    from confluent_kafka import Consumer, TopicPartition
    consumer = Consumer({**json.loads(os.environ["CUTOS_DLQ_READ_CONFIG"]),
                         "group.id": "cutos-review-" + uuid.uuid4().hex,
                         "enable.auto.commit": False, "enable.auto.offset.store": False,
                         "allow.auto.create.topics": False, "auto.offset.reset": "error"})
    try:
        print(json.dumps({"saved": capture(consumer, TopicPartition(args.queue, args.partition, args.offset),
                                            args.count, args.output)}))
    finally:
        consumer.close()


if __name__ == "__main__":
    main()
