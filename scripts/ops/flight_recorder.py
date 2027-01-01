"""Read local sensor JSONL on stdin. Read trusted Triage JSONL separately on fd 3."""
import argparse
from collections import deque
import json
import os
import selectors
import sys
import time

MAX_LINE = 65536


class Recorder:
    def __init__(self, hostname, threshold=0.9, budget=8 << 20):
        if not hostname or hostname == "unknown" or not 0 < threshold <= 1:
            raise ValueError("invalid hostname or threshold")
        self.hostname, self.threshold, self.budget = hostname, threshold, budget
        self.records = deque()
        self.size = 0

    def expire(self, now):
        while self.records and (now - self.records[0][0] >= 60 or
                                self.size > self.budget or len(self.records) > 20000):
            self.size -= len(self.records.popleft()[1])

    def accept(self, line, trusted, now):
        self.expire(now)
        if len(line) > MAX_LINE:
            return []
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            return []
        if not isinstance(event, dict):
            return []
        if not trusted:
            self.records.append((now, line))
            self.size += len(line)
            self.expire(now)
            return []
        score = event.get("final_score", event.get("trigger_score"))
        if (event.get("hostname") != self.hostname or type(score) not in (int, float)
                or not self.threshold <= score <= 1):
            return []
        batch = [data for _, data in self.records]
        self.records.clear()
        self.size = 0
        return batch


def run(recorder):
    # Nonblocking pipe reads prevent partial sensor lines from delaying alerts.
    with selectors.DefaultSelector() as selector:
        for fd in (0, 3):
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_READ, bytearray())
        while selector.get_map():
            recorder.expire(time.monotonic())
            for key, _ in selector.select(1):
                data = os.read(key.fd, MAX_LINE)
                if not data:
                    selector.unregister(key.fd)
                    continue
                parts = data.split(b"\n")
                for i, part in enumerate(parts):
                    buf = key.data
                    buf.extend(part[:max(0, MAX_LINE + 1 - len(buf))])
                    if i == len(parts) - 1:
                        break
                    for record in recorder.accept(bytes(buf), key.fd == 3, time.monotonic()):
                        sys.stdout.buffer.write(record + b"\n")
                    buf.clear()
                sys.stdout.buffer.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--threshold", type=float, default=0.9)
    args = parser.parse_args()
    run(Recorder(args.hostname, args.threshold))
