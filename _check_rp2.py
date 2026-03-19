#!/usr/bin/env python3
"""Check Redpanda topic watermarks and consumer-go lag."""
import subprocess, re

def rpk_cmd(args):
    r = subprocess.run(
        ["docker", "exec", "clif-redpanda01", "rpk"] + args,
        capture_output=True, text=True, timeout=15
    )
    return r.stdout

# Get watermarks by computing high_watermark - start_offset for this test run
for topic in ["raw-logs", "security-events", "network-events"]:
    out = rpk_cmd(["topic", "describe", topic, "-p"])
    # Parse partition table
    total_msgs = 0
    for line in out.strip().splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit():
            try:
                start = int(parts[1])
                hw = int(parts[3])
                total_msgs += (hw - start)
            except (ValueError, IndexError):
                pass
    print(f"{topic}: {total_msgs} msgs in Redpanda")

# Consumer lag
out = rpk_cmd(["group", "describe", "clif-clickhouse-consumer"])
for line in out.splitlines():
    if "TOTAL-LAG" in line:
        print(f"\nconsumer-go {line.strip()}")
    for t in ["raw-logs", "security-events", "network-events"]:
        if t in line:
            parts = line.split()
            if len(parts) >= 5:
                print(f"  {parts[0]:20s} current={parts[1]:>8s} start={parts[2]:>8s} end={parts[3]:>8s} lag={parts[4]:>5s}")
