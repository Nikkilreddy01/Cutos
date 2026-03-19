#!/usr/bin/env python3
"""Check Redpanda topic message counts for the current test run."""
import subprocess, re

def rpk(args):
    r = subprocess.run(
        ["docker", "exec", "clif-redpanda01", "rpk"] + args,
        capture_output=True, text=True, timeout=15
    )
    return r.stdout

# Get watermarks for key topics
for topic in ["raw-logs", "security-events", "network-events", "hunter-results", "verifier-results"]:
    out = rpk(["topic", "consume", topic, "--offset", "start", "--num", "0", "--format", "%e\n"])
    # Count via rpk topic describe
    desc = rpk(["topic", "describe", topic, "--print-all"])
    # Find HIGH-WATERMARK and START-OFFSET in output
    hw_total = 0
    so_total = 0
    for line in desc.split("\n"):
        parts = line.split()
        if len(parts) >= 5 and parts[0].isdigit():
            try:
                so = int(parts[1]) if parts[1] != "-" else 0  # START-OFFSET
                hw = int(parts[3]) if parts[3] != "-" else 0  # HIGH-WATERMARK
                so_total += so
                hw_total += hw
            except (ValueError, IndexError):
                pass
    msgs = hw_total - so_total
    print(f"{topic}: start={so_total} end={hw_total} msgs={msgs}")

# Also check consumer-go lag
print()
lag_out = rpk(["group", "describe", "clif-clickhouse-consumer"])
for line in lag_out.split("\n"):
    if "TOTAL-LAG" in line:
        print(f"consumer-go {line.strip()}")
    if "raw-logs" in line or "security-events" in line or "network-events" in line:
        parts = line.split()
        if len(parts) >= 5:
            print(f"  {parts[0]:20s} offset={parts[1]:>8s} end={parts[3]:>8s} lag={parts[4]:>5s}")
