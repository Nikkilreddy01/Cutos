"""Scheduled ClickHouse check for missing audit categories and disabled Sigma controls."""
import argparse
import json
import os
from pathlib import Path
import re
import urllib.request

import yaml

RULES = Path(__file__).resolve().parents[2] / "agents/hunter/sigma/rules"
QUERY = """
SELECT source, metadata['category'] AS kind, count() AS events,
       sum(length(message)) AS message_bytes
FROM clif_logs.raw_logs
WHERE timestamp >= now() - INTERVAL 15 MINUTE AND timestamp <= now()
  AND source IN ({sources})
GROUP BY source, kind
SETTINGS max_execution_time=8, max_threads=2, max_rows_to_group_by=10000,
         max_result_rows=10000, max_result_bytes=4194304
FORMAT JSONEachRow
"""


def query(controls):
    if not isinstance(controls, list) or not 1 <= len(controls) <= 256:
        raise ValueError("expected 1 to 256 controls")
    sources = set()
    for item in controls:
        if not all(isinstance(item.get(k), str) and 0 < len(item[k]) <= 96
                   for k in ("control", "source", "category")):
            raise ValueError("invalid control")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", item["source"]):
            raise ValueError("invalid source")
        sources.add("'" + item["source"] + "'")
    return QUERY.format(sources=", ".join(sorted(sources)))


def evaluate(controls, rows, rules):
    pairs = {(r["source"], r["kind"]) for r in rows if int(r["events"]) > 0}
    sources = {s for s, _ in pairs}
    enabled = {r["id"] for r in rules if r.get("status") == "production" and r.get("enabled", True)}
    alerts = []
    for item in controls:
        if item["source"] not in sources:
            alerts.append({**item, "reason": "silent_source"})
        elif (item["source"], item["category"]) not in pairs:
            alerts.append({**item, "reason": "missing_category"})
        if "rule" in item and item["rule"] not in enabled:
            alerts.append({**item, "reason": "rule_missing_or_disabled"})
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("controls", type=Path)
    args = parser.parse_args()
    controls = json.loads(args.controls.read_text())
    request = urllib.request.Request(os.environ["CH_URL"], data=query(controls).encode(), headers={
        "X-ClickHouse-User": os.environ["CLICKHOUSE_USER"],
        "X-ClickHouse-Key": os.environ["CLICKHOUSE_PASSWORD"]})
    with urllib.request.urlopen(request, timeout=12) as response:
        payload = response.read(4194305)
    if len(payload) > 4194304:
        raise ValueError("oversized response")
    rows = [json.loads(line) for line in payload.splitlines()]
    rules = (yaml.safe_load(p.read_text()) for p in RULES.rglob("*.yml"))
    alerts = evaluate(controls, rows, rules)
    print(json.dumps({"window_minutes": 15, "alerts": alerts, "volume": rows}))
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
