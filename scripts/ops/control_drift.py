"""Scheduled ClickHouse check for missing audit categories and disabled Sigma controls."""
import argparse
import hashlib
import sqlite3
import urllib.parse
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


# Count each rule once per alert even if both fast and complete verdicts exist.
# A label describes the incident, not necessarily every rule that fired on it.
NOISE_QUERY = """
WITH now() AS finish, finish - INTERVAL 1 DAY AS cutoff,
hits AS (
    SELECT alert_id, JSONExtractString(hit, 'rule_id') AS rule_id, min(started_at) AS first_seen
    FROM clif_logs.hunter_investigations
    ARRAY JOIN arraySlice(JSONExtractArrayRaw(evidence_json, 'sigma_hits'), 1, 256) AS hit
    WHERE started_at >= finish - INTERVAL 8 DAY AND started_at < finish
    GROUP BY alert_id, rule_id
),
labels AS (
    SELECT event_id, argMax(toString(label), tuple(timestamp, feedback_id)) AS latest
    FROM clif_logs.feedback_labels
    WHERE timestamp >= finish - INTERVAL 8 DAY AND timestamp < finish
    GROUP BY event_id
)
SELECT rule_id, countIf(first_seen >= cutoff) AS alerts_24h,
       countIf(first_seen < cutoff) AS previous_week,
       countIf(first_seen >= cutoff AND latest IN ('true_positive', 'false_positive')) AS reviewed,
       countIf(first_seen >= cutoff AND latest = 'false_positive') AS false_positives
FROM hits LEFT JOIN labels ON hits.alert_id = labels.event_id
WHERE rule_id != ''
GROUP BY rule_id
SETTINGS max_execution_time=12, max_threads=2, max_rows_to_read=5000000,
         max_memory_usage=536870912, max_result_rows=10000, max_result_bytes=4194304
FORMAT JSONEachRow
"""


def noise_report(rows):
    for row in rows:
        current, prior, reviewed, fp = (int(row[k]) for k in
                                       ("alerts_24h", "previous_week", "reviewed", "false_positives"))
        spike = prior > 0 and current >= 5 and 7 * current >= 5 * prior
        yield dict(rule_id=row["rule_id"], alerts_24h=current, baseline_per_day=prior / 7,
                   reviewed=reviewed, incident_fp_fraction=fp / reviewed if reviewed else None,
                   suggestion=("Check recent deployments and review matched fields before tuning"
                               if spike else None))


def fetch_rows(sql):
    request = urllib.request.Request(os.environ["CH_URL"], data=sql.encode(), headers={
        "X-ClickHouse-User": os.environ["CLICKHOUSE_USER"],
        "X-ClickHouse-Key": os.environ["CLICKHOUSE_PASSWORD"]})
    with urllib.request.urlopen(request, timeout=15) as response:
        payload = response.read(4194305)
    if len(payload) > 4194304:
        raise ValueError("oversized response")
    return [json.loads(line) for line in payload.splitlines()]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def notify(alerts, state):
    """Send the current alert set on change. Never forward raw observations."""
    endpoint = os.environ["CUTOS_DRIFT_URL"]
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.fragment:
        raise ValueError("Expected HTTPS drift endpoint")
    fields = ("control", "source", "category", "rule", "reason")
    items = [{k: str(a[k])[:128] for k in fields if k in a} for a in alerts]
    items.sort(key=lambda item: json.dumps(item, sort_keys=True))
    body = json.dumps(dict(status="firing" if items else "resolved", alerts=items[:256],
                           total=len(items), window_minutes=15), sort_keys=True).encode()
    digest = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()
    destination = hashlib.sha256(endpoint.encode()).hexdigest()
    db = sqlite3.connect(state)
    try:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS notifications (target TEXT PRIMARY KEY, digest TEXT)")
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT digest FROM notifications WHERE target=?", (destination,)).fetchone()
            if prior == (digest,) or (not prior and not items):
                return False
            headers = {"Content-Type": "application/json"}
            if os.getenv("CUTOS_DRIFT_TOKEN"):
                headers["Authorization"] = "Bearer " + os.environ["CUTOS_DRIFT_TOKEN"]
            request = urllib.request.Request(endpoint, data=body, headers=headers)
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=10) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError("Drift webhook was not acknowledged")
            db.execute("INSERT OR REPLACE INTO notifications VALUES (?,?)", (destination, digest))
            return True
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("controls", type=Path)
    parser.add_argument("--rule-noise", action="store_true", help="Include eight-day rule analysis")
    parser.add_argument("--cost", type=float, nargs=2, metavar=("USD_PER_GB_MONTH", "USD_PER_SCAN_GB"),
                        help="Include rule noise and local cost estimates with supplied decimal GB rates")
    parser.add_argument("--notify-state", type=Path, help="Enable change notifications with SQLite state")
    args = parser.parse_args()
    controls = json.loads(args.controls.read_text())
    rows = fetch_rows(query(controls))
    rules = (yaml.safe_load(p.read_text()) for p in RULES.rglob("*.yml"))
    alerts = evaluate(controls, rows, rules)
    report = {"window_minutes": 15, "alerts": alerts, "volume": rows}
    if args.rule_noise or args.cost:
        report["rule_noise"] = list(noise_report(fetch_rows(NOISE_QUERY)))
        alerts.extend({"rule": item["rule_id"], "reason": "rule_spike"}
                      for item in report["rule_noise"] if item["suggestion"])
    if args.cost:
        if __package__:
            from .cost_report import estimate
        else:
            from cost_report import estimate
        report["cost"] = estimate(fetch_rows, *args.cost, report["rule_noise"])
    if args.notify_state:
        report["notified"] = notify(alerts, args.notify_state)
    print(json.dumps(report))
    return 2 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
