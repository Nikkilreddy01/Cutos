"""Small labeled regression scenarios. No external logs or operational accuracy claims."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from chdb.session import Session
from demo.playground.schema import local_schema
from scripts.security.backtest_sigma import backtest_rule

RULES = Path("agents/hunter/sigma/rules/security")
TIME = "2027-01-01T10:00:00Z"


def run():
    with Session() as db, TemporaryDirectory() as tmp:
        for ddl in local_schema():
            if ddl.startswith("CREATE DATABASE") or any(
                    ddl.startswith(f"CREATE TABLE IF NOT EXISTS clif_logs.{table}\n")
                    for table in ("network_events", "security_events")):
                db.query(ddl)
        db.query("""INSERT INTO clif_logs.network_events (timestamp, src_ip, dst_port)
            SELECT toDateTime('2027-01-01 09:59:00'), toIPv4('192.0.2.20'), number + 1
            FROM numbers(26)""")
        db.query("""INSERT INTO clif_logs.security_events (timestamp, hostname, mitre_tactic) VALUES
            ('2027-01-01 09:57:00', 'forward', 'execution'),
            ('2027-01-01 09:58:00', 'forward', 'privilege-escalation'),
            ('2027-01-01 09:57:00', 'reverse', 'privilege-escalation'),
            ('2027-01-01 09:58:00', 'reverse', 'execution')""")
        scenarios = {
            "execution_then_escalation": [{"hostname": "forward"}, {"hostname": "reverse"}],
            "active_scanning": [{"source_ip": "192.0.2.20", "message": "port scan"},
                                {"source_ip": "192.0.2.21", "message": "port scan"},
                                {"source_ip": "192.0.2.20", "message": "inventory"}],
            "ssh_failed_root": [{"message": "Failed password for root from 192.0.2.1 port 22 ssh2",
                                 "source_type": source} for source in ("syslog", "maintenance")],
        }
        events = Path(tmp) / "events.jsonl"
        for name, pair in scenarios.items():
            events.write_text("\n".join(json.dumps(dict(row, timestamp=TIME, is_attack=i == 0))
                                        for i, row in enumerate(pair)))
            report = backtest_rule(RULES / (name + ".yml"), events, history=db, max_samples=0)
            if report["matched_events"] != report["metrics"]["tp"] + report["metrics"]["fp"]:
                raise ValueError("Unexpected match count")
            yield {"dataset": "synthetic-regression", "rule_id": report["rule_id"], **report["metrics"]}


if __name__ == "__main__":
    results = list(run())
    print(json.dumps(results, indent=2))
    if not results or any(r["tp"] != 1 or r["tn"] != r["labeled_events"] - 1 for r in results):
        raise SystemExit("Regression in labeled Sigma scenarios")
