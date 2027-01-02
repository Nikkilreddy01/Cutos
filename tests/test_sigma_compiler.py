import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import chdb
from agents.hunter.sigma.compiler import compile_detection
from scripts.security.backtest_sigma import backtest_rule


class CompilerTests(unittest.TestCase):
    def test_boolean_and_clickhouse_parity(self):
        node = compile_detection({
            "sel_a": {"message": "fail*d?"}, "sel_b": {"message|re": "^denied[0-9]$"},
            "exception": {"source_type": ["test", "demo"]},
            "condition": "(1 of sel_*) and not exception",
        })
        params = {}
        sql = node.sql(params)
        # Embedded ClickHouse lacks HTTP query parameters. Only literal test patterns enter here.
        for key, pattern in params.items():
            sql = sql.replace("{" + key + ":String}", "'" + pattern + "'")
        for message, source, expected in [("FAILED!", "ssh", True), ("denied1", "ssh", True),
                                          ("failed!", "test", False), ("ok", "ssh", False)]:
            self.assertEqual(node.matches({"message": message, "source_type": source}), expected)
            query = f"SELECT {sql} FROM (SELECT '{message}' AS message, '{source}' AS source_type)"
            self.assertEqual(int(str(chdb.query(query, "TabSeparated"))), int(expected))

    def test_reject_unknown_fields_and_conditions(self):
        for field, condition in [("hostname", "missing"), ("message", "1 of empty*"),
                                 ("message", "s or"), ("dynamic", "s"), ("message|eval", "s")]:
            with self.assertRaises(ValueError):
                compile_detection({"s": {field: "foo"}, "condition": condition})

    def test_rule_backtest(self):
        path = Path("agents/hunter/sigma/rules/security/ssh_failed_root.yml")
        message = "Failed password for root from 192.0.2.1 port 22 ssh2"
        with TemporaryDirectory() as tmp:
            events = Path(tmp) / "fixture"
            events.write_text("\n".join(json.dumps(dict(message=message, source_type=s, is_attack=a))
                                        for s, a in [("syslog", True), ("maintenance", False)]))
            metrics = backtest_rule(path, events)["metrics"]
            self.assertEqual((metrics["tp"], metrics["tn"], metrics["false_positive_rate"]), (1, 1, 0))

    def test_window_queries_on_repository_schema(self):
        from chdb.session import Session
        import yaml
        from demo.playground.schema import local_schema
        from agents.hunter.sigma.aggregate import compile_aggregate, queries

        paths = sorted(Path("agents/hunter/sigma/rules").rglob("*.yml"))
        detections = [yaml.safe_load(path.read_text())["detection"] for path in paths]
        nodes = [compile_aggregate(d) for d in detections if "aggregate" in d]
        self.assertEqual(len(nodes), 20)
        event = dict(hostname="host'one", source_ip="192.0.2.10", timestamp="2027-01-01T10:00:00Z")
        with Session() as db, TemporaryDirectory() as tmp:
            for ddl in local_schema():
                if ddl.startswith("CREATE DATABASE") or any(
                        ddl.startswith(f"CREATE TABLE IF NOT EXISTS clif_logs.{t}\n")
                        for t in ("network_events", "security_events")):
                    db.query(ddl)
            batches = list(queries(nodes, event, "clif_logs", 15))
            self.assertEqual(len(batches), 2)
            for indices, sql, params in batches:
                self.assertNotIn(event["hostname"], sql)
                self.assertEqual(str(db.query(sql, "TabSeparated", params=params)).split(), ["0"] * len(indices))
            rule = Path("agents/hunter/sigma/rules/security/command_execution.yml")
            events = Path(tmp) / "events"
            events.write_text(json.dumps({**event, "is_attack": True}))
            with self.assertRaises(ValueError):
                backtest_rule(rule, events)
            for timestamp, expected in [("10:00:01", 0), ("09:44:59", 0), ("09:45:00", 1)]:
                db.query("INSERT INTO clif_logs.security_events (timestamp, hostname, mitre_tactic) "
                         "SELECT toDateTime('2027-01-01 " + timestamp + "'), {name:String}, 'execution'",
                         params={"name": event["hostname"]})
                result = backtest_rule(rule, events, history=db)
                self.assertEqual(result["metrics"]["tp"], expected)
                self.assertEqual(result["matched_events"], expected)
                self.assertEqual(result["hit_rate"], float(expected))
            sequence = rule.with_name("execution_then_escalation.yml")
            for host, timestamp, expected in [("different", "09:50:00", 0), (event["hostname"], "09:44:59", 0),
                                              (event["hostname"], "09:45:00", 0), (event["hostname"], "09:45:01", 1)]:
                db.query("INSERT INTO clif_logs.security_events (timestamp, hostname, mitre_tactic) "
                         "SELECT toDateTime('2027-01-01 " + timestamp + "'), {name:String}, 'privilege-escalation'",
                         params={"name": host})
                self.assertEqual(backtest_rule(sequence, events, history=db)["metrics"]["tp"], expected)


class CommunityTests(unittest.TestCase):
    def test_pack(self):
        from agents.hunter.sigma.community import load_pack, PACK
        ids = [json.loads(line)["id"] for line in PACK.read_text().splitlines()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 200)
        self.assertFalse(load_pack([]))
        with self.assertRaises(ValueError):
            load_pack(["unknown"])
        rules = load_pack(ids)
        for rule in rules:
            self.assertIn(rule["author"], rule["title"])
            self.assertFalse(rule["_ast"].matches({}), rule["id"])
        key = "arguments|contains|all"
        rule = next(r for r in rules if r["detection"]["condition"] == "selection"
                    and list(r["detection"]["selection"]) == [key])
        args = " ".join(rule["detection"]["selection"][key])
        with TemporaryDirectory() as tmp:
            events = Path(tmp) / "events"
            events.write_text("\n".join(json.dumps(dict(arguments=a, is_attack=b))
                                        for a, b in [(args, True), ("", False)]))
            m = backtest_rule(rule, events)["metrics"]
            self.assertEqual((m["tp"], m["tn"]), (1, 1))
