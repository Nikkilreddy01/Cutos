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
