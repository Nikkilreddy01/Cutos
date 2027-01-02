"""Unit tests for migrate_clickhouse.py, ueba_risk.py, and cutosctl.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))
sys.path.insert(0, str(ROOT / "scripts" / "ml"))

import cutosctl  # noqa: E402
import migrate_clickhouse  # noqa: E402
import ueba_risk  # noqa: E402


class PlatformToolsTests(unittest.TestCase):
    def test_migration_plan_detects_pending_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "schema.sql").write_text("SELECT 1;", encoding="utf-8")
            (d / "001_init.sql").write_text("CREATE TABLE a (x Int32) ENGINE=MergeTree ORDER BY x;", encoding="utf-8")
            (d / "002_idx.sql").write_text("ALTER TABLE a ADD COLUMN y String;", encoding="utf-8")
            plan = migrate_clickhouse.plan_migrations(d, {})
            self.assertEqual(plan["discovered"], 2)
            self.assertEqual([i["version"] for i in plan["pending"]], ["001_init", "002_idx"])

            applied = {"001_init": "bad_digest"}
            plan2 = migrate_clickhouse.plan_migrations(d, applied)
            self.assertEqual(plan2["drifted"], ["001_init"])
            self.assertEqual([i["version"] for i in plan2["pending"]], ["002_idx"])

    def test_ueba_decay_tactic_bonus_and_warmup_gate(self) -> None:
        now = datetime(2027, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
        events = [
            {"hostname": "host-a", "severity": "high", "tactic": "initial_access", "rule_id": "r1", "timestamp": now.isoformat()},
            {"hostname": "host-a", "severity": "high", "tactic": "lateral_movement", "rule_id": "r2", "timestamp": now.isoformat()},
            {"hostname": "host-a", "severity": "high", "tactic": "exfiltration", "rule_id": "r3", "timestamp": now.isoformat()},
            {"hostname": "host-new", "severity": "critical", "tactic": "impact", "rule_id": "r4", "timestamp": now.isoformat()},
            {"hostname": "host-old", "severity": "critical", "tactic": "impact", "rule_id": "r4", "timestamp": (now - timedelta(days=10)).isoformat()},
        ]
        ranked = ueba_risk.compute_entity_risk(events, now=now)
        by_host = {r["entity"]: r for r in ranked}
        self.assertEqual(by_host["host-a"]["status"], "alert")
        self.assertEqual(by_host["host-new"]["status"], "warming_up")
        self.assertEqual(by_host["host-old"]["status"], "warming_up")
        self.assertGreater(by_host["host-a"]["risk_score"], by_host["host-old"]["risk_score"])

    def test_cutosctl_exposes_expected_commands(self) -> None:
        for cmd in ("validate-rules", "coverage", "compliance", "scan-secrets", "migrate-plan", "sizing"):
            self.assertIn(cmd, cutosctl.COMMANDS)


if __name__ == "__main__":
    unittest.main()
