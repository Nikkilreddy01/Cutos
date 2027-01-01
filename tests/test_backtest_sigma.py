"""Unit tests for scripts/security/backtest_sigma.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import backtest_sigma  # noqa: E402


class BacktestSigmaTests(unittest.TestCase):
    def test_backtest_computes_hits_and_labeled_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rule = Path(td) / "rule.yml"
            events = Path(td) / "events.jsonl"
            rule.write_text(
                "id: bt-001\n"
                "title: Backtest Rule\n"
                "detection:\n"
                "  condition: or\n"
                "  keywords:\n"
                "    - encodedcommand\n"
                "    - curl | sh\n",
                encoding="utf-8",
            )
            rows = [
                {"msg": "powershell -EncodedCommand abc", "is_attack": True},
                {"msg": "docs mention encodedcommand example", "is_attack": False},
                {"msg": "normal login", "is_attack": False},
                {"msg": "missed exfil", "is_attack": True},
            ]
            events.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

            report = backtest_sigma.backtest_rule(rule, events)
            self.assertEqual(report["total_events"], 4)
            self.assertEqual(report["matched_events"], 2)
            self.assertEqual(report["metrics"]["tp"], 1)
            self.assertEqual(report["metrics"]["fp"], 1)
            self.assertEqual(report["metrics"]["fn"], 1)
            self.assertEqual(report["metrics"]["precision"], 0.5)
            self.assertEqual(report["metrics"]["recall"], 0.5)


if __name__ == "__main__":
    unittest.main()
