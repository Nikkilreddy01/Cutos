"""Unit tests for scripts/security/mitre_coverage.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import mitre_coverage  # noqa: E402


class MitreCoverageTests(unittest.TestCase):
    def test_parse_sigma_rule_extracts_metadata_and_tags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rule_path = Path(td) / "security" / "example.yml"
            rule_path.parent.mkdir(parents=True)
            rule_path.write_text(
                "\n".join(
                    [
                        "title: Example SSH Brute Force",
                        "id: cutos-ssh-001",
                        "status: production",
                        "severity: high",
                        "tags:",
                        "  - attack.t1110.001",
                        "  - attack.credential_access",
                        "  - attack.t1110.001",
                        "detection:",
                        "  condition: and",
                    ]
                ),
                encoding="utf-8",
            )
            parsed = mitre_coverage.parse_sigma_rule(rule_path)
            self.assertEqual(parsed["id"], "cutos-ssh-001")
            self.assertEqual(parsed["severity"], "high")
            self.assertEqual(parsed["techniques"], ["T1110.001"])
            self.assertEqual(parsed["tactics"], ["credential_access"])

    def test_build_coverage_report_on_repo_rules(self) -> None:
        rules_dir = ROOT / "agents" / "hunter" / "sigma" / "rules"
        report = mitre_coverage.build_coverage_report(rules_dir)
        self.assertGreaterEqual(report["total_rules"], 10)
        self.assertGreater(report["total_techniques"], 0)
        self.assertIn("T1021", report["techniques"])
        self.assertIn("lateral_movement", report["tactic_coverage"]["covered"])
        self.assertEqual(report["tactic_coverage"]["covered_count"], 14)
        self.assertEqual(report["tactic_coverage"]["uncovered"], [])
        self.assertEqual(report["tactic_coverage"]["coverage_percent"], 100.0)

    def test_missing_rules_dir_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mitre_coverage.build_coverage_report(Path("/nonexistent/sigma/rules"))


if __name__ == "__main__":
    unittest.main()
