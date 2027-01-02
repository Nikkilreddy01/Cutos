"""Unit tests for scripts/security/compliance_report.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import compliance_report  # noqa: E402


class ComplianceReportTests(unittest.TestCase):
    def test_report_maps_all_four_frameworks(self) -> None:
        report = compliance_report.build_compliance_report(
            ROOT / "agents" / "hunter" / "sigma" / "rules"
        )
        rules = ROOT / "agents" / "hunter" / "sigma" / "rules"
        expected = sum(1 for p in rules.rglob("*") if p.suffix in (".yaml", ".yml"))
        self.assertGreaterEqual(expected, 20)
        self.assertEqual(report["total_rules"], expected)
        self.assertIn("cutos-ssh-root-001", report["frameworks"]["soc2"]["controls"]["CC7.2"])
        self.assertEqual(report["tactics_covered"], 14)
        for fw in ("soc2", "iso27001", "pci_dss", "nist_800_53"):
            self.assertGreater(report["frameworks"][fw]["controls_covered"], 0)
        self.assertIn("CC7.2", report["frameworks"]["soc2"]["controls"])
        self.assertIn("SI-4", report["frameworks"]["nist_800_53"]["controls"])


if __name__ == "__main__":
    unittest.main()
