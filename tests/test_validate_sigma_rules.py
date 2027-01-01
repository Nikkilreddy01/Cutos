"""Unit tests for scripts/security/validate_sigma_rules.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import validate_sigma_rules  # noqa: E402


class ValidateSigmaRulesTests(unittest.TestCase):
    def test_repo_rules_pass_validation(self) -> None:
        errors = validate_sigma_rules.validate_rules(ROOT / "agents" / "hunter" / "sigma" / "rules")
        self.assertEqual(errors, [])

    def test_catches_duplicate_id_and_bad_severity(self) -> None:
        template = (
            "title: Test Rule\n"
            "id: dup-001\n"
            "status: production\n"
            "severity: extreme\n"
            "tags:\n"
            "  - attack.t1059\n"
            "detection:\n"
            "  clickhouse: SELECT count() > 0 FROM security_events\n"
        )
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "a.yml").write_text(template, encoding="utf-8")
            (d / "b.yml").write_text(template, encoding="utf-8")
            errors = validate_sigma_rules.validate_rules(d)
            self.assertTrue(any("duplicate rule id" in e for e in errors))
            self.assertTrue(any("invalid severity" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
