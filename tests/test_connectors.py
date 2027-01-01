"""Unit tests for scripts/ops/validate_connectors.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import validate_connectors  # noqa: E402


class ValidateConnectorsTests(unittest.TestCase):
    def test_repo_catalog_is_valid(self) -> None:
        errors = validate_connectors.validate_catalog(ROOT / "connectors" / "catalog.json")
        self.assertEqual(errors, [])

    def test_rejects_duplicate_and_invalid_category(self) -> None:
        payload = {
            "connectors": [
                {"id": "dup", "name": "A", "category": "cloud", "target_topic": "raw-logs", "format": "json", "auth_method": "token", "default_tactics": ["discovery"]},
                {"id": "dup", "name": "B", "category": "invalid", "target_topic": "raw-logs", "format": "json", "auth_method": "token", "default_tactics": []},
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "catalog.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            errors = validate_connectors.validate_catalog(p)
            self.assertTrue(any("duplicate id" in e for e in errors))
            self.assertTrue(any("invalid category" in e for e in errors))
            self.assertTrue(any("default_tactics" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
