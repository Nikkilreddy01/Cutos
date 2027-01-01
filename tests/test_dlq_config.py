"""Unit tests for scripts/ops/validate_dlq_config.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import validate_dlq_config  # noqa: E402


class ValidateDlqConfigTests(unittest.TestCase):
    def test_repo_dlq_config_is_valid(self) -> None:
        errors = validate_dlq_config.validate_dlq_config(ROOT / "redpanda" / "dlq_topics.json")
        self.assertEqual(errors, [])

    def test_rejects_bad_name_and_duplicates(self) -> None:
        payload = {
            "topics": [
                {"name": "bad-name", "source_topic": "x", "partitions": 1, "replication_factor": 1, "retention_ms": 60000},
                {"name": "dup-dlq", "source_topic": "x", "partitions": 1, "replication_factor": 1, "retention_ms": 60000},
                {"name": "dup-dlq", "source_topic": "y", "partitions": 0, "replication_factor": 1, "retention_ms": 100},
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dlq.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            errors = validate_dlq_config.validate_dlq_config(p)
            self.assertTrue(any("must end with '-dlq'" in e for e in errors))
            self.assertTrue(any("duplicate topic name" in e for e in errors))
            self.assertTrue(any("partitions" in e for e in errors))
            self.assertTrue(any("retention_ms" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
