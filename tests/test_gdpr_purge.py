"""Unit tests for scripts/ops/gdpr_purge.py and scripts/ops/backup_clickhouse.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import backup_clickhouse  # noqa: E402
import gdpr_purge  # noqa: E402


class OpsScriptsTests(unittest.TestCase):
    def test_gdpr_plan_hashes_subject_and_escapes_sql(self) -> None:
        plan = gdpr_purge.build_purge_plan(
            database="clif_logs",
            column="username",
            subject_value="o'brien",
            ticket_id="PRIV-42",
        )
        self.assertEqual(len(plan["subject_sha256"]), 64)
        self.assertEqual(len(plan["statements"]), 3)
        self.assertTrue(all("o\\'brien" in stmt for stmt in plan["statements"]))

    def test_gdpr_rejects_bad_column_or_injection_chars(self) -> None:
        with self.assertRaises(ValueError):
            gdpr_purge.build_purge_plan(database="clif_logs", column="drop_all", subject_value="alice")
        with self.assertRaises(ValueError):
            gdpr_purge.build_purge_plan(database="clif_logs", column="username", subject_value="alice; DROP TABLE x")

    def test_backup_dry_run_manifest(self) -> None:
        manifest = backup_clickhouse.run_backup(
            ch_url="http://localhost:8123",
            database="clif_logs",
            tables=("security_events",),
            output_dir=Path("backups"),
            dry_run=True,
        )
        self.assertEqual(manifest["mode"], "dry_run")
        self.assertIn("security_events.schema.sql", manifest["files"])
        self.assertIn("security_events.jsonl", manifest["files"])


if __name__ == "__main__":
    unittest.main()
